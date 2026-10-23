using System.Buffers;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Text;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Configuration;
using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Options;

namespace HLCacher.Proxy;

/// <summary>
/// Kestrel connection middleware for the proxy port. Kestrel parses CONNECT but gives the HTTP layer no way
/// to take over the raw connection, so this looks at the first bytes of each connection: a CONNECT request is
/// tunnelled here, anything else is handed on to the HTTP pipeline untouched.
/// HTTPS is tunnelled, not cached; it is logged by host and byte counts.
/// </summary>
public sealed class ConnectTunnel
{
    private const int MaxHeaderBytes = 16 * 1024;
    private static readonly byte[] ConnectPrefix = "CONNECT "u8.ToArray();
    private static readonly byte[] HeaderTerminator = "\r\n\r\n"u8.ToArray();

    private readonly RequestLogger _requestLog;
    private readonly HLCacherOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<ConnectTunnel> _logger;

    public ConnectTunnel(RequestLogger requestLog, IOptions<HLCacherOptions> options, TimeProvider time, ILogger<ConnectTunnel> logger)
    {
        _requestLog = requestLog;
        _options = options.Value;
        _time = time;
        _logger = logger;
    }

    public async Task HandleAsync(ConnectionContext connection, ConnectionDelegate next)
    {
        try
        {
            var (isConnect, header) = await ReadConnectHeaderAsync(connection);
            if (!isConnect)
            {
                await next(connection);
                return;
            }

            if (header is not null)
            {
                await TunnelAsync(connection, header);
            }
        }
        catch (Exception ex) when (IsDisconnect(ex))
        {
            // The client went away (closed, reset, or Kestrel shut the connection down); nothing to do.
        }
    }

    /// <summary>
    /// Peeks at the start of the connection. Returns isConnect = false (with nothing consumed) for anything that
    /// isn't CONNECT, or the CONNECT request header; header is null if the client closed or sent garbage.
    /// </summary>
    private static async Task<(bool IsConnect, string? Header)> ReadConnectHeaderAsync(ConnectionContext connection)
    {
        var input = connection.Transport.Input;
        while (true)
        {
            var result = await input.ReadAsync(connection.ConnectionClosed);
            var buffer = result.Buffer;

            if (!StartsWith(buffer, ConnectPrefix, out var undecided))
            {
                // Not CONNECT: un-read everything and let Kestrel's HTTP parser have the connection.
                input.AdvanceTo(buffer.Start);
                return (false, null);
            }

            if (undecided)
            {
                if (result.IsCompleted)
                {
                    input.AdvanceTo(buffer.End);
                    return (true, null);
                }

                input.AdvanceTo(buffer.Start, buffer.End);
                continue;
            }

            var end = IndexOf(buffer, HeaderTerminator);
            if (end < 0)
            {
                if (result.IsCompleted || buffer.Length > MaxHeaderBytes)
                {
                    input.AdvanceTo(buffer.End);
                    return (true, null);
                }

                input.AdvanceTo(buffer.Start, buffer.End);
                continue;
            }

            var headerLength = end + HeaderTerminator.Length;
            var header = Encoding.ASCII.GetString(buffer.Slice(0, headerLength));
            input.AdvanceTo(buffer.GetPosition(headerLength));
            return (true, header);
        }
    }

    private static bool IsDisconnect(Exception ex) =>
        ex is OperationCanceledException or IOException or ConnectionResetException or ConnectionAbortedException
            or SocketException or ObjectDisposedException;

    /// <summary>Parses "CONNECT host:port HTTP/1.1" into host and port.</summary>
    public static bool TryParseTarget(string requestLine, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        var parts = requestLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 3 || parts[0] != "CONNECT" || !parts[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
        {
            return false;
        }

        // Uri handles bracketed IPv6 literals as well as host names.
        if (!Uri.TryCreate("tcp://" + parts[1], UriKind.Absolute, out var uri) || uri.IsDefaultPort || uri.Port <= 0)
        {
            return false;
        }

        host = uri.IdnHost;
        port = uri.Port;
        return true;
    }

    private async Task TunnelAsync(ConnectionContext connection, string header)
    {
        var started = Stopwatch.GetTimestamp();
        var output = connection.Transport.Output;
        var requestLine = header[..header.IndexOf('\r')];
        var clientIp = (connection.RemoteEndPoint as IPEndPoint)?.Address is { } a
            ? (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).ToString()
            : null;

        if (!TryParseTarget(requestLine, out var host, out var port))
        {
            await WriteStatusAsync(output, "400 Bad Request");
            return;
        }

        if (!_options.AllowLoopbackTargets && ProxyTargets.IsLoopback(host))
        {
            await WriteStatusAsync(output, "502 Bad Gateway");
            Log(clientIp, host, port, StatusCodes.Status502BadGateway, 0, 0, started);
            return;
        }

        if (!_options.AllowConnect || !_options.EffectiveConnectPorts.Contains(port))
        {
            await WriteStatusAsync(output, "403 Forbidden");
            Log(clientIp, host, port, StatusCodes.Status403Forbidden, 0, 0, started);
            return;
        }

        using var upstream = new TcpClient { NoDelay = true };
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await upstream.ConnectAsync(host, port, timeout.Token);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            _logger.LogDebug("CONNECT to {Host}:{Port} failed: {Message}", host, port, ex.Message);
            await WriteStatusAsync(output, "502 Bad Gateway");
            Log(clientIp, host, port, StatusCodes.Status502BadGateway, 0, 0, started);
            return;
        }

        await WriteStatusAsync(output, "200 Connection Established");

        await using var network = upstream.GetStream();
        await using var clientStream = new DuplexPipeStream(connection.Transport);
        using var done = CancellationTokenSource.CreateLinkedTokenSource(connection.ConnectionClosed);
        var sent = PumpAsync(clientStream, network, done);
        var received = PumpAsync(network, clientStream, done);
        await Task.WhenAll(sent, received);

        Log(clientIp, host, port, StatusCodes.Status200OK, await sent, await received, started);
    }

    private static async Task<long> PumpAsync(Stream from, Stream to, CancellationTokenSource done)
    {
        long total = 0;
        var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            int read;
            while ((read = await from.ReadAsync(buffer, done.Token)) > 0)
            {
                await to.WriteAsync(buffer.AsMemory(0, read), done.Token);
                await to.FlushAsync(done.Token);
                total += read;
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);

            // When either side closes, tear down the other direction too.
            await done.CancelAsync();
        }

        return total;
    }

    private void Log(string? clientIp, string host, int port, int status, long sent, long received, long started)
    {
        var target = port == 443 ? host : $"{host}:{port}";
        _requestLog.Log(new RequestLogEntry(
            _time.GetUtcNow(),
            Sources.Tunnel,
            clientIp,
            "CONNECT",
            host,
            $"https://{target}/",
            status,
            CacheResults.Tunnel,
            CategoryFor(host),
            0,
            sent + received,
            (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            null));
    }

    private static TrafficCategory CategoryFor(string host) => host switch
    {
        _ when CachePolicy.IsWindowsUpdateHost(host) => TrafficCategory.WindowsUpdate,
        "github.com" or "objects.githubusercontent.com" or "raw.githubusercontent.com" or "codeload.github.com"
            => TrafficCategory.GitHub,
        _ when host.EndsWith("docker.io", StringComparison.Ordinal) || host.EndsWith("docker.com", StringComparison.Ordinal)
            => TrafficCategory.Docker,
        _ => TrafficCategory.Generic,
    };

    private static async Task WriteStatusAsync(PipeWriter output, string status)
    {
        await output.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nVia: {HeaderUtil.ViaToken}\r\n\r\n"));
        await output.FlushAsync();
    }

    private static bool StartsWith(ReadOnlySequence<byte> buffer, byte[] prefix, out bool undecided)
    {
        var available = (int)Math.Min(buffer.Length, prefix.Length);
        Span<byte> head = stackalloc byte[available];
        buffer.Slice(0, available).CopyTo(head);
        undecided = available < prefix.Length;
        return head.SequenceEqual(prefix.AsSpan(0, available));
    }

    private static int IndexOf(ReadOnlySequence<byte> buffer, byte[] value)
    {
        var reader = new SequenceReader<byte>(buffer);
        return reader.TryReadTo(out ReadOnlySequence<byte> before, value, advancePastDelimiter: false)
            ? (int)before.Length
            : -1;
    }

    /// <summary>Adapts Kestrel's duplex pipe to a Stream for the byte pump.</summary>
    private sealed class DuplexPipeStream(IDuplexPipe pipe) : Stream
    {
        private readonly Stream _reader = pipe.Input.AsStream(leaveOpen: true);
        private readonly Stream _writer = pipe.Output.AsStream(leaveOpen: true);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _reader.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _writer.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => _writer.FlushAsync(cancellationToken);

        public override void Flush() => _writer.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
