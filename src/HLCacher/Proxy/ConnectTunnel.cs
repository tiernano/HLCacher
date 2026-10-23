using System.Buffers;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Configuration;
using HLCacher.Devices;
using HLCacher.Tls;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
using Microsoft.Extensions.Options;

namespace HLCacher.Proxy;

/// <summary>
/// Kestrel connection middleware for the proxy port. Kestrel parses CONNECT but gives the HTTP layer no way
/// to take over the raw connection, so this looks at the first bytes of each connection: a CONNECT request is
/// tunnelled here, anything else is handed on to the HTTP pipeline untouched.
/// HTTPS is tunnelled, not cached; it is logged by host and byte counts, plus whatever the plaintext start of the
/// TLS handshake shows (server name, version, cipher suite, and the certificate for TLS 1.2 and older).
/// </summary>
public sealed class ConnectTunnel
{
    private const int MaxHeaderBytes = 16 * 1024;
    private static readonly byte[] ConnectPrefix = "CONNECT "u8.ToArray();
    private static readonly byte[] HeaderTerminator = "\r\n\r\n"u8.ToArray();

    /// <summary>Validation value logged when the client refused HLCacher's certificate with an alert.</summary>
    public const string ClientRejected = "client_rejected";

    /// <summary>Validation value logged when the client hung up during HLCacher's handshake.</summary>
    public const string ClientDropped = "client_dropped";

    /// <summary>Validation value logged when the client finished the handshake, then closed without a request.</summary>
    public const string ClientClosed = "client_closed";

    /// <summary>Validation value logged when the client handshake failed for another reason.</summary>
    public const string ClientHandshakeFailed = "client_handshake_failed";

    private readonly RequestLogger _requestLog;
    private readonly TlsStore _tlsStore;
    private readonly CertificateProbe _probe;
    private readonly DeviceStore _devices;
    private readonly TlsInterceptor _interceptor;
    private readonly PinningDetector _pinning;
    private readonly Http2Pipeline _http2;
    private readonly IServiceProvider _services;
    private readonly HLCacherOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<ConnectTunnel> _logger;

    public ConnectTunnel(
        RequestLogger requestLog,
        TlsStore tlsStore,
        CertificateProbe probe,
        DeviceStore devices,
        TlsInterceptor interceptor,
        PinningDetector pinning,
        Http2Pipeline http2,
        IServiceProvider services,
        IOptions<HLCacherOptions> options,
        TimeProvider time,
        ILogger<ConnectTunnel> logger)
    {
        _requestLog = requestLog;
        _tlsStore = tlsStore;
        _probe = probe;
        _devices = devices;
        _interceptor = interceptor;
        _pinning = pinning;
        _http2 = http2;
        _services = services;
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
                await TunnelAsync(connection, header, next);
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

    private async Task TunnelAsync(ConnectionContext connection, string header, ConnectionDelegate next)
    {
        var started = Stopwatch.GetTimestamp();
        var output = connection.Transport.Output;
        var requestLine = header[..header.IndexOf('\r')];
        var clientIp = (connection.RemoteEndPoint as IPEndPoint)?.Address is { } a
            ? (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).ToString()
            : null;
        var device = _devices.Resolve(
            ProxyUser.FromConnectHeader(header), (connection.LocalEndPoint as IPEndPoint)?.Port ?? 0, clientIp);
        _devices.Touch(device);

        if (!TryParseTarget(requestLine, out var host, out var port))
        {
            await WriteStatusAsync(output, "400 Bad Request");
            return;
        }

        if (!_options.AllowLoopbackTargets && ProxyTargets.IsLoopback(host))
        {
            await WriteStatusAsync(output, "502 Bad Gateway");
            Log(clientIp, device, host, port, StatusCodes.Status502BadGateway, 0, 0, started);
            return;
        }

        if (!_options.AllowConnect || !_options.EffectiveConnectPorts.Contains(port))
        {
            await WriteStatusAsync(output, "403 Forbidden");
            Log(clientIp, device, host, port, StatusCodes.Status403Forbidden, 0, 0, started);
            return;
        }

        var upstream = await ConnectAsync(host, port);
        if (upstream is null)
        {
            await WriteStatusAsync(output, "502 Bad Gateway");
            Log(clientIp, device, host, port, StatusCodes.Status502BadGateway, 0, 0, started);
            return;
        }

        try
        {
            await WriteStatusAsync(output, "200 Connection Established");

            var clientHello = new TlsHandshakeObserver(fromServer: false);
            if (_interceptor.MayIntercept(device))
            {
                clientHello = await TlsInterceptor.PeekClientHelloAsync(connection.Transport.Input, connection.ConnectionClosed);
                var reason = _interceptor.ReasonToTunnel(host, clientHello.ClientHello, device);
                _logger.LogDebug("CONNECT {Host}:{Port} from {Device} (mode {Mode} from {ModeSource}): {Decision}",
                    host, port, device.Id, device.Mode, device.ModeSource, reason ?? "intercept");
                if (reason is null)
                {
                    var serverName = clientHello.ClientHello?.ServerName ?? host;
                    var intercepted = await TryInterceptAsync(
                        connection, next, upstream, host, port, serverName, _interceptor.ClientProtocols(clientHello.ClientHello),
                        device, clientIp, started);
                    if (intercepted)
                    {
                        return;
                    }

                    // The upstream check used up the connection; tunnel on a fresh one.
                    upstream.Dispose();
                    upstream = await ConnectAsync(host, port);
                    if (upstream is null)
                    {
                        return;
                    }
                }
            }
            else
            {
                _logger.LogDebug("CONNECT {Host}:{Port} from {Device} (mode {Mode} from {ModeSource}): tunnel, interception off",
                    host, port, device.Id, device.Mode, device.ModeSource);
            }

            await PumpTunnelAsync(connection, upstream, clientHello, clientIp, device, host, port, started);
        }
        finally
        {
            upstream?.Dispose();
        }
    }

    private async Task<TcpClient?> ConnectAsync(string host, int port)
    {
        var upstream = new TcpClient { NoDelay = true };
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await upstream.ConnectAsync(host, port, timeout.Token);
            return upstream;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            _logger.LogDebug("CONNECT to {Host}:{Port} failed: {Message}", host, port, ex.Message);
            upstream.Dispose();
            return null;
        }
    }

    private async Task PumpTunnelAsync(
        ConnectionContext connection,
        TcpClient upstream,
        TlsHandshakeObserver clientHello,
        string? clientIp,
        ResolvedDevice device,
        string host,
        int port,
        long started)
    {
        await using var network = upstream.GetStream();
        await using var clientStream = new DuplexPipeStream(connection.Transport);
        using var done = CancellationTokenSource.CreateLinkedTokenSource(connection.ConnectionClosed);
        var serverHello = new TlsHandshakeObserver(fromServer: true);
        var sent = PumpAsync(clientStream, network, done, clientHello);
        var received = PumpAsync(network, clientStream, done, serverHello);
        await Task.WhenAll(sent, received);

        var tls = await RecordTlsAsync(host, port, clientHello, serverHello);
        Log(clientIp, device, host, port, StatusCodes.Status200OK, await sent, await received, started, tls);
    }

    /// <summary>
    /// Upstream first: checks the real server's certificate over the already-open connection. Only if it is
    /// valid does HLCacher answer the client's ClientHello with its own certificate and hand the decrypted stream
    /// to the HTTP pipeline. Returns false (nothing sent to the client yet) when the connection should be
    /// tunnelled instead, so a bad upstream certificate is never hidden behind HLCacher's valid one.
    /// </summary>
    private async Task<bool> TryInterceptAsync(
        ConnectionContext connection,
        ConnectionDelegate next,
        TcpClient upstream,
        string host,
        int port,
        string serverName,
        List<SslApplicationProtocol> clientProtocols,
        ResolvedDevice device,
        string? clientIp,
        long started)
    {
        TlsSessionInfo session;
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(connection.ConnectionClosed))
        await using (var check = new SslStream(upstream.GetStream(), leaveInnerStreamOpen: false))
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            CertificateDetails? certificate;
            try
            {
                (session, certificate) = await CertificateProbe.HandshakeAsync(
                    check, serverName, [SslApplicationProtocol.Http11], timeout.Token);
            }
            catch (OperationCanceledException) when (!connection.ConnectionClosed.IsCancellationRequested)
            {
                (session, certificate) = (new TlsSessionInfo(serverName, null, null, null, null, CertificateProbe.HandshakeFailed, null), null);
            }

            await RecordSafelyAsync(TlsStore.HostKey(host, port), session, certificate, TlsSources.Intercept);
        }

        if (session.Validation != CertificateValidation.Ok)
        {
            _logger.LogInformation(
                "Not intercepting {Host}:{Port}: upstream certificate check gave {Validation}; tunnelling instead",
                host, port, session.Validation);
            return false;
        }

        var ca = _services.GetRequiredService<CertificateAuthority>();
        var original = connection.Transport;
        await using var ssl = new SslStream(new DuplexPipeStream(original), leaveInnerStreamOpen: true);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(connection.ConnectionClosed);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            await ssl.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = ca.GetLeaf(serverName),
                    ApplicationProtocols = clientProtocols,
                },
                timeout.Token);
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or OperationCanceledException)
        {
            // Most often the client doesn't trust the HLCacher CA, or pins the real certificate.
            // A cancel is either our timeout (a stuck client: not learned) or the client hanging up mid-handshake.
            var outcome = ex is OperationCanceledException
                ? connection.ConnectionClosed.IsCancellationRequested ? HandshakeOutcome.Dropped : HandshakeOutcome.Failed
                : PinningDetector.Classify(ex);
            _logger.LogInformation("Client {Device} failed the intercepted handshake for {Host} ({Outcome}): {Message}",
                device.Id, host, outcome, ex.InnerException?.InnerException?.Message ?? ex.InnerException?.Message ?? ex.Message);
            var validation = outcome switch
            {
                HandshakeOutcome.Rejected => ClientRejected,
                HandshakeOutcome.Dropped => ClientDropped,
                _ => ClientHandshakeFailed,
            };
            Log(clientIp, device, host, port, StatusCodes.Status502BadGateway, 0, 0, started,
                session with { Validation = validation }, CacheResults.Intercept);
            await _pinning.ReportAsync(device, host, outcome);
            return true;
        }

        var handshakeDone = Stopwatch.GetTimestamp();
        var intercepted = new InterceptedTls(host, port, device, session);
        connection.Features.Set(intercepted);
        var tlsFeature = new InterceptedTlsFeature(ssl.NegotiatedApplicationProtocol);
        connection.Features.Set<ITlsConnectionFeature>(tlsFeature);
        connection.Features.Set<ITlsApplicationProtocolFeature>(tlsFeature);

        // Kestrel writes into a pipe that is copied to the SslStream, so a write still in flight when the HTTP
        // pipeline returns (HTTP/2 sends GOAWAY as it shuts down) finishes before the SslStream is disposed.
        var output = new Pipe();
        using var stopCopy = new CancellationTokenSource();
        var copy = CopyToSslAsync(output.Reader, ssl, stopCopy.Token);
        connection.Transport = new DuplexPipe(PipeReader.Create(ssl), output.Writer);
        TimeSpan open;
        try
        {
            var pipeline = ssl.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2 && _http2.Next is { } h2 ? h2 : next;
            await pipeline(connection);
        }
        finally
        {
            open = Stopwatch.GetElapsedTime(handshakeDone);
            connection.Transport = original;

            // Kestrel doesn't complete the output when it is done with a connection, so give a last write a moment
            // to go out. Anything later is dropped by the completed pipe, not thrown.
            stopCopy.CancelAfter(TimeSpan.FromMilliseconds(250));
            await copy;
        }

        // Clients that check pins after the handshake (OkHttp, .NET, many mobile apps) finish it and then hang up
        // straight away. A connection left idle and closed later is just an unused preconnect.
        if (intercepted.Requests > 0)
        {
            await _pinning.ReportAsync(device, host, HandshakeOutcome.Success);
        }
        else if (open < TimeSpan.FromSeconds(_options.Tls.Detection.SilentCloseSeconds))
        {
            Log(clientIp, device, host, port, StatusCodes.Status502BadGateway, 0, 0, started,
                session with { Validation = ClientClosed }, CacheResults.Intercept);
            await _pinning.ReportAsync(device, host, HandshakeOutcome.SilentClose);
        }

        return true;
    }

    private static async Task CopyToSslAsync(PipeReader from, SslStream to, CancellationToken ct)
    {
        try
        {
            await from.CopyToAsync(to, ct);
        }
        catch (Exception ex) when (IsDisconnect(ex))
        {
        }
        finally
        {
            await from.CompleteAsync();
        }
    }

    private async Task RecordSafelyAsync(string hostKey, TlsSessionInfo session, CertificateDetails? certificate, string source)
    {
        try
        {
            await _tlsStore.RecordAsync(hostKey, session, certificate, source);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Couldn't record TLS details for {Host}", hostKey);
        }
    }

    /// <summary>
    /// Turns what the observers saw into the log's TLS fields, stores the host's TLS state, and asks for a
    /// certificate probe when the tunnel couldn't see the certificate. Never throws: logging must not fail a tunnel.
    /// </summary>
    private async Task<TlsSessionInfo?> RecordTlsAsync(string host, int port, TlsHandshakeObserver client, TlsHandshakeObserver server)
    {
        if (client.IsTls != true)
        {
            return null;
        }

        var serverName = client.ClientHello?.ServerName;
        var session = new TlsSessionInfo(
            serverName,
            server.ServerHello?.Version,
            server.ServerHello?.CipherSuite,
            server.ServerHello?.Alpn,
            null,
            null,
            null);

        try
        {
            var key = TlsStore.HostKey(host, port);
            if (server.Certificates.Count > 0)
            {
                var chain = server.Certificates.Select(X509CertificateLoader.LoadCertificate).ToList();
                try
                {
                    var details = CertificateDetails.From(chain[0], chain);
                    session = session with
                    {
                        CertificateFingerprint = details.Fingerprint,
                        Validation = CertificateValidation.Validate(serverName ?? host, chain, _time.GetUtcNow()),
                    };
                    await _tlsStore.RecordAsync(key, session, details, TlsSources.Tunnel);
                }
                finally
                {
                    chain.ForEach(c => c.Dispose());
                }
            }
            else if (server.ServerHello is not null)
            {
                await _tlsStore.RecordAsync(key, session, null, TlsSources.Tunnel);
                await _probe.RequestAsync(host, port, serverName);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Couldn't record TLS details for {Host}:{Port}", host, port);
        }

        return session;
    }

    private static async Task<long> PumpAsync(Stream from, Stream to, CancellationTokenSource done, TlsHandshakeObserver observer)
    {
        long total = 0;
        var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            int read;
            while ((read = await from.ReadAsync(buffer, done.Token)) > 0)
            {
                if (!observer.Done)
                {
                    observer.Feed(buffer.AsSpan(0, read));
                }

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

    private void Log(
        string? clientIp,
        ResolvedDevice device,
        string host,
        int port,
        int status,
        long sent,
        long received,
        long started,
        TlsSessionInfo? tls = null,
        string result = CacheResults.Tunnel)
    {
        var target = port == 443 ? host : $"{host}:{port}";
        _requestLog.Log(new RequestLogEntry(
            _time.GetUtcNow(),
            result == CacheResults.Intercept ? Sources.Intercept : Sources.Tunnel,
            clientIp,
            "CONNECT",
            host,
            $"https://{target}/",
            status,
            result,
            CategoryFor(host),
            0,
            sent + received,
            (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            null,
            tls,
            device.Id));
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
