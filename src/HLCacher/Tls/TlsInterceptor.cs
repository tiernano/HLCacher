using System.Buffers;
using System.IO.Pipelines;
using System.Net;
using HLCacher.Configuration;
using HLCacher.Devices;
using Microsoft.Extensions.Options;

namespace HLCacher.Tls;

/// <summary>
/// Set on a proxy connection whose TLS HLCacher terminated. The HTTP requests that arrive on it are origin-form
/// (<c>GET /path</c>) and are for https://Host:Port.
/// </summary>
public sealed record InterceptedTls(string Host, int Port, ResolvedDevice Device, TlsSessionInfo Upstream)
{
    private int _requests;

    public Uri BaseUri => new(Port == 443 ? $"https://{Host}" : $"https://{Host}:{Port}");

    /// <summary>Requests seen on the connection so far; none at all after the handshake may mean pinning.</summary>
    public int Requests => Volatile.Read(ref _requests);

    public void CountRequest() => Interlocked.Increment(ref _requests);
}

/// <summary>An IDuplexPipe over two given ends, for handing a decrypted stream to Kestrel.</summary>
public sealed class DuplexPipe(PipeReader input, PipeWriter output) : IDuplexPipe
{
    public PipeReader Input { get; } = input;

    public PipeWriter Output { get; } = output;
}

/// <summary>Decides, per CONNECT, whether HLCacher decrypts the connection or tunnels it.</summary>
public sealed class TlsInterceptor
{
    private static readonly TimeSpan PeekTimeout = TimeSpan.FromSeconds(5);
    private const int MaxPeekBytes = 16 * 1024;

    private readonly DeviceStore _devices;
    private readonly TlsOptions _options;

    public TlsInterceptor(DeviceStore devices, IOptions<HLCacherOptions> options)
    {
        _devices = devices;
        _options = options.Value.Tls;
    }

    /// <summary>Whether this device's connections can be intercepted at all (so the ClientHello is worth reading).</summary>
    public bool MayIntercept(ResolvedDevice device) => _options.Enabled && device.Mode != TlsMode.Off;

    /// <summary>
    /// Null if the connection should be intercepted, otherwise why it is tunnelled instead. host is the CONNECT
    /// target; hello is the parsed ClientHello (null if the client didn't send TLS).
    /// </summary>
    public string? ReasonToTunnel(string host, ClientHelloInfo? hello, ResolvedDevice device)
    {
        if (!MayIntercept(device))
        {
            return "mode off";
        }

        if (hello is null)
        {
            return "not TLS";
        }

        if (hello.EncryptedClientHello)
        {
            return "encrypted client hello";
        }

        if (hello.Alpn.Count > 0 && !hello.Alpn.Contains("http/1.1"))
        {
            return "client doesn't offer HTTP/1.1";
        }

        // Don't guess which name to impersonate if the client asked for one host and named another.
        if (hello.ServerName is { } sni && !IPAddress.TryParse(host.Trim('[', ']'), out _) &&
            !sni.Equals(host, StringComparison.OrdinalIgnoreCase))
        {
            return "server name differs from CONNECT host";
        }

        if (_devices.CaStateOf(device.Id) == CaStates.Untrusted)
        {
            return "device doesn't trust the HLCacher CA";
        }

        if (_devices.IsPassthrough(host))
        {
            return "passthrough list";
        }

        if (device.Mode == TlsMode.Allowlist && !_devices.IsAllowlisted(host))
        {
            return "not on the interception allowlist";
        }

        return null;
    }

    /// <summary>
    /// Reads the client's ClientHello without consuming it, so whatever happens next (tunnel or TLS handshake)
    /// still sees every byte. Gives up after a few seconds: some protocols wait for the server to speak first.
    /// </summary>
    public static async Task<TlsHandshakeObserver> PeekClientHelloAsync(PipeReader input, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(PeekTimeout);
        while (true)
        {
            ReadResult result;
            try
            {
                result = await input.ReadAsync(timeout.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return new TlsHandshakeObserver(fromServer: false);
            }

            var buffer = result.Buffer;
            var observer = new TlsHandshakeObserver(fromServer: false);
            observer.Feed(buffer.Length > MaxPeekBytes ? buffer.Slice(0, MaxPeekBytes).ToArray() : buffer.ToArray());

            if (observer.Done || result.IsCompleted || buffer.Length >= MaxPeekBytes)
            {
                // Nothing consumed and nothing marked examined: the next reader gets all of it straight away.
                input.AdvanceTo(buffer.Start);
                return observer;
            }

            // Need more: leave it unconsumed but examined, so the next ReadAsync waits for new bytes.
            input.AdvanceTo(buffer.Start, buffer.End);
        }
    }
}
