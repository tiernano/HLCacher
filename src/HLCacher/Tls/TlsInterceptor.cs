using System.Buffers;
using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using HLCacher.Configuration;
using HLCacher.Devices;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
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

/// <summary>
/// Tells Kestrel the connection is TLS and which protocol ALPN picked, so it speaks HTTP/2 when the client chose h2
/// (the same features Kestrel's own HTTPS middleware sets).
/// </summary>
public sealed class InterceptedTlsFeature(SslApplicationProtocol protocol) : ITlsConnectionFeature, ITlsApplicationProtocolFeature
{
    public X509Certificate2? ClientCertificate { get; set; }

    public ReadOnlyMemory<byte> ApplicationProtocol { get; } = protocol.Protocol;

    public Task<X509Certificate2?> GetClientCertificateAsync(CancellationToken cancellationToken) =>
        Task.FromResult<X509Certificate2?>(null);
}

/// <summary>Kestrel's HTTP/2 connection pipeline, captured from the internal HTTP/2 endpoint (see Program.cs).</summary>
public sealed class Http2Pipeline
{
    public ConnectionDelegate? Next { get; set; }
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
    private static readonly TimeSpan PeekPollInterval = TimeSpan.FromMilliseconds(10);
    private const int MaxPeekBytes = 16 * 1024;

    private readonly DeviceStore _devices;
    private readonly Http2Pipeline _http2;
    private readonly TlsOptions _options;

    public TlsInterceptor(DeviceStore devices, IOptions<HLCacherOptions> options, Http2Pipeline? http2 = null)
    {
        _devices = devices;
        _http2 = http2 ?? new Http2Pipeline();
        _options = options.Value.Tls;
    }

    /// <summary>Whether this device's connections can be intercepted at all (so the ClientHello is worth reading).</summary>
    public bool MayIntercept(ResolvedDevice device) => _options.Enabled && device.Mode != TlsMode.Off;

    /// <summary>The protocols to offer the client in HLCacher's handshake: h2 too if the client asked for it.</summary>
    public List<SslApplicationProtocol> ClientProtocols(ClientHelloInfo? hello) =>
        _options.Http2 && _http2.Next is not null && hello?.Alpn.Contains("h2") == true
            ? [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11]
            : [SslApplicationProtocol.Http11];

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

        // A client offering only h2 is almost always gRPC, which needs end-to-end HTTP/2 with trailers.
        if (hello.Alpn.Count > 0 && !hello.Alpn.Contains("http/1.1"))
        {
            return hello.Alpn.Contains("h2") ? "client offers only HTTP/2 (gRPC)" : "client doesn't offer HTTP/1.1";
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
        try
        {
            while (true)
            {
                var result = await input.ReadAsync(timeout.Token);
                var buffer = result.Buffer;
                var observer = new TlsHandshakeObserver(fromServer: false);
                observer.Feed(buffer.Length > MaxPeekBytes ? buffer.Slice(0, MaxPeekBytes).ToArray() : buffer.ToArray());

                // Nothing consumed and nothing marked examined, so the next reader gets all of it straight away. Marking
                // it examined to wait for more would leave a partial hello invisible to the next reader after a timeout.
                input.AdvanceTo(buffer.Start);
                if (observer.Done || result.IsCompleted || buffer.Length >= MaxPeekBytes)
                {
                    return observer;
                }

                // ponytail: polls for the rest of a split hello; it normally arrives within a round trip.
                await Task.Delay(PeekPollInterval, timeout.Token);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new TlsHandshakeObserver(fromServer: false);
        }
    }
}
