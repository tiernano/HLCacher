using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using HLCacher.Configuration;
using Microsoft.Extensions.Options;

namespace HLCacher.Tls;

/// <summary>
/// With TLS 1.3 a tunnel never shows the server's certificate (it is encrypted), so for tunnelled hosts with no
/// recent certificate on record this makes one TLS handshake of its own in the background, records the chain
/// and the validation result, and closes. It sends no application data and never sits on a client's path.
/// </summary>
public sealed class CertificateProbe : BackgroundService
{
    public const string HandshakeFailed = "handshake_failed";

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private readonly Channel<(string Host, int Port, string ServerName)> _queue =
        Channel.CreateBounded<(string, int, string)>(new BoundedChannelOptions(1000)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = true,
        });

    private readonly HashSet<string> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly TlsStore _store;
    private readonly TlsOptions _options;
    private readonly ILogger<CertificateProbe> _logger;

    public CertificateProbe(TlsStore store, IOptions<HLCacherOptions> options, ILogger<CertificateProbe> logger)
    {
        _store = store;
        _options = options.Value.Tls;
        _logger = logger;
    }

    /// <summary>Queues a probe if probing is on and the host has no certificate newer than the probe interval.</summary>
    public async Task RequestAsync(string host, int port, string? serverName)
    {
        if (!_options.ProbeCertificates)
        {
            return;
        }

        var key = TlsStore.HostKey(host, port);
        if (!await _store.NeedsCheckAsync(key, TimeSpan.FromHours(_options.ProbeIntervalHours)))
        {
            return;
        }

        lock (_pending)
        {
            if (!_pending.Add(key))
            {
                return;
            }
        }

        if (!_queue.Writer.TryWrite((host, port, serverName ?? host)))
        {
            lock (_pending)
            {
                _pending.Remove(key);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var (host, port, serverName) in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            var key = TlsStore.HostKey(host, port);
            try
            {
                var (session, certificate) = await ProbeAsync(host, port, serverName, stoppingToken);
                await _store.RecordAsync(key, session, certificate, TlsSources.Probe, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Certificate probe of {Host} failed", key);
            }
            finally
            {
                lock (_pending)
                {
                    _pending.Remove(key);
                }
            }
        }
    }

    /// <summary>
    /// Connects to host:port, does a TLS handshake for serverName and returns what it saw. A failed handshake
    /// is a result too (validation "handshake_failed"), so the host isn't probed again until the interval passes.
    /// </summary>
    public static async Task<(TlsSessionInfo Session, CertificateDetails? Certificate)> ProbeAsync(
        string host, int port, string serverName, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(Timeout);
        try
        {
            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(host, port, timeout.Token);
            await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            return await HandshakeAsync(ssl, serverName, [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11], timeout.Token);
        }
        catch (Exception ex) when (ex is SocketException || ex is OperationCanceledException && !ct.IsCancellationRequested)
        {
            // Refused, unreachable or too slow.
            return (Failed(serverName), null);
        }
    }

    private static TlsSessionInfo Failed(string serverName) => new(serverName, null, null, null, null, HandshakeFailed, null);

    /// <summary>
    /// Does the client side of a TLS handshake on ssl and describes it. The certificate is accepted whatever it
    /// is (the caller decides what to do with the validation result), so nothing should be sent on ssl unless
    /// the result says "ok".
    /// </summary>
    public static async Task<(TlsSessionInfo Session, CertificateDetails? Certificate)> HandshakeAsync(
        SslStream ssl, string serverName, List<SslApplicationProtocol> alpn, CancellationToken ct)
    {
        X509Certificate2? leaf = null;
        List<X509Certificate2> chain = [];
        var validation = CertificateValidation.NoCertificate;
        var started = Stopwatch.GetTimestamp();
        try
        {
            await ssl.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = serverName,
                    ApplicationProtocols = alpn,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    RemoteCertificateValidationCallback = (_, certificate, x509Chain, errors) =>
                    {
                        if (certificate is not null)
                        {
                            leaf = new X509Certificate2(certificate);
                            chain = x509Chain?.ChainElements.Select(e => new X509Certificate2(e.Certificate)).ToList() ?? [];
                        }

                        validation = CertificateValidation.Describe(errors, x509Chain);
                        return true;
                    },
                },
                ct);
        }
        catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException)
        {
            return (Failed(serverName), null);
        }

        var handshakeMs = (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;
        var details = leaf is null ? null : CertificateDetails.From(leaf, chain);
        var session = new TlsSessionInfo(
            serverName,
            TlsHandshakeObserver.VersionName(ProtocolNumber(ssl.SslProtocol)),
            ssl.NegotiatedCipherSuite.ToString(),
            ssl.NegotiatedApplicationProtocol == default ? null : ssl.NegotiatedApplicationProtocol.ToString(),
            details?.Fingerprint,
            validation,
            handshakeMs);
        return (session, details);
    }

#pragma warning disable SYSLIB0039 // Older protocol values are only named here, never enabled.
    internal static int ProtocolNumber(System.Security.Authentication.SslProtocols protocol) => protocol switch
    {
        System.Security.Authentication.SslProtocols.Tls13 => 0x0304,
        System.Security.Authentication.SslProtocols.Tls12 => 0x0303,
        System.Security.Authentication.SslProtocols.Tls11 => 0x0302,
        System.Security.Authentication.SslProtocols.Tls => 0x0301,
        _ => 0,
    };
#pragma warning restore SYSLIB0039
}
