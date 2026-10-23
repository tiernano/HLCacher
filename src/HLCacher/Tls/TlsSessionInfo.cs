namespace HLCacher.Tls;

/// <summary>
/// What HLCacher saw of one TLS connection to an upstream. Any field can be missing: a tunnel shows the
/// certificate only for TLS 1.2 and older, and ALPN only when it isn't encrypted.
/// </summary>
public sealed record TlsSessionInfo(
    string? ServerName,
    string? Version,
    string? CipherSuite,
    string? Alpn,
    string? CertificateFingerprint,
    string? Validation,
    long? HandshakeMs);

/// <summary>Where a host's TLS details came from.</summary>
public static class TlsSources
{
    public const string Tunnel = "tunnel";
    public const string Probe = "probe";
    public const string Intercept = "intercept";
}

/// <summary>The latest known TLS state of one upstream host, with its certificate if one was seen.</summary>
public sealed record TlsHostState(
    string Host,
    string? Validation,
    string? Version,
    string? CipherSuite,
    string Source,
    DateTimeOffset CheckedAt,
    CertificateDetails? Certificate);
