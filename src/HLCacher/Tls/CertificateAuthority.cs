using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HLCacher.Configuration;
using Microsoft.Extensions.Options;

namespace HLCacher.Tls;

/// <summary>
/// The HLCacher CA that intercepted connections are signed with. Created on first start with interception on,
/// kept in DataPath/ca (key readable by the owner only), and never served except as the public certificate.
/// Leaf certificates are minted per host on demand and cached in memory.
/// </summary>
public sealed class CertificateAuthority : IDisposable
{
    private static readonly TimeSpan LeafValidity = TimeSpan.FromDays(30);
    private static readonly TimeSpan Backdate = TimeSpan.FromHours(1);

    private readonly string _folder;
    private readonly int _cacheSize;
    private readonly TimeProvider _time;
    private readonly ILogger<CertificateAuthority> _logger;
    private readonly ConcurrentDictionary<string, Lazy<Leaf>> _leaves = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();
    private X509Certificate2? _ca;

    public CertificateAuthority(IOptions<HLCacherOptions> options, TimeProvider time, ILogger<CertificateAuthority> logger)
    {
        _folder = Path.Combine(options.Value.DataPath, "ca");
        _cacheSize = Math.Max(options.Value.Tls.LeafCacheSize, 10);
        _time = time;
        _logger = logger;
    }

    public string CertificatePath => Path.Combine(_folder, "ca.crt");

    private string KeyPath => Path.Combine(_folder, "ca.key");

    /// <summary>The CA certificate (public part only), creating the CA on first use.</summary>
    public X509Certificate2 Certificate
    {
        get
        {
            lock (_gate)
            {
                return _ca ??= LoadOrCreate();
            }
        }
    }

    /// <summary>The CA certificate in PEM form, for clients to install.</summary>
    public string CertificatePem => Certificate.ExportCertificatePem() + "\n";

    /// <summary>A certificate context for host (DNS name or IP), signed by the CA, with the CA as its chain.</summary>
    public SslStreamCertificateContext GetLeaf(string host)
    {
        if (_leaves.Count >= _cacheSize && !_leaves.ContainsKey(host))
        {
            // Cheap bound instead of a real LRU: minting is fast and the working set is small.
            _leaves.Clear();
        }

        // GetOrAdd plus Lazy: a browser's parallel first connections to a host share one mint.
        var lazy = _leaves.GetOrAdd(host, _ => new Lazy<Leaf>(() => Mint(host)));
        if (lazy.Value.NotAfter - _time.GetUtcNow() <= TimeSpan.FromDays(1))
        {
            var fresh = new Lazy<Leaf>(() => Mint(host));
            lazy = _leaves.TryUpdate(host, fresh, lazy) ? fresh : _leaves.GetOrAdd(host, fresh);
        }

        return lazy.Value.Context;
    }

    /// <summary>Replaces the CA with a new one. Every client has to install the new certificate.</summary>
    public void Regenerate()
    {
        lock (_gate)
        {
            _ca?.Dispose();
            _ca = Create();
            _leaves.Clear();
        }
    }

    public void Dispose() => _ca?.Dispose();

    private X509Certificate2 LoadOrCreate()
    {
        if (File.Exists(CertificatePath) && File.Exists(KeyPath))
        {
            var certificate = X509Certificate2.CreateFromPemFile(CertificatePath, KeyPath);
            _logger.LogInformation("Loaded HLCacher CA {Subject}, expires {NotAfter:u}", certificate.Subject, certificate.NotAfter);
            return certificate;
        }

        return Create();
    }

    private X509Certificate2 Create()
    {
        Directory.CreateDirectory(_folder);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = $"CN=HLCacher CA ({Environment.MachineName}), O=HLCacher";
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var now = _time.GetUtcNow();
        var certificate = request.CreateSelfSigned(now - Backdate, now.AddYears(10));

        // Key first, owner-only, so it never exists on disk with wider permissions.
        WriteOwnerOnly(KeyPath, key.ExportPkcs8PrivateKeyPem() + "\n");
        File.WriteAllText(CertificatePath, certificate.ExportCertificatePem() + "\n");
        _logger.LogWarning(
            "Created a new HLCacher CA in {Folder}. Clients must trust {Certificate} for intercepted HTTPS to work",
            _folder, CertificatePath);
        return certificate;
    }

    private Leaf Mint(string host)
    {
        var ca = Certificate;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={(host.Length <= 64 ? host : host[..64])}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(host.Trim('[', ']'), out var address))
        {
            san.AddIpAddress(address);
        }
        else
        {
            san.AddDnsName(host);
        }

        request.CertificateExtensions.Add(san.Build(critical: false));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var now = _time.GetUtcNow();
        var notAfter = now + LeafValidity < ca.NotAfter ? now + LeafValidity : new DateTimeOffset(ca.NotAfter);
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7f; // positive

        using var issuer = CaWithKey(ca);
        using var signed = request.Create(issuer, now - Backdate, notAfter, serial);
        using var withKey = signed.CopyWithPrivateKey(key);

        // Round-trip through PKCS#12 so SslStream can use the key on every platform.
        var leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
        var context = SslStreamCertificateContext.Create(leaf, [new X509Certificate2(ca)], offline: true);
        return new Leaf(context, notAfter);
    }

    private X509Certificate2 CaWithKey(X509Certificate2 ca)
    {
        if (ca.HasPrivateKey)
        {
            return new X509Certificate2(ca);
        }

        return X509Certificate2.CreateFromPemFile(CertificatePath, KeyPath);
    }

    private static void WriteOwnerOnly(string path, string content)
    {
        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(path, content);
            return;
        }

        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        });
        using var writer = new StreamWriter(stream);
        writer.Write(content);
    }

    private sealed record Leaf(SslStreamCertificateContext Context, DateTimeOffset NotAfter);
}
