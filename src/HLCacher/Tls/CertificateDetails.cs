using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HLCacher.Tls;

/// <summary>One certificate in a chain, as shown in the dashboard.</summary>
public sealed record ChainElement(string Subject, string Issuer, string Fingerprint, DateTimeOffset NotAfter);

/// <summary>The parts of a server certificate HLCacher records. Fingerprint is the SHA-256 of the leaf, hex.</summary>
public sealed record CertificateDetails(
    string Fingerprint,
    string Subject,
    string Issuer,
    IReadOnlyList<string> SubjectAlternativeNames,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    string KeyType,
    string SignatureAlgorithm,
    IReadOnlyList<ChainElement> Chain)
{
    /// <summary>Describes a leaf certificate; chain is the rest of the chain (intermediates, root), leaf excluded.</summary>
    public static CertificateDetails From(X509Certificate2 leaf, IEnumerable<X509Certificate2> chain) => new(
        FingerprintOf(leaf),
        leaf.Subject,
        leaf.Issuer,
        SanList(leaf),
        leaf.NotBefore.ToUniversalTime(),
        leaf.NotAfter.ToUniversalTime(),
        KeyTypeOf(leaf),
        leaf.SignatureAlgorithm.FriendlyName ?? leaf.SignatureAlgorithm.Value ?? "unknown",
        chain.Where(c => !c.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
            .Select(c => new ChainElement(c.Subject, c.Issuer, FingerprintOf(c), c.NotAfter.ToUniversalTime()))
            .ToList());

    public static string FingerprintOf(X509Certificate2 certificate) =>
        Convert.ToHexStringLower(SHA256.HashData(certificate.RawDataMemory.Span));

    private static List<string> SanList(X509Certificate2 certificate)
    {
        var names = new List<string>();
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509SubjectAlternativeNameExtension san)
            {
                names.AddRange(san.EnumerateDnsNames());
                names.AddRange(san.EnumerateIPAddresses().Select(ip => ip.ToString()));
            }
        }

        return names;
    }

    private static string KeyTypeOf(X509Certificate2 certificate)
    {
        using (var ecdsa = certificate.GetECDsaPublicKey())
        {
            if (ecdsa is not null)
            {
                return $"ECDSA P-{ecdsa.KeySize}";
            }
        }

        using (var rsa = certificate.GetRSAPublicKey())
        {
            if (rsa is not null)
            {
                return $"RSA {rsa.KeySize}";
            }
        }

        return certificate.PublicKey.Oid.FriendlyName ?? certificate.PublicKey.Oid.Value ?? "unknown";
    }
}

/// <summary>Turns a certificate check into the short result strings stored in the log.</summary>
public static class CertificateValidation
{
    public const string Ok = "ok";
    public const string NameMismatch = "name_mismatch";
    public const string Expired = "expired";
    public const string UntrustedRoot = "untrusted_root";
    public const string IncompleteChain = "incomplete_chain";
    public const string Revoked = "revoked";
    public const string NoCertificate = "no_certificate";

    /// <summary>
    /// Validates a chain sent by a server (leaf first) against the system trust store, for a server name.
    /// Used for certificates read off a TLS 1.2 tunnel; nothing is downloaded and revocation isn't checked.
    /// </summary>
    public static string Validate(string host, IReadOnlyList<X509Certificate2> serverChain, DateTimeOffset now)
    {
        if (serverChain.Count == 0)
        {
            return NoCertificate;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.ExtraStore.AddRange(serverChain.Skip(1).ToArray());
        chain.Build(serverChain[0]);
        return Describe(serverChain[0].MatchesHostname(host), chain.ChainStatus.Aggregate(
            X509ChainStatusFlags.NoError, (flags, status) => flags | status.Status));
    }

    /// <summary>Result for a handshake that .NET already validated (the probe, and later interception).</summary>
    public static string Describe(SslPolicyErrors errors, X509Chain? chain)
    {
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            return NoCertificate;
        }

        var flags = errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors) && chain is not null
            ? chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (f, s) => f | s.Status)
            : X509ChainStatusFlags.NoError;
        var result = Describe(!errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch), flags);
        return result == Ok && errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors) ? "chain_error" : result;
    }

    /// <summary>The single most useful problem to show, most specific first.</summary>
    public static string Describe(bool nameMatches, X509ChainStatusFlags flags)
    {
        // Revocation status is never checked, so "unknown" isn't a problem.
        flags &= ~(X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation);

        if (flags.HasFlag(X509ChainStatusFlags.Revoked))
        {
            return Revoked;
        }

        if (flags.HasFlag(X509ChainStatusFlags.NotTimeValid))
        {
            return Expired;
        }

        if (!nameMatches)
        {
            return NameMismatch;
        }

        if (flags.HasFlag(X509ChainStatusFlags.PartialChain))
        {
            return IncompleteChain;
        }

        if (flags.HasFlag(X509ChainStatusFlags.UntrustedRoot))
        {
            return UntrustedRoot;
        }

        return flags == X509ChainStatusFlags.NoError ? Ok : flags.ToString().Split(',')[0].Trim().ToLowerInvariant();
    }
}
