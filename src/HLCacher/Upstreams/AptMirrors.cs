using HLCacher.Caching;
using HLCacher.Configuration;

namespace HLCacher.Upstreams;

/// <summary>
/// Apt archives are mirrored file for file, so a package (or by-hash index) from one mirror is byte-for-byte the same
/// file on every other. Requests to any known mirror of an archive share one cache entry per file, and can be sent to
/// a preferred mirror instead of the one the client named.
/// </summary>
public static class AptMirrors
{
    // Archive names as they appear as the first path segment on the official mirrors.
    private static readonly string[] OfficialArchives = ["ubuntu", "ubuntu-ports", "debian", "debian-security"];

    /// <summary>
    /// Where to fetch target from, and a cache key shared by every mirror's copy (null: key it by the upstream URL).
    /// Target itself unless it's an apt request to a known mirror.
    /// </summary>
    public static (Uri Upstream, string? SharedKey) Map(Uri target, CacheRule rule, AptOptions options)
    {
        if (rule.Category != TrafficCategory.Apt || Locate(target, options) is not var (archive, rest))
        {
            return (target, null);
        }

        // Security mirrors get fixes first; regional mirrors catch up later, so those requests stay where they were sent.
        var upstream = !IsSecurityHost(target.Host) &&
            options.Upstreams.TryGetValue(archive, out var preferred) &&
            Uri.TryCreate(preferred.TrimEnd('/') + rest, UriKind.Absolute, out var rewritten)
                ? rewritten
                : target;

        // Pool files and by-hash indexes are immutable, so every mirror's copy is the same. Other indexes (InRelease,
        // Packages) change and mirrors sync at different times: they're only shared when fetched from one mirror.
        return (upstream, rule.Mode == CacheMode.Immutable ? $"apt {archive}{rest}" : null);
    }

    /// <summary>The archive a URL belongs to and the path within it (e.g. "/pool/main/c/curl/curl_8.5_amd64.deb").</summary>
    public static (string Archive, string Path)? Locate(Uri uri, AptOptions options)
    {
        var path = uri.AbsolutePath;

        // Proxmox has one official host, with every repository (pve, pbs, ceph-*) under /debian. That isn't Debian's
        // archive, so it's its own: mirrors such as http://mirror.example/proxmox/debian share its cache entries.
        if (uri.Host.Equals("download.proxmox.com", StringComparison.OrdinalIgnoreCase) &&
            path.StartsWith("/debian/", StringComparison.Ordinal))
        {
            return ("proxmox", path["/debian".Length..] + uri.Query);
        }

        if (IsOfficialHost(uri.Host))
        {
            var slash = path.IndexOf('/', 1);
            var first = slash > 0 ? path[1..slash] : null;
            if (first is not null && OfficialArchives.Contains(first, StringComparer.Ordinal))
            {
                return (first, path[slash..] + uri.Query);
            }
        }

        // Configured mirrors, including the preferred ones, as base URLs ("http://mirror.example/pub/ubuntu").
        var configured = options.Mirrors.SelectMany(m => m.Value.Select(url => (Archive: m.Key, Url: url)))
            .Concat(options.Upstreams.Select(u => (Archive: u.Key, Url: u.Value)));
        foreach (var (archive, url) in configured)
        {
            if (Uri.TryCreate(url.TrimEnd('/'), UriKind.Absolute, out var mirror) &&
                mirror.Host.Equals(uri.Host, StringComparison.OrdinalIgnoreCase) &&
                path.StartsWith(mirror.AbsolutePath.TrimEnd('/') + "/", StringComparison.Ordinal))
            {
                return (archive, path[mirror.AbsolutePath.TrimEnd('/').Length..] + uri.Query);
            }
        }

        return null;
    }

    private static bool IsOfficialHost(string host)
    {
        host = host.ToLowerInvariant();
        return host is "archive.ubuntu.com" or "security.ubuntu.com" or "ports.ubuntu.com" or
                "deb.debian.org" or "ftp.debian.org" or "security.debian.org" ||
            host.EndsWith(".archive.ubuntu.com", StringComparison.Ordinal) ||
            host.EndsWith(".ports.ubuntu.com", StringComparison.Ordinal) ||
            (host.StartsWith("ftp.", StringComparison.Ordinal) && host.EndsWith(".debian.org", StringComparison.Ordinal));
    }

    private static bool IsSecurityHost(string host) =>
        host.Equals("security.ubuntu.com", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("security.debian.org", StringComparison.OrdinalIgnoreCase);
}
