using System.Text.RegularExpressions;

namespace HLCacher.Caching;

public enum TrafficCategory
{
    Generic,
    Apt,
    WindowsUpdate,
    Docker,
    GitHub,
}

public enum CacheMode
{
    /// <summary>Never store.</summary>
    Bypass,

    /// <summary>Content never changes for this URL; ignore upstream cache headers.</summary>
    Immutable,

    /// <summary>Store, but revalidate with the upstream once the TTL passes.</summary>
    Revalidate,

    /// <summary>Follow standard HTTP caching headers.</summary>
    Standard,
}

public sealed record CacheRule(TrafficCategory Category, CacheMode Mode, TimeSpan Ttl)
{
    public static CacheRule Standard(TrafficCategory category) => new(category, CacheMode.Standard, TimeSpan.Zero);
}

/// <summary>
/// Decides how a URL is cached. Specific rules for package mirrors override upstream cache headers,
/// because those mirrors often send headers that are too conservative to be useful.
/// </summary>
public static partial class CachePolicy
{
    public static readonly TimeSpan ShortTtl = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan MaxHeuristicTtl = TimeSpan.FromDays(1);

    private static readonly string[] WindowsUpdateHostSuffixes =
    [
        ".windowsupdate.com",
        ".update.microsoft.com",
        ".delivery.mp.microsoft.com",
        "download.microsoft.com",
        "download.windowsupdate.com",
    ];

    private static readonly string[] WindowsUpdateExtensions =
        [".cab", ".msu", ".psf", ".esd", ".exe", ".msi", ".msix", ".msixbundle", ".appx", ".appxbundle"];

    private static readonly string[] AptPackageExtensions = [".deb", ".udeb", ".ddeb"];

    /// <summary>Rule for a request made through the forward proxy.</summary>
    public static CacheRule ForProxyRequest(Uri uri)
    {
        var host = uri.Host.ToLowerInvariant();
        var path = uri.AbsolutePath;

        if (IsWindowsUpdateHost(host))
        {
            return HasExtension(path, WindowsUpdateExtensions)
                ? new CacheRule(TrafficCategory.WindowsUpdate, CacheMode.Immutable, TimeSpan.FromDays(90))
                : new CacheRule(TrafficCategory.WindowsUpdate, CacheMode.Bypass, TimeSpan.Zero);
        }

        if (path.Contains("/pool/", StringComparison.Ordinal) && HasExtension(path, AptPackageExtensions))
        {
            return new CacheRule(TrafficCategory.Apt, CacheMode.Immutable, TimeSpan.FromDays(365));
        }

        if (path.Contains("/dists/", StringComparison.Ordinal))
        {
            return path.Contains("/by-hash/", StringComparison.Ordinal)
                ? new CacheRule(TrafficCategory.Apt, CacheMode.Immutable, TimeSpan.FromDays(365))
                : new CacheRule(TrafficCategory.Apt, CacheMode.Revalidate, ShortTtl);
        }

        if (host is "github.com" or "raw.githubusercontent.com" or "codeload.github.com")
        {
            return ForGitHub(host, path);
        }

        return CacheRule.Standard(TrafficCategory.Generic);
    }

    /// <summary>Rule for a GitHub download, given the github.com or raw.githubusercontent.com path.</summary>
    public static CacheRule ForGitHub(string host, string path)
    {
        if (host == "raw.githubusercontent.com")
        {
            // /{owner}/{repo}/{ref}/{path}
            var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            return segments.Length >= 3 && IsCommitSha(segments[2])
                ? new CacheRule(TrafficCategory.GitHub, CacheMode.Immutable, TimeSpan.FromDays(365))
                : new CacheRule(TrafficCategory.GitHub, CacheMode.Revalidate, TimeSpan.FromHours(1));
        }

        if (path.Contains("/releases/download/", StringComparison.Ordinal))
        {
            return new CacheRule(TrafficCategory.GitHub, CacheMode.Immutable, TimeSpan.FromDays(30));
        }

        var archive = ArchiveRegex().Match(path);
        if (archive.Success)
        {
            return IsCommitSha(archive.Groups["ref"].Value)
                ? new CacheRule(TrafficCategory.GitHub, CacheMode.Immutable, TimeSpan.FromDays(365))
                : new CacheRule(TrafficCategory.GitHub, CacheMode.Revalidate, TimeSpan.FromHours(1));
        }

        return CacheRule.Standard(TrafficCategory.GitHub);
    }

    /// <summary>Rule for an OCI registry manifest or blob.</summary>
    public static CacheRule ForRegistry(bool isBlob, string reference) =>
        isBlob || reference.StartsWith("sha256:", StringComparison.Ordinal)
            ? new CacheRule(TrafficCategory.Docker, CacheMode.Immutable, TimeSpan.FromDays(365))
            : new CacheRule(TrafficCategory.Docker, CacheMode.Revalidate, ShortTtl);

    /// <summary>
    /// Returns how long a response stays fresh, or null if it must not be stored.
    /// </summary>
    public static TimeSpan? Freshness(CacheRule rule, HttpResponseMessage response, DateTimeOffset now) =>
        response.StatusCode == System.Net.HttpStatusCode.OK ? HeaderFreshness(rule, response, now) : null;

    /// <summary>Freshness from the rule and the response headers alone, whatever the status (a 304 carries them too).</summary>
    public static TimeSpan? HeaderFreshness(CacheRule rule, HttpResponseMessage response, DateTimeOffset now)
    {
        if (rule.Mode == CacheMode.Bypass)
        {
            return null;
        }

        if (rule.Mode is CacheMode.Immutable or CacheMode.Revalidate)
        {
            return rule.Ttl;
        }

        if (response.Headers.Contains("Set-Cookie"))
        {
            return null;
        }

        // The key is just the URL, so only one variant can be kept. Fills leave out Accept-Encoding, so varying on
        // that alone is fine.
        if (response.Headers.Vary.Any(v => !v.Equals("Accept-Encoding", StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        var cc = response.Headers.CacheControl;
        if (cc is { NoStore: true } or { Private: true })
        {
            return null;
        }

        if (cc?.SharedMaxAge is { } sMaxAge)
        {
            return sMaxAge > TimeSpan.Zero ? sMaxAge : null;
        }

        if (cc?.MaxAge is { } maxAge)
        {
            return maxAge > TimeSpan.Zero ? maxAge : null;
        }

        if (response.Content.Headers.Expires is { } expires)
        {
            var date = response.Headers.Date ?? now;
            var ttl = expires - date;
            return ttl > TimeSpan.Zero ? ttl : null;
        }

        if (response.Content.Headers.LastModified is { } lastModified)
        {
            var date = response.Headers.Date ?? now;
            var heuristic = TimeSpan.FromTicks((date - lastModified).Ticks / 10);
            if (heuristic <= TimeSpan.Zero)
            {
                return null;
            }

            return heuristic > MaxHeuristicTtl ? MaxHeuristicTtl : heuristic;
        }

        return null;
    }

    public static bool IsWindowsUpdateHost(string host) =>
        WindowsUpdateHostSuffixes.Any(s => host == s.TrimStart('.') || host.EndsWith(s, StringComparison.Ordinal));

    private static bool HasExtension(string path, string[] extensions) =>
        extensions.Any(e => path.EndsWith(e, StringComparison.OrdinalIgnoreCase));

    private static bool IsCommitSha(string value) => CommitShaRegex().IsMatch(value);

    [GeneratedRegex("^[0-9a-f]{40}$")]
    private static partial Regex CommitShaRegex();

    [GeneratedRegex(@"^/[^/]+/[^/]+/archive/(refs/(heads|tags)/)?(?<ref>.+?)\.(tar\.gz|zip)$")]
    private static partial Regex ArchiveRegex();
}
