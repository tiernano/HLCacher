using HLCacher.Devices;

namespace HLCacher.Configuration;

public sealed class HLCacherOptions
{
    public const string SectionName = "HLCacher";

    /// <summary>Port for the forward HTTP proxy (clients set http_proxy to this).</summary>
    public int ProxyPort { get; set; } = 3128;

    /// <summary>Port for the dashboard, API and pull-through endpoints.</summary>
    public int WebPort { get; set; } = 8080;

    /// <summary>Root folder for the cache blobs and the SQLite database.</summary>
    public string DataPath { get; set; } = "/data";

    /// <summary>Default total cache size. Once saved from the dashboard's Settings page, the saved value wins.</summary>
    public long MaxCacheSizeMb { get; set; } = 100 * 1024;

    /// <summary>Default largest single file to cache. Once saved from the dashboard, the saved value wins.</summary>
    public long MaxObjectSizeMb { get; set; } = 20 * 1024;

    public int LogRetentionDays { get; set; } = 30;

    public bool AllowConnect { get; set; } = true;

    /// <summary>
    /// Whether proxied requests may target localhost. Off by default: inside the container localhost is the
    /// container itself, not the client, so such requests can only fail (or reach HLCacher's own ports).
    /// </summary>
    public bool AllowLoopbackTargets { get; set; }

    /// <summary>Ports CONNECT may tunnel to. Empty means 443 only.</summary>
    public int[] ConnectPorts { get; set; } = [];

    public RegistryOptions Registry { get; set; } = new();

    public GitHubOptions GitHub { get; set; } = new();

    public AptOptions Apt { get; set; } = new();

    public PacOptions Pac { get; set; } = new();

    /// <summary>Default storage backend. Once saved from the dashboard, the saved settings win.</summary>
    public StorageOptions Storage { get; set; } = new();

    public TlsOptions Tls { get; set; } = new();

    public IReadOnlyCollection<int> EffectiveConnectPorts => ConnectPorts.Length == 0 ? [443] : ConnectPorts;

    public string CachePath => Path.Combine(DataPath, "cache");

    public string DatabasePath => Path.Combine(DataPath, "hlcacher.db");
}

public sealed class RegistryOptions
{
    /// <summary>Registry used for /v2/ requests that name none (no ns parameter, no registry host prefix).</summary>
    public string DefaultUpstream { get; set; } = "registry-1.docker.io";

    /// <summary>Optional Docker Hub credentials, used when fetching tokens from auth.docker.io.</summary>
    public string? Username { get; set; }

    public string? Password { get; set; }
}

public sealed class AptOptions
{
    /// <summary>
    /// Preferred mirror per archive (ubuntu, ubuntu-ports, debian, debian-security, proxmox), as a base URL such as
    /// "http://ie.archive.ubuntu.com/ubuntu". Requests to any known mirror of that archive are fetched from it.
    /// </summary>
    public Dictionary<string, string> Upstreams { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Mirrors beyond the official ones, per archive, as base URLs ("http://mirror.example/pub/ubuntu").</summary>
    public Dictionary<string, string[]> Mirrors { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class GitHubOptions
{
    /// <summary>Optional token sent to github.com to raise rate limits.</summary>
    public string? Token { get; set; }
}

public sealed class PacOptions
{
    /// <summary>
    /// host:port clients should use as their proxy. Empty means the host the PAC file was fetched from plus
    /// <see cref="HLCacherOptions.ProxyPort"/>; set it when the proxy port is published on a different port.
    /// </summary>
    public string? ProxyAddress { get; set; }

    /// <summary>Let clients go DIRECT when the proxy can't be reached, instead of failing.</summary>
    public bool FallbackDirect { get; set; } = true;

    /// <summary>
    /// Resolve hostnames to match them against network rules. Off by default: it costs a DNS lookup per
    /// request in the browser. Without it network rules only match URLs that use an IP address.
    /// </summary>
    public bool ResolveHostnames { get; set; }
}

public sealed class StorageOptions
{
    /// <summary>"local" (the cache folder under DataPath) or "s3" (an S3-compatible bucket such as Garage or MinIO).</summary>
    public string Backend { get; set; } = "local";

    public S3Options S3 { get; set; } = new();
}

public sealed class S3Options
{
    /// <summary>Service URL, e.g. http://garage:3900 or http://minio:9000.</summary>
    public string? Endpoint { get; set; }

    public string? Bucket { get; set; }

    /// <summary>Signing region. Garage defaults to "garage"; MinIO accepts "us-east-1".</summary>
    public string Region { get; set; } = "us-east-1";

    public string? AccessKey { get; set; }

    public string? SecretKey { get; set; }

    /// <summary>Key prefix for cached objects, so the bucket can be shared.</summary>
    public string Prefix { get; set; } = "hlcacher";

    /// <summary>Use http://host/bucket/key URLs. Garage and MinIO need this unless set up for virtual-hosted buckets.</summary>
    public bool ForcePathStyle { get; set; } = true;

    /// <summary>Multipart upload part size. Each in-progress download buffers up to two parts in memory.</summary>
    public int PartSizeMb { get; set; } = 16;
}

public sealed class TlsOptions
{
    /// <summary>
    /// Turns on TLS interception: creates the HLCacher CA (in DataPath/ca) and decrypts HTTPS for devices whose
    /// mode is Allowlist or All. Off: every CONNECT is a plain tunnel, whatever the modes say.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>Mode for devices with no mode of their own, until it is changed in the dashboard.</summary>
    public TlsMode DefaultMode { get; set; } = TlsMode.Off;

    /// <summary>
    /// Extra proxy ports, each with a fixed TLS mode, e.g. { "3129": "All", "3130": "Off" }. Lets a device pick its
    /// mode by port when HLCacher can't tell devices apart (Docker NAT).
    /// </summary>
    public Dictionary<int, TlsMode> ProfilePorts { get; set; } = [];

    /// <summary>Leaf certificates kept in memory.</summary>
    public int LeafCacheSize { get; set; } = 1000;

    /// <summary>
    /// Fetch the certificate of tunnelled hosts with a background TLS handshake when the tunnel couldn't see it
    /// (TLS 1.3 encrypts it).
    /// </summary>
    public bool ProbeCertificates { get; set; } = true;

    /// <summary>How long a host's certificate on record counts as current before it is probed again.</summary>
    public int ProbeIntervalHours { get; set; } = 24;

    /// <summary>
    /// Speak HTTP/2 to clients on decrypted connections when they offer it (browsers, curl). Off: HTTP/1.1 only.
    /// Clients that offer only h2 (almost always gRPC) are tunnelled either way.
    /// </summary>
    public bool Http2 { get; set; } = true;

    /// <summary>Add hosts whose clients refuse HLCacher's certificate (pinning) to the passthrough list automatically.</summary>
    public bool AutoPassthrough { get; set; } = true;

    /// <summary>Seed list categories to use (Apple, Google, Microsoft, Messaging, Security). Null: all of them.</summary>
    public string[]? SeedCategories { get; set; }

    /// <summary>Days before a learned passthrough entry expires and the host is intercepted again. 0: never.</summary>
    public int LearnedExpiryDays { get; set; }

    public PinningDetectionOptions Detection { get; set; } = new();
}

/// <summary>Thresholds for learning pinned hosts; see docs/TLS-INTERCEPTION.md, "Learning rule".</summary>
public sealed class PinningDetectionOptions
{
    /// <summary>How far back handshake failures count.</summary>
    public int WindowMinutes { get; set; } = 10;

    /// <summary>Rejected or dropped handshakes, per device and host, that make the host passthrough.</summary>
    public int RejectThreshold { get; set; } = 2;

    /// <summary>Silent closes (handshake done, no request) per device and host that make the host passthrough.</summary>
    public int SilentCloseThreshold { get; set; } = 3;

    /// <summary>A connection closed within this many seconds of the handshake, with no request, is a silent close.</summary>
    public int SilentCloseSeconds { get; set; } = 3;

    /// <summary>Failures on this many hosts, with no successful request ever, mark a device as not trusting the CA.</summary>
    public int UntrustedDeviceHosts { get; set; } = 5;

    /// <summary>Minutes after which an untrusted device is tried again, in case the CA was installed since (0 = never).</summary>
    public int UntrustedRetryMinutes { get; set; } = 60;
}
