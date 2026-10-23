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
    /// <summary>Registry used for /v2/ requests without an ns parameter.</summary>
    public string DefaultUpstream { get; set; } = "registry-1.docker.io";

    /// <summary>Optional Docker Hub credentials, used when fetching tokens from auth.docker.io.</summary>
    public string? Username { get; set; }

    public string? Password { get; set; }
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
}
