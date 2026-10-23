using System.Text.Json;
using System.Text.Json.Serialization;
using HLCacher.Caching.Blobs;
using HLCacher.Configuration;
using HLCacher.Storage;
using Microsoft.Extensions.Options;

namespace HLCacher.Caching;

public sealed record S3Settings
{
    public string? Endpoint { get; init; }

    public string? Bucket { get; init; }

    public string? Region { get; init; }

    public string? AccessKey { get; init; }

    public string? SecretKey { get; init; }

    public string? Prefix { get; init; }

    public bool ForcePathStyle { get; init; } = true;

    public int PartSizeMb { get; init; } = 16;
}

/// <summary>Cache limits and storage backend, editable from the dashboard.</summary>
public sealed record CacheSettings
{
    public const string LocalBackend = LocalBlobStore.KindName;
    public const string S3Backend = S3BlobStore.KindName;

    private const long Mb = 1024 * 1024;

    public long MaxCacheSizeMb { get; init; }

    public long MaxObjectSizeMb { get; init; }

    public string Backend { get; init; } = LocalBackend;

    public S3Settings S3 { get; init; } = new();

    [JsonIgnore]
    public long MaxCacheSizeBytes => MaxCacheSizeMb * Mb;

    /// <summary>The largest body worth storing: never more than the whole cache.</summary>
    [JsonIgnore]
    public long MaxObjectSizeBytes => Math.Min(MaxObjectSizeMb, MaxCacheSizeMb) * Mb;

    public static CacheSettings FromOptions(HLCacherOptions options) => new()
    {
        MaxCacheSizeMb = options.MaxCacheSizeMb,
        MaxObjectSizeMb = options.MaxObjectSizeMb,
        Backend = options.Storage.Backend.Trim().ToLowerInvariant(),
        S3 = new S3Settings
        {
            Endpoint = options.Storage.S3.Endpoint,
            Bucket = options.Storage.S3.Bucket,
            Region = options.Storage.S3.Region,
            AccessKey = options.Storage.S3.AccessKey,
            SecretKey = options.Storage.S3.SecretKey,
            Prefix = options.Storage.S3.Prefix,
            ForcePathStyle = options.Storage.S3.ForcePathStyle,
            PartSizeMb = options.Storage.S3.PartSizeMb,
        },
    };

    /// <summary>Returns a problem with the settings, or null when they can be used.</summary>
    public string? Validate()
    {
        if (MaxCacheSizeMb < 1)
        {
            return "Max cache size must be at least 1 MB.";
        }

        if (MaxObjectSizeMb < 1)
        {
            return "Max file size must be at least 1 MB.";
        }

        if (Backend == LocalBackend)
        {
            return null;
        }

        if (Backend != S3Backend)
        {
            return $"Unknown storage backend \"{Backend}\". Use \"{LocalBackend}\" or \"{S3Backend}\".";
        }

        if (!Uri.TryCreate(S3.Endpoint?.Trim(), UriKind.Absolute, out var endpoint) || endpoint.Scheme is not ("http" or "https"))
        {
            return "S3 endpoint must be an http:// or https:// URL, e.g. http://garage:3900.";
        }

        if (string.IsNullOrWhiteSpace(S3.Bucket))
        {
            return "S3 bucket is required.";
        }

        if (string.IsNullOrWhiteSpace(S3.AccessKey) || string.IsNullOrWhiteSpace(S3.SecretKey))
        {
            return "S3 access key and secret key are required.";
        }

        if (S3.PartSizeMb is < S3BlobStore.MinPartSizeMb or > S3BlobStore.MaxPartSizeMb)
        {
            return $"S3 part size must be between {S3BlobStore.MinPartSizeMb} and {S3BlobStore.MaxPartSizeMb} MB.";
        }

        return null;
    }

    /// <summary>Whether moving from these settings to <paramref name="other"/> needs a different blob store.</summary>
    public bool StorageDiffers(CacheSettings other) =>
        Backend != other.Backend || (Backend == S3Backend && S3 != other.S3);

    public IBlobStore CreateBlobStore(string cachePath) => Backend == S3Backend
        ? new S3BlobStore(new S3BlobStoreOptions(
            S3.Endpoint!.Trim(),
            S3.Bucket!.Trim(),
            S3.Region?.Trim() ?? "",
            S3.AccessKey!.Trim(),
            S3.SecretKey!,
            S3.Prefix ?? "",
            S3.ForcePathStyle,
            S3.PartSizeMb))
        : new LocalBlobStore(cachePath);
}

/// <summary>
/// The current <see cref="CacheSettings"/>: the ones saved from the dashboard, or else the config file's.
/// Reads are lock-free so the request path can check limits on every request.
/// </summary>
public sealed class CacheSettingsStore
{
    private const string SettingsKey = "cache_settings";

    private readonly Database _db;
    private volatile CacheSettings _current;

    public CacheSettingsStore(Database db, IOptions<HLCacherOptions> options)
    {
        _db = db;
        Defaults = CacheSettings.FromOptions(options.Value);
        var saved = Load();
        IsCustomized = saved is not null;
        _current = saved ?? Defaults;
    }

    public CacheSettings Current => _current;

    /// <summary>Settings from the config file and environment.</summary>
    public CacheSettings Defaults { get; }

    /// <summary>Whether settings were saved from the dashboard (and so override the config file).</summary>
    public bool IsCustomized { get; private set; }

    public async Task SaveAsync(CacheSettings settings, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO settings (key, value) VALUES ($key, $value)
            ON CONFLICT (key) DO UPDATE SET value = excluded.value
            """;
        command.With("$key", SettingsKey).With("$value", JsonSerializer.Serialize(settings));
        await command.ExecuteNonQueryAsync(ct);
        _current = settings;
        IsCustomized = true;
    }

    /// <summary>Forgets the dashboard's settings and goes back to the config file's.</summary>
    public async Task ResetAsync(CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM settings WHERE key = $key";
        command.With("$key", SettingsKey);
        await command.ExecuteNonQueryAsync(ct);
        _current = Defaults;
        IsCustomized = false;
    }

    private CacheSettings? Load()
    {
        using var connection = _db.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT value FROM settings WHERE key = $key";
        command.With("$key", SettingsKey);
        if (command.ExecuteScalar() is not string json)
        {
            return null;
        }

        try
        {
            var settings = JsonSerializer.Deserialize<CacheSettings>(json);
            return settings?.Validate() is null ? settings : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
