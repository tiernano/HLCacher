using Amazon.Runtime;
using Amazon.S3;
using HLCacher.Caching.Blobs;
using HLCacher.Configuration;
using Microsoft.Extensions.Options;

namespace HLCacher.Caching;

/// <summary>Applies settings changed from the dashboard: checks a new storage backend, switches to it, and re-runs eviction.</summary>
public sealed class CacheSettingsService
{
    private static readonly TimeSpan CheckTimeout = TimeSpan.FromSeconds(20);

    private readonly CacheSettingsStore _settings;
    private readonly CacheStore _cache;
    private readonly EvictionTrigger _eviction;
    private readonly string _cachePath;
    private readonly ILogger<CacheSettingsService> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public CacheSettingsService(
        CacheSettingsStore settings,
        CacheStore cache,
        EvictionTrigger eviction,
        IOptions<HLCacherOptions> options,
        ILogger<CacheSettingsService> logger)
    {
        _settings = settings;
        _cache = cache;
        _eviction = eviction;
        _cachePath = options.Value.CachePath;
        _logger = logger;
    }

    /// <summary>Saves and applies settings. Returns an error message when they were rejected.</summary>
    public Task<string?> UpdateAsync(CacheSettings next, CancellationToken ct = default) =>
        ApplyAsync(next, () => _settings.SaveAsync(next, ct), ct);

    /// <summary>Goes back to the config file's settings.</summary>
    public Task<string?> ResetAsync(CancellationToken ct = default) =>
        ApplyAsync(_settings.Defaults, () => _settings.ResetAsync(ct), ct);

    /// <summary>Checks that a storage backend works without saving anything. Returns an error message or null.</summary>
    public async Task<string?> TestStorageAsync(CacheSettings candidate, CancellationToken ct = default)
    {
        var error = candidate.Validate();
        if (error is not null)
        {
            return error;
        }

        using var store = candidate.CreateBlobStore(_cachePath);
        return await CheckAsync(store, ct);
    }

    /// <summary>Fills in the secret key from the current settings when the dashboard left it blank.</summary>
    public CacheSettings WithCurrentSecret(CacheSettings candidate) =>
        string.IsNullOrEmpty(candidate.S3.SecretKey)
            ? candidate with { S3 = candidate.S3 with { SecretKey = _settings.Current.S3.SecretKey } }
            : candidate;

    private async Task<string?> ApplyAsync(CacheSettings next, Func<Task> persist, CancellationToken ct)
    {
        var error = next.Validate();
        if (error is not null)
        {
            return error;
        }

        await _gate.WaitAsync(ct);
        try
        {
            var current = _settings.Current;
            IBlobStore? store = null;
            if (current.StorageDiffers(next))
            {
                store = next.CreateBlobStore(_cachePath);
                error = await CheckAsync(store, ct);
                if (error is not null)
                {
                    store.Dispose();
                    return error;
                }
            }

            await persist();

            if (store is not null)
            {
                var (old, orphans) = await _cache.SwitchBlobStoreAsync(store, ct);
                _logger.LogInformation("Cache storage switched from {Old} to {New}; {Count} cached objects dropped",
                    old.Description, store.Description, orphans.Count);
                _ = Task.Run(() => DeleteOrphansAsync(old, orphans));
            }

            _eviction.Request();
            return null;
        }
        finally
        {
            _gate.Release();
        }
    }

    private static async Task<string?> CheckAsync(IBlobStore store, CancellationToken ct)
    {
        if (store is not S3BlobStore s3)
        {
            return null;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(CheckTimeout);
        try
        {
            await s3.CheckAsync(timeout.Token);
            return null;
        }
        catch (AmazonS3Exception ex)
        {
            return $"S3 check failed: {ex.ErrorCode ?? ex.StatusCode.ToString()}: {ex.Message}";
        }
        catch (Exception ex) when (ex is AmazonClientException or HttpRequestException or IOException or InvalidOperationException)
        {
            return $"S3 check failed: {ex.Message}";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return $"S3 check failed: no answer within {CheckTimeout.TotalSeconds:0} seconds.";
        }
    }

    private async Task DeleteOrphansAsync(IBlobStore old, IReadOnlyList<string> names)
    {
        var failed = 0;
        foreach (var name in names)
        {
            try
            {
                await old.DeleteAsync(name);
            }
            catch (Exception ex)
            {
                if (failed++ == 0)
                {
                    _logger.LogWarning(ex, "Could not delete {Name} from old cache storage {Store}", name, old.Description);
                }
            }
        }

        if (failed > 0)
        {
            _logger.LogWarning("{Failed} of {Count} objects could not be deleted from old cache storage {Store}",
                failed, names.Count, old.Description);
        }

        old.Dispose();
    }
}
