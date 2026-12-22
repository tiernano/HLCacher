using Amazon.Runtime;
using Amazon.S3;
using HLCacher.Analytics;
using HLCacher.Caching.Blobs;
using HLCacher.Configuration;
using Microsoft.Extensions.Options;

namespace HLCacher.Caching;

/// <summary>Progress of moving the cache to another storage backend.</summary>
public sealed record MigrationStatus(
    string Target, int Total, int Copied, int Failed, long Bytes, bool Running, string? Error, DateTimeOffset Started);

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
    private readonly TimeProvider _time;
    private MigrationStatus? _migration;

    public CacheSettingsService(
        CacheSettingsStore settings,
        CacheStore cache,
        EvictionTrigger eviction,
        IOptions<HLCacherOptions> options,
        TimeProvider time,
        ILogger<CacheSettingsService> logger)
    {
        _time = time;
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

    /// <summary>The current or last migration since start-up, if any.</summary>
    public MigrationStatus? Migration => _migration;

    /// <summary>
    /// Checks the storage in next, then copies the cache into it in the background and switches to it (saving next)
    /// once done. The cache keeps working from the current storage meanwhile. Returns an error, or null once started.
    /// </summary>
    public async Task<string?> MigrateAsync(CacheSettings next, CancellationToken ct = default)
    {
        var error = next.Validate();
        if (error is not null)
        {
            return error;
        }

        await _gate.WaitAsync(ct);
        try
        {
            if (_migration is { Running: true })
            {
                return "The cache is already being moved.";
            }

            if (!_settings.Current.StorageDiffers(next))
            {
                return "That is the storage in use already.";
            }

            var store = next.CreateBlobStore(_cachePath);
            error = await CheckAsync(store, ct);
            if (error is not null)
            {
                store.Dispose();
                return error;
            }

            var (entries, _) = await _cache.GetTotalsAsync(ct);
            _migration = new MigrationStatus(store.Description, (int)entries, 0, 0, 0, true, null, _time.GetUtcNow());
            _ = Task.Run(() => RunMigrationAsync(next, store));
            return null;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task RunMigrationAsync(CacheSettings next, IBlobStore store)
    {
        _logger.LogInformation("Moving the cache to {Store}", LogSafe.Text(store.Description));
        try
        {
            var copied = await _cache.CopyBlobsAsync(store, (url, size, error) =>
            {
                if (error is null)
                {
                    _migration = _migration! with { Copied = _migration.Copied + 1, Bytes = _migration.Bytes + size };
                    return;
                }

                _logger.LogWarning("Not moving {Url} ({Size} bytes) to {Store}: {Message}", LogSafe.Text(url), size, LogSafe.Text(store.Description), error.Message);
                _migration = _migration! with { Failed = _migration.Failed + 1 };
            });

            await _gate.WaitAsync();
            try
            {
                await _settings.SaveAsync(next);
                var (old, orphans, kept) = await _cache.SwitchBlobStoreAsync(store, copied);
                _logger.LogInformation("Cache storage moved from {Old} to {New}: {Kept} cached objects kept, {Dropped} dropped",
                    LogSafe.Text(old.Description), LogSafe.Text(store.Description), kept.Count, orphans.Count - kept.Count);
                _ = Task.Run(() => DeleteOrphansAsync(old, orphans));
                // Copies of entries that were evicted or filled again during the copy.
                var stale = copied.Select(c => c.Blob).Where(b => !kept.Contains(b)).ToList();
                _ = Task.Run(() => DeleteOrphansAsync(store, stale, dispose: false));
                _eviction.Request();
            }
            finally
            {
                _gate.Release();
            }

            _migration = _migration! with { Running = false };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Moving the cache to {Store} failed; still using the old storage", LogSafe.Text(store.Description));
            _migration = _migration! with { Running = false, Error = ex.Message };
            store.Dispose();
        }
    }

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
                if (_migration is { Running: true })
                {
                    return "The cache is being moved to new storage; change storage again once that has finished.";
                }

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
                var (old, orphans, _) = await _cache.SwitchBlobStoreAsync(store, ct: ct);
                _logger.LogInformation("Cache storage switched from {Old} to {New}; {Count} cached objects dropped",
                    LogSafe.Text(old.Description), LogSafe.Text(store.Description), orphans.Count);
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

    private async Task DeleteOrphansAsync(IBlobStore old, IReadOnlyList<string> names, bool dispose = true)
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
                    _logger.LogWarning(ex, "Could not delete {Name} from old cache storage {Store}", name, LogSafe.Text(old.Description));
                }
            }
        }

        if (failed > 0)
        {
            _logger.LogWarning("{Failed} of {Count} objects could not be deleted from old cache storage {Store}",
                failed, names.Count, LogSafe.Text(old.Description));
        }

        if (dispose)
        {
            old.Dispose();
        }
    }
}
