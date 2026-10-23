namespace HLCacher.Caching;

/// <summary>Keeps the cache under its size limit by evicting least recently used entries.</summary>
public sealed class CacheEvictionService : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    private readonly CacheStore _store;
    private readonly CacheSettingsStore _settings;
    private readonly EvictionTrigger _trigger;
    private readonly ILogger<CacheEvictionService> _logger;

    public CacheEvictionService(CacheStore store, CacheSettingsStore settings, EvictionTrigger trigger, ILogger<CacheEvictionService> logger)
    {
        _store = store;
        _settings = settings;
        _trigger = trigger;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await _store.CleanupAsync(stoppingToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not clean up interrupted cache writes");
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var limit = _settings.Current.MaxCacheSizeBytes;
                var (_, bytes) = await _store.GetTotalsAsync(stoppingToken);
                if (bytes > limit)
                {
                    var removed = await _store.EvictToAsync(limit * 9 / 10, stoppingToken);
                    _logger.LogInformation("Evicted {Count} cache entries to stay under {Limit} MB", removed, _settings.Current.MaxCacheSizeMb);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Cache eviction failed");
            }

            await _trigger.WaitAsync(Interval, stoppingToken);
        }
    }
}
