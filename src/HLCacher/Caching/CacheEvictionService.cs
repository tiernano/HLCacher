using HLCacher.Configuration;
using Microsoft.Extensions.Options;

namespace HLCacher.Caching;

/// <summary>Keeps the cache under its size limit by evicting least recently used entries.</summary>
public sealed class CacheEvictionService : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    private readonly CacheStore _store;
    private readonly HLCacherOptions _options;
    private readonly ILogger<CacheEvictionService> _logger;

    public CacheEvictionService(CacheStore store, IOptions<HLCacherOptions> options, ILogger<CacheEvictionService> logger)
    {
        _store = store;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _store.CleanTemp();
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try
            {
                var (_, bytes) = await _store.GetTotalsAsync(stoppingToken);
                if (bytes > _options.MaxCacheSizeBytes)
                {
                    var removed = await _store.EvictToAsync(_options.MaxCacheSizeBytes * 9 / 10, stoppingToken);
                    _logger.LogInformation("Evicted {Count} cache entries to stay under {Limit} MB", removed, _options.MaxCacheSizeMb);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Cache eviction failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
