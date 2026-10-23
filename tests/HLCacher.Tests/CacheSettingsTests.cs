using HLCacher.Caching;
using HLCacher.Caching.Blobs;
using HLCacher.Configuration;
using HLCacher.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace HLCacher.Tests;

public sealed class CacheSettingsTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "hlcacher-tests-" + Guid.NewGuid().ToString("N"));
    private readonly HLCacherOptions _options;
    private readonly Database _db;

    public CacheSettingsTests()
    {
        _options = new HLCacherOptions { DataPath = _root, MaxCacheSizeMb = 1000, MaxObjectSizeMb = 200 };
        _db = new Database(_options.DatabasePath);
    }

    [Fact]
    public void Defaults_come_from_options()
    {
        var store = new CacheSettingsStore(_db, Options.Create(_options));

        Assert.False(store.IsCustomized);
        Assert.Equal(1000, store.Current.MaxCacheSizeMb);
        Assert.Equal(200, store.Current.MaxObjectSizeMb);
        Assert.Equal(CacheSettings.LocalBackend, store.Current.Backend);
    }

    [Fact]
    public async Task Saved_settings_survive_a_restart_and_reset_restores_defaults()
    {
        var store = new CacheSettingsStore(_db, Options.Create(_options));
        await store.SaveAsync(store.Current with { MaxCacheSizeMb = 5000, MaxObjectSizeMb = 50 });

        var reloaded = new CacheSettingsStore(_db, Options.Create(_options));
        Assert.True(reloaded.IsCustomized);
        Assert.Equal(5000, reloaded.Current.MaxCacheSizeMb);
        Assert.Equal(50, reloaded.Current.MaxObjectSizeMb);

        await reloaded.ResetAsync();
        Assert.Equal(1000, new CacheSettingsStore(_db, Options.Create(_options)).Current.MaxCacheSizeMb);
    }

    [Fact]
    public void Max_object_size_never_exceeds_the_cache()
    {
        var settings = new CacheSettings { MaxCacheSizeMb = 10, MaxObjectSizeMb = 100 };

        Assert.Equal(10L * 1024 * 1024, settings.MaxObjectSizeBytes);
    }

    [Theory]
    [InlineData(0, 10, "local", "Max cache size")]
    [InlineData(10, 0, "local", "Max file size")]
    [InlineData(10, 10, "nfs", "Unknown storage backend")]
    [InlineData(10, 10, "s3", "S3 endpoint")]
    public void Invalid_settings_are_rejected(long cacheMb, long objectMb, string backend, string message)
    {
        var settings = new CacheSettings { MaxCacheSizeMb = cacheMb, MaxObjectSizeMb = objectMb, Backend = backend };

        Assert.StartsWith(message, settings.Validate());
    }

    [Fact]
    public void S3_settings_need_bucket_and_keys()
    {
        var settings = new CacheSettings
        {
            MaxCacheSizeMb = 10,
            MaxObjectSizeMb = 10,
            Backend = "s3",
            S3 = new S3Settings { Endpoint = "http://garage:3900", Bucket = "cache" },
        };

        Assert.StartsWith("S3 access key", settings.Validate());
        Assert.Null((settings with { S3 = settings.S3 with { AccessKey = "a", SecretKey = "b" } }).Validate());
    }

    [Fact]
    public void Only_storage_changes_need_a_new_blob_store()
    {
        var local = new CacheSettings { MaxCacheSizeMb = 10, MaxObjectSizeMb = 10 };
        var s3 = local with { Backend = "s3", S3 = new S3Settings { Bucket = "a" } };

        Assert.False(local.StorageDiffers(local with { MaxCacheSizeMb = 20 }));
        Assert.False(local.StorageDiffers(local with { S3 = new S3Settings { Bucket = "ignored while local" } }));
        Assert.True(local.StorageDiffers(s3));
        Assert.True(s3.StorageDiffers(s3 with { S3 = s3.S3 with { Bucket = "b" } }));
        Assert.False(s3.StorageDiffers(s3 with { MaxObjectSizeMb = 1 }));
    }

    [Fact]
    public async Task Rejected_storage_is_not_saved()
    {
        var store = new CacheSettingsStore(_db, Options.Create(_options));
        var cache = new CacheStore(_db, new LocalBlobStore(_options.CachePath), TimeProvider.System);
        var service = new CacheSettingsService(store, cache, new EvictionTrigger(), Options.Create(_options), TimeProvider.System,
            NullLogger<CacheSettingsService>.Instance);

        var error = await service.UpdateAsync(store.Current with { Backend = "s3" });

        Assert.NotNull(error);
        Assert.Equal(CacheSettings.LocalBackend, store.Current.Backend);
        Assert.False(store.IsCustomized);
    }

    [Fact]
    public async Task Limit_changes_keep_the_blob_store()
    {
        var store = new CacheSettingsStore(_db, Options.Create(_options));
        var blobs = new LocalBlobStore(_options.CachePath);
        var cache = new CacheStore(_db, blobs, TimeProvider.System);
        var service = new CacheSettingsService(store, cache, new EvictionTrigger(), Options.Create(_options), TimeProvider.System,
            NullLogger<CacheSettingsService>.Instance);

        Assert.Null(await service.UpdateAsync(store.Current with { MaxCacheSizeMb = 42 }));

        Assert.Equal(42, store.Current.MaxCacheSizeMb);
        Assert.Same(blobs, cache.Blobs);
    }

    [Fact]
    public void Blank_secret_keeps_the_saved_one()
    {
        var store = new CacheSettingsStore(_db, Options.Create(_options));
        var service = new CacheSettingsService(store, new CacheStore(_db, new LocalBlobStore(_options.CachePath), TimeProvider.System),
            new EvictionTrigger(), Options.Create(_options), TimeProvider.System, NullLogger<CacheSettingsService>.Instance);

        var filled = service.WithCurrentSecret(store.Current with { S3 = new S3Settings { SecretKey = "" } });
        Assert.Equal(store.Current.S3.SecretKey, filled.S3.SecretKey);

        var replaced = service.WithCurrentSecret(store.Current with { S3 = new S3Settings { SecretKey = "new" } });
        Assert.Equal("new", replaced.S3.SecretKey);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_root, recursive: true);
    }
}
