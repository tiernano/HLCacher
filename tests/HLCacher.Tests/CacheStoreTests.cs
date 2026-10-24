using HLCacher.Caching;
using HLCacher.Caching.Blobs;
using HLCacher.Storage;

namespace HLCacher.Tests;

public sealed class CacheStoreTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "hlcacher-tests-" + Guid.NewGuid().ToString("N"));
    private readonly MutableTime _time = new(new DateTimeOffset(2026, 10, 23, 12, 0, 0, TimeSpan.Zero));
    private readonly LocalBlobStore _blobs;
    private readonly CacheStore _store;

    public CacheStoreTests()
    {
        _blobs = new LocalBlobStore(Path.Combine(_root, "cache"));
        _store = new CacheStore(new Database(Path.Combine(_root, "test.db")), _blobs, _time);
    }

    [Fact]
    public async Task Committed_entry_round_trips()
    {
        await PutAsync("k1", "hello"u8.ToArray(), TimeSpan.FromMinutes(5));

        var entry = await _store.GetAsync("k1");

        Assert.NotNull(entry);
        Assert.Equal(5, entry.Size);
        Assert.Equal("text/plain", entry.ContentType);
        Assert.Equal("\"abc\"", entry.ETag);
        Assert.Equal(TrafficCategory.Apt, entry.Category);
        Assert.Equal("hello", await File.ReadAllTextAsync(_blobs.LocalPath(entry.BlobName)!));
        Assert.True(entry.IsFresh(_time.GetUtcNow()));
        Assert.False(entry.IsFresh(_time.GetUtcNow().AddMinutes(6)));
    }

    [Fact]
    public async Task Uncommitted_writes_leave_nothing_behind()
    {
        await using (var writer = _store.BeginWrite("k1"))
        {
            await writer.Stream.WriteAsync("partial"u8.ToArray());
        }

        Assert.Null(await _store.GetAsync("k1"));
        Assert.Empty(Directory.EnumerateFiles(Path.Combine(_root, "cache", "tmp")));
    }

    [Fact]
    public async Task Missing_blob_removes_the_index_entry()
    {
        await PutAsync("k1", [1, 2, 3], TimeSpan.FromMinutes(5));
        File.Delete(_blobs.LocalPath(CacheStore.BlobNameFor("k1"))!);

        Assert.Null(await _store.GetAsync("k1"));
        Assert.Equal((0L, 0L), await _store.GetTotalsAsync());
    }

    [Fact]
    public async Task Refresh_extends_expiry()
    {
        await PutAsync("k1", [1], TimeSpan.FromMinutes(5));
        _time.Advance(TimeSpan.FromMinutes(10));

        await _store.RefreshAsync("k1", TimeSpan.FromMinutes(5));

        var entry = await _store.GetAsync("k1");
        Assert.True(entry!.IsFresh(_time.GetUtcNow()));
    }

    [Fact]
    public async Task Eviction_removes_least_recently_used_first()
    {
        await PutAsync("old", new byte[100], TimeSpan.FromDays(1));
        _time.Advance(TimeSpan.FromMinutes(1));
        await PutAsync("newer", new byte[100], TimeSpan.FromDays(1));
        _time.Advance(TimeSpan.FromMinutes(1));
        await PutAsync("newest", new byte[100], TimeSpan.FromDays(1));
        _time.Advance(TimeSpan.FromMinutes(1));
        await _store.TouchAsync("old");

        var removed = await _store.EvictToAsync(200);

        Assert.Equal(1, removed);
        Assert.Null(await _store.GetAsync("newer"));
        Assert.NotNull(await _store.GetAsync("old"));
        Assert.NotNull(await _store.GetAsync("newest"));
    }

    [Fact]
    public async Task Switching_blob_store_empties_the_index_and_returns_old_blobs()
    {
        await PutAsync("k1", [1, 2, 3], TimeSpan.FromMinutes(5));
        var next = new LocalBlobStore(Path.Combine(_root, "other"));

        var (old, orphans, _) = await _store.SwitchBlobStoreAsync(next);

        Assert.Same(_blobs, old);
        Assert.Equal([CacheStore.BlobNameFor("k1")], orphans);
        Assert.Same(next, _store.Blobs);
        Assert.Equal((0L, 0L), await _store.GetTotalsAsync());
    }

    [Fact]
    public async Task Migrating_keeps_entries_copied_unchanged_and_drops_the_rest()
    {
        await PutAsync("same", "kept"u8.ToArray(), TimeSpan.FromDays(1));
        await PutAsync("refilled", "old"u8.ToArray(), TimeSpan.FromDays(1));
        var next = new LocalBlobStore(Path.Combine(_root, "other"));
        long copiedBytes = 0;

        var copied = await _store.CopyBlobsAsync(next, (_, size, error) => copiedBytes += error is null ? size : 0);
        _time.Advance(TimeSpan.FromMinutes(1));
        await PutAsync("refilled", "new!"u8.ToArray(), TimeSpan.FromDays(1)); // filled again while copying: copy is stale
        await PutAsync("added", "late"u8.ToArray(), TimeSpan.FromDays(1)); // filled after the copy started

        var (_, orphans, kept) = await _store.SwitchBlobStoreAsync(next, copied);

        Assert.Equal(7, copiedBytes);
        Assert.Equal(3, orphans.Count);
        Assert.Equal([CacheStore.BlobNameFor("same")], kept);
        var entry = await _store.GetAsync("same");
        Assert.Equal("kept", await File.ReadAllTextAsync(next.LocalPath(entry!.BlobName)!));
        Assert.Null(await _store.GetAsync("refilled"));
        Assert.Null(await _store.GetAsync("added"));
    }

    [Fact]
    public async Task Writes_started_before_a_switch_are_discarded()
    {
        await using var writer = _store.BeginWrite("k1");
        await writer.Stream.WriteAsync(new byte[] { 1, 2, 3 });
        await _store.SwitchBlobStoreAsync(new LocalBlobStore(Path.Combine(_root, "other")));

        var entry = await _store.CommitAsync(writer, "http://example.com/k1", new Dictionary<string, string[]>(), TrafficCategory.Apt, TimeSpan.FromMinutes(5));

        Assert.Null(entry);
        Assert.Null(await _store.GetAsync("k1"));
    }

    [Fact]
    public async Task Commit_requests_eviction()
    {
        var trigger = new EvictionTrigger();
        var store = new CacheStore(new Database(Path.Combine(_root, "trigger.db")), _blobs, _time, trigger);
        await using (var writer = store.BeginWrite("k1"))
        {
            await writer.Stream.WriteAsync(new byte[] { 1 });
            await store.CommitAsync(writer, "http://example.com/k1", new Dictionary<string, string[]>(), TrafficCategory.Apt, TimeSpan.FromMinutes(5));
        }

        var waited = trigger.WaitAsync(TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.True(waited.IsCompleted);
        await waited;
    }

    [Fact]
    public void Blob_names_are_sharded_by_hash()
    {
        var name = CacheStore.BlobNameFor("k1");

        Assert.Matches("^[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}$", name);
        Assert.Equal(name[6..8], name[..2]);
        Assert.Equal(name[8..10], name[3..5]);
    }

    private async Task PutAsync(string key, byte[] body, TimeSpan ttl)
    {
        await using var writer = _store.BeginWrite(key);
        await writer.Stream.WriteAsync(body);
        var headers = new Dictionary<string, string[]>
        {
            ["Content-Type"] = ["text/plain"],
            ["ETag"] = ["\"abc\""],
        };
        await _store.CommitAsync(writer, "http://example.com/" + key, headers, TrafficCategory.Apt, ttl);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_root, recursive: true);
    }

    private sealed class MutableTime(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}
