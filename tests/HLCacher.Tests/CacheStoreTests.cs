using HLCacher.Caching;
using HLCacher.Storage;

namespace HLCacher.Tests;

public sealed class CacheStoreTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "hlcacher-tests-" + Guid.NewGuid().ToString("N"));
    private readonly MutableTime _time = new(new DateTimeOffset(2026, 10, 23, 12, 0, 0, TimeSpan.Zero));
    private readonly CacheStore _store;

    public CacheStoreTests()
    {
        _store = new CacheStore(new Database(Path.Combine(_root, "test.db")), Path.Combine(_root, "cache"), _time);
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
        Assert.Equal("hello", await File.ReadAllTextAsync(entry.BlobPath));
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
        File.Delete(_store.BlobPathFor("k1"));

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
