using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Caching.Blobs;
using HLCacher.Storage;

namespace HLCacher.Tests;

public sealed class RequestSearchTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "hlcacher-tests-" + Guid.NewGuid().ToString("N"));
    private readonly AnalyticsQueries _queries;
    private readonly Database _db;

    public RequestSearchTests()
    {
        _db = new Database(Path.Combine(_root, "test.db"));
        var options = Microsoft.Extensions.Options.Options.Create(new HLCacher.Configuration.HLCacherOptions { DataPath = _root });
        _queries = new AnalyticsQueries(
            _db,
            new CacheStore(_db, new LocalBlobStore(Path.Combine(_root, "cache")), TimeProvider.System),
            new CacheSettingsStore(_db, options),
            TimeProvider.System);
        Insert("deb.debian.org", "http://deb.debian.org/debian/dists/trixie/InRelease");
        Insert("registry-1.docker.io", "https://registry-1.docker.io/v2/library/nginx/manifests/latest");
        Insert("example.com", "http://example.com/100%_done");
    }

    [Theory]
    [InlineData("debian", "deb.debian.org")]
    [InlineData("DOCKER.IO", "registry-1.docker.io")]
    [InlineData("nginx/manifests", "registry-1.docker.io")]
    public async Task Search_matches_host_or_url_case_insensitively(string search, string expectedHost)
    {
        var results = await _queries.GetRecentAsync(50, CancellationToken.None, search);

        Assert.Equal(expectedHost, Assert.Single(results).Host);
    }

    [Fact]
    public async Task Like_wildcards_in_search_are_literal()
    {
        Assert.Single(await _queries.GetRecentAsync(50, CancellationToken.None, "100%_"));
        Assert.Empty(await _queries.GetRecentAsync(50, CancellationToken.None, "debian%org"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("  ")]
    public async Task Blank_search_returns_everything_newest_first(string? search)
    {
        var results = await _queries.GetRecentAsync(50, CancellationToken.None, search);

        Assert.Equal(["example.com", "registry-1.docker.io", "deb.debian.org"], results.Select(r => r.Host));
    }

    private void Insert(string host, string url)
    {
        using var connection = _db.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO requests (ts, source, method, host, url, status, cache_result, category,
                                  bytes_cache, bytes_upstream, duration_ms)
            VALUES ($ts, 'proxy', 'GET', $host, $url, 200, 'MISS', 'Generic', 0, 10, 1)
            """;
        command.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$host", host);
        command.Parameters.AddWithValue("$url", url);
        command.ExecuteNonQuery();
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_root, recursive: true);
    }
}
