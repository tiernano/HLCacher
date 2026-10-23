using HLCacher.Caching;
using HLCacher.Storage;
using HLCacher.Tls;
using Microsoft.Data.Sqlite;

namespace HLCacher.Analytics;

public sealed record Summary(
    int Hours,
    long Requests,
    long Hits,
    double HitRatio,
    long BytesServed,
    long BytesFromCache,
    long BytesFromUpstream,
    long CacheEntries,
    long CacheBytes,
    long CacheLimitBytes,
    string Storage);

public sealed record TimeBucket(DateTimeOffset Start, long Requests, long Hits, long BytesFromCache, long BytesFromUpstream);

public sealed record GroupStat(string Name, long Requests, long Hits, long BytesFromCache, long BytesFromUpstream);

public sealed class AnalyticsQueries
{
    // Results that count as "served from cache" for hit ratio purposes.
    private const string HitPredicate = "cache_result IN ('HIT', 'REVALIDATED', 'STALE')";

    private readonly Database _db;
    private readonly CacheStore _store;
    private readonly CacheSettingsStore _settings;
    private readonly TimeProvider _time;

    public AnalyticsQueries(Database db, CacheStore store, CacheSettingsStore settings, TimeProvider time)
    {
        _db = db;
        _store = store;
        _settings = settings;
        _time = time;
    }

    public async Task<Summary> GetSummaryAsync(int hours, CancellationToken ct)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN {HitPredicate} THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(bytes_cache), 0),
                   COALESCE(SUM(bytes_upstream), 0)
            FROM requests WHERE ts >= $since
            """;
        command.With("$since", Since(hours));
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        var requests = reader.GetInt64(0);
        var hits = reader.GetInt64(1);
        var fromCache = reader.GetInt64(2);
        var fromUpstream = reader.GetInt64(3);
        var (entries, bytes) = await _store.GetTotalsAsync(ct);
        return new Summary(
            hours,
            requests,
            hits,
            requests == 0 ? 0 : (double)hits / requests,
            fromCache + fromUpstream,
            fromCache,
            fromUpstream,
            entries,
            bytes,
            _settings.Current.MaxCacheSizeBytes,
            _store.Blobs.Kind);
    }

    public async Task<IReadOnlyList<TimeBucket>> GetTimeSeriesAsync(int hours, CancellationToken ct)
    {
        var bucketMs = (long)(hours <= 48 ? TimeSpan.FromHours(1) : TimeSpan.FromDays(1)).TotalMilliseconds;
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT (ts / $bucket) * $bucket AS b,
                   COUNT(*),
                   SUM(CASE WHEN {HitPredicate} THEN 1 ELSE 0 END),
                   SUM(bytes_cache),
                   SUM(bytes_upstream)
            FROM requests WHERE ts >= $since
            GROUP BY b ORDER BY b
            """;
        command.With("$bucket", bucketMs).With("$since", Since(hours));
        await using var reader = await command.ExecuteReaderAsync(ct);
        var buckets = new List<TimeBucket>();
        while (await reader.ReadAsync(ct))
        {
            buckets.Add(new TimeBucket(
                Database.FromUnixMs(reader.GetInt64(0)),
                reader.GetInt64(1),
                reader.GetInt64(2),
                reader.GetInt64(3),
                reader.GetInt64(4)));
        }

        return buckets;
    }

    public Task<IReadOnlyList<GroupStat>> GetByCategoryAsync(int hours, CancellationToken ct) =>
        GroupByAsync("category", hours, 20, ct);

    public Task<IReadOnlyList<GroupStat>> GetByHostAsync(int hours, int limit, CancellationToken ct) =>
        GroupByAsync("host", hours, limit, ct);

    public Task<IReadOnlyList<GroupStat>> GetByClientAsync(int hours, int limit, CancellationToken ct) =>
        GroupByAsync("COALESCE(device, client_ip, 'unknown')", hours, limit, ct);

    /// <summary>
    /// Most recent requests, newest first. When <paramref name="search"/> is set, only requests whose host or URL
    /// contains it (case-insensitive) are returned.
    /// </summary>
    public async Task<IReadOnlyList<RequestLogEntry>> GetRecentAsync(int limit, CancellationToken ct, string? search = null)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        var filter = "";
        if (!string.IsNullOrWhiteSpace(search))
        {
            filter = @"WHERE host LIKE $q ESCAPE '\' OR url LIKE $q ESCAPE '\'";
            command.With("$q", "%" + EscapeLike(search.Trim()) + "%");
        }

        command.CommandText = $"SELECT {RequestColumns} FROM requests {filter} ORDER BY id DESC LIMIT $limit";
        command.With("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var entries = new List<RequestLogEntry>();
        while (await reader.ReadAsync(ct))
        {
            entries.Add(ReadRequest(reader));
        }

        return entries;
    }

    public async Task<RequestLogEntry?> GetRequestAsync(long id, CancellationToken ct)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {RequestColumns} FROM requests WHERE id = $id";
        command.With("$id", id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadRequest(reader) : null;
    }

    /// <summary>Requests per negotiated TLS version (HTTPS connections only).</summary>
    public Task<IReadOnlyList<GroupStat>> GetByTlsVersionAsync(int hours, CancellationToken ct) =>
        GroupByAsync("tls_version", hours, 20, ct, "tls_version IS NOT NULL");

    private const string RequestColumns = """
        id, ts, source, client_ip, method, host, url, status, cache_result, category,
        bytes_cache, bytes_upstream, duration_ms, content_type,
        tls_sni, tls_version, tls_cipher, tls_alpn, tls_cert, tls_validation, tls_handshake_ms, device
        """;

    private static RequestLogEntry ReadRequest(SqliteDataReader reader)
    {
        TlsSessionInfo? tls = null;
        if (!reader.IsDBNull(14) || !reader.IsDBNull(15))
        {
            tls = new TlsSessionInfo(
                reader.GetNullableString(14),
                reader.GetNullableString(15),
                reader.GetNullableString(16),
                reader.GetNullableString(17),
                reader.GetNullableString(18),
                reader.GetNullableString(19),
                reader.IsDBNull(20) ? null : reader.GetInt64(20));
        }

        return new RequestLogEntry(
            Database.FromUnixMs(reader.GetInt64(1)),
            reader.GetString(2),
            reader.GetNullableString(3),
            reader.GetString(4),
            reader.GetString(5),
            reader.GetString(6),
            reader.GetInt32(7),
            reader.GetString(8),
            Enum.Parse<TrafficCategory>(reader.GetString(9)),
            reader.GetInt64(10),
            reader.GetInt64(11),
            reader.GetInt64(12),
            reader.GetNullableString(13),
            tls,
            reader.GetNullableString(21),
            reader.GetInt64(0));
    }

    // groupExpression and filter are always constants from this class, never user input.
    private async Task<IReadOnlyList<GroupStat>> GroupByAsync(
        string groupExpression, int hours, int limit, CancellationToken ct, string filter = "1 = 1")
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT {groupExpression} AS g,
                   COUNT(*),
                   SUM(CASE WHEN {HitPredicate} THEN 1 ELSE 0 END),
                   SUM(bytes_cache),
                   SUM(bytes_upstream)
            FROM requests WHERE ts >= $since AND {filter}
            GROUP BY g ORDER BY SUM(bytes_cache) + SUM(bytes_upstream) DESC
            LIMIT $limit
            """;
        command.With("$since", Since(hours)).With("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var stats = new List<GroupStat>();
        while (await reader.ReadAsync(ct))
        {
            stats.Add(new GroupStat(
                reader.GetString(0),
                reader.GetInt64(1),
                reader.GetInt64(2),
                reader.GetInt64(3),
                reader.GetInt64(4)));
        }

        return stats;
    }

    // Treats % and _ in the search text literally rather than as LIKE wildcards.
    private static string EscapeLike(string value) =>
        value.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_");

    private long Since(int hours) => Database.ToUnixMs(_time.GetUtcNow() - TimeSpan.FromHours(hours));
}
