using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HLCacher.Storage;

namespace HLCacher.Caching;

public sealed record CacheEntry(
    string Key,
    string Url,
    string BlobPath,
    long Size,
    string? ContentType,
    string? ETag,
    string? LastModified,
    IReadOnlyDictionary<string, string[]> Headers,
    TrafficCategory Category,
    DateTimeOffset StoredAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset LastAccess,
    long Hits)
{
    public bool IsFresh(DateTimeOffset now) => ExpiresAt > now;

    public bool HasValidators => ETag is not null || LastModified is not null;
}

/// <summary>
/// Cached bodies live as files under the cache folder; their metadata lives in SQLite.
/// Bodies are written to a temp file first and moved into place on commit.
/// </summary>
public sealed class CacheStore
{
    private readonly Database _db;
    private readonly string _root;
    private readonly string _tmp;
    private readonly TimeProvider _time;

    public CacheStore(Database db, string cachePath, TimeProvider time)
    {
        _db = db;
        _root = cachePath;
        _tmp = Path.Combine(cachePath, "tmp");
        _time = time;
        Directory.CreateDirectory(_tmp);
    }

    /// <summary>Removes temp files left behind by a previous run.</summary>
    public void CleanTemp()
    {
        foreach (var file in Directory.EnumerateFiles(_tmp))
        {
            File.Delete(file);
        }
    }

    public async Task<CacheEntry?> GetAsync(string key, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT key, url, blob, size, content_type, etag, last_modified, headers, category,
                   stored_at, expires_at, last_access, hits
            FROM cache_entries WHERE key = $key
            """;
        command.With("$key", key);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        var entry = ReadEntry(reader);
        if (File.Exists(entry.BlobPath))
        {
            return entry;
        }

        await reader.DisposeAsync();
        await RemoveAsync(key, ct);
        return null;
    }

    public CacheWriter BeginWrite(string key)
    {
        var tempPath = Path.Combine(_tmp, $"{Guid.NewGuid():N}.part");
        return new CacheWriter(key, tempPath);
    }

    public async Task<CacheEntry> CommitAsync(
        CacheWriter writer,
        string url,
        IReadOnlyDictionary<string, string[]> headers,
        TrafficCategory category,
        TimeSpan ttl,
        CancellationToken ct = default)
    {
        await writer.Stream.FlushAsync(ct);
        var size = writer.Stream.Length;
        await writer.Stream.DisposeAsync();

        var blobPath = BlobPathFor(writer.Key);
        Directory.CreateDirectory(Path.GetDirectoryName(blobPath)!);
        File.Move(writer.TempPath, blobPath, overwrite: true);

        var now = _time.GetUtcNow();
        var entry = new CacheEntry(
            writer.Key,
            url,
            blobPath,
            size,
            Header(headers, "Content-Type"),
            Header(headers, "ETag"),
            Header(headers, "Last-Modified"),
            headers,
            category,
            now,
            now + ttl,
            now,
            0);

        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO cache_entries (key, url, blob, size, content_type, etag, last_modified, headers, category,
                                       stored_at, expires_at, last_access, hits)
            VALUES ($key, $url, $blob, $size, $ct, $etag, $lm, $headers, $category, $stored, $expires, $access, 0)
            ON CONFLICT (key) DO UPDATE SET
                url = excluded.url, blob = excluded.blob, size = excluded.size, content_type = excluded.content_type,
                etag = excluded.etag, last_modified = excluded.last_modified, headers = excluded.headers,
                category = excluded.category, stored_at = excluded.stored_at, expires_at = excluded.expires_at,
                last_access = excluded.last_access
            """;
        command.With("$key", entry.Key)
            .With("$url", entry.Url)
            .With("$blob", Path.GetRelativePath(_root, blobPath))
            .With("$size", entry.Size)
            .With("$ct", entry.ContentType)
            .With("$etag", entry.ETag)
            .With("$lm", entry.LastModified)
            .With("$headers", JsonSerializer.Serialize(headers))
            .With("$category", category.ToString())
            .With("$stored", Database.ToUnixMs(now))
            .With("$expires", Database.ToUnixMs(entry.ExpiresAt))
            .With("$access", Database.ToUnixMs(now));
        await command.ExecuteNonQueryAsync(ct);
        return entry;
    }

    /// <summary>Records a cache hit.</summary>
    public async Task TouchAsync(string key, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE cache_entries SET hits = hits + 1, last_access = $now WHERE key = $key";
        command.With("$key", key).With("$now", Database.ToUnixMs(_time.GetUtcNow()));
        await command.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Extends an entry's freshness after a successful revalidation.</summary>
    public async Task RefreshAsync(string key, TimeSpan ttl, CancellationToken ct = default)
    {
        var now = _time.GetUtcNow();
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE cache_entries SET expires_at = $expires, last_access = $now WHERE key = $key";
        command.With("$key", key)
            .With("$expires", Database.ToUnixMs(now + ttl))
            .With("$now", Database.ToUnixMs(now));
        await command.ExecuteNonQueryAsync(ct);
    }

    public async Task RemoveAsync(string key, CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM cache_entries WHERE key = $key";
        command.With("$key", key);
        await command.ExecuteNonQueryAsync(ct);
        File.Delete(BlobPathFor(key));
    }

    public async Task<(long Entries, long Bytes)> GetTotalsAsync(CancellationToken ct = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM cache_entries";
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        return (reader.GetInt64(0), reader.GetInt64(1));
    }

    /// <summary>Deletes least recently used entries until the cache is at or below targetBytes.</summary>
    public async Task<int> EvictToAsync(long targetBytes, CancellationToken ct = default)
    {
        var (_, total) = await GetTotalsAsync(ct);
        var removed = 0;
        while (total > targetBytes && !ct.IsCancellationRequested)
        {
            var batch = new List<(string Key, long Size)>();
            await using (var connection = _db.Open())
            await using (var command = connection.CreateCommand())
            {
                command.CommandText = "SELECT key, size FROM cache_entries ORDER BY last_access LIMIT 100";
                await using var reader = await command.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct))
                {
                    batch.Add((reader.GetString(0), reader.GetInt64(1)));
                }
            }

            if (batch.Count == 0)
            {
                break;
            }

            foreach (var (key, size) in batch)
            {
                if (total <= targetBytes)
                {
                    break;
                }

                await RemoveAsync(key, ct);
                total -= size;
                removed++;
            }
        }

        return removed;
    }

    public async Task<IReadOnlyList<CacheEntry>> ListAsync(string orderBy, int limit, CancellationToken ct = default)
    {
        var order = orderBy switch
        {
            "hits" => "hits DESC",
            "recent" => "last_access DESC",
            _ => "size DESC",
        };

        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT key, url, blob, size, content_type, etag, last_modified, headers, category,
                   stored_at, expires_at, last_access, hits
            FROM cache_entries ORDER BY {order} LIMIT $limit
            """;
        command.With("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var entries = new List<CacheEntry>();
        while (await reader.ReadAsync(ct))
        {
            entries.Add(ReadEntry(reader));
        }

        return entries;
    }

    public string BlobPathFor(string key)
    {
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
        return Path.Combine(_root, hash[..2], hash[2..4], hash);
    }

    private CacheEntry ReadEntry(Microsoft.Data.Sqlite.SqliteDataReader reader) => new(
        reader.GetString(0),
        reader.GetString(1),
        Path.Combine(_root, reader.GetString(2)),
        reader.GetInt64(3),
        reader.GetNullableString(4),
        reader.GetNullableString(5),
        reader.GetNullableString(6),
        JsonSerializer.Deserialize<Dictionary<string, string[]>>(reader.GetString(7)) ?? [],
        Enum.Parse<TrafficCategory>(reader.GetString(8)),
        Database.FromUnixMs(reader.GetInt64(9)),
        Database.FromUnixMs(reader.GetInt64(10)),
        Database.FromUnixMs(reader.GetInt64(11)),
        reader.GetInt64(12));

    private static string? Header(IReadOnlyDictionary<string, string[]> headers, string name) =>
        headers.FirstOrDefault(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).Value?.FirstOrDefault();
}

/// <summary>A body being written to the cache. Dispose without committing to discard it.</summary>
public sealed class CacheWriter : IAsyncDisposable
{
    public CacheWriter(string key, string tempPath)
    {
        Key = key;
        TempPath = tempPath;
        Stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true);
    }

    public string Key { get; }

    public string TempPath { get; }

    public FileStream Stream { get; }

    public async ValueTask DisposeAsync()
    {
        await Stream.DisposeAsync();
        if (File.Exists(TempPath))
        {
            File.Delete(TempPath);
        }
    }
}
