using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HLCacher.Caching.Blobs;
using HLCacher.Storage;

namespace HLCacher.Caching;

public sealed record CacheEntry(
    string Key,
    string Url,
    string BlobName,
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
/// Cached bodies live in a blob store (local folder or S3 bucket); their metadata lives in SQLite.
/// The blob store can be swapped at runtime from the dashboard, which empties the cache.
/// </summary>
public sealed class CacheStore
{
    private readonly Database _db;
    private readonly TimeProvider _time;
    private readonly EvictionTrigger? _eviction;
    private volatile IBlobStore _blobs;

    public CacheStore(Database db, IBlobStore blobs, TimeProvider time, EvictionTrigger? eviction = null)
    {
        _db = db;
        _blobs = blobs;
        _time = time;
        _eviction = eviction;
    }

    public IBlobStore Blobs => _blobs;

    /// <summary>Removes leftovers of writes interrupted by a previous run.</summary>
    public Task CleanupAsync(CancellationToken ct = default) => _blobs.CleanupAsync(ct);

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
        if (await _blobs.ExistsAsync(entry.BlobName, ct))
        {
            return entry;
        }

        await reader.DisposeAsync();
        await RemoveAsync(key, ct);
        return null;
    }

    public CacheWriter BeginWrite(string key)
    {
        var blobs = _blobs;
        return new CacheWriter(key, blobs, blobs.BeginWrite(BlobNameFor(key)));
    }

    /// <summary>
    /// Publishes a written body and indexes it. Returns null, discarding the body, when the blob store was
    /// switched while it was being written.
    /// </summary>
    public async Task<CacheEntry?> CommitAsync(
        CacheWriter writer,
        string url,
        IReadOnlyDictionary<string, string[]> headers,
        TrafficCategory category,
        TimeSpan ttl,
        CancellationToken ct = default)
    {
        if (!ReferenceEquals(writer.Store, _blobs))
        {
            return null;
        }

        await writer.Blob.CommitAsync(ct);
        var size = writer.Length;
        var blobName = writer.Blob.Name;

        var now = _time.GetUtcNow();
        var entry = new CacheEntry(
            writer.Key,
            url,
            blobName,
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
            .With("$blob", blobName)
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
        _eviction?.Request();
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
        // Blob first: if the store can't be reached the entry stays indexed and eviction retries it later,
        // rather than leaving an orphaned object behind.
        await _blobs.DeleteAsync(BlobNameFor(key), ct);

        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM cache_entries WHERE key = $key";
        command.With("$key", key);
        await command.ExecuteNonQueryAsync(ct);
    }

    /// <summary>
    /// Points the cache at a different blob store. The index is emptied, since its entries refer to blobs in the
    /// old store; returns the old store and the blobs it still holds so the caller can delete them.
    /// </summary>
    /// <summary>
    /// Copies every cached blob into next while the current store stays in use. Returns the copies, each with the
    /// stored_at of the entry it was copied from, for <see cref="SwitchBlobStoreAsync"/> to keep.
    /// </summary>
    public async Task<IReadOnlySet<(string Blob, long StoredAt)>> CopyBlobsAsync(
        IBlobStore next, Action<long, bool>? progress = null, CancellationToken ct = default)
    {
        var entries = new List<(string Blob, long Size, long StoredAt)>();
        await using (var connection = _db.Open())
        await using (var select = connection.CreateCommand())
        {
            select.CommandText = "SELECT blob, size, stored_at FROM cache_entries";
            await using var reader = await select.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                entries.Add((reader.GetString(0), reader.GetInt64(1), reader.GetInt64(2)));
            }
        }

        var source = _blobs;
        var copied = new HashSet<(string, long)>();
        foreach (var (blob, size, storedAt) in entries)
        {
            try
            {
                await using (var read = await source.OpenReadAsync(blob, size, ct))
                await using (var writer = next.BeginWrite(blob))
                {
                    await read.CopyToAsync(writer.Stream, ct);
                    await writer.CommitAsync(ct);
                }

                copied.Add((blob, storedAt));
                progress?.Invoke(size, true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Evicted since the list was read, or unreadable: it just won't be kept.
                progress?.Invoke(size, false);
            }
        }

        return copied;
    }

    /// <summary>
    /// Switches to another blob store. Entries are dropped unless keep holds a copy of their blob made at their current
    /// stored_at (re-filled since the copy, the copy is stale). Returns the old store and all its blobs (to delete), and
    /// the blobs kept.
    /// </summary>
    public async Task<(IBlobStore Old, IReadOnlyList<string> Orphans, IReadOnlySet<string> Kept)> SwitchBlobStoreAsync(
        IBlobStore next, IReadOnlySet<(string Blob, long StoredAt)>? keep = null, CancellationToken ct = default)
    {
        var orphans = new List<string>();
        var kept = new HashSet<string>();
        await using var connection = _db.Open();
        await using var transaction = await connection.BeginTransactionAsync(ct);
        await using (var select = connection.CreateCommand())
        {
            select.CommandText = "SELECT blob, stored_at FROM cache_entries";
            await using var reader = await select.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                var blob = reader.GetString(0);
                orphans.Add(blob);
                if (keep?.Contains((blob, reader.GetInt64(1))) == true)
                {
                    kept.Add(blob);
                }
            }
        }

        foreach (var blob in orphans.Where(b => !kept.Contains(b)))
        {
            await using var delete = connection.CreateCommand();
            delete.CommandText = "DELETE FROM cache_entries WHERE blob = $blob";
            delete.With("$blob", blob);
            await delete.ExecuteNonQueryAsync(ct);
        }

        var old = _blobs;
        _blobs = next;
        await transaction.CommitAsync(ct);
        return (old, orphans, kept);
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

    /// <summary>Where a key's body is stored, relative to the blob store root: ab/cd/abcd....</summary>
    public static string BlobNameFor(string key)
    {
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
        return $"{hash[..2]}/{hash[2..4]}/{hash}";
    }

    private static CacheEntry ReadEntry(Microsoft.Data.Sqlite.SqliteDataReader reader) => new(
        reader.GetString(0),
        reader.GetString(1),
        reader.GetString(2).Replace('\\', '/'),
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
    internal CacheWriter(string key, IBlobStore store, BlobWriter blob)
    {
        Key = key;
        Store = store;
        Blob = blob;
    }

    public string Key { get; }

    /// <summary>The blob store this body is being written to.</summary>
    public IBlobStore Store { get; }

    public BlobWriter Blob { get; }

    public Stream Stream => Blob.Stream;

    /// <summary>Bytes written so far.</summary>
    public long Length => Blob.Length;

    public ValueTask DisposeAsync() => Blob.DisposeAsync();
}
