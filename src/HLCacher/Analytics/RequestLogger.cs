using System.Collections.Concurrent;
using System.Threading.Channels;
using HLCacher.Caching;
using HLCacher.Configuration;
using HLCacher.Storage;
using HLCacher.Tls;
using Microsoft.Extensions.Options;

namespace HLCacher.Analytics;

public static class CacheResults
{
    public const string Hit = "HIT";
    public const string Miss = "MISS";
    public const string Revalidated = "REVALIDATED";
    public const string Stale = "STALE";
    public const string Bypass = "BYPASS";
    public const string Tunnel = "TUNNEL";

    /// <summary>A CONNECT that HLCacher decrypted; the requests inside are logged on their own.</summary>
    public const string Intercept = "INTERCEPT";
    public const string Error = "ERROR";
}

public static class Sources
{
    public const string Proxy = "proxy";
    public const string Tunnel = "tunnel";
    public const string Intercept = "intercept";
    public const string Registry = "registry";
    public const string GitHub = "github";
}

public sealed record RequestLogEntry(
    DateTimeOffset Timestamp,
    string Source,
    string? ClientIp,
    string Method,
    string Host,
    string Url,
    int Status,
    string CacheResult,
    TrafficCategory Category,
    long BytesFromCache,
    long BytesFromUpstream,
    long DurationMs,
    string? ContentType,
    TlsSessionInfo? Tls = null,
    string? Device = null,
    long Id = 0);

/// <summary>
/// Queues request log entries and writes them to SQLite in batches, so logging never blocks a request.
/// Also prunes entries older than the retention period.
/// </summary>
public sealed class RequestLogger : BackgroundService
{
    private readonly Channel<RequestLogEntry> _channel = Channel.CreateBounded<RequestLogEntry>(
        new BoundedChannelOptions(50_000) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });

    private readonly Database _db;
    private readonly HLCacherOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<RequestLogger> _logger;
    private readonly ConcurrentDictionary<(string Source, string Result), long> _counts = new();
    private long _bytesFromCache;
    private long _bytesFromUpstream;

    public RequestLogger(Database db, IOptions<HLCacherOptions> options, TimeProvider time, ILogger<RequestLogger> logger)
    {
        _db = db;
        _options = options.Value;
        _time = time;
        _logger = logger;
    }

    public void Log(RequestLogEntry entry)
    {
        // Every request passes through here, so this one line traces all of them when HLCacher logs at Debug.
        _logger.LogDebug("{Source} {Method} {Url} from {Device} -> {Status} {Result} {Bytes} bytes in {Ms} ms",
            entry.Source, LogSafe.Text(entry.Method), LogSafe.Text(entry.Url), LogSafe.Text(entry.Device ?? entry.ClientIp), entry.Status, entry.CacheResult,
            entry.BytesFromCache + entry.BytesFromUpstream, entry.DurationMs);
        _counts.AddOrUpdate((entry.Source, entry.CacheResult), 1, static (_, n) => n + 1);
        Interlocked.Add(ref _bytesFromCache, entry.BytesFromCache);
        Interlocked.Add(ref _bytesFromUpstream, entry.BytesFromUpstream);
        _channel.Writer.TryWrite(entry);
    }

    /// <summary>Request counts since startup, for /metrics. Unlike the log table these are never pruned.</summary>
    public IReadOnlyDictionary<(string Source, string Result), long> Counts => _counts;

    public long BytesFromCache => Interlocked.Read(ref _bytesFromCache);

    public long BytesFromUpstream => Interlocked.Read(ref _bytesFromUpstream);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var lastPrune = DateTimeOffset.MinValue;
        var batch = new List<RequestLogEntry>(500);
        try
        {
            while (await _channel.Reader.WaitToReadAsync(stoppingToken))
            {
                while (batch.Count < 500 && _channel.Reader.TryRead(out var entry))
                {
                    batch.Add(entry);
                }

                await WriteBatchAsync(batch);
                batch.Clear();

                if (_time.GetUtcNow() - lastPrune > TimeSpan.FromHours(1))
                {
                    await PruneAsync();
                    lastPrune = _time.GetUtcNow();
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }

        // Flush whatever is left on shutdown.
        while (_channel.Reader.TryRead(out var entry))
        {
            batch.Add(entry);
        }

        await WriteBatchAsync(batch);
    }

    private async Task WriteBatchAsync(List<RequestLogEntry> batch)
    {
        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            await using var connection = _db.Open();
            await using var transaction = connection.BeginTransaction();
            await using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO requests (ts, source, client_ip, method, host, url, status, cache_result, category,
                                      bytes_cache, bytes_upstream, duration_ms, content_type,
                                      tls_sni, tls_version, tls_cipher, tls_alpn, tls_cert, tls_validation,
                                      tls_handshake_ms, device)
                VALUES ($ts, $source, $ip, $method, $host, $url, $status, $result, $category,
                        $bcache, $bup, $duration, $ct,
                        $sni, $tlsver, $cipher, $alpn, $cert, $validation, $handshake, $device)
                """;
            foreach (var e in batch)
            {
                command.Parameters.Clear();
                command.With("$ts", Database.ToUnixMs(e.Timestamp))
                    .With("$source", e.Source)
                    .With("$ip", e.ClientIp)
                    .With("$method", e.Method)
                    .With("$host", e.Host)
                    .With("$url", e.Url)
                    .With("$status", e.Status)
                    .With("$result", e.CacheResult)
                    .With("$category", e.Category.ToString())
                    .With("$bcache", e.BytesFromCache)
                    .With("$bup", e.BytesFromUpstream)
                    .With("$duration", e.DurationMs)
                    .With("$ct", e.ContentType)
                    .With("$sni", e.Tls?.ServerName)
                    .With("$tlsver", e.Tls?.Version)
                    .With("$cipher", e.Tls?.CipherSuite)
                    .With("$alpn", e.Tls?.Alpn)
                    .With("$cert", e.Tls?.CertificateFingerprint)
                    .With("$validation", e.Tls?.Validation)
                    .With("$handshake", e.Tls?.HandshakeMs)
                    .With("$device", e.Device);
                await command.ExecuteNonQueryAsync();
            }

            await transaction.CommitAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to write {Count} request log entries", batch.Count);
        }
    }

    private async Task PruneAsync()
    {
        var cutoff = _time.GetUtcNow() - TimeSpan.FromDays(_options.LogRetentionDays);
        try
        {
            await using var connection = _db.Open();
            await using var command = connection.CreateCommand();
            command.CommandText = "DELETE FROM requests WHERE ts < $cutoff";
            command.With("$cutoff", Database.ToUnixMs(cutoff));
            var deleted = await command.ExecuteNonQueryAsync();
            if (deleted > 0)
            {
                _logger.LogInformation("Pruned {Count} request log entries older than {Cutoff}", deleted, cutoff);
            }
        }
        catch (Exception ex)
        {
            // Escaping would stop the host; the next hour tries again.
            _logger.LogWarning("Pruning the request log failed: {Message}", ex.Message);
        }
    }
}
