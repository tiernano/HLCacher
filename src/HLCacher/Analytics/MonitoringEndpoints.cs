using System.Text;
using HLCacher.Caching;
using HLCacher.Caching.Blobs;
using HLCacher.Storage;

namespace HLCacher.Analytics;

public static class MonitoringEndpoints
{
    public static void MapMonitoring(this IEndpointRouteBuilder app)
    {
        // Healthy means the database answers and, on S3, the bucket does; the cache, log and tunnels depend on them.
        app.MapGet("/healthz", async (Database db, CacheStore store, CancellationToken ct) =>
        {
            var storage = store.Blobs.Kind;
            try
            {
                await using (var connection = db.Open())
                await using (var command = connection.CreateCommand())
                {
                    command.CommandText = "SELECT 1";
                    await command.ExecuteScalarAsync(ct);
                }

                if (store.Blobs is S3BlobStore s3)
                {
                    // A HEAD for an object that never exists: a 404 (false) proves the endpoint, bucket and
                    // credentials work without writing anything on every poll.
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromSeconds(5));
                    await s3.ExistsAsync("healthz", timeout.Token);
                }

                return Results.Ok(new { status = "ok", storage });
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                var error = ex is OperationCanceledException ? "S3 did not answer within 5 seconds." : ex.Message;
                return Results.Json(new { status = "error", storage, error }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        });

        // Prometheus text exposition format, written by hand so it needs no exporter package.
        app.MapGet("/metrics", async (RequestLogger log, CacheStore store, CacheSettingsStore settings, CancellationToken ct) =>
        {
            var (entries, bytes) = await store.GetTotalsAsync(ct);
            var text = new StringBuilder();

            text.AppendLine("# HELP hlcacher_requests_total Requests handled since startup.");
            text.AppendLine("# TYPE hlcacher_requests_total counter");
            foreach (var ((source, result), count) in log.Counts.OrderBy(c => c.Key))
            {
                text.AppendLine($"hlcacher_requests_total{{source=\"{source}\",result=\"{result}\"}} {count}");
            }

            text.AppendLine("# HELP hlcacher_served_bytes_total Bytes served to clients since startup, by where they came from.");
            text.AppendLine("# TYPE hlcacher_served_bytes_total counter");
            text.AppendLine($"hlcacher_served_bytes_total{{from=\"cache\"}} {log.BytesFromCache}");
            text.AppendLine($"hlcacher_served_bytes_total{{from=\"upstream\"}} {log.BytesFromUpstream}");

            Gauge(text, "hlcacher_cache_entries", "Objects in the cache.", entries);
            Gauge(text, "hlcacher_cache_bytes", "Size of the cache.", bytes);
            Gauge(text, "hlcacher_cache_limit_bytes", "Configured maximum cache size.", settings.Current.MaxCacheSizeBytes);

            return Results.Text(text.ToString(), "text/plain; version=0.0.4; charset=utf-8");
        });
    }

    private static void Gauge(StringBuilder text, string name, string help, long value)
    {
        text.AppendLine($"# HELP {name} {help}");
        text.AppendLine($"# TYPE {name} gauge");
        text.AppendLine($"{name} {value}");
    }
}
