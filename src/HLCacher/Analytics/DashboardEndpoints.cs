using HLCacher.Caching;

namespace HLCacher.Analytics;

public static class DashboardEndpoints
{
    public static void MapDashboardApi(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api");

        api.MapGet("/stats/summary", (AnalyticsQueries q, int? hours, CancellationToken ct) =>
            q.GetSummaryAsync(Window(hours), ct));

        api.MapGet("/stats/timeseries", (AnalyticsQueries q, int? hours, CancellationToken ct) =>
            q.GetTimeSeriesAsync(Window(hours), ct));

        api.MapGet("/stats/categories", (AnalyticsQueries q, int? hours, CancellationToken ct) =>
            q.GetByCategoryAsync(Window(hours), ct));

        api.MapGet("/stats/hosts", (AnalyticsQueries q, int? hours, int? limit, CancellationToken ct) =>
            q.GetByHostAsync(Window(hours), Limit(limit, 20), ct));

        api.MapGet("/stats/clients", (AnalyticsQueries q, int? hours, int? limit, CancellationToken ct) =>
            q.GetByClientAsync(Window(hours), Limit(limit, 20), ct));

        api.MapGet("/requests", (AnalyticsQueries q, int? limit, string? search, CancellationToken ct) =>
            q.GetRecentAsync(Limit(limit, 100), ct, search));

        api.MapGet("/cache/entries", async (CacheStore store, string? order, int? limit, CancellationToken ct) =>
            (await store.ListAsync(order ?? "size", Limit(limit, 100), ct)).Select(e => new
            {
                e.Url,
                e.Size,
                e.ContentType,
                Category = e.Category.ToString(),
                e.StoredAt,
                e.ExpiresAt,
                e.LastAccess,
                e.Hits,
            }));
    }

    private static int Window(int? hours) => Math.Clamp(hours ?? 24, 1, 24 * 90);

    private static int Limit(int? limit, int fallback) => Math.Clamp(limit ?? fallback, 1, 1000);
}
