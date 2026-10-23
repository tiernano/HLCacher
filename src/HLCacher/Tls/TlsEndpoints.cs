using HLCacher.Analytics;

namespace HLCacher.Tls;

public static class TlsEndpoints
{
    public static void MapTlsApi(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api");

        // One request with its TLS details. A tunnel row usually has no certificate of its own (TLS 1.3), so the
        // host's latest known state (from a probe or an older connection) comes with it.
        api.MapGet("/requests/{id:long}", async (long id, AnalyticsQueries q, TlsStore store, CancellationToken ct) =>
        {
            var request = await q.GetRequestAsync(id, ct);
            if (request is null)
            {
                return Results.NotFound();
            }

            var certificate = request.Tls?.CertificateFingerprint is { } fp ? await store.GetCertificateAsync(fp, ct) : null;
            var host = request.Tls is null ? null : await store.GetHostAsync(HostKeyOf(request), ct);
            return Results.Ok(new { request, certificate, host });
        });

        api.MapGet("/tls/hosts", (TlsStore store, string? filter, int? limit, CancellationToken ct) =>
            store.ListHostsAsync(filter, Math.Clamp(limit ?? 500, 1, 5000), ct));

        api.MapGet("/tls/certificates/{fingerprint}", async (string fingerprint, TlsStore store, CancellationToken ct) =>
            await store.GetCertificateAsync(fingerprint.ToLowerInvariant(), ct) is { } certificate
                ? Results.Ok(certificate)
                : Results.NotFound());

        api.MapGet("/stats/tls", async (AnalyticsQueries q, TlsStore store, int? hours, CancellationToken ct) =>
        {
            var versions = await q.GetByTlsVersionAsync(Math.Clamp(hours ?? 24, 1, 24 * 90), ct);
            var issuers = await store.GetIssuersAsync(10, ct);
            return new
            {
                versions = versions.Select(v => new { v.Name, v.Requests }),
                issuers = issuers.Select(i => new { i.Issuer, i.Hosts }),
            };
        });
    }

    // Tunnel URLs are https://host/ or https://host:port/.
    private static string HostKeyOf(RequestLogEntry request) =>
        Uri.TryCreate(request.Url, UriKind.Absolute, out var uri)
            ? TlsStore.HostKey(uri.IdnHost, uri.Port)
            : request.Host;
}
