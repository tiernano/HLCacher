using HLCacher.Caching.Blobs;

namespace HLCacher.Caching;

public static class SettingsEndpoints
{
    public static void MapSettingsApi(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/settings");

        api.MapGet("/", (CacheSettingsStore settings, CacheStore cache, CancellationToken ct) => Describe(settings, cache, ct));

        api.MapPut("/", async (CacheSettings request, CacheSettingsService service, CacheSettingsStore settings, CacheStore cache, CancellationToken ct) =>
        {
            var error = await service.UpdateAsync(service.WithCurrentSecret(Normalize(request)), ct);
            return error is null ? Results.Ok(await Describe(settings, cache, ct)) : Results.BadRequest(new { error });
        });

        api.MapPost("/reset", async (CacheSettingsService service, CacheSettingsStore settings, CacheStore cache, CancellationToken ct) =>
        {
            var error = await service.ResetAsync(ct);
            return error is null ? Results.Ok(await Describe(settings, cache, ct)) : Results.BadRequest(new { error });
        });

        api.MapPost("/test-storage", async (CacheSettings request, CacheSettingsService service, CancellationToken ct) =>
        {
            var error = await service.TestStorageAsync(service.WithCurrentSecret(Normalize(request)), ct);
            return error is null ? Results.Ok(new { ok = true }) : Results.BadRequest(new { error });
        });
    }

    private static CacheSettings Normalize(CacheSettings request) => request with
    {
        Backend = (request.Backend ?? "").Trim().ToLowerInvariant(),
        S3 = request.S3 ?? new S3Settings(),
    };

    private static async Task<object> Describe(CacheSettingsStore settings, CacheStore cache, CancellationToken ct)
    {
        var (entries, bytes) = await cache.GetTotalsAsync(ct);
        var blobs = cache.Blobs;
        return new
        {
            // The secret never leaves the server: the dashboard has no login.
            Settings = Mask(settings.Current),
            Defaults = Mask(settings.Defaults),
            settings.IsCustomized,
            SecretKeySet = !string.IsNullOrEmpty(settings.Current.S3.SecretKey),
            Storage = new
            {
                blobs.Kind,
                blobs.Description,
                AvailableBytes = (blobs as LocalBlobStore)?.AvailableBytes(),
            },
            Usage = new { Entries = entries, Bytes = bytes },
        };
    }

    private static CacheSettings Mask(CacheSettings settings) => settings with { S3 = settings.S3 with { SecretKey = null } };
}
