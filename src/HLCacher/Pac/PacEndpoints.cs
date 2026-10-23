using HLCacher.Configuration;
using Microsoft.Extensions.Options;

namespace HLCacher.Pac;

public static class PacEndpoints
{
    public sealed record AddBypassRequest(string? Pattern, string? Note);

    public static void MapPac(this IEndpointRouteBuilder app)
    {
        // wpad.dat is the name browsers look for with WPAD auto-discovery (http://wpad/wpad.dat).
        app.MapGet("/proxy.pac", ServePac);
        app.MapGet("/wpad.dat", ServePac);

        var api = app.MapGroup("/api/bypass");

        api.MapGet("/", async (BypassStore store, HttpContext context, IOptions<HLCacherOptions> options, CancellationToken ct) =>
        {
            var entries = await store.ListAsync(ct);
            var rules = entries.Select(Parse).OfType<BypassRule>();
            var baseUrl = $"{context.Request.Scheme}://{context.Request.Host}";
            return new
            {
                Entries = entries,
                ProxyAddress = ProxyAddress(context, options.Value),
                PacUrl = $"{baseUrl}/proxy.pac",
                WpadUrl = $"{baseUrl}/wpad.dat",
                NoProxy = PacGenerator.NoProxy(rules),
                options.Value.Pac.ResolveHostnames,
            };
        });

        api.MapPost("/", async (AddBypassRequest request, BypassStore store, CancellationToken ct) =>
        {
            if (!BypassRule.TryParse(request.Pattern, out var rule, out var error))
            {
                return Results.BadRequest(new { error });
            }

            var entry = await store.AddAsync(rule, request.Note, ct);
            return entry is null
                ? Results.Conflict(new { error = $"{rule.Pattern} is already in the list." })
                : Results.Created($"/api/bypass/{entry.Id}", entry);
        });

        api.MapDelete("/{id:long}", async (long id, BypassStore store, CancellationToken ct) =>
            await store.DeleteAsync(id, ct) ? Results.NoContent() : Results.NotFound());

        api.MapPost("/restore-defaults", async (BypassStore store, CancellationToken ct) =>
        {
            await store.RestoreDefaultsAsync(ct);
            return Results.NoContent();
        });
    }

    private static async Task<IResult> ServePac(
        HttpContext context,
        BypassStore store,
        IOptions<HLCacherOptions> options,
        TimeProvider time,
        CancellationToken ct)
    {
        var entries = await store.ListAsync(ct);
        var pac = options.Value.Pac;
        var script = PacGenerator.Generate(
            entries.Select(Parse).OfType<BypassRule>(),
            ProfileAddress(ProxyAddress(context, options.Value), context.Request.Query["mode"], options.Value),
            pac.FallbackDirect,
            pac.ResolveHostnames,
            time.GetUtcNow());

        // Clients should pick up list changes without a restart.
        context.Response.Headers.CacheControl = "no-cache";
        return Results.Text(script, PacGenerator.ContentType);
    }

    /// <summary>
    /// /proxy.pac?mode=all points the client at the profile port with that TLS mode, so a device whose system
    /// settings only take a PAC URL can still pick its mode when HLCacher can't tell devices apart.
    /// </summary>
    public static string ProfileAddress(string address, string? mode, HLCacherOptions options)
    {
        if (string.IsNullOrEmpty(mode))
        {
            return address;
        }

        var profile = options.Tls.ProfilePorts.FirstOrDefault(p => p.Value.ToString().Equals(mode, StringComparison.OrdinalIgnoreCase));
        var colon = address.LastIndexOf(':');
        return profile.Key > 0 && colon > 0 ? $"{address[..colon]}:{profile.Key}" : address;
    }

    private static BypassRule? Parse(BypassEntry entry) =>
        BypassRule.TryParse(entry.Pattern, out var rule, out _) ? rule : null;

    private static string ProxyAddress(HttpContext context, HLCacherOptions options) =>
        string.IsNullOrWhiteSpace(options.Pac.ProxyAddress)
            ? $"{context.Request.Host.Host}:{options.ProxyPort}"
            : options.Pac.ProxyAddress.Trim();
}
