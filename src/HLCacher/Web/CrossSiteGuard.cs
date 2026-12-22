namespace HLCacher.Web;

/// <summary>
/// Refuses dashboard API writes sent by a browser from another site. The dashboard has no login, so without this
/// any page a LAN user opens could change settings or empty the cache. Browsers send <c>Origin</c> on every
/// non-GET request; tools such as curl send none and are let through.
/// </summary>
public static class CrossSiteGuard
{
    public static IApplicationBuilder UseCrossSiteGuard(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            var request = context.Request;
            if (!IsAllowed(request.Method, request.Path, request.Headers.Origin.ToString(), request.Host.Value))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new { error = "Cross-site requests to the API are refused." });
                return;
            }
            await next(context);
        });

    public static bool IsAllowed(string method, PathString path, string? origin, string? host)
    {
        if (HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method)
            || !path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrEmpty(origin))
        {
            return true;
        }

        // "null" (sandboxed frames, file:// pages) fails to parse and is refused.
        return Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            && !string.IsNullOrEmpty(host)
            && string.Equals(uri.Authority, host, StringComparison.OrdinalIgnoreCase);
    }
}
