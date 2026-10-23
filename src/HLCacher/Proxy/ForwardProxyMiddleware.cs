using HLCacher.Caching;
using HLCacher.Analytics;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Net.Http.Headers;

namespace HLCacher.Proxy;

/// <summary>
/// Handles plain-HTTP forward proxy requests (absolute-form, e.g. <c>GET http://host/path HTTP/1.1</c>).
/// CONNECT requests never get here; <see cref="ConnectTunnel"/> takes them at the connection level.
/// </summary>
public sealed class ForwardProxyMiddleware
{
    public const string HttpClientName = "proxy";

    private readonly CachingFetcher _fetcher;
    private readonly IHttpClientFactory _clients;

    public ForwardProxyMiddleware(RequestDelegate _, CachingFetcher fetcher, IHttpClientFactory clients)
    {
        _fetcher = fetcher;
        _clients = clients;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (!Uri.TryCreate(rawTarget, UriKind.Absolute, out var target) || target.Scheme != Uri.UriSchemeHttp)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync(
                "This is the HLCacher proxy port. Configure it as an HTTP proxy (http_proxy=http://<host>:<port>); " +
                "the dashboard is on the web port.\n");
            return;
        }

        if (context.Request.Headers.Via.Any(v => v?.Contains(HeaderUtil.ViaToken, StringComparison.OrdinalIgnoreCase) == true))
        {
            context.Response.StatusCode = StatusCodes.Status508LoopDetected;
            return;
        }

        var rule = CachePolicy.ForProxyRequest(target);
        if (context.Request.Headers.ContainsKey(HeaderNames.Authorization) && rule.Mode == CacheMode.Standard)
        {
            rule = rule with { Mode = CacheMode.Bypass };
        }

        var client = _clients.CreateClient(HttpClientName);
        var request = new UpstreamRequest(
            CacheKeyFor(target),
            target,
            rule,
            Sources.Proxy,
            (method, forCacheFill) => CreateRequest(context, target, method, forCacheFill),
            (message, ct) => client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct));

        await _fetcher.ServeAsync(context, request);
    }

    /// <summary>Normalised cache key: lower-case scheme and host, default port dropped, fragment ignored.</summary>
    public static string CacheKeyFor(Uri uri) =>
        "GET " + uri.GetComponents(UriComponents.SchemeAndServer | UriComponents.PathAndQuery, UriFormat.UriEscaped);

    private static HttpRequestMessage CreateRequest(HttpContext context, Uri target, HttpMethod method, bool forCacheFill)
    {
        var message = new HttpRequestMessage(method, target);
        var hasBody = context.Request.ContentLength > 0 || context.Request.Headers.TransferEncoding.Count > 0;
        if (!forCacheFill && hasBody)
        {
            message.Content = new StreamContent(context.Request.Body);
        }

        HeaderUtil.CopyRequestHeaders(context.Request, message, forCacheFill);
        message.Headers.TryAddWithoutValidation(HeaderNames.Via, HeaderUtil.ViaToken);
        return message;
    }
}
