using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Configuration;
using HLCacher.Devices;
using HLCacher.Tls;
using HLCacher.Upstreams;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace HLCacher.Proxy;

/// <summary>
/// Handles plain-HTTP forward proxy requests (absolute-form, e.g. <c>GET http://host/path HTTP/1.1</c>), and the
/// requests inside an intercepted HTTPS connection (origin-form, <c>GET /path</c>, for the host the CONNECT named).
/// CONNECT requests never get here; <see cref="ConnectTunnel"/> takes them at the connection level.
/// </summary>
public sealed class ForwardProxyMiddleware
{
    public const string HttpClientName = "proxy";

    /// <summary>HttpContext.Items key holding the device id, read by the request log.</summary>
    public const string DeviceItem = "hlcacher.device";

    private readonly CachingFetcher _fetcher;
    private readonly IHttpClientFactory _clients;
    private readonly RequestLogger _requestLog;
    private readonly DeviceStore _devices;
    private readonly HLCacherOptions _options;
    private readonly TimeProvider _time;

    public ForwardProxyMiddleware(
        RequestDelegate _,
        CachingFetcher fetcher,
        IHttpClientFactory clients,
        RequestLogger requestLog,
        DeviceStore devices,
        IOptions<HLCacherOptions> options,
        TimeProvider time)
    {
        _fetcher = fetcher;
        _clients = clients;
        _requestLog = requestLog;
        _devices = devices;
        _options = options.Value;
        _time = time;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        var intercepted = context.Features.Get<InterceptedTls>();
        Uri? target;
        string source;
        if (intercepted is not null)
        {
            // Always the host the client CONNECTed to and HLCacher checked, whatever the Host header says.
            source = Sources.Intercept;
            intercepted.CountRequest();
            context.Items[DeviceItem] = intercepted.Device.Id;
            if (rawTarget is null || !rawTarget.StartsWith('/') || !Uri.TryCreate(intercepted.BaseUri, rawTarget, out target))
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }
        }
        else
        {
            source = Sources.Proxy;
            var device = _devices.Resolve(
                ProxyUser.FromHeader(context.Request.Headers[HeaderNames.ProxyAuthorization]),
                context.Connection.LocalPort,
                CachingFetcher.ClientIp(context));
            _devices.Touch(device);
            context.Items[DeviceItem] = device.Id;
            if (!Uri.TryCreate(rawTarget, UriKind.Absolute, out target))
            {
                target = null;
            }
        }

        if (target is null || (intercepted is null && target.Scheme != Uri.UriSchemeHttp))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync(
                "This is the HLCacher proxy port. Configure it as an HTTP proxy (http_proxy=http://<host>:<port>); " +
                "the dashboard is on the web port.\n");
            return;
        }

        if (!_options.AllowLoopbackTargets && ProxyTargets.IsLoopback(target.Host))
        {
            context.Response.StatusCode = StatusCodes.Status502BadGateway;
            await context.Response.WriteAsync(ProxyTargets.LoopbackMessage);
            _requestLog.Log(new RequestLogEntry(
                _time.GetUtcNow(), source, CachingFetcher.ClientIp(context), context.Request.Method, target.Host,
                target.ToString(), StatusCodes.Status502BadGateway, CacheResults.Error, TrafficCategory.Generic, 0, 0, 0, null,
                Device: context.Items[DeviceItem] as string));
            return;
        }

        if (context.Request.Headers.Via.Any(v => v?.Contains(HeaderUtil.ViaToken, StringComparison.OrdinalIgnoreCase) == true))
        {
            context.Response.StatusCode = StatusCodes.Status508LoopDetected;
            return;
        }

        var rule = RuleFor(target, context.Request.Headers);
        var (upstream, sharedKey) = AptMirrors.Map(target, rule, _options.Apt);
        var client = _clients.CreateClient(HttpClientName);
        var request = new UpstreamRequest(
            sharedKey ?? CacheKeyFor(upstream),
            upstream,
            rule,
            source,
            (method, forCacheFill) => CreateRequest(context, upstream, method, forCacheFill),
            (message, ct) => client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct));

        await _fetcher.ServeAsync(context, request);
    }

    /// <summary>The cache rule for a request; one carrying credentials is never cached, whatever the URL.</summary>
    public static CacheRule RuleFor(Uri target, IHeaderDictionary headers)
    {
        var rule = CachePolicy.ForProxyRequest(target);
        return headers.ContainsKey(HeaderNames.Authorization) || headers.ContainsKey(HeaderNames.Cookie)
            ? rule with { Mode = CacheMode.Bypass }
            : rule;
    }

    /// <summary>Normalised cache key: lower-case scheme and host, default port dropped, fragment ignored.</summary>
    public static string CacheKeyFor(Uri uri) =>
        "GET " + uri.GetComponents(UriComponents.SchemeAndServer | UriComponents.PathAndQuery, UriFormat.UriEscaped);

    private static HttpRequestMessage CreateRequest(HttpContext context, Uri target, HttpMethod method, bool forCacheFill)
    {
        var message = new HttpRequestMessage(method, target);
        // HTTP/2 requests stream a body without Content-Length or Transfer-Encoding; Kestrel knows either way.
        var hasBody = context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody
            ?? (context.Request.ContentLength > 0 || context.Request.Headers.TransferEncoding.Count > 0);
        if (!forCacheFill && hasBody)
        {
            message.Content = new StreamContent(context.Request.Body);
        }

        HeaderUtil.CopyRequestHeaders(context.Request, message, forCacheFill);
        message.Headers.TryAddWithoutValidation(HeaderNames.Via, HeaderUtil.ViaToken);
        return message;
    }
}
