using System.Net.Http.Headers;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Configuration;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace HLCacher.Upstreams;

/// <summary>
/// Pull-through mirrors for GitHub downloads:
/// <c>/github/&lt;path&gt;</c> for https://github.com/&lt;path&gt; (release assets, archives) and
/// <c>/github-raw/&lt;path&gt;</c> for https://raw.githubusercontent.com/&lt;path&gt;.
/// GitHub redirects downloads to short-lived signed URLs; those are followed here and the result is cached
/// under the original, stable URL.
/// </summary>
public static class GitHubEndpoints
{
    public const string HttpClientName = "github";

    public static void MapGitHubMirror(this IEndpointRouteBuilder app)
    {
        app.MapMethods("/github/{**path}", [HttpMethods.Get, HttpMethods.Head],
            (HttpContext context, string path, CachingFetcher fetcher, IHttpClientFactory clients, IOptions<HLCacherOptions> options) =>
                HandleAsync(context, "github.com", path, fetcher, clients, options.Value.GitHub));

        app.MapMethods("/github-raw/{**path}", [HttpMethods.Get, HttpMethods.Head],
            (HttpContext context, string path, CachingFetcher fetcher, IHttpClientFactory clients, IOptions<HLCacherOptions> options) =>
                HandleAsync(context, "raw.githubusercontent.com", path, fetcher, clients, options.Value.GitHub));
    }

    private static Task HandleAsync(
        HttpContext context,
        string host,
        string path,
        CachingFetcher fetcher,
        IHttpClientFactory clients,
        GitHubOptions options)
    {
        var url = new UriBuilder(Uri.UriSchemeHttps, host) { Path = "/" + path, Query = context.Request.QueryString.Value }.Uri;
        var client = clients.CreateClient(HttpClientName);
        var request = new UpstreamRequest(
            "GET " + url.GetComponents(UriComponents.SchemeAndServer | UriComponents.PathAndQuery, UriFormat.UriEscaped),
            url,
            CachePolicy.ForGitHub(host, url.AbsolutePath),
            Sources.GitHub,
            (method, forCacheFill) =>
            {
                var message = new HttpRequestMessage(method, url);
                message.Headers.UserAgent.ParseAdd("HLCacher/1.0");
                if (options.Token is not null)
                {
                    message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", options.Token);
                }

                if (!forCacheFill && context.Request.Headers.Range is { Count: > 0 } range)
                {
                    message.Headers.TryAddWithoutValidation(HeaderNames.Range, (IEnumerable<string>)range!);
                }

                return message;
            },
            (message, ct) => client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct));

        return fetcher.ServeAsync(context, request);
    }
}
