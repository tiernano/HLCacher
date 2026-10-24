using System.Text.RegularExpressions;
using HLCacher.Analytics;
using HLCacher.Caching;
using HLCacher.Configuration;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace HLCacher.Upstreams;

/// <summary>
/// Pull-through registry mirror implementing the read side of the OCI distribution API.
/// Docker uses it via <c>registry-mirrors</c>; containerd adds <c>?ns=&lt;registry&gt;</c>, which selects the upstream.
/// Plain Docker can reach other registries by naming them first: <c>docker pull hlcacher:8080/ghcr.io/owner/image</c>.
/// </summary>
public static partial class RegistryEndpoints
{
    public static void MapRegistryMirror(this IEndpointRouteBuilder app)
    {
        app.MapGet("/v2/", (HttpContext context) =>
        {
            context.Response.Headers["Docker-Distribution-Api-Version"] = "registry/2.0";
            return Results.Json(new { });
        });

        app.MapMethods("/v2/{**path}", [HttpMethods.Get, HttpMethods.Head], HandleAsync);
    }

    public static bool TryParsePath(string path, out string repository, out bool isBlob, out string reference)
    {
        var match = PathRegex().Match(path);
        repository = match.Groups["name"].Value;
        isBlob = match.Groups["kind"].Value == "blobs";
        reference = match.Groups["ref"].Value;
        return match.Success;
    }

    /// <summary>
    /// The registry serving a request and the repository on it. containerd's ns wins; otherwise a first path segment
    /// with a dot is a registry host ("ghcr.io/owner/image"). Docker Hub namespaces can't contain dots, so no Hub
    /// repository is mistaken for one.
    /// </summary>
    public static (string Upstream, string Repository) ResolveUpstream(string? ns, string repository, string defaultUpstream)
    {
        if (string.IsNullOrEmpty(ns) && repository.IndexOf('/') is var slash and > 0 && repository[..slash].Contains('.'))
        {
            ns = repository[..slash];
            repository = repository[(slash + 1)..];
        }

        var upstream = ns switch
        {
            null or "" => defaultUpstream,
            "docker.io" or "index.docker.io" => "registry-1.docker.io",
            _ => ns,
        };
        return (upstream, RegistryClient.IsDockerHub(upstream) && !repository.Contains('/') ? "library/" + repository : repository);
    }

    private static async Task HandleAsync(
        HttpContext context,
        string path,
        CachingFetcher fetcher,
        RegistryClient registry,
        IOptions<HLCacherOptions> options)
    {
        if (!TryParsePath(path, out var repository, out var isBlob, out var reference))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            await context.Response.WriteAsJsonAsync(new { errors = new[] { new { code = "NAME_UNKNOWN", message = "unsupported path" } } });
            return;
        }

        (var upstream, repository) = ResolveUpstream(context.Request.Query["ns"], repository, options.Value.Registry.DefaultUpstream);

        var url = new Uri($"https://{upstream}/v2/{repository}/{(isBlob ? "blobs" : "manifests")}/{reference}");
        var accept = context.Request.Headers.Accept.ToString();

        // Blobs are content-addressed, so one copy serves every repository on that registry.
        // Manifests by tag can differ by Accept (single-arch vs index), so the Accept list is part of the key.
        var key = isBlob
            ? $"oci {upstream} blob {reference}"
            : reference.StartsWith("sha256:", StringComparison.Ordinal)
                ? $"oci {upstream} {repository} manifest {reference}"
                : $"oci {upstream} {repository} manifest {reference} accept={NormaliseAccept(accept)}";

        var request = new UpstreamRequest(
            key,
            url,
            CachePolicy.ForRegistry(isBlob, reference),
            Sources.Registry,
            (method, forCacheFill) =>
            {
                var message = new HttpRequestMessage(method, url);
                if (!string.IsNullOrEmpty(accept))
                {
                    message.Headers.TryAddWithoutValidation(HeaderNames.Accept, accept);
                }

                if (!forCacheFill && context.Request.Headers.Range is { Count: > 0 } range)
                {
                    message.Headers.TryAddWithoutValidation(HeaderNames.Range, (IEnumerable<string>)range!);
                }

                return message;
            },
            (message, ct) => registry.SendAsync(upstream, repository, message, ct));

        await fetcher.ServeAsync(context, request);
    }

    private static string NormaliseAccept(string accept) =>
        string.Join(',', accept.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(a => a.Split(';')[0].Trim())
            .Order(StringComparer.Ordinal));

    [GeneratedRegex("^(?<name>[a-z0-9]+(?:[._/-][a-z0-9]+)*)/(?<kind>manifests|blobs)/(?<ref>[A-Za-z0-9_+.:=-]+)$")]
    private static partial Regex PathRegex();
}
