using Microsoft.Extensions.Primitives;

namespace HLCacher.Caching;

public static class HeaderUtil
{
    public const string ViaToken = "1.1 hlcacher";

    private static readonly HashSet<string> HopByHop = new(StringComparer.OrdinalIgnoreCase)
    {
        "Connection",
        "Keep-Alive",
        "Proxy-Authenticate",
        "Proxy-Authorization",
        "Proxy-Connection",
        "TE",
        "Trailer",
        "Transfer-Encoding",
        "Upgrade",
    };

    // Request headers that would make an upstream response unsuitable for sharing between clients.
    private static readonly HashSet<string> NotForCacheFill = new(StringComparer.OrdinalIgnoreCase)
    {
        "Range",
        "If-Range",
        "If-Match",
        "If-None-Match",
        "If-Modified-Since",
        "If-Unmodified-Since",
        "Accept-Encoding",
        "Cookie",
    };

    // Response headers kept with a cached body and replayed on every hit.
    private static readonly string[] Stored =
    [
        "Content-Type",
        "Content-Encoding",
        "Content-Disposition",
        "Content-Language",
        "ETag",
        "Last-Modified",
        "Docker-Content-Digest",
        "Docker-Distribution-Api-Version",
    ];

    // Stored headers the file result writes itself on a hit.
    private static readonly HashSet<string> SetByFileResult = new(StringComparer.OrdinalIgnoreCase)
    {
        "Content-Type",
        "ETag",
        "Last-Modified",
    };

    public static bool IsHopByHop(string name) => HopByHop.Contains(name);

    /// <summary>Copies client request headers onto an upstream request.</summary>
    public static void CopyRequestHeaders(HttpRequest from, HttpRequestMessage to, bool forCacheFill)
    {
        foreach (var (name, values) in from.Headers)
        {
            if (IsHopByHop(name) || name.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (forCacheFill && NotForCacheFill.Contains(name))
            {
                continue;
            }

            if (name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase))
            {
                to.Content?.Headers.TryAddWithoutValidation(name, (IEnumerable<string>)values!);
                continue;
            }

            to.Headers.TryAddWithoutValidation(name, (IEnumerable<string>)values!);
        }
    }

    /// <summary>Copies an upstream response's status and headers to the client response.</summary>
    public static void CopyResponseHeaders(HttpResponseMessage from, HttpResponse to)
    {
        to.StatusCode = (int)from.StatusCode;
        foreach (var (name, values) in from.Headers.Concat(from.Content.Headers))
        {
            if (!IsHopByHop(name))
            {
                to.Headers[name] = values.ToArray();
            }
        }
    }

    public static Dictionary<string, string[]> SelectStoredHeaders(HttpResponseMessage response)
    {
        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in Stored)
        {
            if (response.Headers.TryGetValues(name, out var values) ||
                response.Content.Headers.TryGetValues(name, out values))
            {
                headers[name] = values.ToArray();
            }
        }

        return headers;
    }

    public static void ApplyStoredHeaders(IReadOnlyDictionary<string, string[]> headers, HttpResponse to)
    {
        foreach (var (name, values) in headers)
        {
            if (!SetByFileResult.Contains(name))
            {
                to.Headers[name] = new StringValues(values);
            }
        }
    }
}
