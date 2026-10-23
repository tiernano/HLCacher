using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using HLCacher.Configuration;
using Microsoft.Extensions.Options;

namespace HLCacher.Upstreams;

/// <summary>
/// Sends requests to an OCI registry, answering its <c>WWW-Authenticate: Bearer</c> challenge with an
/// anonymous (or configured) token and caching tokens per realm and scope.
/// </summary>
public sealed partial class RegistryClient
{
    public const string HttpClientName = "registry";

    private readonly IHttpClientFactory _clients;
    private readonly RegistryOptions _options;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<string, (string Token, DateTimeOffset Expires)> _tokens = new();

    public RegistryClient(IHttpClientFactory clients, IOptions<HLCacherOptions> options, TimeProvider time)
    {
        _clients = clients;
        _options = options.Value.Registry;
        _time = time;
    }

    public async Task<HttpResponseMessage> SendAsync(string registry, string repository, HttpRequestMessage request, CancellationToken ct)
    {
        var client = _clients.CreateClient(HttpClientName);
        var tokenKey = $"{registry}|{repository}";
        if (_tokens.TryGetValue(tokenKey, out var cached) && cached.Expires > _time.GetUtcNow())
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", cached.Token);
        }

        var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }

        var challenge = response.Headers.WwwAuthenticate.FirstOrDefault(h => h.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase));
        if (challenge?.Parameter is null)
        {
            return response;
        }

        var token = await FetchTokenAsync(client, registry, challenge.Parameter, repository, ct);
        if (token is null)
        {
            return response;
        }

        response.Dispose();
        _tokens[tokenKey] = token.Value;

        var retry = Clone(request);
        retry.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Value.Token);
        return await client.SendAsync(retry, HttpCompletionOption.ResponseHeadersRead, ct);
    }

    private async Task<(string Token, DateTimeOffset Expires)?> FetchTokenAsync(
        HttpClient client, string registry, string challenge, string repository, CancellationToken ct)
    {
        var parameters = ChallengeParameterRegex().Matches(challenge)
            .ToDictionary(m => m.Groups["key"].Value.ToLowerInvariant(), m => m.Groups["value"].Value);
        if (!parameters.TryGetValue("realm", out var realm))
        {
            return null;
        }

        var query = new List<string>();
        if (parameters.TryGetValue("service", out var service))
        {
            query.Add("service=" + Uri.EscapeDataString(service));
        }

        var scope = parameters.GetValueOrDefault("scope") ?? $"repository:{repository}:pull";
        query.Add("scope=" + Uri.EscapeDataString(scope));

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Get, $"{realm}?{string.Join('&', query)}");
        if (_options.Username is not null && _options.Password is not null && IsDockerHub(registry))
        {
            var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_options.Username}:{_options.Password}"));
            tokenRequest.Headers.Authorization = new AuthenticationHeaderValue("Basic", basic);
        }

        using var tokenResponse = await client.SendAsync(tokenRequest, ct);
        if (!tokenResponse.IsSuccessStatusCode)
        {
            return null;
        }

        using var json = await JsonDocument.ParseAsync(await tokenResponse.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var root = json.RootElement;
        var token = root.TryGetProperty("token", out var t) ? t.GetString()
            : root.TryGetProperty("access_token", out var at) ? at.GetString()
            : null;
        if (token is null)
        {
            return null;
        }

        var lifetime = root.TryGetProperty("expires_in", out var e) && e.TryGetInt32(out var seconds) ? seconds : 60;

        // Renew a little early so a token never expires mid-pull.
        return (token, _time.GetUtcNow().AddSeconds(Math.Max(lifetime - 15, 10)));
    }

    public static bool IsDockerHub(string registry) =>
        registry is "registry-1.docker.io" or "docker.io" or "index.docker.io";

    private static HttpRequestMessage Clone(HttpRequestMessage request)
    {
        var clone = new HttpRequestMessage(request.Method, request.RequestUri);
        foreach (var (name, values) in request.Headers)
        {
            clone.Headers.TryAddWithoutValidation(name, values);
        }

        return clone;
    }

    [GeneratedRegex("""(?<key>\w+)="(?<value>[^"]*)"\s*""")]
    private static partial Regex ChallengeParameterRegex();
}
