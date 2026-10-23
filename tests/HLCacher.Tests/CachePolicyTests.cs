using System.Net;
using System.Net.Http.Headers;
using HLCacher.Caching;
using HLCacher.Proxy;
using Microsoft.AspNetCore.Http;

namespace HLCacher.Tests;

public class CachePolicyTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 23, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("http://archive.ubuntu.com/ubuntu/pool/main/c/curl/curl_8.5.0-2ubuntu10_amd64.deb", CacheMode.Immutable)]
    [InlineData("http://deb.debian.org/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/abc123", CacheMode.Immutable)]
    [InlineData("http://archive.ubuntu.com/ubuntu/dists/noble/InRelease", CacheMode.Revalidate)]
    [InlineData("http://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz", CacheMode.Revalidate)]
    public void Apt_urls_are_classified(string url, CacheMode expected)
    {
        var rule = CachePolicy.ForProxyRequest(new Uri(url));

        Assert.Equal(TrafficCategory.Apt, rule.Category);
        Assert.Equal(expected, rule.Mode);
    }

    [Theory]
    [InlineData("http://download.windowsupdate.com/c/msdownload/update/software/secu/2026/10/windows11.0-kb5040000-x64.cab", CacheMode.Immutable)]
    [InlineData("http://7.tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/abc/foo.psf", CacheMode.Immutable)]
    [InlineData("http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab", CacheMode.Immutable)]
    [InlineData("http://fe2.update.microsoft.com/v6/ClientWebService/client.asmx", CacheMode.Bypass)]
    public void Windows_update_urls_are_classified(string url, CacheMode expected)
    {
        var rule = CachePolicy.ForProxyRequest(new Uri(url));

        Assert.Equal(TrafficCategory.WindowsUpdate, rule.Category);
        Assert.Equal(expected, rule.Mode);
    }

    [Theory]
    [InlineData("http://archive.ubuntu.com/ubuntu/pool/main/c/curl/curl_8.5.0-2ubuntu10_amd64.deb", "Authorization")]
    [InlineData("http://raw.githubusercontent.com/org/private/main/secret.env", "Authorization")]
    [InlineData("http://example.com/page", "Authorization")]
    [InlineData("http://example.com/page", "Cookie")]
    [InlineData("http://download.windowsupdate.com/c/msdownload/update/software/secu/2026/10/x.cab", "Cookie")]
    public void Requests_with_credentials_are_never_cached(string url, string header)
    {
        var headers = new HeaderDictionary { [header] = "secret" };

        Assert.Equal(CacheMode.Bypass, ForwardProxyMiddleware.RuleFor(new Uri(url), headers).Mode);
        Assert.NotEqual(CacheMode.Bypass, ForwardProxyMiddleware.RuleFor(new Uri(url), new HeaderDictionary()).Mode);
    }

    [Fact]
    public void Other_urls_use_standard_http_caching()
    {
        var rule = CachePolicy.ForProxyRequest(new Uri("http://example.com/file.iso"));

        Assert.Equal(CacheRule.Standard(TrafficCategory.Generic), rule);
    }

    [Theory]
    [InlineData("github.com", "/cli/cli/releases/download/v2.60.0/gh_2.60.0_linux_amd64.tar.gz", CacheMode.Immutable)]
    [InlineData("github.com", "/owner/repo/archive/refs/tags/v1.0.tar.gz", CacheMode.Revalidate)]
    [InlineData("github.com", "/owner/repo/archive/0123456789abcdef0123456789abcdef01234567.zip", CacheMode.Immutable)]
    [InlineData("raw.githubusercontent.com", "/owner/repo/main/install.sh", CacheMode.Revalidate)]
    [InlineData("raw.githubusercontent.com", "/owner/repo/0123456789abcdef0123456789abcdef01234567/install.sh", CacheMode.Immutable)]
    [InlineData("github.com", "/owner/repo", CacheMode.Standard)]
    public void GitHub_paths_are_classified(string host, string path, CacheMode expected)
    {
        Assert.Equal(expected, CachePolicy.ForGitHub(host, path).Mode);
    }

    [Theory]
    [InlineData(true, "sha256:abc", CacheMode.Immutable)]
    [InlineData(false, "sha256:abc", CacheMode.Immutable)]
    [InlineData(false, "latest", CacheMode.Revalidate)]
    public void Registry_objects_are_classified(bool isBlob, string reference, CacheMode expected)
    {
        Assert.Equal(expected, CachePolicy.ForRegistry(isBlob, reference).Mode);
    }

    [Fact]
    public void Immutable_rules_ignore_upstream_cache_headers()
    {
        var rule = new CacheRule(TrafficCategory.Apt, CacheMode.Immutable, TimeSpan.FromDays(365));
        using var response = Ok();
        response.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };

        Assert.Equal(TimeSpan.FromDays(365), CachePolicy.Freshness(rule, response, Now));
    }

    [Fact]
    public void Non_200_responses_are_never_stored()
    {
        var rule = new CacheRule(TrafficCategory.Apt, CacheMode.Immutable, TimeSpan.FromDays(365));
        using var response = new HttpResponseMessage(HttpStatusCode.NotFound);

        Assert.Null(CachePolicy.Freshness(rule, response, Now));
    }

    [Fact]
    public void Standard_rule_honours_max_age()
    {
        using var response = Ok();
        response.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromMinutes(10) };

        Assert.Equal(TimeSpan.FromMinutes(10), CachePolicy.Freshness(CacheRule.Standard(TrafficCategory.Generic), response, Now));
    }

    [Theory]
    [InlineData("no-store")]
    [InlineData("private, max-age=600")]
    public void Standard_rule_refuses_uncacheable_responses(string cacheControl)
    {
        using var response = Ok();
        response.Headers.CacheControl = CacheControlHeaderValue.Parse(cacheControl);

        Assert.Null(CachePolicy.Freshness(CacheRule.Standard(TrafficCategory.Generic), response, Now));
    }

    [Fact]
    public void Standard_rule_refuses_responses_setting_cookies()
    {
        using var response = Ok();
        response.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromMinutes(10) };
        response.Headers.Add("Set-Cookie", "session=1");

        Assert.Null(CachePolicy.Freshness(CacheRule.Standard(TrafficCategory.Generic), response, Now));
    }

    [Fact]
    public void Standard_rule_uses_last_modified_heuristic_capped_at_one_day()
    {
        using var recent = Ok();
        recent.Headers.Date = Now;
        recent.Content.Headers.LastModified = Now.AddHours(-10);
        using var old = Ok();
        old.Headers.Date = Now;
        old.Content.Headers.LastModified = Now.AddDays(-365);

        var rule = CacheRule.Standard(TrafficCategory.Generic);
        Assert.Equal(TimeSpan.FromHours(1), CachePolicy.Freshness(rule, recent, Now));
        Assert.Equal(CachePolicy.MaxHeuristicTtl, CachePolicy.Freshness(rule, old, Now));
    }

    [Fact]
    public void Standard_rule_without_freshness_information_is_not_stored()
    {
        using var response = Ok();

        Assert.Null(CachePolicy.Freshness(CacheRule.Standard(TrafficCategory.Generic), response, Now));
    }

    private static HttpResponseMessage Ok() => new(HttpStatusCode.OK) { Content = new ByteArrayContent([]) };

    [Theory]
    [InlineData("Accept", false)]
    [InlineData("*", false)]
    [InlineData("Accept-Encoding, User-Agent", false)]
    [InlineData("Accept-Encoding", true)]
    [InlineData(null, true)]
    public void Responses_that_vary_are_only_stored_when_the_variant_is_accept_encoding(string? vary, bool stored)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromDays(1) };
        if (vary is not null)
        {
            response.Headers.TryAddWithoutValidation("Vary", vary);
        }

        Assert.Equal(stored, CachePolicy.Freshness(CacheRule.Standard(TrafficCategory.Generic), response, Now) is not null);
    }

    [Fact]
    public void A_304_takes_its_freshness_from_its_own_headers()
    {
        var response = new HttpResponseMessage(HttpStatusCode.NotModified);
        response.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromDays(1) };

        Assert.Equal(TimeSpan.FromDays(1), CachePolicy.HeaderFreshness(CacheRule.Standard(TrafficCategory.Generic), response, Now));
        Assert.Null(CachePolicy.Freshness(CacheRule.Standard(TrafficCategory.Generic), response, Now));
    }

}
