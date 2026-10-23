using HLCacher.Pac;

namespace HLCacher.Tests;

public class PacTests
{
    [Theory]
    [InlineData("<local>", BypassKind.PlainHostnames, "<local>")]
    [InlineData("NAS.lan", BypassKind.Host, "nas.lan")]
    [InlineData("router.", BypassKind.Host, "router")]
    [InlineData("*.ts.net", BypassKind.Domain, "*.ts.net")]
    [InlineData(".example.com", BypassKind.Domain, "*.example.com")]
    [InlineData("*printer*", BypassKind.Wildcard, "*printer*")]
    [InlineData("100.64.0.0/10", BypassKind.Network, "100.64.0.0/10")]
    [InlineData("100.100.1.2/10", BypassKind.Network, "100.64.0.0/10")]
    [InlineData("192.168.1.10", BypassKind.Network, "192.168.1.10/32")]
    [InlineData("[::1]", BypassKind.Host, "::1")]
    public void Patterns_are_normalized(string input, BypassKind kind, string pattern)
    {
        Assert.True(BypassRule.TryParse(input, out var rule, out var error), error);
        Assert.Equal(kind, rule.Kind);
        Assert.Equal(pattern, rule.Pattern);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("*")]
    [InlineData("*.*")]
    [InlineData("bad host")]
    [InlineData("a..b")]
    [InlineData("10.0.0.0/33")]
    [InlineData("fd00::/8")]
    [InlineData("http://example.com/")]
    public void Invalid_patterns_are_rejected(string input)
    {
        Assert.False(BypassRule.TryParse(input, out _, out var error));
        Assert.NotEmpty(error);
    }

    [Fact]
    public void Networks_carry_a_dotted_mask()
    {
        Assert.True(BypassRule.TryParse("172.16.0.0/12", out var rule, out _));
        Assert.Equal(("172.16.0.0", "255.240.0.0"), rule.Network);
    }

    [Fact]
    public void No_proxy_lists_hosts_domains_and_networks()
    {
        var rules = new[] { "<local>", "localhost", "*.ts.net", "*printer*", "100.64.0.0/10", "192.168.1.10" }
            .Select(p => { BypassRule.TryParse(p, out var r, out _); return r; });

        Assert.Equal("localhost,.ts.net,100.64.0.0/10,192.168.1.10", PacGenerator.NoProxy(rules));
    }

    [Fact]
    public void Pac_script_contains_rules_and_proxy()
    {
        var rules = new[] { "<local>", "*.ts.net", "100.64.0.0/10" }
            .Select(p => { BypassRule.TryParse(p, out var r, out _); return r; });

        var script = PacGenerator.Generate(rules, "hlcacher.lan:3128", fallbackDirect: true, resolveHostnames: false, DateTimeOffset.UnixEpoch);

        Assert.Contains("function FindProxyForURL(url, host)", script);
        Assert.Contains("var PROXY = \"PROXY hlcacher.lan:3128; DIRECT\";", script);
        Assert.Contains("var BYPASS_PLAIN = true;", script);
        Assert.Contains("var HOSTS = {\"hlcacher.lan\":true};", script);
        Assert.Contains("var DOMAINS = [\".ts.net\"];", script);
        Assert.Contains("var NETWORKS = [[\"100.64.0.0\",\"255.192.0.0\"]];", script);
    }

    [Fact]
    public void Pac_script_proxies_http_and_https_and_sends_other_schemes_direct()
    {
        var script = PacGenerator.Generate([], "hlcacher.lan:3128", fallbackDirect: false, resolveHostnames: false, DateTimeOffset.UnixEpoch);

        Assert.Contains("var SCHEMES = {\"http\": true, \"https\": true, \"ws\": true, \"wss\": true};", script);
        Assert.Contains("if (!SCHEMES.hasOwnProperty(scheme)) return \"DIRECT\";", script);
    }
}
