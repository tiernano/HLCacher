using HLCacher.Proxy;
using HLCacher.Upstreams;

namespace HLCacher.Tests;

public class ParsingTests
{
    [Theory]
    [InlineData("CONNECT example.com:443 HTTP/1.1", "example.com", 443)]
    [InlineData("CONNECT [::1]:8443 HTTP/1.1", "::1", 8443)]
    public void Connect_targets_are_parsed(string line, string host, int port)
    {
        Assert.True(ConnectTunnel.TryParseTarget(line, out var parsedHost, out var parsedPort));
        Assert.Equal(host, parsedHost);
        Assert.Equal(port, parsedPort);
    }

    [Theory]
    [InlineData("CONNECT example.com HTTP/1.1")]
    [InlineData("GET http://example.com/ HTTP/1.1")]
    [InlineData("CONNECT example.com:443")]
    public void Invalid_connect_lines_are_rejected(string line)
    {
        Assert.False(ConnectTunnel.TryParseTarget(line, out _, out _));
    }

    [Theory]
    [InlineData("library/nginx/manifests/latest", "library/nginx", false, "latest")]
    [InlineData("grafana/grafana/blobs/sha256:abc123", "grafana/grafana", true, "sha256:abc123")]
    [InlineData("a/b/c/manifests/v1.2.3", "a/b/c", false, "v1.2.3")]
    public void Registry_paths_are_parsed(string path, string repository, bool isBlob, string reference)
    {
        Assert.True(RegistryEndpoints.TryParsePath(path, out var r, out var b, out var reference2));
        Assert.Equal(repository, r);
        Assert.Equal(isBlob, b);
        Assert.Equal(reference, reference2);
    }

    [Theory]
    [InlineData(null, "nginx", "registry-1.docker.io", "library/nginx")]
    [InlineData(null, "grafana/grafana", "registry-1.docker.io", "grafana/grafana")]
    [InlineData("docker.io", "nginx", "registry-1.docker.io", "library/nginx")]
    [InlineData("ghcr.io", "owner/image", "ghcr.io", "owner/image")]
    [InlineData(null, "ghcr.io/owner/image", "ghcr.io", "owner/image")]
    [InlineData(null, "docker.io/nginx", "registry-1.docker.io", "library/nginx")]
    [InlineData("quay.io", "ghcr.io/owner/image", "quay.io", "ghcr.io/owner/image")]
    public void Registry_namespace_or_host_prefix_selects_upstream(string? ns, string repository, string upstream, string rest)
    {
        Assert.Equal((upstream, rest), RegistryEndpoints.ResolveUpstream(ns, repository, "registry-1.docker.io"));
    }

    [Fact]
    public void Proxy_cache_key_normalises_host_and_default_port()
    {
        Assert.Equal(
            ForwardProxyMiddleware.CacheKeyFor(new Uri("http://Example.COM:80/a?b=1")),
            ForwardProxyMiddleware.CacheKeyFor(new Uri("http://example.com/a?b=1#frag")));
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("LOCALHOST.", true)]
    [InlineData("app.localhost", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.1.2.3", true)]
    [InlineData("[::1]", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("192.168.1.10", false)]
    [InlineData("example.com", false)]
    [InlineData("localhost.example.com", false)]
    public void Loopback_targets_are_detected(string host, bool expected)
    {
        Assert.Equal(expected, ProxyTargets.IsLoopback(host));
    }

    [Fact]
    public async Task Connecting_checks_the_resolved_address_not_the_name()
    {
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;

        // "localhost" stands in for any name that resolves to 127.0.0.1.
        var refused = await Assert.ThrowsAsync<System.Net.Sockets.SocketException>(() =>
            ProxyTargets.ConnectAsync("localhost", port, allowLoopback: false, CancellationToken.None));
        Assert.Equal(System.Net.Sockets.SocketError.AccessDenied, refused.SocketErrorCode);

        using var allowed = await ProxyTargets.ConnectAsync("127.0.0.1", port, allowLoopback: true, CancellationToken.None);
        Assert.True(allowed.Connected);
    }
}
