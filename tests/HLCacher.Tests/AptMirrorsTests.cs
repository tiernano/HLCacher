using HLCacher.Caching;
using HLCacher.Configuration;
using HLCacher.Upstreams;

namespace HLCacher.Tests;

public class AptMirrorsTests
{
    private const string Deb = "/pool/main/c/curl/curl_8.5.0-2ubuntu10_amd64.deb";

    private static (Uri Upstream, string? SharedKey) Map(string url, AptOptions? options = null)
    {
        var uri = new Uri(url);
        return AptMirrors.Map(uri, CachePolicy.ForProxyRequest(uri), options ?? new AptOptions());
    }

    [Theory]
    [InlineData("http://archive.ubuntu.com/ubuntu" + Deb)]
    [InlineData("http://gb.archive.ubuntu.com/ubuntu" + Deb)]
    [InlineData("http://security.ubuntu.com/ubuntu" + Deb)]
    [InlineData("http://mirror.example/pub/ubuntu" + Deb)]
    public void A_package_from_any_ubuntu_mirror_shares_one_cache_entry(string url)
    {
        var options = new AptOptions { Mirrors = { ["ubuntu"] = ["http://mirror.example/pub/ubuntu/"] } };

        var (upstream, key) = Map(url, options);

        Assert.Equal("apt ubuntu" + Deb, key);
        Assert.Equal(url, upstream.ToString()); // no preferred mirror: fetched from where the client asked
    }

    [Fact]
    public void Debian_archives_and_by_hash_indexes_are_shared_too()
    {
        const string byHash = "/dists/bookworm/main/binary-amd64/by-hash/SHA256/abc123";
        Assert.Equal("apt debian" + byHash, Map("http://deb.debian.org/debian" + byHash).SharedKey);
        Assert.Equal("apt debian" + byHash, Map("http://ftp.uk.debian.org/debian" + byHash).SharedKey);
        Assert.Equal("apt debian-security/pool/x.deb", Map("http://security.debian.org/debian-security/pool/x.deb").SharedKey);
    }

    [Fact]
    public void Proxmox_is_its_own_archive_and_can_use_a_preferred_mirror()
    {
        const string deb = "/pve/pool/pve-no-subscription/p/pve-manager/pve-manager_8.4.1_amd64.deb";
        var options = new AptOptions { Upstreams = { ["proxmox"] = "http://mirror.example/proxmox/debian" } };

        Assert.Equal("apt proxmox" + deb, Map("http://download.proxmox.com/debian" + deb).SharedKey);
        var (upstream, key) = Map("http://download.proxmox.com/debian" + deb, options);
        Assert.Equal("http://mirror.example/proxmox/debian" + deb, upstream.ToString());
        Assert.Equal("apt proxmox" + deb, key);
    }

    [Fact]
    public void Changing_indexes_and_other_hosts_keep_their_own_key()
    {
        Assert.Null(Map("http://gb.archive.ubuntu.com/ubuntu/dists/noble/InRelease").SharedKey);
        Assert.Null(Map("http://ppa.launchpadcontent.net/user/ppa/ubuntu" + Deb).SharedKey);
        Assert.Null(Map("http://example.com/ubuntu" + Deb).SharedKey);
    }

    [Fact]
    public void A_preferred_mirror_fetches_for_every_mirror_of_its_archive_except_security()
    {
        var options = new AptOptions { Upstreams = { ["ubuntu"] = "http://ie.archive.ubuntu.com/ubuntu" } };

        var (upstream, key) = Map("http://gb.archive.ubuntu.com/ubuntu" + Deb, options);
        Assert.Equal("http://ie.archive.ubuntu.com/ubuntu" + Deb, upstream.ToString());
        Assert.Equal("apt ubuntu" + Deb, key);

        // Indexes come from the preferred mirror too, so every client shares its copy (keyed by that URL).
        var (index, indexKey) = Map("http://archive.ubuntu.com/ubuntu/dists/noble/InRelease", options);
        Assert.Equal("http://ie.archive.ubuntu.com/ubuntu/dists/noble/InRelease", index.ToString());
        Assert.Null(indexKey);

        Assert.Equal("http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease",
            Map("http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease", options).Upstream.ToString());
        Assert.Equal("http://example.com/file.iso", Map("http://example.com/file.iso", options).Upstream.ToString());
    }
}
