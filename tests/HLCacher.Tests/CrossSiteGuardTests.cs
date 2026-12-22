using HLCacher.Web;

namespace HLCacher.Tests;

public class CrossSiteGuardTests
{
    [Theory]
    [InlineData("POST", "/api/settings/reset", null, true)]                           // curl, scripts
    [InlineData("POST", "/api/settings/reset", "http://hlcacher:8080", true)]        // the dashboard itself
    [InlineData("PUT", "/api/settings", "http://HLCacher:8080", true)]
    [InlineData("POST", "/api/settings/reset", "https://evil.example", false)]
    [InlineData("DELETE", "/api/bypass/3", "http://hlcacher:9999", false)]           // same host, other port
    [InlineData("POST", "/api/devices/user:me/retry", "null", false)]
    [InlineData("GET", "/api/requests", "https://evil.example", true)]               // reads stay open
    [InlineData("POST", "/v2/library/alpine/blobs/uploads/", "https://evil.example", true)]
    public void Only_same_origin_browser_writes_reach_the_api(string method, string path, string? origin, bool allowed) =>
        Assert.Equal(allowed, CrossSiteGuard.IsAllowed(method, path, origin, "hlcacher:8080"));
}
