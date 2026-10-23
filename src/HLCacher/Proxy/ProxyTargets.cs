using System.Net;

namespace HLCacher.Proxy;

public static class ProxyTargets
{
    public const string LoopbackMessage =
        "HLCacher can't reach your machine's localhost: it resolves to the proxy itself. " +
        "Add localhost, 127.0.0.1 and ::1 to your proxy bypass list (no_proxy).\n";

    /// <summary>True for localhost names and loopback addresses (127.0.0.0/8, ::1).</summary>
    public static bool IsLoopback(string host)
    {
        host = host.Trim('[', ']').TrimEnd('.');
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(host, out var address) &&
            IPAddress.IsLoopback(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address);
    }
}
