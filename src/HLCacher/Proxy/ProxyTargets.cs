using System.Net;
using System.Net.Sockets;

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

        return IPAddress.TryParse(host, out var address) && IsLoopback(address);
    }

    private static bool IsLoopback(IPAddress address) =>
        IPAddress.IsLoopback(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address);

    /// <summary>
    /// Resolves host and connects to it. Unless allowLoopback, a host that resolves to a loopback address is refused
    /// (AccessDenied): checking the name alone lets through names like localtest.me that point at 127.0.0.1.
    /// </summary>
    public static async Task<Socket> ConnectAsync(string host, int port, bool allowLoopback, CancellationToken ct)
    {
        var addresses = await Dns.GetHostAddressesAsync(host.Trim('[', ']'), ct);
        if (!allowLoopback && addresses.Any(IsLoopback))
        {
            throw new SocketException((int)SocketError.AccessDenied);
        }

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(addresses, port, ct);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
