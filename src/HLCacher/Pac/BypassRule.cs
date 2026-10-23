using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace HLCacher.Pac;

public enum BypassKind
{
    /// <summary><c>&lt;local&gt;</c>: hostnames without a dot (e.g. <c>nas</c>).</summary>
    PlainHostnames,

    /// <summary>One exact hostname or IP address.</summary>
    Host,

    /// <summary><c>*.example.com</c>: the domain and everything under it.</summary>
    Domain,

    /// <summary>A shell pattern (<c>*</c>, <c>?</c>) matched against the hostname.</summary>
    Wildcard,

    /// <summary>An IPv4 network in CIDR form, matched against IP-literal hosts.</summary>
    Network,
}

public sealed record BypassRule(BypassKind Kind, string Pattern)
{
    public const string PlainHostnamesToken = "<local>";

    private static readonly Regex HostChars = new("^[a-z0-9.*?_-]+$", RegexOptions.Compiled);

    /// <summary>For <see cref="BypassKind.Network"/>: the network address and dotted mask.</summary>
    public (string Address, string Mask)? Network { get; private init; }

    /// <summary>
    /// Parses a user-entered bypass pattern into its canonical form.
    /// Accepts <c>&lt;local&gt;</c>, hostnames, IP addresses, <c>*.domain</c> / <c>.domain</c>, shell wildcards and IPv4 CIDRs.
    /// </summary>
    public static bool TryParse(string? input, out BypassRule rule, out string error)
    {
        rule = null!;
        error = "";
        var text = (input ?? "").Trim().ToLowerInvariant();

        if (text.Length == 0)
        {
            error = "Enter a hostname, domain, wildcard or network.";
            return false;
        }

        if (text == PlainHostnamesToken)
        {
            rule = new BypassRule(BypassKind.PlainHostnames, text);
            return true;
        }

        if (text.Contains('/'))
        {
            return TryParseNetwork(text, out rule, out error);
        }

        text = text.Trim('[', ']');
        if (IPAddress.TryParse(text, out var address))
        {
            rule = address.AddressFamily == AddressFamily.InterNetwork
                ? NetworkRule(address, 32)
                : new BypassRule(BypassKind.Host, address.ToString());
            return true;
        }

        text = text.TrimEnd('.');
        if (!HostChars.IsMatch(text) || text.Contains(".."))
        {
            error = $"'{input}' isn't a valid hostname, domain or wildcard.";
            return false;
        }

        if (text.StartsWith('.'))
        {
            text = "*" + text;
        }

        if (text.StartsWith("*.") && text.Length > 2 && !text[2..].Contains('*') && !text.Contains('?'))
        {
            rule = new BypassRule(BypassKind.Domain, text);
            return true;
        }

        if (text.Contains('*') || text.Contains('?'))
        {
            if (text.All(c => c is '*' or '?' or '.'))
            {
                error = "That pattern would bypass everything.";
                return false;
            }

            rule = new BypassRule(BypassKind.Wildcard, text);
            return true;
        }

        rule = new BypassRule(BypassKind.Host, text);
        return true;
    }

    private static bool TryParseNetwork(string text, out BypassRule rule, out string error)
    {
        rule = null!;
        error = "";
        var slash = text.IndexOf('/');
        if (!IPAddress.TryParse(text[..slash], out var address) ||
            !int.TryParse(text[(slash + 1)..], out var prefix))
        {
            error = $"'{text}' isn't a valid network. Use CIDR form, e.g. 100.64.0.0/10.";
            return false;
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            error = "IPv6 networks aren't supported in PAC files; add individual IPv6 addresses instead.";
            return false;
        }

        if (prefix is < 1 or > 32)
        {
            error = "The prefix length must be between 1 and 32.";
            return false;
        }

        rule = NetworkRule(address, prefix);
        return true;
    }

    private static BypassRule NetworkRule(IPAddress address, int prefix)
    {
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        var bytes = address.GetAddressBytes();
        var value = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]) & mask;
        var network = ToDotted(value);
        return new BypassRule(BypassKind.Network, $"{network}/{prefix}") { Network = (network, ToDotted(mask)) };
    }

    private static string ToDotted(uint value) =>
        $"{value >> 24}.{(value >> 16) & 0xff}.{(value >> 8) & 0xff}.{value & 0xff}";
}
