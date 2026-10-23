using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace HLCacher.Pac;

/// <summary>
/// Matches host names against <see cref="BypassRule"/> patterns on the server side, with the same meaning the
/// PAC file gives them: exact hosts, <c>*.domain</c> (the domain and everything under it), shell wildcards,
/// IPv4 networks (IP-literal hosts only) and plain hostnames.
/// </summary>
public sealed class HostMatcher
{
    private readonly HashSet<string> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _domains = [];
    private readonly List<Regex> _wildcards = [];
    private readonly List<(uint Network, uint Mask)> _networks = [];
    private readonly bool _plainHostnames;

    public HostMatcher(IEnumerable<BypassRule> rules)
    {
        foreach (var rule in rules)
        {
            switch (rule.Kind)
            {
                case BypassKind.PlainHostnames:
                    _plainHostnames = true;
                    break;
                case BypassKind.Host:
                    _hosts.Add(rule.Pattern);
                    break;
                case BypassKind.Domain:
                    _domains.Add(rule.Pattern[2..]);
                    break;
                case BypassKind.Wildcard:
                    _wildcards.Add(new Regex(
                        "^" + Regex.Escape(rule.Pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
                    break;
                case BypassKind.Network when rule.Network is { } network:
                    _networks.Add((ToUInt(IPAddress.Parse(network.Address)), ToUInt(IPAddress.Parse(network.Mask))));
                    break;
            }
        }
    }

    public static HostMatcher Empty { get; } = new([]);

    public static HostMatcher FromPatterns(IEnumerable<string> patterns) =>
        new(patterns.Select(p => BypassRule.TryParse(p, out var rule, out _) ? rule : null).OfType<BypassRule>());

    public bool Matches(string host)
    {
        host = host.Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        if (_hosts.Contains(host))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var address))
        {
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                var value = ToUInt(address);
                return _networks.Any(n => (value & n.Mask) == n.Network);
            }

            return false;
        }

        if (_plainHostnames && !host.Contains('.'))
        {
            return true;
        }

        return _domains.Any(d => host == d || host.EndsWith("." + d, StringComparison.Ordinal))
            || _wildcards.Any(w => w.IsMatch(host));
    }

    private static uint ToUInt(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);
    }
}
