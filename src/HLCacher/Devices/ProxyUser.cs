using System.Net.Http.Headers;
using System.Text;

namespace HLCacher.Devices;

/// <summary>
/// Reads the device name a client puts in its proxy URL (<c>http://buildbox@hlcacher:3128</c>), which arrives as
/// <c>Proxy-Authorization: Basic base64("buildbox:")</c>. It identifies a device; it is not authentication.
/// </summary>
public static class ProxyUser
{
    private const int MaxLength = 64;

    public static string? FromHeader(string? value)
    {
        if (!AuthenticationHeaderValue.TryParse(value, out var header) ||
            !header.Scheme.Equals("Basic", StringComparison.OrdinalIgnoreCase) || header.Parameter is null)
        {
            return null;
        }

        string decoded;
        try
        {
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(header.Parameter));
        }
        catch (FormatException)
        {
            return null;
        }

        var colon = decoded.IndexOf(':');
        var user = Uri.UnescapeDataString(colon < 0 ? decoded : decoded[..colon]).Trim().ToLowerInvariant();
        return user.Length is > 0 and <= MaxLength && user.All(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.')
            ? user
            : null;
    }

    /// <summary>Finds Proxy-Authorization in a raw CONNECT request header block.</summary>
    public static string? FromConnectHeader(string header)
    {
        foreach (var line in header.Split("\r\n"))
        {
            var colon = line.IndexOf(':');
            if (colon > 0 && line.AsSpan(0, colon).Trim().Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase))
            {
                return FromHeader(line[(colon + 1)..].Trim());
            }
        }

        return null;
    }
}
