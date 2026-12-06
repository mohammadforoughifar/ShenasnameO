using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Shenasname.Core.Common;

/// <summary>
/// Strict IPv4 /24 prefix and CIDR validation used by IPAM & Radar.
/// Rejects malformed prefixes such as "999.10.0" or script strings before any probe or grid allocation.
/// </summary>
public static partial class IpNetworkMath
{
    [GeneratedRegex("^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$", RegexOptions.Compiled)]
    private static partial Regex PrefixRegex();

    public static bool TryParsePrefix24(string? prefix, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(prefix)) return false;
        var p = prefix.Trim();
        // Also accept full CIDR /24 form like 170.10.0.0/24
        if (p.EndsWith("/24", StringComparison.Ordinal)) p = p[..^3];
        if (p.EndsWith(".0", StringComparison.Ordinal) && p.Split('.').Length == 4) p = p[..^2];

        if (!PrefixRegex().IsMatch(p)) return false;
        var parts = p.Split('.');
        if (parts.Length != 3) return false;
        var octets = new int[3];
        for (var i = 0; i < 3; i++)
        {
            if (!int.TryParse(parts[i], out octets[i]) || octets[i] is < 0 or > 255) return false;
        }
        normalized = $"{octets[0]}.{octets[1]}.{octets[2]}";
        return true;
    }

    public static bool IsValidIpv4(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        var parts = ip.Trim().Split('.');
        if (parts.Length != 4) return false;
        foreach (var part in parts)
        {
            // Reject empty segments, non-ASCII digits, signs, and leading zeros ("010") which
            // System.Net.IPAddress would otherwise interpret in OCTAL (8.1.1.1 != "010.1.1.1").
            if (part.Length is 0 or > 3) return false;
            if (part.Length > 1 && part[0] == '0') return false;
            foreach (var ch in part)
                if (ch is < '0' or > '9') return false;
            if (!int.TryParse(part, out var octet) || octet > 255) return false;
        }
        return IPAddress.TryParse(ip.Trim(), out var addr) && addr.AddressFamily == AddressFamily.InterNetwork;
    }

    public static string? GetPrefix24(string? ip)
    {
        if (!IsValidIpv4(ip)) return null;
        var parts = ip!.Trim().Split('.');
        return $"{parts[0]}.{parts[1]}.{parts[2]}";
    }

    public static int GetHostNumber(string ip) => int.Parse(ip.Trim().Split('.')[3]);

    public static bool IsInPrefix(string? ip, string prefix24) =>
        string.Equals(GetPrefix24(ip), prefix24, StringComparison.Ordinal);

    public static bool TryParseCidr(string? cidr, out string networkIp, out int prefixLength)
    {
        networkIp = string.Empty;
        prefixLength = 24;
        if (string.IsNullOrWhiteSpace(cidr) || !cidr.Contains('/')) return false;
        var parts = cidr.Trim().Split('/');
        if (parts.Length != 2 || !int.TryParse(parts[1], out prefixLength) || prefixLength is < 8 or > 30)
            return false;
        if (!IsValidIpv4(parts[0])) return false;
        var mask = PrefixLengthToMask(prefixLength);
        var network = IpToUInt(parts[0]) & mask;
        networkIp = UIntToIp(network);
        return true;
    }

    public static uint PrefixLengthToMask(int prefixLength) =>
        prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);

    public static string MaskToString(int prefixLength) => UIntToIp(PrefixLengthToMask(prefixLength));

    public static uint IpToUInt(string ip)
    {
        var b = IPAddress.Parse(ip.Trim()).GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static string UIntToIp(uint value) =>
        $"{(value >> 24) & 0xFF}.{(value >> 16) & 0xFF}.{(value >> 8) & 0xFF}.{value & 0xFF}";
}
