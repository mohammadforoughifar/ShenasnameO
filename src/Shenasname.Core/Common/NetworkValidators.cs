using System.Net;
using System.Text.RegularExpressions;

namespace Shenasname.Core.Common;

/// <summary>
/// Strict validation for every network target entering the system (Agent API, UI forms, Vault, Remote actions).
/// Prevents Second-Order PowerShell / command injection by rejecting anything that is not
/// a literal IP address or an RFC-compliant hostname / NetBIOS name.
/// </summary>
public static partial class NetworkValidators
{
    [GeneratedRegex("^[A-Za-z0-9]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?)*$", RegexOptions.Compiled)]
    private static partial Regex HostnameRegex();

    [GeneratedRegex("^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$", RegexOptions.Compiled)]
    private static partial Regex MacRegex();

    public static bool IsValidIp(string? value) =>
        !string.IsNullOrWhiteSpace(value) && IPAddress.TryParse(value.Trim(), out _);

    public static bool IsValidHostname(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var v = value.Trim();
        if (v.Length > 253 || !HostnameRegex().IsMatch(v)) return false;

        // Never let a malformed numeric IPv4 (e.g. 999.999.1.1) fall back to DNS/LLMNR resolution as a "hostname".
        // Single-label NetBIOS names (including numeric personnel-code machine names) remain valid.
        if (v.Contains('.') && v.Split('.').All(label => label.All(char.IsAsciiDigit)))
            return false;

        return true;
    }

    public static bool IsValidHostOrIp(string? value) => IsValidIp(value) || IsValidHostname(value);

    public static string? NormalizeMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;
        // Accept colon, hyphen, or Cisco dot notation only; reject any trailing/embedded non-hex characters.
        var compact = mac.Trim().Replace(":", "").Replace("-", "").Replace(".", "");
        if (compact.Length != 12 || !compact.All(Uri.IsHexDigit)) return null;
        var hex = compact.ToUpperInvariant();
        return string.Join(':', Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
    }

    public static bool IsValidMac(string? mac) =>
        !string.IsNullOrWhiteSpace(mac) && MacRegex().IsMatch(mac.Trim());
}
