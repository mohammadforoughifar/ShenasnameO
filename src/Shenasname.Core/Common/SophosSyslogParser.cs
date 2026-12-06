using System.Text.RegularExpressions;

namespace Shenasname.Core.Common;

public sealed record ParsedSophosAuthEvent(
    string Username,
    string EventKind, // LoginSuccess | Logout | LoginFailed
    string? SourceIp,
    string? MacAddress,
    string AuthType,
    string? AuthMechanism,
    long BytesSent,
    long BytesReceived,
    string Message);

/// <summary>
/// Pure, bounded parser for Sophos SFOS RFC5424/RFC3164 key="value" authentication syslog frames.
/// Regexes have explicit timeouts and input length is capped to prevent ReDoS from untrusted UDP traffic.
/// </summary>
public static partial class SophosSyslogParser
{
    public const int MaxFrameLength = 8192;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(50);

    [GeneratedRegex("([a-zA-Z0-9_\\-]+)=(?:\"([^\"]*)\"|([^\\s\\]]+))", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex KvRegex();

    [GeneratedRegex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex("User\\s+'?([a-zA-Z0-9._\\\\@\\-]+)'?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex UserInMsgRegex();

    public static ParsedSophosAuthEvent? TryParseAuthEvent(string? rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText)) return null;
        var text = rawText.Length > MaxFrameLength ? rawText[..MaxFrameLength] : rawText;
        if (text.AsSpan().ContainsAny('\r', '\n'))
            text = text.Replace("\r", " ").Replace("\n", " ");

        var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (Match m in KvRegex().Matches(text))
            {
                var key = m.Groups[1].Value;
                kv[key] = m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value;
            }
        }
        catch (RegexMatchTimeoutException) { return null; }

        var logType = GetAny(kv, "log_type", "type");
        var component = GetAny(kv, "log_component", "component");
        var subtype = GetAny(kv, "log_subtype", "subtype", "sub_type");
        var status = GetAny(kv, "status", "action");
        var message = GetAny(kv, "message", "msg");

        var haystack = $"{logType} {component} {subtype} {message}".ToLowerInvariant();
        string[] authMarkers = ["auth", "logged in", "logged out", "login", "logout", "ssl vpn", "pptp", "vpn", "stas", "captive"];
        if (!authMarkers.Any(haystack.Contains)) return null;

        var username = GetAny(kv, "user_name", "username", "user", "live_user");
        if (string.IsNullOrWhiteSpace(username) && !string.IsNullOrWhiteSpace(message))
        {
            try
            {
                var m = UserInMsgRegex().Match(message);
                if (m.Success) username = m.Groups[1].Value;
            }
            catch (RegexMatchTimeoutException) { }
        }

        username = CleanUsername(username);
        if (string.IsNullOrWhiteSpace(username) ||
            username.Equals("n/a", StringComparison.OrdinalIgnoreCase) ||
            username.Equals("system", StringComparison.OrdinalIgnoreCase) ||
            username == "-" || username.Length > 150)
            return null;

        var kind = ClassifyAuthEvent(status, subtype, message);
        if (kind == "Ignore") return null;

        var srcIp = GetAny(kv, "src_ip", "client_ip", "ip_address", "remote_ip", "srcip", "live_user_ip");
        if (!NetworkValidators.IsValidIp(srcIp) || (!srcIp.Contains('.') && !srcIp.Contains(':')))
        {
            srcIp = string.Empty;
            if (!string.IsNullOrWhiteSpace(message))
            {
                try
                {
                    var m = Ipv4Regex().Match(message);
                    if (m.Success && IpNetworkMath.IsValidIpv4(m.Value)) srcIp = m.Value;
                }
                catch (RegexMatchTimeoutException) { }
            }
        }

        var mac = NetworkValidators.NormalizeMac(GetAny(kv, "src_mac", "mac", "srcmac"));
        var authClient = GetAny(kv, "auth_client", "vpn_type", "connection_name");
        var authMech = Cut(GetAny(kv, "auth_mechanism", "auth_server"), 100);
        var authLabel = ResolveAuthTypeLabel(component, authClient, message);

        return new ParsedSophosAuthEvent(
            username,
            kind,
            string.IsNullOrEmpty(srcIp) ? null : srcIp,
            mac,
            authLabel,
            string.IsNullOrEmpty(authMech) ? null : authMech,
            ParseNonNegativeLong(GetAny(kv, "bytes_sent", "sent_bytes", "out_bytes")),
            ParseNonNegativeLong(GetAny(kv, "bytes_received", "recv_bytes", "in_bytes")),
            Cut(string.IsNullOrWhiteSpace(message) ? text : message, 580));
    }

    public static string ClassifyAuthEvent(string status, string subtype, string message)
    {
        var s = status.ToLowerInvariant();
        var msg = message.ToLowerInvariant();
        var sub = subtype.ToLowerInvariant();

        string[] logoutMarkers = ["logged out", "logout", "signed out", "disconnected", "deauthenticated", "session terminated", "inactivity timeout", "session expired"];
        if (logoutMarkers.Any(msg.Contains) || sub.Contains("logout")) return "Logout";

        if (s.Contains("fail") || s.Contains("denied") || s.Contains("invalid") ||
            msg.Contains("failed to login") || msg.Contains("authentication failed") ||
            msg.Contains("wrong password") || msg.Contains("invalid user"))
            return "LoginFailed";

        if (s.Contains("success") || s == "allow" || msg.Contains("logged in") ||
            msg.Contains("authenticated") || msg.Contains("tunnel established") || msg.Contains("vpn connected"))
            return "LoginSuccess";

        return "Ignore";
    }

    public static string ResolveAuthTypeLabel(string component, string authClient, string message)
    {
        var t = $"{component} {authClient} {message}".ToLowerInvariant();
        if (t.Contains("ssl vpn") || t.Contains("sslvpn")) return "SSL VPN";
        if (t.Contains("pptp")) return "PPTP VPN";
        if (t.Contains("ipsec")) return "IPSec VPN";
        if (t.Contains("stas") || t.Contains("sso")) return "STAS (دامین خودکار)";
        if (t.Contains("captive") || t.Contains("web client")) return "Captive Portal";
        if (t.Contains("clientless")) return "Clientless User";
        if (t.Contains("gui") || t.Contains("web admin")) return "پنل وب ادمین";
        if (t.Contains("cli") || t.Contains("ssh")) return "کنسول SSH/CLI";
        if (!string.IsNullOrWhiteSpace(component)) return Cut(component.Trim(), 95);
        return "Firewall Auth";
    }

    private static string CleanUsername(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var t = raw.Trim().Trim('\'', '"');
        if (t.Contains('\\')) t = t.Split('\\').Last();
        if (t.Contains('@')) t = t.Split('@')[0];
        return t.Trim();
    }

    private static string GetAny(Dictionary<string, string> kv, params string[] keys)
    {
        foreach (var k in keys)
            if (kv.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v))
                return v.Trim();
        return string.Empty;
    }

    private static long ParseNonNegativeLong(string raw) =>
        long.TryParse(raw, out var v) && v > 0 ? v : 0;

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}
