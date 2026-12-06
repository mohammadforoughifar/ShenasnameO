using Shenasname.Core.Entities;

namespace Shenasname.Core.Common;

/// <summary>
/// Pure, deterministic client security posture &amp; DLP evaluator.
/// Preserves Phase 1 baseline deductions (AV 25/10, Firewall 20, UAC 15, SMBv1 15, Guest 10, BitLocker 5, VPN NIC 10)
/// and layers legacy DLP/exfiltration signals + custom software/service policy penalties on top.
/// </summary>
public static class SecurityPostureAnalyzer
{
    private static readonly string[] RemoteAccessMarkers = ["anydesk", "rustdesk", "ammyy", "vnc", "radmin", "supremo"];
    private static readonly string[] CloudSyncMarkers = ["google drive", "googledrive", "onedrive", "dropbox", "mega", "box sync", "icloud", "tera"];
    private static readonly char[] ListSeparators = [',', '،', ';', '\n', '\r'];

    public static string NormalizeFa(string? text) =>
        string.IsNullOrWhiteSpace(text) ? "" : text.Trim().Replace('ي', 'ی').Replace('ك', 'ک');

    public static IReadOnlyList<string> SplitList(string? raw) =>
        string.IsNullOrWhiteSpace(raw)
            ? []
            : raw.Split(ListSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public static bool IsComputerExempt(string machineName, string? departmentName, SecurityBlacklistPolicy rule)
    {
        var machines = SplitList(rule.ExcludedMachines);
        if (machines.Any(m => string.Equals(m, machineName.Trim(), StringComparison.OrdinalIgnoreCase))) return true;

        var dept = NormalizeFa(departmentName);
        if (dept.Length > 0)
        {
            foreach (var d in SplitList(rule.ExcludedDepartments).Select(NormalizeFa).Where(d => d.Length > 0))
                if (dept.Contains(d, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static int ComputeBaselineScore(ComputerSecurityStatus s)
    {
        var score = 100;
        if (!s.AntivirusEnabled) score -= 25;
        if (s.AntivirusEnabled && !s.AntivirusUpToDate) score -= 10;
        if (!s.FirewallEnabled) score -= 20;
        if (!s.UacEnabled) score -= 15;
        if (s.SmbV1Enabled) score -= 15;
        if (s.GuestAccountEnabled) score -= 10;
        if (!s.BitLockerEnabled) score -= 5;
        if (s.VpnAdapterDetected) score -= 10;
        return Math.Clamp(score, 0, 100);
    }

    public static string RiskLevelFor(int score) => score >= 80 ? "Normal" : score >= 60 ? "Warning" : "Critical";

    /// <summary>
    /// Builds the full deterministic vulnerability list for one computer.
    /// Custom policy violations are passed in as "Policy:*" categories so their penalty is counted once.
    /// </summary>
    public static IReadOnlyList<SecurityVulnerability> BuildVulnerabilities(
        ComputerSecurityStatus s,
        string machineName,
        IReadOnlyList<SecurityPolicyViolation>? activePolicyViolations,
        DateTime nowUtc)
    {
        var list = new List<SecurityVulnerability>();

        void Add(string cat, string sev, int penalty, string title, string desc) =>
            list.Add(new SecurityVulnerability
            {
                ComputerId = s.ComputerId,
                Category = cat,
                Severity = sev,
                ScorePenalty = Math.Clamp(penalty, 0, 100),
                Title = Cut(title, 250),
                Description = Cut(desc, 1000),
                DetectedAtUtc = nowUtc
            });

        var avLabel = string.IsNullOrWhiteSpace(s.AntivirusName) ? "آنتی‌ویروس" : s.AntivirusName;
        if (!s.AntivirusEnabled)
            Add("Antivirus", "Critical", 25, "عدم نصب یا توقف سرویس آنتی‌ویروس",
                $"سرویس‌های حفاظتی ({avLabel}) روی کلاینت {machineName} اجرا نمی‌شوند.");
        else if (!s.AntivirusUpToDate)
            Add("Antivirus", "Medium", 10, "پترن آنتی‌ویروس قدیمی (> ۳ روز)",
                $"تعاریف بدافزار {avLabel} به‌روز نیست و کلاینت در برابر تهدیدات جدید آسیب‌پذیر است.");

        if (!s.FirewallEnabled)
            Add("ConfigRisk", "High", 20, "فایروال ویندوز غیرفعال است",
                "Windows Defender Firewall خاموش است؛ کلاینت در برابر حرکت جانبی (Lateral Movement) در شبکه داخلی محافظت نمی‌شود.");

        if (!s.UacEnabled)
            Add("ConfigRisk", "High", 15, "کنترل حساب کاربری (UAC) غیرفعال است",
                "غیرفعال بودن UAC امکان اجرای بی‌صدا و ارتقای سطح دسترسی بدافزارها را فراهم می‌کند.");

        if (s.SmbV1Enabled)
            Add("ConfigRisk", "Critical", 15, "فعال بودن پروتکل ناامن SMBv1 (ریسک باج‌افزار)",
                "پروتکل قدیمی SMBv1 مسیر اصلی انتشار باج‌افزارهایی مانند WannaCry است و باید غیرفعال شود.");

        if (s.GuestAccountEnabled)
            Add("ConfigRisk", "Medium", 10, "فعال بودن حساب محلی Guest",
                "حساب پیش‌فرض Guest ویندوز باید برای جلوگیری از دسترسی بدون احراز هویت غیرفعال باشد.");

        if (!s.BitLockerEnabled)
            Add("ConfigRisk", "Low", 5, "درایو ویندوز فاقد رمزنگاری BitLocker",
                "پارتیشن سیستم‌عامل با BitLocker رمزنگاری نشده است؛ در صورت سرقت فیزیکی، داده‌ها قابل بازیابی هستند.");

        // --- DLP & Exfiltration signals ---
        if (s.SuspiciousUploadDetected)
            Add("Exfiltration", "Critical", 25, "تشخیص آپلود حجیم مشکوک / ریسک نشت داده",
                $"ترافیک ارسالی غیرمتعارف خارج از شبکه ثبت شد ({FormatMb(s.TotalBytesSentToday)}). پروسه‌ها: {s.SuspiciousProcessesInfo ?? "نامشخص"}");

        var tools = SplitList(s.ActiveCloudStorages);
        var remoteHits = tools.Where(t => RemoteAccessMarkers.Any(m => t.Contains(m, StringComparison.OrdinalIgnoreCase))).ToList();
        if (remoteHits.Count > 0)
            Add("UnauthorizedApp", "Critical", 25, "نرم‌افزار ریموت متفرقه فعال (AnyDesk/RustDesk)",
                $"ابزار کنترل از راه دور خارج از مدیریت سازمان در حال تبادل داده است: {string.Join("، ", remoteHits)}");

        var cloudHits = tools.Where(t => CloudSyncMarkers.Any(m => t.Contains(m, StringComparison.OrdinalIgnoreCase))).ToList();
        if (cloudHits.Count > 0)
            Add("DlpCloud", "High", 20, "فضای ابری باز و سینک‌شونده (ریسک DLP)",
                $"سرویس‌های ابری همگام‌ساز فایل فعال هستند: {string.Join("، ", cloudHits)}");

        if (!string.IsNullOrWhiteSpace(s.ActiveVirtualEnvironments))
            Add("UnauthorizedApp", "Medium", 10, "محیط مجازی‌سازی یا شبیه‌ساز فعال روی کلاینت",
                $"محیط‌های مجازی شناسایی‌شده: {s.ActiveVirtualEnvironments}");

        if (!string.IsNullOrWhiteSpace(s.ActiveVpnTools))
            Add("ProxyVpn", "Critical", 25, "ابزار دور زدن فیلترینگ / VPN فعال",
                $"سرویس‌های تونل‌زن یا پروکسی غیرمجاز در حال اجرا هستند: {s.ActiveVpnTools}");

        if (s.ConnectedUsbDrivesCount > 0)
            Add("DlpUsb", "Low", 0, $"حافظه جانبی USB متصل ({s.ConnectedUsbDrivesCount} عدد)",
                "تجهیز ذخیره‌سازی قابل حمل به کلاینت متصل است؛ مطابق سیاست DLP صرفاً جهت پایش ثبت شده است.");

        // --- Active custom / deep-audit policy violations ---
        if (activePolicyViolations is not null)
        {
            foreach (var v in activePolicyViolations.Where(v => !v.IsResolved))
            {
                Add($"Policy:{v.CheckCategory}", v.Severity, v.ScorePenalty, v.Title,
                    string.IsNullOrWhiteSpace(v.MatchedEvidence)
                        ? v.Description ?? "تخلف از سیاست امنیتی سازمان"
                        : $"شواهد تطبیق: {v.MatchedEvidence} — {v.Description}");
            }
        }

        return list;
    }

    public static int ComputeFinalScore(ComputerSecurityStatus s, IReadOnlyList<SecurityVulnerability> vulnerabilities)
    {
        // Count non-policy baseline flags via ComputeBaselineScore so Phase 1 semantics stay identical,
        // then subtract only the NEW DLP/Policy penalties that are not part of the Phase 1 baseline.
        var score = ComputeBaselineScore(s);
        // Passive VPN NIC presence (-10 in baseline) is subsumed by an actively running tunnel tool (-25).
        if (s.VpnAdapterDetected && !string.IsNullOrWhiteSpace(s.ActiveVpnTools))
            score = Math.Min(100, score + 10);
        foreach (var v in vulnerabilities)
        {
            if (v.Category is "Antivirus" or "ConfigRisk") continue; // already in baseline
            score -= v.ScorePenalty;
        }
        return Math.Clamp(score, 0, 100);
    }

    /// <summary>
    /// True when the operator ignored current findings AND no new unacknowledged vulnerability appeared AND
    /// the score has not dropped below the score recorded at ignore time (replaces legacy static dictionary).
    /// </summary>
    public static bool IsEffectivelyIgnored(ComputerSecurityStatus s, IEnumerable<SecurityVulnerability> computerVulns)
    {
        if (!s.IgnoredAtScore.HasValue) return false;
        if (s.Score < s.IgnoredAtScore.Value) return false;
        return !computerVulns.Any(v => !v.IsAcknowledged);
    }

    private static string FormatMb(long bytes) => $"{bytes / (1024.0 * 1024.0):0.#} MB";
    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}
