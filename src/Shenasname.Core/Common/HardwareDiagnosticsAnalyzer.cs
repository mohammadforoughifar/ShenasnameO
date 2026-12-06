using System.Text.RegularExpressions;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;

namespace Shenasname.Core.Common;

public enum HardwareTier
{
    All = 0,
    HighEnd = 1,
    StandardOffice = 2,
    Outdated = 3
}

public sealed record ResourceMismatchItem(
    int ComputerId,
    string MachineName,
    string DepartmentName,
    string? CurrentUser,
    HardwareTier Tier,
    string IssueType,
    string Description,
    string SuggestedAction);

public sealed record HardwareFleetMetrics(
    int TotalComputers,
    int OnlineCount,
    int IncompleteDepartmentCount,
    int HighEndCount,
    int StandardCount,
    int OutdatedCount,
    int RamUpgradeCandidatesCount,
    int SsdUpgradeCandidatesCount,
    IReadOnlyList<ResourceMismatchItem> MismatchAlerts)
{
    public int HighEndPercent => TotalComputers > 0 ? HighEndCount * 100 / TotalComputers : 0;
    public int StandardPercent => TotalComputers > 0 ? StandardCount * 100 / TotalComputers : 0;
    public int OutdatedPercent => TotalComputers > 0 ? OutdatedCount * 100 / TotalComputers : 0;
    public int QuickWinTotalCount => RamUpgradeCandidatesCount + SsdUpgradeCandidatesCount;
}

/// <summary>
/// Pure hardware diagnostics, tier classification &amp; bottleneck detection ported 1:1 from legacy rules,
/// hardened with deterministic inputs (no DB or wall-clock dependency).
/// </summary>
public static partial class HardwareDiagnosticsAnalyzer
{
    [GeneratedRegex(@"\bi[3579]-([8-9]\d{3}|1\d{4})[A-Z]{0,3}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ModernIntelRegex();

    [GeneratedRegex(@"Ryzen\s+[3579]", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ModernRyzenRegex();

    [GeneratedRegex(@"(Xeon.*\b(E-2[2-9]\d{2}|E3-12[2-9]\d\s*v[56]|W-2\d{3}|W-3\d{3}|Silver|Gold|Platinum)\b)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ModernXeonRegex();

    private static readonly string[] EngineeringMarkers =
        ["فناوری اطلاعات", "فنی و مهندسی", "مهندسی", "طراحی", "توسعه", "it", "engineering", "r&d"];

    public static bool IsModernCpu(string? cpuName)
    {
        if (string.IsNullOrWhiteSpace(cpuName)) return false;
        return ModernIntelRegex().IsMatch(cpuName) ||
               ModernRyzenRegex().IsMatch(cpuName) ||
               ModernXeonRegex().IsMatch(cpuName) ||
               cpuName.Contains("Core(TM) Ultra", StringComparison.OrdinalIgnoreCase) ||
               cpuName.Contains("Core Ultra", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsOutdatedCpu(string? cpuName)
    {
        if (string.IsNullOrWhiteSpace(cpuName)) return true;
        if (IsModernCpu(cpuName)) return false;
        return cpuName.Contains("Pentium", StringComparison.OrdinalIgnoreCase) ||
               cpuName.Contains("Celeron", StringComparison.OrdinalIgnoreCase) ||
               cpuName.Contains("Core(TM)2", StringComparison.OrdinalIgnoreCase) ||
               cpuName.Contains("Core2", StringComparison.OrdinalIgnoreCase) ||
               cpuName.Contains("Atom", StringComparison.OrdinalIgnoreCase) ||
               System.Text.RegularExpressions.Regex.IsMatch(cpuName, @"i[357]-[234]\d{3}", RegexOptions.IgnoreCase) ||
               cpuName.Contains("FX-", StringComparison.OrdinalIgnoreCase) ||
               cpuName.Contains("A6-", StringComparison.OrdinalIgnoreCase) ||
               cpuName.Contains("A8-", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsEngineeringOrDevelopment(string? dept) =>
        !string.IsNullOrWhiteSpace(dept) &&
        EngineeringMarkers.Any(m => dept.Contains(m, StringComparison.OrdinalIgnoreCase));

    public static HardwareTier ClassifyTier(Computer pc, IReadOnlyList<DiskDrive> disks)
    {
        var hasSsd = disks.Any(d => d.IsSsd);
        if (IsOutdatedCpu(pc.CpuName) || pc.TotalRamGB is > 0 and <= 4) return HardwareTier.Outdated;
        if (IsModernCpu(pc.CpuName) && pc.TotalRamGB >= 16 && hasSsd) return HardwareTier.HighEnd;
        return HardwareTier.StandardOffice;
    }

    /// <summary>
    /// Evaluates bottlenecks from current inventory (and optional deep agent disk diagnostics).
    /// Returns deterministic (Type, Severity, Issue, Action) tuples.
    /// </summary>
    public static IReadOnlyList<HardwareBottleneck> DetectBottlenecks(
        Computer pc,
        IReadOnlyList<DiskDrive> disks,
        IReadOnlyList<RamModule> rams,
        DateTime nowUtc,
        IReadOnlyList<AgentInventoryReportDto.DiskDiagnosticDto>? deepDisks = null,
        double? systemDriveFreeGb = null)
    {
        var result = new List<HardwareBottleneck>();
        var hasSsd = disks.Any(d => d.IsSsd) ||
                     (deepDisks?.Any(d => d.MediaType is "SSD" or "NVMe") ?? false);

        void Add(string type, string sev, string issue, string action) =>
            result.Add(new HardwareBottleneck
            {
                ComputerId = pc.Id,
                BottleneckType = type,
                Severity = sev,
                DetectedIssue = Cut(issue, 500),
                RecommendedAction = Cut(action, 500),
                DetectedAtUtc = nowUtc
            });

        // 1) Disk SMART / Wear / Temperature
        foreach (var d in disks)
        {
            var label = string.IsNullOrWhiteSpace(d.Model) ? "Disk" : d.Model;
            var smart = d.SmartStatus ?? "Unknown";
            if (smart.Equals("PredFail", StringComparison.OrdinalIgnoreCase) ||
                smart.Equals("Unhealthy", StringComparison.OrdinalIgnoreCase) ||
                smart.Equals("Bad", StringComparison.OrdinalIgnoreCase))
            {
                Add("StorageBottleneck", "Critical",
                    $"خطر سوختن قریب‌الوقوع درایو ({label})؛ سنسور فیزیکی SMART وضعیت خرابی سخت‌افزاری را فعال کرده است.",
                    "بک‌آپ‌گیری فوری و تعویض درایو ذخیره‌سازی ظرف ۴۸ ساعت آینده الزامی است.");
            }
            else if (smart.Equals("Warning", StringComparison.OrdinalIgnoreCase) || smart.Equals("Caution", StringComparison.OrdinalIgnoreCase))
            {
                Add("StorageBottleneck", "Warning",
                    $"هشدار سلامت SMART در درایو ({label}) ثبت شده است.",
                    "بررسی سکتورهای بازتخصیص‌یافته (Reallocated Sectors) و برنامه‌ریزی تعویض درایو.");
            }

            if (d.IsSsd && d.HealthPercent is <= 10 and >= 0)
            {
                Add("StorageBottleneck", "Warning",
                    $"سلول‌های ذخیره‌سازی فلش NAND در دیسک ({label}) به مرز فرسودگی رسیده‌اند ({d.HealthPercent}٪ عمر باقیمانده).",
                    "سلول‌های درایو به مرز فرسودگی نهایی رسیده‌اند؛ تعویض درایو SSD در برنامه نگهداری قرار گیرد.");
            }

            if (d.TemperatureC is >= 60)
            {
                Add("ThermalBottleneck", "Warning",
                    $"دمای غیرعادی درایو ({label}) برابر {d.TemperatureC}°C است.",
                    "بررسی تهویه کیس، فن‌ها و گردوغبار جهت جلوگیری از Throttling و کاهش عمر حافظه.");
            }

            var freeGb = d.FreePercent.HasValue && d.SizeGB > 0 ? d.SizeGB * d.FreePercent.Value / 100.0 : (double?)null;
            var effectiveFree = systemDriveFreeGb ?? freeGb;
            if (effectiveFree is > 0 and < 10)
            {
                Add("StorageBottleneck", "Critical",
                    $"فضای خالی پارتیشن ویندوز (C:) بحرانی است ({effectiveFree.Value:0.#} گیگابایت باقی مانده).",
                    "حذف فایل‌های موقت، تخلیه کش نرم‌افزارها یا ارتقای ظرفیت درایو جهت جلوگیری از فریز سیستم‌عامل.");
            }
        }

        if (deepDisks is not null)
        {
            foreach (var d in deepDisks.Where(d => d.PredictFailure))
            {
                var issue = $"خطر سوختن قریب‌الوقوع درایو ({d.FriendlyName ?? d.Model})؛ سنسور فیزیکی SMART وضعیت خرابی سخت‌افزاری را فعال کرده است.";
                if (!result.Any(r => r.DetectedIssue == issue))
                    Add("StorageBottleneck", "Critical", issue, "بک‌آپ‌گیری فوری و تعویض درایو ذخیره‌سازی ظرف ۴۸ ساعت آینده الزامی است.");
            }
            foreach (var d in deepDisks.Where(d => d.MediaType is "SSD" or "NVMe"))
            {
                if ((d.WearPercent is >= 90 || d.EstimatedLifeRemaining <= 10) && !result.Any(r => r.DetectedIssue.Contains("NAND")))
                    Add("StorageBottleneck", "Warning",
                        $"سلول‌های ذخیره‌سازی فلش NAND در دیسک ({d.FriendlyName ?? d.Model}) به ۹۰٪ استهلاک رسیده‌اند ({d.EstimatedLifeRemaining}٪ عمر باقیمانده).",
                        "سلول‌های درایو به مرز فرسودگی نهایی رسیده‌اند؛ تعویض درایو SSD در برنامه نگهداری قرار گیرد.");
            }
        }

        // 2) Modern CPU bottlenecked by mechanical boot HDD
        var bootOnHdd = deepDisks is not null
            ? deepDisks.Any(d => d.IsBootDrive && d.MediaType == "HDD")
            : !hasSsd && disks.Count > 0;
        if (bootOnHdd && IsModernCpu(pc.CpuName))
        {
            Add("StorageBottleneck", "Warning",
                $"استفاده از هارد مکانیکی (HDD) به عنوان درایو بوت سیستم‌عامل روی پردازنده پرسرعت ({pc.CpuName}).",
                "تعویض هارد بوت با یک درایو SSD SATA یا NVMe حداقل ۳ برابر بازدهی پردازش سیستم را افزایش می‌دهد.");
        }

        // 3) Windows 10/11 on <= 4GB RAM
        var os = pc.OperatingSystem ?? "";
        var isModernWindows = os.Contains("Windows 10", StringComparison.OrdinalIgnoreCase) ||
                              os.Contains("Windows 11", StringComparison.OrdinalIgnoreCase) ||
                              os.Contains("10 Pro", StringComparison.OrdinalIgnoreCase) ||
                              os.Contains("11 Pro", StringComparison.OrdinalIgnoreCase);
        if (isModernWindows && pc.TotalRamGB is > 0 and <= 4)
        {
            Add("RamBottleneck", "Critical",
                $"ویندوز نسل جدید ({pc.OperatingSystem}) روی رم محدود {pc.TotalRamGB} گیگابایت مستقر است.",
                "ارتقای حداقل به ۸ یا ۱۶ گیگابایت حافظه رم جهت جلوگیری از افت راندمان کاری کاربر و Paging شدید دیسک.");
        }

        // 4) Single-channel RAM in engineering / IT / R&D departments
        if (IsEngineeringOrDevelopment(pc.DepartmentName) && rams.Count == 1)
        {
            Add("RamBottleneck", "Info",
                $"پیکربندی تک‌کاناله حافظه (Single-Channel) در واحد تخصصی ({pc.DepartmentName}).",
                "نصب ماژول رم مشابه در اسلات دوم جهت فعال‌سازی قابلیت Dual-Channel و افزایش ۲۰ درصدی پهنای باند رم.");
        }

        return result;
    }

    public static HardwareFleetMetrics ComputeFleetMetrics(
        IReadOnlyList<Computer> computers,
        Func<int, IReadOnlyList<DiskDrive>> disksFor,
        DateTime nowUtc,
        int onlineWindowMinutes = 20)
    {
        int highEnd = 0, standard = 0, outdated = 0, online = 0, noDept = 0, ramCand = 0, ssdCand = 0;
        var mismatches = new List<ResourceMismatchItem>();

        foreach (var pc in computers)
        {
            if ((nowUtc - pc.LastSeenAtUtc).TotalMinutes <= onlineWindowMinutes) online++;
            var dept = pc.DepartmentName?.Trim() ?? "";
            if (dept.Length == 0) noDept++;

            var disks = disksFor(pc.Id);
            var tier = ClassifyTier(pc, disks);
            switch (tier)
            {
                case HardwareTier.HighEnd: highEnd++; break;
                case HardwareTier.Outdated: outdated++; break;
                default: standard++; break;
            }

            var hasSsd = disks.Any(d => d.IsSsd);
            var modern = IsModernCpu(pc.CpuName);
            var isEng = IsEngineeringOrDevelopment(dept);
            var lowRamForWorkload = pc.TotalRamGB <= 4 || (isEng && pc.TotalRamGB > 0 && pc.TotalRamGB < 16);

            if (lowRamForWorkload && tier != HardwareTier.Outdated)
            {
                ramCand++;
                mismatches.Add(new ResourceMismatchItem(
                    pc.Id, pc.MachineName, dept.Length > 0 ? dept : "فاقد واحد", pc.PersonnelFullName ?? pc.CurrentUser, tier,
                    "RamMismatch",
                    $"پردازنده مناسب ({pc.CpuName}) اما حافظه {pc.TotalRamGB}GB برای واحد {(isEng ? "تخصصی" : "اداری")} کافی نیست.",
                    isEng ? "ارتقای رم به حداقل ۱۶ یا ۳۲ گیگابایت" : "ارتقای رم به ۸ گیگابایت"));
            }

            if (modern && !hasSsd && disks.Count > 0)
            {
                ssdCand++;
                mismatches.Add(new ResourceMismatchItem(
                    pc.Id, pc.MachineName, dept.Length > 0 ? dept : "فاقد واحد", pc.PersonnelFullName ?? pc.CurrentUser, tier,
                    "SsdMismatch",
                    $"سیستم دارای CPU نسل جدید ({pc.CpuName}) بدون SSD است.",
                    "افزودن SSD NVMe/SATA 256GB یا 512GB به‌عنوان درایو بوت"));
            }

            if (tier == HardwareTier.Outdated && isEng)
            {
                mismatches.Add(new ResourceMismatchItem(
                    pc.Id, pc.MachineName, dept.Length > 0 ? dept : "فاقد واحد", pc.PersonnelFullName ?? pc.CurrentUser, tier,
                    "OutdatedInEngineering",
                    $"کلاینت قدیمی ({pc.CpuName} / {pc.TotalRamGB}GB) در واحد تخصصی {dept} در حال استفاده است.",
                    "جایگزینی با سیستم ارتقایافته از واحدهای اداری یا خرید سیستم جدید"));
            }
        }

        return new HardwareFleetMetrics(
            computers.Count, online, noDept, highEnd, standard, outdated, ramCand, ssdCand, mismatches);
    }

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}
