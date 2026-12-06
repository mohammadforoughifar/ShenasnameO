using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

public sealed class SecurityPolicyService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    ISecurityEvaluationEngine engine,
    IDeepSecurityProbeAdapter deepProbe) : ISecurityPolicyService
{
    private static readonly string[] DeepCategories =
        ["LocalAdmin", "ProxyVpn", "SmbV1", "GuestAccount", "PatchLag", "SuspiciousTask", "CustomService"];
    private static readonly HashSet<string> ValidSeverities = new(["Critical", "High", "Medium", "Low"], StringComparer.OrdinalIgnoreCase);

    public async Task<IReadOnlyList<SecurityBlacklistPolicy>> ListPoliciesAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSecurityCenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SecurityBlacklistPolicies.AsNoTracking().OrderBy(p => p.RuleName).ToListAsync(ct);
    }

    public async Task<int> SavePolicyAsync(SecurityBlacklistPolicy policy, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "ایجاد/ویرایش سیاست امنیتی سازمانی", ct);
        if (string.IsNullOrWhiteSpace(policy.RuleName))
            throw new ArgumentException("نام قانون الزامی است.");
        if (policy.RuleType is not ("Software" or "ServiceOrProcess"))
            throw new ArgumentException("نوع قانون باید Software یا ServiceOrProcess باشد.");
        var keywords = SecurityPostureAnalyzer.SplitList(policy.MatchKeywords);
        if (keywords.Count == 0 || keywords.Any(k => k.Length < 2))
            throw new ArgumentException("حداقل یک کلیدواژه تطبیق با طول ۲ کاراکتر یا بیشتر وارد کنید.");
        if (policy.ScorePenalty is < 0 or > 100)
            throw new ArgumentException("جریمه امتیاز باید بین ۰ تا ۱۰۰ باشد.");

        var severity = policy.Severity is not null && ValidSeverities.Contains(policy.Severity) ? NormalizeSeverity(policy.Severity) : "High";
        var actor = await currentUser.GetUsernameAsync(ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        SecurityBlacklistPolicy entity;
        if (policy.Id > 0)
        {
            entity = await db.SecurityBlacklistPolicies.FirstOrDefaultAsync(p => p.Id == policy.Id, ct)
                     ?? throw new KeyNotFoundException("قانون امنیتی یافت نشد.");
        }
        else
        {
            entity = new SecurityBlacklistPolicy { CreatedAtUtc = DateTime.UtcNow, CreatedBy = Cut(actor, 150) };
            db.SecurityBlacklistPolicies.Add(entity);
        }

        entity.RuleName = Cut(policy.RuleName.Trim(), 200);
        entity.RuleType = policy.RuleType;
        entity.MatchKeywords = Cut(string.Join(", ", keywords), 600);
        entity.Severity = severity;
        entity.ScorePenalty = policy.ScorePenalty;
        entity.Description = CutOrNull(policy.Description, 500);
        entity.ExcludedDepartments = CutOrNull(string.Join(", ", SecurityPostureAnalyzer.SplitList(policy.ExcludedDepartments)), 400);
        entity.ExcludedMachines = CutOrNull(string.Join(", ", SecurityPostureAnalyzer.SplitList(policy.ExcludedMachines).Select(m => m.ToUpperInvariant())), 500);
        entity.IsEnabled = policy.IsEnabled;

        await db.SaveChangesAsync(ct);
        await engine.EvaluateAllAsync(DateTime.UtcNow, ct);
        return entity.Id;
    }

    public async Task TogglePolicyAsync(int policyId, bool isEnabled, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "فعال/غیرفعال کردن سیاست امنیتی", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var p = await db.SecurityBlacklistPolicies.FirstOrDefaultAsync(x => x.Id == policyId, ct)
                ?? throw new KeyNotFoundException("قانون یافت نشد.");
        p.IsEnabled = isEnabled;
        if (!isEnabled)
        {
            var now = DateTime.UtcNow;
            await db.SecurityPolicyViolations.Where(v => v.PolicyId == policyId && !v.IsResolved)
                .ExecuteUpdateAsync(s => s.SetProperty(v => v.IsResolved, true).SetProperty(v => v.LastCheckedAtUtc, now), ct);
        }
        await db.SaveChangesAsync(ct);
        await engine.EvaluateAllAsync(DateTime.UtcNow, ct);
    }

    public async Task DeletePolicyAsync(int policyId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "حذف سیاست امنیتی", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var p = await db.SecurityBlacklistPolicies.FirstOrDefaultAsync(x => x.Id == policyId, ct);
        if (p is null) return;
        await db.SecurityPolicyViolations.Where(v => v.PolicyId == policyId).ExecuteDeleteAsync(ct);
        db.SecurityBlacklistPolicies.Remove(p);
        await db.SaveChangesAsync(ct);
        await engine.EvaluateAllAsync(DateTime.UtcNow, ct);
    }

    public async Task<IReadOnlyList<SecurityPolicyViolation>> ListViolationsAsync(bool activeOnly = true, string? search = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSecurityCenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.SecurityPolicyViolations.AsNoTracking().AsQueryable();
        if (activeOnly) q = q.Where(v => !v.IsResolved);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            q = q.Where(v => v.MachineName.Contains(s) || v.Title.Contains(s) || (v.MatchedEvidence != null && v.MatchedEvidence.Contains(s)));
        }
        return await q.OrderByDescending(v => !v.IsResolved)
            .ThenBy(v => v.Severity == "Critical" ? 0 : v.Severity == "High" ? 1 : v.Severity == "Medium" ? 2 : 3)
            .ThenByDescending(v => v.DetectedAtUtc).Take(1000).ToListAsync(ct);
    }

    public async Task<(int ComputersScanned, int ActiveViolations, string Summary)> EvaluateAllPoliciesAsync(CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureAnyManageAsync(currentUser, "ارزیابی مجدد سیاست‌های امنیتی", ct,
            AppPermissions.ManageComputers, AppPermissions.ManageDatacenter);
        var (count, active) = await engine.EvaluateAllAsync(DateTime.UtcNow, ct);
        return (count, active, $"ارزیابی {count} کلاینت انجام شد؛ {active} تخلف فعال شناسایی/به‌روزرسانی شد.");
    }

    public async Task ExemptMachineFromPolicyAsync(int policyId, int computerId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "استثنا کردن کلاینت از سیاست", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var policy = await db.SecurityBlacklistPolicies.FirstOrDefaultAsync(p => p.Id == policyId, ct)
                     ?? throw new KeyNotFoundException("قانون یافت نشد.");
        var pc = await db.Computers.FirstOrDefaultAsync(c => c.Id == computerId, ct)
                 ?? throw new KeyNotFoundException("کلاینت یافت نشد.");

        var machines = SecurityPostureAnalyzer.SplitList(policy.ExcludedMachines).ToList();
        if (!machines.Contains(pc.MachineName, StringComparer.OrdinalIgnoreCase))
        {
            machines.Add(pc.MachineName.ToUpperInvariant());
            var joined = string.Join(", ", machines);
            if (joined.Length > 500)
                throw new ArgumentException("ظرفیت لیست ماشین‌های مستثنا (۵۰۰ کاراکتر) تکمیل است؛ ابتدا موارد قدیمی را ویرایش کنید.");
            policy.ExcludedMachines = joined;
        }

        var now = DateTime.UtcNow;
        await db.SecurityPolicyViolations
            .Where(v => v.ComputerId == computerId && v.PolicyId == policyId && !v.IsResolved)
            .ExecuteUpdateAsync(s => s.SetProperty(v => v.IsResolved, true).SetProperty(v => v.LastCheckedAtUtc, now), ct);
        await db.SaveChangesAsync(ct);

        var actor = await currentUser.GetUsernameAsync(ct);
        await ReevaluateSingleAsync(computerId, now, actor, ct);
    }

    public async Task ResolveViolationAsync(int violationId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureClientSecurityManageAsync(currentUser, "بستن دستی تخلف", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var v = await db.SecurityPolicyViolations.FirstOrDefaultAsync(x => x.Id == violationId, ct);
        if (v is null) return;
        v.IsResolved = true;
        v.LastCheckedAtUtc = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);
        var actor = await currentUser.GetUsernameAsync(ct);
        await ReevaluateSingleAsync(v.ComputerId, DateTime.UtcNow, actor, ct);
    }

    public async Task<LiveDeepSecurityAuditReport> RunLiveDeepAuditAsync(int computerId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureClientSecurityManageAsync(currentUser, "ممیزی عمیق زنده کلاینت", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pc = await SecurityEvaluationEngine.WithGraph(db.Computers).FirstOrDefaultAsync(c => c.Id == computerId, ct)
                 ?? throw new KeyNotFoundException("کلاینت یافت نشد.");

        var servicePolicies = await db.SecurityBlacklistPolicies.AsNoTracking()
            .Where(p => p.IsEnabled && p.RuleType == "ServiceOrProcess").ToListAsync(ct);
        var keywords = servicePolicies.SelectMany(p => SecurityPostureAnalyzer.SplitList(p.MatchKeywords))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var now = DateTime.UtcNow;
        var hasValidIp = !string.IsNullOrWhiteSpace(pc.IPv4Address) && NetworkValidators.IsValidHostOrIp(pc.IPv4Address);
        if (!hasValidIp && !NetworkValidators.IsValidHostname(pc.MachineName))
        {
            return new LiveDeepSecurityAuditReport(
                pc.Id, pc.MachineName, pc.IPv4Address, false, deepProbe.ModeName,
                "آدرس IP یا نام میزبان کلاینت معتبر نیست؛ اجرای ممیزی زنده برای جلوگیری از تزریق دستور متوقف شد.",
                [], false, null, [], false, false, null, [], [], 0, now);
        }

        var output = await deepProbe.ProbeAsync(pc.Id, pc.MachineName, pc.IPv4Address, pc.Domain, keywords, ct);

        if (output.Success)
        {
            var sec = pc.Security ??= new ComputerSecurityStatus { ComputerId = pc.Id, Score = 100 };
            if (sec.ComputerId == 0) sec.ComputerId = pc.Id;
            if (db.Entry(sec).State == EntityState.Detached) db.ComputerSecurityStatuses.Add(sec);

            sec.SmbV1Enabled = output.SmbV1Enabled;
            sec.GuestAccountEnabled = output.GuestAccountEnabled;
            sec.VpnAdapterDetected = output.VpnAdapters.Count > 0 || output.ProxyEnabled;
            if (output.LastWindowsUpdateDateUtc.HasValue)
                sec.LastHotFixDate = Cut(output.LastWindowsUpdateDateUtc.Value.ToString("yyyy-MM-dd"), 32);
            sec.LastSecurityScanAtUtc = now;

            var desired = new List<SecurityPolicyViolation>();
            void AddFinding(string cat, string sev, int penalty, string title, string? evidence, string desc)
            {
                desired.Add(new SecurityPolicyViolation
                {
                    ComputerId = pc.Id, MachineName = Cut(pc.MachineName, 150), PolicyId = null,
                    CheckCategory = cat, Title = Cut(title, 250), MatchedEvidence = CutOrNull(evidence, 600),
                    Severity = sev, ScorePenalty = Math.Clamp(penalty, 0, 100), Description = Cut(desc, 600),
                    IsResolved = false, DetectedAtUtc = now, LastCheckedAtUtc = now
                });
            }

            if (output.UnauthorizedLocalAdmins.Count > 0)
                AddFinding("LocalAdmin", "Critical", 20, "حساب ادمین محلی غیرمجاز در گروه Administrators",
                    string.Join("، ", output.UnauthorizedLocalAdmins),
                    "عضویت حساب‌های خارج از لیست مجاز سازمان در گروه Administrators محلی شناسایی شد.");

            if (output.ProxyEnabled || output.VpnAdapters.Count > 0)
            {
                // Avoid double-deducting when active VPN tools already carry the -25 exfiltration/tunnel penalty.
                var penalty = string.IsNullOrWhiteSpace(sec.ActiveVpnTools) ? 15 : 0;
                var evidence = string.Join(" | ", new[] { output.ProxyEnabled ? $"Proxy={output.ProxyServer}" : null }
                    .Concat(output.VpnAdapters).Where(s => !string.IsNullOrWhiteSpace(s)));
                AddFinding("ProxyVpn", "High", penalty, "پروکسی سیستم یا کارت شبکه VPN فعال",
                    evidence, "تنظیمات پروکسی دستی یا آداپتور تونل‌زن روی کلاینت فعال است.");
            }

            // SmbV1 & GuestAccount are already deducted in ComputeBaselineScore (ConfigRisk) -> record violation with 0 extra penalty.
            if (output.SmbV1Enabled)
                AddFinding("SmbV1", "Critical", 0, "پروتکل ناامن SMBv1 فعال است (تایید زنده WinRM)",
                    "EnableSMB1Protocol = True", "در ممیزی پایه محاسبه شده است؛ جهت رهگیری رفع نقص ثبت شد.");

            if (output.GuestAccountEnabled)
                AddFinding("GuestAccount", "Medium", 0, "حساب محلی Guest فعال است (تایید زنده WinRM)",
                    "LocalUser Guest.Enabled = True", "در ممیزی پایه محاسبه شده است؛ جهت رهگیری رفع نقص ثبت شد.");

            if (output.LastWindowsUpdateDateUtc is { } patch && (now - patch).TotalDays > 90)
                AddFinding("PatchLag", "Medium", 10, "عقب‌ماندگی بیش از ۹۰ روز در به‌روزرسانی ویندوز",
                    $"آخرین HotFix: {PersianDateHelper.ToPersianDate(patch)} ({(int)(now - patch).TotalDays} روز پیش)",
                    "کلاینت بیش از ۳ ماه است که وصله امنیتی ویندوز دریافت نکرده است.");
            else if (output.LastWindowsUpdateDateUtc is null)
                AddFinding("PatchLag", "Medium", 10, "عدم یافتن سابقه نصب وصله امنیتی ویندوز",
                    "Get-HotFix returned empty", "هیچ وصله رسمی ویندوز روی کلاینت یافت نشد.");

            if (output.SuspiciousScheduledTasks.Count > 0)
                AddFinding("SuspiciousTask", "High", 15, "تسک زمان‌بندی‌شده مشکوک خارج از مسیر Microsoft",
                    string.Join(" | ", output.SuspiciousScheduledTasks.Take(5)),
                    "تسک زمان‌بندی‌شده‌ای با اجرای اسکریپت/ابزار سیستمی از مسیر کاربر یا Temp شناسایی شد.");

            // Match live forbidden services/processes against organization ServiceOrProcess policies (respect exemptions).
            foreach (var rule in servicePolicies)
            {
                if (SecurityPostureAnalyzer.IsComputerExempt(pc.MachineName, pc.DepartmentName, rule)) continue;
                var kws = SecurityPostureAnalyzer.SplitList(rule.MatchKeywords);
                var hits = output.MatchedServicesOrProcesses
                    .Where(m => kws.Any(k => m.Contains(k, StringComparison.OrdinalIgnoreCase))).Take(5).ToList();
                if (hits.Count == 0) continue;
                desired.Add(new SecurityPolicyViolation
                {
                    ComputerId = pc.Id, MachineName = Cut(pc.MachineName, 150), PolicyId = rule.Id,
                    CheckCategory = "CustomService", Title = Cut($"سرویس/پروسس غیرمجاز فعال: {rule.RuleName}", 250),
                    MatchedEvidence = Cut(string.Join(" | ", hits), 600), Severity = rule.Severity,
                    ScorePenalty = Math.Clamp(rule.ScorePenalty, 0, 100),
                    Description = CutOrNull(rule.Description ?? "شناسایی زنده از طریق ممیزی عمیق WinRM.", 600),
                    IsResolved = false, DetectedAtUtc = now, LastCheckedAtUtc = now
                });
            }

            var existingDeep = await db.SecurityPolicyViolations
                .Where(v => v.ComputerId == pc.Id && DeepCategories.Contains(v.CheckCategory)).ToListAsync(ct);
            SecurityEvaluationEngine.ReconcileViolations(db, existingDeep, desired, now);
            await db.SaveChangesAsync(ct);

            var actor = await currentUser.GetUsernameAsync(ct);
            await SecurityEvaluationEngine.EvaluateInContextAsync(db, pc, null, now, actor, ct);
            await db.SaveChangesAsync(ct);
        }

        var activeCount = await db.SecurityPolicyViolations.CountAsync(v => v.ComputerId == pc.Id && !v.IsResolved, ct);
        return new LiveDeepSecurityAuditReport(
            pc.Id, pc.MachineName, pc.IPv4Address, output.Success, output.Transport, output.ErrorMessage,
            output.UnauthorizedLocalAdmins, output.ProxyEnabled, output.ProxyServer, output.VpnAdapters,
            output.SmbV1Enabled, output.GuestAccountEnabled, output.LastWindowsUpdateDateUtc,
            output.SuspiciousScheduledTasks, output.MatchedServicesOrProcesses, activeCount, now);
    }

    private async Task ReevaluateSingleAsync(int computerId, DateTime now, string actor, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pc = await SecurityEvaluationEngine.WithGraph(db.Computers).FirstOrDefaultAsync(c => c.Id == computerId, ct);
        if (pc is null) return;
        await SecurityEvaluationEngine.EvaluateInContextAsync(db, pc, null, now, actor, ct);
        await db.SaveChangesAsync(ct);
    }

    internal static string NormalizeSeverity(string s) => s.ToUpperInvariant() switch
    {
        "CRITICAL" => "Critical", "HIGH" => "High", "MEDIUM" => "Medium", _ => "Low"
    };

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
    private static string? CutOrNull(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : Cut(s.Trim(), max);
}

public sealed class SecurityCenterService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    ISecurityEvaluationEngine engine) : ISecurityCenterService
{
    public async Task<SecurityCenterSummaryDto> GetSummaryAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSecurityCenter, ct);
        var (rows, allVulns) = await LoadFleetRawAsync(ct);
        var vulnsByPc = allVulns.GroupBy(v => v.ComputerId).ToDictionary(g => g.Key, g => (IReadOnlyList<SecurityVulnerability>)g.ToList());

        var evaluated = rows.Where(r => r.Security is not null).ToList();
        var ignored = 0;
        var activeAlerts = 0;
        var normal = 0;
        var warning = 0;
        var critical = 0;

        foreach (var (pc, sec) in evaluated.Select(r => (r.Pc, r.Security!)))
        {
            var vulns = vulnsByPc.GetValueOrDefault(pc.Id, []);
            var unack = vulns.Count(v => !v.IsAcknowledged);
            if (SecurityPostureAnalyzer.IsEffectivelyIgnored(sec, vulns))
            {
                ignored++;
                continue;
            }
            if (unack > 0) activeAlerts++;
            switch (SecurityPostureAnalyzer.RiskLevelFor(sec.Score))
            {
                case "Normal": normal++; break;
                case "Warning": warning++; break;
                default: critical++; break;
            }
        }

        return new SecurityCenterSummaryDto(
            evaluated.Count, normal, warning, critical, activeAlerts, ignored,
            rows.Count(r => r.Security?.SuspiciousUploadDetected == true),
            allVulns.Count(v => v.Category == "UnauthorizedApp" && v.Severity == "Critical" && !v.IsAcknowledged),
            await CountActiveCustomViolationsAsync(ct),
            evaluated.Count > 0 ? Math.Round(evaluated.Average(r => r.Security!.Score), 1) : 100);
    }

    public async Task<IReadOnlyList<ClientSecurityPostureDto>> ListClientsAsync(
        string filter = "Active", string? search = null, string? department = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSecurityCenter, ct);
        var (rows, allVulns) = await LoadFleetRawAsync(ct);
        var vulnsByPc = allVulns.GroupBy(v => v.ComputerId).ToDictionary(g => g.Key, g => g.ToList());

        var result = new List<ClientSecurityPostureDto>();
        var needle = SecurityPostureAnalyzer.NormalizeFa(search);

        foreach (var (pc, sec) in rows)
        {
            if (sec is null) continue;
            var vulns = vulnsByPc.GetValueOrDefault(pc.Id, []);
            var unack = vulns.Count(v => !v.IsAcknowledged);
            var ignored = SecurityPostureAnalyzer.IsEffectivelyIgnored(sec, vulns);

            var matchesFilter = filter switch
            {
                "All" => true,
                "Ignored" => ignored,
                "Critical" => !ignored && sec.Score < 60,
                "Warning" => !ignored && sec.Score is >= 60 and < 80,
                "Normal" => !ignored && sec.Score >= 80,
                "Dlp" => !ignored && vulns.Any(v => !v.IsAcknowledged && v.Category is "Exfiltration" or "DlpCloud" or "DlpUsb" or "UnauthorizedApp"),
                _ => !ignored && unack > 0 // "Active"
            };
            if (!matchesFilter) continue;

            if (!string.IsNullOrWhiteSpace(department) &&
                !string.Equals(pc.DepartmentName ?? "", department, StringComparison.OrdinalIgnoreCase))
                continue;

            if (needle.Length > 0)
            {
                var hay = SecurityPostureAnalyzer.NormalizeFa($"{pc.MachineName} {pc.IPv4Address} {pc.PersonnelFullName} {pc.DepartmentName} {pc.CurrentUser}");
                if (!hay.Contains(needle, StringComparison.OrdinalIgnoreCase)) continue;
            }

            result.Add(ToDto(pc, sec, vulns, ignored));
        }

        return result.OrderByDescending(d => d.Vulnerabilities.Count(v => !v.IsAcknowledged && v.Severity == "Critical"))
            .ThenBy(d => d.Score).ThenBy(d => d.MachineName).ToList();
    }

    public async Task<ClientSecurityPostureDto?> GetClientDetailAsync(int computerId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSecurityCenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pc = await db.Computers.AsNoTracking().Include(c => c.Security).FirstOrDefaultAsync(c => c.Id == computerId, ct);
        if (pc?.Security is null) return null;
        var vulns = await db.SecurityVulnerabilities.AsNoTracking().Where(v => v.ComputerId == computerId)
            .OrderBy(v => v.IsAcknowledged).ThenByDescending(v => v.DetectedAtUtc).ToListAsync(ct);
        return ToDto(pc, pc.Security, vulns, SecurityPostureAnalyzer.IsEffectivelyIgnored(pc.Security, vulns));
    }

    public async Task IgnoreComputerAsync(int computerId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureClientSecurityManageAsync(currentUser, "نادیده گرفتن هشدارهای فعلی کلاینت", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var sec = await db.ComputerSecurityStatuses.FirstOrDefaultAsync(s => s.ComputerId == computerId, ct)
                  ?? throw new KeyNotFoundException("وضعیت امنیتی کلاینت یافت نشد.");
        var now = DateTime.UtcNow;
        var actor = await currentUser.GetUsernameAsync(ct);

        sec.IgnoredAtScore = sec.Score;
        sec.IgnoredAtUtc = now;
        sec.IgnoredBy = Cut(actor, 128);

        var pending = await db.SecurityVulnerabilities.Where(v => v.ComputerId == computerId && !v.IsAcknowledged).ToListAsync(ct);
        foreach (var v in pending)
        {
            v.IsAcknowledged = true;
            v.AcknowledgedAtUtc = now;
            v.AcknowledgedBy = Cut(actor, 128);
        }

        var pcName = await db.Computers.Where(c => c.Id == computerId).Select(c => c.MachineName).FirstOrDefaultAsync(ct);
        db.ComputerAuditEntries.Add(new ComputerAuditEntry
        {
            ComputerId = computerId, Category = "SecurityCenter",
            Title = "نادیده گرفتن هشدارهای امنیتی فعلی تا وقوع ریسک جدید",
            FieldOrComponent = "IgnoredAtScore", OldValue = null, NewValue = sec.Score.ToString(),
            PerformedBy = actor, PerformedAtUtc = now
        });
        await db.SaveChangesAsync(ct);
    }

    public async Task UnignoreComputerAsync(int computerId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureClientSecurityManageAsync(currentUser, "لغو نادیده گرفتن هشدارهای کلاینت", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var sec = await db.ComputerSecurityStatuses.FirstOrDefaultAsync(s => s.ComputerId == computerId, ct)
                  ?? throw new KeyNotFoundException("وضعیت امنیتی کلاینت یافت نشد.");
        var now = DateTime.UtcNow;
        var actor = await currentUser.GetUsernameAsync(ct);

        sec.IgnoredAtScore = null;
        sec.IgnoredAtUtc = null;
        sec.IgnoredBy = null;

        var acked = await db.SecurityVulnerabilities.Where(v => v.ComputerId == computerId && v.IsAcknowledged).ToListAsync(ct);
        foreach (var v in acked)
        {
            v.IsAcknowledged = false;
            v.AcknowledgedAtUtc = null;
            v.AcknowledgedBy = null;
        }

        db.ComputerAuditEntries.Add(new ComputerAuditEntry
        {
            ComputerId = computerId, Category = "SecurityCenter",
            Title = "لغو حالت نادیده گرفتن هشدارهای امنیتی",
            FieldOrComponent = "IgnoredAtScore", OldValue = sec.Score.ToString(), NewValue = null,
            PerformedBy = actor, PerformedAtUtc = now
        });
        await db.SaveChangesAsync(ct);
    }

    public async Task AcknowledgeVulnerabilityAsync(int vulnerabilityId, bool acknowledged, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureClientSecurityManageAsync(currentUser, "تایید/لغو تایید آسیب‌پذیری", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var v = await db.SecurityVulnerabilities.FirstOrDefaultAsync(x => x.Id == vulnerabilityId, ct)
                ?? throw new KeyNotFoundException("آسیب‌پذیری یافت نشد.");
        v.IsAcknowledged = acknowledged;
        v.AcknowledgedAtUtc = acknowledged ? DateTime.UtcNow : null;
        v.AcknowledgedBy = acknowledged ? Cut(await currentUser.GetUsernameAsync(ct), 128) : null;
        await db.SaveChangesAsync(ct);
    }

    public async Task<(int ComputersEvaluated, int ActiveViolations)> ReevaluateFleetAsync(CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureAnyManageAsync(currentUser, "ارزیابی مجدد ناوگان", ct,
            AppPermissions.ManageComputers, AppPermissions.ManageDatacenter);
        return await engine.EvaluateAllAsync(DateTime.UtcNow, ct);
    }

    private async Task<(List<(Computer Pc, ComputerSecurityStatus? Security)> Rows, List<SecurityVulnerability> Vulns)> LoadFleetRawAsync(CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pcs = await db.Computers.AsNoTracking().Include(c => c.Security)
            .Where(c => c.Security != null).ToListAsync(ct);
        var ids = pcs.Select(p => p.Id).ToList();
        var vulns = await db.SecurityVulnerabilities.AsNoTracking().Where(v => ids.Contains(v.ComputerId)).ToListAsync(ct);
        return (pcs.Select(p => (p, p.Security)).ToList(), vulns);
    }

    private async Task<int> CountActiveCustomViolationsAsync(CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SecurityPolicyViolations.CountAsync(v => !v.IsResolved, ct);
    }

    private static ClientSecurityPostureDto ToDto(Computer pc, ComputerSecurityStatus s, IReadOnlyList<SecurityVulnerability> vulns, bool ignored) =>
        new(pc.Id, pc.MachineName, pc.IPv4Address, pc.PersonnelFullName ?? pc.CurrentUser, pc.DepartmentName,
            pc.LastSeenAtUtc, s.Score, SecurityPostureAnalyzer.RiskLevelFor(s.Score), ignored,
            vulns.Count(v => !v.IsAcknowledged), vulns.Count,
            s.AntivirusName, s.AntivirusEnabled, s.AntivirusUpToDate, s.FirewallEnabled, s.BitLockerEnabled, s.SmbV1Enabled,
            s.ConnectedUsbDrivesCount, s.SuspiciousUploadDetected, s.ActiveCloudStorages, s.ActiveVpnTools, vulns);

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}
