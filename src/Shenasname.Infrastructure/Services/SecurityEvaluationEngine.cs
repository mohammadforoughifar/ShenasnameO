using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

/// <summary>
/// Diff-aware security &amp; hardware evaluation pipeline shared by Agent ingestion and manual re-scans.
/// Unlike the legacy implementation (which deleted and re-inserted all violations on every run, losing DetectedAt
/// and flooding audit logs), unchanged findings keep their original IDs/timestamps, resolved findings are marked
/// resolved, and operator acknowledgements survive subsequent syncs.
/// </summary>
public sealed class SecurityEvaluationEngine(IDbContextFactory<ShenasnameDbContext> dbFactory) : ISecurityEvaluationEngine
{
    public async Task EvaluateComputerAsync(ShenasnameDbContextLease lease, int computerId, DateTime nowUtc, CancellationToken ct = default)
    {
        var snapshot = await lease.LoadComputerSnapshotAsync(computerId, ct);
        if (snapshot is null) return;
        var policies = await lease.LoadEnabledPoliciesAsync(ct);
        var sec = snapshot.Security ?? new ComputerSecurityStatus { ComputerId = computerId, Score = 100 };
        var violations = BuildSoftwareAndServiceViolations(snapshot, policies, nowUtc);
        var vulns = SecurityPostureAnalyzer.BuildVulnerabilities(sec, snapshot.Computer.MachineName, violations, nowUtc);
        var bottlenecks = HardwareDiagnosticsAnalyzer.DetectBottlenecks(
            snapshot.Computer, snapshot.Disks, snapshot.Rams, nowUtc);
        await lease.ApplyEvaluationAsync(sec, violations, vulns, bottlenecks, nowUtc, "SecurityEngine", ct);
    }

    public async Task<(int ComputersEvaluated, int ActiveViolations)> EvaluateAllAsync(DateTime nowUtc, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var computers = await db.Computers.AsNoTracking().Select(c => c.Id).ToListAsync(ct);
        var totalViolations = 0;
        foreach (var id in computers)
        {
            ct.ThrowIfCancellationRequested();
            await using var scopedDb = await dbFactory.CreateDbContextAsync(ct);
            var pc = await WithGraph(scopedDb.Computers).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (pc is null) continue;
            await EvaluateInContextAsync(scopedDb, pc, null, nowUtc, "SecurityEngine", ct);
            await scopedDb.SaveChangesAsync(ct);
            totalViolations += await scopedDb.SecurityPolicyViolations.CountAsync(v => v.ComputerId == id && !v.IsResolved, ct);
        }
        return (computers.Count, totalViolations);
    }

    internal static IQueryable<Computer> WithGraph(IQueryable<Computer> q) => q
        .Include(c => c.Security)
        .Include(c => c.Softwares)
        .Include(c => c.Disks)
        .Include(c => c.Rams)
        .AsSplitQuery();

    /// <summary>
    /// Evaluates an already-tracked Computer inside an existing DbContext/transaction (used during Agent ingestion).
    /// Callers are responsible for SaveChangesAsync after this method returns.
    /// </summary>
    internal static async Task EvaluateInContextAsync(
        ShenasnameDbContext db,
        Computer pc,
        AgentInventoryReportDto.DiagnosticsPayloadDto? diagnostics,
        DateTime nowUtc,
        string actor,
        CancellationToken ct,
        IReadOnlyList<string>? agentRunningProcesses = null)
    {
        var policies = await db.SecurityBlacklistPolicies.AsNoTracking()
            .Where(p => p.IsEnabled).ToListAsync(ct);

        var runningProcs = agentRunningProcesses ?? await db.SecurityPolicyViolations.AsNoTracking()
            .Where(v => v.ComputerId == pc.Id && v.CheckCategory == "CustomService" && !v.IsResolved && v.LastCheckedAtUtc > nowUtc.AddHours(-24))
            .Select(v => v.MatchedEvidence ?? "").ToListAsync(ct);

        var sec = pc.Security ??= new ComputerSecurityStatus { ComputerId = pc.Id, Score = 100 };
        if (sec.ComputerId == 0) sec.ComputerId = pc.Id;
        if (db.Entry(sec).State == EntityState.Detached) db.ComputerSecurityStatuses.Add(sec);

        // 1) Software & Service policy violations (diff-aware). Deep-audit categories (LocalAdmin, SuspiciousTask, ...)
        //    are owned by RunLiveDeepAuditAsync and must not be wiped by routine agent heartbeats.
        var desiredViolations = BuildSoftwareAndServiceViolations(
            new ComputerEvaluationSnapshot(pc, sec, pc.Softwares.ToList(), pc.Disks.ToList(), pc.Rams.ToList(), runningProcs),
            policies, nowUtc);

        var existingViolations = await db.SecurityPolicyViolations
            .Where(v => v.ComputerId == pc.Id && (v.CheckCategory == "CustomSoftware" || v.CheckCategory == "CustomService"))
            .ToListAsync(ct);

        ReconcileViolations(db, existingViolations, desiredViolations, nowUtc);

        // Also load still-active deep-audit violations so they count toward the score.
        var deepActive = await db.SecurityPolicyViolations.AsNoTracking()
            .Where(v => v.ComputerId == pc.Id && !v.IsResolved &&
                        v.CheckCategory != "CustomSoftware" && v.CheckCategory != "CustomService")
            .ToListAsync(ct);

        var allActiveViolations = desiredViolations.Concat(deepActive).ToList();

        // 2) Vulnerabilities & final score
        var desiredVulns = SecurityPostureAnalyzer.BuildVulnerabilities(sec, pc.MachineName, allActiveViolations, nowUtc);
        var existingVulns = await db.SecurityVulnerabilities.Where(v => v.ComputerId == pc.Id).ToListAsync(ct);
        ReconcileVulnerabilities(db, existingVulns, desiredVulns, nowUtc);

        var prevScore = sec.Score;
        sec.Score = SecurityPostureAnalyzer.ComputeFinalScore(sec, desiredVulns);
        sec.RiskLevel = SecurityPostureAnalyzer.RiskLevelFor(sec.Score);
        sec.EvaluatedAtUtc = nowUtc;
        sec.LastSecurityScanAtUtc = nowUtc;

        if (prevScore != 0 && Math.Abs(prevScore - sec.Score) >= 15)
        {
            db.ComputerAuditEntries.Add(new ComputerAuditEntry
            {
                ComputerId = pc.Id,
                Category = "Security",
                Title = "تغییر محسوس امتیاز امنیتی",
                FieldOrComponent = "Score",
                OldValue = prevScore.ToString(),
                NewValue = sec.Score.ToString(),
                PerformedBy = actor,
                PerformedAtUtc = nowUtc
            });
        }

        // 3) Hardware bottlenecks (diff-aware)
        var desiredBottlenecks = HardwareDiagnosticsAnalyzer.DetectBottlenecks(
            pc, pc.Disks.ToList(), pc.Rams.ToList(), nowUtc,
            diagnostics?.Disks, diagnostics?.SystemDriveFreeGb);
        var existingBottlenecks = await db.HardwareBottlenecks.Where(b => b.ComputerId == pc.Id).ToListAsync(ct);
        ReconcileBottlenecks(db, existingBottlenecks, desiredBottlenecks, nowUtc, actor);

        // 4) Deep disk snapshots (deduplicated within 1 hour per device to bound table growth)
        if (diagnostics?.Disks is { Count: > 0 })
        {
            foreach (var d in diagnostics.Disks.Take(16))
            {
                var deviceId = Cut(d.DeviceId ?? "0", 50);
                var recent = await db.DiskHealthSnapshots.AsNoTracking()
                    .Where(s => s.ComputerId == pc.Id && s.DeviceId == deviceId && s.SnapshotDateUtc > nowUtc.AddHours(-1))
                    .AnyAsync(ct);
                if (recent) continue;

                var boot = d.IsBootDrive || (d.FriendlyName?.Contains("C:", StringComparison.OrdinalIgnoreCase) ?? false);
                db.DiskHealthSnapshots.Add(new DiskHealthSnapshot
                {
                    ComputerId = pc.Id,
                    DeviceId = deviceId,
                    Model = Cut(d.Model ?? d.FriendlyName ?? "Unknown Disk", 150),
                    MediaType = NormalizeMediaType(d.MediaType),
                    EstimatedLifeRemainingPercent = Math.Clamp(d.EstimatedLifeRemaining, 0, 100),
                    WearPercent = d.WearPercent is { } w ? Math.Clamp(w, 0, 100) : null,
                    TemperatureCelsius = d.TemperatureCelsius,
                    SmartStatus = d.PredictFailure ? "PredFail" : d.HealthStatus switch { 1 => "Warning", 2 => "Unhealthy", 3 => "Unhealthy", _ => "OK" },
                    IsBootDrive = boot,
                    TotalSizeGb = Math.Max(0, d.SizeGb),
                    DriveCFreeGb = diagnostics.SystemDriveFreeGb,
                    DriveCFreePercent = diagnostics.SystemDriveFreePercent,
                    ReadErrorsTotal = d.ReadErrorsTotal,
                    WriteErrorsTotal = d.WriteErrorsTotal,
                    SnapshotDateUtc = nowUtc
                });
            }
        }
    }

    internal static List<SecurityPolicyViolation> BuildSoftwareAndServiceViolations(
        ComputerEvaluationSnapshot snap,
        IReadOnlyList<SecurityBlacklistPolicy> policies,
        DateTime nowUtc)
    {
        var pc = snap.Computer;
        var result = new List<SecurityPolicyViolation>();

        foreach (var rule in policies)
        {
            if (SecurityPostureAnalyzer.IsComputerExempt(pc.MachineName, pc.DepartmentName, rule)) continue;
            var keywords = SecurityPostureAnalyzer.SplitList(rule.MatchKeywords);
            if (keywords.Count == 0) continue;

            if (rule.RuleType == "Software")
            {
                var matches = snap.Softwares
                    .Where(sw => !string.IsNullOrWhiteSpace(sw.Name) &&
                                 keywords.Any(k => sw.Name.Contains(k, StringComparison.OrdinalIgnoreCase)))
                    .Select(sw => string.IsNullOrWhiteSpace(sw.Version) ? sw.Name : $"{sw.Name} ({sw.Version})")
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(6)
                    .ToList();

                if (matches.Count > 0)
                {
                    result.Add(new SecurityPolicyViolation
                    {
                        ComputerId = pc.Id,
                        MachineName = Cut(pc.MachineName, 150),
                        PolicyId = rule.Id,
                        CheckCategory = "CustomSoftware",
                        Title = Cut($"نرم‌افزار غیرمجاز: {rule.RuleName}", 250),
                        MatchedEvidence = Cut(string.Join("، ", matches), 600),
                        Severity = rule.Severity,
                        ScorePenalty = Math.Clamp(rule.ScorePenalty, 0, 100),
                        Description = Cut(string.IsNullOrWhiteSpace(rule.Description)
                            ? $"مغایرت با قانون امنیتی «{rule.RuleName}»"
                            : rule.Description, 600),
                        IsResolved = false,
                        DetectedAtUtc = nowUtc,
                        LastCheckedAtUtc = nowUtc
                    });
                }
            }
            else if (rule.RuleType == "ServiceOrProcess" && snap.RunningProcesses.Count > 0)
            {
                var matches = snap.RunningProcesses
                    .Where(p => keywords.Any(k => p.Contains(k, StringComparison.OrdinalIgnoreCase)))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(5)
                    .ToList();

                if (matches.Count > 0)
                {
                    result.Add(new SecurityPolicyViolation
                    {
                        ComputerId = pc.Id,
                        MachineName = Cut(pc.MachineName, 150),
                        PolicyId = rule.Id,
                        CheckCategory = "CustomService",
                        Title = Cut($"سرویس/پروسس غیرمجاز فعال: {rule.RuleName}", 250),
                        MatchedEvidence = Cut(string.Join(" | ", matches), 600),
                        Severity = rule.Severity,
                        ScorePenalty = Math.Clamp(rule.ScorePenalty, 0, 100),
                        Description = Cut(rule.Description ?? "سرویس یا پروسس غیرمجاز در حال اجرا روی کلاینت شناسایی شد.", 600),
                        IsResolved = false,
                        DetectedAtUtc = nowUtc,
                        LastCheckedAtUtc = nowUtc
                    });
                }
            }
        }
        return result;
    }

    internal static void ReconcileViolations(
        ShenasnameDbContext db,
        List<SecurityPolicyViolation> existing,
        List<SecurityPolicyViolation> desired,
        DateTime nowUtc)
    {
        static string Key(SecurityPolicyViolation v) => $"{v.PolicyId ?? 0}|{v.CheckCategory}";

        var desiredByKey = desired.GroupBy(Key).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        foreach (var old in existing)
        {
            if (desiredByKey.TryGetValue(Key(old), out var match) && !match.IsResolved)
            {
                old.IsResolved = false;
                old.Title = match.Title;
                old.MatchedEvidence = match.MatchedEvidence;
                old.Severity = match.Severity;
                old.ScorePenalty = match.ScorePenalty;
                old.Description = match.Description;
                old.LastCheckedAtUtc = nowUtc;
                match.Id = old.Id;
                match.DetectedAtUtc = old.DetectedAtUtc;
                desiredByKey.Remove(Key(old));
            }
            else if (!old.IsResolved)
            {
                old.IsResolved = true;
                old.LastCheckedAtUtc = nowUtc;
            }
        }
        foreach (var fresh in desiredByKey.Values)
        {
            db.SecurityPolicyViolations.Add(fresh);
            existing.Add(fresh);
        }
    }

    internal static void ReconcileVulnerabilities(
        ShenasnameDbContext db,
        List<SecurityVulnerability> existing,
        IReadOnlyList<SecurityVulnerability> desired,
        DateTime nowUtc)
    {
        static string Key(SecurityVulnerability v) => $"{v.Category}|{v.Title}";
        var desiredKeys = desired.Select(Key).ToHashSet(StringComparer.Ordinal);

        // Remove stale unacknowledged findings that no longer apply; keep acknowledged history for audit.
        foreach (var stale in existing.Where(v => !v.IsAcknowledged && !desiredKeys.Contains(Key(v))).ToList())
        {
            db.SecurityVulnerabilities.Remove(stale);
            existing.Remove(stale);
        }

        var existingByKey = existing.GroupBy(Key).ToDictionary(g => g.Key, g => g.OrderBy(v => v.IsAcknowledged ? 0 : 1).First(), StringComparer.Ordinal);
        foreach (var d in desired)
        {
            if (existingByKey.TryGetValue(Key(d), out var match))
            {
                match.Severity = d.Severity;
                match.ScorePenalty = d.ScorePenalty;
                match.Description = d.Description;
            }
            else
            {
                db.SecurityVulnerabilities.Add(d);
                existingByKey[Key(d)] = d;
            }
        }
    }

    internal static void ReconcileBottlenecks(
        ShenasnameDbContext db,
        List<HardwareBottleneck> existing,
        IReadOnlyList<HardwareBottleneck> desired,
        DateTime nowUtc,
        string actor)
    {
        static string Key(HardwareBottleneck b) => $"{b.BottleneckType}|{b.DetectedIssue}";
        var desiredByKey = desired.GroupBy(Key).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        foreach (var old in existing)
        {
            if (desiredByKey.TryGetValue(Key(old), out var match))
            {
                // Condition still holds -> ensure active (re-open if manually closed without physical remediation).
                old.IsResolved = false;
                old.ResolvedAtUtc = null;
                old.ResolvedBy = null;
                old.Severity = match.Severity;
                old.RecommendedAction = match.RecommendedAction;
            }
            else if (!old.IsResolved)
            {
                old.IsResolved = true;
                old.ResolvedAtUtc = nowUtc;
                old.ResolvedBy = actor;
            }
        }

        var existingKeys = existing.Select(Key).ToHashSet(StringComparer.Ordinal);
        foreach (var fresh in desired.Where(d => !existingKeys.Contains(Key(d))))
            db.HardwareBottlenecks.Add(fresh);
    }

    private static string NormalizeMediaType(string? raw)
    {
        if (string.Equals(raw, "NVMe", StringComparison.OrdinalIgnoreCase)) return "NVMe";
        if (string.Equals(raw, "SSD", StringComparison.OrdinalIgnoreCase)) return "SSD";
        return "HDD";
    }

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}
