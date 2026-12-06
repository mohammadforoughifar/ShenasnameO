using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

public sealed class HardwareHealthService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser) : IHardwareHealthService
{
    public async Task<HardwareFleetMetrics> GetFleetMetricsAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewHardwareReports, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var computers = await db.Computers.AsNoTracking().ToListAsync(ct);
        var disks = await db.Disks.AsNoTracking().ToListAsync(ct);
        var disksByPc = disks.GroupBy(d => d.ComputerId).ToDictionary(g => g.Key, g => (IReadOnlyList<DiskDrive>)g.ToList());
        return HardwareDiagnosticsAnalyzer.ComputeFleetMetrics(
            computers, id => disksByPc.GetValueOrDefault(id, []), DateTime.UtcNow);
    }

    public async Task<IReadOnlyList<HardwareBottleneck>> ListBottlenecksAsync(
        bool includeResolved = false, string? type = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewHardwareReports, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.HardwareBottlenecks.AsNoTracking().Include(b => b.Computer).AsQueryable();
        if (!includeResolved) q = q.Where(b => !b.IsResolved);
        if (!string.IsNullOrWhiteSpace(type) && type != "all") q = q.Where(b => b.BottleneckType == type);
        return await q.OrderBy(b => b.IsResolved)
            .ThenBy(b => b.Severity == "Critical" ? 0 : b.Severity == "Warning" ? 1 : 2)
            .ThenByDescending(b => b.DetectedAtUtc).Take(1000).ToListAsync(ct);
    }

    public async Task ResolveBottleneckAsync(int bottleneckId, bool resolved, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureAnyManageAsync(currentUser, "تغییر وضعیت گلوگاه سخت‌افزاری", ct,
            AppPermissions.ApproveHardwareAlerts, AppPermissions.ManageComputers);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var b = await db.HardwareBottlenecks.FirstOrDefaultAsync(x => x.Id == bottleneckId, ct)
                ?? throw new KeyNotFoundException("گلوگاه یافت نشد.");
        b.IsResolved = resolved;
        b.ResolvedAtUtc = resolved ? DateTime.UtcNow : null;
        b.ResolvedBy = resolved ? Cut(await currentUser.GetUsernameAsync(ct), 128) : null;
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<DiskHealthRowDto>> ListDiskHealthAsync(string filter = "all", string? search = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewHardwareReports, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pcs = await db.Computers.AsNoTracking().ToDictionaryAsync(c => c.Id, ct);
        var disks = await db.Disks.AsNoTracking().ToListAsync(ct);

        // Latest deep snapshot per computer+model (supplements Win32_DiskDrive basics with NVMe wear & C: free space)
        var snapshots = await db.DiskHealthSnapshots.AsNoTracking().ToListAsync(ct);
        var snapByPcModel = snapshots
            .GroupBy(s => (s.ComputerId, s.Model.Trim()))
            .ToDictionary(g => g.Key, g => g.OrderByDescending(s => s.SnapshotDateUtc).First());

        var rows = new List<DiskHealthRowDto>();
        foreach (var d in disks)
        {
            if (!pcs.TryGetValue(d.ComputerId, out var pc)) continue;
            snapByPcModel.TryGetValue((pc.Id, d.Model.Trim()), out var snap);

            var health = d.HealthPercent ?? snap?.EstimatedLifeRemainingPercent;
            var temp = d.TemperatureC ?? snap?.TemperatureCelsius;
            var smart = !string.IsNullOrWhiteSpace(d.SmartStatus) && d.SmartStatus != "Unknown"
                ? d.SmartStatus
                : snap?.SmartStatus ?? "Unknown";
            var freePct = d.FreePercent ?? (snap?.DriveCFreePercent.HasValue == true ? (int)Math.Round(snap.DriveCFreePercent.Value) : null);
            var freeGb = snap?.DriveCFreeGb ?? (freePct.HasValue && d.SizeGB > 0 ? Math.Round(d.SizeGB * freePct.Value / 100.0, 1) : null);
            var media = snap?.MediaType ?? (d.InterfaceType?.Contains("NVMe", StringComparison.OrdinalIgnoreCase) == true
                ? "NVMe"
                : d.IsSsd ? "SSD" : "HDD");

            var rank = RankDisk(smart, health, temp, snap?.WearPercent, freePct, freeGb);
            var lastSeen = snap?.SnapshotDateUtc > pc.LastSeenAtUtc ? snap.SnapshotDateUtc : pc.LastSeenAtUtc;

            if (filter switch
            {
                "critical" => rank != 0,
                "warning" => rank != 1,
                "healthy" => rank != 2,
                "ssd" => media is not ("SSD" or "NVMe"),
                "hdd" => media != "HDD",
                _ => false
            }) continue;

            if (!string.IsNullOrWhiteSpace(search))
            {
                var s = SecurityPostureAnalyzer.NormalizeFa(search);
                var hay = SecurityPostureAnalyzer.NormalizeFa($"{pc.MachineName} {pc.PersonnelFullName} {pc.DepartmentName} {d.Model} {d.SerialNumber}");
                if (!hay.Contains(s, StringComparison.OrdinalIgnoreCase)) continue;
            }

            rows.Add(new DiskHealthRowDto(
                pc.Id, pc.MachineName, pc.PersonnelFullName ?? pc.CurrentUser, pc.DepartmentName,
                d.Id, d.Model, d.SerialNumber, media, d.SizeGB, health, temp, smart, freePct, freeGb, lastSeen, rank));
        }

        return rows.OrderBy(r => r.SeverityRank)
            .ThenBy(r => r.HealthPercent ?? 100)
            .ThenBy(r => r.MachineName).ToList();
    }

    public async Task<IReadOnlyList<DiskHealthSnapshot>> GetDiskSnapshotsAsync(int computerId, int take = 30, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewHardwareReports, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.DiskHealthSnapshots.AsNoTracking()
            .Where(s => s.ComputerId == computerId)
            .OrderByDescending(s => s.SnapshotDateUtc).Take(Math.Clamp(take, 1, 200)).ToListAsync(ct);
    }

    public async Task<(int FailingDisks, int WornSsds, int HddBootBottlenecks, int RamBottlenecks, int OverheatingDisks)> GetDiskKpisAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewHardwareReports, ct);
        var disks = await ListDiskHealthAsync("all", null, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var activeBottlenecks = await db.HardwareBottlenecks.AsNoTracking().Where(b => !b.IsResolved).ToListAsync(ct);

        return (
            disks.Count(d => d.SmartStatus.Contains("PredFail", StringComparison.OrdinalIgnoreCase) ||
                             d.SmartStatus.Contains("Unhealthy", StringComparison.OrdinalIgnoreCase) ||
                             d.SmartStatus.Contains("Bad", StringComparison.OrdinalIgnoreCase)),
            disks.Count(d => d.HealthPercent is <= 15),
            activeBottlenecks.Count(b => b.BottleneckType == "StorageBottleneck" && b.DetectedIssue.Contains("هارد مکانیکی")),
            activeBottlenecks.Count(b => b.BottleneckType == "RamBottleneck"),
            disks.Count(d => d.TemperatureC is >= 60));
    }

    public async Task<int> RefreshDiagnosticsAsync(CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureAnyManageAsync(currentUser, "ارزیابی مجدد سلامت سخت‌افزار", ct,
            AppPermissions.ApproveHardwareAlerts, AppPermissions.ManageComputers, AppPermissions.ManageDatacenter);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ids = await db.Computers.AsNoTracking().Select(c => c.Id).ToListAsync(ct);
        var now = DateTime.UtcNow;
        var actor = await currentUser.GetUsernameAsync(ct);
        var total = 0;

        foreach (var id in ids)
        {
            ct.ThrowIfCancellationRequested();
            await using var scopedDb = await dbFactory.CreateDbContextAsync(ct);
            var pc = await SecurityEvaluationEngine.WithGraph(scopedDb.Computers).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (pc is null) continue;

            var desired = HardwareDiagnosticsAnalyzer.DetectBottlenecks(pc, pc.Disks.ToList(), pc.Rams.ToList(), now);

            // Enrich from the most recent deep snapshot (≤ 24h) when Win32_DiskDrive lacks wear/free-space telemetry.
            var recentSnaps = await scopedDb.DiskHealthSnapshots.AsNoTracking()
                .Where(s => s.ComputerId == id && s.SnapshotDateUtc > now.AddHours(-24))
                .OrderByDescending(s => s.SnapshotDateUtc).ToListAsync(ct);
            if (recentSnaps.Count > 0)
            {
                var latestPerDisk = recentSnaps.GroupBy(s => s.DeviceId).Select(g => g.First()).ToList();
                var boot = latestPerDisk.FirstOrDefault(s => s.IsBootDrive) ?? latestPerDisk.First();
                var diagPayload = latestPerDisk.Select(s => new AgentInventoryReportDto.DiskDiagnosticDto(
                    DeviceId: s.DeviceId,
                    FriendlyName: s.Model,
                    MediaType: s.MediaType,
                    Model: s.Model,
                    SizeGb: s.TotalSizeGb,
                    HealthStatus: s.SmartStatus is "Unhealthy" or "PredFail" ? 2 : s.SmartStatus == "Warning" ? 1 : 0,
                    PredictFailure: s.SmartStatus == "PredFail",
                    WearPercent: s.WearPercent,
                    EstimatedLifeRemaining: s.EstimatedLifeRemainingPercent,
                    TemperatureCelsius: s.TemperatureCelsius,
                    ReadErrorsTotal: s.ReadErrorsTotal,
                    WriteErrorsTotal: s.WriteErrorsTotal,
                    IsBootDrive: s.IsBootDrive)).ToList();
                desired = HardwareDiagnosticsAnalyzer.DetectBottlenecks(
                    pc, pc.Disks.ToList(), pc.Rams.ToList(), now, diagPayload, boot.DriveCFreeGb);
            }

            var existing = await scopedDb.HardwareBottlenecks.Where(b => b.ComputerId == id).ToListAsync(ct);
            SecurityEvaluationEngine.ReconcileBottlenecks(scopedDb, existing, desired, now, actor);
            await scopedDb.SaveChangesAsync(ct);
            total += desired.Count;
        }
        return total;
    }

    public async Task<IReadOnlyList<Computer>> ListByTierAsync(HardwareTier tier, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewHardwareReports, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pcs = await db.Computers.AsNoTracking().Include(c => c.Disks).ToListAsync(ct);
        if (tier == HardwareTier.All) return pcs.OrderBy(c => c.MachineName).ToList();
        return pcs.Where(c => HardwareDiagnosticsAnalyzer.ClassifyTier(c, c.Disks.ToList()) == tier)
            .OrderBy(c => c.MachineName).ToList();
    }

    internal static int RankDisk(string smart, int? health, int? temp, int? wear, int? freePct, double? freeGb)
    {
        if (smart.Contains("PredFail", StringComparison.OrdinalIgnoreCase) ||
            smart.Contains("Unhealthy", StringComparison.OrdinalIgnoreCase) ||
            smart.Contains("Bad", StringComparison.OrdinalIgnoreCase) ||
            health is <= 10 || wear is >= 90 || freeGb is < 10)
            return 0;

        if (smart.Contains("Warning", StringComparison.OrdinalIgnoreCase) ||
            health is <= 25 || wear is >= 80 || temp is >= 60 ||
            freePct is < 15 || freeGb is < 20)
            return 1;

        return 2;
    }

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}
