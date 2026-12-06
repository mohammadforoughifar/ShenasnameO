using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Integrations;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

public sealed class RemoteControlService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    IRemoteExecutor executor) : IRemoteControlService
{
    private static readonly HashSet<string> AllowedActions = ["restart", "shutdown", "logoff", "lock"];

    public async Task<(bool Success, string Message)> ExecuteAsync(int computerId, string action, CancellationToken ct = default)
    {
        // Server-side authorization guard — never rely on hiding UI buttons!
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageComputers, ct);
        action = action.Trim().ToLowerInvariant();
        if (!AllowedActions.Contains(action))
            return (false, "عملیات درخواستی پشتیبانی نمی‌شود.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pc = await db.Computers.AsNoTracking().FirstOrDefaultAsync(c => c.Id == computerId, ct);
        if (pc is null) return (false, "سیستم یافت نشد.");

        var target = !string.IsNullOrWhiteSpace(pc.IPv4Address) ? pc.IPv4Address.Trim() : pc.MachineName.Trim();
        if (!NetworkValidators.IsValidHostOrIp(target))
            return (false, "آدرس ثبت‌شده برای این سیستم معتبر نیست؛ اجرای دستور به دلایل امنیتی متوقف شد.");

        var actor = await currentUser.GetUsernameAsync(ct);
        var result = await executor.ExecuteAsync(target, action, null, null, ct);

        await using var logDb = await dbFactory.CreateDbContextAsync(ct);
        logDb.ComputerAuditEntries.Add(new ComputerAuditEntry
        {
            ComputerId = computerId,
            Category = "RemoteAction",
            Title = $"دستور از راه دور: {action.ToUpperInvariant()}",
            NewValue = result.Success ? "Success" : "Failed",
            OldValue = result.Output.Length <= 500 ? result.Output : result.Output[..500],
            PerformedBy = actor,
            PerformedAtUtc = DateTime.UtcNow
        });
        await logDb.SaveChangesAsync(ct);
        return result;
    }
}

public sealed class UserAdminService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    Microsoft.Extensions.Caching.Memory.IMemoryCache cache) : IUserAdminService
{
    public async Task<IReadOnlyList<AppUser>> ListUsersAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageUsers, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.AppUsers.AsNoTracking()
            .Include(u => u.Permissions)
            .OrderByDescending(u => u.IsSuperAdmin).ThenBy(u => u.DisplayName)
            .ToListAsync(ct);
    }

    public async Task UpdateAccessAsync(int userId, bool isSuperAdmin, bool isActive, IReadOnlyCollection<string> permissionKeys, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageUsers, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await using var tx = await db.Database.BeginTransactionAsync(ct);

        var user = await db.AppUsers.Include(u => u.Permissions).FirstOrDefaultAsync(u => u.Id == userId, ct)
                   ?? throw new KeyNotFoundException("کاربر یافت نشد.");

        // Safeguard: never allow demoting/disabling the last active SuperAdmin (lockout prevention).
        if (user.IsSuperAdmin && user.IsActive && (!isSuperAdmin || !isActive))
        {
            var otherSuperAdmins = await db.AppUsers.CountAsync(u => u.Id != userId && u.IsSuperAdmin && u.IsActive, ct);
            if (otherSuperAdmins == 0)
                throw new InvalidOperationException("امکان حذف نقش یا غیرفعال کردن آخرین مدیر ارشد (SuperAdmin) سامانه وجود ندارد.");
        }

        user.IsSuperAdmin = isSuperAdmin;
        user.IsActive = isActive;

        var validKeys = permissionKeys.Where(AppPermissions.IsValid).Distinct().ToHashSet(StringComparer.Ordinal);
        foreach (var existing in user.Permissions.Where(p => !validKeys.Contains(p.PermissionKey)).ToList())
            db.AppUserPermissions.Remove(existing);
        var currentKeys = user.Permissions.Select(p => p.PermissionKey).ToHashSet(StringComparer.Ordinal);
        foreach (var add in validKeys.Where(k => !currentKeys.Contains(k)))
            db.AppUserPermissions.Add(new AppUserPermission { AppUserId = user.Id, PermissionKey = add });

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        cache.Remove($"access_fp:{userId}");
    }
}

public sealed class AuditLogService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser) : IAuditLogService
{
    public async Task<PagedResult<EntityAuditLog>> SearchAsync(string? table, string? action, string? username, DateTime? fromUtc, int page, int pageSize, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewAuditLogs, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.EntityAuditLogs.AsNoTracking().AsQueryable();
        if (!string.IsNullOrWhiteSpace(table) && table != "All") q = q.Where(l => l.TableName == table);
        if (!string.IsNullOrWhiteSpace(action) && action != "All") q = q.Where(l => l.Action == action);
        if (!string.IsNullOrWhiteSpace(username))
        {
            var u = username.Trim();
            q = q.Where(l => l.Username.Contains(u));
        }
        if (fromUtc.HasValue) q = q.Where(l => l.TimestampUtc >= fromUtc.Value);

        var total = await q.CountAsync(ct);
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 5, 100);
        var items = await q.OrderByDescending(l => l.TimestampUtc).Skip((page - 1) * pageSize).Take(pageSize).ToListAsync(ct);
        return new PagedResult<EntityAuditLog>(items, total, page, pageSize);
    }

    public async Task<IReadOnlyList<UserAccessLog>> RecentAccessLogsAsync(int take = 20, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewAuditLogs, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.UserAccessLogs.AsNoTracking().OrderByDescending(l => l.TimestampUtc).Take(Math.Clamp(take, 1, 100)).ToListAsync(ct);
    }

    public async Task<int> PurgeOlderThanAsync(int retentionDays, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageAuditLogs, ct);
        if (retentionDays < 30)
            throw new ArgumentException("به دلیل الزامات ممیزی، حداقل نگهداری لاگ‌ها ۳۰ روز است.");

        var actor = await currentUser.GetUsernameAsync(ct);
        var cutoff = DateTime.UtcNow.AddDays(-retentionDays);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var deleted = await db.EntityAuditLogs.Where(l => l.TimestampUtc < cutoff).ExecuteDeleteAsync(ct);

        db.EntityAuditLogs.Add(new EntityAuditLog
        {
            TableName = "EntityAuditLogs",
            RecordId = "0",
            Action = "Purged",
            Username = actor,
            IpAddress = currentUser.IpAddress,
            NewValuesJson = $"{{\"DeletedRows\":{deleted},\"OlderThanDays\":{retentionDays}}}",
            TimestampUtc = DateTime.UtcNow
        });
        await db.SaveChangesAsync(ct);
        return deleted;
    }
}

public sealed class DashboardService(IDbContextFactory<ShenasnameDbContext> dbFactory) : IDashboardService
{
    public async Task<DashboardMetricsDto> GetMetricsAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var now = DateTime.UtcNow;
        var onlineThreshold = now.Subtract(ComputerService.OnlineWindow);
        var soon = now.AddDays(90);
        var agedThreshold = now.AddDays(-90);

        var computers = await db.Computers.AsNoTracking()
            .Include(c => c.Security)
            .Select(c => new
            {
                c.Id, c.MachineName, c.IPv4Address, c.DepartmentName, c.CpuName, c.OperatingSystem,
                c.CurrentUser, c.PersonnelFullName, c.LastSeenAtUtc, c.TotalRamGB,
                Score = c.Security != null ? c.Security.Score : 0,
                c.Security
            })
            .ToListAsync(ct);

        var total = computers.Count;
        var online = computers.Count(c => c.LastSeenAtUtc >= onlineThreshold);
        var avgScore = total > 0 ? (int)Math.Round(computers.Average(c => c.Score)) : 100;
        var compliant = computers.Count(c => c.Score >= 80);

        var deptScores = computers
            .GroupBy(c => string.IsNullOrWhiteSpace(c.DepartmentName) ? "نامشخص" : c.DepartmentName!)
            .Select(g => new DepartmentScoreDto(
                g.Key,
                g.Count(),
                g.Count(x => x.LastSeenAtUtc >= onlineThreshold),
                (int)Math.Round(g.Average(x => x.Score))))
            .OrderByDescending(d => d.ComputerCount)
            .Take(8)
            .ToList();

        var pendingAlerts = await db.HardwareAlerts.AsNoTracking()
            .Where(a => a.Status == "Pending")
            .OrderByDescending(a => a.DetectedAtUtc).Take(6).ToListAsync(ct);
        var pendingCount = await db.HardwareAlerts.AsNoTracking().CountAsync(a => a.Status == "Pending", ct);

        var expiringLicenses = await db.LicenseItems.AsNoTracking()
            .Where(l => !l.IsPerpetual && l.ExpirationDateUtc != null && l.ExpirationDateUtc <= soon)
            .OrderBy(l => l.ExpirationDateUtc).Take(6).ToListAsync(ct);

        var agedVault = await db.VaultCredentials.AsNoTracking().CountAsync(v => v.LastPasswordChangedAtUtc < agedThreshold, ct);
        var activeUsers = await db.AppUsers.AsNoTracking().CountAsync(u => u.IsActive, ct);

        var atRisk = await db.Computers.AsNoTracking().Include(c => c.Security)
            .Where(c => c.Security == null || c.Security.Score < 80)
            .OrderBy(c => c.Security != null ? c.Security.Score : 0)
            .Take(6).ToListAsync(ct);

        var recentAudit = await db.EntityAuditLogs.AsNoTracking()
            .OrderByDescending(l => l.TimestampUtc).Take(8).ToListAsync(ct);

        int Percent(int count) => total > 0 ? (int)Math.Round(count * 100.0 / total) : 100;
        var securityCoverage = new List<int>
        {
            Percent(computers.Count(c => c.Security != null && c.Security.AntivirusEnabled)),
            Percent(computers.Count(c => c.Security != null && c.Security.FirewallEnabled)),
            Percent(computers.Count(c => c.Security != null && c.Security.UacEnabled)),
            Percent(computers.Count(c => c.Security != null && c.Security.BitLockerEnabled)),
            Percent(computers.Count(c => c.Security != null && !c.Security.SmbV1Enabled)),
            avgScore
        };

        return new DashboardMetricsDto(
            total, online, total - online, avgScore, compliant, total - compliant,
            pendingCount, expiringLicenses.Count, agedVault, activeUsers,
            deptScores, pendingAlerts, atRisk, expiringLicenses, recentAudit, securityCoverage);
    }
}
