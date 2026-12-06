using Shenasname.Core.Abstractions;
using Shenasname.Core.Security;

namespace Shenasname.Infrastructure.Services;

/// <summary>
/// Centralized mutation gates for modules whose legacy domain only had a View* permission key.
/// SuperAdmin is always allowed. Otherwise:
/// - Datacenter &amp; Sophos mutations -> ManageDatacenter (same "مرکز داده و امنیت" category).
/// - Security blacklist policy authoring -> ManageDatacenter (organization-wide security posture).
/// - Client security actions (ignore/ack/deep-audit/reevaluate) -> ManageComputers (same "کلاینت‌ها و سخت‌افزار").
/// - Hardware bottleneck resolution -> ApproveHardwareAlerts (same "کلاینت‌ها و سخت‌افزار").
/// </summary>
internal static class OperationalAccessGuard
{
    public static async Task EnsureAnyManageAsync(ICurrentUserContext user, string actionTitleFa, CancellationToken ct, params string[] permissions)
    {
        if (await user.IsSuperAdminAsync(ct)) return;
        foreach (var p in permissions)
            if (await user.HasPermissionAsync(p, ct))
                return;
        throw new ForbiddenAccessException($"برای «{actionTitleFa}» یکی از مجوزهای [{string.Join(" / ", permissions)}] لازم است.");
    }

    public static Task EnsureDatacenterManageAsync(ICurrentUserContext u, string title, CancellationToken ct) =>
        EnsureAnyManageAsync(u, title, ct, AppPermissions.ManageDatacenter);

    public static Task EnsureClientSecurityManageAsync(ICurrentUserContext u, string title, CancellationToken ct) =>
        EnsureAnyManageAsync(u, title, ct, AppPermissions.ManageComputers);
}
