using System.Security.Cryptography;
using System.Text;

namespace Shenasname.Core.Security;

/// <summary>
/// Deterministic digest of a user's effective access state.
/// Embedded in the auth cookie so revoking a permission, changing SuperAdmin role, or disabling the account
/// invalidates existing sessions immediately on next validation (no stale cookie privileges).
/// </summary>
public static class AccessFingerprint
{
    public const string ClaimType = "shenasname:access_fp";

    public static string Compute(bool isSuperAdmin, bool isActive, IEnumerable<string> permissionKeys)
    {
        var sorted = permissionKeys.Where(AppPermissions.IsValid).Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal);
        var payload = $"{(isActive ? 1 : 0)}|{(isSuperAdmin ? 1 : 0)}|{string.Join(',', sorted)}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload)))[..24];
    }
}
