using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Auth;

/// <summary>
/// Production Active Directory adapter.
/// - Uses DNS domain name (no hardcoded single DC IP -> automatic failover across DCs).
/// - Enforces Negotiate + Signing + Sealing.
/// - Checks account Enabled and required OU (default OU=IT).
/// - Offloads blocking LDAP calls to a worker thread and returns generic errors to callers.
/// </summary>
public sealed class ActiveDirectoryAuthService(IConfiguration config, ILogger<ActiveDirectoryAuthService> logger) : IAuthService
{
    public string SourceName => "AD";

    public async Task<AuthResult> ValidateAsync(string username, string password, CancellationToken ct = default)
    {
        username = PersianDateHelper.NormalizePersianDigitsAndLetters(username);
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            return AuthResult.Fail(username, "نام کاربری و کلمه عبور الزامی است.");

        if (username.Contains('@')) username = username.Split('@')[0];
        if (username.Contains('\\')) username = username.Split('\\').Last();

        // Prevent LDAP filter / path injection into PrincipalContext lookups.
        if (!NetworkValidators.IsValidHostname(username.Replace("_", "-")) || username.Length > 64)
            return AuthResult.Fail(username, "فرمت نام کاربری دامین معتبر نیست.");

        var domain = config["ActiveDirectory:Domain"] ?? "oghab.com";
        var requiredOu = config["ActiveDirectory:RequiredOu"] ?? "IT";

        return await Task.Run(() => OperatingSystem.IsWindows()
            ? ValidateOnWindows(username, password, domain, requiredOu, ct)
            : AuthResult.Fail(username, "احراز هویت Active Directory (Kerberos/Negotiate) در این نسخه نیازمند میزبانی Windows Server است."), ct);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private AuthResult ValidateOnWindows(string username, string password, string domain, string requiredOu, CancellationToken ct)
    {
            try
            {
                ct.ThrowIfCancellationRequested();
                const ContextOptions options = ContextOptions.Negotiate | ContextOptions.Signing | ContextOptions.Sealing;
                using var context = new PrincipalContext(ContextType.Domain, domain, null, options);
                if (!context.ValidateCredentials(username, password, options))
                    return AuthResult.Fail(username, "نام کاربری یا کلمه عبور دامین اشتباه است.");

                using var principal = UserPrincipal.FindByIdentity(context, IdentityType.SamAccountName, username);
                if (principal is null)
                    return AuthResult.Fail(username, "اطلاعات هویتی کاربر در دامین یافت نشد.");

                if (principal.Enabled == false)
                    return AuthResult.Fail(username, "حساب کاربری شما در دامین غیرفعال است.");

                if (!string.IsNullOrWhiteSpace(requiredOu))
                {
                    var ouToken = $"OU={requiredOu}";
                    var dnParts = SplitDistinguishedName(principal.DistinguishedName ?? string.Empty);
                    if (!dnParts.Any(p => p.Trim().Equals(ouToken, StringComparison.OrdinalIgnoreCase)))
                        return AuthResult.Fail(username, "دسترسی غیرمجاز: ورود صرفاً برای کارکنان واحد فناوری اطلاعات (IT) مجاز است.");
                }

                var display = !string.IsNullOrWhiteSpace(principal.DisplayName)
                    ? principal.DisplayName
                    : $"{principal.GivenName} {principal.Surname}".Trim();
                if (string.IsNullOrWhiteSpace(display)) display = username;

                string? dept = null;
                if (principal.GetUnderlyingObject() is DirectoryEntry entry && entry.Properties.Contains("department"))
                    dept = entry.Properties["department"].Value?.ToString();

                return AuthResult.Ok(username, display, dept, principal.EmailAddress, SourceName);
            }
            catch (PrincipalServerDownException ex)
            {
                logger.LogError(ex, "عدم دسترسی به دامین کنترلرهای {Domain}", domain);
                return AuthResult.Fail(username, "ارتباط با سرور دامین برقرار نشد. لطفاً بعداً تلاش کنید.");
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "خطای احراز هویت دامین برای کاربر {Username}", username);
                return AuthResult.Fail(username, "خطا در برقراری ارتباط امن با سرویس دامین.");
            }
    }

    /// <summary>Splits an LDAP DN on unescaped commas only (handles CN=Doe\, John,OU=IT,...).</summary>
    internal static IReadOnlyList<string> SplitDistinguishedName(string dn)
    {
        var parts = new List<string>();
        var current = new System.Text.StringBuilder();
        bool escaped = false;
        foreach (var c in dn)
        {
            if (escaped) { current.Append(c); escaped = false; continue; }
            if (c == '\\') { current.Append(c); escaped = true; continue; }
            if (c == ',') { parts.Add(current.ToString()); current.Clear(); continue; }
            current.Append(c);
        }
        if (current.Length > 0) parts.Add(current.ToString());
        return parts;
    }
}

/// <summary>
/// Demo-mode only local authenticator using PBKDF2-SHA256 hashes stored in SQLite.
/// Never registered when App:Mode != Demo.
/// </summary>
public sealed class LocalDemoAuthService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    IPasswordHasher hasher) : IAuthService
{
    public string SourceName => "Local";

    public async Task<AuthResult> ValidateAsync(string username, string password, CancellationToken ct = default)
    {
        username = PersianDateHelper.NormalizePersianDigitsAndLetters(username).ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            return AuthResult.Fail(username, "نام کاربری و کلمه عبور الزامی است.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.AppUsers.AsNoTracking().FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null || user.Source != "Local" || user.PasswordHash is null || !hasher.Verify(password, user.PasswordHash))
            return AuthResult.Fail(username, "نام کاربری یا کلمه عبور اشتباه است.");
        if (!user.IsActive)
            return AuthResult.Fail(username, "حساب کاربری شما غیرفعال شده است.");

        return AuthResult.Ok(user.Username, user.DisplayName, user.Department, user.Email, SourceName);
    }
}

public sealed class AccountService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    IAuthService authService,
    ILogger<AccountService> logger) : IAccountService
{
    public async Task<(bool Success, string? Error)> SignInAsync(
        string username,
        string password,
        string? ipAddress,
        string? userAgent,
        Func<ClaimsPrincipal, Task> signInCallback,
        CancellationToken ct = default)
    {
        var normalizedInput = PersianDateHelper.NormalizePersianDigitsAndLetters(username);
        var result = await authService.ValidateAsync(normalizedInput, password, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        if (!result.Success)
        {
            db.UserAccessLogs.Add(new UserAccessLog
            {
                Username = Truncate(normalizedInput, 128),
                ActionType = "LoginFailed",
                IpAddress = ipAddress,
                UserAgent = Truncate(userAgent, 512),
                TimestampUtc = DateTime.UtcNow
            });
            await db.SaveChangesAsync(ct);
            return (false, result.ErrorMessage ?? "ورود ناموفق بود.");
        }

        var normalizedUsername = result.Username.Trim().ToLowerInvariant();
        var appUser = await db.AppUsers
            .Include(u => u.Permissions)
            .FirstOrDefaultAsync(u => u.Username == normalizedUsername, ct);

        if (appUser is null)
        {
            appUser = new AppUser
            {
                Username = normalizedUsername,
                DisplayName = result.DisplayName,
                Department = result.Department,
                Email = result.Email,
                Source = result.Source,
                IsSuperAdmin = false,
                IsActive = true,
                CreatedAtUtc = DateTime.UtcNow
            };
            db.AppUsers.Add(appUser);
            try
            {
                await db.SaveChangesAsync(ct);
            }
            catch (DbUpdateException)
            {
                // Concurrent first-login race: unique index on Username protected us; reload existing row.
                db.Entry(appUser).State = EntityState.Detached;
                appUser = await db.AppUsers.Include(u => u.Permissions)
                    .FirstAsync(u => u.Username == normalizedUsername, ct);
            }
        }
        else
        {
            appUser.DisplayName = result.DisplayName;
            appUser.Department = result.Department ?? appUser.Department;
            appUser.Email = result.Email ?? appUser.Email;
        }

        if (!appUser.IsActive)
            return (false, "دسترسی حساب شما در سامانه توسط مدیر مسدود شده است.");

        appUser.LastLoginAtUtc = DateTime.UtcNow;
        db.UserAccessLogs.Add(new UserAccessLog
        {
            Username = normalizedUsername,
            FullName = Truncate(result.DisplayName, 200),
            ActionType = "Login",
            IpAddress = ipAddress,
            UserAgent = Truncate(userAgent, 512),
            TimestampUtc = DateTime.UtcNow
        });
        await db.SaveChangesAsync(ct);

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, appUser.Id.ToString()),
            new(ClaimTypes.Name, appUser.DisplayName),
            new(AppClaimTypes.UserId, appUser.Id.ToString()),
            new(AppClaimTypes.Department, appUser.Department ?? string.Empty),
            new(AppClaimTypes.AuthSource, appUser.Source),
            new("shenasname:username", appUser.Username),
            new(AccessFingerprint.ClaimType, AccessFingerprint.Compute(appUser.IsSuperAdmin, appUser.IsActive, appUser.Permissions.Select(p => p.PermissionKey)))
        };
        if (appUser.IsSuperAdmin)
            claims.Add(new Claim(ClaimTypes.Role, "SuperAdmin"));
        foreach (var p in appUser.Permissions.Where(p => AppPermissions.IsValid(p.PermissionKey)))
            claims.Add(new Claim(AppClaimTypes.Permission, p.PermissionKey));

        var identity = new ClaimsIdentity(claims, "Cookies");
        await signInCallback(new ClaimsPrincipal(identity));
        logger.LogInformation("ورود موفق کاربر {Username} از IP {Ip}", normalizedUsername, ipAddress);
        return (true, null);
    }

    private static string Truncate(string? value, int max) =>
        string.IsNullOrEmpty(value) ? string.Empty : (value.Length <= max ? value : value[..max]);
}
