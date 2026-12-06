using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

public sealed class VaultService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    IVaultCryptoService crypto,
    IAuthService authService,
    ICurrentUserContext currentUser) : IVaultService
{
    private static readonly TimeSpan UnlockDuration = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);
    private const int MaxFailedAttempts = 5;
    private const int AgedPasswordDays = 90;

    // Per-user state (keyed by authenticated app username).
    private static readonly ConcurrentDictionary<string, DateTime> UnlockedUntilUtc = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, (int Count, DateTime? LockedUntilUtc)> FailedTracker = new(StringComparer.OrdinalIgnoreCase);

    public async Task<IReadOnlyList<VaultCredentialView>> ListAsync(string? search, string? category, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewVault, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var query = db.VaultCredentials.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(category) && category != "All")
            query = query.Where(v => v.Category == category);

        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            query = query.Where(v => v.Title.Contains(s) || (v.HostOrIp != null && v.HostOrIp.Contains(s)) ||
                                     v.Username.Contains(s) || (v.Location != null && v.Location.Contains(s)));
        }

        var now = DateTime.UtcNow;
        return await query
            .OrderBy(v => v.Category).ThenBy(v => v.Title)
            .Select(v => new VaultCredentialView(
                v.Id, v.Title, v.Category, v.HostOrIp, v.Port, v.Protocol, v.Username, v.Location, v.Notes,
                (now - v.LastPasswordChangedAtUtc).TotalDays > AgedPasswordDays,
                v.LastPasswordChangedAtUtc, v.UpdatedAtUtc))
            .ToListAsync(ct);
    }

    public async Task<bool> IsUnlockedAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewVault, ct);
        var user = await GetLoginNameAsync(ct);
        return UnlockedUntilUtc.TryGetValue(user, out var until) && DateTime.UtcNow < until;
    }

    public async Task<int> RemainingUnlockSecondsAsync(CancellationToken ct = default)
    {
        var user = await GetLoginNameAsync(ct);
        if (UnlockedUntilUtc.TryGetValue(user, out var until) && DateTime.UtcNow < until)
            return Math.Max(0, (int)Math.Ceiling((until - DateTime.UtcNow).TotalSeconds));
        return 0;
    }

    /// <summary>
    /// Re-authenticates THE SAME logged-in user (fixes legacy flaw where any arbitrary AD user's credentials unlocked the vault).
    /// Requires ManageVault permission if the pending intent is a write action (enforced again at Save/Delete).
    /// </summary>
    public async Task<(bool Success, string? Error)> UnlockWithReAuthAsync(string password, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewVault, ct);
        var principal = await currentUser.GetUserAsync(ct);
        var loginName = principal.FindFirst("shenasname:username")?.Value
                        ?? throw new ForbiddenAccessException("نشست کاربری معتبر نیست؛ مجدداً وارد شوید.");

        if (FailedTracker.TryGetValue(loginName, out var fail) && fail.LockedUntilUtc.HasValue && DateTime.UtcNow < fail.LockedUntilUtc.Value)
        {
            var secs = (int)Math.Ceiling((fail.LockedUntilUtc.Value - DateTime.UtcNow).TotalSeconds);
            return (false, $"به دلیل تلاش‌های ناموفق متعدد، تا {secs} ثانیه دیگر امکان تلاش وجود ندارد.");
        }

        if (string.IsNullOrWhiteSpace(password))
            return (false, "کلمه عبور حساب کاربری خود را وارد کنید.");

        var result = await authService.ValidateAsync(loginName, password, ct);
        if (!result.Success)
        {
            var updated = FailedTracker.AddOrUpdate(
                loginName,
                _ => (1, null),
                (_, prev) =>
                {
                    if (prev.LockedUntilUtc.HasValue && DateTime.UtcNow >= prev.LockedUntilUtc.Value)
                        return (1, null);
                    var next = prev.Count + 1;
                    return next >= MaxFailedAttempts ? (next, DateTime.UtcNow.Add(LockoutDuration)) : (next, null);
                });

            await LogAccessAsync(null, "-", "UnlockFailed", loginName, ct);
            var remaining = Math.Max(0, MaxFailedAttempts - updated.Count);
            var msg = updated.LockedUntilUtc.HasValue && DateTime.UtcNow < updated.LockedUntilUtc.Value
                ? "۵ بار رمز اشتباه وارد شد؛ قفل خزانه برای ۵ دقیقه مسدود شد."
                : $"کلمه عبور شما تأیید نشد ({remaining} تلاش باقی‌مانده).";
            return (false, msg);
        }

        FailedTracker.TryRemove(loginName, out _);
        UnlockedUntilUtc[loginName] = DateTime.UtcNow.Add(UnlockDuration);
        await LogAccessAsync(null, "-", "Unlock", loginName, ct);
        return (true, null);
    }

    public async Task LockAsync(CancellationToken ct = default)
    {
        var user = await GetLoginNameAsync(ct);
        UnlockedUntilUtc.TryRemove(user, out _);
    }

    public async Task<(bool Success, string? Plaintext, string? Error)> RevealAsync(int credentialId, bool isCopy, CancellationToken ct = default)
    {
        if (!await IsUnlockedAsync(ct))
            return (false, null, "مدت زمان قفل‌گشایی خزانه به پایان رسیده است. لطفاً مجدداً احراز هویت کنید.");

        var loginName = await GetLoginNameAsync(ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var cred = await db.VaultCredentials.FirstOrDefaultAsync(v => v.Id == credentialId, ct);
        if (cred is null) return (false, null, "رکورد یافت نشد.");

        // Transparent key rotation: upgrade V1 ciphertext to V2 on read.
        if (cred.KeyVersion < 2)
        {
            try
            {
                var plain = crypto.Decrypt(cred.EncryptedPassword, cred.NonceBase64, cred.AuthTagBase64, cred.KeyVersion, crypto.BuildAad(cred.Id, cred.Username));
                var re = crypto.Encrypt(plain, crypto.BuildAad(cred.Id, cred.Username));
                cred.EncryptedPassword = re.CipherBase64;
                cred.NonceBase64 = re.NonceBase64;
                cred.AuthTagBase64 = re.TagBase64;
                cred.KeyVersion = re.KeyVersion;
                await db.SaveChangesAsync(ct);
                await LogAccessAsync(cred.Id, cred.Title, isCopy ? "Copy" : "View", loginName, ct);
                return (true, plain, null);
            }
            catch (CryptographicException)
            {
                return (false, null, "رمزگشایی با کلید قدیمی ناموفق بود؛ نیاز به تنظیم مجدد رمز این رکورد است.");
            }
        }

        try
        {
            var plaintext = crypto.Decrypt(cred.EncryptedPassword, cred.NonceBase64, cred.AuthTagBase64, cred.KeyVersion, crypto.BuildAad(cred.Id, cred.Username));
            await LogAccessAsync(cred.Id, cred.Title, isCopy ? "Copy" : "View", loginName, ct);
            return (true, plaintext, null);
        }
        catch (CryptographicException)
        {
            return (false, null, "خطای یکپارچگی رمزنگاری: رکورد مخدوش شده یا کلید سرور تغییر کرده است.");
        }
    }

    public async Task<int> SaveAsync(VaultSaveRequest request, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageVault, ct);
        if (string.IsNullOrWhiteSpace(request.Title)) throw new ArgumentException("عنوان رکورد الزامی است.");
        if (!string.IsNullOrWhiteSpace(request.HostOrIp) && !NetworkValidators.IsValidHostOrIp(request.HostOrIp))
            throw new ArgumentException("آدرس IP یا نام هاست واردشده معتبر نیست.");
        if (request.Port is < 1 or > 65535) throw new ArgumentException("شماره پورت باید بین ۱ تا ۶۵۵۳۵ باشد.");

        var loginName = await GetLoginNameAsync(ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        VaultCredential entity;
        string action;

        if (request.Id is > 0)
        {
            entity = await db.VaultCredentials.FirstOrDefaultAsync(v => v.Id == request.Id.Value, ct)
                     ?? throw new KeyNotFoundException("رکورد خزانه یافت نشد.");
            action = "Update";
        }
        else
        {
            if (string.IsNullOrWhiteSpace(request.NewPlaintextPassword))
                throw new ArgumentException("برای رکورد جدید، وارد کردن کلمه عبور الزامی است.");
            entity = new VaultCredential
            {
                CreatedAtUtc = DateTime.UtcNow,
                CreatedBy = loginName,
                EncryptedPassword = "PENDING",
                NonceBase64 = "PENDING",
                AuthTagBase64 = "PENDING"
            };
            db.VaultCredentials.Add(entity);
            action = "Create";
        }

        var oldUsername = entity.Username;
        entity.Title = request.Title.Trim();
        entity.Category = string.IsNullOrWhiteSpace(request.Category) ? "Server" : request.Category.Trim();
        entity.HostOrIp = request.HostOrIp?.Trim();
        entity.Port = request.Port;
        entity.Protocol = request.Protocol?.Trim();
        entity.Username = request.Username.Trim();
        entity.Location = request.Location?.Trim();
        entity.Notes = request.Notes?.Trim();
        entity.UpdatedAtUtc = DateTime.UtcNow;

        if (request.Id is null or <= 0)
        {
            // Persist once to obtain the DB identity for AAD binding, then encrypt with AAD(Id, Username).
            await db.SaveChangesAsync(ct);
        }

        if (!string.IsNullOrEmpty(request.NewPlaintextPassword))
        {
            var enc = crypto.Encrypt(request.NewPlaintextPassword, crypto.BuildAad(entity.Id, entity.Username));
            entity.EncryptedPassword = enc.CipherBase64;
            entity.NonceBase64 = enc.NonceBase64;
            entity.AuthTagBase64 = enc.TagBase64;
            entity.KeyVersion = enc.KeyVersion;
            entity.LastPasswordChangedAtUtc = DateTime.UtcNow;
        }
        else if (!string.Equals(oldUsername, entity.Username, StringComparison.Ordinal))
        {
            // Username is part of AAD: re-bind ciphertext to the new username atomically.
            var plain = crypto.Decrypt(entity.EncryptedPassword, entity.NonceBase64, entity.AuthTagBase64, entity.KeyVersion, crypto.BuildAad(entity.Id, oldUsername));
            var enc = crypto.Encrypt(plain, crypto.BuildAad(entity.Id, entity.Username));
            entity.EncryptedPassword = enc.CipherBase64;
            entity.NonceBase64 = enc.NonceBase64;
            entity.AuthTagBase64 = enc.TagBase64;
            entity.KeyVersion = enc.KeyVersion;
        }

        db.CredentialAuditLogs.Add(NewAudit(entity.Id, entity.Title, action, loginName));
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return entity.Id;
    }

    public async Task DeleteAsync(int credentialId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageVault, ct);
        var loginName = await GetLoginNameAsync(ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await db.VaultCredentials.FirstOrDefaultAsync(v => v.Id == credentialId, ct)
                     ?? throw new KeyNotFoundException("رکورد یافت نشد.");
        var title = entity.Title;
        db.VaultCredentials.Remove(entity);
        db.CredentialAuditLogs.Add(NewAudit(null, title, "Delete", loginName));
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<CredentialAuditLog>> RecentAccessLogsAsync(int take = 15, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewVault, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.CredentialAuditLogs.AsNoTracking()
            .OrderByDescending(l => l.TimestampUtc).Take(Math.Clamp(take, 1, 100)).ToListAsync(ct);
    }

    private async Task LogAccessAsync(int? credId, string title, string action, string loginName, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        db.CredentialAuditLogs.Add(NewAudit(credId, title, action, loginName));
        await db.SaveChangesAsync(ct);
    }

    private CredentialAuditLog NewAudit(int? credId, string title, string action, string loginName) => new()
    {
        CredentialId = credId,
        CredentialTitle = title.Length <= 200 ? title : title[..200],
        Action = action,
        Username = loginName,
        IpAddress = currentUser.IpAddress,
        TimestampUtc = DateTime.UtcNow
    };

    private async Task<string> GetLoginNameAsync(CancellationToken ct)
    {
        var principal = await currentUser.GetUserAsync(ct);
        return principal.FindFirst("shenasname:username")?.Value
               ?? principal.Identity?.Name
               ?? "unknown";
    }
}
