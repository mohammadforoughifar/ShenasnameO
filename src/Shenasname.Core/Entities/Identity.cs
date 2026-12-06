using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Shenasname.Core.Entities;

public sealed class AppUser
{
    public int Id { get; set; }

    /// <summary>Normalized (invariant lower-case) username / sAMAccountName / personnel code.</summary>
    [Required, MaxLength(128)]
    public string Username { get; set; } = string.Empty;

    [MaxLength(200)]
    public string DisplayName { get; set; } = string.Empty;

    [MaxLength(150)]
    public string? Department { get; set; }

    [MaxLength(200)]
    public string? Email { get; set; }

    public bool IsSuperAdmin { get; set; }

    public bool IsActive { get; set; } = true;

    /// <summary>AD | Local (Local accounts are only permitted when App:Mode = Demo).</summary>
    [MaxLength(16)]
    public string Source { get; set; } = "AD";

    /// <summary>PBKDF2-SHA256 hash for local demo accounts only. Never audited.</summary>
    [AuditIgnore, MaxLength(512)]
    public string? PasswordHash { get; set; }

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastLoginAtUtc { get; set; }

    public ICollection<AppUserPermission> Permissions { get; set; } = new List<AppUserPermission>();
}

public sealed class AppUserPermission
{
    public int Id { get; set; }
    public int AppUserId { get; set; }

    [Required, MaxLength(64)]
    public string PermissionKey { get; set; } = string.Empty;

    [ForeignKey(nameof(AppUserId))]
    public AppUser? AppUser { get; set; }
}
