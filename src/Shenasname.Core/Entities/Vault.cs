using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Shenasname.Core.Entities;

public sealed class VaultCredential
{
    public int Id { get; set; }

    [Required, MaxLength(200)]
    public string Title { get; set; } = string.Empty;

    /// <summary>Server | Database | Network | Hypervisor | iLO | Firewall | CCTV | Panel | Other</summary>
    [Required, MaxLength(40)]
    public string Category { get; set; } = "Server";

    [MaxLength(253)]
    public string? HostOrIp { get; set; }

    public int? Port { get; set; }

    [MaxLength(30)]
    public string? Protocol { get; set; } // SSH | RDP | HTTPS | WinRM | SQL | IPMI

    [MaxLength(160)]
    public string Username { get; set; } = string.Empty;

    [Required, AuditIgnore]
    public string EncryptedPassword { get; set; } = string.Empty;

    [Required, AuditIgnore, MaxLength(32)]
    public string NonceBase64 { get; set; } = string.Empty;

    [Required, AuditIgnore, MaxLength(32)]
    public string AuthTagBase64 { get; set; } = string.Empty;

    /// <summary>Key-ring version used to encrypt this record (supports seamless key rotation).</summary>
    [AuditIgnore]
    public int KeyVersion { get; set; } = 2;

    [MaxLength(200)]
    public string? Location { get; set; }

    [MaxLength(1000)]
    public string? Notes { get; set; }

    public DateTime LastPasswordChangedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? UpdatedAtUtc { get; set; }

    [MaxLength(128)]
    public string CreatedBy { get; set; } = string.Empty;
}

public sealed class CredentialAuditLog
{
    public long Id { get; set; }
    public int? CredentialId { get; set; }

    [MaxLength(200)]
    public string CredentialTitle { get; set; } = string.Empty;

    /// <summary>Unlock | View | Copy | Create | Update | Delete | UnlockFailed</summary>
    [MaxLength(24)]
    public string Action { get; set; } = string.Empty;

    [MaxLength(128)]
    public string Username { get; set; } = string.Empty;

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}
