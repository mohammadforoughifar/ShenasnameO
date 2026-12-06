using System.ComponentModel.DataAnnotations;

namespace Shenasname.Core.Entities;

public sealed class HardwareAlert
{
    public int Id { get; set; }
    public int? SourceComputerId { get; set; }
    public int? TargetComputerId { get; set; }

    [MaxLength(64)] public string? SourceMachineName { get; set; }
    [MaxLength(64)] public string? TargetMachineName { get; set; }

    [MaxLength(40)] public string ComponentType { get; set; } = string.Empty; // RAM | Disk | Monitor | GPU
    [MaxLength(200)] public string ComponentDisplayName { get; set; } = string.Empty;
    [MaxLength(128)] public string ComponentSignature { get; set; } = string.Empty;

    /// <summary>Moved | Removed | Added</summary>
    [MaxLength(20)] public string MovementType { get; set; } = "Moved";

    /// <summary>Pending | Approved | Rejected</summary>
    [MaxLength(20)] public string Status { get; set; } = "Pending";

    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;

    [MaxLength(128)] public string? ReviewedBy { get; set; }
    public DateTime? ReviewedAtUtc { get; set; }
    [MaxLength(500)] public string? ReviewNotes { get; set; }
}

/// <summary>
/// Lightweight software/digital license record used by dashboard expiry KPIs & alerts.
/// Full pool/allocation/probe workflow is part of Phase 2.
/// </summary>
public sealed class LicenseItem
{
    public int Id { get; set; }

    [Required, MaxLength(160)]
    public string Title { get; set; } = string.Empty;

    [MaxLength(60)]
    public string Category { get; set; } = "Software"; // Software | Domain | SSL | Hosting | Panel

    [MaxLength(128)]
    public string? AssignedTo { get; set; }

    public bool IsPerpetual { get; set; }
    public DateTime? ExpirationDateUtc { get; set; }
    public int AlertDaysBefore { get; set; } = 90;
}
