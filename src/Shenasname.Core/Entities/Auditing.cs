using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Shenasname.Core.Entities;

/// <summary>
/// Marks a property that must never be serialized into audit-trail JSON (secrets, keys, password hashes).
/// </summary>
[AttributeUsage(AttributeTargets.Property)]
public sealed class AuditIgnoreAttribute : Attribute;

public sealed class EntityAuditLog
{
    public long Id { get; set; }

    [MaxLength(128)]
    public string TableName { get; set; } = string.Empty;

    [MaxLength(64)]
    public string RecordId { get; set; } = "0";

    [MaxLength(16)]
    public string Action { get; set; } = string.Empty; // Added | Modified | Deleted | Purged

    [MaxLength(128)]
    public string Username { get; set; } = "System";

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    public string? OldValuesJson { get; set; }

    public string? NewValuesJson { get; set; }

    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}

public sealed class UserAccessLog
{
    public long Id { get; set; }

    [MaxLength(128)]
    public string Username { get; set; } = string.Empty;

    [MaxLength(200)]
    public string? FullName { get; set; }

    [MaxLength(32)]
    public string ActionType { get; set; } = string.Empty; // Login | LoginFailed | Logout

    [MaxLength(45)]
    public string? IpAddress { get; set; }

    [MaxLength(512)]
    public string? UserAgent { get; set; }

    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}

public sealed class ComputerAuditEntry
{
    public long Id { get; set; }
    public int ComputerId { get; set; }

    [MaxLength(64)]
    public string Category { get; set; } = string.Empty; // Hardware | Security | Owner | RemoteAction | Agent

    [MaxLength(200)]
    public string Title { get; set; } = string.Empty;

    [MaxLength(128)]
    public string? FieldOrComponent { get; set; }

    [MaxLength(500)]
    public string? OldValue { get; set; }

    [MaxLength(500)]
    public string? NewValue { get; set; }

    [MaxLength(128)]
    public string PerformedBy { get; set; } = "Agent";

    public DateTime PerformedAtUtc { get; set; } = DateTime.UtcNow;

    [ForeignKey(nameof(ComputerId))]
    public Computer? Computer { get; set; }
}
