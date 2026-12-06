using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Shenasname.Core.Entities;

public sealed class Computer
{
    public int Id { get; set; }

    [Required, MaxLength(64)]
    public string MachineName { get; set; } = string.Empty;

    [MaxLength(45)]
    public string? IPv4Address { get; set; }

    [MaxLength(17)]
    public string? MacAddress { get; set; }

    [MaxLength(45)]
    public string? WifiIPv4Address { get; set; }

    [MaxLength(256)]
    public string? AllIpAddresses { get; set; }

    public bool IsDhcp { get; set; }

    [MaxLength(128)]
    public string? Domain { get; set; }

    [MaxLength(128)]
    public string? CurrentUser { get; set; }

    [MaxLength(128)]
    public string? PersonnelCode { get; set; }

    [MaxLength(150)]
    public string? PersonnelFullName { get; set; }

    [MaxLength(150)]
    public string? DepartmentName { get; set; }

    [MaxLength(150)]
    public string? OperatingSystem { get; set; }

    [MaxLength(128)]
    public string? Manufacturer { get; set; }

    [MaxLength(128)]
    public string? Model { get; set; }

    [MaxLength(128)]
    public string? MotherboardManufacturer { get; set; }

    [MaxLength(128)]
    public string? MotherboardProduct { get; set; }

    [MaxLength(128)]
    public string? MotherboardSerial { get; set; }

    [MaxLength(64)]
    public string? BiosVersion { get; set; }

    [MaxLength(160)]
    public string? CpuName { get; set; }

    public int CpuCores { get; set; }
    public int TotalRamGB { get; set; }

    /// <summary>All timestamps are stored strictly in UTC.</summary>
    public DateTime LastSeenAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public ComputerSecurityStatus? Security { get; set; }
    public ICollection<RamModule> Rams { get; set; } = new List<RamModule>();
    public ICollection<DiskDrive> Disks { get; set; } = new List<DiskDrive>();
    public ICollection<GpuDevice> Gpus { get; set; } = new List<GpuDevice>();
    public ICollection<NetworkAdapter> NetworkAdapters { get; set; } = new List<NetworkAdapter>();
    public ICollection<MonitorDevice> Monitors { get; set; } = new List<MonitorDevice>();
    public ICollection<PeripheralDevice> Peripherals { get; set; } = new List<PeripheralDevice>();
    public ICollection<InstalledSoftware> Softwares { get; set; } = new List<InstalledSoftware>();
    public ICollection<ComputerAuditEntry> AuditEntries { get; set; } = new List<ComputerAuditEntry>();
}

public abstract class ComputerComponentBase
{
    public long Id { get; set; }
    public int ComputerId { get; set; }

    /// <summary>Stable signature used for diff-based sync (avoids delete-all/re-insert churn).</summary>
    [Required, MaxLength(128)]
    public string Signature { get; set; } = string.Empty;

    [ForeignKey(nameof(ComputerId))]
    public Computer? Computer { get; set; }
}

public sealed class RamModule : ComputerComponentBase
{
    [MaxLength(64)] public string? BankLabel { get; set; }
    public int CapacityGB { get; set; }
    public int SpeedMHz { get; set; }
    [MaxLength(100)] public string? Manufacturer { get; set; }
    [MaxLength(128)] public string? PartNumber { get; set; }
    [MaxLength(128)] public string? SerialNumber { get; set; }
}

public sealed class DiskDrive : ComputerComponentBase
{
    [MaxLength(160)] public string Model { get; set; } = string.Empty;
    [MaxLength(32)] public string? InterfaceType { get; set; }
    public int SizeGB { get; set; }
    [MaxLength(128)] public string? SerialNumber { get; set; }
    public int? HealthPercent { get; set; }
    public int? TemperatureC { get; set; }
    [MaxLength(32)] public string SmartStatus { get; set; } = "Unknown";
    public int? FreePercent { get; set; }
    public bool IsSsd { get; set; }
}

public sealed class GpuDevice : ComputerComponentBase
{
    [MaxLength(160)] public string Name { get; set; } = string.Empty;
    [MaxLength(64)] public string? DriverVersion { get; set; }
    public int? VideoMemoryGB { get; set; }
    [MaxLength(64)] public string? Status { get; set; }
}

public sealed class NetworkAdapter : ComputerComponentBase
{
    [MaxLength(160)] public string Name { get; set; } = string.Empty;
    [MaxLength(17)] public string? MacAddress { get; set; }
    [MaxLength(45)] public string? IpAddress { get; set; }
    public int? SpeedMbps { get; set; }
    [MaxLength(64)] public string? Status { get; set; }
    public bool IsWifi { get; set; }
    public bool IsDhcp { get; set; }
}

public sealed class MonitorDevice : ComputerComponentBase
{
    [MaxLength(128)] public string? Model { get; set; }
    [MaxLength(100)] public string? Manufacturer { get; set; }
    [MaxLength(128)] public string? SerialNumber { get; set; }
}

public sealed class PeripheralDevice : ComputerComponentBase
{
    [MaxLength(200)] public string DeviceName { get; set; } = string.Empty;
    [MaxLength(64)] public string? DeviceType { get; set; }
    [MaxLength(64)] public string? Status { get; set; }
}

public sealed class InstalledSoftware
{
    public long Id { get; set; }
    public int ComputerId { get; set; }

    [Required, MaxLength(200)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(80)] public string? Version { get; set; }
    [MaxLength(160)] public string? Publisher { get; set; }
    [MaxLength(20)] public string? InstallDate { get; set; }

    [Required, MaxLength(64)]
    public string Signature { get; set; } = string.Empty;

    [ForeignKey(nameof(ComputerId))]
    public Computer? Computer { get; set; }
}

public sealed class ComputerSecurityStatus
{
    public int Id { get; set; }
    public int ComputerId { get; set; }

    public bool AntivirusEnabled { get; set; }
    [MaxLength(128)] public string? AntivirusName { get; set; }
    public bool AntivirusUpToDate { get; set; }
    public bool FirewallEnabled { get; set; }
    public bool UacEnabled { get; set; }
    public bool BitLockerEnabled { get; set; }
    public bool TpmEnabled { get; set; }
    public bool SmbV1Enabled { get; set; }
    public bool GuestAccountEnabled { get; set; }
    public bool VpnAdapterDetected { get; set; }
    [MaxLength(32)] public string? LastHotFixDate { get; set; }

    /// <summary>0..100 computed security compliance score.</summary>
    public int Score { get; set; }
    public DateTime EvaluatedAtUtc { get; set; } = DateTime.UtcNow;

    // --- Phase 2 Group 2: DLP, exfiltration & persistent audit-ignore state ---
    public bool IsRdpEnabled { get; set; }
    [MaxLength(500)] public string? ActiveCloudStorages { get; set; }
    [MaxLength(500)] public string? ActiveVirtualEnvironments { get; set; }
    [MaxLength(500)] public string? ActiveVpnTools { get; set; }
    public long TotalBytesSentToday { get; set; }
    public bool SuspiciousUploadDetected { get; set; }
    [MaxLength(500)] public string? SuspiciousProcessesInfo { get; set; }
    public int ConnectedUsbDrivesCount { get; set; }
    [MaxLength(20)] public string RiskLevel { get; set; } = "Normal"; // Normal | Warning | Critical
    public DateTime? LastSecurityScanAtUtc { get; set; }

    /// <summary>
    /// Replaces legacy static in-memory ConcurrentDictionary: persists the score at which the operator ignored
    /// current alerts. Automatically re-activates if score drops further or a new unacknowledged finding appears.
    /// </summary>
    public int? IgnoredAtScore { get; set; }
    public DateTime? IgnoredAtUtc { get; set; }
    [MaxLength(128)] public string? IgnoredBy { get; set; }

    [ForeignKey(nameof(ComputerId))]
    public Computer? Computer { get; set; }
}
