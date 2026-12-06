using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Shenasname.Core.Entities;

/// <summary>
/// Network-attached asset entities referenced by the Radar master whitelist, IPAM grid and Topology graph.
/// Full dedicated management workflows for CCTV / Printers / VoIP / UPS are delivered in their respective Phase 2 groups.
/// </summary>
public sealed class CameraDevice
{
    public int Id { get; set; }

    [MaxLength(100)] public string? Brand { get; set; }
    [MaxLength(150)] public string? Model { get; set; }
    [MaxLength(150)] public string? CameraName { get; set; }
    [MaxLength(17)] public string? MacAddress { get; set; }
    [Required, MaxLength(45)] public string IpAddress { get; set; } = string.Empty;
    [MaxLength(50)] public string? SwitchCode { get; set; }
    [MaxLength(150)] public string? NvrStorage { get; set; }
    [MaxLength(150)] public string? NvrStorage2 { get; set; }
    [MaxLength(150)] public string? NvrStorage3 { get; set; }
    [MaxLength(150)] public string? Location { get; set; }
    [MaxLength(50)] public string? Status { get; set; } = "فعال";
    [MaxLength(50)] public string? CameraType { get; set; }
    [MaxLength(50)] public string? Resolution { get; set; }
    [MaxLength(50)] public string? Lens { get; set; }
    [MaxLength(100)] public string? NightVision { get; set; }
    [MaxLength(50)] public string? Microphone { get; set; }
    public bool IsCustoms { get; set; }
    public bool IsOnline { get; set; } = true;
    public DateTime? LastSeenAtUtc { get; set; }
    public bool IsManuallyEdited { get; set; }
    public int? OnvifPort { get; set; } = 80;
    [MaxLength(100)] public string? FirmwareVersion { get; set; }
    [MaxLength(150)] public string? SerialNumber { get; set; }
    public double MapX { get; set; } = 50.0;
    public double MapY { get; set; } = 50.0;
}

public sealed class NvrDevice
{
    public int Id { get; set; }

    [MaxLength(100)] public string? Brand { get; set; }
    [MaxLength(150)] public string? Model { get; set; }
    [MaxLength(150)] public string? Location { get; set; }
    [Required, MaxLength(45)] public string IpLan1 { get; set; } = string.Empty;
    [MaxLength(45)] public string? IpLan2 { get; set; }
    [MaxLength(17)] public string? MacAddress { get; set; }
    [MaxLength(50)] public string? SwitchCode { get; set; }
    public bool IsOnline { get; set; } = true;
}

public sealed class UpsDevice
{
    public int Id { get; set; }

    [MaxLength(100)] public string? Brand { get; set; }
    [MaxLength(150)] public string? ModelSerial { get; set; }
    [Required, MaxLength(50)] public string UpsCode { get; set; } = string.Empty;
    [MaxLength(50)] public string? PowerKva { get; set; }
    [MaxLength(45)] public string? IpAddress { get; set; }
    [MaxLength(200)] public string? Location { get; set; }
    public DateTime? LastInspectionDateUtc { get; set; }
    [MaxLength(500)] public string? InspectionFormUrl { get; set; }
    public int? BatteryCount { get; set; }
    [MaxLength(50)] public string? DeviceStatus { get; set; } = "فعال";
    [MaxLength(100)] public string? SeparateInput { get; set; }
    [MaxLength(100)] public string? OutputDistributionBoard { get; set; }
    [MaxLength(50)] public string? FireAlarm { get; set; }
    [MaxLength(50)] public string? TempControlSystem { get; set; }
    [MaxLength(50)] public string? VideoSurveillance { get; set; }
    [MaxLength(200)] public string? EnvironmentTemp { get; set; }
    [MaxLength(200)] public string? IsolatedEnvironment { get; set; }
    public bool IsOnline { get; set; } = true;
}

public sealed class NetworkPrinter
{
    public int Id { get; set; }

    [Required, MaxLength(150)] public string PrinterName { get; set; } = string.Empty;
    [MaxLength(150)] public string? Model { get; set; }
    [MaxLength(100)] public string? Manufacturer { get; set; }
    [MaxLength(100)] public string? SerialNumber { get; set; }
    [Required, MaxLength(20)] public string ConnectionType { get; set; } = "Network";
    [MaxLength(45)] public string? IpAddress { get; set; }
    [MaxLength(17)] public string? MacAddress { get; set; }
    [MaxLength(50)] public string? SwitchCode { get; set; }
    public int? HostComputerId { get; set; }
    [MaxLength(150)] public string? DepartmentName { get; set; }
    [MaxLength(150)] public string? Location { get; set; }
    [Required, MaxLength(50)] public string Status { get; set; } = "Ready";
    public int? BlackTonerLevel { get; set; }
    public int? CyanTonerLevel { get; set; }
    public int? MagentaTonerLevel { get; set; }
    public int? YellowTonerLevel { get; set; }
    public int? DrumLifeLevel { get; set; }
    public bool IsColor { get; set; }
    public long TotalPageCount { get; set; }
    public DateTime? LastSnmpSyncUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    [ForeignKey(nameof(HostComputerId))]
    public Computer? HostComputer { get; set; }
}

public sealed class VoipPhone
{
    public int Id { get; set; }

    [Required, MaxLength(20)] public string Extension { get; set; } = string.Empty;
    [MaxLength(50)] public string? PersonnelCode { get; set; }
    [MaxLength(150)] public string? FullName { get; set; }
    [MaxLength(150)] public string? Department { get; set; }
    [MaxLength(150)] public string? JobTitle { get; set; }
    public bool IsActiveInBizagi { get; set; } = true;
    [MaxLength(50)] public string Brand { get; set; } = "Yealink";
    [MaxLength(100)] public string? Model { get; set; }
    [MaxLength(45)] public string? IpAddress { get; set; }
    public int? Port { get; set; } = 5060;
    [MaxLength(17)] public string? MacAddress { get; set; }
    [MaxLength(50)] public string? SwitchCode { get; set; }
    [MaxLength(100)] public string? FirmwareVersion { get; set; }
    [MaxLength(50)] public string RegistrationStatus { get; set; } = "Unregistered";
    public int? LatencyMs { get; set; }
    [MaxLength(250)] public string? PhysicalLocation { get; set; }
    public DateTime? LastSeenAtUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}
