using System.ComponentModel.DataAnnotations;
using Shenasname.Core.Entities;

namespace Shenasname.Core.DTOs;

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int TotalCount, int Page, int PageSize)
{
    public int TotalPages => Math.Max(1, (int)Math.Ceiling(TotalCount / (double)Math.Max(1, PageSize)));
}

public sealed class ComputerFilter
{
    public string? Search { get; set; }
    public string? Department { get; set; }
    public string? OnlineStatus { get; set; } // all | online | offline
    public string? SecurityStatus { get; set; } // all | compliant | at_risk
    public string? DeviceKind { get; set; } // all | client | server
    public bool OnlyMissingOwner { get; set; }
    public string SortBy { get; set; } = "lastSeen";
    public bool Descending { get; set; } = true;
    public int Page { get; set; } = 1;
    public int PageSize { get; set; } = 10;
}

public sealed class AgentInventoryReportDto
{
    [Required, StringLength(64, MinimumLength = 1)]
    public string MachineName { get; set; } = string.Empty;

    [StringLength(45)] public string? IPv4Address { get; set; }
    [StringLength(32)] public string? MacAddress { get; set; }
    [StringLength(128)] public string? Domain { get; set; }
    [StringLength(128)] public string? CurrentUser { get; set; }
    [StringLength(150)] public string? OperatingSystem { get; set; }
    [StringLength(128)] public string? Manufacturer { get; set; }
    [StringLength(128)] public string? Model { get; set; }
    [StringLength(128)] public string? MotherboardManufacturer { get; set; }
    [StringLength(128)] public string? MotherboardProduct { get; set; }
    [StringLength(128)] public string? MotherboardSerial { get; set; }
    [StringLength(64)] public string? BiosVersion { get; set; }
    [StringLength(160)] public string? CpuName { get; set; }
    [Range(0, 1024)] public int CpuCores { get; set; }
    [Range(0, 65536)] public int TotalRamGB { get; set; }

    public List<RamDto> Rams { get; set; } = [];
    public List<DiskDto> Disks { get; set; } = [];
    public List<GpuDto> Gpus { get; set; } = [];
    public List<NicDto> NetworkAdapters { get; set; } = [];
    public List<MonitorDto> Monitors { get; set; } = [];
    public List<PeripheralDto> Peripherals { get; set; } = [];
    public List<SoftwareDto> Softwares { get; set; } = [];
    public SecurityDto? Security { get; set; }

    /// <summary>Optional deep SMART / wear / OS free-space diagnostics (backward-compatible with v1 agents).</summary>
    public DiagnosticsPayloadDto? Diagnostics { get; set; }

    public sealed record RamDto(string? BankLabel, int CapacityGB, int SpeedMHz, string? Manufacturer, string? PartNumber, string? SerialNumber);
    public sealed record DiskDto(string Model, string? InterfaceType, int SizeGB, string? SerialNumber, int? HealthPercent, int? TemperatureC, string? SmartStatus, int? FreePercent, bool IsSsd);
    public sealed record GpuDto(string Name, string? DriverVersion, int? VideoMemoryGB, string? Status);
    public sealed record NicDto(string Name, string? MacAddress, string? IpAddress, int? SpeedMbps, string? Status, bool IsWifi, bool IsDhcp);
    public sealed record MonitorDto(string? Model, string? Manufacturer, string? SerialNumber);
    public sealed record PeripheralDto(string DeviceName, string? DeviceType, string? Status);
    public sealed record SoftwareDto(string Name, string? Version, string? Publisher, string? InstallDate);
    public sealed record SecurityDto(bool AntivirusEnabled, string? AntivirusName, bool AntivirusUpToDate, bool FirewallEnabled,
        bool UacEnabled, bool BitLockerEnabled, bool TpmEnabled, bool SmbV1Enabled, bool GuestAccountEnabled,
        bool VpnAdapterDetected, string? LastHotFixDate)
    {
        // Optional Phase 2 DLP / exfiltration signals — omitted by older agents (defaults keep 100% compatibility).
        public bool IsRdpEnabled { get; init; }
        [StringLength(500)] public string? ActiveCloudStorages { get; init; }
        [StringLength(500)] public string? ActiveVirtualEnvironments { get; init; }
        [StringLength(500)] public string? ActiveVpnTools { get; init; }
        [Range(0, long.MaxValue)] public long TotalBytesSentToday { get; init; }
        public bool SuspiciousUploadDetected { get; init; }
        [StringLength(500)] public string? SuspiciousProcessesInfo { get; init; }
        [Range(0, 256)] public int ConnectedUsbDrivesCount { get; init; }
        [StringLength(600)] public string? RunningProcessesCsv { get; init; }
    }

    public sealed class DiagnosticsPayloadDto
    {
        public List<DiskDiagnosticDto> Disks { get; set; } = [];
        [Range(0, 100000)] public double? SystemDriveFreeGb { get; set; }
        [Range(0, 100)] public double? SystemDriveFreePercent { get; set; }
    }

    public sealed record DiskDiagnosticDto(
        [property: StringLength(50)] string? DeviceId,
        [property: StringLength(150)] string? FriendlyName,
        [property: StringLength(20)] string? MediaType,
        [property: StringLength(150)] string? Model,
        [property: Range(0, 100000)] double SizeGb,
        [property: Range(0, 3)] int HealthStatus,
        bool PredictFailure,
        [property: Range(0, 100)] int? WearPercent,
        [property: Range(0, 100)] int EstimatedLifeRemaining,
        [property: Range(-20, 150)] int? TemperatureCelsius,
        [property: Range(0, long.MaxValue)] long ReadErrorsTotal,
        [property: Range(0, long.MaxValue)] long WriteErrorsTotal,
        bool IsBootDrive);
}

public sealed record DashboardMetricsDto(
    int TotalComputers,
    int OnlineComputers,
    int OfflineComputers,
    int AverageSecurityScore,
    int CompliantComputers,
    int AtRiskComputers,
    int PendingHardwareAlerts,
    int ExpiringLicenses,
    int AgedVaultCredentials,
    int ActiveUsers,
    IReadOnlyList<DepartmentScoreDto> DepartmentScores,
    IReadOnlyList<HardwareAlert> RecentHardwareAlerts,
    IReadOnlyList<Computer> RecentAtRiskComputers,
    IReadOnlyList<LicenseItem> UpcomingLicenseExpiries,
    IReadOnlyList<EntityAuditLog> RecentActivities,
    IReadOnlyList<int> SecurityCoverage);

public sealed record DepartmentScoreDto(string Department, int ComputerCount, int OnlineCount, int SecurityScore);

public sealed record CopilotAnswerDto(string PlainTextAnswer, string SafeHtmlAnswer, IReadOnlyList<Dictionary<string, string>>? Rows = null);

public sealed record VaultCredentialView(
    int Id, string Title, string Category, string? HostOrIp, int? Port, string? Protocol,
    string Username, string? Location, string? Notes, bool IsAged, DateTime LastPasswordChangedAtUtc, DateTime? UpdatedAtUtc);

public sealed class VaultSaveRequest
{
    public int? Id { get; set; }
    [Required, StringLength(200)]
    public string Title { get; set; } = string.Empty;
    [Required, StringLength(40)]
    public string Category { get; set; } = "Server";
    [StringLength(253)] public string? HostOrIp { get; set; }
    [Range(1, 65535)] public int? Port { get; set; }
    [StringLength(30)] public string? Protocol { get; set; }
    [Required, StringLength(160)] public string Username { get; set; } = string.Empty;
    [StringLength(256)] public string? NewPlaintextPassword { get; set; }
    [StringLength(200)] public string? Location { get; set; }
    [StringLength(1000)] public string? Notes { get; set; }
}
