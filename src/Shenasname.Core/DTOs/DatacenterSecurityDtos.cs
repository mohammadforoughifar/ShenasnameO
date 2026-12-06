using Shenasname.Core.Common;
using Shenasname.Core.Entities;

namespace Shenasname.Core.DTOs;

// ==================== ESXi / Datacenter DTOs ====================

public sealed record EsxiDatastoreDto(string Name, string Type, bool Accessible, double CapacityGb, double FreeGb)
{
    public double UsedGb => Math.Max(0, Math.Round(CapacityGb - FreeGb, 2));
    public double UsedPercent => CapacityGb > 0 ? Math.Clamp(Math.Round(UsedGb * 100.0 / CapacityGb, 1), 0, 100) : 0;
}

public sealed record EsxiVmTelemetryDto(
    string MoRefId,
    string VmName,
    string PowerState,
    string? GuestOs,
    string? IpAddress,
    string? GuestHostname,
    int CpuCount,
    int MemoryMb,
    double StorageCommittedGb,
    double StorageUncommittedGb,
    string? ToolsStatus,
    string? Annotation,
    string? AllIpAddresses);

public sealed record EsxiHostTelemetryDto(
    bool Success,
    string? Error,
    string HostName,
    string? EsxiVersion,
    string? Manufacturer,
    string? Model,
    string? SerialNumber,
    string? BiosVersion,
    string? CpuModel,
    int CpuThreads,
    int CpuCores,
    double CpuTotalGhz,
    double CpuUsedGhz,
    double MemoryTotalGb,
    double MemoryUsedGb,
    double UptimeDays,
    string ConnectionState,
    IReadOnlyList<EsxiDatastoreDto> Datastores,
    IReadOnlyList<EsxiVmTelemetryDto> VirtualMachines)
{
    public static EsxiHostTelemetryDto Fail(string error) =>
        new(false, error, "", null, null, null, null, null, null, 0, 0, 0, 0, 0, 0, 0, "notResponding", [], []);
}

public sealed record EsxiConnectionRequest(
    string IpAddress,
    int Port,
    string Username,
    string Password,
    bool AllowSelfSignedCert,
    string? ExpectedCertThumbprintSha256);

public enum VmPowerAction
{
    PowerOn = 0,
    ShutdownGuest = 1,
    PowerOff = 2,
    RebootGuest = 3,
    Reset = 4,
    Suspend = 5
}

public sealed record EsxiSaveRequest(EsxiHost Host, string? NewPassword = null);

public sealed record DatacenterSummaryDto(
    int TotalHosts,
    int ConnectedHosts,
    int TotalVms,
    int RunningVms,
    double TotalCpuGhz,
    double UsedCpuGhz,
    double TotalMemoryGb,
    double UsedMemoryGb,
    double TotalStorageTb,
    double UsedStorageTb,
    int WebsitesCount,
    int ServicesCount,
    int HardwareLocksCount,
    int DatabasesCount,
    IReadOnlyList<string> ExpiringLockWarnings);

// ==================== Sophos DTOs ====================

public sealed record SophosServiceStatusItem(string Key, string DisplayName, int StatusCode, string StatusLabel)
{
    public bool IsRunning => StatusCode == 3;
}

public sealed record SophosLicenseItem(string ModuleName, int StatusCode, string StatusLabel, string ExpiryDateText)
{
    public bool IsSubscribed => StatusCode is 2 or 3;
}

public sealed record SophosFanSensorItem(string Name, int SpeedRpm, string Status);
public sealed record SophosPsuSensorItem(string Name, string Status, bool IsHealthy);
public sealed record SophosPoePortItem(string PortLabel, string Status, double? VoltageV, double? PowerW);
public sealed record SophosRouteEntryItem(string Destination, string Mask, string NextHop, string InterfaceName, string RouteType, int Metric);
public sealed record SophosWifiApItem(string Name, string? IpAddress, string? MacOrModel, string Status, int ClientCount);
public sealed record SophosWifiClientItem(string MacAddress, string? IpAddress, string? Ssid, string? ApName);

public sealed class SophosExtendedMibDto
{
    public string? SysDescr { get; set; }
    public string? SysLocation { get; set; }
    public string? SysContact { get; set; }
    public string? FirewallCurrentDate { get; set; }
    public long HttpHits { get; set; }
    public long FtpHits { get; set; }
    public long Pop3Hits { get; set; }
    public long ImapHits { get; set; }
    public long SmtpHits { get; set; }
    public double? CpuTempC { get; set; }
    public double? NpuTempC { get; set; }
    public List<SophosFanSensorItem> Fans { get; set; } = [];
    public List<SophosPsuSensorItem> PowerSupplies { get; set; } = [];
    public List<SophosPoePortItem> PoePorts { get; set; } = [];
    public string? HaMode { get; set; }
    public string? HaLocalState { get; set; }
    public string? HaPeerState { get; set; }
    public string? HaPortName { get; set; }
    public string? HaLocalIp { get; set; }
    public string? HaPeerIp { get; set; }
    public string? HaLocalAppKey { get; set; }
    public string? HaPeerAppKey { get; set; }
    public string? HaLoadBalancing { get; set; }
    public long TcpEstablished { get; set; }
    public long TcpActiveOpens { get; set; }
    public long TcpPassiveOpens { get; set; }
    public long TcpAttemptFails { get; set; }
    public long TcpRetransSegs { get; set; }
    public long TcpInErrs { get; set; }
    public long UdpInDatagrams { get; set; }
    public long UdpOutDatagrams { get; set; }
    public long UdpNoPorts { get; set; }
    public long UdpInErrors { get; set; }
    public List<SophosRouteEntryItem> Routes { get; set; } = [];
    public List<SophosWifiApItem> AccessPoints { get; set; } = [];
    public List<SophosWifiClientItem> WifiClients { get; set; } = [];
}

public sealed record SophosInterfaceReading(
    int IfIndex,
    string Name,
    string? Alias,
    string? IpAddress,
    string? MacAddress,
    string RoleHint,
    long SpeedMbps,
    bool IsUp,
    long RawInOctets,
    long RawOutOctets,
    long InErrors,
    long OutErrors,
    bool Is64BitCounter = false);

public sealed record SophosIpsecReading(
    int ConnId,
    string TunnelName,
    string? Description,
    string? PolicyName,
    string? ConnMode,
    string? LocalGatewayPort,
    int ActiveSubTunnels,
    int StatusCode,
    bool IsActivated);

public sealed record SophosArpReading(string IpAddress, string MacAddress, string? InterfaceName);

public sealed record SophosPollSnapshot(
    bool Success,
    string? Error,
    string? DetectedAuthProtocol,
    string? DetectedPrivProtocol,
    string? DeviceModel,
    string? FirmwareVersion,
    string? SerialAppKey,
    string? WebcatVersion,
    string? IpsVersion,
    string? UptimeText,
    string? HaStatusText,
    string? HaPeerIp,
    double CpuAvgPercent,
    IReadOnlyList<double> CpuCoresPercent,
    double RamPercent,
    long RamCapacityMb,
    double SwapPercent,
    double DiskPercent,
    long DiskCapacityMb,
    int LiveUsersCount,
    IReadOnlyList<SophosServiceStatusItem> Services,
    IReadOnlyList<SophosLicenseItem> Licenses,
    SophosExtendedMibDto ExtendedMib,
    IReadOnlyList<SophosInterfaceReading> Interfaces,
    IReadOnlyList<SophosIpsecReading> IpsecTunnels,
    IReadOnlyList<SophosArpReading> ArpEntries)
{
    public static SophosPollSnapshot Fail(string error) =>
        new(false, error, null, null, null, null, null, null, null, null, null, null,
            0, [], 0, 0, 0, 0, 0, 0, [], [], new SophosExtendedMibDto(), [], [], []);
}

public sealed record SophosSnmpV3ConnectionRequest(
    string IpAddress,
    int SnmpPort,
    string Username,
    string AuthPassword,
    string PrivPassword,
    string PreferredAuthProtocol,
    string PreferredPrivProtocol);

public sealed record SophosSaveRequest(
    SophosFirewallDevice Device,
    string? NewAuthPassword = null,
    string? NewPrivPassword = null);

// ==================== Security Center / Policies / Deep Audit DTOs ====================

public sealed record SecurityCenterSummaryDto(
    int TotalEvaluated,
    int NormalCount,
    int WarningCount,
    int CriticalCount,
    int ActiveAlertsCount,
    int IgnoredCount,
    int DlpExfiltrationCount,
    int UnauthorizedRemoteToolsCount,
    int CustomViolationsCount,
    double AverageScore);

public sealed record ClientSecurityPostureDto(
    int ComputerId,
    string MachineName,
    string? IpAddress,
    string? OwnerFullName,
    string? DepartmentName,
    DateTime LastSeenAtUtc,
    int Score,
    string RiskLevel,
    bool IsIgnored,
    int UnacknowledgedCount,
    int TotalVulnerabilityCount,
    string? AntivirusName,
    bool AntivirusEnabled,
    bool AntivirusUpToDate,
    bool FirewallEnabled,
    bool BitLockerEnabled,
    bool SmbV1Enabled,
    int ConnectedUsbDrivesCount,
    bool SuspiciousUploadDetected,
    string? ActiveCloudStorages,
    string? ActiveVpnTools,
    IReadOnlyList<SecurityVulnerability> Vulnerabilities);

public sealed record LiveDeepSecurityAuditReport(
    int ComputerId,
    string MachineName,
    string? IpAddress,
    bool RemoteQuerySucceeded,
    string? Transport,
    string? ErrorMessage,
    IReadOnlyList<string> UnauthorizedLocalAdmins,
    bool ProxyEnabled,
    string? ProxyServer,
    IReadOnlyList<string> VpnAdapters,
    bool SmbV1Enabled,
    bool GuestAccountEnabled,
    DateTime? LastWindowsUpdateDateUtc,
    IReadOnlyList<string> SuspiciousScheduledTasks,
    IReadOnlyList<string> MatchedForbiddenServicesOrProcesses,
    int TotalViolationsRecorded,
    DateTime AuditedAtUtc);

public sealed record DeepSecurityProbeOutput(
    bool Success,
    string? Transport,
    string? ErrorMessage,
    IReadOnlyList<string> UnauthorizedLocalAdmins,
    bool ProxyEnabled,
    string? ProxyServer,
    IReadOnlyList<string> VpnAdapters,
    bool SmbV1Enabled,
    bool GuestAccountEnabled,
    DateTime? LastWindowsUpdateDateUtc,
    IReadOnlyList<string> SuspiciousScheduledTasks,
    IReadOnlyList<string> MatchedServicesOrProcesses);

// ==================== Hardware Health DTOs ====================

public sealed record DiskHealthRowDto(
    int ComputerId,
    string MachineName,
    string? OwnerFullName,
    string? DepartmentName,
    long DiskId,
    string Model,
    string? SerialNumber,
    string MediaType,
    int SizeGB,
    int? HealthPercent,
    int? TemperatureC,
    string SmartStatus,
    int? FreePercent,
    double? EstimatedFreeGb,
    DateTime LastSeenAtUtc,
    int SeverityRank); // 0 = Critical, 1 = Warning, 2 = Healthy
