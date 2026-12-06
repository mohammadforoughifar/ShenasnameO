using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using Shenasname.Core.Security;

namespace Shenasname.Core.Entities;

// ==================== 1. VMware ESXi & Datacenter Workloads ====================

public sealed class EsxiHost
{
    public int Id { get; set; }

    [Required, MaxLength(200)] public string HostName { get; set; } = string.Empty;
    [Required, MaxLength(100)] public string IpAddress { get; set; } = string.Empty;
    [Range(1, 65535)] public int Port { get; set; } = 443;

    /// <summary>Optional link to an existing Hypervisor credential in the encrypted Vault.</summary>
    public int? VaultCredentialId { get; set; }
    public VaultCredential? VaultCredential { get; set; }

    [MaxLength(160)] public string Username { get; set; } = "root";
    [AuditIgnore] public string? EncryptedPassword { get; set; }
    [AuditIgnore, MaxLength(32)] public string? PasswordNonce { get; set; }
    [AuditIgnore, MaxLength(32)] public string? PasswordTag { get; set; }
    [AuditIgnore] public int PasswordKeyVersion { get; set; } = 2;

    /// <summary>TLS is validated by default. Self-signed lab certificates require explicit opt-in or SHA-256 pin.</summary>
    public bool AllowSelfSignedCert { get; set; }
    [MaxLength(95)] public string? ExpectedCertThumbprintSha256 { get; set; }

    public bool IsEnabled { get; set; } = true;

    // --- Telemetry snapshot (exact legacy EsxiHostSnapshotEntity fields, UTC) ---
    [MaxLength(250)] public string? EsxiVersion { get; set; }
    [MaxLength(150)] public string? Manufacturer { get; set; }
    [MaxLength(200)] public string? Model { get; set; }
    [MaxLength(150)] public string? SerialNumber { get; set; }
    [MaxLength(100)] public string? BiosVersion { get; set; }
    [MaxLength(250)] public string? CpuModel { get; set; }
    public int CpuThreads { get; set; }
    public int CpuCores { get; set; }
    public double CpuTotalGhz { get; set; }
    public double CpuUsedGhz { get; set; }
    public double MemoryTotalGb { get; set; }
    public double MemoryUsedGb { get; set; }
    public double StorageTotalTb { get; set; }
    public double StorageUsedTb { get; set; }
    public double StorageFreeTb { get; set; }
    public double UptimeDays { get; set; }
    [MaxLength(50)] public string? ConnectionState { get; set; }
    public int VmCount { get; set; }
    public int RunningVmCount { get; set; }
    public int DatastoreCount { get; set; }
    public string? DatastoresJson { get; set; }
    public DateTime? LastSyncAtUtc { get; set; }
    [MaxLength(500)] public string? LastSyncStatus { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public ICollection<EsxiVirtualMachine> VirtualMachines { get; set; } = new List<EsxiVirtualMachine>();

    [NotMapped] public bool IsConnected => string.Equals(ConnectionState, "connected", StringComparison.OrdinalIgnoreCase);
    [NotMapped] public double CpuUsedPercent => CpuTotalGhz > 0 ? Math.Clamp(Math.Round(CpuUsedGhz * 100.0 / CpuTotalGhz, 1), 0, 100) : 0;
    [NotMapped] public double MemoryUsedPercent => MemoryTotalGb > 0 ? Math.Clamp(Math.Round(MemoryUsedGb * 100.0 / MemoryTotalGb, 1), 0, 100) : 0;
    [NotMapped] public double StorageUsedPercent => StorageTotalTb > 0 ? Math.Clamp(Math.Round(StorageUsedTb * 100.0 / StorageTotalTb, 1), 0, 100) : 0;
}

public sealed class EsxiVirtualMachine
{
    public int Id { get; set; }
    public int EsxiHostId { get; set; }
    public EsxiHost? EsxiHost { get; set; }

    [Required, MaxLength(100)] public string MoRefId { get; set; } = string.Empty;
    [Required, MaxLength(250)] public string VmName { get; set; } = string.Empty;
    [Required, MaxLength(50)] public string PowerState { get; set; } = "poweredOff"; // poweredOn | poweredOff | suspended
    [MaxLength(250)] public string? GuestOs { get; set; }
    [MaxLength(100)] public string? IpAddress { get; set; }
    [MaxLength(200)] public string? GuestHostname { get; set; }
    public int CpuCount { get; set; }
    public int MemoryMb { get; set; }
    public double StorageCommittedGb { get; set; }
    public double StorageUncommittedGb { get; set; }
    [MaxLength(100)] public string? ToolsStatus { get; set; }
    public string? Annotation { get; set; }
    public int? LinkedComputerId { get; set; }
    public Computer? LinkedComputer { get; set; }
    [MaxLength(500)] public string? AllIpAddresses { get; set; }
    public DateTime LastSyncAtUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>Common server identity fields shared by websites, services, hardware locks and hosted databases.</summary>
public abstract class ServerWorkloadBase
{
    public int Id { get; set; }
    [Required, MaxLength(150)] public string ServerName { get; set; } = string.Empty;
    [MaxLength(100)] public string? ServerIp { get; set; }
    public int? LinkedComputerId { get; set; }
    [MaxLength(150)] public string? EsxiHostName { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class ServerWebsite : ServerWorkloadBase
{
    [Required, MaxLength(200)] public string SiteTitle { get; set; } = string.Empty;
    [MaxLength(500)] public string? Purpose { get; set; }
    [Required, MaxLength(10)] public string LanProtocol { get; set; } = "http";
    [Required, MaxLength(250)] public string LanAddress { get; set; } = string.Empty;
    [Range(1, 65535)] public int? LanPort { get; set; }
    public bool ShowLanPortInUrl { get; set; }
    public bool HasWanAccess { get; set; }
    [MaxLength(10)] public string? WanProtocol { get; set; } = "https";
    [MaxLength(250)] public string? WanAddress { get; set; }
    [Range(1, 65535)] public int? WanPort { get; set; }
    public bool ShowWanPortInUrl { get; set; }
    [Required, MaxLength(50)] public string Status { get; set; } = "فعال";
    [MaxLength(500)] public string? Notes { get; set; }

    [NotMapped]
    public string BuiltLanUrl => BuildUrl(LanProtocol, LanAddress, ShowLanPortInUrl ? LanPort : null);

    [NotMapped]
    public string BuiltWanUrl => HasWanAccess ? BuildUrl(WanProtocol ?? "https", WanAddress, ShowWanPortInUrl ? WanPort : null) : "";

    private static string BuildUrl(string proto, string? host, int? port)
    {
        if (string.IsNullOrWhiteSpace(host)) return "";
        var h = host.Trim().Replace("http://", "", StringComparison.OrdinalIgnoreCase).Replace("https://", "", StringComparison.OrdinalIgnoreCase).TrimEnd('/');
        var p = proto is "https" or "http" ? proto : "http";
        return port is > 0 and <= 65535 ? $"{p}://{h}:{port}" : $"{p}://{h}";
    }
}

public sealed class ServerService : ServerWorkloadBase
{
    [Required, MaxLength(200)] public string ServiceName { get; set; } = string.Empty;
    [Required, MaxLength(100)] public string ServiceType { get; set; } = "سرویس ویندوز";
    [MaxLength(50)] public string? PortNumber { get; set; }
    [MaxLength(500)] public string? Purpose { get; set; }
    [Required, MaxLength(50)] public string Status { get; set; } = "فعال";
}

public sealed class ServerHardwareLock : ServerWorkloadBase
{
    [Required, MaxLength(200)] public string LockTitle { get; set; } = string.Empty;
    [Required, MaxLength(100)] public string LockType { get; set; } = "USB Passthrough";
    [MaxLength(150)] public string? SerialOrCode { get; set; }
    [MaxLength(250)] public string? PhysicalPortLocation { get; set; }
    public DateTime? ExpirationDateUtc { get; set; }
    [MaxLength(500)] public string? Description { get; set; }
}

public sealed class ServerHostedDatabase : ServerWorkloadBase
{
    [Required, MaxLength(200)] public string DatabaseName { get; set; } = string.Empty;
    [Required, MaxLength(100)] public string DbEngine { get; set; } = "SQL Server";
    [MaxLength(150)] public string? InstanceOrPort { get; set; }
    [MaxLength(250)] public string? RelatedApplication { get; set; }
    [MaxLength(200)] public string? BackupPolicy { get; set; } = "بکاپ روزانه";
    [MaxLength(500)] public string? Description { get; set; }
}

// ==================== 2. Sophos XG / XGS Firewall Monitoring (SNMPv3 + Syslog) ====================

public sealed class SophosFirewallDevice
{
    public int Id { get; set; }
    [Required, MaxLength(100)] public string Name { get; set; } = string.Empty;
    [Required, MaxLength(50)] public string IpAddress { get; set; } = string.Empty;
    [Range(1, 65535)] public int WebPort { get; set; } = 4444;
    [Range(1, 65535)] public int SnmpPort { get; set; } = 161;
    [Required, MaxLength(100)] public string SnmpUsername { get; set; } = "snmp_monitor";

    [AuditIgnore] public string? EncryptedAuthPassword { get; set; }
    [AuditIgnore, MaxLength(32)] public string? AuthPasswordNonce { get; set; }
    [AuditIgnore, MaxLength(32)] public string? AuthPasswordTag { get; set; }
    [AuditIgnore] public int AuthKeyVersion { get; set; } = 2;

    [AuditIgnore] public string? EncryptedPrivPassword { get; set; }
    [AuditIgnore, MaxLength(32)] public string? PrivPasswordNonce { get; set; }
    [AuditIgnore, MaxLength(32)] public string? PrivPasswordTag { get; set; }
    [AuditIgnore] public int PrivKeyVersion { get; set; } = 2;

    [Required, MaxLength(20)] public string SnmpAuthProtocol { get; set; } = "SHA256"; // SHA256 | SHA1 | MD5
    [Required, MaxLength(20)] public string SnmpPrivProtocol { get; set; } = "AES128"; // AES128 | AES192 | AES256 | DES
    public bool IsEnabled { get; set; } = true;
    public bool IsOnline { get; set; }
    public DateTime? LastPollAtUtc { get; set; }
    [MaxLength(600)] public string? LastError { get; set; }

    [MaxLength(150)] public string? DeviceModel { get; set; }
    [MaxLength(100)] public string? FirmwareVersion { get; set; }
    [MaxLength(150)] public string? SerialAppKey { get; set; }
    [MaxLength(100)] public string? WebcatVersion { get; set; }
    [MaxLength(100)] public string? IpsVersion { get; set; }
    [MaxLength(120)] public string? UptimeText { get; set; }
    [MaxLength(120)] public string? HaStatusText { get; set; }
    [MaxLength(60)] public string? HaPeerIp { get; set; }
    public string? ServicesJson { get; set; }
    public string? LicensesJson { get; set; }
    public string? CpuCoresJson { get; set; }
    public string? ExtendedMibJson { get; set; }

    public double LastCpuAvgPercent { get; set; }
    public double LastRamPercent { get; set; }
    public long LastRamCapacityMb { get; set; }
    public double LastSwapPercent { get; set; }
    public double LastDiskPercent { get; set; }
    public long LastDiskCapacityMb { get; set; }
    public int LastLiveUsersCount { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SophosTelemetrySnapshot
{
    public long Id { get; set; }
    public int FirewallId { get; set; }
    public DateTime CapturedAtUtc { get; set; } = DateTime.UtcNow;
    public double CpuAvgPercent { get; set; }
    public double RamPercent { get; set; }
    public double DiskPercent { get; set; }
    public int LiveUsersCount { get; set; }
    public double TotalRxMbps { get; set; }
    public double TotalTxMbps { get; set; }
    public long HttpHits { get; set; }
    public long MailHits { get; set; }
    public int ActiveIpsecCount { get; set; }
    public int TotalIpsecCount { get; set; }
}

public sealed class SophosInterfaceSnapshot
{
    public int Id { get; set; }
    public int FirewallId { get; set; }
    public int IfIndex { get; set; }
    [Required, MaxLength(120)] public string Name { get; set; } = string.Empty;
    [MaxLength(200)] public string? Alias { get; set; }
    [MaxLength(60)] public string? IpAddress { get; set; }
    [MaxLength(40)] public string? MacAddress { get; set; }
    [Required, MaxLength(30)] public string RoleHint { get; set; } = "LAN"; // WAN | LAN | DMZ | HA | VPN
    public long SpeedMbps { get; set; }
    public bool IsUp { get; set; }
    public double CurrentRxMbps { get; set; }
    public double CurrentTxMbps { get; set; }
    public long RawInOctets { get; set; }
    public long RawOutOctets { get; set; }
    /// <summary>True when read from ifHCInOctets/ifHCOutOctets (Counter64): any decrease is a counter reset, never a 32-bit wrap.</summary>
    public bool Is64BitCounter { get; set; } = true;
    public double TotalRxGb { get; set; }
    public double TotalTxGb { get; set; }
    public long InErrors { get; set; }
    public long OutErrors { get; set; }
    public DateTime? LastStateChangedAtUtc { get; set; }
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SophosIpsecTunnel
{
    public int Id { get; set; }
    public int FirewallId { get; set; }
    public int ConnId { get; set; }
    [Required, MaxLength(200)] public string TunnelName { get; set; } = string.Empty;
    [MaxLength(400)] public string? Description { get; set; }
    [MaxLength(200)] public string? PolicyName { get; set; }
    [MaxLength(80)] public string? ConnMode { get; set; }
    [MaxLength(80)] public string? LocalGatewayPort { get; set; }
    public int ActiveSubTunnels { get; set; }
    public int StatusCode { get; set; } // 1 = up/established, other = down
    public bool IsActivated { get; set; } = true;
    public DateTime? LastStatusChangedAtUtc { get; set; }
    public DateTime? LastDisconnectedAtUtc { get; set; }
    public DateTime? LastConnectedAtUtc { get; set; }
    public int DisconnectCount24h { get; set; }
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SophosUserSession
{
    public int Id { get; set; }
    public int FirewallId { get; set; }
    [Required, MaxLength(100)] public string FirewallName { get; set; } = string.Empty;
    [Required, MaxLength(150)] public string Username { get; set; } = string.Empty;
    public bool IsOnline { get; set; }
    [MaxLength(60)] public string? CurrentIpAddress { get; set; }
    [MaxLength(32)] public string? CurrentMacAddress { get; set; }
    public int? MatchedComputerId { get; set; }
    [MaxLength(200)] public string? MatchedComputerName { get; set; }
    [MaxLength(180)] public string? OwnerFullName { get; set; }
    [MaxLength(150)] public string? DepartmentName { get; set; }
    [MaxLength(100)] public string? AuthType { get; set; }
    [MaxLength(100)] public string? AuthMechanism { get; set; }
    public DateTime? LastLoginAtUtc { get; set; }
    public DateTime? LastLogoutAtUtc { get; set; }
    public DateTime LastActivityAtUtc { get; set; } = DateTime.UtcNow;
    public long LastBytesSent { get; set; }
    public long LastBytesReceived { get; set; }
    public int FailedLoginCount24h { get; set; }
    public DateTime? LastFailedLoginAtUtc { get; set; }
    [MaxLength(600)] public string? LastRawMessage { get; set; }
}

public sealed class SophosEventLog
{
    public long Id { get; set; }
    public int FirewallId { get; set; }
    [Required, MaxLength(100)] public string FirewallName { get; set; } = string.Empty;
    [Required, MaxLength(40)] public string Category { get; set; } = string.Empty; // System | VPN | ATP | IPS | Auth | HA
    [Required, MaxLength(20)] public string Severity { get; set; } = "High";
    [MaxLength(200)] public string? TargetName { get; set; }
    [Required, MaxLength(600)] public string Message { get; set; } = string.Empty;
    public int? DowntimeMinutes { get; set; }
    public bool IsAcknowledged { get; set; }
    [MaxLength(128)] public string? AcknowledgedBy { get; set; }
    public DateTime OccurredAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SophosArpMacEntry
{
    public int Id { get; set; }
    public int FirewallId { get; set; }
    [Required, MaxLength(60)] public string IpAddress { get; set; } = string.Empty;
    [Required, MaxLength(32)] public string MacAddress { get; set; } = string.Empty;
    [MaxLength(100)] public string? InterfaceName { get; set; }
    public int? MatchedComputerId { get; set; }
    [MaxLength(200)] public string? MatchedAssetName { get; set; }
    [MaxLength(60)] public string? DeviceCategory { get; set; }
    [MaxLength(180)] public string? OwnerFullName { get; set; }
    [MaxLength(150)] public string? DepartmentName { get; set; }
    [MaxLength(150)] public string? Vendor { get; set; }
    public bool IsAuthorized { get; set; }
    public DateTime FirstSeenAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SophosUserLoginHistory
{
    public long Id { get; set; }
    public int FirewallId { get; set; }
    [Required, MaxLength(100)] public string FirewallName { get; set; } = string.Empty;
    [Required, MaxLength(150)] public string Username { get; set; } = string.Empty;
    [Required, MaxLength(30)] public string EventStatus { get; set; } = "Online";
    [MaxLength(60)] public string? IpAddress { get; set; }
    [MaxLength(32)] public string? MacAddress { get; set; }
    public int? MatchedComputerId { get; set; }
    [MaxLength(200)] public string? MatchedComputerName { get; set; }
    [MaxLength(180)] public string? OwnerFullName { get; set; }
    [MaxLength(150)] public string? DepartmentName { get; set; }
    [MaxLength(100)] public string? AuthType { get; set; }
    public DateTime LoginAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LogoutAtUtc { get; set; }
    public int? DurationMinutes { get; set; }
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    [MaxLength(600)] public string? Message { get; set; }
}

// ==================== 3. Custom Security Policies, DLP & Vulnerabilities ====================

public sealed class SecurityBlacklistPolicy
{
    public int Id { get; set; }
    [Required, MaxLength(200)] public string RuleName { get; set; } = string.Empty;
    /// <summary>Software | ServiceOrProcess</summary>
    [Required, MaxLength(40)] public string RuleType { get; set; } = "Software";
    [Required, MaxLength(600)] public string MatchKeywords { get; set; } = string.Empty;
    /// <summary>Critical | High | Medium | Low</summary>
    [Required, MaxLength(20)] public string Severity { get; set; } = "High";
    [Range(0, 100)] public int ScorePenalty { get; set; } = 15;
    [MaxLength(500)] public string? Description { get; set; }
    [MaxLength(400)] public string? ExcludedDepartments { get; set; }
    [MaxLength(500)] public string? ExcludedMachines { get; set; }
    public bool IsEnabled { get; set; } = true;
    [MaxLength(150)] public string? CreatedBy { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SecurityPolicyViolation
{
    public int Id { get; set; }
    public int ComputerId { get; set; }
    [Required, MaxLength(150)] public string MachineName { get; set; } = string.Empty;
    public int? PolicyId { get; set; }
    /// <summary>CustomSoftware | CustomService | LocalAdmin | ProxyVpn | SmbV1 | GuestAccount | PatchLag | SuspiciousTask</summary>
    [Required, MaxLength(50)] public string CheckCategory { get; set; } = "CustomSoftware";
    [Required, MaxLength(250)] public string Title { get; set; } = string.Empty;
    [MaxLength(600)] public string? MatchedEvidence { get; set; }
    [Required, MaxLength(20)] public string Severity { get; set; } = "High";
    public int ScorePenalty { get; set; } = 15;
    [MaxLength(600)] public string? Description { get; set; }
    public bool IsResolved { get; set; }
    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastCheckedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SecurityVulnerability
{
    public int Id { get; set; }
    public int ComputerId { get; set; }
    public Computer? Computer { get; set; }
    [Required, MaxLength(50)] public string Category { get; set; } = string.Empty;
    [Required, MaxLength(20)] public string Severity { get; set; } = "Low";
    [Required, MaxLength(250)] public string Title { get; set; } = string.Empty;
    [Required, MaxLength(1000)] public string Description { get; set; } = string.Empty;
    public int ScorePenalty { get; set; }
    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;
    public bool IsAcknowledged { get; set; }
    public DateTime? AcknowledgedAtUtc { get; set; }
    [MaxLength(128)] public string? AcknowledgedBy { get; set; }
}

// ==================== 4. Hardware & Disk Health ====================

public sealed class DiskHealthSnapshot
{
    public long Id { get; set; }
    public int ComputerId { get; set; }
    [MaxLength(50)] public string DeviceId { get; set; } = string.Empty;
    [MaxLength(150)] public string Model { get; set; } = string.Empty;
    [MaxLength(20)] public string MediaType { get; set; } = "HDD"; // HDD | SSD | NVMe
    public int EstimatedLifeRemainingPercent { get; set; } = 100;
    public int? WearPercent { get; set; }
    public int? TemperatureCelsius { get; set; }
    [MaxLength(50)] public string SmartStatus { get; set; } = "OK"; // OK | Warning | Unhealthy | PredFail
    public bool IsBootDrive { get; set; }
    public double TotalSizeGb { get; set; }
    public double? DriveCFreeGb { get; set; }
    public double? DriveCFreePercent { get; set; }
    public long ReadErrorsTotal { get; set; }
    public long WriteErrorsTotal { get; set; }
    public DateTime SnapshotDateUtc { get; set; } = DateTime.UtcNow;
}

public sealed class HardwareBottleneck
{
    public int Id { get; set; }
    public int ComputerId { get; set; }
    public Computer? Computer { get; set; }
    /// <summary>StorageBottleneck | RamBottleneck | CpuBottleneck | ThermalBottleneck</summary>
    [Required, MaxLength(50)] public string BottleneckType { get; set; } = string.Empty;
    /// <summary>Critical | Warning | Info</summary>
    [Required, MaxLength(20)] public string Severity { get; set; } = "Warning";
    [Required, MaxLength(500)] public string DetectedIssue { get; set; } = string.Empty;
    [Required, MaxLength(500)] public string RecommendedAction { get; set; } = string.Empty;
    public bool IsResolved { get; set; }
    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? ResolvedAtUtc { get; set; }
    [MaxLength(128)] public string? ResolvedBy { get; set; }
}
