using System.ComponentModel.DataAnnotations;

namespace Shenasname.Core.Entities;

// ==================== Network Radar ====================

public sealed class AuthorizedNetworkDevice
{
    public int Id { get; set; }

    [Required, MaxLength(17)]
    public string MacAddress { get; set; } = string.Empty;

    [Required, MaxLength(200)]
    public string DeviceName { get; set; } = string.Empty;

    /// <summary>Mobile | Tablet | Laptop | IoT | VoIP | Camera | Network | Printer | Server | Other</summary>
    [Required, MaxLength(60)]
    public string DeviceCategory { get; set; } = "Mobile";

    [MaxLength(45)] public string? ExpectedIp { get; set; }
    [MaxLength(120)] public string? Vendor { get; set; }
    [MaxLength(150)] public string? ModelHint { get; set; }
    [MaxLength(50)] public string? OwnerPersonnelCode { get; set; }
    [MaxLength(150)] public string? OwnerFullName { get; set; }
    [MaxLength(150)] public string? DepartmentName { get; set; }

    public bool IsCritical { get; set; }
    public bool IsTemporaryGuest { get; set; }
    public DateTime? ExpiresAtUtc { get; set; }
    public bool IsBlocked { get; set; }

    [MaxLength(500)] public string? Notes { get; set; }
    [MaxLength(150)] public string? ApprovedBy { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class NetworkDiscoveredDevice
{
    public int Id { get; set; }

    [Required, MaxLength(17)]
    public string MacAddress { get; set; } = string.Empty;

    [MaxLength(45)] public string? CurrentIpAddress { get; set; }
    [MaxLength(45)] public string? PreviousIpAddress { get; set; }
    [MaxLength(200)] public string? Hostname { get; set; }
    [MaxLength(150)] public string? Vendor { get; set; }

    [Required, MaxLength(80)]
    public string DeviceType { get; set; } = "Unknown";

    [MaxLength(200)] public string? ModelHint { get; set; }
    public bool IsRandomizedMac { get; set; }

    /// <summary>Authorized | Unknown | Blocked | Guest | IpMismatch</summary>
    [Required, MaxLength(40)]
    public string AuthorizationStatus { get; set; } = "Unknown";

    [MaxLength(100)] public string? WhitelistSource { get; set; }
    [MaxLength(45)] public string? ExpectedIp { get; set; }
    [MaxLength(200)] public string? MatchedAssetName { get; set; }
    [MaxLength(50)] public string? OwnerPersonnelCode { get; set; }
    [MaxLength(150)] public string? OwnerFullName { get; set; }
    [MaxLength(150)] public string? DepartmentName { get; set; }

    [MaxLength(150)] public string? ConnectedSwitchName { get; set; }
    [MaxLength(80)] public string? ConnectedSwitchPort { get; set; }
    [MaxLength(150)] public string? ConnectedAccessPoint { get; set; }
    public int? SignalStrengthDbm { get; set; }
    [MaxLength(300)] public string? EstimatedLocation { get; set; }
    [MaxLength(250)] public string? OpenPortsSummary { get; set; }
    [MaxLength(100)] public string? DiscoverySource { get; set; }

    public bool IsOnline { get; set; } = true;
    public bool IsCritical { get; set; }

    public DateTime FirstSeenAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastStateChangeAtUtc { get; set; } = DateTime.UtcNow;

    public bool AlertAcknowledged { get; set; }
    [MaxLength(150)] public string? AlertAcknowledgedBy { get; set; }
}

public sealed class DevicePresenceLog
{
    public long Id { get; set; }

    [Required, MaxLength(17)]
    public string MacAddress { get; set; } = string.Empty;

    [MaxLength(200)] public string? DeviceName { get; set; }
    [MaxLength(45)] public string? IpAddress { get; set; }

    /// <summary>Online | Offline | IpChanged | RogueDetected | Blocked | Authorized</summary>
    [Required, MaxLength(50)]
    public string EventType { get; set; } = "Online";

    [MaxLength(300)] public string? LocationInfo { get; set; }
    [MaxLength(600)] public string? Details { get; set; }
    public DateTime OccurredAtUtc { get; set; } = DateTime.UtcNow;
}

// ==================== IPAM ====================

public sealed class SubnetConfig
{
    [Key, MaxLength(64)]
    public string Id { get; set; } = string.Empty;

    [Required, MaxLength(150)]
    public string Title { get; set; } = string.Empty;

    /// <summary>JSON array of /24 prefixes such as ["170.10.0", "170.10.1"].</summary>
    [Required, MaxLength(2000)]
    public string PrefixesJson { get; set; } = "[]";

    public int Cidr { get; set; } = 24;

    [MaxLength(45)] public string? GatewayIp { get; set; }

    /// <summary>Matches Shenasname.Core.DTOs.IpCategory.</summary>
    public int Category { get; set; }

    [MaxLength(60)] public string Icon { get; set; } = "ti-network";
    [MaxLength(30)] public string Color { get; set; } = "primary";
}

public sealed class IpReservation
{
    public int Id { get; set; }

    /// <summary>Full IPv4 (e.g. 170.10.0.200) or extension key (e.g. ext:305).</summary>
    [Required, MaxLength(64)]
    public string TargetKey { get; set; } = string.Empty;

    [Required, MaxLength(150)]
    public string ReservedBy { get; set; } = string.Empty;

    [MaxLength(500)] public string? Note { get; set; }
    public DateTime ReservedAtUtc { get; set; } = DateTime.UtcNow;
}

// ==================== Switches ====================

public sealed class NetworkSwitch
{
    public int Id { get; set; }

    [MaxLength(100)] public string? Brand { get; set; }
    [MaxLength(150)] public string? Model { get; set; }
    [Required, MaxLength(150)] public string SwitchName { get; set; } = string.Empty;
    [Required, MaxLength(50)] public string SwitchCode { get; set; } = string.Empty;
    [MaxLength(200)] public string? Location { get; set; }
    [MaxLength(50)] public string? UpsCode { get; set; }
    [MaxLength(17)] public string? MacAddress { get; set; }
    [MaxLength(45)] public string? IpAddress { get; set; }

    [MaxLength(100)] public string? Vlan1 { get; set; }
    [MaxLength(100)] public string? Vlan30 { get; set; }
    [MaxLength(100)] public string? Trunk { get; set; }
    [MaxLength(100)] public string? UpLink { get; set; }
    [MaxLength(100)] public string? LinkType { get; set; } = "Fiber";
    [MaxLength(50)] public string? Status { get; set; } = "فعال";
    [MaxLength(50)] public string? CableLabel { get; set; }
    [MaxLength(50)] public string? SwitchLabel { get; set; }

    /// <summary>Core | Distribution | Access</summary>
    [MaxLength(50)] public string? SwitchRole { get; set; } = "Access";

    [MaxLength(50)] public string? ParentSwitchCode { get; set; }
    [MaxLength(45)] public string? ParentSwitchIp { get; set; }
    [MaxLength(100)] public string? LocalUplinkPort { get; set; }
    [MaxLength(100)] public string? RemoteUplinkPort { get; set; }

    public bool SnmpEnabled { get; set; }
    public int SnmpPort { get; set; } = 161;

    [AuditIgnore, MaxLength(300)] public string? EncryptedSnmpCommunity { get; set; }
    [AuditIgnore, MaxLength(40)] public string? SnmpNonceBase64 { get; set; }
    [AuditIgnore, MaxLength(40)] public string? SnmpTagBase64 { get; set; }
    [AuditIgnore] public int SnmpKeyVersion { get; set; }

    [MaxLength(100)] public string? SerialNumber { get; set; }
    [MaxLength(250)] public string? IosVersion { get; set; }
    [MaxLength(100)] public string? SysUptime { get; set; }

    public int? TotalPorts { get; set; }
    public int? ActivePorts { get; set; }
    public int? LanPortsCount { get; set; }
    public int? FiberPortsCount { get; set; }
    public int? PoePortsCount { get; set; }
    public int? CpuUsage { get; set; }
    public int? Temperature { get; set; }

    [MaxLength(100)] public string? PoEStatus { get; set; }
    public int? PoeTotalBudgetWatts { get; set; }
    public int? PoeConsumedWatts { get; set; }
    public int? PoeRemainingWatts { get; set; }

    [MaxLength(8000)] public string? CdpNeighborsJson { get; set; }
    [MaxLength(8000)] public string? UplinksJson { get; set; }
    [MaxLength(30000)] public string? PortConfigsJson { get; set; }

    public DateTime? LastSnmpScanUtc { get; set; }
    public bool? LastKnownOnline { get; set; }
    public long? LastLatencyMs { get; set; }

    public double MapX { get; set; } = 50.0;
    public double MapY { get; set; } = 30.0;
}

// ==================== MikroTik Antennas ====================

public sealed class MikrotikAntenna
{
    public int Id { get; set; }

    [Required, MaxLength(150)] public string IdentityName { get; set; } = string.Empty;
    [MaxLength(150)] public string? Model { get; set; }
    [MaxLength(50)] public string? FormFactor { get; set; }
    [MaxLength(100)] public string? SerialNumber { get; set; }
    [MaxLength(100)] public string? RouterOsVersion { get; set; }

    [Required, MaxLength(45)] public string IpAddress { get; set; } = string.Empty;
    [MaxLength(17)] public string? MacAddress { get; set; }

    public int WebFigPort { get; set; } = 80;
    public int WinBoxPort { get; set; } = 8291;

    [AuditIgnore, MaxLength(300)] public string? EncryptedSnmpCommunity { get; set; }
    [AuditIgnore, MaxLength(40)] public string? SnmpNonceBase64 { get; set; }
    [AuditIgnore, MaxLength(40)] public string? SnmpTagBase64 { get; set; }
    [AuditIgnore] public int SnmpKeyVersion { get; set; }

    [MaxLength(50)] public string? WirelessMode { get; set; }
    [MaxLength(150)] public string? Ssid { get; set; }
    public int? FrequencyMhz { get; set; }
    [MaxLength(50)] public string? ChannelWidth { get; set; }
    [MaxLength(50)] public string? WirelessBand { get; set; }

    public int? SignalStrengthDbm { get; set; }
    public int? NoiseFloorDbm { get; set; }
    public int? SnrDb { get; set; }
    public int? CcqPercent { get; set; }
    [MaxLength(50)] public string? TxRateMbps { get; set; }
    [MaxLength(50)] public string? RxRateMbps { get; set; }

    [MaxLength(45)] public string? PeerAntennaIp { get; set; }
    [MaxLength(150)] public string? PeerAntennaName { get; set; }
    [MaxLength(17)] public string? PeerMacAddress { get; set; }
    [MaxLength(50)] public string? LinkDistanceKm { get; set; }

    [MaxLength(50)] public string? SwitchCode { get; set; }
    [MaxLength(100)] public string? SwitchPort { get; set; }
    [MaxLength(150)] public string? DepartmentName { get; set; }
    [MaxLength(200)] public string? Location { get; set; }

    public int? CpuLoadPercent { get; set; }
    public int? MemoryUsagePercent { get; set; }
    [MaxLength(50)] public string? Voltage { get; set; }
    public int? TemperatureC { get; set; }
    [MaxLength(100)] public string? SysUptime { get; set; }

    [MaxLength(50)] public string Status { get; set; } = "فعال";
    public bool IsOnline { get; set; } = true;
    public bool IsManuallyEdited { get; set; }
    public long? LastLatencyMs { get; set; }
    public DateTime? LastSeenAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class MikrotikScanConflict
{
    public int Id { get; set; }
    public int AntennaId { get; set; }

    [Required, MaxLength(45)] public string IpAddress { get; set; } = string.Empty;

    [MaxLength(150)] public string? CurrentIdentityName { get; set; }
    [MaxLength(150)] public string? DiscoveredIdentityName { get; set; }
    [MaxLength(150)] public string? CurrentModel { get; set; }
    [MaxLength(150)] public string? DiscoveredModel { get; set; }
    [MaxLength(17)] public string? CurrentMacAddress { get; set; }
    [MaxLength(17)] public string? DiscoveredMacAddress { get; set; }
    [MaxLength(150)] public string? CurrentSsid { get; set; }
    [MaxLength(150)] public string? DiscoveredSsid { get; set; }
    [MaxLength(50)] public string? CurrentWirelessMode { get; set; }
    [MaxLength(50)] public string? DiscoveredWirelessMode { get; set; }
    public int? CurrentFrequencyMhz { get; set; }
    public int? DiscoveredFrequencyMhz { get; set; }
    [MaxLength(50)] public string? CurrentSwitchCode { get; set; }
    [MaxLength(50)] public string? DiscoveredSwitchCode { get; set; }
    [MaxLength(45)] public string? CurrentPeerIp { get; set; }
    [MaxLength(45)] public string? DiscoveredPeerIp { get; set; }

    [MaxLength(1000)] public string? ConflictSummary { get; set; }

    /// <summary>Pending | Approved | Rejected</summary>
    [MaxLength(50)] public string Status { get; set; } = "Pending";
    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? ResolvedAtUtc { get; set; }
    [MaxLength(128)] public string? ResolvedBy { get; set; }
}
