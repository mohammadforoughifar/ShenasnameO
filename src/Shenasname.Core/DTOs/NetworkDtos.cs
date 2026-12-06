namespace Shenasname.Core.DTOs;

public enum IpCategory
{
    Computers = 0,
    VoipPhones = 1,
    CctvCameras = 2,
    ServersAndIlo = 3,
    NetworkAndPrinters = 4,
    Custom = 5
}

public enum IpAddressState
{
    Free = 0,
    RegisteredAndActive = 1,
    RegisteredOffline = 2,
    UnregisteredActive = 3,
    GatewayOrReserved = 4,
    ManualReserved = 5
}

public sealed record SubnetRangeDto(
    string Id,
    string Title,
    IReadOnlyList<string> Prefixes,
    int Cidr,
    string? GatewayIp,
    IpCategory Category,
    string Icon,
    string Color);

public sealed record ReservationDto(int Id, string TargetKey, string ReservedBy, string? Note, DateTime ReservedAtUtc);

public sealed record IpGridCellDto(
    int HostNumber,
    string FullIp,
    IpAddressState State,
    string? DeviceName,
    string? DeviceType,
    string? PersonnelCode,
    string? FullName,
    string? WindowsUser,
    string? Department,
    string? MacAddress,
    long? PingMs,
    string? Extension,
    ReservationDto? Reservation,
    string? NavigationUrl,
    DateTime? LastSeenAtUtc)
{
    public string? AssignedUser => FullName ?? WindowsUser;
}

public sealed record SubnetStatisticsDto(
    int FreeCount,
    int RegisteredActiveCount,
    int RegisteredOfflineCount,
    int UnregisteredActiveCount,
    int ReservedCount,
    int ManualReservedCount,
    int TotalHosts = 254)
{
    public double UsagePercentage => TotalHosts <= 0 ? 0 : Math.Round((TotalHosts - FreeCount) / (double)TotalHosts * 100.0, 1);
}

public sealed record SubnetSummaryDto(SubnetRangeDto Config, SubnetStatisticsDto TotalStats, IReadOnlyDictionary<string, SubnetStatisticsDto> PerPrefixStats);

public sealed record IpamSnapshotDto(
    SubnetRangeDto Subnet,
    string ActivePrefix,
    IReadOnlyList<IpGridCellDto> Cells,
    SubnetStatisticsDto Stats);

// ==================== MAC Analysis & Radar ====================

public sealed record MacAnalysisResult(
    string NormalizedMac,
    bool IsValid,
    bool IsRandomizedMac,
    string Vendor,
    string InferredDeviceType,
    string? ModelHint);

public sealed record DiscoveredNetworkObservation(
    string MacAddress,
    string? IpAddress,
    string? Hostname,
    string? ConnectedSwitchName,
    string? ConnectedSwitchPort,
    string? ConnectedAccessPoint,
    int? SignalStrengthDbm,
    string? LocationHint,
    string? DiscoverySource,
    IReadOnlyList<int>? OpenPorts,
    string? VendorHintFromDhcp,
    string? FingerprintBanner,
    string? SubnetCategoryHint);

public sealed record WhitelistEntry(
    string NormalizedMac,
    string SourceTable,
    string AssetName,
    string DeviceType,
    string? OwnerPersonnelCode,
    string? OwnerFullName,
    string? DepartmentName,
    string? ExpectedIp,
    string? LocationHint,
    bool IsCritical,
    bool IsBlocked,
    bool IsTemporaryGuest,
    DateTime? ExpiresAtUtc,
    string? NavigationUrl);

public sealed record RadarSummaryDto(
    int TotalDiscovered,
    int OnlineCount,
    int RogueCount,
    int BlockedCount,
    int RandomizedMacCount,
    int IpMismatchCount,
    int CriticalOfflineCount,
    int WhitelistCount);

public sealed record RadarScanReport(int ScannedHosts, int NewDevices, int UpdatedDevices, int PresenceEvents, string Message);

// ==================== Switch, MikroTik & Probe ====================

public sealed record SwitchUplinkDto(
    string Id,
    string LocalPort,
    string TargetSwitchCode,
    string? TargetSwitchName,
    string? TargetSwitchIp,
    string RemotePort,
    string LinkType,
    bool? IsOnline)
{
    public static string NewId() => Guid.NewGuid().ToString("N")[..8];
}

public sealed record SwitchPortViewDto(
    int PortNumber,
    string PortLabel,
    bool IsFiber,
    bool IsPoe,
    bool IsTrunk,
    bool IsUplink,
    int VlanId,
    string Speed,
    string? ConnectedIp,
    string? ConnectedMac,
    string? ConnectedDeviceName,
    string? RemotePort,
    string LinkType,
    bool? IsOnline);

public sealed record SnmpNeighborDto(string LocalPort, string RemoteDeviceName, string RemotePort, string? RemoteIp, string Protocol);

public sealed record SwitchSnmpScanResult(
    bool Success,
    string? Error,
    bool IsOnline,
    long LatencyMs,
    string? SysName,
    string? Description,
    string? Uptime,
    string? SerialNumber,
    int? TotalPorts,
    int? ActivePorts,
    int? LanPorts,
    int? FiberPorts,
    int? PoePorts,
    int? CpuPercent,
    int? TemperatureC,
    int? PoeBudgetWatts,
    int? PoeConsumedWatts,
    IReadOnlyList<SwitchPortViewDto> Ports,
    IReadOnlyList<SnmpNeighborDto> Neighbors)
{
    public static SwitchSnmpScanResult Fail(string error, bool isOnline = false, long latencyMs = 0) =>
        new(false, error, isOnline, latencyMs, null, null, null, null, null, null, null, null, null, null, null, null, null, [], []);
}

public sealed record MikrotikScanTelemetry(
    bool Success,
    string? Error,
    bool IsOnline,
    long LatencyMs,
    string? IdentityName,
    string? Model,
    string? RouterOsVersion,
    string? SerialNumber,
    string? MacAddress,
    string? Ssid,
    string? WirelessMode,
    int? FrequencyMhz,
    string? ChannelWidth,
    string? WirelessBand,
    int? SignalStrengthDbm,
    int? NoiseFloorDbm,
    int? SnrDb,
    int? CcqPercent,
    string? TxRateMbps,
    string? RxRateMbps,
    string? PeerIp,
    string? PeerMac,
    int? CpuPercent,
    int? MemoryPercent,
    int? TemperatureC,
    string? Voltage,
    string? Uptime)
{
    public static MikrotikScanTelemetry Fail(string error, bool isOnline = false, long latencyMs = 0) =>
        new(false, error, isOnline, latencyMs,
            null, null, null, null, null, null, null, null, null, null,
            null, null, null, null, null, null, null, null, null, null,
            null, null, null);
}

public sealed record PingProbeResult(bool IsOnline, long LatencyMs);

// ==================== Topology & Interactive Map ====================

public sealed record TopologyEdgeDto(
    string FromNodeId,
    string ToNodeId,
    string LinkType,
    string Label,
    bool IsUp);

public sealed record TopologyNodeDto(
    string Id,
    string Label,
    string Type,
    string? SubTitle,
    string? IpAddress,
    string Status,
    string StatusColor,
    long LatencyMs,
    string? RootCauseMessage,
    int Level,
    string? Location,
    string? NavigationUrl,
    string? Department,
    string? AssignedUser,
    string? MacAddress,
    double MapX,
    double MapY,
    string? ExtraMetrics);

public sealed record TopologyGraphDto(
    IReadOnlyList<TopologyNodeDto> Nodes,
    IReadOnlyList<TopologyEdgeDto> Edges,
    IReadOnlyList<string> Locations,
    int OnlineCount,
    int OfflineCount,
    int CascadedOfflineCount);

public sealed record MapLayoutItemDto(string NodeId, double X, double Y);
