using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;

namespace Shenasname.Core.Abstractions;

/// <summary>
/// Network probe adapter: real ICMP + SNMPv2c (SharpSnmpLib) + ARP/neighbor table in Production;
/// deterministic realistic simulator in Demo mode.
/// </summary>
public interface INetworkProbeAdapter
{
    string ModeName { get; }
    Task<PingProbeResult> PingAsync(string validatedIp, CancellationToken ct = default);
    Task<IReadOnlyList<DiscoveredNetworkObservation>> ScanSubnetsAsync(IEnumerable<string> prefixes24, CancellationToken ct = default);
    Task<SwitchSnmpScanResult> ScanSwitchAsync(string validatedIp, int port, string community, CancellationToken ct = default);
    Task<MikrotikScanTelemetry> ScanMikrotikAsync(string validatedIp, string community, CancellationToken ct = default);
}

public interface INetworkRadarService
{
    Task<IReadOnlyList<NetworkDiscoveredDevice>> ListDevicesAsync(CancellationToken ct = default);
    Task<IReadOnlyList<WhitelistEntry>> GetMasterWhitelistAsync(CancellationToken ct = default);
    Task<RadarSummaryDto> GetSummaryAsync(CancellationToken ct = default);
    Task<IReadOnlyList<DevicePresenceLog>> GetPresenceLogsAsync(string? macAddress = null, int take = 100, CancellationToken ct = default);
    Task<RadarScanReport> ScanAsync(IEnumerable<string>? prefixes24 = null, CancellationToken ct = default);
    Task<(bool Success, string Message)> IngestObservationsAsync(IEnumerable<DiscoveredNetworkObservation> observations, CancellationToken ct = default);
    Task AuthorizeDeviceAsync(AuthorizedNetworkDevice request, bool updateComputerMacIfMatched = false, CancellationToken ct = default);
    Task SetBlockedAsync(string macAddress, bool blocked, string? reason, CancellationToken ct = default);
    Task AcknowledgeAlertAsync(int discoveredDeviceId, CancellationToken ct = default);
    Task DeleteAuthorizedAsync(int authorizedId, CancellationToken ct = default);
}

public interface IIpamService
{
    Task<IReadOnlyList<SubnetSummaryDto>> GetSubnetsWithStatsAsync(CancellationToken ct = default);
    Task<IpamSnapshotDto> GetGridAsync(string subnetId, string? prefix = null, CancellationToken ct = default);
    Task SaveSubnetAsync(SubnetRangeDto dto, CancellationToken ct = default);
    Task DeleteSubnetAsync(string subnetId, CancellationToken ct = default);
    Task ReserveAsync(string targetKey, string? note, CancellationToken ct = default);
    Task ReleaseAsync(string targetKey, CancellationToken ct = default);
}

public sealed record SwitchSaveRequest(
    NetworkSwitch Switch,
    string? NewSnmpCommunity = null,
    IReadOnlyList<SwitchUplinkDto>? Uplinks = null,
    IReadOnlyList<SwitchPortViewDto>? Ports = null);

public interface ISwitchService
{
    Task<IReadOnlyList<NetworkSwitch>> ListAsync(string? search = null, string? role = null, CancellationToken ct = default);
    Task<NetworkSwitch?> GetAsync(int id, CancellationToken ct = default);
    Task<IReadOnlyList<SwitchUplinkDto>> GetUplinksAsync(NetworkSwitch sw);
    Task<IReadOnlyList<SwitchPortViewDto>> GetPortsAsync(NetworkSwitch sw);
    Task<int> SaveAsync(SwitchSaveRequest request, CancellationToken ct = default);
    Task DeleteAsync(int id, CancellationToken ct = default);
    Task<(bool Success, string Message)> ScanAsync(int id, CancellationToken ct = default);
    Task SavePortAsync(int switchId, SwitchPortViewDto port, CancellationToken ct = default);
    Task<byte[]> ExportExcelAsync(CancellationToken ct = default);
    Task<(int Added, int Updated, IReadOnlyList<string> Errors)> ImportExcelAsync(Stream xlsxStream, CancellationToken ct = default);
}

public sealed record MikrotikSaveRequest(MikrotikAntenna Antenna, string? NewSnmpCommunity);

public interface IMikrotikService
{
    Task<IReadOnlyList<MikrotikAntenna>> ListAsync(string? search = null, CancellationToken ct = default);
    Task<int> SaveAsync(MikrotikSaveRequest request, CancellationToken ct = default);
    Task DeleteAsync(int id, CancellationToken ct = default);
    Task<(bool Success, string Message)> ScanAsync(int? id = null, CancellationToken ct = default);
    Task<IReadOnlyList<MikrotikScanConflict>> GetConflictsAsync(bool pendingOnly = true, CancellationToken ct = default);
    Task ResolveConflictAsync(int conflictId, bool approve, CancellationToken ct = default);
}

public interface INetworkTopologyService
{
    Task<TopologyGraphDto> BuildGraphAsync(string? locationFilter = null, string mode = "backbone", CancellationToken ct = default);
    Task SaveMapPositionsAsync(IReadOnlyList<MapLayoutItemDto> positions, CancellationToken ct = default);
}
