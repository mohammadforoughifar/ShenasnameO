using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;

namespace Shenasname.Core.Abstractions;

// ==================== Probe Adapters (real in Production, deterministic simulators in Demo) ====================

public interface IEsxiProbeAdapter
{
    string ModeName { get; }
    Task<EsxiHostTelemetryDto> FetchTelemetryAsync(EsxiConnectionRequest connection, CancellationToken ct = default);
    Task<(bool Success, string Message)> ExecuteVmPowerActionAsync(
        EsxiConnectionRequest connection, string moRefId, VmPowerAction action, CancellationToken ct = default);
}

public interface ISophosProbeAdapter
{
    string ModeName { get; }
    Task<SophosPollSnapshot> PollAsync(SophosSnmpV3ConnectionRequest connection, CancellationToken ct = default);
}

public interface IDeepSecurityProbeAdapter
{
    string ModeName { get; }
    Task<DeepSecurityProbeOutput> ProbeAsync(
        int computerId, string machineName, string? ipAddress, string? domain,
        IReadOnlyList<string> forbiddenServiceKeywords,
        CancellationToken ct = default);
}

// ==================== Datacenter Service ====================

public interface IDatacenterService
{
    Task<DatacenterSummaryDto> GetSummaryAsync(CancellationToken ct = default);
    Task<IReadOnlyList<EsxiHost>> ListHostsAsync(CancellationToken ct = default);
    Task<EsxiHost?> GetHostAsync(int hostId, CancellationToken ct = default);
    Task<IReadOnlyList<EsxiVirtualMachine>> ListVmsAsync(int? hostId = null, string? search = null, string? powerState = null, CancellationToken ct = default);
    Task<int> SaveHostAsync(EsxiSaveRequest request, CancellationToken ct = default);
    Task DeleteHostAsync(int hostId, CancellationToken ct = default);
    Task<(bool Success, string Message)> SyncHostAsync(int hostId, CancellationToken ct = default);
    Task<(int Succeeded, int Failed, string Summary)> SyncAllHostsAsync(CancellationToken ct = default);
    Task<(bool Success, string Message)> ExecuteVmPowerActionAsync(int vmId, VmPowerAction action, CancellationToken ct = default);
    Task LinkVmToComputerAsync(int vmId, int? computerId, CancellationToken ct = default);
    Task AutoLinkVmsAsync(CancellationToken ct = default);

    Task<IReadOnlyList<ServerWebsite>> ListWebsitesAsync(CancellationToken ct = default);
    Task SaveWebsiteAsync(ServerWebsite item, CancellationToken ct = default);
    Task DeleteWebsiteAsync(int id, CancellationToken ct = default);

    Task<IReadOnlyList<ServerService>> ListServicesAsync(CancellationToken ct = default);
    Task SaveServiceAsync(ServerService item, CancellationToken ct = default);
    Task DeleteServiceAsync(int id, CancellationToken ct = default);

    Task<IReadOnlyList<ServerHardwareLock>> ListLocksAsync(CancellationToken ct = default);
    Task SaveLockAsync(ServerHardwareLock item, CancellationToken ct = default);
    Task DeleteLockAsync(int id, CancellationToken ct = default);

    Task<IReadOnlyList<ServerHostedDatabase>> ListDatabasesAsync(CancellationToken ct = default);
    Task SaveDatabaseAsync(ServerHostedDatabase item, CancellationToken ct = default);
    Task DeleteDatabaseAsync(int id, CancellationToken ct = default);

    Task<byte[]> ExportCatalogExcelAsync(CancellationToken ct = default);
}

// ==================== Sophos Service ====================

public interface ISophosService
{
    Task<IReadOnlyList<SophosFirewallDevice>> ListFirewallsAsync(CancellationToken ct = default);
    Task<SophosFirewallDevice?> GetFirewallAsync(int id, CancellationToken ct = default);
    Task<int> SaveFirewallAsync(SophosSaveRequest request, CancellationToken ct = default);
    Task DeleteFirewallAsync(int id, CancellationToken ct = default);
    Task<(bool Success, string Message)> PollFirewallAsync(int id, CancellationToken ct = default);
    Task<(int Succeeded, int Failed, string Summary)> PollAllAsync(CancellationToken ct = default);

    Task<IReadOnlyList<SophosTelemetrySnapshot>> GetTelemetryHistoryAsync(int firewallId, int hours = 24, CancellationToken ct = default);
    Task<IReadOnlyList<SophosInterfaceSnapshot>> GetInterfacesAsync(int firewallId, CancellationToken ct = default);
    Task<IReadOnlyList<SophosIpsecTunnel>> GetIpsecTunnelsAsync(int firewallId, CancellationToken ct = default);
    Task<IReadOnlyList<SophosUserSession>> GetUserSessionsAsync(int? firewallId = null, bool onlineOnly = false, CancellationToken ct = default);
    Task<IReadOnlyList<SophosUserLoginHistory>> GetUserLoginHistoryAsync(int sessionId, int take = 50, CancellationToken ct = default);
    Task MarkUserOfflineAsync(int sessionId, CancellationToken ct = default);

    Task<IReadOnlyList<SophosArpMacEntry>> GetArpEntriesAsync(int firewallId, string? search = null, CancellationToken ct = default);
    Task SaveArpIdentityAsync(SophosArpMacEntry entry, CancellationToken ct = default);

    Task<IReadOnlyList<SophosEventLog>> GetEventLogsAsync(int? firewallId = null, bool unacknowledgedOnly = false, int take = 150, CancellationToken ct = default);
    Task AcknowledgeEventAsync(long eventId, CancellationToken ct = default);
}

// ==================== Security Policies & Evaluation Engine ====================

public interface ISecurityPolicyService
{
    Task<IReadOnlyList<SecurityBlacklistPolicy>> ListPoliciesAsync(CancellationToken ct = default);
    Task<int> SavePolicyAsync(SecurityBlacklistPolicy policy, CancellationToken ct = default);
    Task TogglePolicyAsync(int policyId, bool isEnabled, CancellationToken ct = default);
    Task DeletePolicyAsync(int policyId, CancellationToken ct = default);
    Task<IReadOnlyList<SecurityPolicyViolation>> ListViolationsAsync(bool activeOnly = true, string? search = null, CancellationToken ct = default);
    Task<(int ComputersScanned, int ActiveViolations, string Summary)> EvaluateAllPoliciesAsync(CancellationToken ct = default);
    Task ExemptMachineFromPolicyAsync(int policyId, int computerId, CancellationToken ct = default);
    Task ResolveViolationAsync(int violationId, CancellationToken ct = default);
    Task<LiveDeepSecurityAuditReport> RunLiveDeepAuditAsync(int computerId, CancellationToken ct = default);
}

/// <summary>
/// Shared internal evaluation pipeline invoked by both HMAC Agent ingestion and manual re-evaluation buttons:
/// custom software policies -> DLP/baseline vulnerabilities -> final score -> hardware bottlenecks (diff-aware).
/// </summary>
public interface ISecurityEvaluationEngine
{
    Task EvaluateComputerAsync(ShenasnameDbContextLease db, int computerId, DateTime nowUtc, CancellationToken ct = default);
    Task<(int ComputersEvaluated, int ActiveViolations)> EvaluateAllAsync(DateTime nowUtc, CancellationToken ct = default);
}

/// <summary>Minimal abstraction over DbContext so Core never references EF Core.</summary>
public interface ShenasnameDbContextLease
{
    Task<ComputerEvaluationSnapshot?> LoadComputerSnapshotAsync(int computerId, CancellationToken ct);
    Task<IReadOnlyList<ComputerEvaluationSnapshot>> LoadAllComputerSnapshotsAsync(CancellationToken ct);
    Task<IReadOnlyList<SecurityBlacklistPolicy>> LoadEnabledPoliciesAsync(CancellationToken ct);
    Task ApplyEvaluationAsync(
        ComputerSecurityStatus status,
        IReadOnlyList<SecurityPolicyViolation> desiredViolations,
        IReadOnlyList<SecurityVulnerability> desiredVulnerabilities,
        IReadOnlyList<HardwareBottleneck> desiredBottlenecks,
        DateTime nowUtc,
        string actor,
        CancellationToken ct);
}

public sealed record ComputerEvaluationSnapshot(
    Computer Computer,
    ComputerSecurityStatus? Security,
    IReadOnlyList<InstalledSoftware> Softwares,
    IReadOnlyList<DiskDrive> Disks,
    IReadOnlyList<RamModule> Rams,
    IReadOnlyList<string> RunningProcesses);

public interface ISecurityCenterService
{
    Task<SecurityCenterSummaryDto> GetSummaryAsync(CancellationToken ct = default);
    Task<IReadOnlyList<ClientSecurityPostureDto>> ListClientsAsync(
        string filter = "Active", string? search = null, string? department = null, CancellationToken ct = default);
    Task<ClientSecurityPostureDto?> GetClientDetailAsync(int computerId, CancellationToken ct = default);
    Task IgnoreComputerAsync(int computerId, CancellationToken ct = default);
    Task UnignoreComputerAsync(int computerId, CancellationToken ct = default);
    Task AcknowledgeVulnerabilityAsync(int vulnerabilityId, bool acknowledged, CancellationToken ct = default);
    Task<(int ComputersEvaluated, int ActiveViolations)> ReevaluateFleetAsync(CancellationToken ct = default);
}

// ==================== Hardware Health Service ====================

public interface IHardwareHealthService
{
    Task<HardwareFleetMetrics> GetFleetMetricsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<HardwareBottleneck>> ListBottlenecksAsync(bool includeResolved = false, string? type = null, CancellationToken ct = default);
    Task ResolveBottleneckAsync(int bottleneckId, bool resolved, CancellationToken ct = default);
    Task<IReadOnlyList<DiskHealthRowDto>> ListDiskHealthAsync(string filter = "all", string? search = null, CancellationToken ct = default);
    Task<IReadOnlyList<DiskHealthSnapshot>> GetDiskSnapshotsAsync(int computerId, int take = 30, CancellationToken ct = default);
    Task<(int FailingDisks, int WornSsds, int HddBootBottlenecks, int RamBottlenecks, int OverheatingDisks)> GetDiskKpisAsync(CancellationToken ct = default);
    Task<int> RefreshDiagnosticsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<Computer>> ListByTierAsync(HardwareTier tier, CancellationToken ct = default);
}
