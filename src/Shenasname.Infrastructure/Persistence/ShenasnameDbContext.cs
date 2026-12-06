using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Shenasname.Core.Entities;

namespace Shenasname.Infrastructure.Persistence;

public sealed class ShenasnameDbContext(DbContextOptions<ShenasnameDbContext> options) : DbContext(options)
{
    public DbSet<Computer> Computers => Set<Computer>();
    public DbSet<RamModule> Rams => Set<RamModule>();
    public DbSet<DiskDrive> Disks => Set<DiskDrive>();
    public DbSet<GpuDevice> Gpus => Set<GpuDevice>();
    public DbSet<NetworkAdapter> NetworkAdapters => Set<NetworkAdapter>();
    public DbSet<MonitorDevice> Monitors => Set<MonitorDevice>();
    public DbSet<PeripheralDevice> Peripherals => Set<PeripheralDevice>();
    public DbSet<InstalledSoftware> InstalledSoftwares => Set<InstalledSoftware>();
    public DbSet<ComputerSecurityStatus> ComputerSecurityStatuses => Set<ComputerSecurityStatus>();
    public DbSet<ComputerAuditEntry> ComputerAuditEntries => Set<ComputerAuditEntry>();

    public DbSet<VaultCredential> VaultCredentials => Set<VaultCredential>();
    public DbSet<CredentialAuditLog> CredentialAuditLogs => Set<CredentialAuditLog>();

    public DbSet<AppUser> AppUsers => Set<AppUser>();
    public DbSet<AppUserPermission> AppUserPermissions => Set<AppUserPermission>();
    public DbSet<UserAccessLog> UserAccessLogs => Set<UserAccessLog>();

    public DbSet<EntityAuditLog> EntityAuditLogs => Set<EntityAuditLog>();
    public DbSet<HardwareAlert> HardwareAlerts => Set<HardwareAlert>();
    public DbSet<LicenseItem> LicenseItems => Set<LicenseItem>();

    // --- Phase 2: Network & Communications ---
    public DbSet<AuthorizedNetworkDevice> AuthorizedNetworkDevices => Set<AuthorizedNetworkDevice>();
    public DbSet<NetworkDiscoveredDevice> NetworkDiscoveredDevices => Set<NetworkDiscoveredDevice>();
    public DbSet<DevicePresenceLog> DevicePresenceLogs => Set<DevicePresenceLog>();
    public DbSet<SubnetConfig> SubnetConfigs => Set<SubnetConfig>();
    public DbSet<IpReservation> IpReservations => Set<IpReservation>();
    public DbSet<NetworkSwitch> NetworkSwitches => Set<NetworkSwitch>();
    public DbSet<MikrotikAntenna> MikrotikAntennas => Set<MikrotikAntenna>();
    public DbSet<MikrotikScanConflict> MikrotikScanConflicts => Set<MikrotikScanConflict>();
    public DbSet<CameraDevice> CameraDevices => Set<CameraDevice>();
    public DbSet<NvrDevice> NvrDevices => Set<NvrDevice>();
    public DbSet<UpsDevice> UpsDevices => Set<UpsDevice>();
    public DbSet<NetworkPrinter> NetworkPrinters => Set<NetworkPrinter>();
    public DbSet<VoipPhone> VoipPhones => Set<VoipPhone>();

    // --- Phase 2 Group 2: Datacenter, Sophos, Security Policies/DLP & Hardware Health ---
    public DbSet<EsxiHost> EsxiHosts => Set<EsxiHost>();
    public DbSet<EsxiVirtualMachine> EsxiVirtualMachines => Set<EsxiVirtualMachine>();
    public DbSet<ServerWebsite> ServerWebsites => Set<ServerWebsite>();
    public DbSet<ServerService> ServerServices => Set<ServerService>();
    public DbSet<ServerHardwareLock> ServerHardwareLocks => Set<ServerHardwareLock>();
    public DbSet<ServerHostedDatabase> ServerHostedDatabases => Set<ServerHostedDatabase>();
    public DbSet<SophosFirewallDevice> SophosFirewallDevices => Set<SophosFirewallDevice>();
    public DbSet<SophosTelemetrySnapshot> SophosTelemetrySnapshots => Set<SophosTelemetrySnapshot>();
    public DbSet<SophosInterfaceSnapshot> SophosInterfaceSnapshots => Set<SophosInterfaceSnapshot>();
    public DbSet<SophosIpsecTunnel> SophosIpsecTunnels => Set<SophosIpsecTunnel>();
    public DbSet<SophosUserSession> SophosUserSessions => Set<SophosUserSession>();
    public DbSet<SophosUserLoginHistory> SophosUserLoginHistories => Set<SophosUserLoginHistory>();
    public DbSet<SophosEventLog> SophosEventLogs => Set<SophosEventLog>();
    public DbSet<SophosArpMacEntry> SophosArpMacEntries => Set<SophosArpMacEntry>();
    public DbSet<SecurityBlacklistPolicy> SecurityBlacklistPolicies => Set<SecurityBlacklistPolicy>();
    public DbSet<SecurityPolicyViolation> SecurityPolicyViolations => Set<SecurityPolicyViolation>();
    public DbSet<SecurityVulnerability> SecurityVulnerabilities => Set<SecurityVulnerability>();
    public DbSet<DiskHealthSnapshot> DiskHealthSnapshots => Set<DiskHealthSnapshot>();
    public DbSet<HardwareBottleneck> HardwareBottlenecks => Set<HardwareBottleneck>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // --- Computers: proper lengths + indexes (legacy app had only 2 indexes across 76 tables) ---
        modelBuilder.Entity<Computer>(b =>
        {
            b.HasIndex(c => c.IPv4Address);
            b.HasIndex(c => c.MacAddress);
            b.HasIndex(c => c.MachineName);
            b.HasIndex(c => c.DepartmentName);
            b.HasIndex(c => c.LastSeenAtUtc);
            b.HasIndex(c => c.PersonnelCode);
            b.HasOne(c => c.Security).WithOne(s => s.Computer).HasForeignKey<ComputerSecurityStatus>(s => s.ComputerId).OnDelete(DeleteBehavior.Cascade);
        });

        foreach (var comp in new[]
        {
            typeof(RamModule), typeof(DiskDrive), typeof(GpuDevice),
            typeof(NetworkAdapter), typeof(MonitorDevice), typeof(PeripheralDevice)
        })
        {
            modelBuilder.Entity(comp).HasIndex(nameof(ComputerComponentBase.ComputerId), nameof(ComputerComponentBase.Signature));
        }

        modelBuilder.Entity<InstalledSoftware>(b =>
        {
            b.HasIndex(s => new { s.ComputerId, s.Signature });
            b.HasOne(s => s.Computer).WithMany(c => c.Softwares).HasForeignKey(s => s.ComputerId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ComputerSecurityStatus>(b => b.HasIndex(s => s.Score));
        modelBuilder.Entity<ComputerAuditEntry>(b =>
        {
            b.HasIndex(e => new { e.ComputerId, e.PerformedAtUtc });
            b.HasOne(e => e.Computer).WithMany(c => c.AuditEntries).HasForeignKey(e => e.ComputerId).OnDelete(DeleteBehavior.Cascade);
        });

        // --- Identity & RBAC ---
        modelBuilder.Entity<AppUser>(b =>
        {
            b.HasIndex(u => u.Username).IsUnique();
            b.HasMany(u => u.Permissions).WithOne(p => p.AppUser).HasForeignKey(p => p.AppUserId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<AppUserPermission>(b => b.HasIndex(p => new { p.AppUserId, p.PermissionKey }).IsUnique());

        // --- Vault ---
        modelBuilder.Entity<VaultCredential>(b =>
        {
            b.HasIndex(v => v.Category);
            b.HasIndex(v => v.HostOrIp);
        });
        modelBuilder.Entity<CredentialAuditLog>(b => b.HasIndex(l => new { l.CredentialId, l.TimestampUtc }));

        // --- Audit & Operations ---
        modelBuilder.Entity<EntityAuditLog>(b =>
        {
            b.HasIndex(l => l.TimestampUtc);
            b.HasIndex(l => new { l.TableName, l.RecordId });
            b.HasIndex(l => l.Username);
        });
        modelBuilder.Entity<UserAccessLog>(b => b.HasIndex(l => l.TimestampUtc));
        modelBuilder.Entity<HardwareAlert>(b => b.HasIndex(a => new { a.Status, a.DetectedAtUtc }));
        modelBuilder.Entity<LicenseItem>(b => b.HasIndex(l => l.ExpirationDateUtc));

        // --- Phase 2: Network, IPAM, Switches, MikroTik & Connected assets ---
        modelBuilder.Entity<AuthorizedNetworkDevice>(b =>
        {
            b.HasIndex(a => a.MacAddress).IsUnique();
            b.HasIndex(a => a.ExpectedIp);
        });
        modelBuilder.Entity<NetworkDiscoveredDevice>(b =>
        {
            b.HasIndex(d => d.MacAddress).IsUnique();
            b.HasIndex(d => d.CurrentIpAddress);
            b.HasIndex(d => new { d.AuthorizationStatus, d.IsOnline });
            b.HasIndex(d => d.LastSeenAtUtc);
        });
        modelBuilder.Entity<DevicePresenceLog>(b =>
        {
            b.HasIndex(l => new { l.MacAddress, l.OccurredAtUtc });
            b.HasIndex(l => l.OccurredAtUtc);
        });
        modelBuilder.Entity<IpReservation>(b => b.HasIndex(r => r.TargetKey).IsUnique());
        modelBuilder.Entity<SubnetConfig>(b => b.HasIndex(s => s.Category));

        modelBuilder.Entity<NetworkSwitch>(b =>
        {
            b.HasIndex(s => s.SwitchCode).IsUnique();
            b.HasIndex(s => s.IpAddress);
            b.HasIndex(s => s.MacAddress);
            b.HasIndex(s => s.ParentSwitchCode);
        });
        modelBuilder.Entity<MikrotikAntenna>(b =>
        {
            b.HasIndex(m => m.IpAddress).IsUnique();
            b.HasIndex(m => m.MacAddress);
            b.HasIndex(m => m.SwitchCode);
        });
        modelBuilder.Entity<MikrotikScanConflict>(b =>
        {
            b.HasIndex(c => new { c.AntennaId, c.Status });
            b.HasOne<MikrotikAntenna>().WithMany().HasForeignKey(c => c.AntennaId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<CameraDevice>(b =>
        {
            b.HasIndex(c => c.IpAddress).IsUnique();
            b.HasIndex(c => c.MacAddress);
            b.HasIndex(c => c.SwitchCode);
        });
        modelBuilder.Entity<NvrDevice>(b =>
        {
            b.HasIndex(n => n.IpLan1).IsUnique();
            b.HasIndex(n => n.MacAddress);
        });
        modelBuilder.Entity<UpsDevice>(b => b.HasIndex(u => u.UpsCode).IsUnique());
        modelBuilder.Entity<NetworkPrinter>(b =>
        {
            b.HasIndex(p => p.IpAddress);
            b.HasIndex(p => p.MacAddress);
            b.HasOne(p => p.HostComputer).WithMany().HasForeignKey(p => p.HostComputerId).OnDelete(DeleteBehavior.SetNull);
        });
        modelBuilder.Entity<VoipPhone>(b =>
        {
            b.HasIndex(v => v.Extension).IsUnique();
            b.HasIndex(v => v.IpAddress);
            b.HasIndex(v => v.MacAddress);
        });

        // --- Phase 2 Group 2: Datacenter, Sophos & Security ---
        modelBuilder.Entity<ComputerSecurityStatus>(b => b.HasIndex(s => s.RiskLevel));
        modelBuilder.Entity<EsxiHost>(b =>
        {
            b.HasIndex(h => h.IpAddress).IsUnique();
            b.HasOne(h => h.VaultCredential).WithMany().HasForeignKey(h => h.VaultCredentialId).OnDelete(DeleteBehavior.SetNull);
        });
        modelBuilder.Entity<EsxiVirtualMachine>(b =>
        {
            b.HasIndex(v => new { v.EsxiHostId, v.MoRefId }).IsUnique();
            b.HasIndex(v => v.PowerState);
            b.HasIndex(v => v.IpAddress);
            b.HasIndex(v => v.LinkedComputerId);
            b.HasOne(v => v.EsxiHost).WithMany(h => h.VirtualMachines).HasForeignKey(v => v.EsxiHostId).OnDelete(DeleteBehavior.Cascade);
            b.HasOne(v => v.LinkedComputer).WithMany().HasForeignKey(v => v.LinkedComputerId).OnDelete(DeleteBehavior.SetNull);
        });
        modelBuilder.Entity<ServerWebsite>(b => b.HasIndex(w => w.ServerName));
        modelBuilder.Entity<ServerService>(b => b.HasIndex(s => s.ServerName));
        modelBuilder.Entity<ServerHardwareLock>(b => b.HasIndex(l => l.ExpirationDateUtc));
        modelBuilder.Entity<ServerHostedDatabase>(b => b.HasIndex(d => d.ServerName));

        modelBuilder.Entity<SophosFirewallDevice>(b => b.HasIndex(f => f.IpAddress).IsUnique());
        modelBuilder.Entity<SophosTelemetrySnapshot>(b => b.HasIndex(s => new { s.FirewallId, s.CapturedAtUtc }));
        modelBuilder.Entity<SophosInterfaceSnapshot>(b => b.HasIndex(s => new { s.FirewallId, s.IfIndex }).IsUnique());
        modelBuilder.Entity<SophosIpsecTunnel>(b => b.HasIndex(t => new { t.FirewallId, t.ConnId }).IsUnique());
        modelBuilder.Entity<SophosUserSession>(b =>
        {
            b.HasIndex(u => new { u.FirewallId, u.Username }).IsUnique();
            b.HasIndex(u => u.IsOnline);
            b.HasIndex(u => u.CurrentIpAddress);
        });
        modelBuilder.Entity<SophosUserLoginHistory>(b =>
        {
            b.HasIndex(h => new { h.FirewallId, h.Username, h.LoginAtUtc });
        });
        modelBuilder.Entity<SophosEventLog>(b =>
        {
            b.HasIndex(e => new { e.FirewallId, e.IsAcknowledged, e.OccurredAtUtc });
        });
        modelBuilder.Entity<SophosArpMacEntry>(b =>
        {
            b.HasIndex(a => new { a.FirewallId, a.IpAddress }).IsUnique();
            b.HasIndex(a => a.MacAddress);
        });
        modelBuilder.Entity<SecurityBlacklistPolicy>(b => b.HasIndex(p => new { p.IsEnabled, p.RuleType }));
        modelBuilder.Entity<SecurityPolicyViolation>(b =>
        {
            b.HasIndex(v => new { v.ComputerId, v.IsResolved });
            b.HasIndex(v => new { v.PolicyId, v.MachineName });
        });
        modelBuilder.Entity<SecurityVulnerability>(b =>
        {
            b.HasIndex(v => new { v.ComputerId, v.IsAcknowledged });
            b.HasIndex(v => v.Category);
            b.HasOne(v => v.Computer).WithMany().HasForeignKey(v => v.ComputerId).OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<DiskHealthSnapshot>(b => b.HasIndex(s => new { s.ComputerId, s.SnapshotDateUtc }));
        modelBuilder.Entity<HardwareBottleneck>(b =>
        {
            b.HasIndex(h => new { h.ComputerId, h.IsResolved });
            b.HasIndex(h => new { h.IsResolved, h.Severity });
            b.HasOne(h => h.Computer).WithMany().HasForeignKey(h => h.ComputerId).OnDelete(DeleteBehavior.Cascade);
        });

        // SQLite stores DateTime as TEXT; enforce round-trip UTC Kind across all providers.
        if (Database.ProviderName?.Contains("Sqlite", StringComparison.OrdinalIgnoreCase) == true)
        {
            var utcConverter = new ValueConverter<DateTime, DateTime>(
                v => v.Kind == DateTimeKind.Utc ? v : v.ToUniversalTime(),
                v => DateTime.SpecifyKind(v, DateTimeKind.Utc));
            var nullableUtcConverter = new ValueConverter<DateTime?, DateTime?>(
                v => v.HasValue ? (v.Value.Kind == DateTimeKind.Utc ? v.Value : v.Value.ToUniversalTime()) : v,
                v => v.HasValue ? DateTime.SpecifyKind(v.Value, DateTimeKind.Utc) : v);

            foreach (var entityType in modelBuilder.Model.GetEntityTypes())
            {
                foreach (var property in entityType.GetProperties())
                {
                    if (property.ClrType == typeof(DateTime)) property.SetValueConverter(utcConverter);
                    else if (property.ClrType == typeof(DateTime?)) property.SetValueConverter(nullableUtcConverter);
                }
            }
        }
    }
}
