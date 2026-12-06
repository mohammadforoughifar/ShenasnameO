using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure;
using Shenasname.Infrastructure.Integrations;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Infrastructure.Security;
using Shenasname.Infrastructure.Services;

namespace Shenasname.Tests;

public sealed class Phase2NetworkTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly IDbContextFactory<ShenasnameDbContext> _dbFactory;
    private readonly FakeUserContext _admin = new("admin", "مدیر شبکه", superAdmin: true);
    private readonly FakeUserContext _viewer = new("viewer", "فقط مشاهده", false,
        AppPermissions.ViewNetworkRadar, AppPermissions.ViewIpam, AppPermissions.ViewSwitches,
        AppPermissions.ViewMikrotik, AppPermissions.ViewTopology);
    private readonly INetworkProbeAdapter _probe;
    private readonly SecretFieldProtector _secrets;

    public Phase2NetworkTests()
    {
        _connection = new SqliteConnection("DataSource=:memory:");
        _connection.Open();
        var options = new DbContextOptionsBuilder<ShenasnameDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new DatabaseAuditInterceptor(_admin))
            .Options;
        using (var db = new ShenasnameDbContext(options)) db.Database.EnsureCreated();
        _dbFactory = new MemoryFactory(options);
        _probe = new SimulatedNetworkProbeAdapter(_dbFactory);

        var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["App:Mode"] = "Demo" }).Build();
        var crypto = new VaultCryptoService(cfg, new Phase2FakeEnv(Path.GetTempPath()), NullLogger<VaultCryptoService>.Instance);
        _secrets = new SecretFieldProtector(crypto);
    }

    private sealed class Phase2FakeEnv(string root) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "Shenasname.Tests";
        public string ContentRootPath { get; set; } = root;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    private sealed class MemoryFactory(DbContextOptions<ShenasnameDbContext> options) : IDbContextFactory<ShenasnameDbContext>
    {
        public ShenasnameDbContext CreateDbContext() => new(options);
        public Task<ShenasnameDbContext> CreateDbContextAsync(CancellationToken ct = default) => Task.FromResult(new ShenasnameDbContext(options));
    }

    public void Dispose() => _connection.Dispose();

    private SwitchService SwitchSvc(ICurrentUserContext? u = null) => new(_dbFactory, u ?? _admin, _probe, _secrets);
    private MikrotikService MtSvc(ICurrentUserContext? u = null) => new(_dbFactory, u ?? _admin, _probe, _secrets);
    private NetworkRadarService RadarSvc(ICurrentUserContext? u = null) => new(_dbFactory, u ?? _admin, _probe);

    // ==================== 1. Pure Math & Validation ====================

    [Fact]
    public void IpNetworkMath_RejectsOctalLeadingZeros_Shorthand_AndParsesCidr()
    {
        // .NET IPAddress.TryParse historically treats "010" as octal 8 — must be rejected outright.
        Assert.False(IpNetworkMath.IsValidIpv4("010.1.1.1"));
        Assert.False(IpNetworkMath.IsValidIpv4("170.10.0.01"));
        Assert.False(IpNetworkMath.IsValidIpv4("170.10.1"));       // shorthand parsed as 170.10.0.1 by IPAddress
        Assert.False(IpNetworkMath.IsValidIpv4("+1.2.3.4"));
        Assert.False(IpNetworkMath.IsValidIpv4("170.10.0.256"));
        Assert.False(IpNetworkMath.IsValidIpv4("170.10.0.1;ping"));
        Assert.True(IpNetworkMath.IsValidIpv4(" 170.10.0.0 "));
        Assert.True(IpNetworkMath.IsValidIpv4("170.10.151.254"));

        Assert.True(IpNetworkMath.TryParsePrefix24("170.10.150.0/24", out var p));
        Assert.Equal("170.10.150", p);
        Assert.False(IpNetworkMath.TryParsePrefix24("999.10.0", out _));
        Assert.True(IpNetworkMath.TryParseCidr("170.10.0.137/25", out var net, out var len));
        Assert.Equal("170.10.0.128", net);
        Assert.Equal(25, len);
        Assert.Equal("255.255.255.128", IpNetworkMath.MaskToString(25));
    }

    [Fact]
    public void MacAnalyzer_DetectsRandomizedMac_ExcludesVirtualOuis_AndClassifiesBySignals()
    {
        // Hyper-V / VMware / Docker use the locally-administered bit legitimately -> NOT phone random MACs
        Assert.False(MacAnalyzer.IsLocallyAdministeredRandomizedMac("00:15:5D:01:02:03"));
        Assert.False(MacAnalyzer.IsLocallyAdministeredRandomizedMac("02:42:AC:11:00:02"));
        Assert.False(MacAnalyzer.IsLocallyAdministeredRandomizedMac("03:11:22:33:44:55")); // multicast bit set
        Assert.True(MacAnalyzer.IsLocallyAdministeredRandomizedMac("a6-11-22-33-44-55"));

        var cam = MacAnalyzer.AnalyzeDevice("18:68:CB:11:22:33", openPorts: [554, 80]);
        Assert.Equal("Hikvision", cam.Vendor);
        Assert.Equal("Camera", cam.InferredDeviceType);

        var voip = MacAnalyzer.AnalyzeDevice("80:5E:C0:00:00:01", openPorts: [5060]);
        Assert.Equal("VoIP", voip.InferredDeviceType);

        var mt = MacAnalyzer.AnalyzeDevice("4C:5E:0C:AA:BB:CC", fingerprintBanner: "MikroTik RouterOS v7");
        Assert.Equal("Network", mt.InferredDeviceType);

        var android = MacAnalyzer.AnalyzeDevice("A6:11:22:33:44:55", hostname: "sm-a546e");
        Assert.True(android.IsRandomizedMac);
        Assert.Equal("Mobile-Android", android.InferredDeviceType);
        Assert.Equal("Samsung SM-A546E", android.ModelHint);
    }

    // ==================== 2. Secret Protection ====================

    [Fact]
    public void SecretFieldProtector_BindsCiphertextToEntityKindAndId_AndRejectsCrossEntityTampering()
    {
        var (c1, n1, t1, v1) = _secrets.Protect("Switch", 7, "S3cr3tComm!");
        Assert.DoesNotContain("S3cr3tComm!", c1);
        Assert.Equal("S3cr3tComm!", _secrets.Unprotect("Switch", 7, c1, n1, t1, v1));

        // Same plaintext under different entity -> different ciphertext
        var (c2, _, _, _) = _secrets.Protect("Mikrotik", 7, "S3cr3tComm!");
        Assert.NotEqual(c1, c2);

        Assert.ThrowsAny<CryptographicException>(() => _secrets.Unprotect("Mikrotik", 7, c1, n1, t1, v1));
        Assert.ThrowsAny<CryptographicException>(() => _secrets.Unprotect("Switch", 8, c1, n1, t1, v1));
    }

    // ==================== 3. IPAM ====================

    [Fact]
    public async Task Ipam_MultiPrefixSubnet_Counts508UsableHosts_ReservesReleases_AndEnforcesManagePolicy()
    {
        var ipam = new IpamService(_dbFactory, _admin);
        await ipam.SaveSubnetAsync(new SubnetRangeDto(
            "sub-pc", "کاربران", ["170.10.0", "170.10.1"], 24, "170.10.0.1", IpCategory.Computers, "ti-device-desktop", "primary"));

        var stats = (await ipam.GetSubnetsWithStatsAsync()).Single();
        Assert.Equal(508, stats.TotalStats.TotalHosts);
        Assert.Equal(2, stats.TotalStats.ReservedCount); // host .1 reserved per /24 prefix (170.10.0.1 + 170.10.1.1)

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.Computers.Add(new Computer { MachineName = "PC-IPAM-1", IPv4Address = "170.10.1.25", MacAddress = "00:11:22:33:44:55", LastSeenAtUtc = DateTime.UtcNow });
            await db.SaveChangesAsync();
        }

        var grid = await ipam.GetGridAsync("sub-pc", "170.10.1");
        Assert.Equal(254, grid.Cells.Count);
        Assert.Equal(IpAddressState.RegisteredAndActive, grid.Cells.Single(c => c.HostNumber == 25).State);
        Assert.Equal("PC-IPAM-1", grid.Cells.Single(c => c.HostNumber == 25).DeviceName);

        var viewerIpam = new IpamService(_dbFactory, _viewer);
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerIpam.ReserveAsync("170.10.1.200", "تست"));

        await ipam.ReserveAsync("170.10.1.200", "رزرو لپ‌تاپ جدید");
        grid = await ipam.GetGridAsync("sub-pc", "170.10.1");
        Assert.Equal(IpAddressState.ManualReserved, grid.Cells.Single(c => c.HostNumber == 200).State);

        await ipam.ReleaseAsync("170.10.1.200");
        grid = await ipam.GetGridAsync("sub-pc", "170.10.1");
        Assert.Equal(IpAddressState.Free, grid.Cells.Single(c => c.HostNumber == 200).State);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ipam.SaveSubnetAsync(new SubnetRangeDto("", "بد", ["170.999.0"], 24, null, IpCategory.Custom, "ti-x", "primary")));
    }

    // ==================== 4. Switches: Cycle Guard, SNMP Encryption & Excel ====================

    private async Task<(NetworkSwitch Core, NetworkSwitch Dist, NetworkSwitch Acc)> SeedSwitchChainAsync()
    {
        var svc = SwitchSvc();
        var coreId = await svc.SaveAsync(new SwitchSaveRequest(
            new NetworkSwitch { SwitchCode = "SW-CORE-01", SwitchName = "Core", SwitchRole = "Core", IpAddress = "170.10.2.2", LastKnownOnline = true }, "core-comm", []));
        var distId = await svc.SaveAsync(new SwitchSaveRequest(
            new NetworkSwitch { SwitchCode = "SW-DIST-01", SwitchName = "Dist", SwitchRole = "Distribution", ParentSwitchCode = "SW-CORE-01", IpAddress = "170.10.2.3", LastKnownOnline = false }, "dist-comm", []));
        var accId = await svc.SaveAsync(new SwitchSaveRequest(
            new NetworkSwitch { SwitchCode = "SW-ACC-01", SwitchName = "Access", SwitchRole = "Access", ParentSwitchCode = "SW-DIST-01", IpAddress = "170.10.2.4", LastKnownOnline = true }, null, []));

        var all = await svc.ListAsync();
        return (all.Single(s => s.Id == coreId), all.Single(s => s.Id == distId), all.Single(s => s.Id == accId));
    }

    [Fact]
    public async Task SwitchService_RejectsCyclesAndSelfParent_EncryptsCommunity_AndEnforcesManagePolicy()
    {
        var (core, _, acc) = await SeedSwitchChainAsync();

        // Community stored encrypted; plaintext must never appear in DB JSON/column
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var raw = await db.NetworkSwitches.AsNoTracking().SingleAsync(s => s.Id == core.Id);
            Assert.NotNull(raw.EncryptedSnmpCommunity);
            Assert.DoesNotContain("core-comm", raw.EncryptedSnmpCommunity);
        }

        // Self-parent
        core.ParentSwitchCode = core.SwitchCode;
        await Assert.ThrowsAsync<InvalidOperationException>(() => SwitchSvc().SaveAsync(new SwitchSaveRequest(core, null, [])));

        // Cycle: CORE -> DIST -> ACC -> CORE
        core.ParentSwitchCode = acc.SwitchCode;
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => SwitchSvc().SaveAsync(new SwitchSaveRequest(core, null, [])));
        Assert.Contains("حلقه", ex.Message);

        // Viewer cannot mutate or scan
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => SwitchSvc(_viewer).SaveAsync(new SwitchSaveRequest(acc, null, [])));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => SwitchSvc(_viewer).ScanAsync(core.Id));
        Assert.NotEmpty(await SwitchSvc(_viewer).ListAsync());
    }

    [Fact]
    public async Task SwitchService_ScanAndExcelRoundTrip_Preserves18ColumnsWithoutLeakingSecrets()
    {
        await SeedSwitchChainAsync();
        var svc = SwitchSvc();
        var (ok, _) = await svc.ScanAsync((await svc.ListAsync()).First().Id);
        Assert.True(ok);

        var scanned = (await svc.ListAsync()).First();
        var ports = await svc.GetPortsAsync(scanned);
        Assert.NotEmpty(ports);

        var xlsx = await svc.ExportExcelAsync();
        Assert.True(xlsx.Length > 1000);
        // Community is never exported in Excel
        Assert.DoesNotContain("core-comm", System.Text.Encoding.UTF8.GetString(xlsx));

        // Mutate via Excel: change location of SW-ACC-01 and verify update (not duplicate insert)
        using (var ms = new MemoryStream(xlsx))
        using (var wb = new ClosedXML.Excel.XLWorkbook(ms))
        {
            var ws = wb.Worksheet(1);
            Assert.Equal(18, ws.LastColumnUsed()!.ColumnNumber());
            var accRow = ws.RowsUsed().First(r => r.Cell(1).GetString() == "SW-ACC-01");
            accRow.Cell(7).Value = "طبقه سوم - تغییر یافته";
            using var outMs = new MemoryStream();
            wb.SaveAs(outMs);
            outMs.Position = 0;
            var (added, updated, errors) = await svc.ImportExcelAsync(outMs);
            Assert.Equal(0, added);
            Assert.Equal(3, updated);
            Assert.Empty(errors);
        }

        var after = await svc.ListAsync();
        Assert.Equal(3, after.Count);
        Assert.Equal("طبقه سوم - تغییر یافته", after.Single(s => s.SwitchCode == "SW-ACC-01").Location);
    }

    // ==================== 5. Topology Root-Cause vs Cascaded Offline ====================

    [Fact]
    public async Task NetworkTopology_MarksOnlyRootSwitchOffline_AndDescendantsCascadedOffline_AndClampsMapCoordinates()
    {
        var (coreSw, distSw, accSw) = await SeedSwitchChainAsync();
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            // LastKnownOnline is probe-owned (not form-editable); simulate SNMP reporting DIST down.
            (await db.NetworkSwitches.SingleAsync(s => s.Id == distSw.Id)).LastKnownOnline = false;
            // Camera + PC behind the cascaded access switch
            db.CameraDevices.Add(new CameraDevice
            {
                CameraName = "CAM-T1", IpAddress = "170.20.0.50", SwitchCode = "SW-ACC-01",                 IsOnline = true, Status = "فعال", LastSeenAtUtc = DateTime.UtcNow
            });
            // Extra MikroTik attached to cascaded access switch
            db.MikrotikAntennas.Add(new MikrotikAntenna { IdentityName = "MT-T1", IpAddress = "170.10.2.20", SwitchCode = "SW-ACC-01", IsOnline = true });
            // Corrupt parent code to create a pre-existing cycle in another pair — graph must still terminate
            db.NetworkSwitches.AddRange(
                new NetworkSwitch { SwitchCode = "SW-CYC-A", SwitchName = "CycA", ParentSwitchCode = "SW-CYC-B", LastKnownOnline = true },
                new NetworkSwitch { SwitchCode = "SW-CYC-B", SwitchName = "CycB", ParentSwitchCode = "SW-CYC-A", LastKnownOnline = true });
            await db.SaveChangesAsync();
        }

        var topo = new NetworkTopologyService(_dbFactory, _admin);
        var graph = await topo.BuildGraphAsync(null, "full");

        Assert.Equal("Online", graph.Nodes.Single(n => n.Id == $"sw_{coreSw.Id}").Status);
        var dist = graph.Nodes.Single(n => n.Id == $"sw_{distSw.Id}");
        Assert.Equal("Offline", dist.Status);
        Assert.Equal("#ea5455", dist.StatusColor);

        var accNode = graph.Nodes.Single(n => n.Id == $"sw_{accSw.Id}");
        Assert.Contains("SW-DIST-01", accNode.RootCauseMessage);
        foreach (var n in new[] { accNode, graph.Nodes.Single(n => n.Label == "MT-T1"), graph.Nodes.Single(n => n.Label == "CAM-T1") })
        {
            Assert.Equal("CascadedOffline", n.Status);
            Assert.Equal("#ff9f43", n.StatusColor);
        }

        // Map save: clamps out-of-range percentages, only persists switch & camera
        var camNode = graph.Nodes.Single(n => n.Label == "CAM-T1");
        await topo.SaveMapPositionsAsync([
            new MapLayoutItemDto(camNode.Id, 140.5, -12.0)
        ]);
        await using var verify = await _dbFactory.CreateDbContextAsync();
        var cam = await verify.CameraDevices.SingleAsync(c => c.CameraName == "CAM-T1");
        Assert.Equal(100.0, cam.MapX);
        Assert.Equal(0.0, cam.MapY);

        await Assert.ThrowsAsync<ForbiddenAccessException>(() =>
            new NetworkTopologyService(_dbFactory, _viewer).SaveMapPositionsAsync([new MapLayoutItemDto("sw_1", 10, 10)]));
    }

    // ==================== 6. Radar Whitelist / Guest / IP-Mismatch / Block ====================

    [Fact]
    public void RadarStatus_PureResolution_HandlesBlockedGuestExpiryIpMismatchAndUnknown()
    {
        var now = new DateTime(2026, 12, 5, 10, 0, 0, DateTimeKind.Utc);
        Assert.Equal("Unknown", NetworkRadarService.ResolveStatus(null, "170.10.0.9", now));

        var ok = new WhitelistEntry("AA:BB:CC:DD:EE:01", "T", "PC", "Laptop", null, null, null, "170.10.0.9", null, false, false, false, null, null);
        Assert.Equal("Authorized", NetworkRadarService.ResolveStatus(ok, "170.10.0.9", now));
        Assert.Equal("IpMismatch", NetworkRadarService.ResolveStatus(ok, "170.10.0.10", now));
        Assert.Equal("Blocked", NetworkRadarService.ResolveStatus(ok with { IsBlocked = true }, "170.10.0.9", now));
        Assert.Equal("Guest", NetworkRadarService.ResolveStatus(ok with { IsTemporaryGuest = true, ExpiresAtUtc = now.AddDays(2) }, "170.10.0.9", now));
        Assert.Equal("Unknown", NetworkRadarService.ResolveStatus(ok with { IsTemporaryGuest = true, ExpiresAtUtc = now.AddSeconds(-1) }, "170.10.0.9", now));
    }

    [Fact]
    public async Task NetworkRadar_AuthorizeGuestBlockAndComputerMacSync_EnforceBoundsAndAudit()
    {
        const string mac = "AA:BB:CC:DD:EE:77";
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.NetworkDiscoveredDevices.Add(new NetworkDiscoveredDevice
            {
                MacAddress = mac, CurrentIpAddress = "170.10.0.88", Hostname = "ROGUE-88",
                IsOnline = true, LastSeenAtUtc = DateTime.UtcNow, FirstSeenAtUtc = DateTime.UtcNow
            });
            db.Computers.Add(new Computer
            {
                MachineName = "PC-FIN-088", IPv4Address = "170.10.0.88", MacAddress = "11:22:33:44:55:66",
                NetworkAdapters = [new NetworkAdapter { Name = "Intel", IpAddress = "170.10.0.88", MacAddress = "11:22:33:44:55:66" }]
            });
            await db.SaveChangesAsync();
        }

        var svc = RadarSvc();
        // Unknown initially
        Assert.Equal("Unknown", (await svc.ListDevicesAsync()).Single(d => d.MacAddress == mac).AuthorizationStatus);

        // Guest > 31 days must fail
        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.AuthorizeDeviceAsync(
            new AuthorizedNetworkDevice { MacAddress = mac, DeviceName = "Guest", IsTemporaryGuest = true, ExpiresAtUtc = DateTime.UtcNow.AddDays(45) }));

        // Valid guest
        await svc.AuthorizeDeviceAsync(new AuthorizedNetworkDevice
        {
            MacAddress = mac, DeviceName = "لپ‌تاپ پیمانکار", DeviceCategory = "Laptop",
            IsTemporaryGuest = true, ExpiresAtUtc = DateTime.UtcNow.AddDays(7)
        });
        Assert.Equal("Guest", (await svc.ListDevicesAsync()).Single(d => d.MacAddress == mac).AuthorizationStatus);

        // Permanent authorize with IP binding + computer MAC sync
        await svc.AuthorizeDeviceAsync(new AuthorizedNetworkDevice
        {
            MacAddress = mac, DeviceName = "PC-FIN-088", DeviceCategory = "Laptop",
            ExpectedIp = "170.10.0.88", OwnerFullName = "کاربر مالی", IsCritical = true
        }, updateComputerMacIfMatched: true);

        var dev = (await svc.ListDevicesAsync()).Single(d => d.MacAddress == mac);
        Assert.Equal("Authorized", dev.AuthorizationStatus);
        Assert.True(dev.IsCritical);

        // Device later moves to .89 -> IpMismatch
        await svc.SetBlockedAsync(mac, true, "نقض امنیتی تست");
        Assert.Equal("Blocked", (await svc.ListDevicesAsync()).Single(d => d.MacAddress == mac).AuthorizationStatus);
        await svc.SetBlockedAsync(mac, false, null);
        Assert.Equal("Authorized", (await svc.ListDevicesAsync()).Single(d => d.MacAddress == mac).AuthorizationStatus);

        await using (var verify = await _dbFactory.CreateDbContextAsync())
        {
            var pc = await verify.Computers.Include(c => c.NetworkAdapters).SingleAsync();
            Assert.Equal(mac, pc.MacAddress);
            Assert.Equal(mac, pc.NetworkAdapters.Single().MacAddress);
            Assert.Contains(verify.ComputerAuditEntries, a => a.Category == "Hardware" && a.NewValue == mac);
            Assert.True(await verify.DevicePresenceLogs.CountAsync(l => l.MacAddress == mac) >= 2);
            // DevicePresenceLog must NEVER be mirrored into general AuditLogs (high-volume telemetry exclusion)
            Assert.Equal(0, await verify.EntityAuditLogs.CountAsync(a => a.TableName.Contains("DevicePresenceLog")));
        }

        await Assert.ThrowsAsync<ForbiddenAccessException>(() => RadarSvc(_viewer).SetBlockedAsync(mac, true, "x"));
    }

    // ==================== 7. MikroTik Manual-Edit Protection ====================

    [Fact]
    public async Task MikrotikService_ReScanConflict_NeverOverwritesManualFieldsWithoutApproval()
    {
        var svc = MtSvc();
        var id = await svc.SaveAsync(new MikrotikSaveRequest(new MikrotikAntenna
        {
            IdentityName = "MT-MANUAL-NAME", IpAddress = "170.10.2.99", Model = "ManualModel",
            Ssid = "Manual-SSID", WirelessMode = "bridge", FrequencyMhz = 5800
        }, "mt-secret"));

        // Probe that reports different discovered identity/SSID/model than the manually documented record.
        var fakeProbe = new ConflictingMikrotikProbe();
        var mtWithConflict = new MikrotikService(_dbFactory, _admin, fakeProbe, _secrets);
        Assert.NotNull(await mtWithConflict.ListAsync());

        var (ok, _) = await mtWithConflict.ScanAsync(id);
        Assert.True(ok);

        var afterScan = (await svc.ListAsync()).Single();
        Assert.Equal("MT-MANUAL-NAME", afterScan.IdentityName); // manual data preserved
        Assert.Equal("Manual-SSID", afterScan.Ssid);
        Assert.Equal(-58, afterScan.SignalStrengthDbm); // live telemetry still updated

        var conflict = (await svc.GetConflictsAsync()).Single();
        await svc.ResolveConflictAsync(conflict.Id, approve: false);
        Assert.Equal("MT-MANUAL-NAME", (await svc.ListAsync()).Single().IdentityName);

        // Second scan creates a fresh pending conflict; approving applies discovered values
        await mtWithConflict.ScanAsync(id);
        var conflict2 = (await svc.GetConflictsAsync()).Single();
        await svc.ResolveConflictAsync(conflict2.Id, approve: true);
        var approved = (await svc.ListAsync()).Single();
        Assert.Equal("MT-DISCOVERED", approved.IdentityName);
        Assert.Equal("Discovered-SSID", approved.Ssid);
        Assert.Empty(await svc.GetConflictsAsync());
    }

    private sealed class ConflictingMikrotikProbe : INetworkProbeAdapter
    {
        public string ModeName => "Fake-Conflict";
        public Task<PingProbeResult> PingAsync(string ip, CancellationToken ct = default) =>
            Task.FromResult(new PingProbeResult(true, 2));
        public Task<IReadOnlyList<DiscoveredNetworkObservation>> ScanSubnetsAsync(IEnumerable<string> prefixes24, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DiscoveredNetworkObservation>>([]);
        public Task<SwitchSnmpScanResult> ScanSwitchAsync(string ip, int port, string community, CancellationToken ct = default) =>
            Task.FromResult(SwitchSnmpScanResult.Fail("n/a"));
        public Task<MikrotikScanTelemetry> ScanMikrotikAsync(string ip, string community, CancellationToken ct = default) =>
            Task.FromResult(new MikrotikScanTelemetry(
                true, null, true, 2,
                "MT-DISCOVERED", "LHG 5 ac", "7.16.2", "HE700123",
                "4C:5E:0C:10:20:30", "Discovered-SSID", "station-bridge",
                5180, "20MHz", "5GHz-ac",
                -58, -96, 38, 98, "300Mbps", "300Mbps",
                null, null, 8, 24, 39, "24.1V", "1d 00:00:00"));
    }


    [Fact]
    public async Task TopologyGraph_NeverEmitsDanglingEdges_AcrossAllModesAndLocationFilters()
    {
        var svc = SwitchSvc();
        await svc.SaveAsync(new SwitchSaveRequest(new NetworkSwitch
        {
            SwitchCode = "SW-C1", SwitchName = "Core-Tehran", SwitchRole = "Core",
            Location = "دفتر مرکزی", IpAddress = "170.10.2.1", UpsCode = "UPS-1"
        }));
        await svc.SaveAsync(new SwitchSaveRequest(new NetworkSwitch
        {
            SwitchCode = "SW-A1", SwitchName = "Acc-Plant", SwitchRole = "Access",
            ParentSwitchCode = "SW-C1", Location = "سالن تولید", IpAddress = "170.10.2.11"
        }));
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.UpsDevices.Add(new UpsDevice { UpsCode = "UPS-1", Location = "اتاق سرور مرکزی", IsOnline = true });
            db.MikrotikAntennas.Add(new MikrotikAntenna { IdentityName = "MT-P1", IpAddress = "170.10.2.31", SwitchCode = "SW-A1", Location = "سالن تولید" });
            db.NetworkPrinters.Add(new NetworkPrinter { PrinterName = "PRN-HQ", IpAddress = "170.10.2.41", Location = "دفتر مرکزی", SwitchCode = "SW-C1" });
            db.NetworkPrinters.Add(new NetworkPrinter { PrinterName = "PRN-PLANT", IpAddress = "170.10.2.42", Location = "سالن تولید", SwitchCode = "SW-A1" });
            await db.SaveChangesAsync();
        }

        var topo = new NetworkTopologyService(_dbFactory, _admin);
        string?[] filters = [null, "دفتر مرکزی", "سالن تولید", "اتاق سرور مرکزی", "موقعیت ناموجود"];
        foreach (var mode in new[] { "backbone", "full", "wireless", "map" })
        {
            foreach (var filter in filters)
            {
                var g = await topo.BuildGraphAsync(filter, mode);
                var ids = g.Nodes.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
                Assert.All(g.Edges, e =>
                {
                    Assert.Contains(e.FromNodeId, ids);
                    Assert.Contains(e.ToNodeId, ids);
                    Assert.NotEqual(e.FromNodeId, e.ToNodeId);
                });
                if (filter == "دفتر مرکزی" && mode == "full")
                {
                    Assert.Contains(g.Nodes, n => n.Label == "PRN-HQ");
                    Assert.DoesNotContain(g.Nodes, n => n.Label == "PRN-PLANT");
                }
            }
        }
    }

    // ==================== 8. Demo Seed Idempotency ====================

    [Fact]
    public async Task DemoInitializer_Phase2Seed_IsIdempotent_AndProducesExpectedCascade()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"sn-p2-test-{Guid.NewGuid():N}.db");
        try
        {
            var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["App:Mode"] = "Demo",
                ["ConnectionStrings:SqliteConnection"] = $"Data Source={dbPath}"
            }).Build();

            var services = new ServiceCollection();
            services.AddSingleton<IConfiguration>(cfg);
            services.AddSingleton<IHostEnvironment>(new Phase2FakeEnv(Path.GetTempPath()));
            services.AddLogging();
            services.AddShenasnameInfrastructure(cfg);
            services.AddScoped<ICurrentUserContext>(_ => _admin);

            await using (var sp = services.BuildServiceProvider())
            await using (var scope = sp.CreateAsyncScope())
            {
                await DbInitializer.InitializeAsync(scope.ServiceProvider, cfg, NullLogger.Instance);
                var topo = scope.ServiceProvider.GetRequiredService<INetworkTopologyService>();
                var g1 = await topo.BuildGraphAsync(null, "backbone");
                Assert.Equal("Offline", g1.Nodes.Single(n => n.Type == "switch" && n.SubTitle?.Contains("SW-DIST-02") == true).Status);
                Assert.Equal("CascadedOffline", g1.Nodes.Single(n => n.Type == "switch" && n.SubTitle?.Contains("SW-ACC-03") == true).Status);
                Assert.Equal("CascadedOffline", g1.Nodes.Single(n => n.Type == "switch" && n.SubTitle?.Contains("SW-ACC-04") == true).Status);

                // Second run must not duplicate seed rows
                await DbInitializer.InitializeAsync(scope.ServiceProvider, cfg, NullLogger.Instance);
                var sw = scope.ServiceProvider.GetRequiredService<ISwitchService>();
                Assert.Equal((await sw.ListAsync()).Count, (await topo.BuildGraphAsync(null, "backbone")).Nodes.Count(n => n.Type == "switch"));
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(dbPath)) File.Delete(dbPath);
        }
    }
}
