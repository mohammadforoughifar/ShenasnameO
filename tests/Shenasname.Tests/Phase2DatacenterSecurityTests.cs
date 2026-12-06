using System.Diagnostics;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
using static Shenasname.Core.DTOs.AgentInventoryReportDto;

namespace Shenasname.Tests;

public sealed class Phase2DatacenterSecurityTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly IDbContextFactory<ShenasnameDbContext> _dbFactory;
    private readonly FakeUserContext _admin = new("admin", "مدیر ارشد", superAdmin: true);
    private readonly FakeUserContext _viewer = new("viewer", "مشاهده‌گر", false,
        AppPermissions.ViewDatacenter, AppPermissions.ViewSophos, AppPermissions.ViewSecurityCenter,
        AppPermissions.ViewHardwareReports, AppPermissions.ViewComputers);
    private readonly IVaultCryptoService _crypto;
    private readonly SecretFieldProtector _secrets;

    public Phase2DatacenterSecurityTests()
    {
        _connection = new SqliteConnection("DataSource=:memory:");
        _connection.Open();
        var options = new DbContextOptionsBuilder<ShenasnameDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new DatabaseAuditInterceptor(_admin))
            .Options;
        using (var db = new ShenasnameDbContext(options)) db.Database.EnsureCreated();
        _dbFactory = new G2Factory(options);

        var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["App:Mode"] = "Demo" }).Build();
        _crypto = new VaultCryptoService(cfg, new G2Env(Path.GetTempPath()), NullLogger<VaultCryptoService>.Instance);
        _secrets = new SecretFieldProtector(_crypto);
    }

    public void Dispose() => _connection.Dispose();

    private sealed class G2Factory(DbContextOptions<ShenasnameDbContext> options) : IDbContextFactory<ShenasnameDbContext>
    {
        public ShenasnameDbContext CreateDbContext() => new(options);
        public Task<ShenasnameDbContext> CreateDbContextAsync(CancellationToken ct = default) => Task.FromResult(new ShenasnameDbContext(options));
    }

    private sealed class G2Env(string root) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "Shenasname.Tests";
        public string ContentRootPath { get; set; } = root;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    private sealed class NullDir : IPersonnelDirectoryAdapter
    {
        public Task<(string?, string?, string?)> ResolveUserAsync(string? u, CancellationToken ct = default) =>
            Task.FromResult<(string?, string?, string?)>((null, null, null));
    }

    private sealed class RecordingDeepProbe(DeepSecurityProbeOutput? output = null) : IDeepSecurityProbeAdapter
    {
        public string ModeName => "RecordingTestProbe";
        public int CallCount { get; private set; }
        public Task<DeepSecurityProbeOutput> ProbeAsync(int computerId, string machineName, string? ipAddress, string? domain,
            IReadOnlyList<string> forbiddenServiceKeywords, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(output ?? new DeepSecurityProbeOutput(true, "Test", null, [], false, null, [], false, false, DateTime.UtcNow.AddDays(-3), [], []));
        }
    }

    private static ComputerSecurityStatus HealthySec(int computerId = 1) => new()
    {
        ComputerId = computerId, AntivirusEnabled = true, AntivirusUpToDate = true, AntivirusName = "Defender",
        FirewallEnabled = true, UacEnabled = true, BitLockerEnabled = true, TpmEnabled = true, Score = 100
    };

    private static SecurityDto HealthyDto() => new(true, "Defender", true, true, true, true, true, false, false, false, null);

    private DatacenterService DcSvc(ICurrentUserContext? u = null) =>
        new(_dbFactory, u ?? _admin, new SimulatedEsxiProbeAdapter(), _secrets, _crypto, NullLogger<DatacenterService>.Instance);

    private SophosService SophosSvc(ICurrentUserContext? u = null) =>
        new(_dbFactory, u ?? _admin, new SimulatedSophosProbeAdapter(), _secrets, NullLogger<SophosService>.Instance);

    // ==================== 1. Security Posture & Scoring ====================

    [Fact]
    public void SecurityPosture_BaselineDeductions_AndRiskThresholds()
    {
        var ok = HealthySec();
        Assert.Equal(100, SecurityPostureAnalyzer.ComputeBaselineScore(ok));
        Assert.Equal("Normal", SecurityPostureAnalyzer.RiskLevelFor(80));
        Assert.Equal("Warning", SecurityPostureAnalyzer.RiskLevelFor(79));
        Assert.Equal("Warning", SecurityPostureAnalyzer.RiskLevelFor(60));
        Assert.Equal("Critical", SecurityPostureAnalyzer.RiskLevelFor(59));

        // Outdated AV only deducts when AV is actually enabled (-10 vs -25)
        var outdated = HealthySec();
        outdated.AntivirusUpToDate = false;
        Assert.Equal(90, SecurityPostureAnalyzer.ComputeBaselineScore(outdated));
        outdated.AntivirusEnabled = false;
        Assert.Equal(75, SecurityPostureAnalyzer.ComputeBaselineScore(outdated));

        var allBad = new ComputerSecurityStatus { SmbV1Enabled = true, GuestAccountEnabled = true, VpnAdapterDetected = true };
        Assert.Equal(0, SecurityPostureAnalyzer.ComputeBaselineScore(allBad));

        var fwOff = HealthySec();
        fwOff.FirewallEnabled = false;
        fwOff.SmbV1Enabled = true;
        Assert.Equal(65, SecurityPostureAnalyzer.ComputeBaselineScore(fwOff));
    }

    [Fact]
    public void SecurityPosture_DlpPenalties_VpnSubsumesPassiveNic_AndPolicyCountedOnce()
    {
        var now = DateTime.UtcNow;
        var s = HealthySec();
        s.SuspiciousUploadDetected = true;
        s.TotalBytesSentToday = 5L * 1024 * 1024 * 1024;
        s.ActiveCloudStorages = "AnyDesk, Google Drive";
        s.ActiveVirtualEnvironments = "VMware Workstation";
        s.VpnAdapterDetected = true;
        s.ActiveVpnTools = "Psiphon";
        s.ConnectedUsbDrivesCount = 2;

        var pol = new SecurityPolicyViolation
        {
            ComputerId = 1, MachineName = "PC-1", CheckCategory = "CustomSoftware",
            Title = "uTorrent", Severity = "High", ScorePenalty = 15
        };

        var vulns = SecurityPostureAnalyzer.BuildVulnerabilities(s, "PC-1", [pol], now);
        Assert.Contains(vulns, v => v.Category == "Exfiltration" && v.ScorePenalty == 25 && v.Severity == "Critical");
        Assert.Contains(vulns, v => v.Category == "UnauthorizedApp" && v.ScorePenalty == 25); // AnyDesk
        Assert.Contains(vulns, v => v.Category == "DlpCloud" && v.ScorePenalty == 20);        // Google Drive
        Assert.Contains(vulns, v => v.Category == "UnauthorizedApp" && v.ScorePenalty == 10); // VMware
        Assert.Contains(vulns, v => v.Category == "ProxyVpn" && v.ScorePenalty == 25);
        Assert.Contains(vulns, v => v.Category == "DlpUsb" && v.ScorePenalty == 0);
        Assert.Contains(vulns, v => v.Category == "Policy:CustomSoftware" && v.ScorePenalty == 15);

        // Baseline = 90 (VPN NIC -10); +10 subsumed by active VPN => 100 - 25 - 25 - 20 - 10 - 25 - 0 - 15 = -20 -> clamp 0
        Assert.Equal(0, SecurityPostureAnalyzer.ComputeFinalScore(s, vulns));

        var onlyVpn = HealthySec();
        onlyVpn.VpnAdapterDetected = true;
        onlyVpn.ActiveVpnTools = "Psiphon";
        var v2 = SecurityPostureAnalyzer.BuildVulnerabilities(onlyVpn, "PC-1", [], now);
        Assert.Equal(75, SecurityPostureAnalyzer.ComputeFinalScore(onlyVpn, v2)); // -25 total, not -35
    }

    [Fact]
    public void SecurityPosture_IgnoreState_RequiresPersistedScoreAndZeroUnackedFindings()
    {
        var s = HealthySec();
        s.FirewallEnabled = false;
        s.Score = 80;
        var v = new SecurityVulnerability { ComputerId = 1, Category = "ConfigRisk", Title = "FW", Severity = "High", ScorePenalty = 20 };

        Assert.False(SecurityPostureAnalyzer.IsEffectivelyIgnored(s, [v]));
        s.IgnoredAtScore = 80;
        Assert.False(SecurityPostureAnalyzer.IsEffectivelyIgnored(s, [v])); // still unacknowledged

        v.IsAcknowledged = true;
        Assert.True(SecurityPostureAnalyzer.IsEffectivelyIgnored(s, [v]));

        // Score dropped below recorded ignore score -> re-activates even if somehow acked
        s.Score = 65;
        Assert.False(SecurityPostureAnalyzer.IsEffectivelyIgnored(s, [v]));

        // Score improved or equal + new unacknowledged vuln -> re-activates
        s.Score = 80;
        var fresh = new SecurityVulnerability { ComputerId = 1, Category = "DlpCloud", Title = "Dropbox", Severity = "High", ScorePenalty = 20 };
        Assert.False(SecurityPostureAnalyzer.IsEffectivelyIgnored(s, [v, fresh]));
    }

    [Fact]
    public void SecurityPosture_Exemption_NormalizesPersianAndMatchesMachineOrDepartment()
    {
        var rule = new SecurityBlacklistPolicy
        {
            ExcludedDepartments = "فناوری اطلاعات، مهندسی",
            ExcludedMachines = " pc-fin-01 ; SRV-01 "
        };
        Assert.True(SecurityPostureAnalyzer.IsComputerExempt("PC-ANY", "فناوري اطلاعات", rule)); // ي vs ی
        Assert.True(SecurityPostureAnalyzer.IsComputerExempt("PC-FIN-01", "مالی", rule));
        Assert.True(SecurityPostureAnalyzer.IsComputerExempt("srv-01", null, rule));
        Assert.False(SecurityPostureAnalyzer.IsComputerExempt("PC-FIN-02", "مالی", rule));
    }

    // ==================== 2. Hardware Diagnostics ====================

    [Fact]
    public void HardwareDiagnostics_DetectsSmartWearFreeSpaceThermalHddBootAndRamRules()
    {
        var now = DateTime.UtcNow;
        var pc = new Computer
        {
            Id = 10, MachineName = "PC-ENG-01", DepartmentName = "مهندسی",
            CpuName = "Intel(R) Core(TM) i7-12700", OperatingSystem = "Windows 11 Pro", TotalRamGB = 4
        };
        var disks = new List<DiskDrive>
        {
            new() { ComputerId = 10, Model = "Samsung SSD 980", IsSsd = true, SizeGB = 500, HealthPercent = 7, TemperatureC = 63, SmartStatus = "OK", FreePercent = 1 },
            new() { ComputerId = 10, Model = "WD Blue 1TB", IsSsd = false, SizeGB = 1000, SmartStatus = "PredFail" }
        };
        var rams = new List<RamModule> { new() { ComputerId = 10, CapacityGB = 4 } };

        var b = HardwareDiagnosticsAnalyzer.DetectBottlenecks(pc, disks, rams, now, systemDriveFreeGb: 4.8);
        Assert.Contains(b, x => x.BottleneckType == "StorageBottleneck" && x.Severity == "Critical" && x.DetectedIssue.Contains("WD Blue"));
        Assert.Contains(b, x => x.BottleneckType == "StorageBottleneck" && x.Severity == "Warning" && x.DetectedIssue.Contains("NAND"));
        Assert.Contains(b, x => x.BottleneckType == "ThermalBottleneck" && x.DetectedIssue.Contains("63"));
        Assert.Contains(b, x => x.BottleneckType == "StorageBottleneck" && x.Severity == "Critical" && x.DetectedIssue.Contains("C:"));
        Assert.Contains(b, x => x.BottleneckType == "RamBottleneck" && x.Severity == "Critical"); // Win11 4GB
        Assert.Contains(b, x => x.BottleneckType == "RamBottleneck" && x.Severity == "Info");      // single-channel Eng

        // Modern CPU on mechanical HDD boot (no SSD)
        var hddOnly = HardwareDiagnosticsAnalyzer.DetectBottlenecks(
            pc, [new DiskDrive { Model = "Seagate HDD", SizeGB = 1000, IsSsd = false }], [], now,
            [new DiskDiagnosticDto("\\\\.\\PHYSICALDRIVE0", "Seagate", "HDD", "Seagate", 1000, 0, false, null, 100, 35, 0, 0, true)]);
        Assert.Contains(hddOnly, x => x.DetectedIssue.Contains("هارد مکانیکی"));

        // Deep NVMe wear >= 90% without basic HealthPercent
        var deepWear = HardwareDiagnosticsAnalyzer.DetectBottlenecks(
            pc, [], [], now,
            [new DiskDiagnosticDto("\\\\.\\PHYSICALDRIVE1", "NVMe Kioxia", "NVMe", "Kioxia", 512, 1, false, 92, 8, 40, 0, 0, true)]);
        Assert.Contains(deepWear, x => x.Severity == "Warning" && x.DetectedIssue.Contains("NAND"));
    }

    [Fact]
    public void HardwareDiagnostics_ClassifiesTiersCorrectly()
    {
        var modern = new Computer { CpuName = "Intel(R) Core(TM) i5-12400", TotalRamGB = 16 };
        Assert.Equal(HardwareTier.HighEnd, HardwareDiagnosticsAnalyzer.ClassifyTier(modern, [new DiskDrive { IsSsd = true }]));
        Assert.Equal(HardwareTier.StandardOffice, HardwareDiagnosticsAnalyzer.ClassifyTier(modern, [new DiskDrive { IsSsd = false }]));

        modern.TotalRamGB = 4;
        Assert.Equal(HardwareTier.Outdated, HardwareDiagnosticsAnalyzer.ClassifyTier(modern, [new DiskDrive { IsSsd = true }]));
        Assert.True(HardwareDiagnosticsAnalyzer.IsOutdatedCpu("Intel(R) Core(TM) i5-3470"));
        Assert.False(HardwareDiagnosticsAnalyzer.IsOutdatedCpu("Intel(R) Core(TM) i5-12400"));
    }

    // ==================== 3. Syslog Parser & ReDoS / Validation ====================

    [Fact]
    public void SophosSyslogParser_ParsesRealSfosFrames_AndRejectsIntegerIpAndNoise()
    {
        var login = "<134>1 2026-12-05T08:12:01Z Sophos100 SFOS 20.0.1 - log_type=\"Authentication\" log_component=\"Firewall Authentication\" log_subtype=\"System\" status=\"Successful\" user_name=\"ali.rezaei\" src_ip=\"170.10.2.15\" src_mac=\"8c:16:45:2b:91:0a\" auth_mechanism=\"AD-Server\" bytes_sent=\"1048576\" bytes_received=\"5242880\" message=\"User 'ali.rezaei' logged in successfully\"";
        var p = SophosSyslogParser.TryParseAuthEvent(login);
        Assert.NotNull(p);
        Assert.Equal("ali.rezaei", p!.Username);
        Assert.Equal("LoginSuccess", p.EventKind);
        Assert.Equal("170.10.2.15", p.SourceIp);
        Assert.Equal("8C:16:45:2B:91:0A", p.MacAddress);
        Assert.Equal(1048576, p.BytesSent);
        Assert.Equal(5242880, p.BytesReceived);

        var fail = SophosSyslogParser.TryParseAuthEvent("log_type=\"Event\" log_component=\"SSL VPN\" status=\"Failed\" user_name=\"guest.vendor\" message=\"User guest.vendor failed to login due to wrong password\" src_ip=\"185.20.1.9\"");
        Assert.Equal("LoginFailed", fail!.EventKind);

        var logout = SophosSyslogParser.TryParseAuthEvent("log_component=\"Firewall Authentication\" status=\"Successful\" log_subtype=\"Logout\" user_name=\"ali.rezaei\" message=\"User ali.rezaei logged out\"");
        Assert.Equal("Logout", logout!.EventKind);

        // "12345" parses as 0.0.48.57 via IPAddress.TryParse — must NOT be accepted as an IP
        var intIp = SophosSyslogParser.TryParseAuthEvent("log_component=\"Firewall Authentication\" status=\"Successful\" user_name=\"bob\" src_ip=\"12345\" message=\"logged in\"");
        Assert.Null(intIp!.SourceIp);

        Assert.Null(SophosSyslogParser.TryParseAuthEvent("log_type=\"Content Filtering\" message=\"HTTPS connection allowed\" user_name=\"n/a\""));
        Assert.Null(SophosSyslogParser.TryParseAuthEvent("log_component=\"System\" message=\"System backup completed\""));
        Assert.Null(SophosSyslogParser.TryParseAuthEvent(null));
    }

    [Fact]
    public void SophosSyslogParser_BoundsHostileOversizedAndNewlineInjectedFrames()
    {
        var hostile = new string('a', 50_000) + "\r\n" + string.Concat(Enumerable.Repeat("user_name=\"x\" ", 3000));
        var sw = Stopwatch.StartNew();
        var result = SophosSyslogParser.TryParseAuthEvent(hostile);
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds < 500, $"Parser took too long: {sw.ElapsedMilliseconds}ms");
        Assert.Null(result);

        // Log forging via embedded newline inside message is flattened
        var forged = SophosSyslogParser.TryParseAuthEvent("log_component=\"Firewall Authentication\" status=\"Successful\" user_name=\"eve\" message=\"logged in\r\n<134>Forged admin line\"");
        Assert.NotNull(forged);
        Assert.DoesNotContain('\n', forged!.Message);
    }

    // ==================== 4. ESXi TLS Validation & SNMP Counter/USM ====================

    private static (X509Certificate2 Cert, X509Chain Chain) MakeSelfSigned(string cn, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        var cert = req.CreateSelfSigned(notBefore, notAfter);
        var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        chain.Build(cert);
        return (cert, chain);
    }

    [Fact]
    public void EsxiTls_RejectsExpiredFutureAndNameMismatch_EvenWithPinOrSelfSignedOptIn()
    {
        var now = DateTimeOffset.UtcNow;
        var pin = new string('A', 64);

        var (expired, chain) = MakeSelfSigned("esxi.local", now.AddDays(-30), now.AddDays(-1));
        using (expired) using (chain)
        {
            var actualPin = Convert.ToHexString(expired.GetCertHash(HashAlgorithmName.SHA256));
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(expired, chain, SslPolicyErrors.RemoteCertificateChainErrors, true, null));
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(expired, chain, SslPolicyErrors.None, false, actualPin));
        }

        var (future, chainF) = MakeSelfSigned("esxi.local", now.AddDays(2), now.AddDays(30));
        using (future) using (chainF)
        {
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(future, chainF, SslPolicyErrors.RemoteCertificateChainErrors, true, null));
        }

        var (valid, chainV) = MakeSelfSigned("esxi.local", now.AddDays(-1), now.AddDays(365));
        using (valid) using (chainV)
        {
            var actualPin = Convert.ToHexString(valid.GetCertHash(HashAlgorithmName.SHA256));
            var formattedPin = string.Join(":", Enumerable.Range(0, 32).Select(i => actualPin.Substring(i * 2, 2).ToLowerInvariant()));
            Assert.Equal(actualPin, EsxiVimSoapProbeAdapter.NormalizeHexThumbprint(formattedPin));

            // Strict default: self-signed rejected without opt-in
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(valid, chainV, SslPolicyErrors.RemoteCertificateChainErrors, false, null));
            // Explicit opt-in allows only UntrustedRoot / PartialChain
            Assert.True(EsxiVimSoapProbeAdapter.ValidateCertificate(valid, chainV, SslPolicyErrors.RemoteCertificateChainErrors, true, null));
            // Wrong/malformed pin rejected; right pin (even colon-separated lowercase) accepted; name mismatch ALWAYS rejected
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(valid, chainV, SslPolicyErrors.RemoteCertificateChainErrors, true, pin));
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(valid, chainV, SslPolicyErrors.RemoteCertificateChainErrors, true, "NOT-A-PIN"));
            Assert.True(EsxiVimSoapProbeAdapter.ValidateCertificate(valid, chainV, SslPolicyErrors.RemoteCertificateChainErrors, false, formattedPin));
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(valid, chainV,
                SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch, true, formattedPin));
            Assert.False(EsxiVimSoapProbeAdapter.ValidateCertificate(null, null, SslPolicyErrors.RemoteCertificateNotAvailable, true, null));
        }
    }

    [Fact]
    public void Snmp_CounterDelta_Distinguishes32BitWrapFrom64BitReset_AndUsmCandidatesCappedAt8()
    {
        // Normal increase
        Assert.Equal(500UL, SophosService.CounterDelta(1500, 1000));
        // 32-bit rollover: prev = 2^32 - 100, cur = 50 -> 150 bytes
        Assert.Equal(150UL, SophosService.CounterDelta(50, (long)uint.MaxValue - 99, is32Bit: true));
        // Same values on Counter64 = reboot/reset -> 0, NOT 4.29 GB spike
        Assert.Equal(0UL, SophosService.CounterDelta(500, 1_000_000, is32Bit: false));
        // Backward-compatible 2-arg overload retains 32-bit wrap semantics
        Assert.Equal(150UL, SophosService.CounterDelta(50, (long)uint.MaxValue - 99));
        Assert.Equal(0UL, SophosService.CounterDelta(-5, 100));
        Assert.Equal(0UL, SophosService.CounterDelta(100, 0));

        var cands = SophosSnmpV3ProbeAdapter.BuildAuthPrivCandidates("SHA256", "AES128", "PrivPass123!");
        Assert.InRange(cands.Count, 1, 8);
        Assert.Equal(("SHA256", "AES128"), cands[0]);
        Assert.Equal(cands.Count, cands.Distinct().Count());

        var noPriv = SophosSnmpV3ProbeAdapter.BuildAuthPrivCandidates("SHA256", "AES128", "");
        Assert.Single(noPriv);
        Assert.Equal(("SHA256", "NONE"), noPriv[0]);

        // Strong auth/priv pairs build without legacy weak defaults when SHA256+AES128 requested
        var provider = SophosSnmpV3ProbeAdapter.BuildPrivacyProvider("SHA256", "AuthPass123!", "AES128", "PrivPass123!");
        Assert.NotNull(provider);
    }

    // ==================== 5. Datacenter / ESXi Service & RBAC ====================

    [Fact]
    public async Task Datacenter_SaveHostEncryptsWithAad_SyncPopulatesVms_PowerActionsAndCatalogWork()
    {
        var svc = DcSvc();
        var hostId = await svc.SaveHostAsync(new EsxiSaveRequest(new EsxiHost
        {
            HostName = "ESXi-TEST-01", IpAddress = "170.10.1.50", Username = "root", AllowSelfSignedCert = true
        }, "VMwareRoot#2026"));

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var h = await db.EsxiHosts.SingleAsync();
            Assert.NotNull(h.EncryptedPassword);
            Assert.DoesNotContain("VMwareRoot#2026", h.EncryptedPassword);
            Assert.Equal("VMwareRoot#2026", _secrets.Unprotect("EsxiHost", hostId, h.EncryptedPassword!, h.PasswordNonce!, h.PasswordTag!, h.PasswordKeyVersion));
            Assert.ThrowsAny<CryptographicException>(() =>
                _secrets.Unprotect("SophosAuth", hostId, h.EncryptedPassword!, h.PasswordNonce!, h.PasswordTag!, h.PasswordKeyVersion));
        }

        // Empty new password preserves existing ciphertext
        await svc.SaveHostAsync(new EsxiSaveRequest(new EsxiHost
        {
            Id = hostId, HostName = "ESXi-TEST-01-Renamed", IpAddress = "170.10.1.50", Username = "root", AllowSelfSignedCert = true
        }, null));
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var h = await db.EsxiHosts.SingleAsync();
            Assert.Equal("VMwareRoot#2026", _secrets.Unprotect("EsxiHost", hostId, h.EncryptedPassword!, h.PasswordNonce!, h.PasswordTag!, h.PasswordKeyVersion));
        }

        var (ok, msg) = await svc.SyncHostAsync(hostId);
        Assert.True(ok, msg);
        var vms = await svc.ListVmsAsync(hostId);
        Assert.NotEmpty(vms);
        var summary = await svc.GetSummaryAsync();
        Assert.True(summary.ConnectedHosts >= 1);
        Assert.True(summary.TotalStorageTb > 0);

        var targetVm = vms[0];
        await svc.ExecuteVmPowerActionAsync(targetVm.Id, VmPowerAction.PowerOff);
        await svc.ExecuteVmPowerActionAsync(targetVm.Id, VmPowerAction.PowerOn);
        var updated = (await svc.ListVmsAsync(hostId)).Single(v => v.Id == targetVm.Id);
        Assert.Equal("poweredOn", updated.PowerState);

        // Workload CRUD (Website / Service / Lock / Database)
        await svc.SaveWebsiteAsync(new ServerWebsite { SiteTitle = "پرتال آزمون", LanProtocol = "https", LanAddress = "portal.local", ServerName = updated.VmName });
        await svc.SaveServiceAsync(new ServerService { ServiceName = "Bizagi Scheduler", ServerName = updated.VmName, PortNumber = "8080" });
        await svc.SaveLockAsync(new ServerHardwareLock { LockTitle = "SolidNetWorks", SerialOrCode = "SN-SW-01", ServerName = updated.VmName, ExpirationDateUtc = DateTime.UtcNow.AddDays(20) });
        await svc.SaveDatabaseAsync(new ServerHostedDatabase { DatabaseName = "BizagiDB", DbEngine = "SQL Server", ServerName = updated.VmName });

        Assert.Single(await svc.ListWebsitesAsync());
        Assert.Single(await svc.ListServicesAsync());
        Assert.Single(await svc.ListLocksAsync());
        Assert.Single(await svc.ListDatabasesAsync());
        Assert.Single((await svc.GetSummaryAsync()).ExpiringLockWarnings);

        var excel = await svc.ExportCatalogExcelAsync();
        Assert.True(excel.Length > 500);
        Assert.Equal((byte)'P', excel[0]); // ZIP/OOXML magic "PK"
        Assert.Equal((byte)'K', excel[1]);
    }

    [Fact]
    public async Task Datacenter_ViewerRbac_DeniedOnSyncSavePowerAndDelete()
    {
        var admin = DcSvc();
        var hostId = await admin.SaveHostAsync(new EsxiSaveRequest(new EsxiHost
        {
            HostName = "ESXi-RBAC", IpAddress = "170.10.1.60", Username = "root", AllowSelfSignedCert = true
        }, "SecretPass#1"));
        await admin.SyncHostAsync(hostId);
        var vmId = (await admin.ListVmsAsync(hostId))[0].Id;

        var viewer = DcSvc(_viewer);
        _ = await viewer.GetSummaryAsync(); // read allowed
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.SyncHostAsync(hostId));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.ExecuteVmPowerActionAsync(vmId, VmPowerAction.PowerOff));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.DeleteHostAsync(hostId));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.SaveWebsiteAsync(new ServerWebsite { SiteTitle = "X", LanAddress = "x.local", ServerName = "Y" }));
    }

    // ==================== 6. Sophos SNMPv3 Service, Rates & RBAC ====================

    [Fact]
    public async Task Sophos_SaveAndPoll_PersistsSecretsTelemetryIpsecAndArp_AndComputesRates()
    {
        var svc = SophosSvc();
        var fwId = await svc.SaveFirewallAsync(new SophosSaveRequest(new SophosFirewallDevice
        {
            Name = "Sophos100", IpAddress = "170.10.1.100", SnmpUsername = "snmp_monitor"
        }, "AuthSecret#2026", "PrivSecret#2026"));

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var f = await db.SophosFirewallDevices.SingleAsync();
            Assert.Equal("AuthSecret#2026", _secrets.Unprotect("SophosAuth", fwId, f.EncryptedAuthPassword!, f.AuthPasswordNonce!, f.AuthPasswordTag!, f.AuthKeyVersion));
            Assert.Equal("PrivSecret#2026", _secrets.Unprotect("SophosPriv", fwId, f.EncryptedPrivPassword!, f.PrivPasswordNonce!, f.PrivPasswordTag!, f.PrivKeyVersion));
            Assert.ThrowsAny<CryptographicException>(() =>
                _secrets.Unprotect("SophosPriv", fwId, f.EncryptedAuthPassword!, f.AuthPasswordNonce!, f.AuthPasswordTag!, f.AuthKeyVersion));
        }

        // First poll + backdate UpdatedAtUtc so second poll has a valid dtSec window
        var (ok1, msg1) = await svc.PollFirewallAsync(fwId);
        Assert.True(ok1, msg1);
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var ifs = await db.SophosInterfaceSnapshots.ToListAsync();
            Assert.Equal(4, ifs.Count);
            Assert.All(ifs, i => Assert.True(i.Is64BitCounter));
            foreach (var i in ifs) i.UpdatedAtUtc = DateTime.UtcNow.AddSeconds(-60);
            await db.SaveChangesAsync();
        }

        var (ok2, msg2) = await svc.PollFirewallAsync(fwId);
        Assert.True(ok2, msg2);

        var ifaces = await svc.GetInterfacesAsync(fwId);
        var wan = ifaces.Single(i => i.RoleHint == "WAN");
        Assert.True(wan.CurrentRxMbps > 0);
        Assert.True(wan.CurrentTxMbps > 0);
        Assert.True(wan.TotalRxGb > 0);

        var tunnels = await svc.GetIpsecTunnelsAsync(fwId);
        Assert.Contains(tunnels, t => t.TunnelName == "HO-TO-BRANCH-QAZVIN" && t.StatusCode != 1);
        var history = await svc.GetTelemetryHistoryAsync(fwId, 24);
        Assert.True(history.Count >= 2);
        var arps = await svc.GetArpEntriesAsync(fwId);
        Assert.NotEmpty(arps);

        // Edit identity on ARP
        var arp = arps[0];
        arp.MatchedAssetName = "سرور تست";
        arp.OwnerFullName = "کاربر تست";
        arp.DeviceCategory = "Server";
        await svc.SaveArpIdentityAsync(arp);
        Assert.Equal("سرور تست", (await svc.GetArpEntriesAsync(fwId, "سرور تست")).Single().MatchedAssetName);

        // Empty passwords preserve stored secrets on edit
        await svc.SaveFirewallAsync(new SophosSaveRequest(new SophosFirewallDevice
        {
            Id = fwId, Name = "Sophos100", IpAddress = "170.10.1.100", SnmpUsername = "snmp_monitor"
        }));
        await using var verify = await _dbFactory.CreateDbContextAsync();
        var saved = await verify.SophosFirewallDevices.SingleAsync();
        Assert.Equal("AuthSecret#2026", _secrets.Unprotect("SophosAuth", fwId, saved.EncryptedAuthPassword!, saved.AuthPasswordNonce!, saved.AuthPasswordTag!, saved.AuthKeyVersion));
    }

    [Fact]
    public async Task Sophos_ViewerRbac_DeniedOnAllMutations()
    {
        var admin = SophosSvc();
        var fwId = await admin.SaveFirewallAsync(new SophosSaveRequest(new SophosFirewallDevice
        {
            Name = "Sophos30", IpAddress = "170.10.30.1"
        }, "AuthSecret#2026", "PrivSecret#2026"));
        await admin.PollFirewallAsync(fwId);
        var arp = (await admin.GetArpEntriesAsync(fwId))[0];
        var ev = (await admin.GetEventLogsAsync(fwId))[0];

        var viewer = SophosSvc(_viewer);
        _ = await viewer.ListFirewallsAsync(); // read allowed
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.PollFirewallAsync(fwId));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.PollAllAsync());
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.SaveArpIdentityAsync(arp));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.AcknowledgeEventAsync(ev.Id));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.MarkUserOfflineAsync(1));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewer.DeleteFirewallAsync(fwId));
    }

    // ==================== 7. Syslog Ingestion Pipeline ====================

    [Fact]
    public async Task SyslogIngestion_DropsUnknownSender_TracksSessions_DedupsBruteForceAlertAndClosesHistory()
    {
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.SophosFirewallDevices.Add(new SophosFirewallDevice { Name = "Sophos100", IpAddress = "170.10.1.100", IsEnabled = true });
            db.Computers.Add(new Computer { MachineName = "PC-SAL-011", IPv4Address = "170.10.2.15", PersonnelFullName = "علی رضایی", DepartmentName = "فروش" });
            await db.SaveChangesAsync();
        }

        var services = new ServiceCollection();
        services.AddScoped(_ => _dbFactory);
        services.AddSingleton<IPersonnelDirectoryAdapter>(new NullDir());
        await using var sp = services.BuildServiceProvider(validateScopes: true);
        var ingest = new SophosSyslogIngestionService(sp.GetRequiredService<IServiceScopeFactory>(), NullLogger<SophosSyslogIngestionService>.Instance);

        // Unknown sender IP must be dropped
        var fromRogue = await ingest.IngestAsync("10.99.99.99", "log_component=\"Firewall Authentication\" status=\"Successful\" user_name=\"ali.rezaei\" src_ip=\"170.10.2.15\" message=\"logged in\"");
        Assert.False(fromRogue);

        // Valid login from registered firewall IP -> online session matched to computer
        var loginFrame = "log_type=\"Authentication\" log_component=\"Firewall Authentication\" status=\"Successful\" user_name=\"ali.rezaei\" src_ip=\"170.10.2.15\" auth_mechanism=\"AD\" message=\"User ali.rezaei logged in\"";
        Assert.True(await ingest.IngestAsync("170.10.1.100", loginFrame));

        var sophos = SophosSvc();
        var session = Assert.Single(await sophos.GetUserSessionsAsync(1, onlineOnly: true));
        Assert.Equal("ali.rezaei", session.Username);
        Assert.Equal("PC-SAL-011", session.MatchedComputerName);

        // Immediate duplicate LoginSuccess inside 10s dedup window must NOT add another history row
        Assert.True(await ingest.IngestAsync("170.10.1.100", loginFrame));
        Assert.Single(await sophos.GetUserLoginHistoryAsync(session.Id));

        // 5 failed logins for guest.vendor in 24h -> exactly ONE High SophosEventLog
        for (var i = 0; i < 5; i++)
        {
            await ingest.IngestAsync("170.10.1.100",
                $"log_component=\"SSL VPN\" status=\"Failed\" user_name=\"guest.vendor\" src_ip=\"185.20.1.{i + 1}\" message=\"authentication failed wrong password attempt {i}\"");
        }
        var alerts = (await sophos.GetEventLogsAsync(1)).Where(e => e.Category == "Auth").ToList();
        Assert.Single(alerts);
        Assert.Equal("High", alerts[0].Severity);
        Assert.False(alerts[0].IsAcknowledged);

        // 6th failure within window must not duplicate alert
        await ingest.IngestAsync("170.10.1.100",
            "log_component=\"SSL VPN\" status=\"Failed\" user_name=\"guest.vendor\" src_ip=\"185.20.1.9\" message=\"authentication failed again\"");
        Assert.Single(await sophos.GetEventLogsAsync(1), e => e.Category == "Auth");

        // Mark user offline closes session & open login history
        await sophos.MarkUserOfflineAsync(session.Id);
        Assert.Empty(await sophos.GetUserSessionsAsync(1, onlineOnly: true));
        var hist = await sophos.GetUserLoginHistoryAsync(session.Id);
        Assert.All(hist, h => Assert.NotNull(h.LogoutAtUtc));
    }

    // ==================== 8. Diff-Aware Agent Ingestion, Exemptions & Security Center ====================

    [Fact]
    public async Task AgentIngest_DiffReconciliation_PreservesIdsAcksAndDeepFindings_ResolvesAndExempts()
    {
        var policySvc = new SecurityPolicyService(_dbFactory, _admin, new SecurityEvaluationEngine(_dbFactory), new SimulatedDeepSecurityProbeAdapter());
        var polId = await policySvc.SavePolicyAsync(new SecurityBlacklistPolicy
        {
            RuleName = "ممنوعیت AnyDesk", RuleType = "Software", MatchKeywords = "AnyDesk",
            Severity = "High", ScorePenalty = 15, IsEnabled = true
        });

        var pcSvc = new ComputerService(_dbFactory, _admin, new NullDir());
        var report = new AgentInventoryReportDto
        {
            MachineName = "PC-DLP-01", IPv4Address = "170.10.5.10",             CpuName = "Intel(R) Core(TM) i5-12400", TotalRamGB = 16,
            Softwares = [new SoftwareDto("AnyDesk", "8.0", "AnyDesk Software GmbH", null)],
            Security = HealthyDto()
        };

        var (pcId, created) = await pcSvc.IngestAgentReportAsync(report);
        Assert.True(created);

        // Simulate an existing deep-audit finding that routine heartbeats must NEVER wipe
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.SecurityPolicyViolations.Add(new SecurityPolicyViolation
            {
                ComputerId = pcId, MachineName = "PC-DLP-01", CheckCategory = "SuspiciousTask",
                Title = "تسک مشکوک از ممیزی زنده", Severity = "High", ScorePenalty = 15
            });
            await db.SaveChangesAsync();
        }

        // Heartbeat 2: same software -> violation Id & DetectedAtUtc & ack must survive
        await pcSvc.IngestAgentReportAsync(report);
        var center = new SecurityCenterService(_dbFactory, _admin, new SecurityEvaluationEngine(_dbFactory));
        var detail1 = await center.GetClientDetailAsync(pcId);
        Assert.NotNull(detail1);
        var swVuln = detail1!.Vulnerabilities.Single(v => v.Category == "Policy:CustomSoftware");
        await center.AcknowledgeVulnerabilityAsync(swVuln.Id, true);

        await pcSvc.IngestAgentReportAsync(report);
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var custom = await db.SecurityPolicyViolations.Where(v => v.ComputerId == pcId && v.CheckCategory == "CustomSoftware").ToListAsync();
            Assert.Single(custom);
            Assert.False(custom[0].IsResolved);
            Assert.Contains(await db.SecurityPolicyViolations.Where(v => v.ComputerId == pcId).ToListAsync(), v => v.CheckCategory == "SuspiciousTask" && !v.IsResolved);
            var v = await db.SecurityVulnerabilities.SingleAsync(v => v.Id == swVuln.Id);
            Assert.True(v.IsAcknowledged);
        }

        // Heartbeat 3: AnyDesk removed -> custom violation auto-resolves, deep finding stays
        report.Softwares = [];
        await pcSvc.IngestAgentReportAsync(report);
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            Assert.True((await db.SecurityPolicyViolations.SingleAsync(v => v.ComputerId == pcId && v.CheckCategory == "CustomSoftware")).IsResolved);
            Assert.False((await db.SecurityPolicyViolations.SingleAsync(v => v.ComputerId == pcId && v.CheckCategory == "SuspiciousTask")).IsResolved);
        }

        // Exempt machine -> re-introducing AnyDesk must NOT create an active violation
        await policySvc.ExemptMachineFromPolicyAsync(polId, pcId);
        report.Softwares = [new SoftwareDto("AnyDesk", "8.0", "AnyDesk Software GmbH", null)];
        await pcSvc.IngestAgentReportAsync(report);
        var active = await policySvc.ListViolationsAsync(activeOnly: true);
        Assert.DoesNotContain(active, v => v.CheckCategory == "CustomSoftware");
        Assert.Contains(active, v => v.CheckCategory == "SuspiciousTask");
    }

    [Fact]
    public async Task SecurityCenter_DbPersistedIgnore_ReactivatesOnNewRiskOrScoreDrop_AndAudits()
    {
        var pcSvc = new ComputerService(_dbFactory, _admin, new NullDir());
        var report = new AgentInventoryReportDto
        {
            MachineName = "PC-IGN-01", IPv4Address = "170.10.5.20",
            Security = HealthyDto() with { FirewallEnabled = false } // score 80
        };
        var (pcId, _) = await pcSvc.IngestAgentReportAsync(report);

        var center = new SecurityCenterService(_dbFactory, _admin, new SecurityEvaluationEngine(_dbFactory));
        await center.IgnoreComputerAsync(pcId);

        var d1 = await center.GetClientDetailAsync(pcId);
        Assert.True(d1!.IsIgnored);
        Assert.Equal(0, d1.UnacknowledgedCount);
        Assert.Equal(1, (await center.GetSummaryAsync()).IgnoredCount);

        // Heartbeat with SAME risk stays ignored (IDs & acks preserved)
        await pcSvc.IngestAgentReportAsync(report);
        Assert.True((await center.GetClientDetailAsync(pcId))!.IsIgnored);

        // Heartbeat with NEW risk (Dropbox) -> score drops 80->60 AND new unacked finding appears -> re-activates
        report.Security = HealthyDto() with { FirewallEnabled = false, ActiveCloudStorages = "Dropbox" };
        await pcSvc.IngestAgentReportAsync(report);
        var d2 = await center.GetClientDetailAsync(pcId);
        Assert.False(d2!.IsIgnored);
        Assert.True(d2.UnacknowledgedCount >= 1);
        Assert.Equal(60, d2.Score);

        // Unignore resets state; viewer cannot mutate
        await center.UnignoreComputerAsync(pcId);
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var sec = await db.ComputerSecurityStatuses.SingleAsync(s => s.ComputerId == pcId);
            Assert.Null(sec.IgnoredAtScore);
            Assert.True(await db.ComputerAuditEntries.AnyAsync(a => a.ComputerId == pcId && a.Category == "SecurityCenter"));
        }

        var viewerCenter = new SecurityCenterService(_dbFactory, _viewer, new SecurityEvaluationEngine(_dbFactory));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerCenter.IgnoreComputerAsync(pcId));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerCenter.UnignoreComputerAsync(pcId));
    }

    // ==================== 9. Live Deep Audit & Anti-Injection ====================

    [Fact]
    public async Task LiveDeepAudit_RecordsFindings_AndNeverInvokesProbeForPoisonedTarget()
    {
        var riskyProbe = new RecordingDeepProbe(new DeepSecurityProbeOutput(
            true, "Test-WinRM", null,
            ["CORP\\rogue.admin"], true, "10.0.0.1:8080", ["TAP-Windows V9"],
            true, true, DateTime.UtcNow.AddDays(-120),
            ["\\Updater\\evil.ps1"], ["Process: psiphon"]));
        var svc = new SecurityPolicyService(_dbFactory, _admin, new SecurityEvaluationEngine(_dbFactory), riskyProbe);

        int riskyId, poisonedId;
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var risky = new Computer { MachineName = "PC-ENG-007", IPv4Address = "170.10.8.7", Security = HealthySec() };
            var poisoned = new Computer { MachineName = "bad;hostname", IPv4Address = "170.10.8.8;calc.exe & whoami", Security = HealthySec(0) };
            db.Computers.AddRange(risky, poisoned);
            await db.SaveChangesAsync();
            riskyId = risky.Id;
            poisonedId = poisoned.Id;
        }

        var okReport = await svc.RunLiveDeepAuditAsync(riskyId);
        Assert.True(okReport.RemoteQuerySucceeded);
        Assert.True(okReport.TotalViolationsRecorded >= 5);
        await using (var vulns = await _dbFactory.CreateDbContextAsync())
        {
            var sec = await vulns.ComputerSecurityStatuses.SingleAsync(s => s.ComputerId == riskyId);
            Assert.True(sec.Score < 60);
            Assert.Equal("Critical", sec.RiskLevel);
        }

        var badReport = await svc.RunLiveDeepAuditAsync(poisonedId);
        Assert.False(badReport.RemoteQuerySucceeded);
        Assert.Equal(1, riskyProbe.CallCount); // probe was NEVER called for poisoned target

        // Static WinRM script reads target/keywords strictly from env vars (zero PowerShell interpolation)
        Assert.False(NetworkValidators.IsValidHostOrIp("170.10.8.8;calc.exe"));
        Assert.False(NetworkValidators.IsValidHostname("$(Invoke-Expression calc)"));
    }

    // ==================== 10. Hardware Health Service & Bottleneck Reopen ====================

    [Fact]
    public async Task HardwareHealth_RanksDisks_TracksSnapshots_ResolvesAndReopensPersistingBottlenecks()
    {
        var pcSvc = new ComputerService(_dbFactory, _admin, new NullDir());
        var report = new AgentInventoryReportDto
        {
            MachineName = "PC-QC-004", IPv4Address = "170.10.9.4", OperatingSystem = "Windows 10 Pro",
            CpuName = "Intel(R) Core(TM) i5-10400", TotalRamGB = 8,
            Disks = [new DiskDto("NVMe Samsung 970", "NVMe", 500, "SN-1", 7, 63, "OK", 40, true)],
            Security = HealthyDto(),
            Diagnostics = new DiagnosticsPayloadDto
            {
                SystemDriveFreeGb = 120,
                Disks = [new DiskDiagnosticDto("\\\\.\\PHYSICALDRIVE0", "NVMe Samsung 970", "NVMe", "NVMe Samsung 970", 500, 1, false, 93, 7, 63, 0, 0, true)]
            }
        };
        var (pcId, _) = await pcSvc.IngestAgentReportAsync(report);

        var hw = new HardwareHealthService(_dbFactory, _admin);
        var disks = await hw.ListDiskHealthAsync("ssd");
        var row = Assert.Single(disks);
        Assert.Equal(7, row.HealthPercent);
        Assert.Equal(63, row.TemperatureC);
        Assert.Equal("NVMe", row.MediaType);

        var snaps = await hw.GetDiskSnapshotsAsync(pcId);
        Assert.NotEmpty(snaps);
        Assert.Equal(93, snaps[0].WearPercent);

        var kpis = await hw.GetDiskKpisAsync();
        Assert.Equal(1, kpis.WornSsds);
        Assert.Equal(1, kpis.OverheatingDisks);

        var active = await hw.ListBottlenecksAsync();
        Assert.NotEmpty(active);
        var target = active.First(b => b.BottleneckType == "ThermalBottleneck");
        await hw.ResolveBottleneckAsync(target.Id, true);
        Assert.DoesNotContain(await hw.ListBottlenecksAsync(false), b => b.Id == target.Id);

        // Persisting condition in next report re-opens the resolved bottleneck automatically
        await pcSvc.IngestAgentReportAsync(report);
        var reopened = await hw.ListBottlenecksAsync(false);
        Assert.Contains(reopened, b => b.BottleneckType == "ThermalBottleneck");

        var viewerHw = new HardwareHealthService(_dbFactory, _viewer);
        _ = await viewerHw.GetFleetMetricsAsync();
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerHw.ResolveBottleneckAsync(target.Id, false));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerHw.RefreshDiagnosticsAsync());
    }

    // ==================== 11. OperationalAccessGuard & Demo Seed ====================

    [Fact]
    public async Task OperationalAccessGuard_AcceptsEitherPermission_RejectsViewOnly()
    {
        var noc = new FakeUserContext("noc", "اپراتور NOC", false, AppPermissions.ViewDatacenter, AppPermissions.ViewSophos);
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => OperationalAccessGuard.EnsureDatacenterManageAsync(noc, "تست", default));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => OperationalAccessGuard.EnsureClientSecurityManageAsync(_viewer, "تست", default));

        var secAdmin = new FakeUserContext("sec", "مدیر امنیت", false, AppPermissions.ManageComputers);
        await OperationalAccessGuard.EnsureClientSecurityManageAsync(secAdmin, "تست", default);
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => OperationalAccessGuard.EnsureDatacenterManageAsync(secAdmin, "تست", default));
    }

    [Fact]
    public async Task DemoInitializer_Phase2BSeed_PopulatesEsxiSophosPoliciesAndRiskScenarios_Idempotently()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"sn-p2b-test-{Guid.NewGuid():N}.db");
        try
        {
            var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["App:Mode"] = "Demo",
                ["ConnectionStrings:SqliteConnection"] = $"Data Source={dbPath}"
            }).Build();

            var services = new ServiceCollection();
            services.AddSingleton<IConfiguration>(cfg);
            services.AddSingleton<IHostEnvironment>(new G2Env(Path.GetTempPath()));
            services.AddLogging();
            services.AddShenasnameInfrastructure(cfg);
            services.AddScoped<ICurrentUserContext>(_ => _admin);

            await using (var sp = services.BuildServiceProvider(validateScopes: false))
            await using (var scope = sp.CreateAsyncScope())
            {
                await DbInitializer.InitializeAsync(scope.ServiceProvider, cfg, NullLogger.Instance);
                await DbInitializer.InitializeAsync(scope.ServiceProvider, cfg, NullLogger.Instance);

                var dc = scope.ServiceProvider.GetRequiredService<IDatacenterService>();
                Assert.Equal(2, (await dc.ListHostsAsync()).Count);
                Assert.Equal(3, (await dc.ListWebsitesAsync()).Count);
                Assert.Equal(3, (await dc.ListLocksAsync()).Count);

                var sophos = scope.ServiceProvider.GetRequiredService<ISophosService>();
                var fws = await sophos.ListFirewallsAsync();
                Assert.Equal(2, fws.Count);
                Assert.All(fws, f => Assert.Equal(4422, f.WebPort));
                var hq = fws.Single(f => f.Name == "Sophos100");
                Assert.Contains(await sophos.GetIpsecTunnelsAsync(hq.Id), t => t.TunnelName == "HO-TO-BRANCH-QAZVIN" && t.StatusCode != 1);
                Assert.Contains(await sophos.GetArpEntriesAsync(hq.Id), a => !a.IsAuthorized);
                Assert.Contains(await sophos.GetEventLogsAsync(hq.Id), e => e.Category == "Auth");

                var pols = scope.ServiceProvider.GetRequiredService<ISecurityPolicyService>();
                Assert.Equal(5, (await pols.ListPoliciesAsync()).Count);

                var center = scope.ServiceProvider.GetRequiredService<ISecurityCenterService>();
                var prd = await center.ListClientsAsync("All", "PC-PRD-021");
                Assert.Single(prd);
                Assert.True(prd[0].SuspiciousUploadDetected);
                Assert.Equal("Critical", prd[0].RiskLevel);

                var hw = scope.ServiceProvider.GetRequiredService<IHardwareHealthService>();
                Assert.True((await hw.GetDiskKpisAsync()).FailingDisks >= 1);
                Assert.True((await hw.GetDiskKpisAsync()).WornSsds >= 1);
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(dbPath)) File.Delete(dbPath);
        }
    }
}
