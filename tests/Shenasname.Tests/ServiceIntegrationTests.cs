using System.Security.Claims;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Shenasname.Core.Abstractions;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Auth;
using Shenasname.Infrastructure.Integrations;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Infrastructure.Security;
using Shenasname.Infrastructure.Services;
using static Shenasname.Core.DTOs.AgentInventoryReportDto;

namespace Shenasname.Tests;

public sealed class FakeUserContext : ICurrentUserContext
{
    private readonly ClaimsPrincipal _principal;

    public FakeUserContext(string username, string displayName, bool superAdmin = false, params string[] permissions)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, displayName),
            new(ClaimTypes.NameIdentifier, "1"),
            new(AppClaimTypes.UserId, "1"),
            new("shenasname:username", username)
        };
        if (superAdmin) claims.Add(new Claim(ClaimTypes.Role, "SuperAdmin"));
        claims.AddRange(permissions.Select(p => new Claim(AppClaimTypes.Permission, p)));
        _principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test"));
    }

    public string? IpAddress => "10.0.0.99";
    public Task<ClaimsPrincipal> GetUserAsync(CancellationToken ct = default) => Task.FromResult(_principal);
    public Task<string> GetUsernameAsync(CancellationToken ct = default) => Task.FromResult(_principal.Identity!.Name!);
    public Task<bool> IsAuthenticatedAsync(CancellationToken ct = default) => Task.FromResult(true);
    public Task<bool> IsSuperAdminAsync(CancellationToken ct = default) => Task.FromResult(_principal.IsInRole("SuperAdmin"));
    public Task<bool> HasPermissionAsync(string permissionKey, CancellationToken ct = default) =>
        Task.FromResult(_principal.IsInRole("SuperAdmin") || _principal.HasClaim(AppClaimTypes.Permission, permissionKey));
    public async Task EnsurePermissionAsync(string permissionKey, CancellationToken ct = default)
    {
        if (!await HasPermissionAsync(permissionKey, ct)) throw new ForbiddenAccessException();
    }
}

public sealed class ServiceIntegrationTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly IDbContextFactory<ShenasnameDbContext> _dbFactory;
    private readonly FakeUserContext _admin = new("admin", "مدیر تست", superAdmin: true);
    private readonly FakeUserContext _viewer = new("viewer", "کاربر مشاهده", false, AppPermissions.ViewComputers, AppPermissions.ViewDashboard);
    private readonly ICurrentUserContext _mutableUser;

    public ServiceIntegrationTests()
    {
        _connection = new SqliteConnection("DataSource=:memory:");
        _connection.Open();
        _mutableUser = _admin;
        var options = new DbContextOptionsBuilder<ShenasnameDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new DatabaseAuditInterceptor(_admin))
            .Options;
        using var db = new ShenasnameDbContext(options);
        db.Database.EnsureCreated();
        _dbFactory = new TestDbFactory(options);
    }

    private sealed class TestDbFactory(DbContextOptions<ShenasnameDbContext> options) : IDbContextFactory<ShenasnameDbContext>
    {
        public ShenasnameDbContext CreateDbContext() => new(options);
        public Task<ShenasnameDbContext> CreateDbContextAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new ShenasnameDbContext(options));
    }

    public void Dispose() => _connection.Dispose();

    private static IPersonnelDirectoryAdapter NullDirectory() => new NullDir();
    private sealed class NullDir : IPersonnelDirectoryAdapter
    {
        public Task<(string?, string?, string?)> ResolveUserAsync(string? u, CancellationToken ct = default) =>
            Task.FromResult<(string?, string?, string?)>((null, null, null));
    }

    private ComputerService NewComputerService(ICurrentUserContext? user = null) =>
        new(_dbFactory, user ?? _admin, NullDirectory());

    [Fact]
    public async Task RemoteControl_EnforcesServerSidePermission_AndBlocksInvalidTargets()
    {
        var executor = new SimulatedRemoteExecutor();
        var viewerRemote = new RemoteControlService(_dbFactory, _viewer, executor);
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerRemote.ExecuteAsync(1, "restart"));

        var adminRemote = new RemoteControlService(_dbFactory, _admin, executor);
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.Computers.AddRange(
                new Computer { MachineName = "PC-GOOD", IPv4Address = "170.10.0.50", LastSeenAtUtc = DateTime.UtcNow },
                new Computer { MachineName = "PC-POISONED", IPv4Address = "170.10.0.51;calc", LastSeenAtUtc = DateTime.UtcNow });
            await db.SaveChangesAsync();
        }

        var badAction = await adminRemote.ExecuteAsync(1, "format_c");
        Assert.False(badAction.Success);

        var poisoned = await adminRemote.ExecuteAsync(2, "restart");
        Assert.False(poisoned.Success);

        var ok = await adminRemote.ExecuteAsync(1, "restart");
        Assert.True(ok.Success);

        await using var verify = await _dbFactory.CreateDbContextAsync();
        var audit = await verify.ComputerAuditEntries.SingleAsync(e => e.ComputerId == 1 && e.Category == "RemoteAction");
        Assert.Equal("مدیر تست", audit.PerformedBy);
        Assert.Equal("Success", audit.NewValue);
    }

    [Fact]
    public async Task ComputerIngestion_DiffSync_PreservesUnchangedComponentIds_AndDetectsRemoval()
    {
        var svc = NewComputerService();
        var report = new AgentInventoryReportDto
        {
            MachineName = "PC-DIFF-01",
            IPv4Address = "170.10.0.77",
            CpuName = "Intel Core i5-12400",
            TotalRamGB = 16,
            Rams = [new RamDto("DIMM 0", 8, 3200, "Samsung", "M378A1", "SN-RAM-001"), new RamDto("DIMM 1", 8, 3200, "Samsung", "M378A1", "SN-RAM-002")],
            NetworkAdapters = [new NicDto("Intel I219", "AA:BB:CC:DD:EE:01", "170.10.0.77", 1000, "Up", false, true)],
            Softwares = [new SoftwareDto("7-Zip", "24.08", "Igor Pavlov", null), new SoftwareDto("7-Zip", "24.08", "Igor Pavlov", null)],
            Security = new SecurityDto(true, "Defender", true, true, true, false, true, false, false, false, null)
        };

        var (id1, created1) = await svc.IngestAgentReportAsync(report);
        Assert.True(created1);

        long ramIdBefore;
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            Assert.Equal(1, await db.InstalledSoftwares.CountAsync(s => s.ComputerId == id1)); // deduplicated
            ramIdBefore = (await db.Rams.SingleAsync(r => r.ComputerId == id1 && r.SerialNumber == "SN-RAM-001")).Id;
        }

        // Re-send exact same report: must NOT delete/re-insert unchanged RAM rows
        var (id2, created2) = await svc.IngestAgentReportAsync(report);
        Assert.False(created2);
        Assert.Equal(id1, id2);
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var ramAfter = await db.Rams.SingleAsync(r => r.ComputerId == id1 && r.SerialNumber == "SN-RAM-001");
            Assert.Equal(ramIdBefore, ramAfter.Id);
            Assert.Equal(2, await db.Rams.CountAsync(r => r.ComputerId == id1));
            Assert.Equal(1, await db.InstalledSoftwares.CountAsync(s => s.ComputerId == id1));
        }

        // Now DIMM 1 removed
        report.Rams.RemoveAt(1);
        await svc.IngestAgentReportAsync(report);
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            Assert.Equal(1, await db.Rams.CountAsync(r => r.ComputerId == id1));
            var alert = await db.HardwareAlerts.SingleAsync(a => a.SourceComputerId == id1);
            Assert.Equal("RAM", alert.ComponentType);
            Assert.Equal("Pending", alert.Status);
        }
    }

    [Fact]
    public async Task ComputerIngestion_RejectsInvalidIp_And_ServiceBlocksViewerSearch()
    {
        var svc = NewComputerService();
        var bad = new AgentInventoryReportDto { MachineName = "PC-BAD", IPv4Address = "170.10.0.5;whoami" };
        await Assert.ThrowsAsync<ArgumentException>(() => svc.IngestAgentReportAsync(bad));

        var viewerSvc = NewComputerService(_viewer);
        _ = await viewerSvc.SearchAsync(new ComputerFilter()); // allowed
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerSvc.AssignOwnerAsync(1, "123", "X", "IT"));
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => viewerSvc.DeleteAsync(1));
    }

    [Fact]
    public void RdpBuilder_StripsCrLfInjectionFromUsername_AndRejectsInvalidHost()
    {
        var svc = NewComputerService();
        var rdp = Encoding.UTF8.GetString(svc.BuildRdpFile("170.10.0.21", "OGHAB\\user\r\nredirectdrives:i:1"));
        Assert.DoesNotContain("redirectdrives:i:1", rdp);
        Assert.Contains("full address:s:170.10.0.21:3389", rdp);
        Assert.Contains("prompt for credentials:i:1", rdp);
        Assert.Throws<ArgumentException>(() => svc.BuildRdpFile("170.10.0.21\r\nport:i:22", null));
    }

    [Fact]
    public void QrGenerator_ProducesLocalSvg_WithoutExternalCalls()
    {
        var svg = NewComputerService().BuildQrSvg("SHENASNAME|PC-01|170.10.0.21");
        Assert.Contains("<svg", svg);
        Assert.DoesNotContain("https://", svg);
        Assert.DoesNotContain("<image", svg); // no external image fetches inside QR SVG
    }

    [Fact]
    public async Task UserAdmin_PreventsDemotingOrDisablingLastSuperAdmin()
    {
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.AppUsers.Add(new AppUser { Username = "onlyadmin", DisplayName = "تنها مدیر", IsSuperAdmin = true, IsActive = true, Source = "Local" });
            await db.SaveChangesAsync();
        }
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var svc = new UserAdminService(_dbFactory, _admin, cache);

        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.UpdateAccessAsync(1, false, true, [AppPermissions.ViewComputers]));
        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.UpdateAccessAsync(1, true, false, []));
    }

    [Fact]
    public async Task AuditInterceptor_RedactsSecrets_AndRecordsRealActorAndRealAddedId()
    {
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var u = new AppUser { Username = "jdoe", DisplayName = "John", PasswordHash = "pbkdf2-sha256$SUPER_SECRET_HASH", Source = "Local" };
            db.AppUsers.Add(u);
            await db.SaveChangesAsync();
            Assert.True(u.Id > 0);

            u.Department = "IT";
            u.PasswordHash = "pbkdf2-sha256$NEW_SUPER_SECRET_HASH";
            await db.SaveChangesAsync();
        }

        await using var verify = await _dbFactory.CreateDbContextAsync();
        var addedLog = await verify.EntityAuditLogs.FirstAsync(l => l.TableName == "AppUsers" && l.Action == "Added");
        Assert.Equal("1", addedLog.RecordId); // real DB identity, not negative temp key
        Assert.Equal("مدیر تست", addedLog.Username);
        Assert.DoesNotContain("SUPER_SECRET_HASH", addedLog.NewValuesJson);
        Assert.Contains("***REDACTED***", addedLog.NewValuesJson);

        var modLog = await verify.EntityAuditLogs.FirstAsync(l => l.TableName == "AppUsers" && l.Action == "Modified");
        Assert.DoesNotContain("NEW_SUPER_SECRET_HASH", modLog.NewValuesJson);
        Assert.Contains("IT", modLog.NewValuesJson);
    }

    [Fact]
    public async Task AuditPurge_EnforcesMinimum30DayRetention_AndWritesNonDeletablePurgeRecord()
    {
        var svc = new AuditLogService(_dbFactory, _admin);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.PurgeOlderThanAsync(7));

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            db.EntityAuditLogs.Add(new EntityAuditLog { TableName = "Computers", RecordId = "1", Action = "Modified", Username = "old", TimestampUtc = DateTime.UtcNow.AddDays(-120) });
            await db.SaveChangesAsync();
        }

        var deleted = await svc.PurgeOlderThanAsync(90);
        Assert.Equal(1, deleted);

        await using var verify = await _dbFactory.CreateDbContextAsync();
        var purgeLog = await verify.EntityAuditLogs.SingleAsync(l => l.Action == "Purged");
        Assert.Equal("مدیر تست", purgeLog.Username);
        Assert.Contains("DeletedRows", purgeLog.NewValuesJson);
    }

    private sealed class DummyHttpFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    [Fact]
    public async Task Copilot_EnforcesPermissions_And_NeverEmitsRawDbHtmlIntoSafeHtml()
    {
        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            var pc = new Computer
            {
                MachineName = "PC-XSS-01",
                IPv4Address = "170.10.0.99",
                CpuName = "<script>alert('pwned')</script>",
                CurrentUser = "<img src=x onerror=alert(1)>",
                LastSeenAtUtc = DateTime.UtcNow.AddMinutes(-2),
                Security = new ComputerSecurityStatus { Score = 40, AntivirusEnabled = false, FirewallEnabled = false }
            };
            db.Computers.Add(pc);
            await db.SaveChangesAsync();
        }

        var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["App:Mode"] = "Demo" }).Build();
        var noCopilot = new FakeUserContext("nocop", "بدون مجوز", false, AppPermissions.ViewComputers);
        var deniedCopilot = new CopilotService(_dbFactory, noCopilot, new DummyHttpFactory(), cfg, NullLogger<CopilotService>.Instance);
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => deniedCopilot.AskAsync("تعداد سیستم‌ها"));

        var copilotUser = new FakeUserContext("ai", "کاربر AI", false, AppPermissions.ViewComputers, AppPermissions.UseCopilot);
        var copilot = new CopilotService(_dbFactory, copilotUser, new DummyHttpFactory(), cfg, NullLogger<CopilotService>.Instance);

        // Asking about Vault without ViewVault must be blocked server-side.
        await Assert.ThrowsAsync<ForbiddenAccessException>(() => copilot.AskAsync("رمزهای عبور کهنه خزانه چند تاست؟"));

        var searchAnswer = await copilot.AskAsync("مشخصات 170.10.0.99");
        Assert.NotNull(searchAnswer.Rows);
        Assert.DoesNotContain("<script>", searchAnswer.SafeHtmlAnswer, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onerror", searchAnswer.SafeHtmlAnswer, StringComparison.OrdinalIgnoreCase);
    }
}
