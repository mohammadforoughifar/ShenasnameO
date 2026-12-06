using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.Entities;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

public sealed record SophosSyslogStatusDto(
    bool IsListening,
    int UdpPort,
    string? StartupError,
    long TotalPacketsReceived,
    long AuthEventsProcessed,
    long IgnoredPackets,
    DateTime? LastPacketAtUtc,
    string? LastSourceIp,
    string? LastSummary);

public interface ISophosSyslogIngestionService
{
    Task<bool> IngestAsync(string sourceIp, string rawText, CancellationToken ct = default);
    SophosSyslogStatusDto GetStatus();
    void SetListenerState(bool listening, int port, string? error);
}

/// <summary>
/// Singleton ingestion pipeline for Sophos authentication Syslog frames.
/// Spoofing defense: datagrams are only accepted if the transport source IP belongs to a registered enabled
/// firewall management IP or a learned interface IP of that firewall. Cache refreshes every 30 seconds.
/// </summary>
public sealed class SophosSyslogIngestionService(
    IServiceScopeFactory scopeFactory,
    ILogger<SophosSyslogIngestionService> logger) : ISophosSyslogIngestionService
{
    private volatile IReadOnlyDictionary<string, (int Id, string Name)> _allowedByIp =
        new Dictionary<string, (int, string)>(StringComparer.OrdinalIgnoreCase);
    private DateTime _cacheExpiresUtc = DateTime.MinValue;
    private readonly SemaphoreSlim _cacheLock = new(1, 1);

    private long _totalPackets, _authEvents, _ignoredPackets;
    private DateTime? _lastPacketUtc;
    private string? _lastSourceIp, _lastSummary;
    private volatile bool _isListening;
    private volatile int _port;
    private volatile string? _startupError;

    public void SetListenerState(bool listening, int port, string? error)
    {
        _isListening = listening;
        _port = port;
        _startupError = error;
    }

    public SophosSyslogStatusDto GetStatus() => new(
        _isListening, _port, _startupError,
        Interlocked.Read(ref _totalPackets), Interlocked.Read(ref _authEvents), Interlocked.Read(ref _ignoredPackets),
        _lastPacketUtc, _lastSourceIp, _lastSummary);

    public async Task<bool> IngestAsync(string sourceIp, string rawText, CancellationToken ct = default)
    {
        Interlocked.Increment(ref _totalPackets);
        var now = DateTime.UtcNow;
        _lastPacketUtc = now;
        _lastSourceIp = sourceIp;

        if (string.IsNullOrWhiteSpace(sourceIp) || rawText.Length > SophosSyslogParser.MaxFrameLength * 2)
        {
            Interlocked.Increment(ref _ignoredPackets);
            return false;
        }

        await EnsureFirewallCacheAsync(now, ct);
        if (!_allowedByIp.TryGetValue(sourceIp.Trim(), out var fw))
        {
            Interlocked.Increment(ref _ignoredPackets);
            return false; // Unregistered source IP -> drop silently
        }

        var parsed = SophosSyslogParser.TryParseAuthEvent(rawText);
        if (parsed is null)
        {
            Interlocked.Increment(ref _ignoredPackets);
            return false;
        }

        try
        {
            using var scope = scopeFactory.CreateScope();
            var dbFactory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<ShenasnameDbContext>>();
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            var directory = scope.ServiceProvider.GetRequiredService<IPersonnelDirectoryAdapter>();
            var identity = await ResolveIdentityAsync(db, directory, fw.Id, parsed.Username, parsed.SourceIp, parsed.MacAddress, ct);

            var session = await db.SophosUserSessions.FirstOrDefaultAsync(
                s => s.FirewallId == fw.Id && s.Username == parsed.Username, ct);
            if (session is null)
            {
                session = new SophosUserSession
                {
                    FirewallId = fw.Id, FirewallName = Cut(fw.Name, 100),
                    Username = Cut(parsed.Username, 150), LastActivityAtUtc = now
                };
                db.SophosUserSessions.Add(session);
            }

            session.FirewallName = Cut(fw.Name, 100);
            session.LastActivityAtUtc = now;
            if (!string.IsNullOrWhiteSpace(parsed.SourceIp)) session.CurrentIpAddress = parsed.SourceIp;
            if (!string.IsNullOrWhiteSpace(identity.Mac)) session.CurrentMacAddress = identity.Mac;
            if (identity.ComputerId.HasValue) session.MatchedComputerId = identity.ComputerId;
            if (!string.IsNullOrWhiteSpace(identity.ComputerName)) session.MatchedComputerName = identity.ComputerName;
            if (!string.IsNullOrWhiteSpace(identity.Owner)) session.OwnerFullName = identity.Owner;
            if (!string.IsNullOrWhiteSpace(identity.Department)) session.DepartmentName = identity.Department;
            session.AuthType = Cut(parsed.AuthType, 100);
            if (!string.IsNullOrWhiteSpace(parsed.AuthMechanism)) session.AuthMechanism = Cut(parsed.AuthMechanism, 100);
            session.LastRawMessage = parsed.Message;

            switch (parsed.EventKind)
            {
                case "LoginSuccess":
                {
                    session.IsOnline = true;
                    session.LastLoginAtUtc = now;

                    var recentOpen = await db.SophosUserLoginHistories
                        .Where(h => h.FirewallId == fw.Id && h.Username == parsed.Username && h.EventStatus == "Online" && h.LogoutAtUtc == null)
                        .OrderByDescending(h => h.LoginAtUtc).FirstOrDefaultAsync(ct);

                    if (recentOpen is not null && (now - recentOpen.LoginAtUtc).TotalSeconds <= 10)
                    {
                        if (!string.IsNullOrWhiteSpace(parsed.SourceIp)) recentOpen.IpAddress = parsed.SourceIp;
                        if (identity.ComputerId.HasValue) recentOpen.MatchedComputerId = identity.ComputerId;
                    }
                    else
                    {
                        var stillOpen = await db.SophosUserLoginHistories
                            .Where(h => h.FirewallId == fw.Id && h.Username == parsed.Username && h.EventStatus == "Online" && h.LogoutAtUtc == null)
                            .ToListAsync(ct);
                        foreach (var h in stillOpen)
                        {
                            h.EventStatus = "LoggedOut";
                            h.LogoutAtUtc = now;
                            h.DurationMinutes = Math.Max(1, (int)Math.Round((now - h.LoginAtUtc).TotalMinutes));
                        }

                        db.SophosUserLoginHistories.Add(new SophosUserLoginHistory
                        {
                            FirewallId = fw.Id, FirewallName = Cut(fw.Name, 100), Username = Cut(parsed.Username, 150),
                            EventStatus = "Online",
                            IpAddress = parsed.SourceIp ?? session.CurrentIpAddress,
                            MacAddress = identity.Mac ?? session.CurrentMacAddress,
                            MatchedComputerId = identity.ComputerId ?? session.MatchedComputerId,
                            MatchedComputerName = identity.ComputerName ?? session.MatchedComputerName,
                            OwnerFullName = identity.Owner ?? session.OwnerFullName,
                            DepartmentName = identity.Department ?? session.DepartmentName,
                            AuthType = Cut(parsed.AuthType, 100),
                            LoginAtUtc = now,
                            Message = string.IsNullOrWhiteSpace(parsed.Message) ? "ورود موفق به فایروال" : parsed.Message
                        });

                        // Retain 200 entries per user (legacy deleted everything after 5, destroying audit evidence).
                        var excessIds = await db.SophosUserLoginHistories
                            .Where(h => h.FirewallId == fw.Id && h.Username == parsed.Username)
                            .OrderByDescending(h => h.LoginAtUtc).ThenByDescending(h => h.Id)
                            .Skip(200).Select(h => h.Id).ToListAsync(ct);
                        if (excessIds.Count > 0)
                            await db.SophosUserLoginHistories.Where(h => excessIds.Contains(h.Id)).ExecuteDeleteAsync(ct);
                    }
                    _lastSummary = $"ورود موفق: {parsed.Username} ({identity.ComputerName ?? parsed.SourceIp ?? "---"}) روی {fw.Name}";
                    break;
                }
                case "Logout":
                {
                    session.IsOnline = false;
                    session.LastLogoutAtUtc = now;
                    if (parsed.BytesSent > 0) session.LastBytesSent = parsed.BytesSent;
                    if (parsed.BytesReceived > 0) session.LastBytesReceived = parsed.BytesReceived;

                    var open = await db.SophosUserLoginHistories
                        .Where(h => h.FirewallId == fw.Id && h.Username == parsed.Username && h.EventStatus == "Online" && h.LogoutAtUtc == null)
                        .ToListAsync(ct);
                    foreach (var h in open)
                    {
                        h.EventStatus = "LoggedOut";
                        h.LogoutAtUtc = now;
                        h.DurationMinutes = Math.Max(1, (int)Math.Round((now - h.LoginAtUtc).TotalMinutes));
                        if (parsed.BytesSent > 0) h.BytesSent = parsed.BytesSent;
                        if (parsed.BytesReceived > 0) h.BytesReceived = parsed.BytesReceived;
                    }
                    _lastSummary = $"خروج: {parsed.Username} از {fw.Name}";
                    break;
                }
                case "LoginFailed":
                {
                    if (session.LastFailedLoginAtUtc.HasValue && (now - session.LastFailedLoginAtUtc.Value).TotalHours >= 24)
                        session.FailedLoginCount24h = 0;
                    session.FailedLoginCount24h++;
                    session.LastFailedLoginAtUtc = now;

                    if (session.FailedLoginCount24h == 5)
                    {
                        db.SophosEventLogs.Add(new SophosEventLog
                        {
                            FirewallId = fw.Id, FirewallName = Cut(fw.Name, 100), Category = "Auth", Severity = "High",
                            TargetName = Cut($"کاربر {parsed.Username}", 200),
                            Message = Cut($"هشدار امنیتی: ۵ تلاش ناموفق لاگین برای «{parsed.Username}» از IP {parsed.SourceIp ?? "نامشخص"} ({identity.ComputerName ?? "ناشناس"}) روی {fw.Name} ثبت شد.", 600),
                            OccurredAtUtc = now
                        });
                    }
                    _lastSummary = $"لاگین ناموفق: {parsed.Username} از {parsed.SourceIp ?? "---"} روی {fw.Name}";
                    break;
                }
            }

            await db.SaveChangesAsync(ct);
            Interlocked.Increment(ref _authEvents);
            return true;
        }
        catch (DbUpdateException ex)
        {
            logger.LogWarning(ex, "خطا در ذخیره رخداد Syslog از {Fw}", fw.Name);
            Interlocked.Increment(ref _ignoredPackets);
            return false;
        }
    }

    private async Task EnsureFirewallCacheAsync(DateTime now, CancellationToken ct)
    {
        if (now < _cacheExpiresUtc) return;
        await _cacheLock.WaitAsync(ct);
        try
        {
            if (now < _cacheExpiresUtc) return;
            using var scope = scopeFactory.CreateScope();
            var dbFactory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<ShenasnameDbContext>>();
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            var fws = await db.SophosFirewallDevices.AsNoTracking()
                .Where(f => f.IsEnabled).Select(f => new { f.Id, f.Name, f.IpAddress }).ToListAsync(ct);
            var map = new Dictionary<string, (int, string)>(StringComparer.OrdinalIgnoreCase);
            var byId = new Dictionary<int, (int, string)>();
            foreach (var f in fws)
            {
                byId[f.Id] = (f.Id, f.Name);
                if (!string.IsNullOrWhiteSpace(f.IpAddress)) map[f.IpAddress.Trim()] = (f.Id, f.Name);
            }
            var ifIps = await db.SophosInterfaceSnapshots.AsNoTracking()
                .Where(i => i.IpAddress != null && i.IpAddress != "")
                .Select(i => new { i.FirewallId, i.IpAddress }).ToListAsync(ct);
            foreach (var i in ifIps)
                if (byId.TryGetValue(i.FirewallId, out var fw) && !string.IsNullOrWhiteSpace(i.IpAddress))
                    map.TryAdd(i.IpAddress.Trim(), fw);

            _allowedByIp = map;
            _cacheExpiresUtc = now.AddSeconds(30);
        }
        finally { _cacheLock.Release(); }
    }

    private static async Task<(int? ComputerId, string? ComputerName, string? Mac, string? Owner, string? Department)> ResolveIdentityAsync(
        ShenasnameDbContext db, IPersonnelDirectoryAdapter directory, int firewallId, string username, string? ip, string? mac, CancellationToken ct)
    {
        int? compId = null;
        string? compName = null, resolvedMac = mac, owner = null, dept = null, personnelCode = null;

        if (!string.IsNullOrWhiteSpace(ip))
        {
            var arp = await db.SophosArpMacEntries.AsNoTracking()
                .Where(a => a.FirewallId == firewallId && a.IpAddress == ip)
                .OrderByDescending(a => a.LastSeenAtUtc).FirstOrDefaultAsync(ct);
            if (arp is not null)
            {
                resolvedMac ??= arp.MacAddress;
                compId = arp.MatchedComputerId;
                compName = arp.MatchedAssetName;
                owner = arp.OwnerFullName;
                dept = arp.DepartmentName;
            }
        }

        Computer? pc = null;
        if (compId.HasValue)
            pc = await db.Computers.AsNoTracking().FirstOrDefaultAsync(c => c.Id == compId.Value, ct);
        pc ??= await db.Computers.AsNoTracking().FirstOrDefaultAsync(c =>
            (!string.IsNullOrWhiteSpace(ip) && (c.IPv4Address == ip || c.WifiIPv4Address == ip)) ||
            (!string.IsNullOrWhiteSpace(resolvedMac) && c.MacAddress == resolvedMac), ct);

        if (pc is not null)
        {
            compId = pc.Id;
            compName = pc.MachineName;
            resolvedMac ??= pc.MacAddress;
            dept ??= pc.DepartmentName;
            owner ??= pc.PersonnelFullName;
            personnelCode = pc.PersonnelCode;
        }

        if (string.IsNullOrWhiteSpace(owner))
        {
            var lookup = !string.IsNullOrWhiteSpace(personnelCode) ? personnelCode : username;
            var resolved = await directory.ResolveUserAsync(lookup, ct);
            if (!string.IsNullOrWhiteSpace(resolved.FullName)) owner = Cut(resolved.FullName, 180);
            if (string.IsNullOrWhiteSpace(dept) && !string.IsNullOrWhiteSpace(resolved.Department)) dept = Cut(resolved.Department, 150);
        }

        return (compId, CutOrNull(compName, 200), resolvedMac, CutOrNull(owner, 180), CutOrNull(dept, 150));
    }

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
    private static string? CutOrNull(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : Cut(s.Trim(), max);
}

/// <summary>
/// Optional UDP syslog listener (opt-in via SophosSyslog:Enabled=true, default port 5514 &gt; 1024 so no root needed).
/// </summary>
public sealed class SophosSyslogUdpListenerWorker(
    ISophosSyslogIngestionService ingestion,
    IConfiguration config,
    ILogger<SophosSyslogUdpListenerWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!config.GetValue<bool>("SophosSyslog:Enabled")) return;
        var port = Math.Clamp(config.GetValue<int?>("SophosSyslog:UdpPort") ?? 5514, 1024, 65535);

        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, false);
        udp.Client.ReceiveBufferSize = 1024 * 1024;
        try
        {
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, port));
            ingestion.SetListenerState(true, port, null);
            logger.LogInformation("Sophos Syslog UDP listener روی پورت {Port} فعال شد.", port);
        }
        catch (SocketException ex)
        {
            ingestion.SetListenerState(false, port, $"بایند کردن پورت {port} ناموفق بود: {ex.SocketErrorCode}");
            logger.LogWarning("امکان باز کردن پورت UDP {Port} برای Syslog سوفوس وجود ندارد: {Code}", port, ex.SocketErrorCode);
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var result = await udp.ReceiveAsync(stoppingToken);
                var srcIp = result.RemoteEndPoint.Address.IsIPv4MappedToIPv6
                    ? result.RemoteEndPoint.Address.MapToIPv4().ToString()
                    : result.RemoteEndPoint.Address.ToString();
                var text = Encoding.UTF8.GetString(result.Buffer);
                _ = SafeIngestAsync(srcIp, text, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (SocketException) { await Task.Delay(250, stoppingToken); }
        }
        ingestion.SetListenerState(false, port, null);
    }

    private async Task SafeIngestAsync(string srcIp, string text, CancellationToken ct)
    {
        try { await ingestion.IngestAsync(srcIp, text, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "خطای غیرمنتظره در پردازش بسته Syslog از {Ip}", srcIp);
        }
    }
}

/// <summary>
/// Optional periodic SNMPv3 polling worker (opt-in via SophosPolling:Enabled=true; interval 30..3600s, default 60s).
/// Runs without an interactive user via SophosService.PollCoreAsync; audit trail records BackgroundWorker.
/// </summary>
public sealed class SophosPollingWorker(
    IServiceScopeFactory scopeFactory,
    IConfiguration config,
    ILogger<SophosPollingWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!config.GetValue<bool>("SophosPolling:Enabled")) return;
        var interval = TimeSpan.FromSeconds(Math.Clamp(config.GetValue<int?>("SophosPolling:IntervalSeconds") ?? 60, 30, 3600));
        await Task.Delay(TimeSpan.FromSeconds(6), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopeFactory.CreateScope();
                var dbFactory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<ShenasnameDbContext>>();
                await using var db = await dbFactory.CreateDbContextAsync(stoppingToken);
                var ids = await db.SophosFirewallDevices.AsNoTracking().Where(f => f.IsEnabled).Select(f => f.Id).ToListAsync(stoppingToken);
                var svc = (SophosService)scope.ServiceProvider.GetRequiredService<ISophosService>();
                foreach (var id in ids)
                {
                    if (stoppingToken.IsCancellationRequested) break;
                    await svc.PollCoreAsync(id, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "خطا در چرخه پایش خودکار Sophos");
            }
            await Task.Delay(interval, stoppingToken);
        }
    }
}
