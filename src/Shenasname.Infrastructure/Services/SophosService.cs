using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Infrastructure.Security;

namespace Shenasname.Infrastructure.Services;

public sealed class SophosService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    ISophosProbeAdapter probe,
    SecretFieldProtector protector,
    ILogger<SophosService> logger) : ISophosService
{
    private const string AuthKind = "SophosAuth";
    private const string PrivKind = "SophosPriv";
    private static readonly HashSet<string> ValidAuthProtocols = new(["SHA256", "SHA512", "SHA1", "MD5"], StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> ValidPrivProtocols = new(["AES128", "AES192", "AES256", "DES", "NONE"], StringComparer.OrdinalIgnoreCase);

    public async Task<IReadOnlyList<SophosFirewallDevice>> ListFirewallsAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SophosFirewallDevices.AsNoTracking().OrderBy(f => f.Name).ToListAsync(ct);
    }

    public async Task<SophosFirewallDevice?> GetFirewallAsync(int id, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SophosFirewallDevices.AsNoTracking().FirstOrDefaultAsync(f => f.Id == id, ct);
    }

    public async Task<int> SaveFirewallAsync(SophosSaveRequest request, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "ذخیره تنظیمات فایروال Sophos", ct);
        var dto = request.Device;
        var ip = dto.IpAddress?.Trim() ?? "";
        if (!NetworkValidators.IsValidIp(ip) || (!ip.Contains('.') && !ip.Contains(':')))
            throw new ArgumentException("آدرس IP فایروال نامعتبر است.");
        if (string.IsNullOrWhiteSpace(dto.Name))
            throw new ArgumentException("نام فایروال الزامی است.");
        if (dto.SnmpPort is < 1 or > 65535 || dto.WebPort is < 1 or > 65535)
            throw new ArgumentException("شماره پورت باید بین ۱ تا ۶۵۵۳۵ باشد.");
        if (string.IsNullOrWhiteSpace(dto.SnmpUsername) || dto.SnmpUsername.Length > 100)
            throw new ArgumentException("نام کاربری SNMPv3 نامعتبر است.");

        var authProto = dto.SnmpAuthProtocol is not null && ValidAuthProtocols.Contains(dto.SnmpAuthProtocol) ? dto.SnmpAuthProtocol.ToUpperInvariant() : "SHA256";
        var privProto = dto.SnmpPrivProtocol is not null && ValidPrivProtocols.Contains(dto.SnmpPrivProtocol) ? dto.SnmpPrivProtocol.ToUpperInvariant() : "AES128";
        if (request.NewAuthPassword is { Length: > 0 and < 8 })
            throw new ArgumentException("رمز احراز هویت SNMPv3 باید حداقل ۸ کاراکتر باشد.");
        if (privProto != "NONE" && request.NewPrivPassword is { Length: > 0 and < 8 })
            throw new ArgumentException("رمز رمزنگاری (Priv) SNMPv3 باید حداقل ۸ کاراکتر باشد.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.SophosFirewallDevices.AnyAsync(f => f.IpAddress == ip && f.Id != dto.Id, ct))
            throw new ArgumentException("فایروالی با این آدرس IP قبلاً ثبت شده است.");

        SophosFirewallDevice fw;
        var isNew = dto.Id <= 0;
        if (!isNew)
            fw = await db.SophosFirewallDevices.FirstOrDefaultAsync(f => f.Id == dto.Id, ct)
                 ?? throw new KeyNotFoundException("فایروال یافت نشد.");
        else
        {
            fw = new SophosFirewallDevice { CreatedAtUtc = DateTime.UtcNow };
            db.SophosFirewallDevices.Add(fw);
            await db.SaveChangesAsync(ct);
        }

        fw.Name = Cut(dto.Name.Trim(), 100);
        fw.IpAddress = ip;
        fw.WebPort = dto.WebPort;
        fw.SnmpPort = dto.SnmpPort;
        fw.SnmpUsername = Cut(dto.SnmpUsername.Trim(), 100);
        fw.SnmpAuthProtocol = authProto;
        fw.SnmpPrivProtocol = privProto;
        fw.IsEnabled = dto.IsEnabled;

        if (!string.IsNullOrEmpty(request.NewAuthPassword))
        {
            var enc = protector.Protect(AuthKind, fw.Id, request.NewAuthPassword);
            (fw.EncryptedAuthPassword, fw.AuthPasswordNonce, fw.AuthPasswordTag, fw.AuthKeyVersion) = enc;
            fw.LastError = null;
        }
        else if (isNew)
            throw new ArgumentException("برای فایروال جدید وارد کردن رمز SNMPv3 Auth الزامی است.");

        if (privProto == "NONE")
        {
            fw.EncryptedPrivPassword = null;
            fw.PrivPasswordNonce = null;
            fw.PrivPasswordTag = null;
        }
        else if (!string.IsNullOrEmpty(request.NewPrivPassword))
        {
            var enc = protector.Protect(PrivKind, fw.Id, request.NewPrivPassword);
            (fw.EncryptedPrivPassword, fw.PrivPasswordNonce, fw.PrivPasswordTag, fw.PrivKeyVersion) = enc;
        }

        await db.SaveChangesAsync(ct);
        return fw.Id;
    }

    public async Task DeleteFirewallAsync(int id, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "حذف فایروال Sophos", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var fw = await db.SophosFirewallDevices.FirstOrDefaultAsync(f => f.Id == id, ct);
        if (fw is null) return;

        await db.SophosTelemetrySnapshots.Where(s => s.FirewallId == id).ExecuteDeleteAsync(ct);
        await db.SophosInterfaceSnapshots.Where(s => s.FirewallId == id).ExecuteDeleteAsync(ct);
        await db.SophosIpsecTunnels.Where(s => s.FirewallId == id).ExecuteDeleteAsync(ct);
        await db.SophosArpMacEntries.Where(s => s.FirewallId == id).ExecuteDeleteAsync(ct);
        await db.SophosUserLoginHistories.Where(s => s.FirewallId == id).ExecuteDeleteAsync(ct);
        await db.SophosUserSessions.Where(s => s.FirewallId == id).ExecuteDeleteAsync(ct);
        await db.SophosEventLogs.Where(s => s.FirewallId == id).ExecuteDeleteAsync(ct);
        db.SophosFirewallDevices.Remove(fw);
        await db.SaveChangesAsync(ct);
    }

    public async Task<(bool Success, string Message)> PollFirewallAsync(int id, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "پایش و همگام‌سازی فایروال Sophos", ct);
        return await PollCoreAsync(id, ct);
    }

    public async Task<(int Succeeded, int Failed, string Summary)> PollAllAsync(CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "پایش همه فایروال‌ها", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ids = await db.SophosFirewallDevices.AsNoTracking().Where(f => f.IsEnabled).Select(f => f.Id).ToListAsync(ct);
        int ok = 0, fail = 0;
        foreach (var id in ids)
        {
            ct.ThrowIfCancellationRequested();
            var (success, _) = await PollCoreAsync(id, ct);
            if (success) ok++; else fail++;
        }
        return (ok, fail, $"پایش {ids.Count} فایروال انجام شد: {ok} موفق، {fail} ناموفق.");
    }

    internal async Task<(bool Success, string Message)> PollCoreAsync(int id, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var fw = await db.SophosFirewallDevices.FirstOrDefaultAsync(f => f.Id == id, ct);
        if (fw is null) return (false, "فایروال یافت نشد.");
        if (!fw.IsEnabled) return (false, "پایش این فایروال غیرفعال است.");

        string authPass, privPass;
        try
        {
            if (string.IsNullOrEmpty(fw.EncryptedAuthPassword) || string.IsNullOrEmpty(fw.AuthPasswordNonce) || string.IsNullOrEmpty(fw.AuthPasswordTag))
            {
                fw.LastError = "رمز SNMPv3 Auth ثبت نشده است — تنظیمات فایروال را ویرایش کنید.";
                fw.LastPollAtUtc = DateTime.UtcNow;
                await db.SaveChangesAsync(ct);
                return (false, fw.LastError);
            }
            authPass = protector.Unprotect(AuthKind, fw.Id, fw.EncryptedAuthPassword, fw.AuthPasswordNonce, fw.AuthPasswordTag, fw.AuthKeyVersion);
            privPass = fw.SnmpPrivProtocol == "NONE" || string.IsNullOrEmpty(fw.EncryptedPrivPassword)
                ? ""
                : protector.Unprotect(PrivKind, fw.Id, fw.EncryptedPrivPassword, fw.PrivPasswordNonce!, fw.PrivPasswordTag!, fw.PrivKeyVersion);
        }
        catch (CryptographicException)
        {
            logger.LogWarning("رمزگشایی اعتبارنامه SNMPv3 فایروال {FwId} ناموفق بود.", fw.Id);
            return (false, "رمزگشایی رمز SNMPv3 ناموفق بود؛ رمزها را مجدداً ذخیره کنید.");
        }

        var wasOnline = fw.IsOnline;
        var prevServices = ParseJson<List<SophosServiceStatusItem>>(fw.ServicesJson) ?? [];
        var now = DateTime.UtcNow;

        var req = new SophosSnmpV3ConnectionRequest(
            fw.IpAddress, fw.SnmpPort, fw.SnmpUsername, authPass, privPass, fw.SnmpAuthProtocol, fw.SnmpPrivProtocol);
        var snap = await probe.PollAsync(req, ct);

        fw.LastPollAtUtc = now;
        if (!snap.Success)
        {
            fw.IsOnline = false;
            fw.LastError = Cut(snap.Error ?? "خطای نامشخص SNMPv3", 600);
            if (wasOnline)
            {
                db.SophosEventLogs.Add(new SophosEventLog
                {
                    FirewallId = fw.Id, FirewallName = fw.Name, Category = "System", Severity = "Critical",
                    TargetName = fw.Name, Message = $"ارتباط SNMPv3 با فایروال «{fw.Name}» ({fw.IpAddress}) قطع شد: {fw.LastError}",
                    OccurredAtUtc = now
                });
            }
            await db.SaveChangesAsync(ct);
            return (false, fw.LastError);
        }

        if (!wasOnline)
        {
            db.SophosEventLogs.Add(new SophosEventLog
            {
                FirewallId = fw.Id, FirewallName = fw.Name, Category = "System", Severity = "Info",
                TargetName = fw.Name, Message = $"ارتباط با فایروال «{fw.Name}» برقرار شد.", OccurredAtUtc = now
            });
        }

        fw.IsOnline = true;
        fw.LastError = null;
        if (!string.IsNullOrWhiteSpace(snap.DetectedAuthProtocol)) fw.SnmpAuthProtocol = snap.DetectedAuthProtocol;
        if (!string.IsNullOrWhiteSpace(snap.DetectedPrivProtocol)) fw.SnmpPrivProtocol = snap.DetectedPrivProtocol;
        fw.DeviceModel = snap.DeviceModel;
        fw.FirmwareVersion = snap.FirmwareVersion;
        fw.SerialAppKey = snap.SerialAppKey;
        fw.WebcatVersion = snap.WebcatVersion;
        fw.IpsVersion = snap.IpsVersion;
        fw.UptimeText = snap.UptimeText;
        fw.HaStatusText = snap.HaStatusText;
        fw.HaPeerIp = snap.HaPeerIp;
        fw.LastCpuAvgPercent = snap.CpuAvgPercent;
        fw.LastRamPercent = snap.RamPercent;
        fw.LastRamCapacityMb = snap.RamCapacityMb;
        fw.LastSwapPercent = snap.SwapPercent;
        fw.LastDiskPercent = snap.DiskPercent;
        fw.LastDiskCapacityMb = snap.DiskCapacityMb;
        fw.LastLiveUsersCount = snap.LiveUsersCount;
        fw.ServicesJson = JsonSerializer.Serialize(snap.Services);
        fw.LicensesJson = JsonSerializer.Serialize(snap.Licenses);
        fw.CpuCoresJson = JsonSerializer.Serialize(snap.CpuCoresPercent);
        fw.ExtendedMibJson = JsonSerializer.Serialize(snap.ExtendedMib);

        // --- Service down/up transitions ---
        var prevSvcMap = prevServices.GroupBy(s => s.Key).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var svc in snap.Services)
        {
            var wasRunning = prevSvcMap.TryGetValue(svc.Key, out var old) && old.StatusCode == 3;
            if (wasRunning && svc.StatusCode is 1 or 5)
            {
                db.SophosEventLogs.Add(new SophosEventLog
                {
                    FirewallId = fw.Id, FirewallName = fw.Name, Category = "ServiceDown", Severity = "High",
                    TargetName = svc.DisplayName,
                    Message = $"سرویس «{svc.DisplayName}» روی فایروال {fw.Name} متوقف شد ({svc.StatusLabel}).",
                    OccurredAtUtc = now
                });
            }
            else if (prevSvcMap.TryGetValue(svc.Key, out var old2) && old2.StatusCode is 1 or 5 && svc.StatusCode == 3)
            {
                db.SophosEventLogs.Add(new SophosEventLog
                {
                    FirewallId = fw.Id, FirewallName = fw.Name, Category = "ServiceUp", Severity = "Info",
                    TargetName = svc.DisplayName,
                    Message = $"سرویس «{svc.DisplayName}» روی فایروال {fw.Name} مجدداً فعال شد.",
                    OccurredAtUtc = now
                });
            }
        }

        // --- Interfaces: counter delta rates + WAN/DMZ link state alerts ---
        var existingIfs = await db.SophosInterfaceSnapshots.Where(i => i.FirewallId == fw.Id).ToListAsync(ct);
        var ifByIdx = existingIfs.ToDictionary(i => i.IfIndex);
        double totalRx = 0, totalTx = 0;
        var seenIfIdx = new HashSet<int>();

        foreach (var r in snap.Interfaces.Take(128))
        {
            seenIfIdx.Add(r.IfIndex);
            if (!ifByIdx.TryGetValue(r.IfIndex, out var row))
            {
                row = new SophosInterfaceSnapshot
                {
                    FirewallId = fw.Id, IfIndex = r.IfIndex, Name = Cut(r.Name, 120),
                    UpdatedAtUtc = now, LastStateChangedAtUtc = now
                };
                db.SophosInterfaceSnapshots.Add(row);
                ifByIdx[r.IfIndex] = row;
            }

            var dtSec = (now - row.UpdatedAtUtc).TotalSeconds;
            double rx = 0, tx = 0;
            if (dtSec is >= 3 and <= 7200 && row.RawInOctets > 0)
            {
                var is32 = !row.Is64BitCounter;
                rx = CounterDelta(r.RawInOctets, row.RawInOctets, is32) * 8.0 / dtSec / 1_000_000.0;
                tx = CounterDelta(r.RawOutOctets, row.RawOutOctets, is32) * 8.0 / dtSec / 1_000_000.0;
            }

            if (row.Id > 0 && row.IsUp != r.IsUp && r.RoleHint is "WAN" or "DMZ")
            {
                row.LastStateChangedAtUtc = now;
                db.SophosEventLogs.Add(new SophosEventLog
                {
                    FirewallId = fw.Id, FirewallName = fw.Name, Category = "Interface",
                    Severity = r.IsUp ? "Info" : "Critical",
                    TargetName = r.Name,
                    Message = r.IsUp
                        ? $"پورت {r.RoleHint} «{r.Alias ?? r.Name}» روی {fw.Name} متصل شد (Up)."
                        : $"هشدار: پورت {r.RoleHint} «{r.Alias ?? r.Name}» روی {fw.Name} قطع شد (Down)!",
                    OccurredAtUtc = now
                });
            }

            row.Name = Cut(r.Name, 120);
            row.Alias = CutOrNull(r.Alias, 200);
            row.IpAddress = CutOrNull(r.IpAddress, 60);
            row.MacAddress = CutOrNull(r.MacAddress, 40);
            row.RoleHint = r.RoleHint;
            row.SpeedMbps = r.SpeedMbps;
            row.IsUp = r.IsUp;
            row.CurrentRxMbps = Math.Round(rx, 3);
            row.CurrentTxMbps = Math.Round(tx, 3);
            row.RawInOctets = Math.Max(0, r.RawInOctets);
            row.RawOutOctets = Math.Max(0, r.RawOutOctets);
            row.Is64BitCounter = r.Is64BitCounter;
            row.TotalRxGb = Math.Round(r.RawInOctets / 1073741824.0, 3);
            row.TotalTxGb = Math.Round(r.RawOutOctets / 1073741824.0, 3);
            row.InErrors = r.InErrors;
            row.OutErrors = r.OutErrors;
            row.UpdatedAtUtc = now;

            if (r.IsUp && r.RoleHint is "WAN" or "LAN" or "DMZ")
            {
                totalRx += rx;
                totalTx += tx;
            }
        }
        foreach (var gone in existingIfs.Where(i => !seenIfIdx.Contains(i.IfIndex)))
            db.SophosInterfaceSnapshots.Remove(gone);

        // --- IPsec tunnel transitions ---
        var existingTunnels = await db.SophosIpsecTunnels.Where(t => t.FirewallId == fw.Id).ToListAsync(ct);
        var tunnelById = existingTunnels.ToDictionary(t => t.ConnId);
        var seenTunnels = new HashSet<int>();
        var activeIpsec = 0;

        foreach (var t in snap.IpsecTunnels.Take(200))
        {
            seenTunnels.Add(t.ConnId);
            var isUp = t.StatusCode is 1 or 2;
            if (isUp) activeIpsec++;
            if (!tunnelById.TryGetValue(t.ConnId, out var row))
            {
                row = new SophosIpsecTunnel
                {
                    FirewallId = fw.Id, ConnId = t.ConnId, TunnelName = Cut(t.TunnelName, 200),
                    LastStatusChangedAtUtc = now,
                    LastConnectedAtUtc = isUp ? now : null,
                    LastDisconnectedAtUtc = !isUp && t.IsActivated ? now : null
                };
                db.SophosIpsecTunnels.Add(row);
                tunnelById[t.ConnId] = row;
            }
            else
            {
                var wasUp = row.StatusCode is 1 or 2;
                if (wasUp && !isUp && t.IsActivated)
                {
                    row.LastDisconnectedAtUtc = now;
                    row.LastStatusChangedAtUtc = now;
                    if (row.DisconnectCount24h == 0 || (row.LastConnectedAtUtc.HasValue && (now - row.LastConnectedAtUtc.Value).TotalHours > 24))
                        row.DisconnectCount24h = 0;
                    row.DisconnectCount24h++;
                    db.SophosEventLogs.Add(new SophosEventLog
                    {
                        FirewallId = fw.Id, FirewallName = fw.Name, Category = "IpsecDown", Severity = "Critical",
                        TargetName = Cut(t.TunnelName, 200),
                        Message = $"هشدار قطعی IPSec: تانل «{t.TunnelName}» روی {fw.Name} (پورت {t.LocalGatewayPort ?? "---"}) قطع شد!",
                        OccurredAtUtc = now
                    });
                }
                else if (!wasUp && isUp)
                {
                    int? downMin = row.LastDisconnectedAtUtc.HasValue
                        ? Math.Max(1, (int)Math.Round((now - row.LastDisconnectedAtUtc.Value).TotalMinutes))
                        : null;
                    row.LastConnectedAtUtc = now;
                    row.LastStatusChangedAtUtc = now;
                    db.SophosEventLogs.Add(new SophosEventLog
                    {
                        FirewallId = fw.Id, FirewallName = fw.Name, Category = "IpsecUp", Severity = "Info",
                        TargetName = Cut(t.TunnelName, 200),
                        Message = $"تانل IPSec «{t.TunnelName}» روی {fw.Name} مجدداً برقرار شد.",
                        DowntimeMinutes = downMin, OccurredAtUtc = now
                    });
                }
            }

            row.TunnelName = Cut(t.TunnelName, 200);
            row.Description = CutOrNull(t.Description, 400);
            row.PolicyName = CutOrNull(t.PolicyName, 200);
            row.ConnMode = CutOrNull(t.ConnMode, 80);
            row.LocalGatewayPort = CutOrNull(t.LocalGatewayPort, 80);
            row.ActiveSubTunnels = t.ActiveSubTunnels;
            row.StatusCode = t.StatusCode;
            row.IsActivated = t.IsActivated;
            row.UpdatedAtUtc = now;
        }
        foreach (var gone in existingTunnels.Where(t => !seenTunnels.Contains(t.ConnId)))
            db.SophosIpsecTunnels.Remove(gone);

        // --- ARP enrichment (diff-aware by FirewallId+IpAddress to respect unique index) ---
        await EnrichArpAsync(db, fw, snap.ArpEntries, now, ct);

        db.SophosTelemetrySnapshots.Add(new SophosTelemetrySnapshot
        {
            FirewallId = fw.Id, CapturedAtUtc = now,
            CpuAvgPercent = snap.CpuAvgPercent, RamPercent = snap.RamPercent, DiskPercent = snap.DiskPercent,
            LiveUsersCount = snap.LiveUsersCount,
            TotalRxMbps = Math.Round(totalRx, 3), TotalTxMbps = Math.Round(totalTx, 3),
            HttpHits = snap.ExtendedMib.HttpHits,
            MailHits = snap.ExtendedMib.Pop3Hits + snap.ExtendedMib.ImapHits + snap.ExtendedMib.SmtpHits,
            ActiveIpsecCount = activeIpsec, TotalIpsecCount = snap.IpsecTunnels.Count
        });

        // Bound telemetry retention to 14 days per firewall
        var cutoff = now.AddDays(-14);
        await db.SophosTelemetrySnapshots.Where(s => s.FirewallId == fw.Id && s.CapturedAtUtc < cutoff).ExecuteDeleteAsync(ct);

        await db.SaveChangesAsync(ct);
        return (true, $"فایروال «{fw.Name}» با موفقیت پایش شد (CPU {snap.CpuAvgPercent:0.#}%، {activeIpsec}/{snap.IpsecTunnels.Count} تانل فعال).");
    }

    private static async Task EnrichArpAsync(ShenasnameDbContext db, SophosFirewallDevice fw, IReadOnlyList<SophosArpReading> readings, DateTime now, CancellationToken ct)
    {
        if (readings.Count == 0) return;
        var existing = await db.SophosArpMacEntries.Where(a => a.FirewallId == fw.Id).ToListAsync(ct);
        var byIp = existing.GroupBy(a => a.IpAddress).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        var macs = readings.Select(r => r.MacAddress).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var ips = readings.Select(r => r.IpAddress).Distinct(StringComparer.Ordinal).ToList();

        var whitelist = await db.AuthorizedNetworkDevices.AsNoTracking()
            .Where(w => macs.Contains(w.MacAddress) && !w.IsBlocked &&
                        (w.ExpiresAtUtc == null || w.ExpiresAtUtc > now))
            .ToListAsync(ct);
        var whiteByMac = whitelist.GroupBy(w => w.MacAddress).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var discovered = await db.NetworkDiscoveredDevices.AsNoTracking()
            .Where(d => macs.Contains(d.MacAddress)).ToListAsync(ct);
        var discByMac = discovered.GroupBy(d => d.MacAddress).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var computers = await db.Computers.AsNoTracking()
            .Where(c => (c.MacAddress != null && macs.Contains(c.MacAddress)) || (c.IPv4Address != null && ips.Contains(c.IPv4Address)))
            .ToListAsync(ct);

        var seenIps = new HashSet<string>(StringComparer.Ordinal);
        foreach (var r in readings.Take(2000))
        {
            if (!seenIps.Add(r.IpAddress)) continue;
            if (!byIp.TryGetValue(r.IpAddress, out var entry))
            {
                entry = new SophosArpMacEntry { FirewallId = fw.Id, IpAddress = r.IpAddress, FirstSeenAtUtc = now };
                db.SophosArpMacEntries.Add(entry);
                byIp[r.IpAddress] = entry;
            }

            entry.MacAddress = r.MacAddress;
            entry.InterfaceName = CutOrNull(r.InterfaceName, 100);
            entry.LastSeenAtUtc = now;
            entry.Vendor = Cut(MacAnalyzer.LookupVendor(r.MacAddress), 150);

            whiteByMac.TryGetValue(r.MacAddress, out var wl);
            entry.IsAuthorized = wl is not null;
            if (wl is not null) entry.DeviceCategory = CutOrNull(wl.DeviceCategory, 60);

            var pc = computers.FirstOrDefault(c => string.Equals(c.MacAddress, r.MacAddress, StringComparison.OrdinalIgnoreCase))
                     ?? computers.FirstOrDefault(c => c.IPv4Address == r.IpAddress);
            discByMac.TryGetValue(r.MacAddress, out var disc);

            if (pc is not null)
            {
                entry.MatchedComputerId = pc.Id;
                entry.MatchedAssetName = Cut(pc.MachineName, 200);
                entry.OwnerFullName = CutOrNull(wl?.OwnerFullName ?? pc.PersonnelFullName, 180);
                entry.DepartmentName = CutOrNull(wl?.DepartmentName ?? pc.DepartmentName, 150);
                entry.DeviceCategory ??= "Server/Client";
            }
            else
            {
                entry.MatchedComputerId = null;
                entry.MatchedAssetName = CutOrNull(wl?.DeviceName ?? disc?.Hostname, 200);
                entry.OwnerFullName = CutOrNull(wl?.OwnerFullName, 180);
                entry.DepartmentName = CutOrNull(wl?.DepartmentName, 150);
                entry.DeviceCategory = CutOrNull(wl?.DeviceCategory ?? disc?.DeviceType, 60);
            }
        }

        // Remove ARP rows not seen for 7 days (stale DHCP leases)
        var stale = existing.Where(e => !seenIps.Contains(e.IpAddress) && (now - e.LastSeenAtUtc).TotalDays > 7).ToList();
        if (stale.Count > 0) db.SophosArpMacEntries.RemoveRange(stale);
    }

    /// <summary>
    /// Computes monotonic octet counter delta handling 32-bit (2^32) and 64-bit (2^64) wrap-around.
    /// A large backwards jump (&gt; 4 GiB below previous) is treated as an agent reboot/counter reset and yields 0.
    /// </summary>
    public static ulong CounterDelta(long current, long previous, bool is32Bit = true)
    {
        if (previous <= 0 || current < 0) return 0;
        var cur = (ulong)current;
        var prev = (ulong)previous;
        if (cur >= prev) return cur - prev;

        // 32-bit Counter32 rollover: only when the source OID is ifInOctets/ifOutOctets (not Counter64).
        // A Counter64 decrease (e.g. firewall reboot / tunnel reset) is a counter reset -> 0, never a wrap.
        if (is32Bit && cur <= uint.MaxValue && prev <= uint.MaxValue)
            return cur + ((1UL << 32) - prev);

        return 0;
    }

    public async Task<IReadOnlyList<SophosTelemetrySnapshot>> GetTelemetryHistoryAsync(int firewallId, int hours = 24, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        hours = Math.Clamp(hours, 1, 168);
        var since = DateTime.UtcNow.AddHours(-hours);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SophosTelemetrySnapshots.AsNoTracking()
            .Where(s => s.FirewallId == firewallId && s.CapturedAtUtc >= since)
            .OrderBy(s => s.CapturedAtUtc).Take(1500).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<SophosInterfaceSnapshot>> GetInterfacesAsync(int firewallId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SophosInterfaceSnapshots.AsNoTracking()
            .Where(i => i.FirewallId == firewallId)
            .OrderBy(i => i.RoleHint == "WAN" ? 0 : i.RoleHint == "LAN" ? 1 : 2).ThenBy(i => i.IfIndex).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<SophosIpsecTunnel>> GetIpsecTunnelsAsync(int firewallId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.SophosIpsecTunnels.AsNoTracking()
            .Where(t => t.FirewallId == firewallId)
            .OrderByDescending(t => t.StatusCode == 1 || t.StatusCode == 2).ThenBy(t => t.TunnelName).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<SophosUserSession>> GetUserSessionsAsync(int? firewallId = null, bool onlineOnly = false, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.SophosUserSessions.AsNoTracking().AsQueryable();
        if (firewallId is > 0) q = q.Where(u => u.FirewallId == firewallId.Value);
        if (onlineOnly) q = q.Where(u => u.IsOnline);
        return await q.OrderByDescending(u => u.IsOnline).ThenByDescending(u => u.LastActivityAtUtc).Take(1000).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<SophosUserLoginHistory>> GetUserLoginHistoryAsync(int sessionId, int take = 50, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var session = await db.SophosUserSessions.AsNoTracking().FirstOrDefaultAsync(s => s.Id == sessionId, ct);
        if (session is null) return [];
        return await db.SophosUserLoginHistories.AsNoTracking()
            .Where(h => h.FirewallId == session.FirewallId && h.Username == session.Username)
            .OrderByDescending(h => h.LoginAtUtc).Take(Math.Clamp(take, 1, 200)).ToListAsync(ct);
    }

    public async Task MarkUserOfflineAsync(int sessionId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "ثبت خروج دستی کاربر", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var s = await db.SophosUserSessions.FirstOrDefaultAsync(u => u.Id == sessionId, ct);
        if (s is null) return;
        var now = DateTime.UtcNow;
        s.IsOnline = false;
        s.LastLogoutAtUtc = now;
        s.LastActivityAtUtc = now;

        var open = await db.SophosUserLoginHistories
            .Where(h => h.FirewallId == s.FirewallId && h.Username == s.Username && h.EventStatus == "Online" && h.LogoutAtUtc == null)
            .ToListAsync(ct);
        foreach (var h in open)
        {
            h.EventStatus = "LoggedOut";
            h.LogoutAtUtc = now;
            h.DurationMinutes = Math.Max(1, (int)Math.Round((now - h.LoginAtUtc).TotalMinutes));
        }
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<SophosArpMacEntry>> GetArpEntriesAsync(int firewallId, string? search = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.SophosArpMacEntries.AsNoTracking().Where(a => a.FirewallId == firewallId);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            q = q.Where(a => a.IpAddress.Contains(s) || a.MacAddress.Contains(s) ||
                             (a.MatchedAssetName != null && a.MatchedAssetName.Contains(s)) ||
                             (a.OwnerFullName != null && a.OwnerFullName.Contains(s)));
        }
        return await q.OrderByDescending(a => a.LastSeenAtUtc).Take(1000).ToListAsync(ct);
    }

    public async Task SaveArpIdentityAsync(SophosArpMacEntry entry, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "ویرایش هویت دستگاه ARP", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var row = await db.SophosArpMacEntries.FirstOrDefaultAsync(a => a.Id == entry.Id, ct)
                  ?? throw new KeyNotFoundException("رکورد ARP یافت نشد.");
        row.MatchedAssetName = CutOrNull(entry.MatchedAssetName, 200);
        row.OwnerFullName = CutOrNull(entry.OwnerFullName, 180);
        row.DepartmentName = CutOrNull(entry.DepartmentName, 150);
        row.DeviceCategory = CutOrNull(entry.DeviceCategory, 60);
        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<SophosEventLog>> GetEventLogsAsync(int? firewallId = null, bool unacknowledgedOnly = false, int take = 150, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSophos, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.SophosEventLogs.AsNoTracking().AsQueryable();
        if (firewallId is > 0) q = q.Where(e => e.FirewallId == firewallId.Value);
        if (unacknowledgedOnly) q = q.Where(e => !e.IsAcknowledged);
        return await q.OrderByDescending(e => e.OccurredAtUtc).Take(Math.Clamp(take, 1, 500)).ToListAsync(ct);
    }

    public async Task AcknowledgeEventAsync(long eventId, CancellationToken ct = default)
    {
        await OperationalAccessGuard.EnsureDatacenterManageAsync(currentUser, "تایید رخداد فایروال", ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var e = await db.SophosEventLogs.FirstOrDefaultAsync(x => x.Id == eventId, ct);
        if (e is null || e.IsAcknowledged) return;
        e.IsAcknowledged = true;
        e.AcknowledgedBy = Cut(await currentUser.GetUsernameAsync(ct), 128);
        await db.SaveChangesAsync(ct);
    }

    internal static T? ParseJson<T>(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return default;
        try { return JsonSerializer.Deserialize<T>(json); }
        catch (JsonException) { return default; }
    }

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
    private static string? CutOrNull(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : Cut(s.Trim(), max);
}
