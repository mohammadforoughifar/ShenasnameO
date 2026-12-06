using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Infrastructure.Security;
using Shenasname.Infrastructure.Services;

namespace Shenasname.Infrastructure.Persistence;

public static partial class DbInitializer
{
    private static async Task SeedPhase2BDemoAsync(ShenasnameDbContext db, IServiceProvider services, ILogger logger, CancellationToken ct)
    {
        if (await db.EsxiHosts.AnyAsync(ct)) return;
        var now = DateTime.UtcNow;
        var protector = services.GetRequiredService<SecretFieldProtector>();
        var esxiProbe = services.GetRequiredService<IEsxiProbeAdapter>();
        var sophosProbe = services.GetRequiredService<ISophosProbeAdapter>();

        // ==================== 1. ESXi Hosts + VMs ====================
        var host1 = new EsxiHost { HostName = "ESXI-HOST-01 (رک A)", IpAddress = "170.10.1.1", Port = 443, Username = "root", AllowSelfSignedCert = true, CreatedAtUtc = now.AddMonths(-8) };
        var host2 = new EsxiHost { HostName = "ESXI-HOST-02 (رک B)", IpAddress = "170.10.1.2", Port = 443, Username = "root", AllowSelfSignedCert = true, CreatedAtUtc = now.AddMonths(-5) };
        db.EsxiHosts.AddRange(host1, host2);
        await db.SaveChangesAsync(ct);

        var demoEsxiPassword = "Demo-Esxi#2026!";
        foreach (var h in new[] { host1, host2 })
        {
            var enc = protector.Protect("EsxiHost", h.Id, demoEsxiPassword);
            (h.EncryptedPassword, h.PasswordNonce, h.PasswordTag, h.PasswordKeyVersion) = enc;

            var tel = await esxiProbe.FetchTelemetryAsync(
                new EsxiConnectionRequest(h.IpAddress, h.Port, h.Username, demoEsxiPassword, true, null), ct);
            if (!tel.Success) continue;

            h.EsxiVersion = tel.EsxiVersion; h.Manufacturer = tel.Manufacturer; h.Model = tel.Model;
            h.SerialNumber = tel.SerialNumber; h.BiosVersion = tel.BiosVersion; h.CpuModel = tel.CpuModel;
            h.CpuThreads = tel.CpuThreads; h.CpuCores = tel.CpuCores; h.CpuTotalGhz = tel.CpuTotalGhz;
            h.CpuUsedGhz = tel.CpuUsedGhz; h.MemoryTotalGb = tel.MemoryTotalGb; h.MemoryUsedGb = tel.MemoryUsedGb;
            h.StorageTotalTb = Math.Round(tel.Datastores.Sum(d => d.CapacityGb) / 1024.0, 3);
            h.StorageFreeTb = Math.Round(tel.Datastores.Sum(d => d.FreeGb) / 1024.0, 3);
            h.StorageUsedTb = Math.Round(h.StorageTotalTb - h.StorageFreeTb, 3);
            h.UptimeDays = tel.UptimeDays; h.ConnectionState = "connected";
            h.VmCount = tel.VirtualMachines.Count;
            h.RunningVmCount = tel.VirtualMachines.Count(v => v.PowerState == "poweredOn");
            h.DatastoreCount = tel.Datastores.Count;
            h.DatastoresJson = JsonSerializer.Serialize(tel.Datastores);
            h.LastSyncAtUtc = now.AddMinutes(-6);
            h.LastSyncStatus = $"موفق ({tel.VirtualMachines.Count} ماشین مجازی)";

            foreach (var v in tel.VirtualMachines)
            {
                h.VirtualMachines.Add(new EsxiVirtualMachine
                {
                    MoRefId = v.MoRefId, VmName = v.VmName, PowerState = v.PowerState, GuestOs = v.GuestOs,
                    IpAddress = v.IpAddress, GuestHostname = v.GuestHostname, CpuCount = v.CpuCount, MemoryMb = v.MemoryMb,
                    StorageCommittedGb = v.StorageCommittedGb, StorageUncommittedGb = v.StorageUncommittedGb,
                    ToolsStatus = v.ToolsStatus, Annotation = v.Annotation, AllIpAddresses = v.AllIpAddresses,
                    LastSyncAtUtc = now.AddMinutes(-6)
                });
            }
        }
        await db.SaveChangesAsync(ct);

        // Link VM SRV-APP-BIZAGI to existing demo SRV-APP-01 for demonstration of manual linking
        var appPc = await db.Computers.FirstOrDefaultAsync(c => c.MachineName == "SRV-APP-01", ct);
        var bizagiVm = await db.EsxiVirtualMachines.FirstOrDefaultAsync(v => v.VmName == "SRV-APP-BIZAGI", ct);
        if (appPc is not null && bizagiVm is not null) bizagiVm.LinkedComputerId = appPc.Id;

        // ==================== 2. Server Workload Catalog ====================
        db.ServerWebsites.AddRange(
            new ServerWebsite { ServerName = "SRV-APP-BIZAGI", ServerIp = "170.10.1.21", EsxiHostName = "ESXI-HOST-01", SiteTitle = "اتوماسیون اداری بیزاجی", Purpose = "گردش کار سازمانی و کارتابل پرسنل", LanProtocol = "http", LanAddress = "bizagi.corp.local", LanPort = 80, HasWanAccess = true, WanProtocol = "https", WanAddress = "bizagi.example.ir", WanPort = 443, Status = "فعال", Notes = "SSL سرتخت داخلی" },
            new ServerWebsite { ServerName = "SRV-APP-01", ServerIp = "170.10.10.15", EsxiHostName = "ESXI-HOST-01", SiteTitle = "سامانه شناسنامه دارایی (Shenasname)", Purpose = "مانیتورینگ سخت‌افزار، شبکه و امنیت ICT", LanProtocol = "https", LanAddress = "170.10.10.15", LanPort = 443, ShowLanPortInUrl = false, HasWanAccess = false, Status = "فعال" },
            new ServerWebsite { ServerName = "SRV-ISSABEL-VOIP", ServerIp = "170.10.1.40", EsxiHostName = "ESXI-HOST-02", SiteTitle = "پنل مدیریت مرکز تلفن Issabel", Purpose = "مدیریت داخلی‌ها، ترانک و گزارش مکالمات", LanProtocol = "https", LanAddress = "170.10.1.40", LanPort = 443, HasWanAccess = false, Status = "فعال" }
        );

        db.ServerServices.AddRange(
            new ServerService { ServerName = "SRV-AD-DC01", ServerIp = "170.10.1.10", EsxiHostName = "ESXI-HOST-01", ServiceName = "Active Directory Domain Services", ServiceType = "سرویس ویندوز", PortNumber = "389 / 636 / 53 / 88", Purpose = "احراز هویت متمرکز دامین OGHAB، DNS و GPO", Status = "فعال" },
            new ServerService { ServerName = "SRV-SQL-ERP", ServerIp = "170.10.1.20", EsxiHostName = "ESXI-HOST-01", ServiceName = "SQL Server Database Engine", ServiceType = "دیتابیس", PortNumber = "1433", Purpose = "موتور پایگاه داده بیزاجی و حسابداری", Status = "فعال" },
            new ServerService { ServerName = "SRV-ISSABEL-VOIP", ServerIp = "170.10.1.40", EsxiHostName = "ESXI-HOST-02", ServiceName = "Asterisk PBX", ServiceType = "سرویس لینوکس", PortNumber = "5060 / 5061", Purpose = "سیگنالینگ SIP و صف تماس سازمان", Status = "فعال" }
        );

        db.ServerHardwareLocks.AddRange(
            new ServerHardwareLock { ServerName = "SRV-APP-BIZAGI", ServerIp = "170.10.1.21", EsxiHostName = "ESXI-HOST-01", LockTitle = "قفل سخت‌افزاری اتوماسیون بیزاجی", LockType = "USB Passthrough", SerialOrCode = "HASP-HL-884210", PhysicalPortLocation = "ESXI-HOST-01 — Rear USB 3.0 Port 1", ExpirationDateUtc = now.AddDays(12), Description = "لایسنس سالانه موتور گردش کار؛ نیازمند تمدید تا کمتر از ۲ هفته" },
            new ServerHardwareLock { ServerName = "PC-ENG-003", ServerIp = "170.10.1.31", LockTitle = "دانگل نرم‌افزار سالیدورک / اتوکد", LockType = "USB محلی کلاینت", SerialOrCode = "SENTINEL-41902", PhysicalPortLocation = "کیس کارشناس مهندسی تولید — علی مرادی", ExpirationDateUtc = now.AddDays(190), Description = "قفل شبکه‌ای ۳ کاربره" },
            new ServerHardwareLock { ServerName = "SRV-TEST-LEGACY", EsxiHostName = "ESXI-HOST-02", LockTitle = "قفل قدیمی حسابداری آسان‌ساز", LockType = "Parallel-to-USB", SerialOrCode = "ASAN-2019-77", PhysicalPortLocation = "ESXI-HOST-02 — Front USB", ExpirationDateUtc = now.AddDays(-5), Description = "منقضی شده — سرور آزمایشی غیرفعال است" }
        );

        db.ServerHostedDatabases.AddRange(
            new ServerHostedDatabase { ServerName = "SRV-SQL-ERP", ServerIp = "170.10.1.20", EsxiHostName = "ESXI-HOST-01", DatabaseName = "BizagiDB", DbEngine = "SQL Server 2022", InstanceOrPort = "MSSQLSERVER:1433", RelatedApplication = "اتوماسیون اداری بیزاجی", BackupPolicy = "Full شبانه + Log هر ۳۰ دقیقه", Description = "پایگاه اصلی فرآیندهای اداری" },
            new ServerHostedDatabase { ServerName = "SRV-SQL-ERP", ServerIp = "170.10.1.20", EsxiHostName = "ESXI-HOST-01", DatabaseName = "AccountingERP_1405", DbEngine = "SQL Server 2022", InstanceOrPort = "MSSQLSERVER:1433", RelatedApplication = "سامانه مالی و حسابداری", BackupPolicy = "بکاپ روزانه روی NAS و نسخه آفلاین هفتگی", Description = "داده‌های مالی سال جاری" },
            new ServerHostedDatabase { ServerName = "SRV-ISSABEL-VOIP", ServerIp = "170.10.1.40", EsxiHostName = "ESXI-HOST-02", DatabaseName = "asteriskcdrdb", DbEngine = "MariaDB 10.5", InstanceOrPort = "3306", RelatedApplication = "گزارش تماس‌های Issabel", BackupPolicy = "mysqldump هفتگی", Description = "جزئیات مکالمات (CDR)" }
        );
        await db.SaveChangesAsync(ct);

        // ==================== 3. Sophos Firewalls, Telemetry, Tunnels, ARP ====================
        var fw1 = new SophosFirewallDevice { Name = "Sophos100", IpAddress = "170.10.1.100", WebPort = 4422, SnmpPort = 161, SnmpUsername = "snmp_monitor", SnmpAuthProtocol = "SHA256", SnmpPrivProtocol = "AES128", CreatedAtUtc = now.AddMonths(-6) };
        var fw2 = new SophosFirewallDevice { Name = "Sophos30", IpAddress = "170.10.30.1", WebPort = 4422, SnmpPort = 161, SnmpUsername = "snmp_monitor", SnmpAuthProtocol = "SHA256", SnmpPrivProtocol = "AES128", CreatedAtUtc = now.AddMonths(-6) };
        db.SophosFirewallDevices.AddRange(fw1, fw2);
        await db.SaveChangesAsync(ct);

        foreach (var fw in new[] { fw1, fw2 })
        {
            var a = protector.Protect("SophosAuth", fw.Id, "Demo-Snmp-Auth#2026");
            (fw.EncryptedAuthPassword, fw.AuthPasswordNonce, fw.AuthPasswordTag, fw.AuthKeyVersion) = a;
            var p = protector.Protect("SophosPriv", fw.Id, "Demo-Snmp-Priv#2026");
            (fw.EncryptedPrivPassword, fw.PrivPasswordNonce, fw.PrivPasswordTag, fw.PrivKeyVersion) = p;

            var snap = await sophosProbe.PollAsync(new SophosSnmpV3ConnectionRequest(
                fw.IpAddress, fw.SnmpPort, fw.SnmpUsername, "Demo-Snmp-Auth#2026", "Demo-Snmp-Priv#2026", "SHA256", "AES128"), ct);
            if (!snap.Success) continue;

            fw.IsOnline = true; fw.LastPollAtUtc = now.AddMinutes(-2);
            fw.DeviceModel = snap.DeviceModel; fw.FirmwareVersion = snap.FirmwareVersion; fw.SerialAppKey = snap.SerialAppKey;
            fw.WebcatVersion = snap.WebcatVersion; fw.IpsVersion = snap.IpsVersion; fw.UptimeText = snap.UptimeText;
            fw.HaStatusText = snap.HaStatusText; fw.HaPeerIp = snap.HaPeerIp;
            fw.LastCpuAvgPercent = snap.CpuAvgPercent; fw.LastRamPercent = snap.RamPercent; fw.LastRamCapacityMb = snap.RamCapacityMb;
            fw.LastSwapPercent = snap.SwapPercent; fw.LastDiskPercent = snap.DiskPercent; fw.LastDiskCapacityMb = snap.DiskCapacityMb;
            fw.LastLiveUsersCount = snap.LiveUsersCount;
            fw.ServicesJson = JsonSerializer.Serialize(snap.Services);
            fw.LicensesJson = JsonSerializer.Serialize(snap.Licenses);
            fw.CpuCoresJson = JsonSerializer.Serialize(snap.CpuCoresPercent);
            fw.ExtendedMibJson = JsonSerializer.Serialize(snap.ExtendedMib);

            foreach (var i in snap.Interfaces)
            {
                db.SophosInterfaceSnapshots.Add(new SophosInterfaceSnapshot
                {
                    FirewallId = fw.Id, IfIndex = i.IfIndex, Name = i.Name, Alias = i.Alias, IpAddress = i.IpAddress,
                    MacAddress = i.MacAddress, RoleHint = i.RoleHint, SpeedMbps = i.SpeedMbps, IsUp = i.IsUp,
                    CurrentRxMbps = i.RoleHint == "WAN" ? 142.6 : i.RoleHint == "LAN" ? 156.2 : 18.4,
                    CurrentTxMbps = i.RoleHint == "WAN" ? 38.1 : i.RoleHint == "LAN" ? 149.8 : 12.1,
                    RawInOctets = i.RawInOctets, RawOutOctets = i.RawOutOctets,
                    TotalRxGb = Math.Round(i.RawInOctets / 1073741824.0, 2),
                    TotalTxGb = Math.Round(i.RawOutOctets / 1073741824.0, 2),
                    InErrors = i.InErrors, OutErrors = i.OutErrors,
                    LastStateChangedAtUtc = now.AddDays(-3), UpdatedAtUtc = now.AddMinutes(-2)
                });
            }

            foreach (var t in snap.IpsecTunnels)
            {
                var up = t.StatusCode is 1 or 2;
                db.SophosIpsecTunnels.Add(new SophosIpsecTunnel
                {
                    FirewallId = fw.Id, ConnId = t.ConnId, TunnelName = t.TunnelName, Description = t.Description,
                    PolicyName = t.PolicyName, ConnMode = t.ConnMode, LocalGatewayPort = t.LocalGatewayPort,
                    ActiveSubTunnels = t.ActiveSubTunnels, StatusCode = t.StatusCode, IsActivated = t.IsActivated,
                    LastStatusChangedAtUtc = up ? now.AddDays(-2) : now.AddMinutes(-24),
                    LastConnectedAtUtc = up ? now.AddDays(-2) : now.AddDays(-1),
                    LastDisconnectedAtUtc = up ? null : now.AddMinutes(-24),
                    DisconnectCount24h = up ? 0 : 2, UpdatedAtUtc = now.AddMinutes(-2)
                });
            }

            // 24h of smooth telemetry history (every 30 min) for immediate rich charts
            for (var m = 24 * 60; m >= 0; m -= 30)
            {
                var at = now.AddMinutes(-m);
                var workHourBoost = PersianDateHelper.ToIranTime(at).Hour is >= 8 and <= 17 ? 22 : 4;
                var wave = Math.Sin(m / 95.0);
                var cpu = Math.Clamp((fw == fw1 ? 28 : 18) + workHourBoost * 0.55 + wave * 6, 4, 96);
                var ram = (fw == fw1 ? 60 : 54) + wave * 2;
                var wanRx = (fw == fw1 ? workHourBoost * 5.2 : workHourBoost * 1.8) + wave * 22;
                db.SophosTelemetrySnapshots.Add(new SophosTelemetrySnapshot
                {
                    FirewallId = fw.Id, CapturedAtUtc = at,
                    CpuAvgPercent = Math.Round(cpu, 1), RamPercent = Math.Round(ram, 1), DiskPercent = 42.8,
                    LiveUsersCount = Math.Max(2, (int)((fw == fw1 ? 28 : 6) + workHourBoost * 0.4 + wave * 4)),
                    TotalRxMbps = Math.Round(Math.Max(2, wanRx), 1), TotalTxMbps = Math.Round(Math.Max(1, wanRx * 0.28), 1),
                    HttpHits = snap.ExtendedMib.HttpHits - m * 540L,
                    MailHits = snap.ExtendedMib.SmtpHits - m * 4L,
                    ActiveIpsecCount = fw == fw1 ? 1 : 0, TotalIpsecCount = fw == fw1 ? 2 : 0
                });
            }
        }

        var finPc = await db.Computers.AsNoTracking().FirstOrDefaultAsync(c => c.MachineName == "PC-FIN-014", ct);
        var engPc = await db.Computers.AsNoTracking().FirstOrDefaultAsync(c => c.MachineName == "PC-ENG-003", ct);
        db.SophosArpMacEntries.AddRange(
            new SophosArpMacEntry { FirewallId = fw1.Id, IpAddress = "170.10.1.20", MacAddress = "00:50:56:A1:10:20", InterfaceName = "Port2", MatchedAssetName = "SRV-SQL-ERP", DeviceCategory = "Server", DepartmentName = "مرکز داده", Vendor = "VMware", IsAuthorized = true, FirstSeenAtUtc = now.AddDays(-30), LastSeenAtUtc = now.AddMinutes(-2) },
            new SophosArpMacEntry { FirewallId = fw1.Id, IpAddress = finPc?.IPv4Address ?? "170.10.0.48", MacAddress = finPc?.MacAddress ?? "8C:16:45:2B:91:0A", InterfaceName = "Port2", MatchedComputerId = finPc?.Id, MatchedAssetName = "PC-FIN-014", DeviceCategory = "Laptop", OwnerFullName = "سارا رضایی", DepartmentName = "مالی و حسابداری", Vendor = "Liteon / Intel", IsAuthorized = true, FirstSeenAtUtc = now.AddDays(-20), LastSeenAtUtc = now.AddMinutes(-2) },
            new SophosArpMacEntry { FirewallId = fw1.Id, IpAddress = "170.10.2.42", MacAddress = "A6:31:8C:9D:04:11", InterfaceName = "Port2", MatchedAssetName = "Galaxy-Unknown", DeviceCategory = "Mobile", Vendor = "سازنده ثبت‌نشده (OUI)", IsAuthorized = false, FirstSeenAtUtc = now.AddHours(-3), LastSeenAtUtc = now.AddMinutes(-4) }
        );

        db.SophosUserSessions.AddRange(
            new SophosUserSession { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "m.foroughi", IsOnline = true, CurrentIpAddress = "170.10.0.180", CurrentMacAddress = "F4:42:8F:88:21:09", OwnerFullName = "محمد فروغی‌فر", DepartmentName = "فناوری اطلاعات", AuthType = "SSL VPN", AuthMechanism = "AD-LDAP", LastLoginAtUtc = now.AddHours(-3), LastActivityAtUtc = now.AddMinutes(-4), LastBytesSent = 82_400_000, LastBytesReceived = 410_200_000 },
            new SophosUserSession { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "s.rezaei", IsOnline = true, CurrentIpAddress = finPc?.IPv4Address ?? "170.10.0.48", CurrentMacAddress = finPc?.MacAddress, MatchedComputerId = finPc?.Id, MatchedComputerName = "PC-FIN-014", OwnerFullName = "سارا رضایی", DepartmentName = "مالی و حسابداری", AuthType = "STAS (دامین خودکار)", AuthMechanism = "STAS", LastLoginAtUtc = now.AddHours(-5), LastActivityAtUtc = now.AddMinutes(-1), LastBytesSent = 12_100_000, LastBytesReceived = 94_500_000 },
            new SophosUserSession { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "a.moradi", IsOnline = false, CurrentIpAddress = engPc?.IPv4Address ?? "170.10.1.31", MatchedComputerId = engPc?.Id, MatchedComputerName = "PC-ENG-003", OwnerFullName = "علی مرادی", DepartmentName = "مهندسی تولید", AuthType = "Captive Portal", LastLoginAtUtc = now.AddDays(-1).AddHours(-6), LastLogoutAtUtc = now.AddDays(-1).AddHours(-1), LastActivityAtUtc = now.AddDays(-1).AddHours(-1) },
            new SophosUserSession { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "guest.vendor", IsOnline = false, CurrentIpAddress = "185.120.44.18", AuthType = "SSL VPN", FailedLoginCount24h = 5, LastFailedLoginAtUtc = now.AddMinutes(-40), LastActivityAtUtc = now.AddMinutes(-40), LastRawMessage = "User 'guest.vendor' failed to login because of wrong password" }
        );

        db.SophosUserLoginHistories.AddRange(
            new SophosUserLoginHistory { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "m.foroughi", EventStatus = "Online", IpAddress = "170.10.0.180", OwnerFullName = "محمد فروغی‌فر", DepartmentName = "فناوری اطلاعات", AuthType = "SSL VPN", LoginAtUtc = now.AddHours(-3), Message = "User 'm.foroughi' logged in successfully through SSL VPN" },
            new SophosUserLoginHistory { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "m.foroughi", EventStatus = "LoggedOut", IpAddress = "170.10.0.180", OwnerFullName = "محمد فروغی‌فر", DepartmentName = "فناوری اطلاعات", AuthType = "SSL VPN", LoginAtUtc = now.AddDays(-1).AddHours(-8), LogoutAtUtc = now.AddDays(-1).AddHours(-2), DurationMinutes = 360, BytesSent = 140_000_000, BytesReceived = 720_000_000, Message = "Session terminated" },
            new SophosUserLoginHistory { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "s.rezaei", EventStatus = "Online", IpAddress = finPc?.IPv4Address ?? "170.10.0.48", MatchedComputerId = finPc?.Id, MatchedComputerName = "PC-FIN-014", OwnerFullName = "سارا رضایی", DepartmentName = "مالی و حسابداری", AuthType = "STAS (دامین خودکار)", LoginAtUtc = now.AddHours(-5), Message = "STAS SSO login" },
            new SophosUserLoginHistory { FirewallId = fw1.Id, FirewallName = "Sophos100", Username = "a.moradi", EventStatus = "LoggedOut", IpAddress = engPc?.IPv4Address ?? "170.10.1.31", MatchedComputerId = engPc?.Id, MatchedComputerName = "PC-ENG-003", OwnerFullName = "علی مرادی", DepartmentName = "مهندسی تولید", AuthType = "Captive Portal", LoginAtUtc = now.AddDays(-1).AddHours(-6), LogoutAtUtc = now.AddDays(-1).AddHours(-1), DurationMinutes = 300, Message = "Logged out from captive portal" }
        );

        db.SophosEventLogs.AddRange(
            new SophosEventLog { FirewallId = fw1.Id, FirewallName = "Sophos100", Category = "IpsecDown", Severity = "Critical", TargetName = "HO-TO-BRANCH-QAZVIN", Message = "هشدار قطعی IPSec: تانل «HO-TO-BRANCH-QAZVIN» روی Sophos100 (پورت Port1) قطع شد!", OccurredAtUtc = now.AddMinutes(-24) },
            new SophosEventLog { FirewallId = fw1.Id, FirewallName = "Sophos100", Category = "Auth", Severity = "High", TargetName = "کاربر guest.vendor", Message = "هشدار امنیتی: ۵ تلاش ناموفق لاگین برای «guest.vendor» از IP 185.120.44.18 (ناشناس) روی Sophos100 ثبت شد.", OccurredAtUtc = now.AddMinutes(-40) },
            new SophosEventLog { FirewallId = fw2.Id, FirewallName = "Sophos30", Category = "ServiceDown", Severity = "High", TargetName = "موتور لاگ Garner", Message = "سرویس «موتور لاگ Garner» روی فایروال Sophos30 متوقف شد (متوقف (Stopped)).", IsAcknowledged = true, AcknowledgedBy = "admin", OccurredAtUtc = now.AddHours(-7) }
        );
        await db.SaveChangesAsync(ct);

        // ==================== 4. Default Security Blacklist Policies ====================
        db.SecurityBlacklistPolicies.AddRange(
            new SecurityBlacklistPolicy { RuleName = "ممنوعیت ابزارهای کنترل از راه دور متفرقه", RuleType = "Software", MatchKeywords = "AnyDesk, RustDesk, Ammyy, Supremo, Radmin", Severity = "Critical", ScorePenalty = 25, ExcludedDepartments = "فناوری اطلاعات", Description = "ابزارهای ریموت خارج از MeshCentral سازمان ممنوع هستند.", CreatedBy = "admin", CreatedAtUtc = now.AddDays(-30) },
            new SecurityBlacklistPolicy { RuleName = "ممنوعیت فیلترشکن و ابزارهای تونل‌زن", RuleType = "Software", MatchKeywords = "Psiphon, UltraSurf, Tor Browser, Windscribe, Hotspot Shield, ProtonVPN", Severity = "Critical", ScorePenalty = 25, Description = "هرگونه ابزار عبور از فایروال سازمانی ممنوع است.", CreatedBy = "admin", CreatedAtUtc = now.AddDays(-30) },
            new SecurityBlacklistPolicy { RuleName = "ممنوعیت نرم‌افزارهای اشتراک فایل P2P / تورنت", RuleType = "Software", MatchKeywords = "uTorrent, BitTorrent, qBittorrent", Severity = "High", ScorePenalty = 20, Description = "جلوگیری از مصرف پهنای باند و بدافزار از شبکه‌های P2P.", CreatedBy = "admin", CreatedAtUtc = now.AddDays(-30) },
            new SecurityBlacklistPolicy { RuleName = "ممنوعیت مجازی‌ساز دسکتاپ در واحدهای غیرتخصصی", RuleType = "Software", MatchKeywords = "VMware Workstation, VirtualBox, BlueStacks, NoxPlayer, LDPlayer", Severity = "Medium", ScorePenalty = 10, ExcludedDepartments = "فناوری اطلاعات, مهندسی", Description = "شبیه‌سازها و محیط‌های مجازی فقط در واحدهای IT و مهندسی مجازند.", CreatedBy = "admin", CreatedAtUtc = now.AddDays(-30) },
            new SecurityBlacklistPolicy { RuleName = "پایش زنده پروسس‌های تونل و ریموت ممنوعه", RuleType = "ServiceOrProcess", MatchKeywords = "anydesk, rustdesk, psiphon, windscribe, ultrasurf", Severity = "Critical", ScorePenalty = 25, ExcludedDepartments = "فناوری اطلاعات", Description = "در ممیزی عمیق WinRM اجرای زنده این پروسس‌ها بررسی می‌شود.", CreatedBy = "admin", CreatedAtUtc = now.AddDays(-30) }
        );
        await db.SaveChangesAsync(ct);

        // ==================== 5. Enrich Demo Fleet with DLP / Forbidden Software / Disk Wear ====================
        var sal = await db.Computers.Include(c => c.Security).Include(c => c.Softwares).FirstOrDefaultAsync(c => c.MachineName == "PC-SAL-011", ct);
        if (sal?.Security is not null)
        {
            sal.Security.ActiveCloudStorages = "Google Drive, AnyDesk";
            sal.Security.ActiveVpnTools = "Psiphon 3";
            sal.Security.ConnectedUsbDrivesCount = 1;
            sal.Softwares.Add(new InstalledSoftware { Name = "Psiphon 3", Version = "182", Publisher = "Psiphon Inc.", Signature = "psiphon-3-182" });
            sal.Softwares.Add(new InstalledSoftware { Name = "uTorrent Web", Version = "1.4", Publisher = "BitTorrent Inc.", Signature = "utorrent-web-14" });
        }

        var prd = await db.Computers.Include(c => c.Security).FirstOrDefaultAsync(c => c.MachineName == "PC-PRD-021", ct);
        if (prd?.Security is not null)
        {
            prd.Security.SuspiciousUploadDetected = true;
            prd.Security.TotalBytesSentToday = 4_800_000_000;
            prd.Security.SuspiciousProcessesInfo = "rclone.exe, AnyDesk.exe";
            prd.Security.ActiveCloudStorages = "MEGA, AnyDesk";
        }

        var fin19 = await db.Computers.Include(c => c.Security).FirstOrDefaultAsync(c => c.MachineName == "PC-FIN-019", ct);
        if (fin19?.Security is not null)
            fin19.Security.ActiveCloudStorages = "Dropbox";

        var eng07 = await db.Computers.Include(c => c.Security).FirstOrDefaultAsync(c => c.MachineName == "PC-ENG-007", ct);
        if (eng07?.Security is not null)
            eng07.Security.ActiveVirtualEnvironments = "VMware Workstation 17 Pro";

        var hr06 = await db.Computers.Include(c => c.Security).FirstOrDefaultAsync(c => c.MachineName == "PC-HR-006", ct);
        if (hr06?.Security is not null)
            hr06.Security.AntivirusUpToDate = false;

        await db.SaveChangesAsync(ct);

        // Seed deep disk snapshots on computers that have disks (critical/warning/healthy mix)
        var allDisks = await db.Disks.Include(d => d.Computer).ToListAsync(ct);
        foreach (var d in allDisks)
        {
            var name = d.Computer?.MachineName ?? "";
            var isBadPrd = name == "PC-PRD-021";
            var isWornQc = name == "PC-QC-004";
            var isLowSpaceFin = name == "PC-FIN-019";
            var life = isWornQc ? 7 : isBadPrd ? 40 : 96;
            var media = d.InterfaceType?.Contains("NVMe", StringComparison.OrdinalIgnoreCase) == true ? "NVMe" : d.IsSsd ? "SSD" : "HDD";

            db.DiskHealthSnapshots.Add(new DiskHealthSnapshot
            {
                ComputerId = d.ComputerId, DeviceId = "0", Model = d.Model, MediaType = media,
                EstimatedLifeRemainingPercent = life, WearPercent = 100 - life,
                TemperatureCelsius = isWornQc ? 63 : isBadPrd ? 51 : 38,
                SmartStatus = isBadPrd ? "PredFail" : isWornQc ? "Warning" : "OK",
                IsBootDrive = true, TotalSizeGb = d.SizeGB,
                DriveCFreeGb = isLowSpaceFin ? 6.4 : 142.5,
                DriveCFreePercent = isLowSpaceFin ? 2.7 : 59.2,
                ReadErrorsTotal = isBadPrd ? 1420 : 0, WriteErrorsTotal = isBadPrd ? 88 : 0,
                SnapshotDateUtc = now.AddMinutes(-15)
            });
            if (isBadPrd) { d.SmartStatus = "PredFail"; d.HealthPercent = 40; }
            if (isWornQc) { d.SmartStatus = "Warning"; d.HealthPercent = 7; d.TemperatureC = 63; }
            if (isLowSpaceFin) d.FreePercent = 3;
        }
        await db.SaveChangesAsync(ct);

        // ==================== 6. Run the REAL Evaluation Engine for every seeded client ====================
        var allIds = await db.Computers.Select(c => c.Id).ToListAsync(ct);
        foreach (var id in allIds)
        {
            var pc = await SecurityEvaluationEngine.WithGraph(db.Computers).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (pc is null) continue;
            if (pc.Security is not null) pc.Security.Score = SecurityPostureAnalyzer.ComputeBaselineScore(pc.Security);
            var snaps = await db.DiskHealthSnapshots.AsNoTracking().Where(s => s.ComputerId == id).ToListAsync(ct);
            AgentInventoryReportDto.DiagnosticsPayloadDto? diag = snaps.Count == 0 ? null : new AgentInventoryReportDto.DiagnosticsPayloadDto
            {
                SystemDriveFreeGb = snaps[0].DriveCFreeGb,
                SystemDriveFreePercent = snaps[0].DriveCFreePercent,
                Disks = snaps.Select(s => new AgentInventoryReportDto.DiskDiagnosticDto(
                    s.DeviceId, s.Model, s.MediaType, s.Model, s.TotalSizeGb,
                    s.SmartStatus is "PredFail" or "Unhealthy" ? 2 : s.SmartStatus == "Warning" ? 1 : 0,
                    s.SmartStatus == "PredFail", s.WearPercent, s.EstimatedLifeRemainingPercent,
                    s.TemperatureCelsius, s.ReadErrorsTotal, s.WriteErrorsTotal, s.IsBootDrive)).ToList()
            };
            await SecurityEvaluationEngine.EvaluateInContextAsync(db, pc, diag, now, "Seed", ct);
            // Clear the just-written per-hour snapshots so the seeded timestamps (-15m) stay intact
            var dupSnaps = db.DiskHealthSnapshots.Local.Where(s => s.SnapshotDateUtc == now).ToList();
            foreach (var dup in dupSnaps) db.Entry(dup).State = EntityState.Detached;
            await db.SaveChangesAsync(ct);
        }

        logger.LogInformation("داده‌های اولیه فاز ۲ گروه ۲ (ESXi، بارهای کاری، Sophos، سیاست‌های DLP و سلامت سخت‌افزار) ساخته شد.");
    }
}
