using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Services;

namespace Shenasname.Infrastructure.Persistence;

public static partial class DbInitializer
{
    private static async Task<bool> SqliteTableExistsAsync(ShenasnameDbContext db, string tableName, CancellationToken ct)
    {
        var conn = db.Database.GetDbConnection();
        var wasClosed = conn.State == System.Data.ConnectionState.Closed;
        if (wasClosed) await conn.OpenAsync(ct);
        try
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name=$name";
            var p = cmd.CreateParameter();
            p.ParameterName = "$name";
            p.Value = tableName;
            cmd.Parameters.Add(p);
            var result = await cmd.ExecuteScalarAsync(ct);
            return Convert.ToInt32(result) > 0;
        }
        finally
        {
            if (wasClosed) await conn.CloseAsync();
        }
    }

    private static async Task SeedPhase2DemoAsync(ShenasnameDbContext db, IServiceProvider services, ILogger logger, CancellationToken ct)
    {
        if (await db.NetworkSwitches.AnyAsync(ct)) return;
        var now = DateTime.UtcNow;

        // Ensure existing demo NOC user has Phase 2 network permissions (idempotent).
        var noc = await db.AppUsers.Include(u => u.Permissions).FirstOrDefaultAsync(u => u.Username == "noc", ct);
        if (noc is not null)
        {
            var have = noc.Permissions.Select(p => p.PermissionKey).ToHashSet();
            foreach (var key in new[]
            {
                AppPermissions.ViewNetworkRadar, AppPermissions.ManageNetworkRadar,
                AppPermissions.ViewIpam, AppPermissions.ManageIpam,
                AppPermissions.ViewSwitches, AppPermissions.ManageSwitches,
                AppPermissions.ViewMikrotik, AppPermissions.ViewTopology,
                AppPermissions.ViewHardwareReports, AppPermissions.ViewSecurityCenter
            })
            {
                if (have.Add(key)) db.AppUserPermissions.Add(new AppUserPermission { AppUserId = noc.Id, PermissionKey = key });
            }
        }

        // --- Subnets ---
        if (!await db.SubnetConfigs.AnyAsync(ct))
        {
            foreach (var s in IpamDefaults.Defaults)
            {
                db.SubnetConfigs.Add(new SubnetConfig
                {
                    Id = s.Id, Title = s.Title, PrefixesJson = JsonSerializer.Serialize(s.Prefixes),
                    Cidr = 24, GatewayIp = s.GatewayIp, Category = (int)s.Category, Icon = s.Icon, Color = s.Color
                });
            }
        }

        // --- UPS ---
        db.UpsDevices.AddRange(
            new UpsDevice { UpsCode = "UPS-DC-01", Brand = "APC", ModelSerial = "Smart-UPS SRT 10kVA / 3SRT10KXLI", PowerKva = "10", IpAddress = "170.10.2.10", Location = "اتاق سرور مرکزی", BatteryCount = 16, DeviceStatus = "فعال", EnvironmentTemp = "21°C", FireAlarm = "دارد", TempControlSystem = "چیلر مینی", IsOnline = true },
            new UpsDevice { UpsCode = "UPS-ENG-01", Brand = "فاراتل (Faratel)", ModelSerial = "Gama 6kVA", PowerKva = "6", Location = "سالن مهندسی و تولید", BatteryCount = 20, DeviceStatus = "فعال", EnvironmentTemp = "26°C", IsOnline = true },
            new UpsDevice { UpsCode = "UPS-CCTV-01", Brand = " Eaton", ModelSerial = "9PX 3000i", PowerKva = "3", Location = "اتاق حراست مرکزی", BatteryCount = 8, DeviceStatus = "فعال", EnvironmentTemp = "23°C", IsOnline = true }
        );

        // --- Switches (Core -> Distribution -> Access) ---
        var switches = new[]
        {
            new NetworkSwitch { SwitchCode = "SW-CORE-01", SwitchName = "Core-SW-01-DC", Brand = "Cisco", Model = "Catalyst C9300-48P", IpAddress = "170.10.2.1", MacAddress = "00:1B:0D:11:00:01", Location = "اتاق سرور مرکزی", SwitchRole = "Core", UpsCode = "UPS-DC-01", LinkType = "Fiber", TotalPorts = 48, ActivePorts = 34, LanPortsCount = 40, FiberPortsCount = 8, CpuUsage = 18, Temperature = 41, PoeTotalBudgetWatts = 740, PoeConsumedWatts = 215, PoeRemainingWatts = 525, PoEStatus = "فعال (215W از 740W)", SnmpEnabled = true, LastKnownOnline = true, LastLatencyMs = 1, IosVersion = "Cisco IOS XE 17.12.3", SysUptime = "84d 06:12:44", MapX = 50, MapY = 18 },
            new NetworkSwitch { SwitchCode = "SW-DIST-01", SwitchName = "Dist-SW-01-Office", Brand = "Cisco", Model = "Catalyst C9300-24T", IpAddress = "170.10.2.2", MacAddress = "00:1B:0D:11:00:02", Location = "ساختمان اداری — طبقه ۱", SwitchRole = "Distribution", ParentSwitchCode = "SW-CORE-01", ParentSwitchIp = "170.10.2.1", LocalUplinkPort = "Te1/1/1", RemoteUplinkPort = "Te1/1/1", LinkType = "Fiber", UpsCode = "UPS-DC-01", TotalPorts = 24, ActivePorts = 19, LanPortsCount = 20, FiberPortsCount = 4, CpuUsage = 12, Temperature = 38, SnmpEnabled = true, LastKnownOnline = true, LastLatencyMs = 2, MapX = 25, MapY = 45 },
            new NetworkSwitch { SwitchCode = "SW-DIST-02", SwitchName = "Dist-SW-02-Plant", Brand = "Cisco", Model = "Catalyst C9300-24T", IpAddress = "170.10.2.3", MacAddress = "00:1B:0D:11:00:03", Location = "سالن مهندسی و تولید", SwitchRole = "Distribution", ParentSwitchCode = "SW-CORE-01", ParentSwitchIp = "170.10.2.1", LocalUplinkPort = "Te1/1/1", RemoteUplinkPort = "Te1/1/2", LinkType = "Fiber", UpsCode = "UPS-ENG-01", TotalPorts = 24, ActivePorts = 0, LanPortsCount = 20, FiberPortsCount = 4, CpuUsage = null, Temperature = null, SnmpEnabled = true, LastKnownOnline = false, LastLatencyMs = 0, MapX = 75, MapY = 45 },
            new NetworkSwitch { SwitchCode = "SW-ACC-01", SwitchName = "Acc-SW-01-ICT-Fin", Brand = "Cisco", Model = "C9200L-24P-4G", IpAddress = "170.10.2.11", MacAddress = "F4:CF:2E:22:10:11", Location = "ساختمان اداری — اتاق ICT و مالی", SwitchRole = "Access", ParentSwitchCode = "SW-DIST-01", ParentSwitchIp = "170.10.2.2", LocalUplinkPort = "Gi1/1/1", RemoteUplinkPort = "Gi1/0/1", LinkType = "Fiber", UpsCode = "UPS-DC-01", TotalPorts = 24, ActivePorts = 18, LanPortsCount = 20, FiberPortsCount = 4, PoeTotalBudgetWatts = 370, PoeConsumedWatts = 96, PoeRemainingWatts = 274, CpuUsage = 9, Temperature = 36, SnmpEnabled = true, LastKnownOnline = true, LastLatencyMs = 3, MapX = 12, MapY = 72 },
            new NetworkSwitch { SwitchCode = "SW-ACC-02", SwitchName = "Acc-SW-02-Sales-HR", Brand = "Cisco", Model = "C9200L-24P-4G", IpAddress = "170.10.2.12", MacAddress = "F4:CF:2E:22:10:12", Location = "ساختمان اداری — فروش و منابع انسانی", SwitchRole = "Access", ParentSwitchCode = "SW-DIST-01", ParentSwitchIp = "170.10.2.2", LocalUplinkPort = "Gi1/1/1", RemoteUplinkPort = "Gi1/0/2", LinkType = "Copper", UpsCode = "UPS-DC-01", TotalPorts = 24, ActivePorts = 14, LanPortsCount = 20, FiberPortsCount = 4, PoeTotalBudgetWatts = 370, PoeConsumedWatts = 72, PoeRemainingWatts = 298, CpuUsage = 7, Temperature = 35, SnmpEnabled = true, LastKnownOnline = true, LastLatencyMs = 3, MapX = 36, MapY = 72 },
            new NetworkSwitch { SwitchCode = "SW-ACC-03", SwitchName = "Acc-SW-03-Engineering", Brand = "Ubiquiti", Model = "USW-Pro-24-PoE", IpAddress = "170.10.2.13", MacAddress = "74:83:C2:33:20:13", Location = "سالن مهندسی و تولید — رک ۲", SwitchRole = "Access", ParentSwitchCode = "SW-DIST-02", ParentSwitchIp = "170.10.2.3", LocalUplinkPort = "SFP+1", RemoteUplinkPort = "Gi1/0/3", LinkType = "Fiber", UpsCode = "UPS-ENG-01", TotalPorts = 24, ActivePorts = 16, LanPortsCount = 22, FiberPortsCount = 2, SnmpEnabled = true, LastKnownOnline = true, LastLatencyMs = 4, MapX = 64, MapY = 72 },
            new NetworkSwitch { SwitchCode = "SW-ACC-04", SwitchName = "Acc-SW-04-QC-Line", Brand = "TP-Link", Model = "TL-SG2428P JetStream", IpAddress = "170.10.2.14", MacAddress = "E8:94:F6:44:30:14", Location = "سالن مهندسی و تولید — خط QC", SwitchRole = "Access", ParentSwitchCode = "SW-DIST-02", ParentSwitchIp = "170.10.2.3", LocalUplinkPort = "SFP1", RemoteUplinkPort = "Gi1/0/4", LinkType = "Copper", UpsCode = "UPS-ENG-01", TotalPorts = 28, ActivePorts = 12, LanPortsCount = 24, FiberPortsCount = 4, SnmpEnabled = true, LastKnownOnline = true, LastLatencyMs = 5, MapX = 88, MapY = 72 },
            new NetworkSwitch { SwitchCode = "SW-CCTV-01", SwitchName = "Acc-SW-CCTV-Guard", Brand = "Hikvision", Model = "DS-3E0526P-E PoE", IpAddress = "170.10.2.21", MacAddress = "C0:56:E3:55:40:21", Location = "اتاق حراست مرکزی", SwitchRole = "Access", ParentSwitchCode = "SW-CORE-01", ParentSwitchIp = "170.10.2.1", LocalUplinkPort = "Gi0/25", RemoteUplinkPort = "Gi1/0/24", LinkType = "Fiber", UpsCode = "UPS-CCTV-01", TotalPorts = 26, ActivePorts = 17, LanPortsCount = 24, FiberPortsCount = 2, PoeTotalBudgetWatts = 370, PoeConsumedWatts = 168, PoeRemainingWatts = 202, SnmpEnabled = true, LastKnownOnline = true, LastLatencyMs = 2, MapX = 50, MapY = 45 }
        };
        db.NetworkSwitches.AddRange(switches);
        await db.SaveChangesAsync(ct);

        // --- MikroTik Antennas (3 PtP links; MT-PLANT-02B offline to demonstrate root-cause analysis) ---
        var antennas = new[]
        {
            new MikrotikAntenna { IdentityName = "MT-HQ-01A", Model = "Wireless Wire (RBwAPG-60ad)", FormFactor = "Outdoor PtP", IpAddress = "170.10.2.31", MacAddress = "D4:CA:6D:10:00:1A", RouterOsVersion = "7.16.2", Ssid = "OGHAB-HQ-PLANT", WirelessMode = "bridge", FrequencyMhz = 58320, ChannelWidth = "2160MHz", WirelessBand = "60GHz", SignalStrengthDbm = -56, NoiseFloorDbm = -96, SnrDb = 40, CcqPercent = 98, TxRateMbps = "2310Mbps", RxRateMbps = "2310Mbps", PeerAntennaIp = "170.10.2.32", PeerAntennaName = "MT-PLANT-01B", PeerMacAddress = "D4:CA:6D:10:00:1B", LinkDistanceKm = "0.35", SwitchCode = "SW-CORE-01", SwitchPort = "Gi1/0/20", Location = "اتاق سرور مرکزی — بام اداری", CpuLoadPercent = 12, MemoryUsagePercent = 28, TemperatureC = 44, Voltage = "24.1V", IsOnline = true, LastSeenAtUtc = now.AddMinutes(-2) },
            new MikrotikAntenna { IdentityName = "MT-PLANT-01B", Model = "Wireless Wire (RBwAPG-60ad)", FormFactor = "Outdoor PtP", IpAddress = "170.10.2.32", MacAddress = "D4:CA:6D:10:00:1B", RouterOsVersion = "7.16.2", Ssid = "OGHAB-HQ-PLANT", WirelessMode = "station-bridge", FrequencyMhz = 58320, ChannelWidth = "2160MHz", WirelessBand = "60GHz", SignalStrengthDbm = -58, NoiseFloorDbm = -95, SnrDb = 37, CcqPercent = 97, TxRateMbps = "2310Mbps", RxRateMbps = "2310Mbps", PeerAntennaIp = "170.10.2.31", PeerAntennaName = "MT-HQ-01A", PeerMacAddress = "D4:CA:6D:10:00:1A", LinkDistanceKm = "0.35", SwitchCode = "SW-DIST-02", SwitchPort = "Gi1/0/20", Location = "سالن مهندسی و تولید — دکل شرقی", CpuLoadPercent = 14, MemoryUsagePercent = 29, TemperatureC = 46, Voltage = "24.0V", IsOnline = true, LastSeenAtUtc = now.AddMinutes(-2) },
            new MikrotikAntenna { IdentityName = "MT-HQ-02A", Model = "LHG XL 5 ac (RBLHGG-5acD-XL)", FormFactor = "Dish PtP", IpAddress = "170.10.2.33", MacAddress = "74:4D:28:20:00:2A", RouterOsVersion = "7.15.3", Ssid = "OGHAB-HQ-CUSTOMS", WirelessMode = "bridge", FrequencyMhz = 5180, ChannelWidth = "80MHz", WirelessBand = "5GHz-ac", SignalStrengthDbm = -62, NoiseFloorDbm = -97, SnrDb = 35, CcqPercent = 94, TxRateMbps = "650Mbps", RxRateMbps = "650Mbps", PeerAntennaIp = "170.10.2.34", PeerAntennaName = "MT-CUSTOMS-02B", PeerMacAddress = "74:4D:28:20:00:2B", LinkDistanceKm = "2.80", SwitchCode = "SW-CORE-01", SwitchPort = "Gi1/0/21", Location = "اتاق سرور مرکزی — دکل غربی", CpuLoadPercent = 18, MemoryUsagePercent = 31, TemperatureC = 41, Voltage = "23.8V", IsOnline = true, LastSeenAtUtc = now.AddMinutes(-4) },
            new MikrotikAntenna { IdentityName = "MT-CUSTOMS-02B", Model = "LHG XL 5 ac (RBLHGG-5acD-XL)", FormFactor = "Dish PtP", IpAddress = "170.10.2.34", MacAddress = "74:4D:28:20:00:2B", RouterOsVersion = "7.15.3", Ssid = "OGHAB-HQ-CUSTOMS", WirelessMode = "station-bridge", FrequencyMhz = 5180, ChannelWidth = "80MHz", WirelessBand = "5GHz-ac", SignalStrengthDbm = -65, NoiseFloorDbm = -96, SnrDb = 31, CcqPercent = 91, TxRateMbps = "585Mbps", RxRateMbps = "585Mbps", PeerAntennaIp = "170.10.2.33", PeerAntennaName = "MT-HQ-02A", PeerMacAddress = "74:4D:28:20:00:2A", LinkDistanceKm = "2.80", SwitchCode = "SW-CCTV-01", SwitchPort = "Gi0/24", Location = "دفتر گمرک — پشت‌بام", CpuLoadPercent = 21, MemoryUsagePercent = 33, TemperatureC = 43, Voltage = "23.9V", IsOnline = true, LastSeenAtUtc = now.AddMinutes(-4) },
            new MikrotikAntenna { IdentityName = "MT-HQ-03A", Model = "SXTsq 5 ac (RBSXTsqG-5acD)", FormFactor = "CPE PtP", IpAddress = "170.10.2.35", MacAddress = "48:8F:5A:30:00:3A", RouterOsVersion = "7.16.1", Ssid = "OGHAB-HQ-WAREHOUSE", WirelessMode = "bridge", FrequencyMhz = 5260, ChannelWidth = "40MHz", WirelessBand = "5GHz-ac", SignalStrengthDbm = -68, NoiseFloorDbm = -95, SnrDb = 27, CcqPercent = 89, TxRateMbps = "300Mbps", RxRateMbps = "300Mbps", PeerAntennaIp = "170.10.2.36", PeerAntennaName = "MT-WH-03B", PeerMacAddress = "48:8F:5A:30:00:3B", LinkDistanceKm = "1.10", SwitchCode = "SW-CORE-01", SwitchPort = "Gi1/0/22", Location = "ساختمان اداری — دکل شمالی", CpuLoadPercent = 9, MemoryUsagePercent = 24, TemperatureC = 39, Voltage = "24.0V", IsOnline = true, LastSeenAtUtc = now.AddMinutes(-6) },
            new MikrotikAntenna { IdentityName = "MT-WH-03B", Model = "SXTsq 5 ac (RBSXTsqG-5acD)", FormFactor = "CPE PtP", IpAddress = "170.10.2.36", MacAddress = "48:8F:5A:30:00:3B", RouterOsVersion = "7.16.1", Ssid = "OGHAB-HQ-WAREHOUSE", WirelessMode = "station-bridge", FrequencyMhz = 5260, ChannelWidth = "40MHz", WirelessBand = "5GHz-ac", SignalStrengthDbm = null, NoiseFloorDbm = null, SnrDb = null, CcqPercent = null, TxRateMbps = null, RxRateMbps = null, PeerAntennaIp = "170.10.2.35", PeerAntennaName = "MT-HQ-03A", PeerMacAddress = "48:8F:5A:30:00:3A", LinkDistanceKm = "1.10", SwitchCode = "SW-ACC-04", SwitchPort = "Gi0/23", Location = "انبار مواد اولیه — دکل", IsOnline = false, LastSeenAtUtc = now.AddHours(-2) }
        };
        db.MikrotikAntennas.AddRange(antennas);
        await db.SaveChangesAsync(ct);

        // --- NVRs & Cameras ---
        db.NvrDevices.AddRange(
            new NvrDevice { Brand = "Hikvision", Model = "DS-7732NI-K4/16P", IpLan1 = "170.20.0.5", IpLan2 = "192.168.20.5", MacAddress = "C0:56:E3:66:00:05", SwitchCode = "SW-CCTV-01", Location = "اتاق حراست مرکزی", IsOnline = true },
            new NvrDevice { Brand = "Dahua", Model = "NVR5232-EI", IpLan1 = "170.20.0.6", MacAddress = "3C:40:4F:66:00:06", SwitchCode = "SW-CCTV-01", Location = "دفتر گمرک", IsOnline = true }
        );
        (string Name, string Brand, string Model, string Ip, string Mac, string Sw, string Nvr, string Loc, bool Customs, bool Online, double X, double Y)[] cams =
        [
            ("CAM-ENTRANCE-01", "Hikvision", "DS-2CD2143G2-I", "170.20.0.11", "C0:56:E3:11:00:11", "SW-CCTV-01", "170.20.0.5", "ورودی اصلی کارخانه", false, true, 50, 94),
            ("CAM-PARKING-02", "Hikvision", "DS-2CD2T47G2-L", "170.20.0.12", "C0:56:E3:11:00:12", "SW-CCTV-01", "170.20.0.5", "پارکینگ پرسنل", false, true, 82, 88),
            ("CAM-SERVER-03", "Hikvision", "DS-2CD2143G2-IU", "170.20.0.13", "C0:56:E3:11:00:13", "SW-CCTV-01", "170.20.0.5", "اتاق سرور مرکزی", false, true, 50, 28),
            ("CAM-LINE-01", "Dahua", "IPC-HDW2449T-S-IL", "170.20.0.21", "3C:40:4F:22:00:21", "SW-ACC-03", "170.20.0.5", "سالن مهندسی و تولید — خط ۱", false, true, 70, 55),
            ("CAM-LINE-02", "Dahua", "IPC-HFW2441S-S", "170.20.0.22", "3C:40:4F:22:00:22", "SW-ACC-04", "170.20.0.5", "سالن مهندسی و تولید — خط QC", false, true, 84, 62),
            ("CAM-CUSTOMS-01", "Hikvision", "DS-2CD2387G2-LU", "170.20.0.31", "E8:A0:ED:33:00:31", "SW-CCTV-01", "170.20.0.6", "دفتر گمرک — باجه ۱", true, true, 18, 30),
            ("CAM-CUSTOMS-02", "Hikvision", "DS-2DE3A404IW-DE", "170.20.0.32", "E8:A0:ED:33:00:32", "SW-CCTV-01", "170.20.0.6", "دفتر گمرک — حیاط", true, false, 12, 18)
        ];
        foreach (var c in cams)
            db.CameraDevices.Add(new CameraDevice
            {
                CameraName = c.Name, Brand = c.Brand, Model = c.Model, IpAddress = c.Ip, MacAddress = c.Mac,
                SwitchCode = c.Sw, NvrStorage = c.Nvr, Location = c.Loc, IsCustoms = c.Customs, IsOnline = c.Online,
                Resolution = "4MP (2688×1520)", CameraType = c.Model.Contains("2DE") ? "PTZ Speed Dome" : "Bullet/Dome",
                Lens = "2.8mm", NightVision = "ColorVu / IR 30m", MapX = c.X, MapY = c.Y, LastSeenAtUtc = c.Online ? now.AddMinutes(-3) : now.AddHours(-5)
            });

        // --- Printers & VoIP ---
        db.NetworkPrinters.AddRange(
            new NetworkPrinter { PrinterName = "PRN-ICT-HP-M428", Manufacturer = "HP", Model = "LaserJet Pro MFP M428fdw", IpAddress = "170.10.2.41", MacAddress = "A0:D3:C1:41:00:41", SwitchCode = "SW-ACC-01", DepartmentName = "فناوری اطلاعات", Location = "اتاق ICT", BlackTonerLevel = 64, DrumLifeLevel = 78, TotalPageCount = 48210, Status = "Ready" },
            new NetworkPrinter { PrinterName = "PRN-FIN-CANON-445", Manufacturer = "Canon", Model = "i-SENSYS MF445dw", IpAddress = "170.10.2.42", MacAddress = "88:87:17:42:00:42", SwitchCode = "SW-ACC-01", DepartmentName = "مالی و حسابداری", Location = "واحد مالی", BlackTonerLevel = 18, DrumLifeLevel = 52, TotalPageCount = 91340, Status = "Ready" },
            new NetworkPrinter { PrinterName = "PRN-ENG-XEROX-C315", Manufacturer = "Xerox", Model = "VersaLink C315", IpAddress = "170.10.2.43", MacAddress = "00:1B:A9:43:00:43", SwitchCode = "SW-ACC-03", DepartmentName = "مهندسی تولید", Location = "دفتر فنی مهندسی", IsColor = true, BlackTonerLevel = 71, CyanTonerLevel = 55, MagentaTonerLevel = 22, YellowTonerLevel = 60, TotalPageCount = 31200, Status = "Ready" }
        );
        (string Ext, string? Code, string Name, string Dept, string Ip, string Mac, string Model, string Reg, string Sw)[] phones =
        [
            ("201", "822230", "محمد فروغی‌فر", "فناوری اطلاعات", "170.10.150.21", "80:5E:C0:01:00:21", "SIP-T46S", "Registered", "SW-ACC-01"),
            ("202", "822241", "کارشناس NOC", "فناوری اطلاعات", "170.10.150.22", "80:5E:C0:01:00:22", "SIP-T43U", "Registered", "SW-ACC-01"),
            ("301", "421105", "سارا رضایی", "مالی و حسابداری", "170.10.150.31", "80:5E:C0:01:00:31", "SIP-T31P", "Registered", "SW-ACC-01"),
            ("401", "421318", "حسین کریمی", "بازرگانی و فروش", "170.10.150.41", "80:5E:C0:01:00:41", "SIP-T33G", "Registered", "SW-ACC-02"),
            ("501", "421210", "علی مرادی", "مهندسی تولید", "170.10.150.51", "80:5E:C0:01:00:51", "SIP-T48U", "Registered", "SW-ACC-03"),
            ("601", "421402", "نگار احمدی", "کنترل کیفیت", "170.10.150.61", "80:5E:C0:01:00:61", "SIP-T31P", "Unregistered", "SW-ACC-04")
        ];
        foreach (var p in phones)
            db.VoipPhones.Add(new VoipPhone
            {
                Extension = p.Ext, PersonnelCode = p.Code, FullName = p.Name, Department = p.Dept, IpAddress = p.Ip,
                MacAddress = p.Mac, Model = p.Model, RegistrationStatus = p.Reg, SwitchCode = p.Sw,
                PhysicalLocation = p.Dept, LatencyMs = p.Reg == "Registered" ? 3 : null, LastSeenAtUtc = now.AddMinutes(-4)
            });

        // --- Manual reservations ---
        db.IpReservations.AddRange(
            new IpReservation { TargetKey = "170.10.0.250", ReservedBy = "admin", Note = "پرینتر جدید تحویل‌شده مالی (در انتظار نصب)", ReservedAtUtc = now.AddDays(-2) },
            new IpReservation { TargetKey = "170.10.10.99", ReservedBy = "admin", Note = "سرور بکاپ Veeam جدید", ReservedAtUtc = now.AddDays(-1) }
        );

        await db.SaveChangesAsync(ct);

        // --- Radar: initial simulated discovery observations built directly from seeded assets ---
        var obs = new List<DiscoveredNetworkObservation>();
        foreach (var c in await db.Computers.AsNoTracking().Where(c => c.IPv4Address != null && c.MacAddress != null).ToListAsync(ct))
            if ((now - c.LastSeenAtUtc).TotalMinutes < 30)
                obs.Add(new DiscoveredNetworkObservation(c.MacAddress!, c.IPv4Address, c.MachineName, "SW-ACC-01", "Gi1/0/5", null, null, null, "Agent+ARP", [445, 3389], null, null, null));
        foreach (var s in switches.Where(s => s.LastKnownOnline != false && s.IpAddress != null && s.MacAddress != null))
            obs.Add(new DiscoveredNetworkObservation(s.MacAddress!, s.IpAddress, s.SwitchName, s.ParentSwitchCode, s.LocalUplinkPort, null, null, null, "SNMP-CDP", [22, 80], null, s.Brand, null));
        foreach (var m in antennas.Where(m => m.IsOnline && m.MacAddress != null))
            obs.Add(new DiscoveredNetworkObservation(m.MacAddress!, m.IpAddress, m.IdentityName, m.SwitchCode, m.SwitchPort, null, null, null, "SNMP-LLDP", [8291, 80], null, "RouterOS", null));
        foreach (var c in cams.Where(c => c.Online))
            obs.Add(new DiscoveredNetworkObservation(c.Mac, c.Ip, c.Name, c.Sw, "Gi1/0/8", null, null, null, "ONVIF+ARP", [554, 8000], null, c.Brand, null));
        foreach (var p in phones.Where(p => p.Reg == "Registered"))
            obs.Add(new DiscoveredNetworkObservation(p.Mac, p.Ip, $"SIP-{p.Ext}", p.Sw, null, null, null, null, "DHCP-SIP", [5060], null, "Yealink SIP", null));
        obs.Add(new DiscoveredNetworkObservation("A2:7C:91:4E:12:B8", "170.10.0.214", "Galaxy-S24-Ultra", null, null, "AP-OFFICE-02", -61, null, "WiFi-Controller", [62078], null, null, null));
        obs.Add(new DiscoveredNetworkObservation("D6:31:08:FA:90:11", "170.10.0.219", "DESKTOP-X9K2Q", "SW-ACC-02", "Gi1/0/19", null, null, null, "Switch-FDB", [445, 3389], null, null, null));
        obs.Add(new DiscoveredNetworkObservation("BC:AD:28:77:19:04", "170.20.0.188", null, "SW-CCTV-01", "Gi1/0/14", null, null, null, "Switch-FDB", [554, 8000], null, "Hikvision DS-2CD2143", null));

        var known = await db.NetworkDiscoveredDevices.Select(d => d.MacAddress).ToListAsync(ct);
        var knownSet = known.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var whitelist = (await NetworkRadarService.BuildMasterWhitelistAsync(db, now, ct))
            .ToDictionary(w => w.NormalizedMac, w => w, StringComparer.OrdinalIgnoreCase);

        // Seed one approved mobile device so Guest/Authorized tabs have data too.
        db.AuthorizedNetworkDevices.Add(new AuthorizedNetworkDevice
        {
            MacAddress = "F4:42:8F:88:21:09", DeviceName = "گوشی همراه محمد فروغی‌فر", DeviceCategory = "Mobile",
            ExpectedIp = "170.10.0.180", Vendor = "Samsung", ModelHint = "Samsung SM-S918B", OwnerPersonnelCode = "822230",
            OwnerFullName = "محمد فروغی‌فر", DepartmentName = "فناوری اطلاعات", ApprovedBy = "admin", CreatedAtUtc = now.AddDays(-10)
        });
        obs.Add(new DiscoveredNetworkObservation("F4:42:8F:88:21:09", "170.10.0.180", "Galaxy-S23-Ultra", null, null, "AP-OFFICE-01", -52, null, "WiFi", [62078], "samsung", null, null));
        await db.SaveChangesAsync(ct);

        foreach (var o in obs)
        {
            var mac = o.MacAddress;
            if (!knownSet.Add(mac)) continue;
            var analysis = Core.Common.MacAnalyzer.AnalyzeDevice(o.MacAddress, o.Hostname, o.OpenPorts, o.VendorHintFromDhcp, o.FingerprintBanner, null);
            whitelist.TryGetValue(mac, out var wl);
            var status = NetworkRadarService.ResolveStatus(wl, o.IpAddress, now);
            db.NetworkDiscoveredDevices.Add(new NetworkDiscoveredDevice
            {
                MacAddress = mac, CurrentIpAddress = o.IpAddress, Hostname = o.Hostname,
                Vendor = analysis.Vendor, DeviceType = analysis.InferredDeviceType, ModelHint = analysis.ModelHint,
                IsRandomizedMac = analysis.IsRandomizedMac, AuthorizationStatus = status,
                WhitelistSource = wl?.SourceTable, ExpectedIp = wl?.ExpectedIp, MatchedAssetName = wl?.AssetName,
                OwnerPersonnelCode = wl?.OwnerPersonnelCode, OwnerFullName = wl?.OwnerFullName, DepartmentName = wl?.DepartmentName,
                ConnectedSwitchName = o.ConnectedSwitchName ?? o.ConnectedAccessPoint, ConnectedSwitchPort = o.ConnectedSwitchPort,
                ConnectedAccessPoint = o.ConnectedAccessPoint, SignalStrengthDbm = o.SignalStrengthDbm,
                OpenPortsSummary = o.OpenPorts is null ? null : string.Join(", ", o.OpenPorts),
                DiscoverySource = o.DiscoverySource, IsOnline = true, IsCritical = wl?.IsCritical ?? false,
                FirstSeenAtUtc = now.AddHours(-6), LastSeenAtUtc = now.AddMinutes(-3), LastStateChangeAtUtc = now.AddMinutes(-3)
            });
        }
        // One offline critical switch seen earlier (shows up in Critical Offline KPI)
        db.NetworkDiscoveredDevices.Add(new NetworkDiscoveredDevice
        {
            MacAddress = "00:1B:0D:11:00:03", CurrentIpAddress = "170.10.2.3", Hostname = "Dist-SW-02-Plant",
            Vendor = "Cisco", DeviceType = "Network", AuthorizationStatus = "Authorized", WhitelistSource = "Switches",
            ExpectedIp = "170.10.2.3", MatchedAssetName = "Dist-SW-02-Plant", DepartmentName = "سالن مهندسی و تولید",
            IsOnline = false, IsCritical = true, FirstSeenAtUtc = now.AddDays(-30), LastSeenAtUtc = now.AddMinutes(-42), LastStateChangeAtUtc = now.AddMinutes(-42)
        });
        db.DevicePresenceLogs.AddRange(
            new DevicePresenceLog { MacAddress = "A2:7C:91:4E:12:B8", DeviceName = "Galaxy-S24-Ultra", IpAddress = "170.10.0.214", EventType = "RogueDetected", LocationInfo = "AP-OFFICE-02", Details = "گوشی ناشناس با MAC تصادفی (Locally Administered) روی WiFi مهمان/اداری دیده شد.", OccurredAtUtc = now.AddMinutes(-18) },
            new DevicePresenceLog { MacAddress = "00:1B:0D:11:00:03", DeviceName = "Dist-SW-02-Plant", IpAddress = "170.10.2.3", EventType = "Offline", LocationInfo = "سالن مهندسی و تولید", Details = "سوئیچ توزیع سالن تولید پاسخ‌گو نیست؛ سوئیچ‌های Acc-SW-03 و Acc-SW-04 در وضعیت قطع زنجیره‌ای قرار گرفتند.", OccurredAtUtc = now.AddMinutes(-42) },
            new DevicePresenceLog { MacAddress = "F4:42:8F:88:21:09", DeviceName = "گوشی همراه محمد فروغی‌فر", IpAddress = "170.10.0.180", EventType = "Online", LocationInfo = "AP-OFFICE-01", Details = "اتصال موفق دستگاه مجاز به شبکه بی‌سیم.", OccurredAtUtc = now.AddMinutes(-8) }
        );
        await db.SaveChangesAsync(ct);
        logger.LogInformation("داده‌های اولیه فاز ۲ (شبکه، IPAM، سوئیچ، میکروتیک و توپولوژی) ساخته شد.");
        await SeedPhase2BDemoAsync(db, services, logger, ct);
    }
}
