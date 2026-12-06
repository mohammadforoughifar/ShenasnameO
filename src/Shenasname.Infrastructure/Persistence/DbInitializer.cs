using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Services;

namespace Shenasname.Infrastructure.Persistence;

public static partial class DbInitializer
{
    public static async Task InitializeAsync(
        IServiceProvider services,
        IConfiguration config,
        ILogger logger,
        CancellationToken ct = default)
    {
        var dbFactory = services.GetRequiredService<IDbContextFactory<ShenasnameDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var isDemo = string.Equals(config["App:Mode"], "Demo", StringComparison.OrdinalIgnoreCase);

        if (db.Database.IsSqlite())
        {
            var created = await db.Database.EnsureCreatedAsync(ct);
            if (!created)
            {
                // EnsureCreated does not evolve an existing schema. Demo SQLite is disposable scratch data:
                // if it predates Phase 2 (missing NetworkSwitches), recreate it so the model matches 1:1.
                // Production SQL Server always uses non-destructive EF MigrateAsync below.
                var hasPhase2 = await SqliteTableExistsAsync(db, "NetworkSwitches", ct) &&
                                await SqliteTableExistsAsync(db, "EsxiHosts", ct);
                if (!hasPhase2 && isDemo)
                {
                    logger.LogWarning("طرحواره دیتابیس دمو قدیمی است؛ بازسازی خودکار دیتابیس دمو برای ایجاد جداول کامل فاز ۲...");
                    Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
                    await db.Database.EnsureDeletedAsync(ct);
                    await db.Database.EnsureCreatedAsync(ct);
                }
            }
        }
        else
        {
            await db.Database.MigrateAsync(ct);
        }

        if (await db.AppUsers.AnyAsync(ct))
        {
            if (isDemo) await SeedPhase2DemoAsync(db, services, logger, ct);
            return;
        }

        if (!isDemo)
        {
            logger.LogWarning("پایگاه داده خالی است؛ در حالت عملیاتی داده نمونه درج نمی‌شود.");
            return;
        }

        logger.LogInformation("در حال ساخت داده‌های اولیه حالت دمو (پرسنل، کلاینت‌ها، خزانه و هشدارها)...");
        var hasher = services.GetRequiredService<IPasswordHasher>();
        var crypto = services.GetRequiredService<IVaultCryptoService>();
        var now = DateTime.UtcNow;

        // --- Demo Users (documented in README; demo mode only) ---
        var adminPass = config["Demo:AdminPassword"] ?? "Admin@12345";
        var users = new[]
        {
            new AppUser { Username = "admin", DisplayName = "محمد فروغی‌فر", Department = "فناوری اطلاعات", Email = "ict@example.local", IsSuperAdmin = true, Source = "Local", PasswordHash = hasher.Hash(adminPass), CreatedAtUtc = now.AddMonths(-6), LastLoginAtUtc = now.AddHours(-2) },
            new AppUser { Username = "noc", DisplayName = "کارشناس پایش شبکه", Department = "فناوری اطلاعات", IsSuperAdmin = false, Source = "Local", PasswordHash = hasher.Hash("Noc@12345"), CreatedAtUtc = now.AddMonths(-3), LastLoginAtUtc = now.AddHours(-5),
                Permissions = new List<AppUserPermission> {
                    new() { PermissionKey = AppPermissions.ViewDashboard }, new() { PermissionKey = AppPermissions.ViewComputers },
                    new() { PermissionKey = AppPermissions.ManageComputers }, new() { PermissionKey = AppPermissions.ViewHardwareAlerts },
                    new() { PermissionKey = AppPermissions.UseCopilot }, new() { PermissionKey = AppPermissions.ViewSecurityCenter },
                    new() { PermissionKey = AppPermissions.ViewNetworkRadar }, new() { PermissionKey = AppPermissions.ManageNetworkRadar },
                    new() { PermissionKey = AppPermissions.ViewIpam }, new() { PermissionKey = AppPermissions.ManageIpam },
                    new() { PermissionKey = AppPermissions.ViewSwitches }, new() { PermissionKey = AppPermissions.ManageSwitches },
                    new() { PermissionKey = AppPermissions.ViewMikrotik }, new() { PermissionKey = AppPermissions.ViewTopology },
                    new() { PermissionKey = AppPermissions.ViewHardwareReports }
                } },
            new AppUser { Username = "vaultadmin", DisplayName = "مدیر زیرساخت و امنیت", Department = "فناوری اطلاعات", IsSuperAdmin = false, Source = "Local", PasswordHash = hasher.Hash("Vault@12345"), CreatedAtUtc = now.AddMonths(-2),
                Permissions = new List<AppUserPermission> {
                    new() { PermissionKey = AppPermissions.ViewDashboard }, new() { PermissionKey = AppPermissions.ViewComputers },
                    new() { PermissionKey = AppPermissions.ViewVault }, new() { PermissionKey = AppPermissions.ManageVault },
                    new() { PermissionKey = AppPermissions.ViewAuditLogs }, new() { PermissionKey = AppPermissions.UseCopilot }
                } },
            new AppUser { Username = "viewer", DisplayName = "کاربر فقط مشاهده", Department = "فناوری اطلاعات", IsSuperAdmin = false, Source = "Local", PasswordHash = hasher.Hash("Viewer@12345"), CreatedAtUtc = now.AddMonths(-1),
                Permissions = new List<AppUserPermission> {
                    new() { PermissionKey = AppPermissions.ViewDashboard }, new() { PermissionKey = AppPermissions.ViewComputers }
                } },
            new AppUser { Username = "s.rezaei", DisplayName = "سارا رضایی", Department = "فناوری اطلاعات", IsSuperAdmin = false, Source = "AD", CreatedAtUtc = now.AddDays(-20) }
        };
        db.AppUsers.AddRange(users);

        // --- Demo Computers ---
        var random = new Random(1405);
        (string Name, string Ip, string User, string? Code, string? FullName, string Dept, string Cpu, int Cores, int Ram, string Os, int MinutesAgo, int SecScore, bool Av, bool Fw, bool Bitlocker)[] fleet =
        [
            ("PC-ICT-01", "170.10.0.21", "OGHAB\\m.foroughi", "822230", "محمد فروغی‌فر", "فناوری اطلاعات", "Intel Core i7-12700", 12, 32, "Windows 11 Pro 23H2", 2, 95, true, true, true),
            ("PC-ICT-02", "170.10.0.22", "OGHAB\\noc", "822241", "کارشناس NOC", "فناوری اطلاعات", "Intel Core i5-12400", 6, 16, "Windows 11 Pro 23H2", 4, 90, true, true, true),
            ("PC-FIN-014", "170.10.0.48", "OGHAB\\s.rezaei", "421105", "سارا رضایی", "مالی و حسابداری", "Intel Core i5-11400", 6, 16, "Windows 10 Enterprise 22H2", 6, 80, true, true, false),
            ("PC-FIN-019", "170.10.0.53", "OGHAB\\m.sadeghi", "421112", "مهدی صادقی", "مالی و حسابداری", "Intel Core i5-10400", 6, 8, "Windows 10 Pro 22H2", 210, 55, false, true, false),
            ("PC-ENG-003", "170.10.1.31", "OGHAB\\a.moradi", "421210", "علی مرادی", "مهندسی تولید", "Intel Core i7-13700K", 16, 64, "Windows 11 Pro 23H2", 1, 95, true, true, true),
            ("PC-ENG-007", "170.10.1.36", "OGHAB\\b.hosseini", "421225", "بهزاد حسینی", "مهندسی تولید", "AMD Ryzen 7 PRO 5750G", 8, 32, "Windows 11 Pro 23H2", 9, 85, true, true, true),
            ("PC-SAL-011", "170.10.0.71", "OGHAB\\h.karimi", "421318", "حسین کریمی", "بازرگانی و فروش", "Intel Core i5-1135G7", 4, 16, "Windows 11 Pro 23H2", 3, 70, true, false, false),
            ("PC-QC-004", "170.10.1.62", "OGHAB\\n.ahmadi", "421402", "نگار احمدی", "کنترل کیفیت", "Intel Core i5-10400", 6, 8, "Windows 10 Pro 22H2", 480, 65, true, false, false),
            ("PC-PLN-002", "170.10.0.85", "OGHAB\\r.nouri", "421519", "رضا نوری", "برنامه‌ریزی", "Intel Core i5-12400", 6, 16, "Windows 11 Pro 23H2", 7, 90, true, true, true),
            ("PC-PRD-021", "170.10.1.95", "OGHAB\\k.rahimi", "421601", "کامران رحیمی", "تولید و مونتاژ", "Intel Core i3-10105", 4, 8, "Windows 10 IoT Enterprise", 11, 45, false, false, false),
            ("SRV-APP-01", "170.10.10.15", "OGHAB\\administrator", null, null, "مرکز داده", "Intel Xeon Silver 4310", 24, 128, "Windows Server 2022 Datacenter", 1, 100, true, true, true),
            ("PC-HR-006", "170.10.0.102", "OGHAB\\f.mousavi", "421702", "فاطمه موسوی", "منابع انسانی", "Intel Core i5-12400", 6, 16, "Windows 11 Pro 23H2", 95, 85, true, true, false)
        ];

        var commonSoftware = new (string Name, string Version, string Publisher)[]
        {
            ("Microsoft Edge", "131.0.2903.86", "Microsoft Corporation"),
            ("Google Chrome", "131.0.6778.109", "Google LLC"),
            ("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"),
            ("Notepad++ (64-bit x64)", "8.7.1", "Notepad++ Team"),
            ("Microsoft Visual C++ 2015-2022 Redistributable", "14.42.34433", "Microsoft Corporation"),
            ("Adobe Acrobat Reader", "24.005.20320", "Adobe Inc."),
            ("AnyDesk", "8.1.0", "AnyDesk Software GmbH"),
            ("Windows PC Health Check", "3.7.2204", "Microsoft Corporation")
        };

        int index = 0;
        foreach (var f in fleet)
        {
            index++;
            var pc = new Computer
            {
                MachineName = f.Name,
                IPv4Address = f.Ip,
                MacAddress = $"00:1A:2B:{index + 10:X2}:{index + 32:X2}:{index + 54:X2}",
                Domain = "oghab.com",
                CurrentUser = f.User,
                PersonnelCode = f.Code,
                PersonnelFullName = f.FullName,
                DepartmentName = f.Dept,
                OperatingSystem = f.Os,
                Manufacturer = f.Name.StartsWith("SRV") ? "HPE" : (index % 3 == 0 ? "Lenovo" : (index % 3 == 1 ? "Dell Inc." : "HP")),
                Model = f.Name.StartsWith("SRV") ? "ProLiant DL380 Gen10" : (index % 3 == 0 ? "ThinkCentre M80t" : (index % 3 == 1 ? "OptiPlex 5000" : "ProDesk 400 G7")),
                MotherboardManufacturer = "Dell Inc.",
                MotherboardProduct = "0Y2K3N",
                MotherboardSerial = $"MB{100000 + index * 731}",
                BiosVersion = "2.18.1",
                CpuName = f.Cpu,
                CpuCores = f.Cores,
                TotalRamGB = f.Ram,
                IsDhcp = !f.Name.StartsWith("SRV"),
                AllIpAddresses = f.Ip,
                LastSeenAtUtc = now.AddMinutes(-f.MinutesAgo),
                CreatedAtUtc = now.AddDays(-random.Next(40, 300)),
                Security = new ComputerSecurityStatus
                {
                    AntivirusEnabled = f.Av,
                    AntivirusName = f.Av ? "Microsoft Defender Antivirus" : "Microsoft Defender (Disabled)",
                    AntivirusUpToDate = f.SecScore >= 60,
                    FirewallEnabled = f.Fw,
                    UacEnabled = f.SecScore >= 60,
                    BitLockerEnabled = f.Bitlocker,
                    TpmEnabled = true,
                    SmbV1Enabled = f.SecScore < 60,
                    GuestAccountEnabled = false,
                    VpnAdapterDetected = f.SecScore <= 55,
                    LastHotFixDate = now.AddDays(-(f.SecScore < 60 ? 95 : 6)).ToString("yyyy-MM-dd"),
                    Score = f.SecScore,
                    EvaluatedAtUtc = now.AddMinutes(-f.MinutesAgo)
                }
            };

            int sticks = f.Ram >= 32 ? 2 : (f.Ram == 16 ? 2 : 1);
            for (int s = 0; s < sticks; s++)
            {
                int cap = f.Ram / sticks;
                pc.Rams.Add(new RamModule { Signature = $"RAM-{index}-{s}", BankLabel = $"DIMM {s}", CapacityGB = cap, SpeedMHz = 3200, Manufacturer = s % 2 == 0 ? "Samsung" : "SK Hynix", PartNumber = $"M378A{cap}G40AB2", SerialNumber = $"RAMSN{index}{s}884" });
            }
            pc.Disks.Add(new DiskDrive
            {
                Signature = $"DISK-{index}-0",
                Model = f.Name.StartsWith("SRV") ? "HPE 960GB SATA RI SSD" : (index % 4 == 0 ? "WDC WD10EZEX-08WN4A0" : "Samsung SSD 980 PRO 512GB"),
                InterfaceType = index % 4 == 0 ? "SATA" : "NVMe",
                SizeGB = f.Name.StartsWith("SRV") ? 960 : (index % 4 == 0 ? 1000 : 512),
                SerialNumber = $"DSKSN{202400 + index * 97}",
                HealthPercent = index == 8 ? 62 : (index == 4 ? 78 : 100),
                TemperatureC = 34 + random.Next(0, 10),
                SmartStatus = index == 8 ? "Warning" : "Healthy",
                FreePercent = 20 + random.Next(10, 60),
                IsSsd = index % 4 != 0
            });
            pc.Gpus.Add(new GpuDevice { Signature = $"GPU-{index}-0", Name = f.Cpu.Contains("Ryzen") ? "AMD Radeon Graphics" : "Intel UHD Graphics 770", DriverVersion = "31.0.101.5186", VideoMemoryGB = 2, Status = "OK" });
            pc.NetworkAdapters.Add(new NetworkAdapter { Signature = $"NIC-{index}-0", Name = "Intel Ethernet Connection I219-LM", MacAddress = pc.MacAddress, IpAddress = f.Ip, SpeedMbps = 1000, Status = "Up", IsDhcp = pc.IsDhcp });
            pc.Monitors.Add(new MonitorDevice { Signature = $"MON-{index}-0", Manufacturer = index % 2 == 0 ? "Dell" : "LG", Model = index % 2 == 0 ? "P2422H" : "24MK430H", SerialNumber = $"MONSN{8800 + index}" });
            pc.Peripherals.Add(new PeripheralDevice { Signature = $"PER-{index}-K", DeviceName = "Standard USB Keyboard", DeviceType = "Keyboard", Status = "OK" });
            pc.Peripherals.Add(new PeripheralDevice { Signature = $"PER-{index}-M", DeviceName = "Logitech USB Optical Mouse", DeviceType = "Mouse", Status = "OK" });

            foreach (var sw in commonSoftware)
                pc.Softwares.Add(new InstalledSoftware { Signature = $"SW-{sw.Name}-{sw.Version}", Name = sw.Name, Version = sw.Version, Publisher = sw.Publisher, InstallDate = "1404/08/12" });
            if (f.Dept == "مالی و حسابداری")
                pc.Softwares.Add(new InstalledSoftware { Signature = "SW-Sepidar", Name = "سپیدار همکاران سیستم", Version = "9.2.1", Publisher = "Hamkaran System", InstallDate = "1403/04/01" });
            if (f.Dept == "مهندسی تولید")
                pc.Softwares.Add(new InstalledSoftware { Signature = "SW-SolidWorks", Name = "SOLIDWORKS 2024 SP2", Version = "32.2.0", Publisher = "Dassault Systèmes", InstallDate = "1404/02/10" });
            if (f.Dept == "فناوری اطلاعات")
                pc.Softwares.Add(new InstalledSoftware { Signature = "SW-VSCode", Name = "Microsoft Visual Studio Code", Version = "1.96.0", Publisher = "Microsoft Corporation", InstallDate = "1405/09/01" });

            pc.AuditEntries.Add(new ComputerAuditEntry { Category = "Agent", Title = "آخرین همگام‌سازی موفق Agent شناسنامه", NewValue = f.Os, PerformedBy = "Agent", PerformedAtUtc = now.AddMinutes(-f.MinutesAgo) });
            db.Computers.Add(pc);
        }

        // --- Hardware movement alerts ---
        db.HardwareAlerts.AddRange(
            new HardwareAlert { SourceComputerId = 4, SourceMachineName = "PC-FIN-019", TargetComputerId = 8, TargetMachineName = "PC-QC-004", ComponentType = "RAM", ComponentDisplayName = "Samsung M378A8G40AB2 (8GB)", ComponentSignature = "RAM-4-0", MovementType = "Moved", Status = "Pending", DetectedAtUtc = now.AddHours(-3) },
            new HardwareAlert { SourceComputerId = 8, SourceMachineName = "PC-QC-004", ComponentType = "Disk", ComponentDisplayName = "WDC WD10EZEX-08WN4A0 (1000GB)", ComponentSignature = "DISK-8-0", MovementType = "Removed", Status = "Pending", DetectedAtUtc = now.AddHours(-7) },
            new HardwareAlert { SourceComputerId = 12, SourceMachineName = "PC-HR-006", ComponentType = "Monitor", ComponentDisplayName = "Dell P2422H", ComponentSignature = "MON-12-0", MovementType = "Removed", Status = "Approved", ReviewedBy = "admin", ReviewedAtUtc = now.AddDays(-1), DetectedAtUtc = now.AddDays(-2) }
        );

        // --- License expiry items (real dashboard KPIs) ---
        db.LicenseItems.AddRange(
            new LicenseItem { Title = "لایسنس آنتی‌ویروس سازمانی ESET Protect", Category = "Software", AssignedTo = "تمام کلاینت‌ها", ExpirationDateUtc = now.AddDays(28) },
            new LicenseItem { Title = "گواهی SSL دامنه oghab.com", Category = "SSL", AssignedTo = "وب‌سرور اصلی", ExpirationDateUtc = now.AddDays(46) },
            new LicenseItem { Title = "اشتراک سالانه SOLIDWORKS", Category = "Software", AssignedTo = "PC-ENG-003", ExpirationDateUtc = now.AddDays(72) },
            new LicenseItem { Title = "هاست و دامنه پرتال داخلی", Category = "Hosting", AssignedTo = "SRV-APP-01", ExpirationDateUtc = now.AddDays(19) },
            new LicenseItem { Title = "لایسنس SQL Server 2022 Standard", Category = "Software", AssignedTo = "SRV-DB-01", IsPerpetual = true }
        );

        // --- Vault credentials (encrypted with versioned AES-GCM + AAD) ---
        (string Title, string Cat, string Host, int? Port, string Proto, string User, string Pass, string Loc, int AgeDays)[] vaultSeed =
        [
            ("سرور مجازی‌ساز ESXi-01", "Hypervisor", "170.10.10.2", 443, "HTTPS", "root", "Demo-Esxi#2026!Secure", "اتاق سرور مرکزی — رک ۱", 12),
            ("دیتابیس اصلی سامانه (SQL)", "Database", "170.10.10.11", 1433, "SQL", "sa", "Demo-Sql!OnlyForPreview", "اتاق سرور مرکزی — VM", 140),
            ("iLO سرور HPE DL380 Gen10", "iLO", "170.10.10.21", 443, "HTTPS", "Administrator", "Demo-iLO@9900", "اتاق سرور مرکزی — رک ۱ U10", 35),
            ("روتر اصلی Core-MikroTik", "Network", "170.10.10.1", 22, "SSH", "admin_net", "Demo-Router#8728", "اتاق سرور — لبه شبکه", 65),
            ("فایروال Sophos XG 310", "Firewall", "192.168.130.254", 4444, "HTTPS", "admin", "Demo-Sophos!Fw2026", "اتاق سرور — رک ۲", 110),
            ("پنل مدیریت MeshCentral", "Panel", "170.10.10.11", 443, "HTTPS", "admin", "Demo-Mesh@2026", "مجازی — مدیریت کلاینت‌ها", 25),
            ("ذخیره‌ساز دوربین‌ها NVR-01", "CCTV", "170.20.0.5", 443, "HTTPS", "admin", "Demo-Nvr#12345", "اتاق حراست مرکزی", 95),
            ("سرور گرافانا و مانیتورینگ", "Server", "170.10.10.30", 22, "SSH", "grafana-admin", "Demo-Grafana!22", "اتاق سرور — VM", 8)
        ];
        foreach (var v in vaultSeed)
        {
            var cred = new VaultCredential
            {
                Title = v.Title, Category = v.Cat, HostOrIp = v.Host, Port = v.Port, Protocol = v.Proto,
                Username = v.User, Location = v.Loc, CreatedBy = "admin", CreatedAtUtc = now.AddDays(-v.AgeDays - 30),
                LastPasswordChangedAtUtc = now.AddDays(-v.AgeDays),
                Notes = "رکورد نمونه حالت دمو — در استقرار واقعی جایگزین شود."
            };
            db.VaultCredentials.Add(cred);
            await db.SaveChangesAsync(ct);
            var enc = crypto.Encrypt(v.Pass, crypto.BuildAad(cred.Id, cred.Username));
            cred.EncryptedPassword = enc.CipherBase64;
            cred.NonceBase64 = enc.NonceBase64;
            cred.AuthTagBase64 = enc.TagBase64;
            cred.KeyVersion = enc.KeyVersion;
        }
        await db.SaveChangesAsync(ct);

        db.EntityAuditLogs.AddRange(
            new EntityAuditLog { TableName = "Computers", RecordId = "3", Action = "Modified", Username = "admin", OldValuesJson = "{\"DepartmentName\":\"عمومی\"}", NewValuesJson = "{\"DepartmentName\":\"مالی و حسابداری\"}", TimestampUtc = now.AddHours(-4) },
            new EntityAuditLog { TableName = "AppUsers", RecordId = "2", Action = "Modified", Username = "admin", NewValuesJson = "{\"Permissions\":\"ViewComputers, ManageComputers\"}", TimestampUtc = now.AddHours(-9) },
            new EntityAuditLog { TableName = "VaultCredentials", RecordId = "1", Action = "Added", Username = "admin", NewValuesJson = "{\"Title\":\"سرور مجازی‌ساز ESXi-01\",\"EncryptedPassword\":\"***REDACTED***\"}", TimestampUtc = now.AddDays(-3) }
        );
        await db.SaveChangesAsync(ct);
        await SeedPhase2DemoAsync(db, services, logger, ct);
        logger.LogInformation("داده‌های اولیه دمو با موفقیت ساخته شد ({Count} سیستم).", fleet.Length);
    }
}
