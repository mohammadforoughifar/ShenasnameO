using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ClosedXML.Excel;
using Microsoft.EntityFrameworkCore;
using QRCoder;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;
using static Shenasname.Core.DTOs.AgentInventoryReportDto;

namespace Shenasname.Infrastructure.Services;

public sealed class ComputerService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    IPersonnelDirectoryAdapter directoryAdapter) : IComputerService
{
    public static readonly TimeSpan OnlineWindow = TimeSpan.FromMinutes(15);

    private static IQueryable<Computer> WithFullGraph(IQueryable<Computer> q) => q
        .AsSplitQuery() // Prevents cartesian explosion across 8 collections (critical fix)
        .Include(c => c.Security)
        .Include(c => c.Rams)
        .Include(c => c.Disks)
        .Include(c => c.Gpus)
        .Include(c => c.NetworkAdapters)
        .Include(c => c.Monitors)
        .Include(c => c.Peripherals)
        .Include(c => c.Softwares);

    public async Task<PagedResult<Computer>> SearchAsync(ComputerFilter filter, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewComputers, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var query = ApplyFilter(db.Computers.AsNoTracking().Include(c => c.Security), filter);
        var total = await query.CountAsync(ct);

        query = filter.SortBy switch
        {
            "name" => filter.Descending ? query.OrderByDescending(c => c.MachineName) : query.OrderBy(c => c.MachineName),
            "ip" => filter.Descending ? query.OrderByDescending(c => c.IPv4Address) : query.OrderBy(c => c.IPv4Address),
            "department" => filter.Descending ? query.OrderByDescending(c => c.DepartmentName) : query.OrderBy(c => c.DepartmentName),
            "score" => filter.Descending ? query.OrderByDescending(c => c.Security != null ? c.Security.Score : 0) : query.OrderBy(c => c.Security != null ? c.Security.Score : 0),
            _ => filter.Descending ? query.OrderByDescending(c => c.LastSeenAtUtc) : query.OrderBy(c => c.LastSeenAtUtc)
        };

        var page = Math.Max(1, filter.Page);
        var size = Math.Clamp(filter.PageSize, 5, 100);
        var items = await query.Skip((page - 1) * size).Take(size).ToListAsync(ct);
        return new PagedResult<Computer>(items, total, page, size);
    }

    private static IQueryable<Computer> ApplyFilter(IQueryable<Computer> query, ComputerFilter filter)
    {
        var onlineThreshold = DateTime.UtcNow.Subtract(OnlineWindow);
        if (!string.IsNullOrWhiteSpace(filter.Search))
        {
            var s = filter.Search.Trim();
            query = query.Where(c => c.MachineName.Contains(s) || (c.IPv4Address != null && c.IPv4Address.Contains(s)) ||
                                     (c.MacAddress != null && c.MacAddress.Contains(s)) ||
                                     (c.CurrentUser != null && c.CurrentUser.Contains(s)) ||
                                     (c.PersonnelCode != null && c.PersonnelCode.Contains(s)) ||
                                     (c.PersonnelFullName != null && c.PersonnelFullName.Contains(s)) ||
                                     (c.CpuName != null && c.CpuName.Contains(s)));
        }
        if (!string.IsNullOrWhiteSpace(filter.Department) && filter.Department != "All")
            query = query.Where(c => c.DepartmentName == filter.Department);

        query = filter.OnlineStatus switch
        {
            "online" => query.Where(c => c.LastSeenAtUtc >= onlineThreshold),
            "offline" => query.Where(c => c.LastSeenAtUtc < onlineThreshold),
            _ => query
        };

        query = filter.SecurityStatus switch
        {
            "compliant" => query.Where(c => c.Security != null && c.Security.Score >= 80),
            "at_risk" => query.Where(c => c.Security == null || c.Security.Score < 80),
            _ => query
        };

        query = filter.DeviceKind switch
        {
            "server" => query.Where(c => c.OperatingSystem != null && c.OperatingSystem.Contains("Server")),
            "client" => query.Where(c => c.OperatingSystem == null || !c.OperatingSystem.Contains("Server")),
            _ => query
        };

        if (filter.OnlyMissingOwner)
            query = query.Where(c => c.PersonnelCode == null || c.PersonnelCode == "" || c.DepartmentName == null || c.DepartmentName == "");

        return query;
    }

    public async Task<Computer?> GetDetailsAsync(int id, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewComputers, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await WithFullGraph(db.Computers.AsNoTracking())
            .Include(c => c.AuditEntries.OrderByDescending(e => e.PerformedAtUtc).Take(50))
            .FirstOrDefaultAsync(c => c.Id == id, ct);
    }

    public async Task<IReadOnlyList<string>> GetDepartmentsAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewComputers, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.Computers.AsNoTracking()
            .Where(c => c.DepartmentName != null && c.DepartmentName != "")
            .Select(c => c.DepartmentName!)
            .Distinct().OrderBy(d => d).ToListAsync(ct);
    }

    public async Task AssignOwnerAsync(int computerId, string? personnelCode, string? fullName, string? department, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageComputers, ct);
        var actor = await currentUser.GetUsernameAsync(ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pc = await db.Computers.FirstOrDefaultAsync(c => c.Id == computerId, ct)
                 ?? throw new KeyNotFoundException("سیستم یافت نشد.");

        var oldOwner = $"{pc.PersonnelCode} ({pc.DepartmentName})";
        pc.PersonnelCode = personnelCode?.Trim();
        pc.PersonnelFullName = fullName?.Trim();
        pc.DepartmentName = department?.Trim();

        db.ComputerAuditEntries.Add(new ComputerAuditEntry
        {
            ComputerId = pc.Id,
            Category = "Owner",
            Title = "تغییر مالک یا واحد سازمانی سیستم",
            OldValue = oldOwner,
            NewValue = $"{pc.PersonnelCode} ({pc.DepartmentName})",
            PerformedBy = actor,
            PerformedAtUtc = DateTime.UtcNow
        });
        await db.SaveChangesAsync(ct);
    }

    public async Task DeleteAsync(int computerId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.DeleteComputers, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var pc = await db.Computers.FirstOrDefaultAsync(c => c.Id == computerId, ct)
                 ?? throw new KeyNotFoundException("سیستم یافت نشد.");
        db.Computers.Remove(pc);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Diff-based, transactional agent ingestion:
    /// - Strict IP / hostname / MAC validation before persistence.
    /// - Updates scalar fields in place.
    /// - Only inserts/removes child rows whose signature actually changed (no delete-all/re-insert churn).
    /// - Detects hardware serial movement across machines and raises HardwareAlert.
    /// </summary>
    public async Task<(int ComputerId, bool Created)> IngestAgentReportAsync(AgentInventoryReportDto dto, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(dto);
        var machineName = dto.MachineName.Trim();
        if (!NetworkValidators.IsValidHostname(machineName))
            throw new ArgumentException("نام سیستم (MachineName) معتبر نیست.");
        machineName = machineName.ToUpperInvariant();

        if (dto.Softwares.Count > 1500 || dto.NetworkAdapters.Count > 64 || dto.Rams.Count > 64 || dto.Disks.Count > 64)
            throw new ArgumentException("حجم لیست‌های ارسالی بیش از حد مجاز است.");

        var validIps = new List<string>();
        foreach (var candidate in dto.NetworkAdapters.Select(n => n.IpAddress).Append(dto.IPv4Address))
        {
            if (string.IsNullOrWhiteSpace(candidate)) continue;
            if (!NetworkValidators.IsValidIp(candidate))
                throw new ArgumentException($"آدرس IP نامعتبر: {candidate}");
            var ip = candidate.Trim();
            if (!validIps.Contains(ip)) validIps.Add(ip);
        }
        if (validIps.Count == 0)
            throw new ArgumentException("حداقل یک آدرس IP معتبر الزامی است.");

        var primaryIp = dto.IPv4Address is not null && NetworkValidators.IsValidIp(dto.IPv4Address)
            ? dto.IPv4Address.Trim()
            : validIps.First();
        var mac = NetworkValidators.NormalizeMac(dto.MacAddress)
                  ?? dto.NetworkAdapters.Select(n => NetworkValidators.NormalizeMac(n.MacAddress)).FirstOrDefault(m => m is not null);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await using var tx = await db.Database.BeginTransactionAsync(ct);

        Computer? pc = null;
        foreach (var ip in validIps)
        {
            pc = await WithFullGraph(db.Computers).FirstOrDefaultAsync(c => c.IPv4Address == ip || c.WifiIPv4Address == ip, ct);
            if (pc is not null) break;
        }
        pc ??= await WithFullGraph(db.Computers).FirstOrDefaultAsync(c => c.MachineName == machineName, ct);

        bool created = false;
        if (pc is null)
        {
            created = true;
            pc = new Computer { MachineName = machineName, CreatedAtUtc = DateTime.UtcNow };
            db.Computers.Add(pc);
            await db.SaveChangesAsync(ct); // obtain Id inside transaction
        }

        if (pc.IPv4Address != primaryIp) TrackChange(db, pc.Id, "Network", "تغییر آدرس IP اصلی", "IPv4", pc.IPv4Address, primaryIp);
        if (!string.Equals(pc.CurrentUser, dto.CurrentUser, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(dto.CurrentUser))
            TrackChange(db, pc.Id, "Session", "تغییر کاربر لاگین‌کرده", "CurrentUser", pc.CurrentUser, dto.CurrentUser);

        pc.MachineName = machineName;
        pc.IPv4Address = primaryIp;
        pc.AllIpAddresses = string.Join(", ", validIps);
        pc.MacAddress = mac;
        pc.Domain = Clip(dto.Domain, 128);
        pc.CurrentUser = Clip(dto.CurrentUser, 128);
        pc.OperatingSystem = Clip(dto.OperatingSystem, 150);
        pc.Manufacturer = Clip(dto.Manufacturer, 128);
        pc.Model = Clip(dto.Model, 128);
        pc.MotherboardManufacturer = Clip(dto.MotherboardManufacturer, 128);
        pc.MotherboardProduct = Clip(dto.MotherboardProduct, 128);
        pc.MotherboardSerial = Clip(dto.MotherboardSerial, 128);
        pc.BiosVersion = Clip(dto.BiosVersion, 64);
        pc.CpuName = Clip(dto.CpuName, 160);
        pc.CpuCores = dto.CpuCores;
        pc.TotalRamGB = dto.TotalRamGB;
        pc.LastSeenAtUtc = DateTime.UtcNow;

        var wifi = dto.NetworkAdapters.FirstOrDefault(n => n.IsWifi && NetworkValidators.IsValidIp(n.IpAddress));
        pc.WifiIPv4Address = wifi?.IpAddress?.Trim();
        var primaryNic = dto.NetworkAdapters.FirstOrDefault(n => n.IpAddress?.Trim() == primaryIp);
        pc.IsDhcp = primaryNic?.IsDhcp ?? false;

        if (string.IsNullOrWhiteSpace(pc.PersonnelCode) && !string.IsNullOrWhiteSpace(dto.CurrentUser))
        {
            try
            {
                var resolved = await directoryAdapter.ResolveUserAsync(dto.CurrentUser, ct);
                if (resolved.PersonnelCode is not null)
                {
                    pc.PersonnelCode = resolved.PersonnelCode;
                    pc.PersonnelFullName = resolved.FullName;
                    pc.DepartmentName ??= resolved.Department;
                }
            }
            catch
            {
                // Enrichment is best-effort; never fail inventory ingestion because ERP/HR is down.
            }
        }

        SyncCollection(pc.Rams, dto.Rams.Select(r =>
        {
            var sig = Sig(r.PartNumber, r.SerialNumber, r.BankLabel, r.CapacityGB.ToString());
            return (sig, new RamModule { Signature = sig, BankLabel = Clip(r.BankLabel, 64), CapacityGB = r.CapacityGB, SpeedMHz = r.SpeedMHz, Manufacturer = Clip(r.Manufacturer, 100), PartNumber = Clip(r.PartNumber, 128), SerialNumber = Clip(r.SerialNumber, 128) });
        }), (oldList, newList) => DetectComponentMovement(db, pc, "RAM", oldList.Select(x => (x.Signature, $"{x.Manufacturer} {x.PartNumber} ({x.CapacityGB}GB)")), newList.Select(x => (x.Signature, $"{x.Manufacturer} {x.PartNumber} ({x.CapacityGB}GB)"))));

        SyncCollection(pc.Disks, dto.Disks.Select(d =>
        {
            var sig = Sig(d.SerialNumber, d.Model, d.SizeGB.ToString());
            return (sig, new DiskDrive { Signature = sig, Model = Clip(d.Model, 160) ?? "Disk", InterfaceType = Clip(d.InterfaceType, 32), SizeGB = d.SizeGB, SerialNumber = Clip(d.SerialNumber, 128), HealthPercent = d.HealthPercent, TemperatureC = d.TemperatureC, SmartStatus = Clip(d.SmartStatus, 32) ?? "Unknown", FreePercent = d.FreePercent, IsSsd = d.IsSsd });
        }), (oldList, newList) => DetectComponentMovement(db, pc, "Disk", oldList.Select(x => (x.Signature, $"{x.Model} ({x.SizeGB}GB)")), newList.Select(x => (x.Signature, $"{x.Model} ({x.SizeGB}GB)"))));

        SyncCollection(pc.Gpus, dto.Gpus.Select(g =>
        {
            var sig = Sig(g.Name, g.VideoMemoryGB?.ToString());
            return (sig, new GpuDevice { Signature = sig, Name = Clip(g.Name, 160) ?? "GPU", DriverVersion = Clip(g.DriverVersion, 64), VideoMemoryGB = g.VideoMemoryGB, Status = Clip(g.Status, 64) });
        }), null);

        SyncCollection(pc.NetworkAdapters, dto.NetworkAdapters.Select(n =>
        {
            var nm = NetworkValidators.NormalizeMac(n.MacAddress);
            var sig = Sig(nm, n.Name);
            return (sig, new NetworkAdapter { Signature = sig, Name = Clip(n.Name, 160) ?? "NIC", MacAddress = nm, IpAddress = NetworkValidators.IsValidIp(n.IpAddress) ? n.IpAddress!.Trim() : null, SpeedMbps = n.SpeedMbps, Status = Clip(n.Status, 64), IsWifi = n.IsWifi, IsDhcp = n.IsDhcp });
        }), null);

        SyncCollection(pc.Monitors, dto.Monitors.Select(m =>
        {
            var sig = Sig(m.SerialNumber, m.Model);
            return (sig, new MonitorDevice { Signature = sig, Model = Clip(m.Model, 128), Manufacturer = Clip(m.Manufacturer, 100), SerialNumber = Clip(m.SerialNumber, 128) });
        }), (oldList, newList) => DetectComponentMovement(db, pc, "Monitor", oldList.Select(x => (x.Signature, $"{x.Manufacturer} {x.Model}")), newList.Select(x => (x.Signature, $"{x.Manufacturer} {x.Model}"))));

        SyncCollection(pc.Peripherals, dto.Peripherals.Select(p =>
        {
            var sig = Sig(p.DeviceType, p.DeviceName);
            return (sig, new PeripheralDevice { Signature = sig, DeviceName = Clip(p.DeviceName, 200) ?? "Peripheral", DeviceType = Clip(p.DeviceType, 64), Status = Clip(p.Status, 64) });
        }), null);

        // Software diff
        var newSw = dto.Softwares
            .Where(s => !string.IsNullOrWhiteSpace(s.Name))
            .Select(s => (Sig: Sig(s.Name.Trim().ToLowerInvariant(), s.Version?.Trim()), Dto: s))
            .GroupBy(x => x.Sig).Select(g => g.First()).ToList();
        var existingSw = pc.Softwares.ToDictionary(s => s.Signature, s => s);
        foreach (var removed in pc.Softwares.Where(s => !newSw.Any(n => n.Sig == s.Signature)).ToList())
            db.InstalledSoftwares.Remove(removed);
        foreach (var added in newSw.Where(n => !existingSw.ContainsKey(n.Sig)))
        {
            db.InstalledSoftwares.Add(new InstalledSoftware
            {
                ComputerId = pc.Id,
                Signature = added.Sig,
                Name = Clip(added.Dto.Name.Trim(), 200)!,
                Version = Clip(added.Dto.Version?.Trim(), 80),
                Publisher = Clip(added.Dto.Publisher?.Trim(), 160),
                InstallDate = Clip(added.Dto.InstallDate?.Trim(), 20)
            });
        }

        if (dto.Security is not null)
        {
            var sec = pc.Security ??= new ComputerSecurityStatus { ComputerId = pc.Id };
            var prevScore = sec.Score;
            sec.AntivirusEnabled = dto.Security.AntivirusEnabled;
            sec.AntivirusName = Clip(dto.Security.AntivirusName, 128);
            sec.AntivirusUpToDate = dto.Security.AntivirusUpToDate;
            sec.FirewallEnabled = dto.Security.FirewallEnabled;
            sec.UacEnabled = dto.Security.UacEnabled;
            sec.BitLockerEnabled = dto.Security.BitLockerEnabled;
            sec.TpmEnabled = dto.Security.TpmEnabled;
            sec.SmbV1Enabled = dto.Security.SmbV1Enabled;
            sec.GuestAccountEnabled = dto.Security.GuestAccountEnabled;
            sec.VpnAdapterDetected = dto.Security.VpnAdapterDetected;
            sec.LastHotFixDate = Clip(dto.Security.LastHotFixDate, 32);
            sec.IsRdpEnabled = dto.Security.IsRdpEnabled;
            sec.ActiveCloudStorages = Clip(dto.Security.ActiveCloudStorages, 500);
            sec.ActiveVirtualEnvironments = Clip(dto.Security.ActiveVirtualEnvironments, 500);
            sec.ActiveVpnTools = Clip(dto.Security.ActiveVpnTools, 500);
            sec.TotalBytesSentToday = Math.Max(0, dto.Security.TotalBytesSentToday);
            sec.SuspiciousUploadDetected = dto.Security.SuspiciousUploadDetected;
            sec.SuspiciousProcessesInfo = Clip(dto.Security.SuspiciousProcessesInfo, 500);
            sec.ConnectedUsbDrivesCount = Math.Clamp(dto.Security.ConnectedUsbDrivesCount, 0, 256);
        }

        if (created)
            TrackChange(db, pc.Id, "Agent", "ثبت اولین شناسنامه سیستم توسط Agent", null, null, machineName);

        // Ensure entity IDs (including newly created Computer) are assigned before diff-aware evaluation queries.
        await db.SaveChangesAsync(ct);
        var agentProcs = string.IsNullOrWhiteSpace(dto.Security?.RunningProcessesCsv)
            ? null
            : SecurityPostureAnalyzer.SplitList(dto.Security!.RunningProcessesCsv);
        await SecurityEvaluationEngine.EvaluateInContextAsync(
            db, pc, dto.Diagnostics, DateTime.UtcNow,
            await currentUser.GetUsernameAsync(ct), ct, agentProcs);

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return (pc.Id, created);
    }

    private static void SyncCollection<T>(
        ICollection<T> existing,
        IEnumerable<(string Sig, T Entity)> incoming,
        Action<List<T>, List<T>>? movementCheck) where T : ComputerComponentBase
    {
        var inc = incoming.GroupBy(x => x.Sig).Select(g => g.First()).ToList();
        var old = existing.ToList();
        if (existing.Count > 0 && inc.Count > 0)
            movementCheck?.Invoke(old, inc.Select(x => x.Entity).ToList());

        var incSet = inc.Select(x => x.Sig).ToHashSet();
        var oldSet = old.Select(x => x.Signature).ToHashSet();

        foreach (var rem in old.Where(o => !incSet.Contains(o.Signature)).ToList())
            existing.Remove(rem); // Cascade delete orphan via EF relationship fixup
        foreach (var add in inc.Where(n => !oldSet.Contains(n.Sig)))
            existing.Add(add.Entity);
    }

    private static void DetectComponentMovement(
        ShenasnameDbContext db, Computer pc, string componentType,
        IEnumerable<(string Sig, string Display)> oldItems,
        IEnumerable<(string Sig, string Display)> newItems)
    {
        var oldMap = oldItems.GroupBy(x => x.Sig).ToDictionary(g => g.Key, g => g.First().Display);
        var newSet = newItems.Select(x => x.Sig).ToHashSet();
        foreach (var (sig, display) in oldMap)
        {
            if (!newSet.Contains(sig) && sig.Length >= 8)
            {
                db.HardwareAlerts.Add(new HardwareAlert
                {
                    SourceComputerId = pc.Id,
                    SourceMachineName = pc.MachineName,
                    ComponentType = componentType,
                    ComponentDisplayName = display.Length <= 200 ? display : display[..200],
                    ComponentSignature = sig,
                    MovementType = "Removed",
                    Status = "Pending",
                    DetectedAtUtc = DateTime.UtcNow
                });
            }
        }
    }

    public static int ComputeSecurityScore(ComputerSecurityStatus s) => SecurityPostureAnalyzer.ComputeBaselineScore(s);

    public async Task<IReadOnlyList<HardwareAlert>> GetHardwareAlertsAsync(int? computerId = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewHardwareAlerts, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.HardwareAlerts.AsNoTracking().AsQueryable();
        if (computerId.HasValue)
            q = q.Where(a => a.SourceComputerId == computerId.Value || a.TargetComputerId == computerId.Value);
        return await q.OrderBy(a => a.Status == "Pending" ? 0 : 1).ThenByDescending(a => a.DetectedAtUtc).Take(100).ToListAsync(ct);
    }

    public async Task ReviewHardwareAlertAsync(int alertId, bool approve, string? notes, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ApproveHardwareAlerts, ct);
        var actor = await currentUser.GetUsernameAsync(ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var alert = await db.HardwareAlerts.FirstOrDefaultAsync(a => a.Id == alertId, ct)
                    ?? throw new KeyNotFoundException("هشدار یافت نشد.");
        if (alert.Status != "Pending") return;
        alert.Status = approve ? "Approved" : "Rejected";
        alert.ReviewedBy = actor;
        alert.ReviewedAtUtc = DateTime.UtcNow;
        alert.ReviewNotes = notes?.Trim();
        if (alert.SourceComputerId.HasValue)
        {
            db.ComputerAuditEntries.Add(new ComputerAuditEntry
            {
                ComputerId = alert.SourceComputerId.Value,
                Category = "HardwareMove",
                Title = approve ? $"تایید {alert.ComponentType}: {alert.ComponentDisplayName}" : $"رد هشدار {alert.ComponentType}: {alert.ComponentDisplayName}",
                OldValue = "Pending",
                NewValue = approve ? $"Approved {notes}" : $"Rejected {notes}",
                PerformedBy = actor,
                PerformedAtUtc = DateTime.UtcNow
            });
        }
        await db.SaveChangesAsync(ct);
    }

    public async Task<byte[]> ExportToExcelAsync(ComputerFilter filter, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewComputers, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var rows = await ApplyFilter(db.Computers.AsNoTracking().Include(c => c.Security), filter)
            .OrderByDescending(c => c.LastSeenAtUtc).Take(5000).ToListAsync(ct);

        using var wb = new XLWorkbook();
        var ws = wb.Worksheets.Add("Computers");
        ws.RightToLeft = true;
        string[] headers = ["نام سیستم", "IP", "MAC", "کاربر", "کد پرسنلی", "نام پرسنل", "واحد سازمانی", "سیستم‌عامل", "CPU", "RAM (GB)", "امتیاز امنیت", "آخرین اتصال (UTC)"];
        for (int i = 0; i < headers.Length; i++) ws.Cell(1, i + 1).Value = headers[i];
        ws.Row(1).Style.Font.Bold = true;
        ws.Row(1).Style.Fill.BackgroundColor = XLColor.FromHtml("#7367F0");
        ws.Row(1).Style.Font.FontColor = XLColor.White;

        for (int r = 0; r < rows.Count; r++)
        {
            var c = rows[r];
            var excelRow = r + 2;
            ws.Cell(excelRow, 1).Value = SanitizeCsvFormula(c.MachineName);
            ws.Cell(excelRow, 2).Value = c.IPv4Address ?? "";
            ws.Cell(excelRow, 3).Value = c.MacAddress ?? "";
            ws.Cell(excelRow, 4).Value = SanitizeCsvFormula(c.CurrentUser);
            ws.Cell(excelRow, 5).Value = c.PersonnelCode ?? "";
            ws.Cell(excelRow, 6).Value = SanitizeCsvFormula(c.PersonnelFullName);
            ws.Cell(excelRow, 7).Value = SanitizeCsvFormula(c.DepartmentName);
            ws.Cell(excelRow, 8).Value = SanitizeCsvFormula(c.OperatingSystem);
            ws.Cell(excelRow, 9).Value = SanitizeCsvFormula(c.CpuName);
            ws.Cell(excelRow, 10).Value = c.TotalRamGB;
            ws.Cell(excelRow, 11).Value = c.Security?.Score ?? 0;
            ws.Cell(excelRow, 12).Value = c.LastSeenAtUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        }
        ws.Columns().AdjustToContents();
        using var ms = new MemoryStream();
        wb.SaveAs(ms);
        return ms.ToArray();
    }

    private static string SanitizeCsvFormula(string? s) =>
        !string.IsNullOrEmpty(s) && (s[0] is '=' or '+' or '-' or '@') ? "'" + s : (s ?? "");

    public byte[] BuildRdpFile(string hostOrIp, string? username)
    {
        if (!NetworkValidators.IsValidHostOrIp(hostOrIp))
            throw new ArgumentException("آدرس هاست یا IP نامعتبر است.");
        // Truncate at first CR/LF/control char so injected settings can never even become part of the value.
        var rawUser = username ?? "";
        var cut = rawUser.IndexOfAny(['\r', '\n', '\0']);
        var safeUser = (cut >= 0 ? rawUser[..cut] : rawUser).Trim();
        var sb = new StringBuilder();
        sb.AppendLine($"full address:s:{hostOrIp.Trim()}:3389");
        if (!string.IsNullOrWhiteSpace(safeUser)) sb.AppendLine($"username:s:{safeUser}");
        sb.AppendLine("screen mode id:i:2");
        sb.AppendLine("use multimon:i:0");
        sb.AppendLine("audiomode:i:0");
        sb.AppendLine("redirectclipboard:i:1");
        sb.AppendLine("redirectprinters:i:0");
        sb.AppendLine("redirectsmartcards:i:0");
        sb.AppendLine("authentication level:i:2");
        sb.AppendLine("prompt for credentials:i:1");
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    public string BuildQrSvg(string payload, int pixelsPerModule = 6)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(payload ?? "", QRCodeGenerator.ECCLevel.M);
        var svg = new SvgQRCode(data).GetGraphic(Math.Clamp(pixelsPerModule, 2, 20), "#1e293b", "#ffffff", drawQuietZones: true);
        return svg;
    }

    private static void TrackChange(ShenasnameDbContext db, int computerId, string category, string title, string? field, string? oldVal, string? newVal)
    {
        db.ComputerAuditEntries.Add(new ComputerAuditEntry
        {
            ComputerId = computerId,
            Category = category,
            Title = title,
            FieldOrComponent = field,
            OldValue = Clip(oldVal, 500),
            NewValue = Clip(newVal, 500),
            PerformedBy = "Agent",
            PerformedAtUtc = DateTime.UtcNow
        });
    }

    private static string Sig(params string?[] parts)
    {
        var raw = string.Join("|", parts.Select(p => (p ?? "").Trim()));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)))[..32];
    }

    private static string? Clip(string? s, int max) =>
        string.IsNullOrEmpty(s) ? s : (s.Length <= max ? s : s[..max]);
}
