using System.Text.Json;
using ClosedXML.Excel;
using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Infrastructure.Security;

namespace Shenasname.Infrastructure.Services;

public sealed class SwitchService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    INetworkProbeAdapter probe,
    SecretFieldProtector secrets) : ISwitchService
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private static readonly string[] Roles = ["Core", "Distribution", "Access"];
    private static readonly string[] LinkTypes = ["Fiber", "Copper", "Wireless"];

    public async Task<IReadOnlyList<NetworkSwitch>> ListAsync(string? search = null, string? role = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.NetworkSwitches.AsNoTracking().AsQueryable();
        if (!string.IsNullOrWhiteSpace(role) && Roles.Contains(role))
            q = q.Where(s => s.SwitchRole == role);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            q = q.Where(s => s.SwitchName.Contains(term) || s.SwitchCode.Contains(term) ||
                             (s.IpAddress != null && s.IpAddress.Contains(term)) ||
                             (s.Location != null && s.Location.Contains(term)) ||
                             (s.Brand != null && s.Brand.Contains(term)) ||
                             (s.Model != null && s.Model.Contains(term)));
        }
        return await q.OrderBy(s => s.SwitchRole == "Core" ? 0 : s.SwitchRole == "Distribution" ? 1 : 2)
            .ThenBy(s => s.SwitchCode).ToListAsync(ct);
    }

    public async Task<NetworkSwitch?> GetAsync(int id, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.NetworkSwitches.AsNoTracking().FirstOrDefaultAsync(s => s.Id == id, ct);
    }

    public Task<IReadOnlyList<SwitchUplinkDto>> GetUplinksAsync(NetworkSwitch sw) =>
        Task.FromResult(ParseUplinks(sw.UplinksJson));

    public Task<IReadOnlyList<SwitchPortViewDto>> GetPortsAsync(NetworkSwitch sw) =>
        Task.FromResult(ParsePorts(sw));

    internal static IReadOnlyList<SwitchUplinkDto> ParseUplinks(string? json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > 16000) return [];
        try
        {
            return JsonSerializer.Deserialize<List<SwitchUplinkDto>>(json, JsonOpts)?.Take(32).ToList() ?? [];
        }
        catch (JsonException) { return []; }
    }

    internal static IReadOnlyList<SwitchPortViewDto> ParsePorts(NetworkSwitch sw)
    {
        if (!string.IsNullOrWhiteSpace(sw.PortConfigsJson) && sw.PortConfigsJson.Length <= 60000)
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<List<SwitchPortViewDto>>(sw.PortConfigsJson, JsonOpts);
                if (parsed is { Count: > 0 }) return parsed.Take(128).ToList();
            }
            catch (JsonException) { /* fall back to generated panel */ }
        }

        var total = Math.Clamp(sw.TotalPorts ?? 24, 4, 96);
        var fiber = Math.Clamp(sw.FiberPortsCount ?? 4, 0, Math.Min(16, total));
        var lan = total - fiber;
        var isPoe = sw.SwitchRole == "Access";
        var list = new List<SwitchPortViewDto>(total);
        for (var i = 1; i <= total; i++)
        {
            var isFiber = i > lan;
            var uplink = isFiber && i == lan + 1;
            list.Add(new SwitchPortViewDto(
                i,
                sw.SwitchRole == "Core" ? $"Te1/0/{i}" : (isFiber ? $"Gi1/1/{i - lan}" : $"Gi1/0/{i}"),
                isFiber, isPoe && !isFiber, uplink, uplink,
                uplink ? 0 : 1,
                isFiber ? "10G" : "Auto",
                null, null,
                uplink ? sw.ParentSwitchCode : null,
                uplink ? sw.RemoteUplinkPort : null,
                isFiber ? "Fiber" : "Copper",
                sw.LastKnownOnline == false ? false : null));
        }
        return list;
    }

    public async Task<int> SaveAsync(SwitchSaveRequest request, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        var input = request.Switch;
        var code = (input.SwitchCode ?? string.Empty).Trim().ToUpperInvariant();
        var name = (input.SwitchName ?? string.Empty).Trim();
        if (code.Length is < 2 or > 50 || name.Length is < 2 or > 150)
            throw new InvalidOperationException("کد سوئیچ و نام سوئیچ الزامی است.");

        string? ip = string.IsNullOrWhiteSpace(input.IpAddress) ? null : input.IpAddress.Trim();
        if (ip is not null && !IpNetworkMath.IsValidIpv4(ip))
            throw new InvalidOperationException("آدرس IP سوئیچ معتبر نیست.");
        string? parentIp = string.IsNullOrWhiteSpace(input.ParentSwitchIp) ? null : input.ParentSwitchIp.Trim();
        if (parentIp is not null && !IpNetworkMath.IsValidIpv4(parentIp))
            throw new InvalidOperationException("آدرس IP سوئیچ بالادست معتبر نیست.");

        string? mac = string.IsNullOrWhiteSpace(input.MacAddress) ? null : NetworkValidators.NormalizeMac(input.MacAddress);
        if (!string.IsNullOrWhiteSpace(input.MacAddress) && mac is null)
            throw new InvalidOperationException("فرمت MAC سوئیچ معتبر نیست.");

        var role = Roles.Contains(input.SwitchRole) ? input.SwitchRole! : "Access";
        var linkType = LinkTypes.Contains(input.LinkType) ? input.LinkType! : "Copper";
        var parentCode = Cut(input.ParentSwitchCode?.Trim().ToUpperInvariant(), 50);
        if (string.Equals(parentCode, code, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("سوئیچ نمی‌تواند والد خودش باشد.");

        if (input.SnmpPort is < 1 or > 65535) throw new InvalidOperationException("پورت SNMP معتبر نیست.");
        if (request.NewSnmpCommunity is { Length: > 120 })
            throw new InvalidOperationException("طول Community حداکثر ۱۲۰ کاراکتر است.");

        var uplinks = (request.Uplinks ?? []).Take(32).Select(u => u with
        {
            Id = string.IsNullOrWhiteSpace(u.Id) ? SwitchUplinkDto.NewId() : u.Id[..Math.Min(16, u.Id.Length)],
            LocalPort = Cut(u.LocalPort, 100) ?? "",
            TargetSwitchCode = Cut(u.TargetSwitchCode?.ToUpperInvariant(), 50) ?? "",
            TargetSwitchName = Cut(u.TargetSwitchName, 150),
            TargetSwitchIp = IpNetworkMath.IsValidIpv4(u.TargetSwitchIp) ? u.TargetSwitchIp!.Trim() : null,
            RemotePort = Cut(u.RemotePort, 100) ?? "",
            LinkType = LinkTypes.Contains(u.LinkType) ? u.LinkType : "Fiber"
        }).ToList();

        var portsJson = request.Ports is { Count: > 0 }
            ? JsonSerializer.Serialize(request.Ports.Take(128), JsonOpts)
            : input.PortConfigsJson;

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.NetworkSwitches.AnyAsync(s => s.SwitchCode == code && s.Id != input.Id, ct))
            throw new InvalidOperationException($"کد سوئیچ «{code}» قبلاً ثبت شده است.");

        // Cycle guard: walking up the parent chain must never return to this switch.
        if (parentCode is not null)
        {
            var allCodes = await db.NetworkSwitches.AsNoTracking().Select(s => new { s.Id, s.SwitchCode, s.ParentSwitchCode }).ToListAsync(ct);
            var byCode = allCodes.Where(s => s.Id != input.Id).GroupBy(s => s.SwitchCode, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First().ParentSwitchCode, StringComparer.OrdinalIgnoreCase);
            var cursor = parentCode;
            for (var depth = 0; depth < 32 && cursor is not null; depth++)
            {
                if (string.Equals(cursor, code, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("حلقه در زنجیره سوئیچ‌های بالادست مجاز نیست.");
                cursor = byCode.TryGetValue(cursor, out var next) ? Cut(next?.ToUpperInvariant(), 50) : null;
            }
        }

        var strategy = db.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var entity = input.Id > 0
                ? await db.NetworkSwitches.FirstOrDefaultAsync(s => s.Id == input.Id, ct)
                  ?? throw new InvalidOperationException("سوئیچ یافت نشد.")
                : new NetworkSwitch();

            if (entity.Id == 0) db.NetworkSwitches.Add(entity);

            entity.SwitchCode = code;
            entity.SwitchName = name;
            entity.Brand = Cut(input.Brand, 100);
            entity.Model = Cut(input.Model, 150);
            entity.Location = Cut(input.Location, 200);
            entity.UpsCode = Cut(input.UpsCode?.ToUpperInvariant(), 50);
            entity.MacAddress = mac;
            entity.IpAddress = ip;
            entity.Vlan1 = Cut(input.Vlan1, 100);
            entity.Vlan30 = Cut(input.Vlan30, 100);
            entity.Trunk = Cut(input.Trunk, 100);
            entity.UpLink = Cut(input.UpLink, 100);
            entity.LinkType = linkType;
            entity.Status = Cut(input.Status, 50) ?? "فعال";
            entity.CableLabel = Cut(input.CableLabel, 50);
            entity.SwitchLabel = Cut(input.SwitchLabel, 50);
            entity.SwitchRole = role;
            entity.ParentSwitchCode = parentCode;
            entity.ParentSwitchIp = parentIp;
            entity.LocalUplinkPort = Cut(input.LocalUplinkPort, 100);
            entity.RemoteUplinkPort = Cut(input.RemoteUplinkPort, 100);
            entity.SnmpEnabled = input.SnmpEnabled;
            entity.SnmpPort = input.SnmpPort;
            entity.UplinksJson = JsonSerializer.Serialize(uplinks, JsonOpts);
            entity.PortConfigsJson = portsJson;
            entity.MapX = Math.Clamp(input.MapX, 0, 100);
            entity.MapY = Math.Clamp(input.MapY, 0, 100);

            await db.SaveChangesAsync(ct);

            if (!string.IsNullOrWhiteSpace(request.NewSnmpCommunity))
            {
                var enc = secrets.Protect("Switch", entity.Id, request.NewSnmpCommunity);
                entity.EncryptedSnmpCommunity = enc.Cipher;
                entity.SnmpNonceBase64 = enc.Nonce;
                entity.SnmpTagBase64 = enc.Tag;
                entity.SnmpKeyVersion = enc.Version;
                await db.SaveChangesAsync(ct);
            }

            await tx.CommitAsync(ct);
            return entity.Id;
        });
    }

    public async Task DeleteAsync(int id, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await db.NetworkSwitches.FirstOrDefaultAsync(s => s.Id == id, ct);
        if (entity is null) return;
        if (await db.NetworkSwitches.AnyAsync(s => s.ParentSwitchCode == entity.SwitchCode, ct))
            throw new InvalidOperationException("این سوئیچ والد سوئیچ‌های دیگر است؛ ابتدا سوئیچ‌های زیرمجموعه را به والد دیگری منتقل کنید.");
        db.NetworkSwitches.Remove(entity);
        await db.SaveChangesAsync(ct);
    }

    public async Task<(bool Success, string Message)> ScanAsync(int id, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var sw = await db.NetworkSwitches.FirstOrDefaultAsync(s => s.Id == id, ct)
                 ?? throw new InvalidOperationException("سوئیچ یافت نشد.");
        if (!IpNetworkMath.IsValidIpv4(sw.IpAddress))
            return (false, "برای اسکن SNMP، آدرس IPv4 معتبر روی سوئیچ ثبت نشده است.");

        var community = ResolveCommunity("Switch", sw.Id, sw.EncryptedSnmpCommunity, sw.SnmpNonceBase64, sw.SnmpTagBase64, sw.SnmpKeyVersion);
        var result = await probe.ScanSwitchAsync(sw.IpAddress!, sw.SnmpPort, community, ct);

        sw.LastKnownOnline = result.IsOnline;
        sw.LastLatencyMs = result.LatencyMs;
        sw.LastSnmpScanUtc = DateTime.UtcNow;
        if (!result.Success)
        {
            await db.SaveChangesAsync(ct);
            return (false, result.Error ?? "اسکن SNMP ناموفق بود.");
        }

        if (!string.IsNullOrWhiteSpace(result.SysName) && !sw.SwitchName.StartsWith("Simulated", StringComparison.OrdinalIgnoreCase))
            sw.IosVersion = Cut(result.Description, 250) ?? sw.IosVersion;
        sw.SysUptime = Cut(result.Uptime, 100) ?? sw.SysUptime;
        sw.SerialNumber = Cut(result.SerialNumber, 100) ?? sw.SerialNumber;
        sw.TotalPorts = result.TotalPorts ?? sw.TotalPorts;
        sw.ActivePorts = result.ActivePorts ?? sw.ActivePorts;
        sw.LanPortsCount = result.LanPorts ?? sw.LanPortsCount;
        sw.FiberPortsCount = result.FiberPorts ?? sw.FiberPortsCount;
        sw.PoePortsCount = result.PoePorts ?? sw.PoePortsCount;
        sw.CpuUsage = result.CpuPercent ?? sw.CpuUsage;
        sw.Temperature = result.TemperatureC ?? sw.Temperature;
        sw.PoeTotalBudgetWatts = result.PoeBudgetWatts ?? sw.PoeTotalBudgetWatts;
        sw.PoeConsumedWatts = result.PoeConsumedWatts ?? sw.PoeConsumedWatts;
        if (sw.PoeTotalBudgetWatts.HasValue && sw.PoeConsumedWatts.HasValue)
        {
            sw.PoeRemainingWatts = Math.Max(0, sw.PoeTotalBudgetWatts.Value - sw.PoeConsumedWatts.Value);
            sw.PoEStatus = $"فعال ({sw.PoeConsumedWatts}W از {sw.PoeTotalBudgetWatts}W)";
        }

        // Merge discovered link state with manually documented device/VLAN mappings.
        var existingPorts = ParsePorts(sw).ToDictionary(p => p.PortNumber);
        var merged = result.Ports.Select(p => existingPorts.TryGetValue(p.PortNumber, out var old)
            ? p with
            {
                ConnectedDeviceName = old.ConnectedDeviceName ?? p.ConnectedDeviceName,
                ConnectedIp = old.ConnectedIp ?? p.ConnectedIp,
                ConnectedMac = old.ConnectedMac ?? p.ConnectedMac,
                VlanId = old.VlanId != 1 ? old.VlanId : p.VlanId,
                IsUplink = old.IsUplink || p.IsUplink,
                IsTrunk = old.IsTrunk || p.IsTrunk
            }
            : p).ToList();
        sw.PortConfigsJson = JsonSerializer.Serialize(merged, JsonOpts);
        sw.CdpNeighborsJson = JsonSerializer.Serialize(result.Neighbors, JsonOpts);

        await db.SaveChangesAsync(ct);
        return (true, $"اسکن موفق ({probe.ModeName}): {sw.ActivePorts}/{sw.TotalPorts} پورت فعال" +
                      (sw.PoEStatus is not null ? $"، PoE: {sw.PoEStatus}" : "") + $".");
    }

    public async Task SavePortAsync(int switchId, SwitchPortViewDto port, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var sw = await db.NetworkSwitches.FirstOrDefaultAsync(s => s.Id == switchId, ct)
                 ?? throw new InvalidOperationException("سوئیچ یافت نشد.");
        var ports = ParsePorts(sw).ToList();
        var idx = ports.FindIndex(p => p.PortNumber == port.PortNumber);
        if (idx < 0) throw new InvalidOperationException("پورت یافت نشد.");
        if (port.VlanId is < 0 or > 4094) throw new InvalidOperationException("شماره VLAN باید بین ۰ تا ۴۰۹۴ باشد.");
        if (!string.IsNullOrWhiteSpace(port.ConnectedIp) && !IpNetworkMath.IsValidIpv4(port.ConnectedIp))
            throw new InvalidOperationException("IP متصل به پورت معتبر نیست.");

        ports[idx] = port with
        {
            ConnectedDeviceName = Cut(port.ConnectedDeviceName, 200),
            ConnectedIp = string.IsNullOrWhiteSpace(port.ConnectedIp) ? null : port.ConnectedIp.Trim(),
            ConnectedMac = NetworkValidators.NormalizeMac(port.ConnectedMac),
            LinkType = LinkTypes.Contains(port.LinkType) ? port.LinkType : "Copper"
        };
        sw.PortConfigsJson = JsonSerializer.Serialize(ports, JsonOpts);
        sw.ActivePorts = ports.Count(p => p.IsOnline == true);
        await db.SaveChangesAsync(ct);
    }

    public async Task<byte[]> ExportExcelAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewSwitches, ct);
        var switches = await ListAsync(null, null, ct);
        using var wb = new XLWorkbook();
        var ws = wb.Worksheets.Add("Switches");
        ws.RightToLeft = true;
        string[] headers = ["کد سوئیچ", "نام سوئیچ", "برند", "مدل", "IP", "MAC", "موقعیت", "نقش", "سوئیچ والد", "پورت Uplink محلی", "پورت Uplink مقصد", "نوع لینک", "کد UPS", "VLAN 1", "VLAN 30", "وضعیت", "لیبل کابل", "لیبل سوئیچ"];
        for (var i = 0; i < headers.Length; i++)
        {
            var c = ws.Cell(1, i + 1);
            c.Value = headers[i];
            c.Style.Font.Bold = true;
            c.Style.Fill.BackgroundColor = XLColor.FromHtml("#7367F0");
            c.Style.Font.FontColor = XLColor.White;
        }
        var row = 2;
        foreach (var s in switches)
        {
            ws.Cell(row, 1).Value = s.SwitchCode;
            ws.Cell(row, 2).Value = s.SwitchName;
            ws.Cell(row, 3).Value = s.Brand;
            ws.Cell(row, 4).Value = s.Model;
            ws.Cell(row, 5).Value = s.IpAddress;
            ws.Cell(row, 6).Value = s.MacAddress;
            ws.Cell(row, 7).Value = s.Location;
            ws.Cell(row, 8).Value = s.SwitchRole;
            ws.Cell(row, 9).Value = s.ParentSwitchCode;
            ws.Cell(row, 10).Value = s.LocalUplinkPort;
            ws.Cell(row, 11).Value = s.RemoteUplinkPort;
            ws.Cell(row, 12).Value = s.LinkType;
            ws.Cell(row, 13).Value = s.UpsCode;
            ws.Cell(row, 14).Value = s.Vlan1;
            ws.Cell(row, 15).Value = s.Vlan30;
            ws.Cell(row, 16).Value = s.Status;
            ws.Cell(row, 17).Value = s.CableLabel;
            ws.Cell(row, 18).Value = s.SwitchLabel;
            row++;
        }
        ws.Columns().AdjustToContents();
        using var ms = new MemoryStream();
        wb.SaveAs(ms);
        return ms.ToArray();
    }

    public async Task<(int Added, int Updated, IReadOnlyList<string> Errors)> ImportExcelAsync(Stream xlsxStream, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        if (xlsxStream.Length > 5 * 1024 * 1024)
            throw new InvalidOperationException("حجم فایل اکسل نباید بیش از ۵ مگابایت باشد.");

        using var wb = new XLWorkbook(xlsxStream);
        var ws = wb.Worksheets.FirstOrDefault() ?? throw new InvalidOperationException("شیت اکسل یافت نشد.");
        var errors = new List<string>();
        int added = 0, updated = 0;
        var lastRow = Math.Min(ws.LastRowUsed()?.RowNumber() ?? 1, 501);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        for (var r = 2; r <= lastRow; r++)
        {
            ct.ThrowIfCancellationRequested();
            string Cell(int col) => ws.Cell(r, col).GetString().Trim();
            var code = Cell(1).ToUpperInvariant();
            var name = Cell(2);
            if (string.IsNullOrWhiteSpace(code) && string.IsNullOrWhiteSpace(name)) continue;
            if (code.Length is < 2 or > 50 || name.Length < 2)
            {
                errors.Add($"ردیف {r}: کد و نام سوئیچ الزامی است.");
                continue;
            }
            var ip = Cell(5);
            if (ip.Length > 0 && !IpNetworkMath.IsValidIpv4(ip))
            {
                errors.Add($"ردیف {r}: IP «{ip}» معتبر نیست.");
                continue;
            }
            var mac = Cell(6);
            if (mac.Length > 0 && NetworkValidators.NormalizeMac(mac) is null)
            {
                errors.Add($"ردیف {r}: MAC «{mac}» معتبر نیست.");
                continue;
            }

            var entity = await db.NetworkSwitches.FirstOrDefaultAsync(s => s.SwitchCode == code, ct);
            if (entity is null)
            {
                entity = new NetworkSwitch { SwitchCode = code };
                db.NetworkSwitches.Add(entity);
                added++;
            }
            else updated++;

            entity.SwitchName = Cut(name, 150)!;
            entity.Brand = Cut(Cell(3), 100);
            entity.Model = Cut(Cell(4), 150);
            entity.IpAddress = ip.Length > 0 ? ip : null;
            entity.MacAddress = NetworkValidators.NormalizeMac(mac);
            entity.Location = Cut(Cell(7), 200);
            entity.SwitchRole = Roles.Contains(Cell(8)) ? Cell(8) : "Access";
            entity.ParentSwitchCode = Cut(Cell(9).ToUpperInvariant(), 50);
            entity.LocalUplinkPort = Cut(Cell(10), 100);
            entity.RemoteUplinkPort = Cut(Cell(11), 100);
            entity.LinkType = LinkTypes.Contains(Cell(12)) ? Cell(12) : "Copper";
            entity.UpsCode = Cut(Cell(13).ToUpperInvariant(), 50);
            entity.Vlan1 = Cut(Cell(14), 100);
            entity.Vlan30 = Cut(Cell(15), 100);
            entity.Status = Cut(Cell(16), 50) ?? "فعال";
            entity.CableLabel = Cut(Cell(17), 50);
            entity.SwitchLabel = Cut(Cell(18), 50);
        }

        await db.SaveChangesAsync(ct);
        return (added, updated, errors);
    }

    internal string ResolveCommunity(string kind, int id, string? cipher, string? nonce, string? tag, int version)
    {
        if (string.IsNullOrWhiteSpace(cipher) || string.IsNullOrWhiteSpace(nonce) || string.IsNullOrWhiteSpace(tag))
            return "public";
        return secrets.Unprotect(kind, id, cipher, nonce, tag, version);
    }

    private static string? Cut(string? s, int max) =>
        string.IsNullOrWhiteSpace(s) ? null : s.Trim()[..Math.Min(max, s.Trim().Length)];
}
