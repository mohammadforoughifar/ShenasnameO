using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

internal static partial class IpamDefaults
{
    [GeneratedRegex("^[a-zA-Z0-9_-]{1,64}$")]
    internal static partial Regex SubnetIdRegex();

    [GeneratedRegex("^ti-[a-z0-9-]{1,55}$")]
    internal static partial Regex IconRegex();

    [GeneratedRegex("^ext:[0-9]{2,6}$")]
    internal static partial Regex ExtensionKeyRegex();

    internal static readonly string[] AllowedColors = ["primary", "success", "danger", "warning", "info", "secondary", "dark"];

    internal static readonly SubnetRangeDto[] Defaults =
    [
        new("sub-pc", "سیستم‌ها و کلاینت‌ها", ["170.10.0", "170.10.1"], 24, "170.10.0.1", IpCategory.Computers, "ti-device-desktop", "primary"),
        new("sub-voip", "تلفن‌های ویپ (Yealink Fleet)", ["170.10.150", "170.10.151"], 24, "170.10.150.1", IpCategory.VoipPhones, "ti-phone-call", "success"),
        new("sub-srv", "سرورها و پورت‌های مدیریتی iLO", ["170.10.10"], 24, "170.10.10.1", IpCategory.ServersAndIlo, "ti-server", "danger"),
        new("sub-cctv", "دوربین‌های مداربسته و NVR", ["170.20.0"], 24, "170.20.0.1", IpCategory.CctvCameras, "ti-video", "warning"),
        new("sub-net", "تجهیزات شبکه، آنتن و پرینتر", ["170.10.2"], 24, "170.10.2.1", IpCategory.NetworkAndPrinters, "ti-router", "info")
    ];

    internal static List<string> ParsePrefixes(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            var raw = JsonSerializer.Deserialize<List<string>>(json) ?? [];
            return raw.Select(p => IpNetworkMath.TryParsePrefix24(p, out var n) ? n : null)
                .Where(p => p is not null).Select(p => p!)
                .Distinct(StringComparer.Ordinal).Take(32).ToList();
        }
        catch (JsonException) { return []; }
    }

    internal static SubnetRangeDto ToDto(SubnetConfig e) =>
        new(e.Id, e.Title, ParsePrefixes(e.PrefixesJson), e.Cidr, e.GatewayIp,
            Enum.IsDefined(typeof(IpCategory), e.Category) ? (IpCategory)e.Category : IpCategory.Custom, e.Icon, e.Color);
}

public sealed class IpamService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser) : IIpamService
{
    private sealed record RegisteredIp(
        string Name, string Type, string? Code, string? FullName, string? WindowsUser,
        string? Dept, string? Mac, bool IsActive, string? Extension, string? Nav, DateTime? LastSeenUtc);

    public async Task<IReadOnlyList<SubnetSummaryDto>> GetSubnetsWithStatsAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewIpam, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var subnets = await LoadSubnetsAsync(db, ct);
        var registered = await LoadRegisteredIpsAsync(db, ct);
        var unregistered = await LoadUnregisteredOnlineAsync(db, registered, ct);
        var reservations = await db.IpReservations.AsNoTracking().ToDictionaryAsync(r => r.TargetKey, StringComparer.OrdinalIgnoreCase, ct);

        var result = new List<SubnetSummaryDto>();
        foreach (var sub in subnets)
        {
            var perPrefix = new Dictionary<string, SubnetStatisticsDto>(StringComparer.Ordinal);
            foreach (var prefix in sub.Prefixes)
                perPrefix[prefix] = ComputeStats(sub, prefix, registered, unregistered, reservations);
            var total = Aggregate(perPrefix.Values);
            result.Add(new SubnetSummaryDto(sub, total, perPrefix));
        }
        return result;
    }

    public async Task<IpamSnapshotDto> GetGridAsync(string subnetId, string? prefix = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewIpam, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var subnets = await LoadSubnetsAsync(db, ct);
        var sub = subnets.FirstOrDefault(s => s.Id == subnetId) ?? subnets.First();
        var activePrefix = prefix is not null && sub.Prefixes.Contains(prefix, StringComparer.Ordinal)
            ? prefix
            : sub.Prefixes.FirstOrDefault() ?? "170.10.0";

        var registered = await LoadRegisteredIpsAsync(db, ct);
        var unregistered = await LoadUnregisteredOnlineAsync(db, registered, ct);
        var reservations = await db.IpReservations.AsNoTracking().ToDictionaryAsync(r => r.TargetKey, StringComparer.OrdinalIgnoreCase, ct);
        var cells = BuildCells(sub, activePrefix, registered, unregistered, reservations);
        var stats = ComputeStatsFromCells(cells);
        return new IpamSnapshotDto(sub, activePrefix, cells, stats);
    }

    public async Task SaveSubnetAsync(SubnetRangeDto dto, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageIpam, ct);
        var id = (dto.Id ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(id)) id = $"sub-{Guid.NewGuid():N}"[..10];
        if (!IpamDefaults.SubnetIdRegex().IsMatch(id))
            throw new InvalidOperationException("شناسه ساب‌نت فقط می‌تواند شامل حروف انگلیسی، عدد، خط تیره و زیرخط باشد.");

        var title = (dto.Title ?? string.Empty).Trim();
        if (title.Length is < 2 or > 150)
            throw new InvalidOperationException("عنوان ساب‌نت الزامی است (۲ تا ۱۵۰ کاراکتر).");

        var prefixes = new List<string>();
        foreach (var p in dto.Prefixes.Take(40))
        {
            if (!IpNetworkMath.TryParsePrefix24(p, out var norm))
                throw new InvalidOperationException($"رنج «{p}» معتبر نیست. فرمت صحیح مثال: 170.10.0 یا 170.10.0.0/24");
            if (!prefixes.Contains(norm, StringComparer.Ordinal)) prefixes.Add(norm);
        }
        if (prefixes.Count == 0)
            throw new InvalidOperationException("حداقل یک رنج /۲۴ معتبر وارد کنید.");

        var gateway = string.IsNullOrWhiteSpace(dto.GatewayIp) ? null : dto.GatewayIp.Trim();
        if (gateway is not null && !IpNetworkMath.IsValidIpv4(gateway))
            throw new InvalidOperationException("آدرس Gateway معتبر نیست.");

        if (!Enum.IsDefined(dto.Category)) throw new InvalidOperationException("دسته‌بندی ساب‌نت معتبر نیست.");
        var color = IpamDefaults.AllowedColors.Contains(dto.Color) ? dto.Color : "primary";
        var iconRaw = dto.Icon ?? "";
        var icon = IpamDefaults.IconRegex().IsMatch(iconRaw) ? iconRaw : "ti-network";

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await db.SubnetConfigs.FirstOrDefaultAsync(s => s.Id == id, ct);
        if (entity is null)
        {
            entity = new SubnetConfig { Id = id };
            db.SubnetConfigs.Add(entity);
        }
        entity.Title = title;
        entity.PrefixesJson = JsonSerializer.Serialize(prefixes);
        entity.Cidr = 24;
        entity.GatewayIp = gateway;
        entity.Category = (int)dto.Category;
        entity.Color = color;
        entity.Icon = icon;
        await db.SaveChangesAsync(ct);
    }

    public async Task DeleteSubnetAsync(string subnetId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageIpam, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await db.SubnetConfigs.FirstOrDefaultAsync(s => s.Id == subnetId, ct);
        if (entity is null) return;
        db.SubnetConfigs.Remove(entity);
        await db.SaveChangesAsync(ct);
    }

    public async Task ReserveAsync(string targetKey, string? note, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageIpam, ct);
        var key = (targetKey ?? string.Empty).Trim();
        var isExt = IpamDefaults.ExtensionKeyRegex().IsMatch(key);
        if (!isExt)
        {
            if (!IpNetworkMath.IsValidIpv4(key))
                throw new InvalidOperationException("کلید رزرو باید یک آدرس IPv4 معتبر یا داخلی (ext:305) باشد.");
            var host = IpNetworkMath.GetHostNumber(key);
            if (host is 0 or 255)
                throw new InvalidOperationException("آدرس شبکه (.0) و Broadcast (.255) قابل رزرو نیستند.");
        }

        if (note?.Length > 500) throw new InvalidOperationException("توضیحات رزرو حداکثر ۵۰۰ کاراکتر است.");
        var username = await currentUser.GetUsernameAsync(ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.IpReservations.AnyAsync(r => r.TargetKey == key, ct))
            throw new InvalidOperationException("این آدرس / داخلی قبلاً رزرو شده است.");

        db.IpReservations.Add(new IpReservation
        {
            TargetKey = key,
            ReservedBy = username,
            Note = note?.Trim(),
            ReservedAtUtc = DateTime.UtcNow
        });
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            throw new InvalidOperationException("این آدرس هم‌اکنون توسط کاربر دیگری رزرو شد.");
        }
    }

    public async Task ReleaseAsync(string targetKey, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageIpam, ct);
        var key = (targetKey ?? string.Empty).Trim();
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await db.IpReservations.FirstOrDefaultAsync(r => r.TargetKey == key, ct);
        if (entity is null) return;
        db.IpReservations.Remove(entity);
        await db.SaveChangesAsync(ct);
    }

    // ==================== Internal builders ====================

    private static async Task<List<SubnetRangeDto>> LoadSubnetsAsync(ShenasnameDbContext db, CancellationToken ct)
    {
        var rows = await db.SubnetConfigs.AsNoTracking().OrderBy(s => s.Category).ThenBy(s => s.Id).ToListAsync(ct);
        if (rows.Count == 0) return IpamDefaults.Defaults.ToList();
        return rows.Select(IpamDefaults.ToDto).Where(s => s.Prefixes.Count > 0).ToList();
    }

    private static async Task<Dictionary<string, RegisteredIp>> LoadRegisteredIpsAsync(ShenasnameDbContext db, CancellationToken ct)
    {
        var map = new Dictionary<string, RegisteredIp>(StringComparer.OrdinalIgnoreCase);
        var now = DateTime.UtcNow;
        var onlineThreshold = now.AddMinutes(-20);

        void Put(string? rawIp, RegisteredIp info)
        {
            if (!IpNetworkMath.IsValidIpv4(rawIp)) return;
            var ip = rawIp!.Trim();
            // Prefer active records over offline duplicates
            if (!map.TryGetValue(ip, out var existing) || (!existing.IsActive && info.IsActive))
                map[ip] = info;
        }

        foreach (var c in await db.Computers.AsNoTracking().ToListAsync(ct))
        {
            var active = c.LastSeenAtUtc >= onlineThreshold;
            var type = c.MachineName.StartsWith("SRV", StringComparison.OrdinalIgnoreCase) ? "سرور" : "کلاینت";
            var ips = new List<string?> { c.IPv4Address, c.WifiIPv4Address };
            if (!string.IsNullOrWhiteSpace(c.AllIpAddresses))
                ips.AddRange(c.AllIpAddresses.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries));
            foreach (var ip in ips.Distinct())
                Put(ip, new RegisteredIp(c.MachineName, type, c.PersonnelCode, c.PersonnelFullName, c.CurrentUser,
                    c.DepartmentName, c.MacAddress, active, null, $"/computer/{c.Id}", c.LastSeenAtUtc));
        }

        foreach (var s in await db.NetworkSwitches.AsNoTracking().ToListAsync(ct))
            Put(s.IpAddress, new RegisteredIp(s.SwitchName, $"سوئیچ {s.SwitchRole}", null, null, null, s.Location, s.MacAddress, s.LastKnownOnline != false, null, "/switches", s.LastSnmpScanUtc));
        foreach (var m in await db.MikrotikAntennas.AsNoTracking().ToListAsync(ct))
            Put(m.IpAddress, new RegisteredIp(m.IdentityName, "آنتن میکروتیک", null, null, null, m.Location, m.MacAddress, m.IsOnline, null, "/mikrotik-antennas", m.LastSeenAtUtc));
        foreach (var cam in await db.CameraDevices.AsNoTracking().ToListAsync(ct))
            Put(cam.IpAddress, new RegisteredIp(cam.CameraName ?? $"{cam.Brand} {cam.Model}", cam.IsCustoms ? "دوربین گمرک" : "دوربین", null, null, null, cam.Location, cam.MacAddress, cam.IsOnline, null, cam.IsCustoms ? "/customs-cameras" : "/cameras", cam.LastSeenAtUtc));
        foreach (var nvr in await db.NvrDevices.AsNoTracking().ToListAsync(ct))
        {
            Put(nvr.IpLan1, new RegisteredIp($"NVR {nvr.Brand}", "ذخیره‌ساز NVR", null, null, null, nvr.Location, nvr.MacAddress, nvr.IsOnline, null, "/nvrs", null));
            Put(nvr.IpLan2, new RegisteredIp($"NVR {nvr.Brand} (LAN2)", "ذخیره‌ساز NVR", null, null, null, nvr.Location, nvr.MacAddress, nvr.IsOnline, null, "/nvrs", null));
        }
        foreach (var p in await db.NetworkPrinters.AsNoTracking().Where(p => p.ConnectionType == "Network").ToListAsync(ct))
            Put(p.IpAddress, new RegisteredIp(p.PrinterName, "پرینتر شبکه", null, null, null, p.DepartmentName ?? p.Location, p.MacAddress, p.Status != "Offline", null, "/printers", p.LastSnmpSyncUtc));
        foreach (var v in await db.VoipPhones.AsNoTracking().ToListAsync(ct))
            Put(v.IpAddress, new RegisteredIp($"Yealink {v.Model ?? "SIP"}", "تلفن VoIP", v.PersonnelCode, v.FullName, null, v.Department, v.MacAddress, v.RegistrationStatus == "Registered", v.Extension, "/voip", v.LastSeenAtUtc));
        foreach (var vc in await db.VaultCredentials.AsNoTracking().ToListAsync(ct))
            if (IpNetworkMath.IsValidIpv4(vc.HostOrIp))
                Put(vc.HostOrIp, new RegisteredIp(vc.Title, vc.Category, null, null, vc.Username, vc.Location, null, true, null, "/infrastructure-vault", null));

        return map;
    }

    private static async Task<Dictionary<string, NetworkDiscoveredDevice>> LoadUnregisteredOnlineAsync(
        ShenasnameDbContext db, Dictionary<string, RegisteredIp> registered, CancellationToken ct)
    {
        var rogue = await db.NetworkDiscoveredDevices.AsNoTracking()
            .Where(d => d.IsOnline && d.CurrentIpAddress != null)
            .ToListAsync(ct);
        var dict = new Dictionary<string, NetworkDiscoveredDevice>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in rogue)
            if (d.CurrentIpAddress is not null && !registered.ContainsKey(d.CurrentIpAddress))
                dict.TryAdd(d.CurrentIpAddress, d);
        return dict;
    }

    private static List<IpGridCellDto> BuildCells(
        SubnetRangeDto sub,
        string prefix,
        Dictionary<string, RegisteredIp> registered,
        Dictionary<string, NetworkDiscoveredDevice> unregistered,
        Dictionary<string, IpReservation> reservations)
    {
        var cells = new List<IpGridCellDto>(254);
        var firstGatewayIp = sub.GatewayIp;
        if (string.IsNullOrWhiteSpace(firstGatewayIp)) firstGatewayIp = $"{prefix}.1";

        for (var host = 1; host <= 254; host++)
        {
            var ip = $"{prefix}.{host}";
            reservations.TryGetValue(ip, out var res);
            var resDto = res is null ? null : new ReservationDto(res.Id, res.TargetKey, res.ReservedBy, res.Note, res.ReservedAtUtc);

            if (string.Equals(ip, firstGatewayIp, StringComparison.OrdinalIgnoreCase) || host == 1)
            {
                cells.Add(new IpGridCellDto(host, ip, IpAddressState.GatewayOrReserved, "Gateway / روتر شبکه", "Gateway",
                    null, null, null, null, null, null, null, resDto, null, null));
                continue;
            }

            if (registered.TryGetValue(ip, out var reg))
            {
                cells.Add(new IpGridCellDto(host, ip,
                    reg.IsActive ? IpAddressState.RegisteredAndActive : IpAddressState.RegisteredOffline,
                    reg.Name, reg.Type, reg.Code, reg.FullName, reg.WindowsUser, reg.Dept, reg.Mac, null,
                    reg.Extension, resDto, reg.Nav, reg.LastSeenUtc));
                continue;
            }

            if (unregistered.TryGetValue(ip, out var unk))
            {
                cells.Add(new IpGridCellDto(host, ip, IpAddressState.UnregisteredActive,
                    unk.Hostname ?? unk.ModelHint ?? "دستگاه ناشناس", $"ناشناس ({unk.DeviceType})",
                    null, unk.OwnerFullName, null, null, unk.MacAddress, null, null, resDto, "/network-radar", unk.LastSeenAtUtc));
                continue;
            }

            if (resDto is not null)
            {
                cells.Add(new IpGridCellDto(host, ip, IpAddressState.ManualReserved,
                    "رزرو دستی", "رزرو شده", null, resDto.ReservedBy, null, null, null, null, null, resDto, null, null));
                continue;
            }

            cells.Add(new IpGridCellDto(host, ip, IpAddressState.Free, null, null, null, null, null, null, null, null, null, null, null, null));
        }
        return cells;
    }

    private static SubnetStatisticsDto ComputeStats(
        SubnetRangeDto sub,
        string prefix,
        Dictionary<string, RegisteredIp> registered,
        Dictionary<string, NetworkDiscoveredDevice> unregistered,
        Dictionary<string, IpReservation> reservations) =>
        ComputeStatsFromCells(BuildCells(sub, prefix, registered, unregistered, reservations));

    private static SubnetStatisticsDto ComputeStatsFromCells(IReadOnlyList<IpGridCellDto> cells) =>
        new(
            cells.Count(c => c.State == IpAddressState.Free),
            cells.Count(c => c.State == IpAddressState.RegisteredAndActive),
            cells.Count(c => c.State == IpAddressState.RegisteredOffline),
            cells.Count(c => c.State == IpAddressState.UnregisteredActive),
            cells.Count(c => c.State == IpAddressState.GatewayOrReserved),
            cells.Count(c => c.State == IpAddressState.ManualReserved));

    private static SubnetStatisticsDto Aggregate(IEnumerable<SubnetStatisticsDto> items)
    {
        var list = items.ToList();
        if (list.Count == 0) return new SubnetStatisticsDto(254, 0, 0, 0, 0, 0);
        return new SubnetStatisticsDto(
            list.Sum(s => s.FreeCount),
            list.Sum(s => s.RegisteredActiveCount),
            list.Sum(s => s.RegisteredOfflineCount),
            list.Sum(s => s.UnregisteredActiveCount),
            list.Sum(s => s.ReservedCount),
            list.Sum(s => s.ManualReservedCount),
            list.Sum(s => s.TotalHosts));
    }
}
