using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

public sealed class NetworkTopologyService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser) : INetworkTopologyService
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private const string Green = "#28c76f";
    private const string Red = "#ea5455";
    private const string Orange = "#ff9f43";
    private const string Gray = "#82868b";

    public async Task<TopologyGraphDto> BuildGraphAsync(string? locationFilter = null, string mode = "backbone", CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewTopology, ct);
        mode = mode is "full" or "wireless" or "map" ? mode : "backbone";

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var switches = await db.NetworkSwitches.AsNoTracking().ToListAsync(ct);
        var upsList = await db.UpsDevices.AsNoTracking().ToListAsync(ct);
        var antennas = await db.MikrotikAntennas.AsNoTracking().ToListAsync(ct);
        var cameras = mode is "full" or "map" ? await db.CameraDevices.AsNoTracking().ToListAsync(ct) : [];
        var nvrs = mode is "full" or "map" ? await db.NvrDevices.AsNoTracking().ToListAsync(ct) : [];
        var printers = mode == "full" ? await db.NetworkPrinters.AsNoTracking().Where(p => p.IpAddress != null).ToListAsync(ct) : [];
        var voips = mode == "full" ? await db.VoipPhones.AsNoTracking().Where(v => v.IpAddress != null).ToListAsync(ct) : [];
        var computers = mode == "full" ? await db.Computers.AsNoTracking().Where(c => c.IPv4Address != null).ToListAsync(ct) : [];

        var locations = switches.Select(s => s.Location)
            .Concat(upsList.Select(u => u.Location))
            .Concat(antennas.Select(a => a.Location))
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .Select(l => l!.Trim())
            .Distinct(StringComparer.Ordinal)
            .OrderBy(l => l).ToList();

        bool InScope(string? loc) => string.IsNullOrWhiteSpace(locationFilter) ||
                                     string.Equals((loc ?? "").Trim(), locationFilter.Trim(), StringComparison.Ordinal);

        var scopedSwitches = switches.Where(s => InScope(s.Location)).ToList();
        var scopedUps = upsList.Where(u => InScope(u.Location)).ToList();
        var scopedAntennas = antennas.Where(a => InScope(a.Location) || string.IsNullOrWhiteSpace(locationFilter)).ToList();

        var nodes = new Dictionary<string, TopologyNodeDto>(StringComparer.Ordinal);
        var pendingEdges = new List<TopologyEdgeDto>();
        var edgeKeys = new HashSet<string>(StringComparer.Ordinal);

        // Deferred edge materialization: nodes may be inserted in any order, and location filtering can
        // exclude a parent switch / UPS / peer. Only materialize edges whose BOTH endpoints exist in `nodes`
        // so vis-network never receives a dangling edge reference.
        void AddEdge(string from, string to, string linkType, string label, bool up)
        {
            if (from == to) return;
            var key = string.CompareOrdinal(from, to) < 0 ? $"{from}|{to}" : $"{to}|{from}";
            if (!edgeKeys.Add(key)) return;
            pendingEdges.Add(new TopologyEdgeDto(from, to, linkType, label, up));
        }

        var byCode = switches.Where(s => !string.IsNullOrWhiteSpace(s.SwitchCode))
            .GroupBy(s => s.SwitchCode.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var byIp = switches.Where(s => !string.IsNullOrWhiteSpace(s.IpAddress))
            .GroupBy(s => s.IpAddress!.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var upsByCode = upsList.GroupBy(u => u.UpsCode.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        NetworkSwitch? ResolveParent(NetworkSwitch sw)
        {
            if (!string.IsNullOrWhiteSpace(sw.ParentSwitchCode) && byCode.TryGetValue(sw.ParentSwitchCode.Trim(), out var p1) && p1.Id != sw.Id)
                return p1;
            if (!string.IsNullOrWhiteSpace(sw.ParentSwitchIp) && byIp.TryGetValue(sw.ParentSwitchIp.Trim(), out var p2) && p2.Id != sw.Id)
                return p2;
            foreach (var up in SwitchService.ParseUplinks(sw.UplinksJson))
            {
                if (!string.IsNullOrWhiteSpace(up.TargetSwitchCode) && byCode.TryGetValue(up.TargetSwitchCode.Trim(), out var p3) && p3.Id != sw.Id)
                    return p3;
                if (!string.IsNullOrWhiteSpace(up.TargetSwitchIp) && byIp.TryGetValue(up.TargetSwitchIp.Trim(), out var p4) && p4.Id != sw.Id)
                    return p4;
            }
            if (sw.SwitchRole != "Core")
                return switches.FirstOrDefault(s => s.SwitchRole == "Core" && s.Id != sw.Id);
            return null;
        }

        // Root-cause state resolution with cycle guard.
        var switchStates = new Dictionary<int, (string Status, string Color, string Cause)>();
        foreach (var sw in switches)
            switchStates[sw.Id] = ResolveSwitchState(sw, ResolveParent, switchStates);

        if (mode != "wireless")
        {
            // UPS power nodes
            foreach (var ups in scopedUps)
            {
                nodes[$"ups_{ups.Id}"] = new TopologyNodeDto(
                    $"ups_{ups.Id}", $"UPS {ups.UpsCode}", "ups",
                    $"{ups.Brand} • {ups.PowerKva} kVA", ups.IpAddress,
                    ups.IsOnline ? "Online" : "Offline", ups.IsOnline ? "#00cfe8" : Red, 0,
                    ups.IsOnline ? "تغذیه پشتیبان فعال" : "UPS آفلاین / اخطار برق!",
                    0, ups.Location, "/ups-devices", null, null, null, 8, 92,
                    $"{ups.BatteryCount ?? 0} باتری");
            }

            foreach (var sw in scopedSwitches)
            {
                var (status, color, cause) = switchStates[sw.Id];
                var level = sw.SwitchRole == "Core" ? 0 : sw.SwitchRole == "Distribution" ? 1 : 2;
                var uplinkPorts = string.IsNullOrWhiteSpace(sw.LocalUplinkPort) && string.IsNullOrWhiteSpace(sw.RemoteUplinkPort)
                    ? "" : $" ({sw.LocalUplinkPort ?? "?"} ⟷ {sw.RemoteUplinkPort ?? "?"})";
                var linkFa = string.Equals(sw.LinkType, "Fiber", StringComparison.OrdinalIgnoreCase) ? "فیبر نوری" : "کابل مسی";
                var metrics = $"{sw.ActivePorts ?? 0}/{sw.TotalPorts ?? 24} پورت فعال" +
                              (sw.PoeConsumedWatts.HasValue ? $" • PoE {sw.PoeConsumedWatts}W" : "");

                nodes[$"sw_{sw.Id}"] = new TopologyNodeDto(
                    $"sw_{sw.Id}", sw.SwitchName, "switch",
                    $"{sw.SwitchCode} • {RoleFa(sw.SwitchRole)}", sw.IpAddress,
                    status, color, sw.LastLatencyMs ?? 0, cause, level,
                    sw.Location, "/switches", null, null, sw.MacAddress, sw.MapX, sw.MapY, metrics);

                var parent = ResolveParent(sw);
                if (parent is not null)
                {
                    var linkUp = sw.LastKnownOnline != false && parent.LastKnownOnline != false;
                    AddEdge($"sw_{parent.Id}", $"sw_{sw.Id}", sw.LinkType ?? "Copper", $"{linkFa}{uplinkPorts}", linkUp);
                }
                if (!string.IsNullOrWhiteSpace(sw.UpsCode) && upsByCode.TryGetValue(sw.UpsCode.Trim(), out var ups))
                    AddEdge($"ups_{ups.Id}", $"sw_{sw.Id}", "Power", $"تغذیه UPS {ups.UpsCode}", ups.IsOnline);

                // Redundant uplinks from UplinksJson
                foreach (var up in SwitchService.ParseUplinks(sw.UplinksJson))
                {
                    NetworkSwitch? target = null;
                    if (!string.IsNullOrWhiteSpace(up.TargetSwitchCode)) byCode.TryGetValue(up.TargetSwitchCode.Trim(), out target);
                    if (target is null && !string.IsNullOrWhiteSpace(up.TargetSwitchIp)) byIp.TryGetValue(up.TargetSwitchIp.Trim(), out target);
                    if (target is not null && target.Id != sw.Id && (parent is null || target.Id != parent.Id))
                        AddEdge($"sw_{sw.Id}", $"sw_{target.Id}", up.LinkType,
                            $"لینک افزونه ({up.LocalPort} ⟷ {up.RemotePort})", up.IsOnline ?? (sw.LastKnownOnline != false && target.LastKnownOnline != false));
                }
            }
        }

        // MikroTik PtP wireless nodes & links
        foreach (var ant in scopedAntennas)
        {
            var attachedSw = !string.IsNullOrWhiteSpace(ant.SwitchCode) && byCode.TryGetValue(ant.SwitchCode.Trim(), out var s) ? s : null;
            var upstreamDown = attachedSw is not null && switchStates[attachedSw.Id].Status != "Online";
            var status = !ant.IsOnline ? "Offline" : upstreamDown ? "CascadedOffline" : "Online";
            var color = status == "Online" ? Green : status == "Offline" ? Red : Orange;
            var cause = !ant.IsOnline ? "آنتن آفلاین است"
                : upstreamDown ? $"قطع زنجیره‌ای از سوئیچ «{attachedSw!.SwitchName}»"
                : $"لینک رادیویی پایدار — SNR {ant.SnrDb?.ToString() ?? "—"} dB";

            nodes[$"mt_{ant.Id}"] = new TopologyNodeDto(
                $"mt_{ant.Id}", ant.IdentityName, "mikrotik",
                $"{ant.WirelessBand ?? "Wireless"} • {ant.Ssid}", ant.IpAddress,
                status, color, ant.LastLatencyMs ?? 0, cause,
                mode == "wireless" ? 1 : 2, ant.Location, "/mikrotik-antennas",
                ant.DepartmentName, null, ant.MacAddress, 50, 50,
                $"Signal {ant.SignalStrengthDbm?.ToString() ?? "—"} dBm • CCQ {ant.CcqPercent?.ToString() ?? "—"}%");

            if (mode != "wireless" && attachedSw is not null && nodes.ContainsKey($"sw_{attachedSw.Id}"))
                AddEdge($"sw_{attachedSw.Id}", $"mt_{ant.Id}", "Copper", $"PoE • {ant.SwitchPort ?? "eth1"}", ant.IsOnline && attachedSw.LastKnownOnline != false);
        }

        foreach (var ant in scopedAntennas.Where(a => !string.IsNullOrWhiteSpace(a.PeerAntennaIp)))
        {
            var peer = antennas.FirstOrDefault(p => string.Equals(p.IpAddress, ant.PeerAntennaIp, StringComparison.OrdinalIgnoreCase));
            if (peer is null || !nodes.ContainsKey($"mt_{peer.Id}") || !nodes.ContainsKey($"mt_{ant.Id}")) continue;
            var linkUp = ant.IsOnline && peer.IsOnline;
            var label = $"PtP {ant.LinkDistanceKm ?? ""} km • {ant.SignalStrengthDbm?.ToString() ?? "—"}dBm / CCQ {ant.CcqPercent?.ToString() ?? "—"}%";
            AddEdge($"mt_{ant.Id}", $"mt_{peer.Id}", "Wireless", label, linkUp);
        }

        if (mode is "full" or "map")
        {
            string DefaultSwitchNode() => scopedSwitches.FirstOrDefault(s => s.SwitchRole == "Core") is { } core
                ? $"sw_{core.Id}"
                : scopedSwitches.FirstOrDefault() is { } any ? $"sw_{any.Id}" : "";

            string ResolveSwitchNode(string? code)
            {
                if (!string.IsNullOrWhiteSpace(code) && byCode.TryGetValue(code.Trim(), out var sw) && nodes.ContainsKey($"sw_{sw.Id}"))
                    return $"sw_{sw.Id}";
                return DefaultSwitchNode();
            }

            var nvrNodes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var nvr in nvrs.Where(n => InScope(n.Location)))
            {
                var id = $"nvr_{nvr.Id}";
                nvrNodes[$"{nvr.Brand} {nvr.IpLan1}"] = id;
                nvrNodes[nvr.IpLan1] = id;
                nodes[id] = new TopologyNodeDto(id, $"NVR {nvr.Brand}", "nvr", nvr.Model, nvr.IpLan1,
                    nvr.IsOnline ? "Online" : "Offline", nvr.IsOnline ? Green : Red, 0,
                    nvr.IsOnline ? "ذخیره‌ساز فعال" : "NVR آفلاین", 3, nvr.Location, "/nvrs", null, null, nvr.MacAddress, 50, 50, null);
                var parentSw = ResolveSwitchNode(nvr.SwitchCode);
                if (parentSw.Length > 0) AddEdge(parentSw, id, "Copper", "LAN1", nvr.IsOnline);
            }

            foreach (var cam in cameras.Where(c => InScope(c.Location)))
            {
                var parentSw = ResolveSwitchNode(cam.SwitchCode);
                var upstreamDown = parentSw.StartsWith("sw_") && int.TryParse(parentSw[3..], out var swId) &&
                                   switchStates.TryGetValue(swId, out var st) && st.Status != "Online";
                var status = !cam.IsOnline ? "Offline" : upstreamDown ? "CascadedOffline" : "Online";
                var id = $"cam_{cam.Id}";
                nodes[id] = new TopologyNodeDto(id, cam.CameraName ?? $"{cam.Brand} {cam.Model}", "camera",
                    cam.Resolution, cam.IpAddress, status,
                    status == "Online" ? Green : status == "Offline" ? Red : Orange, 0,
                    !cam.IsOnline ? "دوربین آفلاین" : upstreamDown ? "سوئیچ متصل در دسترس نیست" : "در حال ضبط",
                    3, cam.Location, cam.IsCustoms ? "/customs-cameras" : "/cameras", null, null, cam.MacAddress, cam.MapX, cam.MapY, cam.CameraType);
                if (mode == "full" && parentSw.Length > 0)
                    AddEdge(parentSw, id, "Copper", "PoE", cam.IsOnline && !upstreamDown);
            }

            if (mode == "full")
            {
                var now = DateTime.UtcNow;
                foreach (var c in computers.Where(c => InScope(c.DepartmentName) || string.IsNullOrWhiteSpace(locationFilter)))
                {
                    var online = (now - c.LastSeenAtUtc).TotalMinutes < 20;
                    var id = $"pc_{c.Id}";
                    nodes[id] = new TopologyNodeDto(id, c.MachineName, c.MachineName.StartsWith("SRV") ? "server" : "computer",
                        c.OperatingSystem, c.IPv4Address, online ? "Online" : "Offline", online ? Green : Gray, 0,
                        online ? "شناسنامه فعال" : "آخرین بازدید قدیمی", 3, c.DepartmentName, $"/computer/{c.Id}",
                        c.DepartmentName, c.PersonnelFullName, c.MacAddress, 50, 50, $"{c.TotalRamGB}GB RAM");
                    var parentSw = DefaultSwitchNode();
                    if (parentSw.Length > 0) AddEdge(parentSw, id, "Copper", "LAN", online);
                }
                foreach (var p in printers.Where(p => InScope(p.Location ?? p.DepartmentName)))
                {
                    var id = $"prn_{p.Id}";
                    nodes[id] = new TopologyNodeDto(id, p.PrinterName, "printer", p.Model, p.IpAddress,
                        "Online", "#00cfe8", 0, $"تونر مشکی {p.BlackTonerLevel?.ToString() ?? "—"}%", 3,
                        p.Location ?? p.DepartmentName, "/printers", p.DepartmentName, null, p.MacAddress, 50, 50, null);
                    var parentSw = ResolveSwitchNode(p.SwitchCode);
                    if (parentSw.Length > 0) AddEdge(parentSw, id, "Copper", "LAN", true);
                }
                foreach (var v in voips.Where(v => InScope(v.PhysicalLocation ?? v.Department)))
                {
                    var reg = v.RegistrationStatus == "Registered";
                    var id = $"voip_{v.Id}";
                    nodes[id] = new TopologyNodeDto(id, $"داخلی {v.Extension}", "voip", v.FullName ?? v.Model, v.IpAddress,
                        reg ? "Online" : "Offline", reg ? Green : Orange, v.LatencyMs ?? 0,
                        reg ? "ثبت‌شده در مرکز تلفن" : "Unregister", 3, v.PhysicalLocation ?? v.Department,
                        "/voip", v.Department, v.FullName, v.MacAddress, 50, 50, v.JobTitle);
                    var parentSw = ResolveSwitchNode(v.SwitchCode);
                    if (parentSw.Length > 0) AddEdge(parentSw, id, "Copper", "PoE • SIP", reg);
                }
            }
        }

        var nodeList = nodes.Values.ToList();
        var edges = pendingEdges.Where(e => nodes.ContainsKey(e.FromNodeId) && nodes.ContainsKey(e.ToNodeId)).ToList();
        return new TopologyGraphDto(
            nodeList, edges, locations,
            nodeList.Count(n => n.Status == "Online"),
            nodeList.Count(n => n.Status == "Offline"),
            nodeList.Count(n => n.Status == "CascadedOffline"));
    }

    private static (string Status, string Color, string Cause) ResolveSwitchState(
        NetworkSwitch sw,
        Func<NetworkSwitch, NetworkSwitch?> getParent,
        Dictionary<int, (string, string, string)> cache,
        HashSet<int>? visiting = null)
    {
        if (cache.TryGetValue(sw.Id, out var cached)) return cached;
        visiting ??= [];
        if (!visiting.Add(sw.Id))
            return ("Offline", Red, "حلقه در تعریف سوئیچ والد شناسایی شد!");

        (string, string, string) result;
        if (sw.LastKnownOnline == false)
        {
            result = ("Offline", Red, "علت ریشه‌ای: خود سوئیچ آفلاین است (برق UPS، پاور یا لینک فیبر را بررسی کنید).");
        }
        else
        {
            var parent = getParent(sw);
            if (parent is not null)
            {
                var parentState = ResolveSwitchState(parent, getParent, cache, visiting);
                if (parentState.Item1 == "Offline")
                    result = ("CascadedOffline", Orange, $"قطع زنجیره‌ای: سوئیچ بالادست «{parent.SwitchName}» ({parent.SwitchCode}) آفلاین است.");
                else if (parentState.Item1 == "CascadedOffline")
                    result = ("CascadedOffline", Orange, $"قطع زنجیره‌ای منتقل‌شده از «{parent.SwitchName}» — {parentState.Item3}");
                else
                    result = ("Online", Green, sw.LastLatencyMs.HasValue ? $"پاسخ‌گو ({sw.LastLatencyMs} ms)" : "متصل به ستون فقرات");
            }
            else
            {
                result = ("Online", Green, sw.LastLatencyMs.HasValue ? $"پاسخ‌گو ({sw.LastLatencyMs} ms)" : "هسته مرکزی شبکه");
            }
        }

        visiting.Remove(sw.Id);
        cache[sw.Id] = result;
        return result;
    }

    public async Task SaveMapPositionsAsync(IReadOnlyList<MapLayoutItemDto> positions, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        foreach (var pos in positions.Take(500))
        {
            var x = Math.Clamp(pos.X, 0, 100);
            var y = Math.Clamp(pos.Y, 0, 100);
            if (pos.NodeId.StartsWith("sw_", StringComparison.Ordinal) && int.TryParse(pos.NodeId[3..], out var swId))
            {
                var sw = await db.NetworkSwitches.FirstOrDefaultAsync(s => s.Id == swId, ct);
                if (sw is not null) { sw.MapX = x; sw.MapY = y; }
            }
            else if (pos.NodeId.StartsWith("cam_", StringComparison.Ordinal) && int.TryParse(pos.NodeId[4..], out var camId))
            {
                var cam = await db.CameraDevices.FirstOrDefaultAsync(c => c.Id == camId, ct);
                if (cam is not null) { cam.MapX = x; cam.MapY = y; }
            }
        }
        await db.SaveChangesAsync(ct);
    }

    private static string RoleFa(string? role) => role switch
    {
        "Core" => "هسته (Core)",
        "Distribution" => "توزیع (Dist)",
        _ => "دسترسی (Access)"
    };
}
