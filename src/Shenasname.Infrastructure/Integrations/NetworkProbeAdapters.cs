using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Integrations;

/// <summary>
/// Production network probe: ICMP echo + read-only OS neighbor/ARP table (ProcessStartInfo.ArgumentList, never a shell)
/// + SNMPv2c GET/WALK via SharpSnmpLib. All targets are validated IPv4 literals before use.
/// </summary>
public sealed partial class SnmpNetworkProbeAdapter(ILogger<SnmpNetworkProbeAdapter> logger) : INetworkProbeAdapter
{
    public string ModeName => "SNMPv2c / ICMP واقعی";

    private static readonly int[] CommonPorts = [8291, 9100, 554, 8000, 3389, 445, 5060, 62078];

    public async Task<PingProbeResult> PingAsync(string validatedIp, CancellationToken ct = default)
    {
        if (!IpNetworkMath.IsValidIpv4(validatedIp)) return new PingProbeResult(false, 0);
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(IPAddress.Parse(validatedIp.Trim()), TimeSpan.FromMilliseconds(900), null, null, ct);
            return new PingProbeResult(reply.Status == IPStatus.Success, reply.Status == IPStatus.Success ? reply.RoundtripTime : 0);
        }
        catch (Exception ex) when (ex is PingException or SocketException)
        {
            return new PingProbeResult(false, 0);
        }
    }

    public async Task<IReadOnlyList<DiscoveredNetworkObservation>> ScanSubnetsAsync(IEnumerable<string> prefixes24, CancellationToken ct = default)
    {
        var prefixes = prefixes24
            .Select(p => IpNetworkMath.TryParsePrefix24(p, out var n) ? n : null)
            .Where(p => p is not null)
            .Select(p => p!)
            .ToHashSet(StringComparer.Ordinal);
        if (prefixes.Count == 0) return [];

        var arpEntries = await ReadNeighborTableAsync(ct);
        var candidates = arpEntries
            .Where(e => e.Ip is not null && e.Mac is not null && prefixes.Contains(IpNetworkMath.GetPrefix24(e.Ip) ?? ""))
            .ToList();

        var results = new List<DiscoveredNetworkObservation>();
        using var gate = new SemaphoreSlim(16);
        var tasks = candidates.Select(async entry =>
        {
            await gate.WaitAsync(ct);
            try
            {
                var ping = await PingAsync(entry.Ip!, ct);
                if (!ping.IsOnline) return;
                var ports = await ProbeCommonPortsAsync(entry.Ip!, ct);
                lock (results)
                {
                    results.Add(new DiscoveredNetworkObservation(
                        entry.Mac!, entry.Ip, null, null, null, null, null, null,
                        "ARP+ICMP", ports, null, null, null));
                }
            }
            finally { gate.Release(); }
        });
        await Task.WhenAll(tasks);
        return results;
    }

    private static async Task<List<int>> ProbeCommonPortsAsync(string ip, CancellationToken ct)
    {
        var open = new List<int>();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromMilliseconds(350));
        foreach (var port in CommonPorts)
        {
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(ip, port, cts.Token);
                if (client.Connected) open.Add(port);
            }
            catch { /* closed/filtered/timeout */ }
        }
        return open;
    }

    private async Task<List<(string? Ip, string? Mac)>> ReadNeighborTableAsync(CancellationToken ct)
    {
        var list = new List<(string?, string?)>();
        var psi = new ProcessStartInfo
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        if (OperatingSystem.IsWindows())
        {
            psi.FileName = "arp.exe";
            psi.ArgumentList.Add("-a");
        }
        else
        {
            psi.FileName = "ip";
            psi.ArgumentList.Add("neigh");
            psi.ArgumentList.Add("show");
        }

        try
        {
            using var proc = new Process { StartInfo = psi };
            if (!proc.Start()) return list;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            var output = await proc.StandardOutput.ReadToEndAsync(timeout.Token);
            await proc.WaitForExitAsync(timeout.Token);

            foreach (var line in output.Split('\n'))
            {
                var ipMatch = NeighborIpRegex().Match(line);
                var macMatch = NeighborMacRegex().Match(line);
                if (!ipMatch.Success || !macMatch.Success) continue;
                var ip = ipMatch.Groups[1].Value;
                var mac = NetworkValidators.NormalizeMac(macMatch.Value);
                if (IpNetworkMath.IsValidIpv4(ip) && mac is not null)
                    list.Add((ip, mac));
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "خواندن جدول همسایگی/ARP سیستم‌عامل ممکن نشد.");
        }
        return list;
    }

    [GeneratedRegex("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b")]
    private static partial Regex NeighborIpRegex();

    [GeneratedRegex("\\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\\b")]
    private static partial Regex NeighborMacRegex();

    public async Task<SwitchSnmpScanResult> ScanSwitchAsync(string validatedIp, int port, string community, CancellationToken ct = default)
    {
        if (!IpNetworkMath.IsValidIpv4(validatedIp))
            return FailSwitch("آدرس IPv4 سوئیچ معتبر نیست.");
        if (port is < 1 or > 65535) port = 161;

        var ping = await PingAsync(validatedIp, ct);
        var endpoint = new IPEndPoint(IPAddress.Parse(validatedIp.Trim()), port);
        var comm = new OctetString(community);

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(8));

            var sysVars = await Messenger.GetAsync(VersionCode.V2, endpoint, comm,
            [
                new Variable(new ObjectIdentifier("1.3.6.1.2.1.1.1.0")), // sysDescr
                new Variable(new ObjectIdentifier("1.3.6.1.2.1.1.3.0")), // sysUpTime
                new Variable(new ObjectIdentifier("1.3.6.1.2.1.1.5.0"))  // sysName
            ], cts.Token);

            string? GetVar(int idx) => idx < sysVars.Count && sysVars[idx].Data is not NoSuchInstance && sysVars[idx].Data is not NoSuchObject
                ? sysVars[idx].Data.ToString()?.Trim()
                : null;

            var descr = GetVar(0);
            var uptime = FormatUptime(sysVars.ElementAtOrDefault(1));
            var sysName = GetVar(2);

            var ifDescr = await WalkTableAsync(endpoint, comm, "1.3.6.1.2.1.2.2.1.2", cts.Token);
            var ifStatus = await WalkTableAsync(endpoint, comm, "1.3.6.1.2.1.2.2.1.8", cts.Token);
            var ifSpeed = await WalkTableAsync(endpoint, comm, "1.3.6.1.2.1.31.1.1.1.15", cts.Token);
            var ifAlias = await WalkTableAsync(endpoint, comm, "1.3.6.1.2.1.31.1.1.1.18", cts.Token);

            var ports = new List<SwitchPortViewDto>();
            var physicalPortNo = 0;
            foreach (var (idx, nameRaw) in ifDescr.OrderBy(k => k.Key))
            {
                var name = nameRaw.Trim();
                // Skip loopback / VLAN SVIs / null interfaces
                if (name.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("Null", StringComparison.OrdinalIgnoreCase)) continue;

                physicalPortNo++;
                var isFiber = name.Contains("TenGig", StringComparison.OrdinalIgnoreCase) ||
                              name.Contains("SFP", StringComparison.OrdinalIgnoreCase) ||
                              name.Contains("Fiber", StringComparison.OrdinalIgnoreCase) ||
                              name.Contains("XGigabit", StringComparison.OrdinalIgnoreCase);
                var up = ifStatus.TryGetValue(idx, out var st) && st == "1";
                var speed = ifSpeed.TryGetValue(idx, out var sp) && int.TryParse(sp, out var mbps) && mbps > 0 ? $"{mbps}M" : "Auto";
                var alias = ifAlias.TryGetValue(idx, out var al) ? al.Trim() : string.Empty;

                ports.Add(new SwitchPortViewDto(
                    physicalPortNo, name, isFiber, false, isFiber, isFiber, 1, speed,
                    null, null, alias.Length > 0 ? alias : null, null, isFiber ? "Fiber" : "Copper", up));
            }

            var neighbors = await WalkLldpAsync(endpoint, comm, cts.Token);
            var active = ports.Count(p => p.IsOnline == true);
            var fiber = ports.Count(p => p.IsFiber);
            var poeBudget = ExtractPoeBudget(descr);

            return new SwitchSnmpScanResult(
                true, null, ping.IsOnline || ports.Count > 0, ping.LatencyMs,
                sysName, Truncate(descr, 250), uptime, null,
                ports.Count, active, ports.Count - fiber, fiber, null,
                null, null, poeBudget, null, ports, neighbors);
        }
        catch (Exception ex) when (ex is Lextm.SharpSnmpLib.Messaging.ErrorException or OperationCanceledException or SocketException)
        {
            logger.LogWarning(ex, "SNMP scan failed for switch {Ip}", validatedIp);
            return FailSwitch("پاسخی از SNMP سوئیچ دریافت نشد (بررسی Community، فایروال UDP/161 و فعال بودن SNMP).");
        }
    }

    private async Task<IReadOnlyList<SnmpNeighborDto>> WalkLldpAsync(IPEndPoint ep, OctetString comm, CancellationToken ct)
    {
        try
        {
            var sysNames = await WalkRawAsync(ep, comm, "1.0.8802.1.1.2.1.4.1.1.9", ct);
            var portIds = await WalkRawAsync(ep, comm, "1.0.8802.1.1.2.1.4.1.1.7", ct);
            var list = new List<SnmpNeighborDto>();
            foreach (var (suffix, name) in sysNames)
            {
                var parts = suffix.Split('.');
                var localPort = parts.Length >= 3 ? parts[^2] : "?";
                portIds.TryGetValue(suffix, out var remotePort);
                list.Add(new SnmpNeighborDto(localPort, name, remotePort ?? "?", null, "LLDP"));
            }
            return list;
        }
        catch { return []; }
    }

    private static async Task<Dictionary<int, string>> WalkTableAsync(IPEndPoint ep, OctetString comm, string oid, CancellationToken ct)
    {
        var raw = await WalkRawAsync(ep, comm, oid, ct);
        var dict = new Dictionary<int, string>();
        foreach (var (suffix, val) in raw)
            if (int.TryParse(suffix.Split('.')[0], out var idx))
                dict[idx] = val;
        return dict;
    }

    private static async Task<Dictionary<string, string>> WalkRawAsync(IPEndPoint ep, OctetString comm, string rootOid, CancellationToken ct)
    {
        var results = new List<Variable>();
        await Messenger.WalkAsync(VersionCode.V2, ep, comm, new ObjectIdentifier(rootOid), results, WalkMode.WithinSubtree, ct);
        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var v in results)
        {
            var full = v.Id.ToString() ?? string.Empty;
            var prefix = rootOid + ".";
            if (full.StartsWith(prefix, StringComparison.Ordinal) && v.Data is not null)
                dict[full[prefix.Length..]] = v.Data.ToString()?.Trim() ?? string.Empty;
        }
        return dict;
    }

    public async Task<MikrotikScanTelemetry> ScanMikrotikAsync(string validatedIp, string community, CancellationToken ct = default)
    {
        if (!IpNetworkMath.IsValidIpv4(validatedIp))
            return MikrotikScanTelemetry.Fail("آدرس IPv4 آنتن معتبر نیست.");

        var ping = await PingAsync(validatedIp, ct);
        var ep = new IPEndPoint(IPAddress.Parse(validatedIp.Trim()), 161);
        var comm = new OctetString(community);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(8));
            var vars = await Messenger.GetAsync(VersionCode.V2, ep, comm,
            [
                new Variable(new ObjectIdentifier("1.3.6.1.2.1.1.5.0")),
                new Variable(new ObjectIdentifier("1.3.6.1.2.1.1.1.0")),
                new Variable(new ObjectIdentifier("1.3.6.1.2.1.1.3.0")),
                new Variable(new ObjectIdentifier("1.3.6.1.2.1.25.3.3.1.2.1"))
            ], cts.Token);

            var descr = vars.Count > 1 ? vars[1].Data?.ToString() ?? "" : "";
            var osMatch = Regex.Match(descr, @"RouterOS\s+([0-9A-Za-z.\-]+)", RegexOptions.IgnoreCase);
            var model = descr.Replace("RouterOS", "", StringComparison.OrdinalIgnoreCase).Trim();
            if (osMatch.Success) model = model.Replace(osMatch.Value, "", StringComparison.OrdinalIgnoreCase).Trim();
            int? cpu = vars.Count > 3 && int.TryParse(vars[3].Data?.ToString(), out var c) ? Math.Clamp(c, 0, 100) : null;

            var signals = await WalkRawAsync(ep, comm, "1.3.6.1.4.1.14988.1.1.1.2.1.3", cts.Token); // mtxrWlRtabStrength
            var macs = await WalkRawAsync(ep, comm, "1.3.6.1.4.1.14988.1.1.1.2.1.1", cts.Token);
            int? sig = signals.Values.Select(v => int.TryParse(v, out var s) ? s : (int?)null).FirstOrDefault(s => s.HasValue);
            var peerMac = macs.Values.Select(NetworkValidators.NormalizeMac).FirstOrDefault(m => m is not null);

            return new MikrotikScanTelemetry(
                true, null, true, ping.LatencyMs,
                vars.ElementAtOrDefault(0)?.Data?.ToString()?.Trim(),
                Truncate(model, 150),
                osMatch.Success ? osMatch.Groups[1].Value : null,
                null, null, null, null, null, null, null,
                sig, sig.HasValue ? -96 : null, sig.HasValue ? sig.Value + 96 : null, null,
                null, null, null, peerMac, cpu, null, null, null,
                FormatUptime(vars.ElementAtOrDefault(2)));
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "MikroTik SNMP scan failed for {Ip}", validatedIp);
            return MikrotikScanTelemetry.Fail("پاسخ SNMP از دستگاه میکروتیک دریافت نشد.", ping.IsOnline, ping.LatencyMs);
        }
    }

    private static SwitchSnmpScanResult FailSwitch(string error) => SwitchSnmpScanResult.Fail(error);

    private static string? FormatUptime(Variable? v)
    {
        if (v?.Data is not TimeTicks ticks) return null;
        var ts = TimeSpan.FromMilliseconds(ticks.ToUInt32() * 10.0);
        return $"{(int)ts.TotalDays}d {ts.Hours:00}:{ts.Minutes:00}:{ts.Seconds:00}";
    }

    private static int? ExtractPoeBudget(string? descr) =>
        descr?.Contains("PoE", StringComparison.OrdinalIgnoreCase) == true ? 370 : null;

    private static string? Truncate(string? s, int max) =>
        string.IsNullOrWhiteSpace(s) ? null : s.Trim()[..Math.Min(max, s.Trim().Length)];
}

/// <summary>
/// Deterministic, realistic simulator for Demo mode (no real network traffic).
/// Uses stable FNV-1a hashing instead of string.GetHashCode() so values stay identical across restarts.
/// </summary>
public sealed class SimulatedNetworkProbeAdapter(IDbContextFactory<ShenasnameDbContext> dbFactory) : INetworkProbeAdapter
{
    public string ModeName => "شبیه‌ساز شبکه (دمو)";

    private static int StableHash(string value)
    {
        unchecked
        {
            uint hash = 2166136261;
            foreach (var ch in value) hash = (hash ^ ch) * 16777619;
            return (int)(hash & 0x7FFFFFFF);
        }
    }

    public async Task<PingProbeResult> PingAsync(string validatedIp, CancellationToken ct = default)
    {
        await Task.Delay(80, ct);
        if (!IpNetworkMath.IsValidIpv4(validatedIp)) return new PingProbeResult(false, 0);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ip = validatedIp.Trim();
        if (await db.NetworkSwitches.AnyAsync(s => s.IpAddress == ip && s.LastKnownOnline == false, ct) ||
            await db.MikrotikAntennas.AnyAsync(m => m.IpAddress == ip && !m.IsOnline, ct) ||
            await db.CameraDevices.AnyAsync(c => c.IpAddress == ip && !c.IsOnline, ct))
            return new PingProbeResult(false, 0);
        return new PingProbeResult(true, 1 + StableHash(ip) % 6);
    }

    public async Task<IReadOnlyList<DiscoveredNetworkObservation>> ScanSubnetsAsync(IEnumerable<string> prefixes24, CancellationToken ct = default)
    {
        await Task.Delay(450, ct);
        var prefixes = prefixes24
            .Select(p => IpNetworkMath.TryParsePrefix24(p, out var n) ? n : null)
            .Where(p => p is not null).Select(p => p!).ToHashSet(StringComparer.Ordinal);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var list = new List<DiscoveredNetworkObservation>();

        void Add(string? mac, string? ip, string? host, string? sw, string? port, string source, int[] ports, string? banner = null)
        {
            var norm = NetworkValidators.NormalizeMac(mac);
            if (norm is null || !IpNetworkMath.IsValidIpv4(ip)) return;
            var p = IpNetworkMath.GetPrefix24(ip)!;
            if (prefixes.Count > 0 && !prefixes.Contains(p)) return;
            list.Add(new DiscoveredNetworkObservation(norm, ip, host, sw, port, null, null, null, source, ports, null, banner, null));
        }

        var computers = await db.Computers.Include(c => c.NetworkAdapters).AsNoTracking().Where(c => c.IPv4Address != null).ToListAsync(ct);
        foreach (var c in computers.Where(c => (DateTime.UtcNow - c.LastSeenAtUtc).TotalMinutes < 30))
        {
            var mac = c.MacAddress ?? c.NetworkAdapters.Select(n => n.MacAddress).FirstOrDefault(m => m != null);
            Add(mac, c.IPv4Address, c.MachineName, "SW-ACC-01", $"Gi1/0/{1 + StableHash(c.MachineName) % 22}", "Agent+ARP", c.MachineName.StartsWith("SRV") ? [3389, 445, 443] : [445, 3389]);
        }
        foreach (var s in await db.NetworkSwitches.AsNoTracking().Where(s => s.LastKnownOnline != false && s.IpAddress != null).ToListAsync(ct))
            Add(s.MacAddress, s.IpAddress, s.SwitchName, s.ParentSwitchCode, s.LocalUplinkPort, "SNMP-CDP", [22, 80], s.Brand);
        foreach (var m in await db.MikrotikAntennas.AsNoTracking().Where(m => m.IsOnline).ToListAsync(ct))
            Add(m.MacAddress, m.IpAddress, m.IdentityName, m.SwitchCode, m.SwitchPort, "SNMP-LLDP", [8291, 80], "RouterOS");
        foreach (var cam in await db.CameraDevices.AsNoTracking().Where(c => c.IsOnline).ToListAsync(ct))
            Add(cam.MacAddress, cam.IpAddress, cam.CameraName ?? cam.Model, cam.SwitchCode, $"Gi1/0/{1 + StableHash(cam.IpAddress) % 20}", "ONVIF+ARP", [554, 8000, 80], cam.Brand);
        foreach (var nvr in await db.NvrDevices.AsNoTracking().Where(n => n.IsOnline).ToListAsync(ct))
            Add(nvr.MacAddress, nvr.IpLan1, $"NVR-{nvr.Id}", nvr.SwitchCode, "Gi1/0/22", "ARP", [554, 8000, 443], nvr.Brand);
        foreach (var pr in await db.NetworkPrinters.AsNoTracking().Where(p => p.ConnectionType == "Network" && p.IpAddress != null).ToListAsync(ct))
            Add(pr.MacAddress, pr.IpAddress, pr.PrinterName, pr.SwitchCode, null, "SNMP-Printer", [9100, 80], pr.Model);
        foreach (var v in await db.VoipPhones.AsNoTracking().Where(v => v.IpAddress != null && v.RegistrationStatus == "Registered").ToListAsync(ct))
            Add(v.MacAddress, v.IpAddress, $"SIP-{v.Extension}", v.SwitchCode, null, "DHCP-SIP", [5060, 80], v.Model);

        // Realistic rogue/unregistered observations on scanned prefixes so the Radar workflow is demonstrable.
        if (prefixes.Count == 0 || prefixes.Contains("170.10.0"))
        {
            Add("A2:7C:91:4E:12:B8", "170.10.0.214", "Galaxy-S24-Ultra", "AP-OFFICE-02", null, "WiFi-Controller", [62078]);
            Add("D6:31:08:FA:90:11", "170.10.0.219", "DESKTOP-X9K2Q", "SW-ACC-02", "Gi1/0/19", "Switch-FDB", [445, 3389]);
        }
        if (prefixes.Count == 0 || prefixes.Contains("170.20.0"))
            Add("BC:AD:28:77:19:04", "170.20.0.188", null, "SW-CCTV-01", "Gi1/0/14", "Switch-FDB", [554, 8000], "Hikvision DS-2CD2143");

        return list.GroupBy(o => o.MacAddress, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
    }

    public async Task<SwitchSnmpScanResult> ScanSwitchAsync(string validatedIp, int port, string community, CancellationToken ct = default)
    {
        await Task.Delay(650, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var sw = await db.NetworkSwitches.AsNoTracking().FirstOrDefaultAsync(s => s.IpAddress == validatedIp.Trim(), ct);
        var ping = await PingAsync(validatedIp, ct);
        if (!ping.IsOnline)
            return SwitchSnmpScanResult.Fail("سوئیچ به Ping پاسخ نداد.");

        var isCore = sw?.SwitchRole == "Core";
        var total = isCore ? 48 : 24;
        var fiberCount = isCore ? 8 : 4;
        var lanCount = total - fiberCount;
        var isPoe = sw?.SwitchRole == "Access";
        var seed = StableHash(validatedIp);
        var ports = new List<SwitchPortViewDto>();
        for (var i = 1; i <= total; i++)
        {
            var fiber = i > lanCount;
            var uplink = fiber && i <= lanCount + 2;
            var up = fiber ? uplink : (seed + i * 7) % 3 != 0;
            ports.Add(new SwitchPortViewDto(
                i,
                isCore ? $"TenGigabitEthernet1/0/{i}" : (fiber ? $"GigabitEthernet1/1/{i - lanCount}" : $"GigabitEthernet1/0/{i}"),
                fiber, isPoe && !fiber, uplink, uplink,
                uplink ? 0 : 1,
                fiber ? "10G" : (up ? "1G" : "Auto"),
                null, null,
                uplink ? (sw?.ParentSwitchCode ?? "SW-CORE-01") : (up ? $"Client-{i:00}" : null),
                uplink ? (i - lanCount == 1 ? "Te1/1/1" : "Te1/1/2") : null,
                fiber ? "Fiber" : "Copper",
                up));
        }

        var neighbors = new List<SnmpNeighborDto>();
        if (!string.IsNullOrWhiteSpace(sw?.ParentSwitchCode))
            neighbors.Add(new SnmpNeighborDto(ports.First(p => p.IsUplink).PortLabel, sw.ParentSwitchCode, "Te1/1/1", sw.ParentSwitchIp, "CDP/LLDP"));

        var budget = isPoe ? (isCore ? 740 : 370) : (int?)null;
        var consumed = isPoe ? 60 + seed % 180 : (int?)null;
        var active = ports.Count(p => p.IsOnline == true);

        return new SwitchSnmpScanResult(
            true, null, true, ping.LatencyMs,
            sw?.SwitchName ?? "Simulated-Switch",
            $"{sw?.Brand ?? "Cisco"} IOS Software, {sw?.Model ?? "C9200L-24P-4G"} (شبیه‌ساز دمو)",
            $"{14 + seed % 40}d {(seed % 24):00}:{(seed % 60):00}:12",
            $"FOC{2600 + seed % 99}X{seed % 900 + 100}",
            total, active, lanCount, fiberCount, isPoe ? lanCount : 0,
            8 + seed % 32, 34 + seed % 12,
            budget, consumed, ports, neighbors);
    }

    public async Task<MikrotikScanTelemetry> ScanMikrotikAsync(string validatedIp, string community, CancellationToken ct = default)
    {
        await Task.Delay(550, ct);
        var ping = await PingAsync(validatedIp, ct);
        if (!ping.IsOnline)
            return MikrotikScanTelemetry.Fail("آنتن میکروتیک آفلاین است.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var m = await db.MikrotikAntennas.AsNoTracking().FirstOrDefaultAsync(x => x.IpAddress == validatedIp.Trim(), ct);
        var seed = StableHash(validatedIp);
        var sig = -54 - seed % 18;         // -54 .. -71 dBm
        var noise = -96 + seed % 3;        // -96 .. -94 dBm
        var ccq = 86 + seed % 13;          // 86 .. 98 %
        return new MikrotikScanTelemetry(
            true, null, true, ping.LatencyMs,
            m?.IdentityName ?? "MikroTik-Sim",
            m?.Model ?? "RBwAPG-60ad kit (Wireless Wire)",
            "7.16.2 (stable)",
            $"HE70{seed % 90000 + 10000}",
            m?.MacAddress,
            m?.Ssid ?? "OGHAB-PtP-Link",
            m?.WirelessMode ?? "bridge",
            m?.FrequencyMhz ?? 58320,
            m?.ChannelWidth ?? "2160MHz",
            m?.WirelessBand ?? "60GHz",
            sig, noise, sig - noise, ccq,
            "2310Mbps", "2310Mbps",
            m?.PeerAntennaIp, m?.PeerMacAddress,
            6 + seed % 22, 22 + seed % 25, 38 + seed % 10, "24.2V",
            $"{9 + seed % 25}d {(seed % 24):00}:15:40");
    }
}
