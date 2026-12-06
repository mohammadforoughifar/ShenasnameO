using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

public sealed class NetworkRadarService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    INetworkProbeAdapter probe) : INetworkRadarService
{
    private static readonly string[] AllowedCategories =
        ["Mobile", "Tablet", "Laptop", "IoT", "VoIP", "Camera", "Network", "Printer", "Server", "Other"];

    public async Task<IReadOnlyList<NetworkDiscoveredDevice>> ListDevicesAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewNetworkRadar, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.NetworkDiscoveredDevices.AsNoTracking()
            .OrderByDescending(d => d.IsOnline)
            .ThenBy(d => d.AuthorizationStatus == "Authorized" || d.AuthorizationStatus == "Guest")
            .ThenByDescending(d => d.LastSeenAtUtc)
            .ToListAsync(ct);
    }

    public async Task<IReadOnlyList<WhitelistEntry>> GetMasterWhitelistAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewNetworkRadar, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await BuildMasterWhitelistAsync(db, DateTime.UtcNow, ct);
    }

    public async Task<RadarSummaryDto> GetSummaryAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewNetworkRadar, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var devices = await db.NetworkDiscoveredDevices.AsNoTracking().ToListAsync(ct);
        var whitelistCount = (await BuildMasterWhitelistAsync(db, DateTime.UtcNow, ct)).Count;
        return new RadarSummaryDto(
            devices.Count,
            devices.Count(d => d.IsOnline),
            devices.Count(d => d.AuthorizationStatus == "Unknown"),
            devices.Count(d => d.AuthorizationStatus == "Blocked"),
            devices.Count(d => d.IsRandomizedMac),
            devices.Count(d => d.AuthorizationStatus == "IpMismatch"),
            devices.Count(d => d.IsCritical && !d.IsOnline),
            whitelistCount);
    }

    public async Task<IReadOnlyList<DevicePresenceLog>> GetPresenceLogsAsync(string? macAddress = null, int take = 100, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewNetworkRadar, ct);
        take = Math.Clamp(take, 1, 500);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.DevicePresenceLogs.AsNoTracking();
        var mac = NetworkValidators.NormalizeMac(macAddress);
        if (!string.IsNullOrWhiteSpace(macAddress) && mac is not null)
            q = q.Where(l => l.MacAddress == mac);
        return await q.OrderByDescending(l => l.OccurredAtUtc).Take(take).ToListAsync(ct);
    }

    public async Task<RadarScanReport> ScanAsync(IEnumerable<string>? prefixes24 = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageNetworkRadar, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var prefixes = prefixes24?.ToList();
        if (prefixes is null || prefixes.Count == 0)
        {
            var rows = await db.SubnetConfigs.AsNoTracking().ToListAsync(ct);
            prefixes = rows.SelectMany(r => IpamDefaults.ParsePrefixes(r.PrefixesJson)).Distinct().ToList();
        }

        var observations = await probe.ScanSubnetsAsync(prefixes, ct);
        var before = await db.NetworkDiscoveredDevices.CountAsync(ct);
        var eventsBefore = await db.DevicePresenceLogs.LongCountAsync(ct);

        var (updated, newCount) = await IngestInternalAsync(db, observations, markUnseenOffline: true, ct);
        var eventsAfter = await db.DevicePresenceLogs.LongCountAsync(ct);

        return new RadarScanReport(
            observations.Count,
            newCount,
            updated,
            (int)(eventsAfter - eventsBefore),
            $"اسکن {probe.ModeName} روی {prefixes.Count} رنج انجام شد: {observations.Count} هاست فعال، {newCount} دستگاه جدید.");
    }

    public async Task<(bool Success, string Message)> IngestObservationsAsync(IEnumerable<DiscoveredNetworkObservation> observations, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageNetworkRadar, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var (updated, added) = await IngestInternalAsync(db, observations, markUnseenOffline: false, ct);
        return (true, $"{added} دستگاه جدید ثبت و {updated} دستگاه به‌روزرسانی شد.");
    }

    private async Task<(int Updated, int Added)> IngestInternalAsync(
        ShenasnameDbContext db,
        IEnumerable<DiscoveredNetworkObservation> observations,
        bool markUnseenOffline,
        CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var whitelist = (await BuildMasterWhitelistAsync(db, now, ct))
            .GroupBy(w => w.NormalizedMac, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var existing = await db.NetworkDiscoveredDevices.ToDictionaryAsync(d => d.MacAddress, StringComparer.OrdinalIgnoreCase, ct);
        var seenMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var added = 0;
        var updated = 0;

        foreach (var obs in observations)
        {
            var mac = NetworkValidators.NormalizeMac(obs.MacAddress);
            if (mac is null || !seenMacs.Add(mac)) continue;
            if (obs.IpAddress is not null && !IpNetworkMath.IsValidIpv4(obs.IpAddress))
                continue; // never store malformed IPs

            var analysis = MacAnalyzer.AnalyzeDevice(obs.MacAddress, obs.Hostname, obs.OpenPorts, obs.VendorHintFromDhcp, obs.FingerprintBanner, obs.SubnetCategoryHint);
            whitelist.TryGetValue(mac, out var wl);
            var status = ResolveStatus(wl, obs.IpAddress, now);
            var portsSummary = obs.OpenPorts is { Count: > 0 }
                ? string.Join(", ", obs.OpenPorts.Where(p => p is > 0 and <= 65535).Distinct().OrderBy(p => p).Take(12))
                : null;

            if (!existing.TryGetValue(mac, out var dev))
            {
                dev = new NetworkDiscoveredDevice
                {
                    MacAddress = mac,
                    FirstSeenAtUtc = now,
                    LastStateChangeAtUtc = now,
                    LastSeenAtUtc = now,
                    CurrentIpAddress = obs.IpAddress,
                    Hostname = Cut(obs.Hostname, 200),
                    Vendor = Cut(analysis.Vendor, 150),
                    DeviceType = Cut(analysis.InferredDeviceType, 80) ?? "Unknown",
                    ModelHint = Cut(analysis.ModelHint, 200),
                    IsRandomizedMac = analysis.IsRandomizedMac,
                    AuthorizationStatus = status,
                    WhitelistSource = wl?.SourceTable,
                    ExpectedIp = wl?.ExpectedIp,
                    MatchedAssetName = Cut(wl?.AssetName, 200),
                    OwnerPersonnelCode = wl?.OwnerPersonnelCode,
                    OwnerFullName = wl?.OwnerFullName,
                    DepartmentName = wl?.DepartmentName,
                    ConnectedSwitchName = Cut(obs.ConnectedSwitchName ?? wl?.LocationHint, 150),
                    ConnectedSwitchPort = Cut(obs.ConnectedSwitchPort, 80),
                    ConnectedAccessPoint = Cut(obs.ConnectedAccessPoint, 150),
                    SignalStrengthDbm = obs.SignalStrengthDbm,
                    OpenPortsSummary = portsSummary,
                    DiscoverySource = Cut(obs.DiscoverySource, 100),
                    IsOnline = true,
                    IsCritical = wl?.IsCritical ?? false
                };
                db.NetworkDiscoveredDevices.Add(dev);
                added++;
                db.DevicePresenceLogs.Add(new DevicePresenceLog
                {
                    MacAddress = mac,
                    DeviceName = dev.MatchedAssetName ?? dev.Hostname ?? mac,
                    IpAddress = obs.IpAddress,
                    EventType = status is "Unknown" or "Blocked" ? "RogueDetected" : "Online",
                    LocationInfo = Cut(dev.ConnectedSwitchName, 300),
                    Details = status is "Unknown"
                        ? $"دستگاه ناشناس ({analysis.InferredDeviceType} / {analysis.Vendor}) برای اولین بار مشاهده شد."
                        : $"تطابق با لیست مجاز ({wl?.SourceTable}): {wl?.AssetName}",
                    OccurredAtUtc = now
                });
            }
            else
            {
                var wasOnline = dev.IsOnline;
                var oldIp = dev.CurrentIpAddress;
                var oldStatus = dev.AuthorizationStatus;

                if (!string.Equals(oldIp, obs.IpAddress, StringComparison.Ordinal) && obs.IpAddress is not null)
                {
                    dev.PreviousIpAddress = oldIp;
                    dev.CurrentIpAddress = obs.IpAddress;
                    if (oldIp is not null)
                    {
                        db.DevicePresenceLogs.Add(new DevicePresenceLog
                        {
                            MacAddress = mac,
                            DeviceName = dev.MatchedAssetName ?? dev.Hostname ?? mac,
                            IpAddress = obs.IpAddress,
                            EventType = "IpChanged",
                            Details = $"تغییر IP از {oldIp} به {obs.IpAddress}",
                            OccurredAtUtc = now
                        });
                    }
                }

                dev.LastSeenAtUtc = now;
                dev.IsOnline = true;
                if (!string.IsNullOrWhiteSpace(obs.Hostname)) dev.Hostname = Cut(obs.Hostname, 200);
                if (dev.Vendor is null or "نامشخص" or "سازنده ثبت‌نشده (OUI)") dev.Vendor = Cut(analysis.Vendor, 150);
                if (dev.DeviceType == "Unknown") dev.DeviceType = Cut(analysis.InferredDeviceType, 80) ?? "Unknown";
                if (dev.ModelHint is null) dev.ModelHint = Cut(analysis.ModelHint, 200);
                dev.IsRandomizedMac = analysis.IsRandomizedMac;
                if (portsSummary is not null) dev.OpenPortsSummary = portsSummary;
                if (obs.ConnectedSwitchName is not null) dev.ConnectedSwitchName = Cut(obs.ConnectedSwitchName, 150);
                if (obs.ConnectedSwitchPort is not null) dev.ConnectedSwitchPort = Cut(obs.ConnectedSwitchPort, 80);
                if (obs.ConnectedAccessPoint is not null) dev.ConnectedAccessPoint = Cut(obs.ConnectedAccessPoint, 150);
                if (obs.SignalStrengthDbm.HasValue) dev.SignalStrengthDbm = obs.SignalStrengthDbm;
                if (obs.DiscoverySource is not null) dev.DiscoverySource = Cut(obs.DiscoverySource, 100);

                ApplyWhitelist(dev, wl, status);

                if (!wasOnline || oldStatus != status)
                {
                    dev.LastStateChangeAtUtc = now;
                    if (!wasOnline)
                    {
                        db.DevicePresenceLogs.Add(new DevicePresenceLog
                        {
                            MacAddress = mac, DeviceName = dev.MatchedAssetName ?? dev.Hostname ?? mac,
                            IpAddress = dev.CurrentIpAddress, EventType = "Online",
                            LocationInfo = Cut(dev.ConnectedSwitchName, 300),
                            Details = "دستگاه دوباره آنلاین شد.", OccurredAtUtc = now
                        });
                    }
                }
                updated++;
            }
        }

        if (markUnseenOffline)
        {
            foreach (var dev in existing.Values.Where(d => d.IsOnline && !seenMacs.Contains(d.MacAddress)))
            {
                dev.IsOnline = false;
                dev.LastStateChangeAtUtc = now;
                db.DevicePresenceLogs.Add(new DevicePresenceLog
                {
                    MacAddress = dev.MacAddress,
                    DeviceName = dev.MatchedAssetName ?? dev.Hostname ?? dev.MacAddress,
                    IpAddress = dev.CurrentIpAddress,
                    EventType = "Offline",
                    Details = dev.IsCritical ? "دستگاه بحرانی در اسکن اخیر پاسخ نداد!" : "دستگاه در اسکن اخیر مشاهده نشد (آفلاین).",
                    OccurredAtUtc = now
                });
            }
        }

        await db.SaveChangesAsync(ct);
        return (updated, added);
    }

    private static void ApplyWhitelist(NetworkDiscoveredDevice dev, WhitelistEntry? wl, string status)
    {
        dev.AuthorizationStatus = status;
        dev.WhitelistSource = wl?.SourceTable;
        dev.ExpectedIp = wl?.ExpectedIp;
        if (wl is null) return;
        dev.MatchedAssetName = Cut(wl.AssetName, 200);
        dev.OwnerPersonnelCode = wl.OwnerPersonnelCode;
        dev.OwnerFullName = wl.OwnerFullName;
        dev.DepartmentName = wl.DepartmentName;
        dev.IsCritical = wl.IsCritical;
    }

    internal static string ResolveStatus(WhitelistEntry? wl, string? currentIp, DateTime now)
    {
        if (wl is null) return "Unknown";
        if (wl.IsBlocked) return "Blocked";
        if (wl.IsTemporaryGuest)
        {
            if (!wl.ExpiresAtUtc.HasValue || wl.ExpiresAtUtc.Value <= now) return "Unknown"; // guest expired
            return "Guest";
        }
        if (!string.IsNullOrWhiteSpace(wl.ExpectedIp) && !string.IsNullOrWhiteSpace(currentIp) &&
            !string.Equals(wl.ExpectedIp.Trim(), currentIp.Trim(), StringComparison.Ordinal))
            return "IpMismatch";
        return "Authorized";
    }

    public async Task AuthorizeDeviceAsync(AuthorizedNetworkDevice request, bool updateComputerMacIfMatched = false, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageNetworkRadar, ct);
        var mac = NetworkValidators.NormalizeMac(request.MacAddress)
                  ?? throw new InvalidOperationException("فرمت MAC واردشده معتبر نیست.");
        var name = (request.DeviceName ?? string.Empty).Trim();
        if (name.Length is < 1 or > 200)
            throw new InvalidOperationException("نام دستگاه الزامی است (حداکثر ۲۰۰ کاراکتر).");
        var category = AllowedCategories.Contains(request.DeviceCategory) ? request.DeviceCategory : "Other";

        string? expectedIp = string.IsNullOrWhiteSpace(request.ExpectedIp) ? null : request.ExpectedIp.Trim();
        if (expectedIp is not null && !IpNetworkMath.IsValidIpv4(expectedIp))
            throw new InvalidOperationException("آدرس IP مورد انتظار معتبر نیست.");

        var now = DateTime.UtcNow;
        DateTime? expires = request.IsTemporaryGuest ? request.ExpiresAtUtc?.ToUniversalTime() : null;
        if (request.IsTemporaryGuest)
        {
            if (!expires.HasValue || expires.Value <= now || expires.Value > now.AddDays(31))
                throw new InvalidOperationException("برای دسترسی مهمان، تاریخ انقضا در آینده و حداکثر تا ۳۰ روز آینده الزامی است.");
        }

        var operatorName = await currentUser.GetUsernameAsync(ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var auth = await db.AuthorizedNetworkDevices.FirstOrDefaultAsync(a => a.MacAddress == mac, ct);
        if (auth is null)
        {
            auth = new AuthorizedNetworkDevice { MacAddress = mac, CreatedAtUtc = now };
            db.AuthorizedNetworkDevices.Add(auth);
        }

        auth.DeviceName = name;
        auth.DeviceCategory = category;
        auth.ExpectedIp = expectedIp;
        auth.Vendor = Cut(request.Vendor, 120);
        auth.ModelHint = Cut(request.ModelHint, 150);
        auth.OwnerPersonnelCode = Cut(request.OwnerPersonnelCode, 50);
        auth.OwnerFullName = Cut(request.OwnerFullName, 150);
        auth.DepartmentName = Cut(request.DepartmentName, 150);
        auth.IsCritical = request.IsCritical;
        auth.IsTemporaryGuest = request.IsTemporaryGuest;
        auth.ExpiresAtUtc = expires;
        auth.IsBlocked = request.IsBlocked;
        auth.Notes = Cut(request.Notes, 500);
        auth.ApprovedBy = operatorName;

        // Safe strongly-typed EF update — replaces legacy INFORMATION_SCHEMA dynamic SQL column interpolation.
        var discovered = await db.NetworkDiscoveredDevices.FirstOrDefaultAsync(d => d.MacAddress == mac, ct);
        if (discovered is not null)
        {
            var wl = new WhitelistEntry(mac, "AuthorizedNetworkDevices", name, category,
                auth.OwnerPersonnelCode, auth.OwnerFullName, auth.DepartmentName, expectedIp ?? discovered.CurrentIpAddress,
                null, auth.IsCritical, auth.IsBlocked, auth.IsTemporaryGuest, expires, null);
            ApplyWhitelist(discovered, wl, ResolveStatus(wl, discovered.CurrentIpAddress, now));
            discovered.AlertAcknowledged = true;
            discovered.AlertAcknowledgedBy = operatorName;
        }

        if (updateComputerMacIfMatched && discovered?.CurrentIpAddress is not null)
        {
            var pc = await db.Computers.Include(c => c.NetworkAdapters)
                .FirstOrDefaultAsync(c => c.IPv4Address == discovered.CurrentIpAddress, ct);
            if (pc is not null && !string.Equals(pc.MacAddress, mac, StringComparison.OrdinalIgnoreCase))
            {
                var oldMac = pc.MacAddress;
                pc.MacAddress = mac;
                var nic = pc.NetworkAdapters.FirstOrDefault(n => n.IpAddress == pc.IPv4Address) ?? pc.NetworkAdapters.FirstOrDefault();
                if (nic is not null) nic.MacAddress = mac;
                db.ComputerAuditEntries.Add(new ComputerAuditEntry
                {
                    ComputerId = pc.Id, Category = "Hardware",
                    Title = "تکمیل/اصلاح MAC از رادار شبکه",
                    FieldOrComponent = "MacAddress", OldValue = oldMac, NewValue = mac,
                    PerformedBy = operatorName, PerformedAtUtc = now
                });
            }
        }

        db.DevicePresenceLogs.Add(new DevicePresenceLog
        {
            MacAddress = mac,
            DeviceName = name,
            IpAddress = discovered?.CurrentIpAddress ?? expectedIp,
            EventType = auth.IsBlocked ? "Blocked" : "Authorized",
            Details = auth.IsBlocked ? $"بلاک شد توسط {operatorName}" :
                request.IsTemporaryGuest ? $"تایید مهمان تا {expires:yyyy-MM-dd HH:mm} UTC توسط {operatorName}" : $"تایید در لیست مجاز توسط {operatorName}",
            OccurredAtUtc = now
        });

        await db.SaveChangesAsync(ct);
    }

    public async Task SetBlockedAsync(string macAddress, bool blocked, string? reason, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageNetworkRadar, ct);
        var mac = NetworkValidators.NormalizeMac(macAddress) ?? throw new InvalidOperationException("MAC نامعتبر است.");
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var dev = await db.NetworkDiscoveredDevices.FirstOrDefaultAsync(d => d.MacAddress == mac, ct);
        var auth = await db.AuthorizedNetworkDevices.FirstOrDefaultAsync(a => a.MacAddress == mac, ct);

        if (blocked)
        {
            var operatorName = await currentUser.GetUsernameAsync(ct);
            if (auth is null)
            {
                auth = new AuthorizedNetworkDevice
                {
                    MacAddress = mac,
                    DeviceName = dev?.Hostname ?? dev?.MatchedAssetName ?? mac,
                    DeviceCategory = "Other",
                    ApprovedBy = operatorName,
                    CreatedAtUtc = DateTime.UtcNow
                };
                db.AuthorizedNetworkDevices.Add(auth);
            }
            auth.IsBlocked = true;
            auth.Notes = Cut(reason, 500) ?? auth.Notes;
        }
        else if (auth is not null)
        {
            // Unblock: if it was only a block record without real asset ownership, keep it unblocked.
            auth.IsBlocked = false;
        }

        if (dev is not null)
        {
            var now = DateTime.UtcNow;
            var whitelist = (await BuildMasterWhitelistAsync(db, now, ct)).FirstOrDefault(w => w.NormalizedMac == mac);
            WhitelistEntry? effectiveWl = auth is not null
                ? new WhitelistEntry(mac, "AuthorizedNetworkDevices", auth.DeviceName, auth.DeviceCategory,
                    auth.OwnerPersonnelCode, auth.OwnerFullName, auth.DepartmentName, auth.ExpectedIp ?? whitelist?.ExpectedIp,
                    null, auth.IsCritical, auth.IsBlocked, auth.IsTemporaryGuest, auth.ExpiresAtUtc, null)
                : whitelist;
            ApplyWhitelist(dev, effectiveWl, ResolveStatus(effectiveWl, dev.CurrentIpAddress, now));
        }

        await db.SaveChangesAsync(ct);
    }

    public async Task AcknowledgeAlertAsync(int discoveredDeviceId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageNetworkRadar, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var dev = await db.NetworkDiscoveredDevices.FirstOrDefaultAsync(d => d.Id == discoveredDeviceId, ct)
                  ?? throw new InvalidOperationException("دستگاه یافت نشد.");
        dev.AlertAcknowledged = true;
        dev.AlertAcknowledgedBy = await currentUser.GetUsernameAsync(ct);
        await db.SaveChangesAsync(ct);
    }

    public async Task DeleteAuthorizedAsync(int authorizedId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageNetworkRadar, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var auth = await db.AuthorizedNetworkDevices.FirstOrDefaultAsync(a => a.Id == authorizedId, ct);
        if (auth is null) return;
        db.AuthorizedNetworkDevices.Remove(auth);
        var dev = await db.NetworkDiscoveredDevices.FirstOrDefaultAsync(d => d.MacAddress == auth.MacAddress, ct);
        if (dev is not null)
        {
            var now = DateTime.UtcNow;
            var wl = (await BuildMasterWhitelistAsync(db, now, ct)).FirstOrDefault(w => w.NormalizedMac == auth.MacAddress && w.SourceTable != "AuthorizedNetworkDevices");
            ApplyWhitelist(dev, wl, ResolveStatus(wl, dev.CurrentIpAddress, now));
        }
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Builds the unified MAC whitelist strictly through typed EF queries (no INFORMATION_SCHEMA / raw SQL table names).
    /// Precedence: AuthorizedNetworkDevices (explicit block/guest/owner overrides) > Computers/NICs > Switches > MikroTik > Cameras > NVRs > VoIP > Printers.
    /// </summary>
    internal static async Task<List<WhitelistEntry>> BuildMasterWhitelistAsync(ShenasnameDbContext db, DateTime now, CancellationToken ct)
    {
        var map = new Dictionary<string, WhitelistEntry>(StringComparer.OrdinalIgnoreCase);

        void Add(string? rawMac, string source, string name, string type, string? code, string? fullName,
            string? dept, string? expectedIp, string? loc, bool critical, string? nav)
        {
            var mac = NetworkValidators.NormalizeMac(rawMac);
            if (mac is null || mac is "00:00:00:00:00:00" or "FF:FF:FF:FF:FF:FF") return;
            map.TryAdd(mac, new WhitelistEntry(mac, source, Cut(name, 200) ?? mac, type, code, fullName, dept,
                IpNetworkMath.IsValidIpv4(expectedIp) ? expectedIp!.Trim() : null, loc, critical, false, false, null, nav));
        }

        var computers = await db.Computers.Include(c => c.NetworkAdapters).AsNoTracking().ToListAsync(ct);
        foreach (var c in computers)
        {
            var critical = c.MachineName.StartsWith("SRV", StringComparison.OrdinalIgnoreCase);
            var type = critical ? "Server" : "Windows";
            Add(c.MacAddress, "Computers", c.MachineName, type, c.PersonnelCode, c.PersonnelFullName, c.DepartmentName, c.IPv4Address, c.DepartmentName, critical, $"/computer/{c.Id}");
            foreach (var nic in c.NetworkAdapters)
                Add(nic.MacAddress, "Computers", c.MachineName, type, c.PersonnelCode, c.PersonnelFullName, c.DepartmentName, nic.IpAddress ?? c.IPv4Address, c.DepartmentName, critical, $"/computer/{c.Id}");
        }

        foreach (var s in await db.NetworkSwitches.AsNoTracking().ToListAsync(ct))
            Add(s.MacAddress, "Switches", s.SwitchName, "Network", null, null, s.Location, s.IpAddress, s.Location, s.SwitchRole == "Core", "/switches");
        foreach (var m in await db.MikrotikAntennas.AsNoTracking().ToListAsync(ct))
            Add(m.MacAddress, "MikrotikAntennas", m.IdentityName, "Network", null, null, m.DepartmentName, m.IpAddress, m.Location, false, "/mikrotik-antennas");
        foreach (var cam in await db.CameraDevices.AsNoTracking().ToListAsync(ct))
            Add(cam.MacAddress, "Cameras", cam.CameraName ?? $"{cam.Brand} {cam.IpAddress}", "Camera", null, null, cam.Location, cam.IpAddress, cam.Location, cam.IsCustoms, "/cameras");
        foreach (var nvr in await db.NvrDevices.AsNoTracking().ToListAsync(ct))
            Add(nvr.MacAddress, "Nvrs", $"NVR {nvr.Brand} ({nvr.IpLan1})", "Camera", null, null, nvr.Location, nvr.IpLan1, nvr.Location, true, "/nvrs");
        foreach (var v in await db.VoipPhones.AsNoTracking().ToListAsync(ct))
            Add(v.MacAddress, "VoipPhones", $"داخلی {v.Extension} ({v.Model})", "VoIP", v.PersonnelCode, v.FullName, v.Department, v.IpAddress, v.PhysicalLocation, false, "/voip");
        foreach (var p in await db.NetworkPrinters.AsNoTracking().ToListAsync(ct))
            Add(p.MacAddress, "NetworkPrinters", p.PrinterName, "Printer", null, null, p.DepartmentName, p.IpAddress, p.Location, false, "/printers");

        // Explicit manual authorizations / guest passes / blocks override asset-derived entries.
        foreach (var a in await db.AuthorizedNetworkDevices.AsNoTracking().ToListAsync(ct))
        {
            var mac = NetworkValidators.NormalizeMac(a.MacAddress);
            if (mac is null) continue;
            map.TryGetValue(mac, out var existing);
            map[mac] = new WhitelistEntry(
                mac, "AuthorizedNetworkDevices", a.DeviceName,
                string.IsNullOrWhiteSpace(existing?.DeviceType) || existing.DeviceType == "Unknown" ? a.DeviceCategory : existing.DeviceType,
                a.OwnerPersonnelCode ?? existing?.OwnerPersonnelCode,
                a.OwnerFullName ?? existing?.OwnerFullName,
                a.DepartmentName ?? existing?.DepartmentName,
                a.ExpectedIp ?? existing?.ExpectedIp,
                a.DepartmentName ?? existing?.LocationHint,
                a.IsCritical || (existing?.IsCritical ?? false),
                a.IsBlocked, a.IsTemporaryGuest, a.ExpiresAtUtc,
                existing?.NavigationUrl);
        }

        return map.Values.ToList();
    }

    private static string? Cut(string? s, int max) =>
        string.IsNullOrWhiteSpace(s) ? null : s.Trim()[..Math.Min(max, s.Trim().Length)];
}
