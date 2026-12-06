using Microsoft.EntityFrameworkCore;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Infrastructure.Security;

namespace Shenasname.Infrastructure.Services;

public sealed class MikrotikService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    INetworkProbeAdapter probe,
    SecretFieldProtector secrets) : IMikrotikService
{
    public async Task<IReadOnlyList<MikrotikAntenna>> ListAsync(string? search = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewMikrotik, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.MikrotikAntennas.AsNoTracking().AsQueryable();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            q = q.Where(m => m.IdentityName.Contains(term) || m.IpAddress.Contains(term) ||
                             (m.Ssid != null && m.Ssid.Contains(term)) ||
                             (m.Location != null && m.Location.Contains(term)) ||
                             (m.Model != null && m.Model.Contains(term)));
        }
        return await q.OrderByDescending(m => m.IsOnline).ThenBy(m => m.IdentityName).ToListAsync(ct);
    }

    public async Task<int> SaveAsync(MikrotikSaveRequest request, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        var a = request.Antenna;
        var name = (a.IdentityName ?? string.Empty).Trim();
        var ip = (a.IpAddress ?? string.Empty).Trim();
        if (name.Length is < 2 or > 150) throw new InvalidOperationException("نام Identity آنتن الزامی است.");
        if (!IpNetworkMath.IsValidIpv4(ip)) throw new InvalidOperationException("آدرس IPv4 آنتن معتبر نیست.");

        string? peerIp = string.IsNullOrWhiteSpace(a.PeerAntennaIp) ? null : a.PeerAntennaIp.Trim();
        if (peerIp is not null && !IpNetworkMath.IsValidIpv4(peerIp))
            throw new InvalidOperationException("آدرس IP آنتن مقابل (Peer) معتبر نیست.");
        if (string.Equals(peerIp, ip, StringComparison.Ordinal))
            throw new InvalidOperationException("IP آنتن مقابل نمی‌تواند با IP خود آنتن یکسان باشد.");

        string? mac = string.IsNullOrWhiteSpace(a.MacAddress) ? null : NetworkValidators.NormalizeMac(a.MacAddress);
        if (!string.IsNullOrWhiteSpace(a.MacAddress) && mac is null) throw new InvalidOperationException("MAC آنتن معتبر نیست.");
        string? peerMac = string.IsNullOrWhiteSpace(a.PeerMacAddress) ? null : NetworkValidators.NormalizeMac(a.PeerMacAddress);
        if (!string.IsNullOrWhiteSpace(a.PeerMacAddress) && peerMac is null) throw new InvalidOperationException("MAC آنتن مقابل معتبر نیست.");

        if (a.WebFigPort is < 1 or > 65535 || a.WinBoxPort is < 1 or > 65535)
            throw new InvalidOperationException("پورت WebFig / WinBox معتبر نیست.");
        if (a.FrequencyMhz is < 2000 or > 90000)
            throw new InvalidOperationException("فرکانس باید بین ۲۰۰۰ تا ۹۰۰۰۰ مگاهرتز باشد.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.MikrotikAntennas.AnyAsync(m => m.IpAddress == ip && m.Id != a.Id, ct))
            throw new InvalidOperationException($"آنتنی با IP «{ip}» قبلاً ثبت شده است.");

        var strategy = db.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var entity = a.Id > 0
                ? await db.MikrotikAntennas.FirstOrDefaultAsync(m => m.Id == a.Id, ct)
                  ?? throw new InvalidOperationException("آنتن یافت نشد.")
                : new MikrotikAntenna();

            if (entity.Id == 0) db.MikrotikAntennas.Add(entity);

            entity.IdentityName = name;
            entity.Model = Cut(a.Model, 150);
            entity.FormFactor = Cut(a.FormFactor, 50);
            entity.SerialNumber = Cut(a.SerialNumber, 100);
            entity.RouterOsVersion = Cut(a.RouterOsVersion, 100);
            entity.IpAddress = ip;
            entity.MacAddress = mac;
            entity.WebFigPort = a.WebFigPort;
            entity.WinBoxPort = a.WinBoxPort;
            entity.WirelessMode = Cut(a.WirelessMode, 50);
            entity.Ssid = Cut(a.Ssid, 150);
            entity.FrequencyMhz = a.FrequencyMhz;
            entity.ChannelWidth = Cut(a.ChannelWidth, 50);
            entity.WirelessBand = Cut(a.WirelessBand, 50);
            entity.PeerAntennaIp = peerIp;
            entity.PeerAntennaName = Cut(a.PeerAntennaName, 150);
            entity.PeerMacAddress = peerMac;
            entity.LinkDistanceKm = Cut(a.LinkDistanceKm, 50);
            entity.SwitchCode = Cut(a.SwitchCode?.ToUpperInvariant(), 50);
            entity.SwitchPort = Cut(a.SwitchPort, 100);
            entity.DepartmentName = Cut(a.DepartmentName, 150);
            entity.Location = Cut(a.Location, 200);
            entity.Status = Cut(a.Status, 50) ?? "فعال";
            entity.IsManuallyEdited = true;

            await db.SaveChangesAsync(ct);

            if (!string.IsNullOrWhiteSpace(request.NewSnmpCommunity))
            {
                if (request.NewSnmpCommunity.Length > 120) throw new InvalidOperationException("طول Community زیاد است.");
                var enc = secrets.Protect("Mikrotik", entity.Id, request.NewSnmpCommunity);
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
        var entity = await db.MikrotikAntennas.FirstOrDefaultAsync(m => m.Id == id, ct);
        if (entity is null) return;
        db.MikrotikAntennas.Remove(entity);
        await db.SaveChangesAsync(ct);
    }

    public async Task<(bool Success, string Message)> ScanAsync(int? id = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var query = db.MikrotikAntennas.AsQueryable();
        if (id.HasValue) query = query.Where(m => m.Id == id.Value);
        var antennas = await query.ToListAsync(ct);
        if (antennas.Count == 0) return (false, "آنتنی برای اسکن یافت نشد.");

        var online = 0;
        var conflictsCreated = 0;
        foreach (var m in antennas)
        {
            ct.ThrowIfCancellationRequested();
            var community = "public";
            if (!string.IsNullOrWhiteSpace(m.EncryptedSnmpCommunity) && !string.IsNullOrWhiteSpace(m.SnmpNonceBase64) && !string.IsNullOrWhiteSpace(m.SnmpTagBase64))
                community = secrets.Unprotect("Mikrotik", m.Id, m.EncryptedSnmpCommunity, m.SnmpNonceBase64, m.SnmpTagBase64, m.SnmpKeyVersion);

            var t = await probe.ScanMikrotikAsync(m.IpAddress, community, ct);
            m.IsOnline = t.IsOnline;
            m.LastLatencyMs = t.LatencyMs;
            if (!t.Success) continue;

            online++;
            m.LastSeenAtUtc = DateTime.UtcNow;

            var diffs = new List<string>();
            void Check(string label, string? cur, string? disc)
            {
                if (!string.IsNullOrWhiteSpace(disc) && !string.IsNullOrWhiteSpace(cur) &&
                    !string.Equals(cur.Trim(), disc.Trim(), StringComparison.OrdinalIgnoreCase))
                    diffs.Add($"{label}: «{cur}» ← «{disc}»");
            }

            Check("Identity", m.IdentityName, t.IdentityName);
            Check("Model", m.Model, t.Model);
            Check("MAC", m.MacAddress, t.MacAddress);
            Check("SSID", m.Ssid, t.Ssid);
            Check("Mode", m.WirelessMode, t.WirelessMode);

            if (m.IsManuallyEdited && diffs.Count > 0)
            {
                var hasPending = await db.MikrotikScanConflicts.AnyAsync(c => c.AntennaId == m.Id && c.Status == "Pending", ct);
                if (!hasPending)
                {
                    db.MikrotikScanConflicts.Add(new MikrotikScanConflict
                    {
                        AntennaId = m.Id,
                        IpAddress = m.IpAddress,
                        CurrentIdentityName = m.IdentityName, DiscoveredIdentityName = t.IdentityName,
                        CurrentModel = m.Model, DiscoveredModel = t.Model,
                        CurrentMacAddress = m.MacAddress, DiscoveredMacAddress = t.MacAddress,
                        CurrentSsid = m.Ssid, DiscoveredSsid = t.Ssid,
                        CurrentWirelessMode = m.WirelessMode, DiscoveredWirelessMode = t.WirelessMode,
                        CurrentFrequencyMhz = m.FrequencyMhz, DiscoveredFrequencyMhz = t.FrequencyMhz,
                        CurrentSwitchCode = m.SwitchCode, DiscoveredSwitchCode = m.SwitchCode,
                        CurrentPeerIp = m.PeerAntennaIp, DiscoveredPeerIp = t.PeerIp,
                        ConflictSummary = string.Join(" | ", diffs),
                        Status = "Pending",
                        DetectedAtUtc = DateTime.UtcNow
                    });
                    conflictsCreated++;
                }
                // Never overwrite manually documented identity fields while conflict is pending; update live telemetry only.
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(t.IdentityName)) m.IdentityName = Cut(t.IdentityName, 150)!;
                m.Model = Cut(t.Model, 150) ?? m.Model;
                m.RouterOsVersion = Cut(t.RouterOsVersion, 100) ?? m.RouterOsVersion;
                m.SerialNumber = Cut(t.SerialNumber, 100) ?? m.SerialNumber;
                m.MacAddress = NetworkValidators.NormalizeMac(t.MacAddress) ?? m.MacAddress;
                m.Ssid = Cut(t.Ssid, 150) ?? m.Ssid;
                m.WirelessMode = Cut(t.WirelessMode, 50) ?? m.WirelessMode;
            }

            m.FrequencyMhz = t.FrequencyMhz ?? m.FrequencyMhz;
            m.ChannelWidth = Cut(t.ChannelWidth, 50) ?? m.ChannelWidth;
            m.WirelessBand = Cut(t.WirelessBand, 50) ?? m.WirelessBand;
            m.SignalStrengthDbm = t.SignalStrengthDbm ?? m.SignalStrengthDbm;
            m.NoiseFloorDbm = t.NoiseFloorDbm ?? m.NoiseFloorDbm;
            m.SnrDb = t.SnrDb ?? m.SnrDb;
            m.CcqPercent = t.CcqPercent ?? m.CcqPercent;
            m.TxRateMbps = Cut(t.TxRateMbps, 50) ?? m.TxRateMbps;
            m.RxRateMbps = Cut(t.RxRateMbps, 50) ?? m.RxRateMbps;
            if (!m.IsManuallyEdited)
            {
                m.PeerAntennaIp = IpNetworkMath.IsValidIpv4(t.PeerIp) ? t.PeerIp : m.PeerAntennaIp;
                m.PeerMacAddress = NetworkValidators.NormalizeMac(t.PeerMac) ?? m.PeerMacAddress;
            }
            m.CpuLoadPercent = t.CpuPercent ?? m.CpuLoadPercent;
            m.MemoryUsagePercent = t.MemoryPercent ?? m.MemoryUsagePercent;
            m.TemperatureC = t.TemperatureC ?? m.TemperatureC;
            m.Voltage = Cut(t.Voltage, 50) ?? m.Voltage;
            m.SysUptime = Cut(t.Uptime, 100) ?? m.SysUptime;
        }

        await db.SaveChangesAsync(ct);
        return (true, $"اسکن {antennas.Count} آنتن ({probe.ModeName}): {online} آنلاین" +
                      (conflictsCreated > 0 ? $"، {conflictsCreated} مغایرت جدید جهت بازبینی ثبت شد." : "، بدون مغایرت جدید."));
    }

    public async Task<IReadOnlyList<MikrotikScanConflict>> GetConflictsAsync(bool pendingOnly = true, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewMikrotik, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.MikrotikScanConflicts.AsNoTracking().AsQueryable();
        if (pendingOnly) q = q.Where(c => c.Status == "Pending");
        return await q.OrderByDescending(c => c.DetectedAtUtc).Take(200).ToListAsync(ct);
    }

    public async Task ResolveConflictAsync(int conflictId, bool approve, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageSwitches, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var conflict = await db.MikrotikScanConflicts.FirstOrDefaultAsync(c => c.Id == conflictId, ct)
                       ?? throw new InvalidOperationException("مغایرت یافت نشد.");
        if (conflict.Status != "Pending") return;

        if (approve)
        {
            var antenna = await db.MikrotikAntennas.FirstOrDefaultAsync(m => m.Id == conflict.AntennaId, ct);
            if (antenna is not null)
            {
                antenna.IdentityName = Cut(conflict.DiscoveredIdentityName, 150) ?? antenna.IdentityName;
                antenna.Model = Cut(conflict.DiscoveredModel, 150);
                antenna.MacAddress = NetworkValidators.NormalizeMac(conflict.DiscoveredMacAddress);
                antenna.Ssid = Cut(conflict.DiscoveredSsid, 150);
                antenna.WirelessMode = Cut(conflict.DiscoveredWirelessMode, 50);
                antenna.FrequencyMhz = conflict.DiscoveredFrequencyMhz ?? antenna.FrequencyMhz;
                antenna.SwitchCode = Cut(conflict.DiscoveredSwitchCode, 50);
                antenna.PeerAntennaIp = IpNetworkMath.IsValidIpv4(conflict.DiscoveredPeerIp) ? conflict.DiscoveredPeerIp : null;
                antenna.IsManuallyEdited = false;
            }
        }

        conflict.Status = approve ? "Approved" : "Rejected";
        conflict.ResolvedAtUtc = DateTime.UtcNow;
        conflict.ResolvedBy = await currentUser.GetUsernameAsync(ct);
        await db.SaveChangesAsync(ct);
    }

    private static string? Cut(string? s, int max) =>
        string.IsNullOrWhiteSpace(s) ? null : s.Trim()[..Math.Min(max, s.Trim().Length)];
}
