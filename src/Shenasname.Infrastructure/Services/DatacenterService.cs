using System.Security.Cryptography;
using System.Text.Json;
using ClosedXML.Excel;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Infrastructure.Security;

namespace Shenasname.Infrastructure.Services;

public sealed class DatacenterService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    IEsxiProbeAdapter esxiProbe,
    SecretFieldProtector protector,
    IVaultCryptoService vaultCrypto,
    ILogger<DatacenterService> logger) : IDatacenterService
{
    private const string SecretKind = "EsxiHost";

    public async Task<DatacenterSummaryDto> GetSummaryAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var hosts = await db.EsxiHosts.AsNoTracking().ToListAsync(ct);
        var now = DateTime.UtcNow;
        var lockWarnings = await db.ServerHardwareLocks.AsNoTracking()
            .Where(l => l.ExpirationDateUtc != null && l.ExpirationDateUtc <= now.AddDays(30))
            .OrderBy(l => l.ExpirationDateUtc)
            .Select(l => $"{l.LockTitle} ({l.ServerName}): {(l.ExpirationDateUtc!.Value < now ? "منقضی شده" : PersianDateHelper.ToPersianDate(l.ExpirationDateUtc.Value))}")
            .Take(10).ToListAsync(ct);

        return new DatacenterSummaryDto(
            hosts.Count,
            hosts.Count(h => h.IsConnected),
            hosts.Sum(h => h.VmCount),
            hosts.Sum(h => h.RunningVmCount),
            Math.Round(hosts.Sum(h => h.CpuTotalGhz), 2),
            Math.Round(hosts.Sum(h => h.CpuUsedGhz), 2),
            Math.Round(hosts.Sum(h => h.MemoryTotalGb), 1),
            Math.Round(hosts.Sum(h => h.MemoryUsedGb), 1),
            Math.Round(hosts.Sum(h => h.StorageTotalTb), 2),
            Math.Round(hosts.Sum(h => h.StorageUsedTb), 2),
            await db.ServerWebsites.CountAsync(ct),
            await db.ServerServices.CountAsync(ct),
            await db.ServerHardwareLocks.CountAsync(ct),
            await db.ServerHostedDatabases.CountAsync(ct),
            lockWarnings);
    }

    public async Task<IReadOnlyList<EsxiHost>> ListHostsAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.EsxiHosts.AsNoTracking().OrderBy(h => h.HostName).ToListAsync(ct);
    }

    public async Task<EsxiHost?> GetHostAsync(int hostId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.EsxiHosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId, ct);
    }

    public async Task<IReadOnlyList<EsxiVirtualMachine>> ListVmsAsync(
        int? hostId = null, string? search = null, string? powerState = null, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var q = db.EsxiVirtualMachines.AsNoTracking().Include(v => v.EsxiHost).AsQueryable();
        if (hostId is > 0) q = q.Where(v => v.EsxiHostId == hostId.Value);
        if (!string.IsNullOrWhiteSpace(powerState) && powerState != "all") q = q.Where(v => v.PowerState == powerState);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            q = q.Where(v => v.VmName.Contains(s) || (v.IpAddress != null && v.IpAddress.Contains(s)) ||
                             (v.GuestOs != null && v.GuestOs.Contains(s)) || (v.GuestHostname != null && v.GuestHostname.Contains(s)));
        }
        return await q.OrderByDescending(v => v.PowerState == "poweredOn").ThenBy(v => v.VmName).Take(500).ToListAsync(ct);
    }

    public async Task<int> SaveHostAsync(EsxiSaveRequest request, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        var dto = request.Host;
        var ip = dto.IpAddress?.Trim() ?? "";
        if (!NetworkValidators.IsValidHostOrIp(ip))
            throw new ArgumentException("آدرس IP یا نام میزبان ESXi نامعتبر است.");
        if (string.IsNullOrWhiteSpace(dto.HostName))
            throw new ArgumentException("نام نمایشی هاست الزامی است.");
        if (dto.Port is < 1 or > 65535)
            throw new ArgumentException("پورت باید بین ۱ تا ۶۵۵۳۵ باشد.");
        if (!string.IsNullOrWhiteSpace(dto.ExpectedCertThumbprintSha256) &&
            Integrations.EsxiVimSoapProbeAdapter.NormalizeHexThumbprint(dto.ExpectedCertThumbprintSha256) is null)
            throw new ArgumentException("Thumbprint SHA-256 گواهی باید ۶۴ کاراکتر هگزادسیمال باشد.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var duplicate = await db.EsxiHosts.AnyAsync(h => h.IpAddress == ip && h.Id != dto.Id, ct);
        if (duplicate) throw new ArgumentException("هاستی با این آدرس IP قبلاً ثبت شده است.");

        EsxiHost entity;
        if (dto.Id > 0)
        {
            entity = await db.EsxiHosts.FirstOrDefaultAsync(h => h.Id == dto.Id, ct)
                     ?? throw new KeyNotFoundException("هاست یافت نشد.");
        }
        else
        {
            entity = new EsxiHost { CreatedAtUtc = DateTime.UtcNow };
            db.EsxiHosts.Add(entity);
            await db.SaveChangesAsync(ct); // assign Id for AAD binding
        }

        entity.HostName = Cut(dto.HostName.Trim(), 200);
        entity.IpAddress = ip;
        entity.Port = dto.Port;
        entity.Username = string.IsNullOrWhiteSpace(dto.Username) ? "root" : Cut(dto.Username.Trim(), 160);
        entity.VaultCredentialId = dto.VaultCredentialId is > 0 ? dto.VaultCredentialId : null;
        entity.IsEnabled = dto.IsEnabled;
        entity.AllowSelfSignedCert = dto.AllowSelfSignedCert;
        entity.ExpectedCertThumbprintSha256 = Integrations.EsxiVimSoapProbeAdapter.NormalizeHexThumbprint(dto.ExpectedCertThumbprintSha256);

        if (!string.IsNullOrEmpty(request.NewPassword))
        {
            var enc = protector.Protect(SecretKind, entity.Id, request.NewPassword);
            (entity.EncryptedPassword, entity.PasswordNonce, entity.PasswordTag, entity.PasswordKeyVersion) = enc;
        }
        else if (dto.Id == 0 && entity.VaultCredentialId is null)
        {
            throw new ArgumentException("برای هاست جدید باید رمز عبور وارد شود یا یک اعتبارنامه از خزانه انتخاب گردد.");
        }

        await db.SaveChangesAsync(ct);
        return entity.Id;
    }

    public async Task DeleteHostAsync(int hostId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var host = await db.EsxiHosts.FirstOrDefaultAsync(h => h.Id == hostId, ct);
        if (host is null) return;
        db.EsxiHosts.Remove(host); // cascades to EsxiVirtualMachines
        await db.SaveChangesAsync(ct);
    }

    public async Task<(bool Success, string Message)> SyncHostAsync(int hostId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var host = await db.EsxiHosts.Include(h => h.VirtualMachines).FirstOrDefaultAsync(h => h.Id == hostId, ct);
        if (host is null) return (false, "هاست یافت نشد.");
        if (!host.IsEnabled) return (false, "پایش این هاست غیرفعال است.");

        string password;
        string username = host.Username;
        try
        {
            if (host.VaultCredentialId is { } credId)
            {
                var cred = await db.VaultCredentials.AsNoTracking().FirstOrDefaultAsync(c => c.Id == credId, ct);
                if (cred is null) return (false, "اعتبارنامه متصل در خزانه یافت نشد.");
                password = vaultCrypto.Decrypt(cred.EncryptedPassword, cred.NonceBase64, cred.AuthTagBase64, cred.KeyVersion,
                    vaultCrypto.BuildAad(cred.Id, cred.Username));
                username = cred.Username;
            }
            else if (!string.IsNullOrEmpty(host.EncryptedPassword) && !string.IsNullOrEmpty(host.PasswordNonce) && !string.IsNullOrEmpty(host.PasswordTag))
            {
                password = protector.Unprotect(SecretKind, host.Id, host.EncryptedPassword, host.PasswordNonce, host.PasswordTag, host.PasswordKeyVersion);
            }
            else
            {
                host.LastSyncStatus = "رمز عبور ثبت نشده است.";
                host.LastSyncAtUtc = DateTime.UtcNow;
                await db.SaveChangesAsync(ct);
                return (false, host.LastSyncStatus);
            }
        }
        catch (CryptographicException)
        {
            logger.LogWarning("رمزگشایی اعتبارنامه ESXi {HostId} ناموفق بود (کلید حلقه کلید تغییر کرده است).", host.Id);
            return (false, "رمزگشایی رمز عبور ممکن نشد؛ کلید رمزنگاری سرور تغییر کرده است. رمز را مجدداً ذخیره کنید.");
        }

        var conn = new EsxiConnectionRequest(host.IpAddress, host.Port, username, password, host.AllowSelfSignedCert, host.ExpectedCertThumbprintSha256);
        var tel = await esxiProbe.FetchTelemetryAsync(conn, ct);
        var now = DateTime.UtcNow;
        host.LastSyncAtUtc = now;

        if (!tel.Success)
        {
            host.ConnectionState = "notResponding";
            host.LastSyncStatus = Cut(tel.Error ?? "خطای نامشخص در همگام‌سازی", 500);
            await db.SaveChangesAsync(ct);
            return (false, host.LastSyncStatus);
        }

        host.EsxiVersion = tel.EsxiVersion;
        host.Manufacturer = tel.Manufacturer;
        host.Model = tel.Model;
        host.SerialNumber = tel.SerialNumber;
        host.BiosVersion = tel.BiosVersion;
        host.CpuModel = tel.CpuModel;
        host.CpuThreads = tel.CpuThreads;
        host.CpuCores = tel.CpuCores;
        host.CpuTotalGhz = tel.CpuTotalGhz;
        host.CpuUsedGhz = tel.CpuUsedGhz;
        host.MemoryTotalGb = tel.MemoryTotalGb;
        host.MemoryUsedGb = tel.MemoryUsedGb;
        host.StorageTotalTb = Math.Round(tel.Datastores.Where(d => d.Accessible).Sum(d => d.CapacityGb) / 1024.0, 3);
        host.StorageFreeTb = Math.Round(tel.Datastores.Where(d => d.Accessible).Sum(d => d.FreeGb) / 1024.0, 3);
        host.StorageUsedTb = Math.Round(Math.Max(0, host.StorageTotalTb - host.StorageFreeTb), 3);
        host.UptimeDays = tel.UptimeDays;
        host.ConnectionState = tel.ConnectionState;
        host.VmCount = tel.VirtualMachines.Count;
        host.RunningVmCount = tel.VirtualMachines.Count(v => v.PowerState == "poweredOn");
        host.DatastoreCount = tel.Datastores.Count;
        host.DatastoresJson = JsonSerializer.Serialize(tel.Datastores);
        host.LastSyncStatus = $"موفق ({tel.VirtualMachines.Count} ماشین مجازی)";

        var computers = await db.Computers.AsNoTracking()
            .Select(c => new { c.Id, c.MachineName, c.IPv4Address, c.AllIpAddresses })
            .ToListAsync(ct);

        var seenMoRefs = new HashSet<string>(StringComparer.Ordinal);
        foreach (var vmDto in tel.VirtualMachines.Take(1000))
        {
            if (!seenMoRefs.Add(vmDto.MoRefId)) continue;
            var vm = host.VirtualMachines.FirstOrDefault(v => v.MoRefId == vmDto.MoRefId);
            if (vm is null)
            {
                vm = new EsxiVirtualMachine { EsxiHostId = host.Id, MoRefId = vmDto.MoRefId };
                host.VirtualMachines.Add(vm);
            }
            vm.VmName = Cut(vmDto.VmName, 250);
            vm.PowerState = vmDto.PowerState;
            vm.GuestOs = vmDto.GuestOs;
            vm.IpAddress = vmDto.IpAddress;
            vm.GuestHostname = vmDto.GuestHostname;
            vm.CpuCount = vmDto.CpuCount;
            vm.MemoryMb = vmDto.MemoryMb;
            vm.StorageCommittedGb = vmDto.StorageCommittedGb;
            vm.StorageUncommittedGb = vmDto.StorageUncommittedGb;
            vm.ToolsStatus = vmDto.ToolsStatus;
            vm.Annotation = vmDto.Annotation;
            vm.AllIpAddresses = vmDto.AllIpAddresses;
            vm.LastSyncAtUtc = now;

            if (vm.LinkedComputerId is null)
            {
                var vmIps = SecurityPostureAnalyzer.SplitList(vmDto.AllIpAddresses ?? vmDto.IpAddress);
                var match = computers.FirstOrDefault(c =>
                    (!string.IsNullOrWhiteSpace(vmDto.IpAddress) && (c.IPv4Address == vmDto.IpAddress ||
                        SecurityPostureAnalyzer.SplitList(c.AllIpAddresses).Contains(vmDto.IpAddress, StringComparer.OrdinalIgnoreCase))) ||
                    string.Equals(c.MachineName, vmDto.VmName, StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrWhiteSpace(vmDto.GuestHostname) &&
                     vmDto.GuestHostname!.Split('.')[0].Equals(c.MachineName, StringComparison.OrdinalIgnoreCase)));
                vm.LinkedComputerId = match?.Id;
            }
        }

        foreach (var stale in host.VirtualMachines.Where(v => !seenMoRefs.Contains(v.MoRefId)).ToList())
            db.EsxiVirtualMachines.Remove(stale);

        await db.SaveChangesAsync(ct);
        return (true, $"هاست «{host.HostName}» با موفقیت همگام شد ({host.RunningVmCount}/{host.VmCount} VM روشن).");
    }

    public async Task<(int Succeeded, int Failed, string Summary)> SyncAllHostsAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var ids = await db.EsxiHosts.AsNoTracking().Where(h => h.IsEnabled).Select(h => h.Id).ToListAsync(ct);
        int ok = 0, fail = 0;
        foreach (var id in ids)
        {
            ct.ThrowIfCancellationRequested();
            var (success, _) = await SyncHostAsync(id, ct);
            if (success) ok++; else fail++;
        }
        return (ok, fail, $"همگام‌سازی {ids.Count} هاست انجام شد: {ok} موفق، {fail} ناموفق.");
    }

    public async Task<(bool Success, string Message)> ExecuteVmPowerActionAsync(int vmId, VmPowerAction action, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var vm = await db.EsxiVirtualMachines.Include(v => v.EsxiHost).FirstOrDefaultAsync(v => v.Id == vmId, ct);
        if (vm?.EsxiHost is null) return (false, "ماشین مجازی یافت نشد.");
        var host = vm.EsxiHost;

        if (vm.PowerState == "poweredOn" && action == VmPowerAction.PowerOn)
            return (false, "ماشین مجازی از قبل روشن است.");
        if (vm.PowerState == "poweredOff" && action is VmPowerAction.PowerOff or VmPowerAction.ShutdownGuest)
            return (false, "ماشین مجازی خاموش است.");

        string password;
        var username = host.Username;
        try
        {
            if (host.VaultCredentialId is { } credId)
            {
                var cred = await db.VaultCredentials.AsNoTracking().FirstOrDefaultAsync(c => c.Id == credId, ct);
                if (cred is null) return (false, "اعتبارنامه خزانه یافت نشد.");
                password = vaultCrypto.Decrypt(cred.EncryptedPassword, cred.NonceBase64, cred.AuthTagBase64, cred.KeyVersion,
                    vaultCrypto.BuildAad(cred.Id, cred.Username));
                username = cred.Username;
            }
            else if (!string.IsNullOrEmpty(host.EncryptedPassword) && !string.IsNullOrEmpty(host.PasswordNonce) && !string.IsNullOrEmpty(host.PasswordTag))
            {
                password = protector.Unprotect(SecretKind, host.Id, host.EncryptedPassword, host.PasswordNonce, host.PasswordTag, host.PasswordKeyVersion);
            }
            else return (false, "رمز عبور هاست ثبت نشده است.");
        }
        catch (CryptographicException)
        {
            return (false, "رمزگشایی اعتبارنامه هاست ناموفق بود.");
        }

        var conn = new EsxiConnectionRequest(host.IpAddress, host.Port, username, password, host.AllowSelfSignedCert, host.ExpectedCertThumbprintSha256);
        var result = await esxiProbe.ExecuteVmPowerActionAsync(conn, vm.MoRefId, action, ct);
        if (!result.Success) return result;

        var now = DateTime.UtcNow;
        vm.PowerState = action switch
        {
            VmPowerAction.PowerOn or VmPowerAction.Reset or VmPowerAction.RebootGuest => "poweredOn",
            VmPowerAction.Suspend => "suspended",
            VmPowerAction.PowerOff or VmPowerAction.ShutdownGuest => "poweredOff",
            _ => vm.PowerState
        };
        vm.LastSyncAtUtc = now;
        var otherRunning = await db.EsxiVirtualMachines.AsNoTracking()
            .CountAsync(v => v.EsxiHostId == host.Id && v.Id != vm.Id && v.PowerState == "poweredOn", ct);
        host.RunningVmCount = otherRunning + (vm.PowerState == "poweredOn" ? 1 : 0);

        var actor = await currentUser.GetUsernameAsync(ct);
        if (vm.LinkedComputerId is { } pcId)
        {
            db.ComputerAuditEntries.Add(new ComputerAuditEntry
            {
                ComputerId = pcId, Category = "Datacenter",
                Title = $"عملیات قدرت ماشین مجازی ({action})",
                FieldOrComponent = vm.VmName, OldValue = null, NewValue = vm.PowerState,
                PerformedBy = actor, PerformedAtUtc = now
            });
        }

        await db.SaveChangesAsync(ct);
        return result;
    }

    public async Task LinkVmToComputerAsync(int vmId, int? computerId, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var vm = await db.EsxiVirtualMachines.FirstOrDefaultAsync(v => v.Id == vmId, ct)
                 ?? throw new KeyNotFoundException("ماشین مجازی یافت نشد.");
        if (computerId is > 0 && !await db.Computers.AnyAsync(c => c.Id == computerId.Value, ct))
            throw new ArgumentException("کلاینت انتخاب‌شده معتبر نیست.");
        vm.LinkedComputerId = computerId is > 0 ? computerId : null;
        await db.SaveChangesAsync(ct);
    }

    public async Task AutoLinkVmsAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var vms = await db.EsxiVirtualMachines.Where(v => v.LinkedComputerId == null).ToListAsync(ct);
        if (vms.Count == 0) return;
        var pcs = await db.Computers.AsNoTracking().ToListAsync(ct);
        foreach (var vm in vms)
        {
            var ips = SecurityPostureAnalyzer.SplitList(vm.AllIpAddresses ?? vm.IpAddress);
            var match = pcs.FirstOrDefault(c =>
                ips.Any(ip => c.IPv4Address == ip || SecurityPostureAnalyzer.SplitList(c.AllIpAddresses).Contains(ip)) ||
                c.MachineName.Equals(vm.VmName, StringComparison.OrdinalIgnoreCase));
            if (match is not null) vm.LinkedComputerId = match.Id;
        }
        await db.SaveChangesAsync(ct);
    }

    // ==================== Workload Catalog CRUD ====================

    public Task<IReadOnlyList<ServerWebsite>> ListWebsitesAsync(CancellationToken ct = default) =>
        ListWorkloadsAsync(db => db.ServerWebsites.OrderBy(w => w.ServerName).ThenBy(w => w.SiteTitle), ct);

    public Task SaveWebsiteAsync(ServerWebsite item, CancellationToken ct = default) =>
        SaveWorkloadAsync(item, db => db.ServerWebsites, (src, dst) =>
        {
            dst.SiteTitle = Cut(src.SiteTitle?.Trim() ?? "", 200);
            dst.Purpose = CutOrNull(src.Purpose, 500);
            dst.LanProtocol = src.LanProtocol == "https" ? "https" : "http";
            dst.LanAddress = Cut(SanitizeHost(src.LanAddress), 250);
            dst.LanPort = ValidPort(src.LanPort);
            dst.ShowLanPortInUrl = src.ShowLanPortInUrl;
            dst.HasWanAccess = src.HasWanAccess;
            dst.WanProtocol = src.WanProtocol == "http" ? "http" : "https";
            dst.WanAddress = CutOrNull(SanitizeHost(src.WanAddress), 250);
            dst.WanPort = ValidPort(src.WanPort);
            dst.ShowWanPortInUrl = src.ShowWanPortInUrl;
            dst.Status = Cut(string.IsNullOrWhiteSpace(src.Status) ? "فعال" : src.Status, 50);
            dst.Notes = CutOrNull(src.Notes, 500);
            if (string.IsNullOrWhiteSpace(dst.SiteTitle) || string.IsNullOrWhiteSpace(dst.LanAddress))
                throw new ArgumentException("عنوان سایت و آدرس LAN الزامی است.");
        }, ct);

    public Task DeleteWebsiteAsync(int id, CancellationToken ct = default) => DeleteWorkloadAsync(db => db.ServerWebsites, id, ct);

    public Task<IReadOnlyList<ServerService>> ListServicesAsync(CancellationToken ct = default) =>
        ListWorkloadsAsync(db => db.ServerServices.OrderBy(s => s.ServerName).ThenBy(s => s.ServiceName), ct);

    public Task SaveServiceAsync(ServerService item, CancellationToken ct = default) =>
        SaveWorkloadAsync(item, db => db.ServerServices, (src, dst) =>
        {
            dst.ServiceName = Cut(src.ServiceName?.Trim() ?? "", 200);
            dst.ServiceType = Cut(string.IsNullOrWhiteSpace(src.ServiceType) ? "سرویس ویندوز" : src.ServiceType.Trim(), 100);
            dst.PortNumber = CutOrNull(src.PortNumber, 50);
            dst.Purpose = CutOrNull(src.Purpose, 500);
            dst.Status = Cut(string.IsNullOrWhiteSpace(src.Status) ? "فعال" : src.Status, 50);
            if (string.IsNullOrWhiteSpace(dst.ServiceName)) throw new ArgumentException("نام سرویس الزامی است.");
        }, ct);

    public Task DeleteServiceAsync(int id, CancellationToken ct = default) => DeleteWorkloadAsync(db => db.ServerServices, id, ct);

    public Task<IReadOnlyList<ServerHardwareLock>> ListLocksAsync(CancellationToken ct = default) =>
        ListWorkloadsAsync(db => db.ServerHardwareLocks.OrderBy(l => l.ExpirationDateUtc == null).ThenBy(l => l.ExpirationDateUtc), ct);

    public Task SaveLockAsync(ServerHardwareLock item, CancellationToken ct = default) =>
        SaveWorkloadAsync(item, db => db.ServerHardwareLocks, (src, dst) =>
        {
            dst.LockTitle = Cut(src.LockTitle?.Trim() ?? "", 200);
            dst.LockType = Cut(string.IsNullOrWhiteSpace(src.LockType) ? "USB Passthrough" : src.LockType.Trim(), 100);
            dst.SerialOrCode = CutOrNull(src.SerialOrCode, 150);
            dst.PhysicalPortLocation = CutOrNull(src.PhysicalPortLocation, 250);
            dst.ExpirationDateUtc = src.ExpirationDateUtc?.ToUniversalTime();
            dst.Description = CutOrNull(src.Description, 500);
            if (string.IsNullOrWhiteSpace(dst.LockTitle)) throw new ArgumentException("عنوان قفل سخت‌افزاری الزامی است.");
        }, ct);

    public Task DeleteLockAsync(int id, CancellationToken ct = default) => DeleteWorkloadAsync(db => db.ServerHardwareLocks, id, ct);

    public Task<IReadOnlyList<ServerHostedDatabase>> ListDatabasesAsync(CancellationToken ct = default) =>
        ListWorkloadsAsync(db => db.ServerHostedDatabases.OrderBy(d => d.ServerName).ThenBy(d => d.DatabaseName), ct);

    public Task SaveDatabaseAsync(ServerHostedDatabase item, CancellationToken ct = default) =>
        SaveWorkloadAsync(item, db => db.ServerHostedDatabases, (src, dst) =>
        {
            dst.DatabaseName = Cut(src.DatabaseName?.Trim() ?? "", 200);
            dst.DbEngine = Cut(string.IsNullOrWhiteSpace(src.DbEngine) ? "SQL Server" : src.DbEngine.Trim(), 100);
            dst.InstanceOrPort = CutOrNull(src.InstanceOrPort, 150);
            dst.RelatedApplication = CutOrNull(src.RelatedApplication, 250);
            dst.BackupPolicy = CutOrNull(src.BackupPolicy, 200);
            dst.Description = CutOrNull(src.Description, 500);
            if (string.IsNullOrWhiteSpace(dst.DatabaseName)) throw new ArgumentException("نام دیتابیس الزامی است.");
        }, ct);

    public Task DeleteDatabaseAsync(int id, CancellationToken ct = default) => DeleteWorkloadAsync(db => db.ServerHostedDatabases, id, ct);

    private async Task<IReadOnlyList<T>> ListWorkloadsAsync<T>(Func<ShenasnameDbContext, IQueryable<T>> query, CancellationToken ct) where T : ServerWorkloadBase
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await query(db).AsNoTracking().Take(1000).ToListAsync(ct);
    }

    private async Task SaveWorkloadAsync<T>(
        T item, Func<ShenasnameDbContext, DbSet<T>> set, Action<T, T> map, CancellationToken ct) where T : ServerWorkloadBase, new()
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        if (string.IsNullOrWhiteSpace(item.ServerName))
            throw new ArgumentException("نام سرور میزبان الزامی است.");
        if (!string.IsNullOrWhiteSpace(item.ServerIp) && !NetworkValidators.IsValidHostOrIp(item.ServerIp))
            throw new ArgumentException("آدرس IP سرور نامعتبر است.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        T entity;
        if (item.Id > 0)
            entity = await set(db).FirstOrDefaultAsync(x => x.Id == item.Id, ct) ?? throw new KeyNotFoundException("رکورد یافت نشد.");
        else
        {
            entity = new T { CreatedAtUtc = DateTime.UtcNow };
            set(db).Add(entity);
        }

        entity.ServerName = Cut(item.ServerName.Trim().ToUpperInvariant(), 150);
        entity.ServerIp = CutOrNull(item.ServerIp, 100);
        entity.EsxiHostName = CutOrNull(item.EsxiHostName, 150);
        if (item.LinkedComputerId is > 0 && await db.Computers.AnyAsync(c => c.Id == item.LinkedComputerId.Value, ct))
            entity.LinkedComputerId = item.LinkedComputerId;
        else
            entity.LinkedComputerId = await db.Computers.AsNoTracking()
                .Where(c => c.MachineName == entity.ServerName || (entity.ServerIp != null && c.IPv4Address == entity.ServerIp))
                .Select(c => (int?)c.Id).FirstOrDefaultAsync(ct);

        map(item, entity);
        await db.SaveChangesAsync(ct);
        item.Id = entity.Id;
    }

    private async Task DeleteWorkloadAsync<T>(Func<ShenasnameDbContext, DbSet<T>> set, int id, CancellationToken ct) where T : ServerWorkloadBase
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ManageDatacenter, ct);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entity = await set(db).FirstOrDefaultAsync(x => x.Id == id, ct);
        if (entity is null) return;
        set(db).Remove(entity);
        await db.SaveChangesAsync(ct);
    }

    public async Task<byte[]> ExportCatalogExcelAsync(CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.ViewDatacenter, ct);
        var hosts = await ListHostsAsync(ct);
        var vms = await ListVmsAsync(null, null, null, ct);
        var sites = await ListWebsitesAsync(ct);
        var svcs = await ListServicesAsync(ct);
        var locks = await ListLocksAsync(ct);
        var databases = await ListDatabasesAsync(ct);

        using var wb = new XLWorkbook();
        static void Header(IXLWorksheet ws, string[] titles)
        {
            ws.RightToLeft = true;
            for (var i = 0; i < titles.Length; i++)
            {
                var c = ws.Cell(1, i + 1);
                c.Value = titles[i];
                c.Style.Font.Bold = true;
                c.Style.Fill.BackgroundColor = XLColor.FromHtml("#7367F0");
                c.Style.Font.FontColor = XLColor.White;
            }
        }

        var wH = wb.Worksheets.Add("ESXi Hosts");
        Header(wH, ["نام هاست", "IP", "نسخه ESXi", "سازنده/مدل", "CPU (GHz)", "مصرف CPU", "RAM کل (GB)", "RAM مصرفی", "فضا کل (TB)", "فضا آزاد (TB)", "VM کل", "VM روشن", "آخرین همگام‌سازی"]);
        var r = 2;
        foreach (var h in hosts)
        {
            wH.Cell(r, 1).Value = h.HostName; wH.Cell(r, 2).Value = h.IpAddress; wH.Cell(r, 3).Value = h.EsxiVersion ?? "";
            wH.Cell(r, 4).Value = $"{h.Manufacturer} {h.Model}"; wH.Cell(r, 5).Value = h.CpuTotalGhz; wH.Cell(r, 6).Value = h.CpuUsedGhz;
            wH.Cell(r, 7).Value = h.MemoryTotalGb; wH.Cell(r, 8).Value = h.MemoryUsedGb; wH.Cell(r, 9).Value = h.StorageTotalTb;
            wH.Cell(r, 10).Value = h.StorageFreeTb; wH.Cell(r, 11).Value = h.VmCount; wH.Cell(r, 12).Value = h.RunningVmCount;
            wH.Cell(r, 13).Value = h.LastSyncAtUtc.HasValue ? PersianDateHelper.ToPersianDateTime(h.LastSyncAtUtc.Value) : "---";
            r++;
        }
        wH.Columns().AdjustToContents();

        var wV = wb.Worksheets.Add("Virtual Machines");
        Header(wV, ["نام VM", "هاست", "وضعیت قدرت", "سیستم‌عامل مهمان", "IP", "vCPU", "RAM (MB)", "فضا (GB)", "VMware Tools", "متصل به کلاینت"]);
        r = 2;
        foreach (var v in vms)
        {
            wV.Cell(r, 1).Value = v.VmName; wV.Cell(r, 2).Value = v.EsxiHost?.HostName ?? ""; wV.Cell(r, 3).Value = v.PowerState;
            wV.Cell(r, 4).Value = v.GuestOs ?? ""; wV.Cell(r, 5).Value = v.IpAddress ?? ""; wV.Cell(r, 6).Value = v.CpuCount;
            wV.Cell(r, 7).Value = v.MemoryMb; wV.Cell(r, 8).Value = v.StorageCommittedGb; wV.Cell(r, 9).Value = v.ToolsStatus ?? "";
            wV.Cell(r, 10).Value = v.LinkedComputerId.HasValue ? "بله" : "خیر";
            r++;
        }
        wV.Columns().AdjustToContents();

        var wS = wb.Worksheets.Add("Websites");
        Header(wS, ["عنوان سایت", "سرور", "کاربرد", "آدرس LAN", "آدرس WAN", "دسترسی WAN", "وضعیت"]);
        r = 2;
        foreach (var s in sites)
        {
            wS.Cell(r, 1).Value = s.SiteTitle; wS.Cell(r, 2).Value = s.ServerName; wS.Cell(r, 3).Value = s.Purpose ?? "";
            wS.Cell(r, 4).Value = s.BuiltLanUrl; wS.Cell(r, 5).Value = s.BuiltWanUrl; wS.Cell(r, 6).Value = s.HasWanAccess ? "بله" : "خیر";
            wS.Cell(r, 7).Value = s.Status; r++;
        }
        wS.Columns().AdjustToContents();

        var wSv = wb.Worksheets.Add("Services");
        Header(wSv, ["نام سرویس", "نوع", "سرور", "پورت", "کاربرد", "وضعیت"]);
        r = 2;
        foreach (var s in svcs)
        {
            wSv.Cell(r, 1).Value = s.ServiceName; wSv.Cell(r, 2).Value = s.ServiceType; wSv.Cell(r, 3).Value = s.ServerName;
            wSv.Cell(r, 4).Value = s.PortNumber ?? ""; wSv.Cell(r, 5).Value = s.Purpose ?? ""; wSv.Cell(r, 6).Value = s.Status; r++;
        }
        wSv.Columns().AdjustToContents();

        var wL = wb.Worksheets.Add("Hardware Locks");
        Header(wL, ["عنوان قفل", "نوع", "سرور", "سریال/کد", "محل پورت", "تاریخ انقضا", "توضیحات"]);
        r = 2;
        foreach (var l in locks)
        {
            wL.Cell(r, 1).Value = l.LockTitle; wL.Cell(r, 2).Value = l.LockType; wL.Cell(r, 3).Value = l.ServerName;
            wL.Cell(r, 4).Value = l.SerialOrCode ?? ""; wL.Cell(r, 5).Value = l.PhysicalPortLocation ?? "";
            wL.Cell(r, 6).Value = l.ExpirationDateUtc.HasValue ? PersianDateHelper.ToPersianDate(l.ExpirationDateUtc.Value) : "بدون انقضا";
            wL.Cell(r, 7).Value = l.Description ?? ""; r++;
        }
        wL.Columns().AdjustToContents();

        var wD = wb.Worksheets.Add("Databases");
        Header(wD, ["نام دیتابیس", "موتور", "سرور", "Instance/Port", "نرم‌افزار مرتبط", "سیاست بکاپ", "توضیحات"]);
        r = 2;
        foreach (var d in databases)
        {
            wD.Cell(r, 1).Value = d.DatabaseName; wD.Cell(r, 2).Value = d.DbEngine; wD.Cell(r, 3).Value = d.ServerName;
            wD.Cell(r, 4).Value = d.InstanceOrPort ?? ""; wD.Cell(r, 5).Value = d.RelatedApplication ?? "";
            wD.Cell(r, 6).Value = d.BackupPolicy ?? ""; wD.Cell(r, 7).Value = d.Description ?? ""; r++;
        }
        wD.Columns().AdjustToContents();

        using var ms = new MemoryStream();
        wb.SaveAs(ms);
        return ms.ToArray();
    }

    private static string SanitizeHost(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        return raw.Trim().Replace("http://", "", StringComparison.OrdinalIgnoreCase)
            .Replace("https://", "", StringComparison.OrdinalIgnoreCase).TrimEnd('/');
    }

    private static int? ValidPort(int? p) => p is > 0 and <= 65535 ? p : null;
    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
    private static string? CutOrNull(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : Cut(s.Trim(), max);
}
