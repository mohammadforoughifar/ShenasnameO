using System.Reflection;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Entities;

namespace Shenasname.Infrastructure.Persistence;

/// <summary>
/// Fixed audit interceptor:
/// 1) Resolves the real user via ICurrentUserContext (AuthenticationStateProvider in Blazor circuits) instead of HttpContext-only.
/// 2) Redacts secrets via [AuditIgnore] + secret-like property names.
/// 3) Captures Added entities AFTER save (SavedChangesAsync) so real database identity IDs are recorded
///    instead of EF temporary negative keys.
/// </summary>
public sealed class DatabaseAuditInterceptor(ICurrentUserContext currentUser) : SaveChangesInterceptor
{
    private static readonly HashSet<Type> ExcludedEntities =
    [
        typeof(EntityAuditLog), typeof(UserAccessLog), typeof(CredentialAuditLog), typeof(ComputerSecurityStatus),
        typeof(DevicePresenceLog), // high-frequency radar presence history has its own dedicated table
        typeof(SophosTelemetrySnapshot), typeof(SophosInterfaceSnapshot), typeof(DiskHealthSnapshot) // high-frequency telemetry
    ];

    private static readonly string[] SensitiveFragments = ["password", "secret", "token", "nonce", "authtag", "hash", "encrypted", "apikey", "community", "cipher"];

    private sealed record PendingAdded(EntityEntry Entry, string Table, string Json, string Username, string? Ip, DateTime TimestampUtc);

    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default)
    {
        if (eventData.Context is null) return result;

        var user = await currentUser.GetUserAsync(cancellationToken);
        var username = user.Identity?.IsAuthenticated == true
            ? (user.Identity.Name ?? "Unknown")
            : "BackgroundWorker";
        var ip = currentUser.IpAddress;
        var now = DateTime.UtcNow;

        var logs = new List<EntityAuditLog>();
        var pendingAdded = new List<PendingAdded>();

        foreach (var entry in eventData.Context.ChangeTracker.Entries())
        {
            if (entry.Entity is null || ExcludedEntities.Contains(entry.Entity.GetType())) continue;
            if (entry.State is not (EntityState.Added or EntityState.Modified or EntityState.Deleted)) continue;

            var table = entry.Metadata.GetTableName() ?? entry.Entity.GetType().Name;
            var keyName = entry.Metadata.FindPrimaryKey()?.Properties.FirstOrDefault()?.Name;

            if (entry.State == EntityState.Added)
            {
                var json = SerializeProps(entry.Properties, useOriginal: false, onlyModified: false);
                pendingAdded.Add(new PendingAdded(entry, table, json, username, ip, now));
            }
            else if (entry.State == EntityState.Deleted)
            {
                logs.Add(new EntityAuditLog
                {
                    TableName = table,
                    RecordId = ReadKey(entry, keyName),
                    Action = "Deleted",
                    Username = username,
                    IpAddress = ip,
                    OldValuesJson = SerializeProps(entry.Properties, useOriginal: true, onlyModified: false),
                    TimestampUtc = now
                });
            }
            else if (entry.State == EntityState.Modified)
            {
                var modified = entry.Properties.Where(p => p.IsModified && !Equals(p.OriginalValue, p.CurrentValue)).ToList();
                if (modified.Count == 0) continue;
                logs.Add(new EntityAuditLog
                {
                    TableName = table,
                    RecordId = ReadKey(entry, keyName),
                    Action = "Modified",
                    Username = username,
                    IpAddress = ip,
                    OldValuesJson = SerializeProps(modified, useOriginal: true, onlyModified: true),
                    NewValuesJson = SerializeProps(modified, useOriginal: false, onlyModified: true),
                    TimestampUtc = now
                });
            }
        }

        if (logs.Count > 0)
            await eventData.Context.Set<EntityAuditLog>().AddRangeAsync(logs, cancellationToken);

        if (pendingAdded.Count > 0)
            PendingStore.AddOrUpdate(eventData.Context, pendingAdded);

        return result;
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<DbContext, List<PendingAdded>> PendingStore = new();

    public override async ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default)
    {
        if (eventData.Context is not null && PendingStore.TryGetValue(eventData.Context, out var pending) && pending.Count > 0)
        {
            PendingStore.Remove(eventData.Context);
            var afterLogs = pending.Select(p => new EntityAuditLog
            {
                TableName = p.Table,
                RecordId = ReadKey(p.Entry, p.Entry.Metadata.FindPrimaryKey()?.Properties.FirstOrDefault()?.Name),
                Action = "Added",
                Username = p.Username,
                IpAddress = p.Ip,
                NewValuesJson = p.Json,
                TimestampUtc = p.TimestampUtc
            }).ToList();

            eventData.Context.Set<EntityAuditLog>().AddRange(afterLogs);
            await eventData.Context.SaveChangesAsync(cancellationToken);
        }
        return result;
    }

    private static string ReadKey(EntityEntry entry, string? keyName)
    {
        if (keyName is null) return "0";
        var val = entry.Property(keyName).CurrentValue;
        return val?.ToString() ?? "0";
    }

    private static string SerializeProps(IEnumerable<PropertyEntry> props, bool useOriginal, bool onlyModified)
    {
        var dict = new Dictionary<string, object?>();
        foreach (var p in props)
        {
            if (onlyModified && !p.IsModified) continue;
            if (IsSensitive(p)) { dict[p.Metadata.Name] = "***REDACTED***"; continue; }
            var v = useOriginal ? p.OriginalValue : p.CurrentValue;
            dict[p.Metadata.Name] = v is string s && s.Length > 300 ? s[..300] + "…" : v;
        }
        return JsonSerializer.Serialize(dict);
    }

    private static bool IsSensitive(PropertyEntry p)
    {
        if (p.Metadata.PropertyInfo?.GetCustomAttribute<AuditIgnoreAttribute>() is not null) return true;
        var name = p.Metadata.Name;
        return SensitiveFragments.Any(f => name.Contains(f, StringComparison.OrdinalIgnoreCase));
    }
}
