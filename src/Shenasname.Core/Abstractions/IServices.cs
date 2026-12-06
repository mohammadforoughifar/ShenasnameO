using System.Security.Claims;
using Shenasname.Core.DTOs;
using Shenasname.Core.Entities;

namespace Shenasname.Core.Abstractions;

public sealed class ForbiddenAccessException(string message = "شما مجوز انجام این عملیات را ندارید.") : Exception(message);

public sealed record AuthResult(bool Success, string Username, string DisplayName, string? Department, string? Email, string Source, string? ErrorMessage = null)
{
    public static AuthResult Fail(string username, string error) => new(false, username, string.Empty, null, null, string.Empty, error);
    public static AuthResult Ok(string username, string displayName, string? dept, string? email, string source) => new(true, username, displayName, dept, email, source);
}

/// <summary>
/// Works both inside Blazor Server SignalR circuits (via AuthenticationStateProvider)
/// and in HTTP requests (via IHttpContextAccessor). Fixes the legacy "System" audit-log bug.
/// </summary>
public interface ICurrentUserContext
{
    Task<ClaimsPrincipal> GetUserAsync(CancellationToken ct = default);
    Task<string> GetUsernameAsync(CancellationToken ct = default);
    string? IpAddress { get; }
    Task<bool> IsAuthenticatedAsync(CancellationToken ct = default);
    Task<bool> IsSuperAdminAsync(CancellationToken ct = default);
    Task<bool> HasPermissionAsync(string permissionKey, CancellationToken ct = default);
    Task EnsurePermissionAsync(string permissionKey, CancellationToken ct = default);
}

public interface IAuthService
{
    string SourceName { get; }
    Task<AuthResult> ValidateAsync(string username, string password, CancellationToken ct = default);
}

public interface IAccountService
{
    Task<(bool Success, string? Error)> SignInAsync(
        string username,
        string password,
        string? ipAddress,
        string? userAgent,
        Func<ClaimsPrincipal, Task> signInCallback,
        CancellationToken ct = default);
}

public interface IPasswordHasher
{
    string Hash(string password);
    bool Verify(string password, string storedHash);
}

public interface IAgentSignatureValidator
{
    bool IsValid(string? agentId, string? timestampHeader, string? signatureBase64, ReadOnlySpan<byte> rawBody, out string? error);
}

public interface IVaultCryptoService
{
    (string CipherBase64, string NonceBase64, string TagBase64, int KeyVersion) Encrypt(string plaintext, string aad);
    string Decrypt(string cipherBase64, string nonceBase64, string tagBase64, int keyVersion, string aad);
    string BuildAad(int credentialId, string username);
}

public interface IVaultService
{
    Task<IReadOnlyList<VaultCredentialView>> ListAsync(string? search, string? category, CancellationToken ct = default);
    Task<bool> IsUnlockedAsync(CancellationToken ct = default);
    Task<int> RemainingUnlockSecondsAsync(CancellationToken ct = default);
    Task<(bool Success, string? Error)> UnlockWithReAuthAsync(string password, CancellationToken ct = default);
    Task LockAsync(CancellationToken ct = default);
    Task<(bool Success, string? Plaintext, string? Error)> RevealAsync(int credentialId, bool isCopy, CancellationToken ct = default);
    Task<int> SaveAsync(VaultSaveRequest request, CancellationToken ct = default);
    Task DeleteAsync(int credentialId, CancellationToken ct = default);
    Task<IReadOnlyList<CredentialAuditLog>> RecentAccessLogsAsync(int take = 15, CancellationToken ct = default);
}

public interface IComputerService
{
    Task<PagedResult<Computer>> SearchAsync(ComputerFilter filter, CancellationToken ct = default);
    Task<Computer?> GetDetailsAsync(int id, CancellationToken ct = default);
    Task<IReadOnlyList<string>> GetDepartmentsAsync(CancellationToken ct = default);
    Task AssignOwnerAsync(int computerId, string? personnelCode, string? fullName, string? department, CancellationToken ct = default);
    Task DeleteAsync(int computerId, CancellationToken ct = default);
    Task<(int ComputerId, bool Created)> IngestAgentReportAsync(AgentInventoryReportDto dto, CancellationToken ct = default);
    Task<IReadOnlyList<HardwareAlert>> GetHardwareAlertsAsync(int? computerId = null, CancellationToken ct = default);
    Task ReviewHardwareAlertAsync(int alertId, bool approve, string? notes, CancellationToken ct = default);
    Task<byte[]> ExportToExcelAsync(ComputerFilter filter, CancellationToken ct = default);
    byte[] BuildRdpFile(string hostOrIp, string? username);
    string BuildQrSvg(string payload, int pixelsPerModule = 6);
}

public interface IRemoteControlService
{
    Task<(bool Success, string Message)> ExecuteAsync(int computerId, string action, CancellationToken ct = default);
}

public interface IUserAdminService
{
    Task<IReadOnlyList<AppUser>> ListUsersAsync(CancellationToken ct = default);
    Task UpdateAccessAsync(int userId, bool isSuperAdmin, bool isActive, IReadOnlyCollection<string> permissionKeys, CancellationToken ct = default);
}

public interface IAuditLogService
{
    Task<PagedResult<EntityAuditLog>> SearchAsync(string? table, string? action, string? username, DateTime? fromUtc, int page, int pageSize, CancellationToken ct = default);
    Task<IReadOnlyList<UserAccessLog>> RecentAccessLogsAsync(int take = 20, CancellationToken ct = default);
    Task<int> PurgeOlderThanAsync(int retentionDays, CancellationToken ct = default);
}

public interface IDashboardService
{
    Task<DashboardMetricsDto> GetMetricsAsync(CancellationToken ct = default);
}

public interface ICopilotService
{
    Task<CopilotAnswerDto> AskAsync(string question, CancellationToken ct = default);
}

/// <summary>
/// Optional enrichment lookup against HR/ERP (Bizagi in production; simulated directory in Demo).
/// Never allowed to crash inventory ingestion if ERP is unreachable.
/// </summary>
public interface IPersonnelDirectoryAdapter
{
    Task<(string? PersonnelCode, string? FullName, string? Department)> ResolveUserAsync(string? windowsUsername, CancellationToken ct = default);
}
