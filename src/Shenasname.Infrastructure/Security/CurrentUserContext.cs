using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Http;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Security;

namespace Shenasname.Infrastructure.Security;

public sealed class CurrentUserContext(
    IHttpContextAccessor httpContextAccessor,
    IServiceProvider serviceProvider) : ICurrentUserContext
{
    private ClaimsPrincipal? _cached;
    private string? _cachedIp;

    public string? IpAddress =>
        _cachedIp ??= httpContextAccessor.HttpContext?.Connection?.RemoteIpAddress?.ToString();

    public async Task<ClaimsPrincipal> GetUserAsync(CancellationToken ct = default)
    {
        _ = IpAddress; // capture client IP while initial HTTP context is available (SignalR callbacks have none)
        if (_cached is not null) return _cached;

        // Whenever an HttpContext exists (HTTP request, Minimal API, static prerender), it is the source of truth —
        // never call ServerAuthenticationStateProvider outside an interactive circuit.
        if (httpContextAccessor.HttpContext is { } http)
        {
            _cached = http.User;
            return _cached;
        }

        // In interactive Blazor Server SignalR callbacks there is no HttpContext;
        // resolve AuthenticationStateProvider from the circuit's scoped container.
        if (serviceProvider.GetService(typeof(AuthenticationStateProvider)) is AuthenticationStateProvider provider)
        {
            try
            {
                var state = await provider.GetAuthenticationStateAsync();
                _cached = state.User;
                return _cached;
            }
            catch (InvalidOperationException)
            {
                // Startup seeding or background worker scope without an active circuit.
            }
        }

        return _cached = new ClaimsPrincipal(new ClaimsIdentity());
    }

    public async Task<string> GetUsernameAsync(CancellationToken ct = default)
    {
        var user = await GetUserAsync(ct);
        return user.Identity?.IsAuthenticated == true ? (user.Identity.Name ?? "Unknown") : "BackgroundWorker";
    }

    public async Task<bool> IsAuthenticatedAsync(CancellationToken ct = default) =>
        (await GetUserAsync(ct)).Identity?.IsAuthenticated == true;

    public async Task<bool> IsSuperAdminAsync(CancellationToken ct = default) =>
        (await GetUserAsync(ct)).IsInRole("SuperAdmin");

    public async Task<bool> HasPermissionAsync(string permissionKey, CancellationToken ct = default)
    {
        var user = await GetUserAsync(ct);
        if (user.Identity?.IsAuthenticated != true) return false;
        return user.IsInRole("SuperAdmin") || user.HasClaim(AppClaimTypes.Permission, permissionKey);
    }

    public async Task EnsurePermissionAsync(string permissionKey, CancellationToken ct = default)
    {
        if (!await HasPermissionAsync(permissionKey, ct))
            throw new ForbiddenAccessException($"دسترسی غیرمجاز: مجوز «{AppPermissions.TitleOf(permissionKey)}» برای این عملیات لازم است.");
    }
}
