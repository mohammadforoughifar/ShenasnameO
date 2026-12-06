using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Security;
using Shenasname.Infrastructure;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Web.Components;

var builder = WebApplication.CreateBuilder(args);

var isDemo = string.Equals(builder.Configuration["App:Mode"], "Demo", StringComparison.OrdinalIgnoreCase);
var dataDir = Path.Combine(builder.Environment.ContentRootPath, "App_Data");
Directory.CreateDirectory(dataDir);
if (!OperatingSystem.IsWindows())
{
    try { File.SetUnixFileMode(dataDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); } catch { /* FS may not support chmod */ }
}
builder.Configuration["App:ContentRoot"] = builder.Environment.ContentRootPath;

var keyRingDir = new DirectoryInfo(Path.Combine(dataDir, "DataProtectionKeys"));
var dpBuilder = builder.Services.AddDataProtection()
    .SetApplicationName("Shenasname")
    .PersistKeysToFileSystem(keyRingDir);
var dpCertThumbprint = builder.Configuration["Security:DataProtectionCertThumbprint"];
if (!string.IsNullOrWhiteSpace(dpCertThumbprint))
    dpBuilder.ProtectKeysWithCertificate(dpCertThumbprint);
else if (!isDemo)
    throw new InvalidOperationException(
        "Security__DataProtectionCertThumbprint در حالت عملیاتی الزامی است تا کلیدهای DataProtection (کوکی ورود و Antiforgery) روی دیسک رمزنگاری شوند.");

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

// Emit Persian/Arabic + Latin text directly as UTF-8 rather than &#x...; entities (smaller SSR HTML, readable markup).
// HTML metacharacters (<, >, &, ", ', +) remain unconditionally encoded by HtmlEncoder — XSS protection is unchanged.
builder.Services.Configure<Microsoft.Extensions.WebEncoders.WebEncoderOptions>(o =>
    o.TextEncoderSettings = new System.Text.Encodings.Web.TextEncoderSettings(
        System.Text.Unicode.UnicodeRanges.BasicLatin,
        System.Text.Unicode.UnicodeRanges.Arabic,
        System.Text.Unicode.UnicodeRanges.GeneralPunctuation));

builder.Services.AddShenasnameInfrastructure(builder.Configuration);

// --- Rate Limiting (login brute-force & agent flood protection) ---
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (ctx, token) =>
    {
        if (ctx.HttpContext.Request.Path.StartsWithSegments("/api"))
        {
            ctx.HttpContext.Response.ContentType = "application/json; charset=utf-8";
            await ctx.HttpContext.Response.WriteAsync("{\"error\":\"Too many requests.\"}", token);
        }
        else
        {
            ctx.HttpContext.Response.ContentType = "text/plain; charset=utf-8";
            await ctx.HttpContext.Response.WriteAsync("تعداد تلاش‌های شما بیش از حد مجاز است. لطفاً یک دقیقه دیگر تلاش کنید.", token);
        }
    };
    options.AddPolicy("login", http => RateLimitPartition.GetFixedWindowLimiter(
        partitionKey: http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        factory: _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 6,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
    options.AddPolicy("agent", http => RateLimitPartition.GetFixedWindowLimiter(
        partitionKey: http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        factory: _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 120,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
});

builder.Services.AddAntiforgery(options =>
{
    options.Cookie.Name = "Shenasname.AntiForgery";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.HeaderName = "X-CSRF-TOKEN";
});

// --- Cookie Authentication + immediate session invalidation on access change ---
var sessionHours = Math.Clamp(builder.Configuration.GetValue("Security:SessionHours", 8), 1, 24);
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "Shenasname.Auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = builder.Configuration.GetValue("App:RequireHttps", false)
            ? CookieSecurePolicy.Always
            : CookieSecurePolicy.SameAsRequest;
        options.LoginPath = "/login";
        options.AccessDeniedPath = "/access-denied";
        options.ExpireTimeSpan = TimeSpan.FromHours(sessionHours);
        options.SlidingExpiration = true;
        options.Events.OnValidatePrincipal = async context =>
        {
            var userIdStr = context.Principal?.FindFirst(AppClaimTypes.UserId)?.Value;
            var cookieFp = context.Principal?.FindFirst(AccessFingerprint.ClaimType)?.Value;
            if (!int.TryParse(userIdStr, out var userId) || string.IsNullOrEmpty(cookieFp))
            {
                context.RejectPrincipal();
                return;
            }

            var cache = context.HttpContext.RequestServices.GetRequiredService<Microsoft.Extensions.Caching.Memory.IMemoryCache>();
            var cacheKey = $"access_fp:{userId}";
            if (!cache.TryGetValue(cacheKey, out string? currentFp))
            {
                var dbFactory = context.HttpContext.RequestServices.GetRequiredService<IDbContextFactory<ShenasnameDbContext>>();
                await using var db = await dbFactory.CreateDbContextAsync(context.HttpContext.RequestAborted);
                var state = await db.AppUsers.AsNoTracking()
                    .Where(u => u.Id == userId)
                    .Select(u => new { u.IsActive, u.IsSuperAdmin, Keys = u.Permissions.Select(p => p.PermissionKey).ToList() })
                    .FirstOrDefaultAsync(context.HttpContext.RequestAborted);
                currentFp = state is null ? "MISSING" : AccessFingerprint.Compute(state.IsSuperAdmin, state.IsActive, state.Keys);
                cache.Set(cacheKey, currentFp, TimeSpan.FromSeconds(15));
            }

            if (!string.Equals(currentFp, cookieFp, StringComparison.Ordinal))
            {
                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            }
        };
    });

// Every permission in AppPermissions.All becomes a named authorization policy from ONE catalog.
builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();

    foreach (var def in AppPermissions.All)
    {
        var key = def.Key;
        options.AddPolicy(key, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx =>
                ctx.User.IsInRole("SuperAdmin") ||
                ctx.User.HasClaim(AppClaimTypes.Permission, key)));
    }
});
builder.Services.AddCascadingAuthenticationState();

var app = builder.Build();

// --- Database initialization (SQLite EnsureCreated in Demo / EF Migrate in Production) ---
await using (var scope = app.Services.CreateAsyncScope())
{
    var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
    await DbInitializer.InitializeAsync(scope.ServiceProvider, app.Configuration, logger);
}

// --- Pipeline order: ForwardedHeaders -> Errors/HSTS/HTTPS -> Static -> RateLimit -> AuthN -> AuthZ -> Antiforgery ---
var behindProxy = app.Configuration.GetValue("App:BehindProxy", true);
if (behindProxy)
{
    var fwd = new ForwardedHeadersOptions
    {
        ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost
    };
    if (isDemo)
    {
        // Demo runs behind the live-preview proxy; in production restrict KnownProxies explicitly.
        fwd.KnownIPNetworks.Clear();
        fwd.KnownProxies.Clear();
    }
    else
    {
        foreach (var proxy in app.Configuration.GetSection("App:TrustedProxies").Get<string[]>() ?? [])
        {
            if (System.Net.IPAddress.TryParse(proxy, out var proxyIp))
                fwd.KnownProxies.Add(proxyIp);
        }
    }
    app.UseForwardedHeaders(fwd);
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    if (app.Configuration.GetValue("App:RequireHttps", false))
        app.UseHsts();
}

if (app.Configuration.GetValue("App:RequireHttps", false))
    app.UseHttpsRedirection();

// Security headers (no unsafe-eval; frame-ancestors configurable so sandboxed preview iframe works in Demo).
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    ctx.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    var frameAncestors = app.Configuration["Security:FrameAncestors"];
    var frameDirective = string.IsNullOrWhiteSpace(frameAncestors) ? "" : $"frame-ancestors {frameAncestors}; ";
    ctx.Response.Headers["Content-Security-Policy"] =
        $"default-src 'self'; {frameDirective}script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'";
    await next();
});

app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();

app.MapStaticAssets();

// --- Account endpoints (POST only + Antiforgery + Rate Limit + local returnUrl check) ---
app.MapPost("/account/login", async (
    HttpContext http,
    IAntiforgery antiforgery,
    IAccountService accountService,
    CancellationToken ct) =>
{
    try { await antiforgery.ValidateRequestAsync(http); }
    catch (AntiforgeryValidationException) { return Results.BadRequest(); }
    var form = await http.Request.ReadFormAsync(ct);
    var username = PersianDateHelper.NormalizePersianDigitsAndLetters(form["Username"].ToString());
    var password = form["Password"].ToString();
    var returnUrl = form["ReturnUrl"].ToString();

    if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password) || password.Length > 256)
        return Results.LocalRedirect("/login?error=" + Uri.EscapeDataString("نام کاربری و کلمه عبور الزامی است."));

    var ip = http.Connection.RemoteIpAddress?.ToString();
    var ua = http.Request.Headers.UserAgent.ToString();
    var (success, error) = await accountService.SignInAsync(username, password, ip, ua, async principal =>
    {
        await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
    }, ct);

    if (!success)
        return Results.LocalRedirect("/login?error=" + Uri.EscapeDataString(error ?? "ورود ناموفق بود."));

    var target = !string.IsNullOrWhiteSpace(returnUrl) && urlIsLocal(returnUrl, http) ? returnUrl : "/";
    return Results.LocalRedirect(target);

    static bool urlIsLocal(string url, HttpContext ctx) =>
        url.StartsWith('/') && !url.StartsWith("//") && !url.StartsWith("/\\") && !url.Contains('\\');
}).AllowAnonymous().RequireRateLimiting("login");

app.MapPost("/account/logout", async (HttpContext http, IAntiforgery antiforgery, IDbContextFactory<ShenasnameDbContext> dbFactory) =>
{
    try { await antiforgery.ValidateRequestAsync(http); }
    catch (AntiforgeryValidationException) { return Results.BadRequest(); }
    var username = http.User.FindFirst("shenasname:username")?.Value ?? http.User.Identity?.Name;
    if (!string.IsNullOrEmpty(username))
    {
        await using var db = await dbFactory.CreateDbContextAsync(http.RequestAborted);
        db.UserAccessLogs.Add(new Shenasname.Core.Entities.UserAccessLog
        {
            Username = username,
            FullName = http.User.Identity?.Name,
            ActionType = "Logout",
            IpAddress = http.Connection.RemoteIpAddress?.ToString(),
            TimestampUtc = DateTime.UtcNow
        });
        await db.SaveChangesAsync(http.RequestAborted);
    }
    await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.LocalRedirect("/login");
}).RequireAuthorization();

// --- Agent ingestion endpoint (HMAC-SHA256 signed body + timestamp window + DTO validation + generic errors) ---
app.MapPost("/api/agent/inventory", async (
    HttpContext http,
    IAgentSignatureValidator signatureValidator,
    IComputerService computerService,
    ILoggerFactory loggerFactory,
    CancellationToken ct) =>
{
    using var ms = new MemoryStream();
    if (http.Request.ContentLength is > 4_000_000)
        return Results.BadRequest(new { error = "Payload too large." });
    await http.Request.Body.CopyToAsync(ms, ct);
    var raw = ms.ToArray();

    var agentId = http.Request.Headers["X-Agent-Id"].ToString();
    var timestamp = http.Request.Headers["X-Agent-Timestamp"].ToString();
    var signature = http.Request.Headers["X-Agent-Signature"].ToString();

    if (!signatureValidator.IsValid(agentId, timestamp, signature, raw, out _))
        return Results.Json(new { error = "Unauthorized." }, statusCode: StatusCodes.Status401Unauthorized);

    AgentInventoryReportDto? dto;
    try
    {
        dto = JsonSerializer.Deserialize<AgentInventoryReportDto>(raw, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
    }
    catch (JsonException)
    {
        return Results.BadRequest(new { error = "Invalid report format." });
    }

    if (dto is null) return Results.BadRequest(new { error = "Empty report." });

    var validationResults = new List<ValidationResult>();
    if (!Validator.TryValidateObject(dto, new ValidationContext(dto), validationResults, validateAllProperties: true))
        return Results.BadRequest(new { error = "Report validation failed." });

    try
    {
        var (computerId, created) = await computerService.IngestAgentReportAsync(dto, ct);
        return Results.Ok(new { computerId, created });
    }
    catch (ArgumentException ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
    catch (Exception ex)
    {
        loggerFactory.CreateLogger("AgentIngestion").LogError(ex, "Agent ingestion failed for {AgentId}", agentId);
        return Results.Problem("خطای داخلی در پردازش گزارش.", statusCode: 500);
    }
}).AllowAnonymous().RequireRateLimiting("agent").DisableAntiforgery();

// --- Direct file downloads (proper cookie authz + no huge base64 strings over SignalR) ---
app.MapGet("/computers/export/excel", async (
    [AsParameters] ComputerFilterQuery query,
    IComputerService computerService,
    CancellationToken ct) =>
{
    var filter = new ComputerFilter
    {
        Search = query.Search,
        Department = query.Department,
        OnlineStatus = query.OnlineStatus,
        SecurityStatus = query.SecurityStatus
    };
    var bytes = await computerService.ExportToExcelAsync(filter, ct);
    var fileName = $"Shenasname-Computers-{DateTime.UtcNow:yyyyMMdd-HHmm}.xlsx";
    return Results.File(bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", fileName);
}).RequireAuthorization(AppPermissions.ViewComputers);

app.MapGet("/computers/{id:int}/rdp", async (
    int id,
    IComputerService computerService,
    CancellationToken ct) =>
{
    var pc = await computerService.GetDetailsAsync(id, ct);
    if (pc is null) return Results.NotFound();
    var host = !string.IsNullOrWhiteSpace(pc.IPv4Address) ? pc.IPv4Address : pc.MachineName;
    var bytes = computerService.BuildRdpFile(host, pc.CurrentUser);
    return Results.File(bytes, "application/x-rdp", $"{pc.MachineName}.rdp");
}).RequireAuthorization(AppPermissions.ViewComputers);

app.MapGet("/computers/{id:int}/label.svg", (
    int id,
    string? name,
    string? ip,
    string? department,
    int? widthMm,
    int? heightMm,
    int? fontSizePt,
    int? qrSize,
    IComputerService computerService) =>
{
    var w = Math.Clamp(widthMm ?? 50, 20, 100);
    var h = Math.Clamp(heightMm ?? 30, 15, 60);
    var font = Math.Clamp(fontSizePt ?? 9, 6, 18);
    var qrPx = Math.Clamp(qrSize ?? 5, 2, 12);
    var payload = $"SHENASNAME|{name}|{ip}|ID:{id}";
    var qr = computerService.BuildQrSvg(payload, qrPx);
    var pxW = w * 3.7795;
    var pxH = h * 3.7795;
    var qrBox = pxH * 0.84;
    // Extract inner <svg> content as nested svg with explicit dimensions.
    var innerStart = qr.IndexOf('>') + 1;
    var innerEnd = qr.LastIndexOf("</svg>", StringComparison.Ordinal);
    var qrInner = innerStart > 0 && innerEnd > innerStart ? qr[innerStart..innerEnd] : "";
    static string Enc(string? s) => System.Net.WebUtility.HtmlEncode(s ?? "-");
    var svg = $"""
        <svg xmlns="http://www.w3.org/2000/svg" width="{w}mm" height="{h}mm" viewBox="0 0 {pxW:0.##} {pxH:0.##}">
          <rect x="1" y="1" width="{pxW - 2:0.##}" height="{pxH - 2:0.##}" rx="6" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>
          <svg x="{pxW - qrBox - 6:0.##}" y="{(pxH - qrBox) / 2:0.##}" width="{qrBox:0.##}" height="{qrBox:0.##}" viewBox="0 0 {qrBox:0.##} {qrBox:0.##}">{qrInner}</svg>
          <text x="{pxW - qrBox - 12:0.##}" y="{pxH * 0.30:0.##}" text-anchor="end" font-family="Tahoma, Arial" font-size="{font * 1.25}" font-weight="bold" fill="#0f172a">{Enc(name)}</text>
          <text x="{pxW - qrBox - 12:0.##}" y="{pxH * 0.55:0.##}" text-anchor="end" font-family="Consolas, monospace" font-size="{font * 1.1}" fill="#475569">{Enc(ip)}</text>
          <text x="{pxW - qrBox - 12:0.##}" y="{pxH * 0.80:0.##}" text-anchor="end" font-family="Tahoma, Arial" font-size="{font}" fill="#7367f0">{Enc(department)} | عقاب افشان</text>
        </svg>
        """;
    return Results.Content(svg, "image/svg+xml; charset=utf-8");
}).RequireAuthorization(AppPermissions.ViewComputers);

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();

public sealed record ComputerFilterQuery(string? Search, string? Department, string? OnlineStatus, string? SecurityStatus);

public partial class Program { }
