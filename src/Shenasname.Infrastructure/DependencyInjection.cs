using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shenasname.Core.Abstractions;
using Shenasname.Core.DTOs;
using Shenasname.Infrastructure.Auth;
using Shenasname.Infrastructure.Integrations;
using Shenasname.Infrastructure.Persistence;
using Shenasname.Infrastructure.Security;
using Shenasname.Infrastructure.Services;

namespace Shenasname.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddShenasnameInfrastructure(this IServiceCollection services, IConfiguration config)
    {
        var isDemo = string.Equals(config["App:Mode"], "Demo", StringComparison.OrdinalIgnoreCase);

        services.AddHttpContextAccessor();
        services.AddMemoryCache();
        services.AddScoped<ICurrentUserContext, CurrentUserContext>();
        services.AddScoped<DatabaseAuditInterceptor>();
        services.AddSingleton<IPasswordHasher, PasswordHasher>();
        services.AddSingleton<IVaultCryptoService, VaultCryptoService>();
        services.AddSingleton<IAgentSignatureValidator, AgentSignatureValidator>();

        // Scoped factory lifetime ensures DbContextOptions (and DatabaseAuditInterceptor) resolve
        // ICurrentUserContext from the CURRENT request/circuit scope — never from the root provider.
        // Connection pooling is still handled natively by SqlClient / Microsoft.Data.Sqlite.
        services.AddDbContextFactory<ShenasnameDbContext>((sp, options) =>
        {
            options.AddInterceptors(sp.GetRequiredService<DatabaseAuditInterceptor>());
            if (isDemo)
            {
                var sqlitePath = config.GetConnectionString("SqliteConnection") ?? "Data Source=App_Data/shenasname-demo.db";
                var csb = new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder(sqlitePath);
                if (!string.IsNullOrWhiteSpace(csb.DataSource) && csb.DataSource != ":memory:" && !Path.IsPathRooted(csb.DataSource))
                {
                    var root = config["App:ContentRoot"] ?? AppContext.BaseDirectory;
                    var full = Path.GetFullPath(Path.Combine(root, csb.DataSource));
                    var parent = Path.GetDirectoryName(full);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    csb.DataSource = full;
                }
                options.UseSqlite(csb.ConnectionString);
            }
            else
            {
                var cs = config.GetConnectionString("DefaultConnection")
                         ?? throw new InvalidOperationException("ConnectionStrings__DefaultConnection در حالت عملیاتی الزامی است.");
                options.UseSqlServer(cs, sql =>
                {
                    sql.EnableRetryOnFailure(5, TimeSpan.FromSeconds(10), null);
                    sql.CommandTimeout(45);
                });
            }
        }, lifetime: ServiceLifetime.Scoped);

        if (isDemo)
        {
            services.AddScoped<IAuthService, LocalDemoAuthService>();
            services.AddSingleton<IRemoteExecutor, SimulatedRemoteExecutor>();
            services.AddScoped<INetworkProbeAdapter, SimulatedNetworkProbeAdapter>();
            services.AddSingleton<IEsxiProbeAdapter, SimulatedEsxiProbeAdapter>();
            services.AddSingleton<ISophosProbeAdapter, SimulatedSophosProbeAdapter>();
            services.AddSingleton<IDeepSecurityProbeAdapter, SimulatedDeepSecurityProbeAdapter>();
            services.AddSingleton<SimulatedPersonnelDirectoryAdapter>();
            services.AddScoped<IPersonnelDirectoryAdapter>(sp => new DelegatePersonnelAdapter(sp.GetRequiredService<SimulatedPersonnelDirectoryAdapter>().ResolveUserAsync));
        }
        else
        {
            services.AddScoped<IAuthService, ActiveDirectoryAuthService>();
            services.AddSingleton<IRemoteExecutor, WindowsPowerShellRemoteExecutor>();
            services.AddScoped<INetworkProbeAdapter, SnmpNetworkProbeAdapter>();
            services.AddSingleton<IEsxiProbeAdapter, EsxiVimSoapProbeAdapter>();
            services.AddSingleton<ISophosProbeAdapter, SophosSnmpV3ProbeAdapter>();
            services.AddSingleton<IDeepSecurityProbeAdapter, WindowsDeepSecurityProbeAdapter>();
            services.AddSingleton<BizagiPersonnelDirectoryAdapter>();
            services.AddScoped<IPersonnelDirectoryAdapter>(sp => new DelegatePersonnelAdapter(sp.GetRequiredService<BizagiPersonnelDirectoryAdapter>().ResolveUserAsync));
        }

        services.AddHttpClient("Ollama", client => client.Timeout = TimeSpan.FromSeconds(30));

        services.AddScoped<IAccountService, AccountService>();
        services.AddScoped<IVaultService, VaultService>();
        services.AddScoped<IComputerService, ComputerService>();
        services.AddScoped<IRemoteControlService, RemoteControlService>();
        services.AddScoped<IUserAdminService, UserAdminService>();
        services.AddScoped<IAuditLogService, AuditLogService>();
        services.AddScoped<IDashboardService, DashboardService>();
        services.AddScoped<ICopilotService, CopilotService>();

        // --- Phase 2: Network & Communications ---
        services.AddSingleton<SecretFieldProtector>();
        services.AddScoped<INetworkRadarService, NetworkRadarService>();
        services.AddScoped<IIpamService, IpamService>();
        services.AddScoped<ISwitchService, SwitchService>();
        services.AddScoped<IMikrotikService, MikrotikService>();
        services.AddScoped<INetworkTopologyService, NetworkTopologyService>();

        // --- Phase 2 Group 2: Datacenter, Sophos, Security Center/Policies & Hardware Health ---
        services.AddScoped<ISecurityEvaluationEngine, SecurityEvaluationEngine>();
        services.AddScoped<IDatacenterService, DatacenterService>();
        services.AddScoped<ISophosService, SophosService>();
        services.AddSingleton<ISophosSyslogIngestionService, SophosSyslogIngestionService>();
        services.AddScoped<ISecurityPolicyService, SecurityPolicyService>();
        services.AddScoped<ISecurityCenterService, SecurityCenterService>();
        services.AddScoped<IHardwareHealthService, HardwareHealthService>();
        services.AddHostedService<SophosSyslogUdpListenerWorker>();
        services.AddHostedService<SophosPollingWorker>();

        return services;
    }

    private sealed class DelegatePersonnelAdapter(
        Func<string?, CancellationToken, Task<(string? PersonnelCode, string? FullName, string? Department)>> handler)
        : IPersonnelDirectoryAdapter
    {
        public Task<(string? PersonnelCode, string? FullName, string? Department)> ResolveUserAsync(string? windowsUsername, CancellationToken ct = default) =>
            handler(windowsUsername, ct);
    }
}
