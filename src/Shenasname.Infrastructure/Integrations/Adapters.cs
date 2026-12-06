using System.Diagnostics;
using System.Text;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Shenasname.Infrastructure.Integrations;

public interface IRemoteExecutor
{
    Task<(bool Success, string Output)> ExecuteAsync(string validatedHostOrIp, string action, string? adminUser, string? adminPassword, CancellationToken ct);
}

/// <summary>
/// Production Windows remote executor (WinRM / WMI).
/// CRITICAL SECURITY FIX: The target host is NEVER interpolated into PowerShell source code.
/// Instead it is passed via a child-process environment variable (SHENASNAME_TARGET) read as $env:SHENASNAME_TARGET,
/// and the script itself is static and sent with -EncodedCommand. Injection is structurally impossible.
/// </summary>
public sealed class WindowsPowerShellRemoteExecutor(IConfiguration config, ILogger<WindowsPowerShellRemoteExecutor> logger) : IRemoteExecutor
{
    private const string StaticScript = """
        $ErrorActionPreference = 'Stop'
        $target = $env:SHENASNAME_TARGET
        $action = $env:SHENASNAME_ACTION
        if ([string]::IsNullOrWhiteSpace($env:SHENASNAME_ADMIN_USER)) {
            $cred = $null
        } else {
            $sec = ConvertTo-SecureString $env:SHENASNAME_ADMIN_PASS -AsPlainText -Force
            $cred = New-Object System.Management.Automation.PSCredential($env:SHENASNAME_ADMIN_USER, $sec)
        }
        $wmiParams = @{ ClassName = 'Win32_OperatingSystem'; ComputerName = $target; ErrorAction = 'Stop' }
        if ($cred) { $wmiParams['Credential'] = $cred }
        switch ($action) {
            'restart'  { $os = Get-WmiObject @wmiParams; $r = $os.Win32Shutdown(6); if ($r.ReturnValue -ne 0) { throw "WMI code $($r.ReturnValue)" }; 'Restart command sent.' }
            'shutdown' { $os = Get-WmiObject @wmiParams; $r = $os.Win32Shutdown(5); if ($r.ReturnValue -ne 0) { throw "WMI code $($r.ReturnValue)" }; 'Shutdown command sent.' }
            'logoff'   { $os = Get-WmiObject @wmiParams; $r = $os.Win32Shutdown(4); if ($r.ReturnValue -ne 0) { throw "WMI code $($r.ReturnValue)" }; 'Logoff command sent.' }
            'lock'     {
                $sb = { $lines = quser 2>$null; $done = $false; foreach ($l in $lines) { if ($l -match 'Active' -and $l -match '\s(\d+)\s+Active') { tsdiscon $matches[1]; $done = $true } }; if (-not $done) { throw 'No active console session.' } }
                $p = @{ ComputerName = $target; ScriptBlock = $sb; ErrorAction = 'Stop' }
                if ($cred) { $p['Credential'] = $cred }
                Invoke-Command @p | Out-Null
                'Lock command sent.'
            }
            default { throw "Unsupported action" }
        }
        """;

    public async Task<(bool Success, string Output)> ExecuteAsync(string validatedHostOrIp, string action, string? adminUser, string? adminPassword, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "اجرای واقعی دستورات WMI/WinRM فقط روی Windows Server میزبان سامانه امکان‌پذیر است.");

        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(StaticScript));
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(encoded);

        psi.Environment["SHENASNAME_TARGET"] = validatedHostOrIp;
        psi.Environment["SHENASNAME_ACTION"] = action;

        var cfgUser = adminUser ?? config["RemoteManagement:Username"];
        var cfgPass = adminPassword ?? config["RemoteManagement:Password"];
        if (!string.IsNullOrWhiteSpace(cfgUser) && !string.IsNullOrWhiteSpace(cfgPass))
        {
            var domain = config["RemoteManagement:Domain"] ?? config["ActiveDirectory:Domain"];
            if (!cfgUser.Contains('\\') && !cfgUser.Contains('@') && !string.IsNullOrWhiteSpace(domain))
                cfgUser = $"{domain}\\{cfgUser}";
            psi.Environment["SHENASNAME_ADMIN_USER"] = cfgUser;
            psi.Environment["SHENASNAME_ADMIN_PASS"] = cfgPass;
        }

        using var proc = new Process { StartInfo = psi };
        try
        {
            if (!proc.Start()) return (false, "اجرای PowerShell ممکن نشد.");
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
            var stderrTask = proc.StandardError.ReadToEndAsync(ct);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(12));
            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* best effort */ }
                return (false, "مهلت ۱۲ ثانیه‌ای ارتباط با کلاینت به پایان رسید.");
            }
            var stdout = (await stdoutTask).Trim();
            var stderr = (await stderrTask).Trim();
            return proc.ExitCode == 0
                ? (true, string.IsNullOrEmpty(stdout) ? "دستور با موفقیت ارسال شد." : stdout)
                : (false, string.IsNullOrEmpty(stderr) ? $"کد خروج {proc.ExitCode}" : stderr[..Math.Min(400, stderr.Length)]);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "خطا در اجرای دستور از راه دور روی {Host}", validatedHostOrIp);
            return (false, "خطا در اجرای سرویس کنترل از راه دور.");
        }
    }
}

public sealed class SimulatedRemoteExecutor : IRemoteExecutor
{
    public async Task<(bool Success, string Output)> ExecuteAsync(string validatedHostOrIp, string action, string? adminUser, string? adminPassword, CancellationToken ct)
    {
        await Task.Delay(550, ct); // realistic latency
        var fa = action switch
        {
            "restart" => "راه‌اندازی مجدد (Restart)",
            "shutdown" => "خاموش کردن (Shutdown)",
            "logoff" => "خروج کاربر (Logoff)",
            "lock" => "قفل صفحه (Lock)",
            _ => action
        };
        return (true, $"[شبیه‌ساز دمو] دستور «{fa}» با موفقیت برای {validatedHostOrIp} صادر شد. (در حالت عملیاتی از طریق WinRM/WMI اجرا می‌شود)");
    }
}

/// <summary>
/// Production read-only Bizagi ERP lookup (parameterized, 3s timeout, AsNoTracking equivalent).
/// Table/column names are configurable so it adapts to the organization's Bizagi schema.
/// </summary>
public sealed class BizagiPersonnelDirectoryAdapter(IConfiguration config, ILogger<BizagiPersonnelDirectoryAdapter> logger)
{
    private readonly IConfiguration _config = config;
    private readonly ILogger<BizagiPersonnelDirectoryAdapter> _logger = logger;

    public async Task<(string? PersonnelCode, string? FullName, string? Department)> ResolveUserAsync(string? windowsUsername, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(windowsUsername)) return (null, null, null);
        var clean = windowsUsername.Contains('\\') ? windowsUsername.Split('\\').Last().Trim() : windowsUsername.Trim();
        var connString = _config.GetConnectionString("BizagiConnection");
        if (string.IsNullOrWhiteSpace(connString)) return (null, null, null);

        var query = _config["Bizagi:UserLookupQuery"]
                    ?? "SELECT TOP (1) LTRIM(RTRIM(userName)) AS PersonnelCode, LTRIM(RTRIM(fullName)) AS FullName, NULL AS Department FROM WFUSER WITH (NOLOCK) WHERE userName = @u OR domainAccount = @u";

        try
        {
            var builder = new SqlConnectionStringBuilder(connString) { ConnectTimeout = 3 };
            await using var conn = new SqlConnection(builder.ConnectionString);
            await conn.OpenAsync(ct);
            await using var cmd = new SqlCommand(query, conn) { CommandTimeout = 3 };
            cmd.Parameters.AddWithValue("@u", clean);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            if (await reader.ReadAsync(ct))
            {
                return (
                    reader["PersonnelCode"]?.ToString()?.Trim(),
                    reader["FullName"]?.ToString()?.Trim(),
                    reader["Department"]?.ToString()?.Trim());
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "استعلام پرسنل از Bizagi برای {User} ناموفق بود (ادامه بدون توقف).", clean);
        }
        return (null, null, null);
    }
}

public sealed class SimulatedPersonnelDirectoryAdapter
{
    private static readonly Dictionary<string, (string Code, string Name, string Dept)> People = new(StringComparer.OrdinalIgnoreCase)
    {
        ["m.foroughi"] = ("822230", "محمد فروغی‌فر", "فناوری اطلاعات"),
        ["s.rezaei"] = ("421105", "سارا رضایی", "مالی و حسابداری"),
        ["a.moradi"] = ("421210", "علی مرادی", "مهندسی تولید"),
        ["h.karimi"] = ("421318", "حسین کریمی", "بازرگانی و فروش"),
        ["n.ahmadi"] = ("421402", "نگار احمدی", "کنترل کیفیت"),
        ["r.nouri"] = ("421519", "رضا نوری", "برنامه‌ریزی"),
        ["admin"] = ("822230", "مدیر ارشد سامانه", "فناوری اطلاعات")
    };

    public Task<(string? PersonnelCode, string? FullName, string? Department)> ResolveUserAsync(string? windowsUsername, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(windowsUsername)) return Task.FromResult<(string?, string?, string?)>((null, null, null));
        var clean = windowsUsername.Contains('\\') ? windowsUsername.Split('\\').Last().Trim() : windowsUsername.Trim();
        return Task.FromResult(People.TryGetValue(clean, out var p)
            ? ((string?, string?, string?))(p.Code, p.Name, p.Dept)
            : (clean, clean, "عمومی"));
    }
}
