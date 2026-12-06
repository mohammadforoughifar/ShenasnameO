using System.Net.Http.Json;
using System.Text.Encodings.Web;
using System.Text.Json;
using Ganss.Xss;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Infrastructure.Services;

/// <summary>
/// AI Copilot with strict XSS & permission defenses:
/// - Requires UseCopilot permission server-side.
/// - Every dynamic database/user value is HTML-encoded; only allow-listed formatting tags survive HtmlSanitizer.
/// - Never decrypts or exposes Vault secrets.
/// - Demo mode: deterministic, useful Persian intent engine over real SQLite data.
/// - Production mode: Ollama (OpenAI-compatible /v1/chat/completions) via IHttpClientFactory with allow-listed JSON tool calling;
///   falls back gracefully to local search if Ollama is offline.
/// </summary>
public sealed class CopilotService(
    IDbContextFactory<ShenasnameDbContext> dbFactory,
    ICurrentUserContext currentUser,
    IHttpClientFactory httpClientFactory,
    IConfiguration config,
    ILogger<CopilotService> logger) : ICopilotService
{
    private readonly HtmlSanitizer _sanitizer = BuildSanitizer();

    private static HtmlSanitizer BuildSanitizer()
    {
        var s = new HtmlSanitizer();
        s.AllowedTags.Clear();
        foreach (var tag in new[] { "b", "strong", "i", "em", "br", "p", "ul", "ol", "li", "code", "hr" })
            s.AllowedTags.Add(tag);
        s.AllowedAttributes.Clear();
        s.AllowedCssProperties.Clear();
        return s;
    }

    public async Task<CopilotAnswerDto> AskAsync(string question, CancellationToken ct = default)
    {
        await currentUser.EnsurePermissionAsync(AppPermissions.UseCopilot, ct);
        var q = PersianDateHelper.NormalizePersianDigitsAndLetters(question);
        if (string.IsNullOrWhiteSpace(q)) return Build("لطفاً سؤال خود را بنویسید.");
        if (q.Length > 1000) q = q[..1000];

        var user = await currentUser.GetUserAsync(ct);
        var displayName = user.Identity?.Name ?? "همکار";

        // Greetings
        var lower = q.ToLowerInvariant();
        if (lower is "سلام" or "درود" or "hi" or "hello" || lower.StartsWith("سلام "))
            return Build($"سلام <b>{Enc(displayName)}</b> عزیز! من دستیار امن ICT هستم. می‌توانید درباره تعداد کلاینت‌ها، سیستم‌های آفلاین، ضعیف‌ترین سیستم‌ها از نظر امنیت، هشدارهای جابه‌جایی قطعات یا جستجوی یک IP/نام سیستم بپرسید.");

        var isDemo = string.Equals(config["App:Mode"], "Demo", StringComparison.OrdinalIgnoreCase);
        if (!isDemo && !string.IsNullOrWhiteSpace(config["Copilot:ApiUrl"]))
        {
            var aiResult = await TryOllamaRouteAsync(q, ct);
            if (aiResult is not null) return aiResult;
        }

        return await LocalIntentEngineAsync(q, ct);
    }

    private async Task<CopilotAnswerDto> LocalIntentEngineAsync(string q, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var now = DateTime.UtcNow;
        var onlineCutoff = now.Subtract(ComputerService.OnlineWindow);

        bool wantsComputers = q.Contains("سیستم") || q.Contains("کلاینت") || q.Contains("کامپیوتر") || q.Contains("pc", StringComparison.OrdinalIgnoreCase);
        bool wantsCount = q.Contains("چند") || q.Contains("تعداد") || q.Contains("آمار");
        bool wantsOffline = q.Contains("آفلاین") || q.Contains("خاموش") || q.Contains("قطع");
        bool wantsOnline = q.Contains("آنلاین") || q.Contains("روشن");
        bool wantsSecurity = q.Contains("امنیت") || q.Contains("ضعیف") || q.Contains("خطر") || q.Contains("آنتی ویروس") || q.Contains("آنتی‌ویروس") || q.Contains("فایروال");
        bool wantsAlerts = q.Contains("جابه") || q.Contains("هشدار") || q.Contains("قطعه");
        bool wantsRam = q.Contains("رم") || q.Contains("ram", StringComparison.OrdinalIgnoreCase);
        bool wantsVault = q.Contains("خزانه") || q.Contains("کهنه") || q.Contains("رمز عبور");

        if (wantsVault)
        {
            await currentUser.EnsurePermissionAsync(AppPermissions.ViewVault, ct);
            var aged = await db.VaultCredentials.AsNoTracking().CountAsync(v => v.LastPasswordChangedAtUtc < now.AddDays(-90), ct);
            return Build($"در خزانه رمزها، <b>{aged}</b> رکورد دارای رمز عبور کهنه (بیش از ۹۰ روز بدون تغییر) هستند. به دلایل امنیتی، دستیار هوشمند هرگز متن رمزها را نمایش نمی‌دهد؛ برای مشاهده از صفحه <b>مدیریت رمزهای عبور</b> با احراز هویت مجدد اقدام کنید.");
        }

        if (wantsAlerts)
        {
            var pending = await db.HardwareAlerts.AsNoTracking().Where(a => a.Status == "Pending").OrderByDescending(a => a.DetectedAtUtc).Take(8).ToListAsync(ct);
            if (pending.Count == 0) return Build("در حال حاضر هیچ هشدار جابه‌جایی قطعه در انتظار بررسی وجود ندارد. ✅");
            var rows = pending.Select(a => new Dictionary<string, string>
            {
                ["سیستم"] = a.SourceMachineName ?? "-",
                ["قطعه"] = a.ComponentType,
                ["شرح"] = a.ComponentDisplayName,
                ["نوع"] = a.MovementType == "Moved" ? "جابه‌جایی" : "جداسازی",
                ["زمان"] = a.DetectedAtUtc.ToPersianShortDateTime()
            }).ToList();
            return Build($"<b>{pending.Count}</b> هشدار جابه‌جایی/جداسازی قطعه در انتظار بررسی است:", rows);
        }

        if (wantsSecurity || (wantsComputers && q.Contains("امتیاز")))
        {
            var atRisk = await db.Computers.AsNoTracking().Include(c => c.Security)
                .Where(c => c.Security == null || c.Security.Score < 80)
                .OrderBy(c => c.Security != null ? c.Security.Score : 0).Take(10).ToListAsync(ct);
            var avg = await db.Computers.AsNoTracking().Where(c => c.Security != null).AverageAsync(c => (double?)c.Security!.Score, ct) ?? 0;
            var rows = atRisk.Select(c => new Dictionary<string, string>
            {
                ["نام سیستم"] = c.MachineName,
                ["IP"] = c.IPv4Address ?? "-",
                ["امتیاز"] = $"{c.Security?.Score ?? 0}%",
                ["آنتی‌ویروس"] = c.Security?.AntivirusEnabled == true ? "فعال" : "غیرفعال",
                ["فایروال"] = c.Security?.FirewallEnabled == true ? "فعال" : "غیرفعال"
            }).ToList();
            return Build($"میانگین امتیاز امنیتی ناوگان <b>{avg:0}%</b> است. <b>{atRisk.Count}</b> سیستم با امتیاز زیر ۸۰ (پرخطرترین‌ها):", rows);
        }

        if (wantsOffline || wantsOnline)
        {
            var query = db.Computers.AsNoTracking().AsQueryable();
            query = wantsOffline ? query.Where(c => c.LastSeenAtUtc < onlineCutoff) : query.Where(c => c.LastSeenAtUtc >= onlineCutoff);
            var list = await query.OrderByDescending(c => c.LastSeenAtUtc).Take(10).ToListAsync(ct);
            var rows = list.Select(c => new Dictionary<string, string>
            {
                ["نام سیستم"] = c.MachineName,
                ["IP"] = c.IPv4Address ?? "-",
                ["کاربر"] = c.PersonnelFullName ?? c.CurrentUser ?? "-",
                ["واحد"] = c.DepartmentName ?? "-",
                ["آخرین اتصال"] = c.LastSeenAtUtc.ToRelativePersian()
            }).ToList();
            var label = wantsOffline ? "آفلاین" : "آنلاین";
            return Build(list.Count == 0 ? $"هیچ سیستم {label}ای یافت نشد." : $"<b>{list.Count}</b> سیستم {label}:", rows);
        }

        if (wantsCount || (wantsComputers && !wantsRam))
        {
            var total = await db.Computers.CountAsync(ct);
            var online = await db.Computers.CountAsync(c => c.LastSeenAtUtc >= onlineCutoff, ct);
            var deptGroups = await db.Computers.AsNoTracking()
                .GroupBy(c => c.DepartmentName ?? "نامشخص")
                .Select(g => new { Dept = g.Key, Count = g.Count() })
                .ToListAsync(ct);
            var byDept = deptGroups
                .Select(g => new Dictionary<string, string> { ["واحد سازمانی"] = g.Dept, ["تعداد سیستم"] = g.Count.ToString() })
                .ToList();
            return Build($"در مجموع <b>{total}</b> سیستم ثبت شده است: <b>{online}</b> آنلاین و <b>{total - online}</b> آفلاین (آستانه ۱۵ دقیقه اخیر). تفکیک واحدها:", byDept);
        }

        if (wantsRam)
        {
            var lowRam = await db.Computers.AsNoTracking().Where(c => c.TotalRamGB > 0 && c.TotalRamGB <= 8)
                .OrderBy(c => c.TotalRamGB).Take(10).ToListAsync(ct);
            var rows = lowRam.Select(c => new Dictionary<string, string>
            {
                ["نام سیستم"] = c.MachineName, ["RAM"] = $"{c.TotalRamGB} GB", ["CPU"] = c.CpuName ?? "-", ["واحد"] = c.DepartmentName ?? "-"
            }).ToList();
            return Build($"<b>{lowRam.Count}</b> سیستم دارای ۸ گیگابایت رم یا کمتر هستند (کاندیدای ارتقا):", rows);
        }

        // Specific target search (IP / machine name / user)
        var tokens = q.Split([' ', '،', ',', '?', '؟'], StringSplitOptions.RemoveEmptyEntries)
            .Where(t => t.Length >= 3 && !StopWords.Contains(t))
            .ToList();
        foreach (var token in tokens.Take(3))
        {
            var matches = await db.Computers.AsNoTracking().Include(c => c.Security)
                .Where(c => c.MachineName.Contains(token) || (c.IPv4Address != null && c.IPv4Address.Contains(token)) ||
                            (c.CurrentUser != null && c.CurrentUser.Contains(token)) || (c.PersonnelFullName != null && c.PersonnelFullName.Contains(token)))
                .Take(8).ToListAsync(ct);
            if (matches.Count > 0)
            {
                var rows = matches.Select(c => new Dictionary<string, string>
                {
                    ["نام سیستم"] = c.MachineName,
                    ["IP"] = c.IPv4Address ?? "-",
                    ["کاربر"] = c.PersonnelFullName ?? c.CurrentUser ?? "-",
                    ["CPU"] = c.CpuName ?? "-",
                    ["RAM"] = $"{c.TotalRamGB} GB",
                    ["امنیت"] = $"{c.Security?.Score ?? 0}%"
                }).ToList();
                return Build($"نتایج یافت‌شده برای «<b>{Enc(token)}</b>»:", rows);
            }
        }

        return Build("متوجه منظور دقیق شما نشدم. نمونه پرسش‌ها:<ul><li>چند سیستم آنلاین داریم؟</li><li>سیستم‌های آفلاین کدامند؟</li><li>کم‌امنیت‌ترین کلاینت‌ها را نشان بده</li><li>هشدارهای جابه‌جایی قطعات</li><li>سیستم‌هایی که رم ۸ گیگ دارند</li><li>جستجوی 170.10 یا PC-</li></ul>");
    }

    private static readonly HashSet<string> StopWords =
    [
        "درباره", "اطلاعات", "لیست", "سیستم", "سیستم‌های", "کلاینت", "کامپیوتر", "مشخصات", "پیدا", "جستجو", "برای", "چند", "تعداد", "های", "هایی", "است", "هست", "بده", "نشان", "چیست", "کدام"
    ];

    private async Task<CopilotAnswerDto?> TryOllamaRouteAsync(string question, CancellationToken ct)
    {
        try
        {
            var client = httpClientFactory.CreateClient("Ollama");
            var payload = new
            {
                model = config["Copilot:Model"] ?? "qwen2.5:7b",
                stream = false,
                temperature = 0.1,
                messages = new object[]
                {
                    new { role = "system", content = "You are an intent router for an IT asset system. Output ONLY JSON: {\"intent\":\"count|online|offline|security|alerts|ram|search\",\"target\":\"optional search term\"}." },
                    new { role = "user", content = question }
                }
            };
            using var resp = await client.PostAsJsonAsync(config["Copilot:ApiUrl"], payload, ct);
            if (!resp.IsSuccessStatusCode) return null;
            using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
            var content = doc.RootElement.GetProperty("choices")[0].GetProperty("message").GetProperty("content").GetString();
            if (string.IsNullOrWhiteSpace(content)) return null;
            var start = content.IndexOf('{');
            var end = content.LastIndexOf('}');
            if (start < 0 || end <= start) return null;
            using var intentDoc = JsonDocument.Parse(content[start..(end + 1)]);
            var intent = intentDoc.RootElement.TryGetProperty("intent", out var i) ? i.GetString() ?? "" : "";
            var target = intentDoc.RootElement.TryGetProperty("target", out var t) ? t.GetString() ?? "" : "";
            var mapped = intent switch
            {
                "count" => "تعداد سیستم‌ها",
                "online" => "سیستم‌های آنلاین",
                "offline" => "سیستم‌های آفلاین",
                "security" => "امنیت سیستم‌ها",
                "alerts" => "هشدار جابه‌جایی قطعات",
                "ram" => "رم ۸ گیگ سیستم‌ها",
                "search" when !string.IsNullOrWhiteSpace(target) => target,
                _ => question
            };
            return await LocalIntentEngineAsync(mapped, ct);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Ollama در دسترس نبود؛ استفاده از موتور جستجوی محلی.");
            return null;
        }
    }

    private CopilotAnswerDto Build(string trustedTemplateHtml, IReadOnlyList<Dictionary<string, string>>? rows = null)
    {
        var sanitized = _sanitizer.Sanitize(trustedTemplateHtml);
        var plain = System.Text.RegularExpressions.Regex.Replace(sanitized, "<[^>]+>", " ").Replace("  ", " ").Trim();
        return new CopilotAnswerDto(plain, sanitized, rows);
    }

    private static string Enc(string? value) => HtmlEncoder.Default.Encode(value ?? string.Empty);
}
