using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Shenasname.Tests;

public sealed class ShenasnameWebFactory : WebApplicationFactory<Program>
{
    public const string AgentKey = "integration-test-agent-hmac-key-32chars!";
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"shenasname-it-{Guid.NewGuid():N}.db");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.UseSetting("App:Mode", "Demo");
        builder.UseSetting("ConnectionStrings:SqliteConnection", $"Data Source={_dbPath}");
        builder.UseSetting("Agent:SharedKey", AgentKey);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            try { if (File.Exists(_dbPath + suffix)) File.Delete(_dbPath + suffix); } catch { }
        }
    }
}

public sealed class WebPipelineIntegrationTests(ShenasnameWebFactory factory) : IClassFixture<ShenasnameWebFactory>
{
    private HttpClient NewClient(bool followRedirects = false) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = followRedirects,
            HandleCookies = true
        });

    private static string ExtractToken(string html)
    {
        var m = Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
        Assert.True(m.Success, "Antiforgery hidden token must be rendered in the form.");
        return m.Groups[1].Value;
    }

    private static async Task<HttpClient> LoginAsync(ShenasnameWebFactory f, string username, string password)
    {
        var client = f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = true, HandleCookies = true });
        var loginPage = await client.GetStringAsync("/login");
        var token = ExtractToken(loginPage);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Username"] = username,
            ["Password"] = password,
            ["ReturnUrl"] = "/",
            ["__RequestVerificationToken"] = token
        });
        var resp = await client.PostAsync("/account/login", form);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return client;
    }

    [Fact]
    public async Task Startup_Succeeds_And_AnonymousRoot_RedirectsToLogin()
    {
        using var client = NewClient();
        var resp = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, resp.StatusCode);
        Assert.StartsWith("/login", resp.Headers.Location!.AbsolutePath);

        var excel = await client.GetAsync("/computers/export/excel");
        Assert.Equal(HttpStatusCode.Redirect, excel.StatusCode);
    }

    [Fact]
    public async Task Login_WithoutAntiforgery_Returns400_And_OpenRedirectReturnUrl_IsNeutralized()
    {
        using var client = NewClient();
        using var noToken = new FormUrlEncodedContent(new Dictionary<string, string> { ["Username"] = "admin", ["Password"] = "Admin@12345" });
        var csrfResp = await client.PostAsync("/account/login", noToken);
        Assert.Equal(HttpStatusCode.BadRequest, csrfResp.StatusCode);

        var loginPage = await client.GetStringAsync("/login");
        using var evilReturn = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Username"] = "admin", ["Password"] = "Admin@12345",
            ["ReturnUrl"] = "//evil.example.com/phish",
            ["__RequestVerificationToken"] = ExtractToken(loginPage)
        });
        var resp = await client.PostAsync("/account/login", evilReturn);
        Assert.Equal(HttpStatusCode.Redirect, resp.StatusCode);
        Assert.Equal("/", resp.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Admin_CanAccessPhase1Pages_And_DownloadExcelRdpAndLocalSvg()
    {
        using var admin = await LoginAsync(factory, "admin", "Admin@12345");

        var dash = await admin.GetStringAsync("/");
        Assert.Contains("داشبورد مدیریتی پایش هوشمند", dash);
        Assert.Contains("PC-FIN-019", dash); // score 55 -> listed in at-risk widget
        Assert.Contains("PC-ICT-01", await admin.GetStringAsync("/computer/1"));

        foreach (var path in new[] { "/computers", "/computer/1", "/infrastructure-vault", "/users", "/audit-logs", "/hardware-alerts" })
        {
            var page = await admin.GetAsync(path);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        }

        var rdp = await admin.GetAsync("/computers/1/rdp");
        Assert.Equal(HttpStatusCode.OK, rdp.StatusCode);
        Assert.Contains("full address:s:170.10.0.21:3389", await rdp.Content.ReadAsStringAsync());

        var svg = await admin.GetAsync("/computers/1/label.svg?name=PC-ICT-01&ip=170.10.0.21");
        Assert.Equal(HttpStatusCode.OK, svg.StatusCode);
        Assert.Contains("image/svg+xml", svg.Content.Headers.ContentType!.MediaType);

        var excel = await admin.GetAsync("/computers/export/excel");
        Assert.Equal(HttpStatusCode.OK, excel.StatusCode);
        var bytes = await excel.Content.ReadAsByteArrayAsync();
        Assert.True(bytes.Length > 2000 && bytes[0] == 'P' && bytes[1] == 'K');
    }

    [Fact]
    public async Task Viewer_IsBlockedFromUsersAndVault_And_SidebarHidesRestrictedLinks()
    {
        using var viewer = await LoginAsync(factory, "viewer", "Viewer@12345");
        var usersPage = await viewer.GetStringAsync("/users");
        Assert.Contains("دسترسی غیرمجاز", usersPage);
        Assert.DoesNotContain("تنظیم دسترسی‌ها:", usersPage);

        var computersPage = await viewer.GetStringAsync("/computers");
        Assert.Contains("شناسنامه کلاینت‌ها و سرورها", computersPage);
        Assert.DoesNotContain("href=\"/users\"", computersPage);
        Assert.DoesNotContain("href=\"/infrastructure-vault\"", computersPage);
    }

    [Fact]
    public async Task AgentEndpoint_ReturnsJson401_WhenUnsigned_And_IngestsWhenHmacValid()
    {
        using var client = NewClient();
        var payload = Encoding.UTF8.GetBytes("{\"machineName\":\"PC-IT-AGENT\",\"ipv4Address\":\"170.10.9.251\",\"totalRamGB\":16}");

        using (var unsigned = new ByteArrayContent(payload))
        {
            unsigned.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
            var r = await client.PostAsync("/api/agent/inventory", unsigned);
            Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
            Assert.Contains("application/json", r.Content.Headers.ContentType!.MediaType);
        }

        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var prefix = Encoding.UTF8.GetBytes($"agent-it\n{ts}\n");
        var sig = Convert.ToBase64String(HMACSHA256.HashData(Encoding.UTF8.GetBytes(ShenasnameWebFactory.AgentKey), prefix.Concat(payload).ToArray()));

        using var signed = new ByteArrayContent(payload);
        signed.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        signed.Headers.Add("X-Agent-Id", "agent-it");
        signed.Headers.Add("X-Agent-Timestamp", ts);
        signed.Headers.Add("X-Agent-Signature", sig);
        var okResp = await client.PostAsync("/api/agent/inventory", signed);
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        using var doc = JsonDocument.Parse(await okResp.Content.ReadAsStringAsync());
        Assert.True(doc.RootElement.GetProperty("computerId").GetInt32() > 0);
        Assert.True(doc.RootElement.GetProperty("created").GetBoolean());
    }
}
