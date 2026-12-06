using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.DTOs;
using SnmpTimeoutException = Lextm.SharpSnmpLib.Messaging.TimeoutException;

namespace Shenasname.Infrastructure.Integrations;

// ============================================================================
// 1. VMware ESXi / vCenter VIM25 SOAP Adapter
// ============================================================================

public sealed class EsxiVimSoapProbeAdapter(ILogger<EsxiVimSoapProbeAdapter> logger) : IEsxiProbeAdapter
{
    public string ModeName => "VMware VIM25 SOAP واقعی (TLS سخت‌گیرانه)";

    private const int MaxResponseBytes = 16 * 1024 * 1024;
    private static readonly XNamespace SoapEnv = "http://schemas.xmlsoap.org/soap/envelope/";
    private static readonly XNamespace Vim = "urn:vim25";
    private static readonly XNamespace Xsi = "http://www.w3.org/2001/XMLSchema-instance";

    public async Task<EsxiHostTelemetryDto> FetchTelemetryAsync(EsxiConnectionRequest conn, CancellationToken ct = default)
    {
        if (!NetworkValidators.IsValidHostOrIp(conn.IpAddress))
            return EsxiHostTelemetryDto.Fail("آدرس میزبان ESXi نامعتبر است.");

        var sdkUri = new UriBuilder("https", conn.IpAddress.Trim(), conn.Port is > 0 and <= 65535 ? conn.Port : 443, "/sdk").Uri;
        using var http = CreateClient(conn);
        string? sessionManager = null;

        try
        {
            var contentDoc = await SendSoapAsync(http, sdkUri,
                Call("RetrieveServiceContent", MoRef("ServiceInstance", "ServiceInstance")), ct);

            var content = FindReturnVal(contentDoc);
            if (content is null) return EsxiHostTelemetryDto.Fail("پاسخ RetrieveServiceContent معتبر نبود.");

            sessionManager = ChildMoRefValue(content, "sessionManager") ?? "SessionManager";
            var viewManager = ChildMoRefValue(content, "viewManager") ?? "ViewManager";
            var propCollector = ChildMoRefValue(content, "propertyCollector") ?? "propertyCollector";
            var rootFolder = ChildMoRefValue(content, "rootFolder") ?? "group-d1";

            var loginDoc = await SendSoapAsync(http, sdkUri,
                Call("Login",
                    MoRef("SessionManager", sessionManager),
                    new XElement(Vim + "userName", conn.Username.Trim()),
                    new XElement(Vim + "password", conn.Password)), ct);

            if (FindReturnVal(loginDoc) is null)
                return EsxiHostTelemetryDto.Fail("احراز هویت ESXi ناموفق بود.");

            var hostObjects = await QueryContainerAsync(http, sdkUri, viewManager, propCollector, rootFolder, "HostSystem",
                [
                    "name", "summary.config.product.fullName", "summary.hardware.vendor", "summary.hardware.model",
                    "summary.hardware.cpuModel", "summary.hardware.numCpuCores", "summary.hardware.numCpuThreads",
                    "summary.hardware.cpuMhz", "summary.hardware.memorySize", "summary.quickStats.overallCpuUsage",
                    "summary.quickStats.overallMemoryUsage", "summary.quickStats.uptime", "summary.runtime.connectionState",
                    "hardware.biosInfo.biosVersion", "hardware.systemInfo.otherIdentifyingInfo"
                ], ct);

            if (hostObjects.Count == 0)
                return EsxiHostTelemetryDto.Fail("هیچ HostSystem روی این آدرس یافت نشد (احتمالاً vCenter است — یک هاست مستقیم ثبت کنید).");
            var hp = hostObjects[0].Props;

            var dsObjects = await QueryContainerAsync(http, sdkUri, viewManager, propCollector, rootFolder, "Datastore",
                ["summary.name", "summary.capacity", "summary.freeSpace", "summary.type", "summary.accessible"], ct);
            var datastores = dsObjects.Select(d => new EsxiDatastoreDto(
                GetText(d.Props, "summary.name") ?? d.MoRef,
                GetText(d.Props, "summary.type") ?? "VMFS",
                !string.Equals(GetText(d.Props, "summary.accessible"), "false", StringComparison.OrdinalIgnoreCase),
                Math.Round(ParseDouble(GetText(d.Props, "summary.capacity")) / 1073741824.0, 2),
                Math.Round(ParseDouble(GetText(d.Props, "summary.freeSpace")) / 1073741824.0, 2))).ToList();

            var vmObjects = await QueryContainerAsync(http, sdkUri, viewManager, propCollector, rootFolder, "VirtualMachine",
                [
                    "name", "summary.runtime.powerState", "summary.config.guestFullName", "summary.config.numCpu",
                    "summary.config.memorySizeMB", "summary.config.annotation", "summary.guest.ipAddress",
                    "summary.guest.hostName", "summary.guest.toolsStatus", "summary.storage.committed",
                    "summary.storage.uncommitted", "guest.net"
                ], ct);

            var vms = vmObjects.Select(v =>
            {
                var ips = ExtractAllIpv4(v.Props);
                return new EsxiVmTelemetryDto(
                    v.MoRef,
                    Cut(GetText(v.Props, "name") ?? v.MoRef, 250),
                    NormalizePowerState(GetText(v.Props, "summary.runtime.powerState")),
                    CutOrNull(GetText(v.Props, "summary.config.guestFullName"), 250),
                    ips.FirstOrDefault(),
                    CutOrNull(GetText(v.Props, "summary.guest.hostName"), 200),
                    (int)ParseDouble(GetText(v.Props, "summary.config.numCpu")),
                    (int)ParseDouble(GetText(v.Props, "summary.config.memorySizeMB")),
                    Math.Round(ParseDouble(GetText(v.Props, "summary.storage.committed")) / 1073741824.0, 2),
                    Math.Round(ParseDouble(GetText(v.Props, "summary.storage.uncommitted")) / 1073741824.0, 2),
                    CutOrNull(GetText(v.Props, "summary.guest.toolsStatus"), 100),
                    CutOrNull(GetText(v.Props, "summary.config.annotation"), 4000),
                    ips.Count > 0 ? Cut(string.Join(", ", ips), 500) : null);
            }).ToList();

            var cores = (int)ParseDouble(GetText(hp, "summary.hardware.numCpuCores"));
            var threads = (int)ParseDouble(GetText(hp, "summary.hardware.numCpuThreads"));
            var cpuMhz = ParseDouble(GetText(hp, "summary.hardware.cpuMhz"));
            var cpuUsedMhz = ParseDouble(GetText(hp, "summary.quickStats.overallCpuUsage"));
            var memBytes = ParseDouble(GetText(hp, "summary.hardware.memorySize"));
            var memUsedMb = ParseDouble(GetText(hp, "summary.quickStats.overallMemoryUsage"));

            return new EsxiHostTelemetryDto(
                true, null,
                Cut(GetText(hp, "name") ?? conn.IpAddress, 200),
                CutOrNull(GetText(hp, "summary.config.product.fullName"), 250),
                CutOrNull(GetText(hp, "summary.hardware.vendor"), 150),
                CutOrNull(GetText(hp, "summary.hardware.model"), 200),
                CutOrNull(ExtractSerialNumber(hp), 150),
                CutOrNull(GetText(hp, "hardware.biosInfo.biosVersion"), 100),
                CutOrNull(GetText(hp, "summary.hardware.cpuModel"), 250),
                threads, cores,
                Math.Round(cores * cpuMhz / 1000.0, 2),
                Math.Round(cpuUsedMhz / 1000.0, 2),
                Math.Round(memBytes / 1073741824.0, 2),
                Math.Round(memUsedMb / 1024.0, 2),
                Math.Round(ParseDouble(GetText(hp, "summary.quickStats.uptime")) / 86400.0, 1),
                Cut(GetText(hp, "summary.runtime.connectionState") ?? "connected", 50),
                datastores, vms);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return EsxiHostTelemetryDto.Fail("مهلت ۲۵ ثانیه‌ای ارتباط با ESXi به پایان رسید.");
        }
        catch (Exception ex) when (ex is HttpRequestException or AuthenticationException or XmlException or InvalidOperationException or FormatException)
        {
            // Never log conn.Password or full SOAP envelopes.
            logger.LogWarning("ارتباط VIM با ESXi {Host}:{Port} ناموفق بود: {Type}", conn.IpAddress, conn.Port, ex.GetType().Name);
            return EsxiHostTelemetryDto.Fail(FriendlySoapError(ex));
        }
        finally
        {
            if (sessionManager is not null)
            {
                try
                {
                    using var logoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    await SendSoapAsync(http, sdkUri, Call("Logout", MoRef("SessionManager", sessionManager)), logoutCts.Token);
                }
                catch { /* best-effort session cleanup */ }
            }
        }
    }

    public async Task<(bool Success, string Message)> ExecuteVmPowerActionAsync(
        EsxiConnectionRequest conn, string moRefId, VmPowerAction action, CancellationToken ct = default)
    {
        if (!NetworkValidators.IsValidHostOrIp(conn.IpAddress))
            return (false, "آدرس میزبان نامعتبر است.");
        if (string.IsNullOrWhiteSpace(moRefId) || moRefId.Length > 100 || !moRefId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            return (false, "شناسه MoRef ماشین مجازی نامعتبر است.");

        var method = action switch
        {
            VmPowerAction.PowerOn => "PowerOnVM_Task",
            VmPowerAction.ShutdownGuest => "ShutdownGuest",
            VmPowerAction.PowerOff => "PowerOffVM_Task",
            VmPowerAction.RebootGuest => "RebootGuest",
            VmPowerAction.Reset => "ResetVM_Task",
            VmPowerAction.Suspend => "SuspendVM_Task",
            _ => throw new ArgumentOutOfRangeException(nameof(action))
        };

        var sdkUri = new UriBuilder("https", conn.IpAddress.Trim(), conn.Port is > 0 and <= 65535 ? conn.Port : 443, "/sdk").Uri;
        using var http = CreateClient(conn);
        string? sessionManager = null;
        try
        {
            var contentDoc = await SendSoapAsync(http, sdkUri,
                Call("RetrieveServiceContent", MoRef("ServiceInstance", "ServiceInstance")), ct);
            sessionManager = ChildMoRefValue(FindReturnVal(contentDoc), "sessionManager") ?? "SessionManager";

            await SendSoapAsync(http, sdkUri,
                Call("Login",
                    MoRef("SessionManager", sessionManager),
                    new XElement(Vim + "userName", conn.Username.Trim()),
                    new XElement(Vim + "password", conn.Password)), ct);

            await SendSoapAsync(http, sdkUri, Call(method, MoRef("VirtualMachine", moRefId)), ct);
            return (true, $"دستور {action} با موفقیت به ماشین {moRefId} ارسال شد.");
        }
        catch (Exception ex) when (ex is HttpRequestException or AuthenticationException or XmlException or InvalidOperationException or OperationCanceledException)
        {
            logger.LogWarning("عملیات {Action} روی {MoRef} ناموفق بود: {Type}", action, moRefId, ex.GetType().Name);
            return (false, FriendlySoapError(ex));
        }
        finally
        {
            if (sessionManager is not null)
            {
                try
                {
                    using var logoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    await SendSoapAsync(http, sdkUri, Call("Logout", MoRef("SessionManager", sessionManager)), logoutCts.Token);
                }
                catch { }
            }
        }
    }

    private static HttpClient CreateClient(EsxiConnectionRequest conn)
    {
        var pin = NormalizeHexThumbprint(conn.ExpectedCertThumbprintSha256);
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
                    ValidateCertificate(cert as X509Certificate2 ?? (cert is null ? null : new X509Certificate2(cert)), chain, errors, conn.AllowSelfSignedCert, pin)
            }
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(25) };
    }

    internal static bool ValidateCertificate(
        X509Certificate2? cert, X509Chain? chain, SslPolicyErrors errors, bool allowSelfSigned, string? sha256PinHex)
    {
        if (cert is null) return false;
        var notTimeValid = chain?.ChainStatus.Any(s => s.Status.HasFlag(X509ChainStatusFlags.NotTimeValid) || s.Status.HasFlag(X509ChainStatusFlags.NotTimeNested)) == true
                           || DateTime.UtcNow < cert.NotBefore.ToUniversalTime() || DateTime.UtcNow > cert.NotAfter.ToUniversalTime();
        if (notTimeValid) return false; // Expired/not-yet-valid certificates are ALWAYS rejected, even when pinned or opted-in.

        if (sha256PinHex is not null)
        {
            // Normalize here as well (idempotent) so direct callers cannot bypass pinning with colon/lowercase formatting;
            // a non-empty malformed pin must fail closed, never degrade to unpinned validation.
            var normalizedPin = NormalizeHexThumbprint(sha256PinHex);
            if (normalizedPin is null) return false;
            var actual = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256));
            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(actual), Encoding.ASCII.GetBytes(normalizedPin)))
                return false;
            // Pinned cert: still reject name mismatch and revocation errors.
            if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)) return false;
            var fatalChain = chain?.ChainStatus.Any(s =>
                s.Status is not X509ChainStatusFlags.NoError and not X509ChainStatusFlags.UntrustedRoot
                    and not X509ChainStatusFlags.PartialChain and not X509ChainStatusFlags.RevocationStatusUnknown
                    and not X509ChainStatusFlags.OfflineRevocation) == true;
            return !fatalChain;
        }

        if (errors == SslPolicyErrors.None) return true;
        if (!allowSelfSigned) return false;

        // Explicit self-signed lab opt-in: ONLY untrusted root / partial chain is tolerated.
        // Name mismatch or any other policy/chain failure is still rejected (blocks MITM with wrong-CN certs).
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch) ||
            !errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors) || chain is null)
            return false;

        return chain.ChainStatus.All(s =>
            s.Status is X509ChainStatusFlags.NoError or X509ChainStatusFlags.UntrustedRoot
                or X509ChainStatusFlags.PartialChain or X509ChainStatusFlags.RevocationStatusUnknown
                or X509ChainStatusFlags.OfflineRevocation);
    }

    private static async Task<List<(string MoRef, Dictionary<string, XElement> Props)>> QueryContainerAsync(
        HttpClient http, Uri sdkUri, string viewManager, string propCollector, string rootFolder,
        string entityType, string[] paths, CancellationToken ct)
    {
        var createDoc = await SendSoapAsync(http, sdkUri,
            Call("CreateContainerView",
                MoRef("ViewManager", viewManager),
                MoRef("Folder", rootFolder, "container"),
                new XElement(Vim + "type", entityType),
                new XElement(Vim + "recursive", "true")), ct);

        var viewId = FindReturnVal(createDoc)?.Value;
        if (string.IsNullOrWhiteSpace(viewId))
            throw new InvalidOperationException($"ساخت ContainerView برای {entityType} ناموفق بود.");

        try
        {
            var specSet = new XElement(Vim + "specSet",
                new XElement(Vim + "propSet",
                    new XElement(Vim + "type", entityType),
                    new XElement(Vim + "all", "false"),
                    paths.Select(p => new XElement(Vim + "pathSet", p))),
                new XElement(Vim + "objectSet",
                    MoRef("ContainerView", viewId, "obj"),
                    new XElement(Vim + "skip", "true"),
                    new XElement(Vim + "selectSet", new XAttribute(Xsi + "type", "vim25:TraversalSpec"),
                        new XElement(Vim + "name", "traverseEntities"),
                        new XElement(Vim + "type", "ContainerView"),
                        new XElement(Vim + "path", "view"),
                        new XElement(Vim + "skip", "false"))));

            var results = new List<(string, Dictionary<string, XElement>)>();
            var doc = await SendSoapAsync(http, sdkUri,
                Call("RetrievePropertiesEx",
                    MoRef("PropertyCollector", propCollector),
                    specSet,
                    new XElement(Vim + "options", new XElement(Vim + "maxObjects", "500"))), ct);

            for (var page = 0; page < 40; page++)
            {
                var ret = FindReturnVal(doc);
                if (ret is null) break;

                foreach (var obj in ret.Elements().Where(e => e.Name.LocalName == "objects"))
                {
                    var moRef = obj.Elements().FirstOrDefault(e => e.Name.LocalName == "obj")?.Value ?? "";
                    var props = new Dictionary<string, XElement>(StringComparer.Ordinal);
                    foreach (var ps in obj.Elements().Where(e => e.Name.LocalName == "propSet"))
                    {
                        var name = ps.Elements().FirstOrDefault(e => e.Name.LocalName == "name")?.Value;
                        var val = ps.Elements().FirstOrDefault(e => e.Name.LocalName == "val");
                        if (!string.IsNullOrEmpty(name) && val is not null) props[name] = val;
                    }
                    if (moRef.Length > 0) results.Add((moRef, props));
                }

                var token = ret.Elements().FirstOrDefault(e => e.Name.LocalName == "token")?.Value;
                if (string.IsNullOrWhiteSpace(token)) break;

                doc = await SendSoapAsync(http, sdkUri,
                    Call("ContinueRetrievePropertiesEx",
                        MoRef("PropertyCollector", propCollector),
                        new XElement(Vim + "token", token)), ct);
            }
            return results;
        }
        finally
        {
            try
            {
                using var cleanupCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await SendSoapAsync(http, sdkUri, Call("DestroyView", MoRef("ContainerView", viewId)), cleanupCts.Token);
            }
            catch { }
        }
    }

    private static XElement Call(string method, params object[] children) =>
        new(Vim + method, children);

    private static XElement MoRef(string type, string value, string elementName = "_this") =>
        new(Vim + elementName, new XAttribute("type", type), value);

    private static async Task<XDocument> SendSoapAsync(HttpClient http, Uri sdkUri, XElement bodyCall, CancellationToken ct)
    {
        var envelope = new XElement(SoapEnv + "Envelope",
            new XAttribute(XNamespace.Xmlns + "soapenv", SoapEnv.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "vim25", Vim.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "xsi", Xsi.NamespaceName),
            new XElement(SoapEnv + "Body", bodyCall));

        var payload = new XDocument(new XDeclaration("1.0", "UTF-8", null), envelope).ToString(SaveOptions.DisableFormatting);
        using var req = new HttpRequestMessage(HttpMethod.Post, sdkUri)
        {
            Content = new StringContent(payload, Encoding.UTF8, "text/xml")
        };
        req.Headers.TryAddWithoutValidation("SOAPAction", "\"urn:vim25/6.0\"");

        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        var length = resp.Content.Headers.ContentLength;
        if (length > MaxResponseBytes) throw new InvalidOperationException("حجم پاسخ SOAP بیش از حد مجاز (۱۶ مگابایت) است.");

        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        using var limited = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct)) > 0)
        {
            if (limited.Length + read > MaxResponseBytes)
                throw new InvalidOperationException("حجم پاسخ SOAP بیش از حد مجاز است.");
            limited.Write(buffer, 0, read);
        }

        limited.Position = 0;
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, // XXE / Billion Laughs protection
            XmlResolver = null,
            MaxCharactersInDocument = MaxResponseBytes,
            Async = true
        };
        using var reader = XmlReader.Create(limited, settings);
        var doc = await XDocument.LoadAsync(reader, LoadOptions.None, ct);

        var faultString = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "faultstring")?.Value;
        if (!string.IsNullOrWhiteSpace(faultString))
            throw new InvalidOperationException($"خطای VIM: {Cut(faultString, 250)}");
        if (!resp.IsSuccessStatusCode)
            throw new HttpRequestException($"HTTP {(int)resp.StatusCode}");

        return doc;
    }

    private static XElement? FindReturnVal(XDocument doc) =>
        doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "returnval");

    private static string? ChildMoRefValue(XElement? parent, string localName) =>
        parent?.Elements().FirstOrDefault(e => e.Name.LocalName == localName)?.Value?.Trim();

    private static string? GetText(Dictionary<string, XElement> props, string key) =>
        props.TryGetValue(key, out var el) ? el.Value?.Trim() : null;

    private static double ParseDouble(string? raw) =>
        double.TryParse(raw, NumberStyles.Any, CultureInfo.InvariantCulture, out var d) && double.IsFinite(d) ? d : 0;

    private static string NormalizePowerState(string? raw) => raw?.Trim() switch
    {
        "poweredOn" => "poweredOn",
        "suspended" => "suspended",
        _ => "poweredOff"
    };

    private static string? ExtractSerialNumber(Dictionary<string, XElement> props)
    {
        if (!props.TryGetValue("hardware.systemInfo.otherIdentifyingInfo", out var el)) return null;
        foreach (var info in el.Descendants().Where(x => x.Name.LocalName == "HostSystemIdentificationInfo"))
        {
            var key = info.Descendants().FirstOrDefault(x => x.Name.LocalName == "key")?.Value;
            var val = info.Elements().FirstOrDefault(x => x.Name.LocalName == "identifierValue")?.Value?.Trim();
            if (!string.IsNullOrWhiteSpace(val) &&
                (string.Equals(key, "ServiceTag", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(key, "SerialNumberTag", StringComparison.OrdinalIgnoreCase)))
                return val;
        }
        return null;
    }

    private static List<string> ExtractAllIpv4(Dictionary<string, XElement> props)
    {
        var ips = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void TryAdd(string? raw)
        {
            if (!string.IsNullOrWhiteSpace(raw) && IpNetworkMath.IsValidIpv4(raw.Trim()) &&
                !raw.StartsWith("127.") && !raw.StartsWith("169.254.") && seen.Add(raw.Trim()))
                ips.Add(raw.Trim());
        }

        TryAdd(GetText(props, "summary.guest.ipAddress"));
        if (props.TryGetValue("guest.net", out var net))
        {
            foreach (var nic in net.Descendants().Where(x => x.Name.LocalName == "GuestNicInfo"))
            {
                foreach (var ip in nic.Elements().Where(x => x.Name.LocalName == "ipAddress" && !x.HasElements))
                    TryAdd(ip.Value);
                foreach (var ip in nic.Descendants().Where(x => x.Name.LocalName == "ipAddress" && !x.HasElements))
                    TryAdd(ip.Value);
            }
        }
        return ips.Take(12).ToList();
    }

    internal static string? NormalizeHexThumbprint(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var hex = new string(raw.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        return hex.Length == 64 ? hex : null;
    }

    private static string FriendlySoapError(Exception ex) => ex switch
    {
        AuthenticationException => "اعتبارسنجی گواهی TLS میزبان ESXi رد شد (گواهی نامعتبر/منقضی/نام میزبان متفاوت). در صورت استفاده از گواهی آزمایشگاهی، Thumbprint SHA-256 را پین کنید.",
        HttpRequestException h when h.InnerException is AuthenticationException => "گواهی TLS میزبان ESXi معتبر نیست. Thumbprint SHA-256 گواهی را ثبت کنید.",
        OperationCanceledException => "مهلت ارتباط با ESXi به پایان رسید.",
        _ => Cut(ex.Message, 350)
    };

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
    private static string? CutOrNull(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : Cut(s.Trim(), max);
}

public sealed class SimulatedEsxiProbeAdapter : IEsxiProbeAdapter
{
    public string ModeName => "شبیه‌ساز دمو VMware VIM25";

    public async Task<EsxiHostTelemetryDto> FetchTelemetryAsync(EsxiConnectionRequest conn, CancellationToken ct = default)
    {
        await Task.Delay(350, ct);
        if (string.IsNullOrWhiteSpace(conn.Password))
            return EsxiHostTelemetryDto.Fail("رمز عبور هاست ثبت نشده است.");

        var seed = Math.Abs(conn.IpAddress.GetHashCode(StringComparison.Ordinal)) % 1000;
        var minuteWave = Math.Sin(DateTime.UtcNow.Minute / 6.0) * 4;
        var totalGhz = 57.6;
        var totalMem = 256.0;
        var usedMem = Math.Clamp(168.4 + minuteWave + seed % 15, 0, totalMem);

        var datastores = new List<EsxiDatastoreDto>
        {
            new("DS-SAN-SSD-01", "VMFS6", true, 4096, 1380 + seed % 120),
            new("DS-SAN-SAS-02", "VMFS6", true, 8192, 3920 + seed % 200),
            new("local-nvme-cache", "VMFS6", true, 894.25, 640.10)
        };

        var vms = new List<EsxiVmTelemetryDto>
        {
            new("vm-101", "SRV-AD-DC01", "poweredOn", "Microsoft Windows Server 2022 (64-bit)", "170.10.1.10", "srv-ad-dc01.corp.local", 4, 8192, 120, 0, "toolsOk", "Active Directory اصلی و DNS", "170.10.1.10"),
            new("vm-102", "SRV-SQL-ERP", "poweredOn", "Microsoft Windows Server 2022 (64-bit)", "170.10.1.20", "srv-sql-erp", 12, 49152, 680, 80, "toolsOk", "دیتابیس SQL Server بیزاجی و ERP", "170.10.1.20"),
            new("vm-103", "SRV-APP-BIZAGI", "poweredOn", "Microsoft Windows Server 2019 (64-bit)", "170.10.1.21", "srv-app-bizagi", 8, 16384, 210, 15, "toolsOk", "سرور اتوماسیون اداری Bizagi", "170.10.1.21"),
            new("vm-104", "SRV-ISSABEL-VOIP", "poweredOn", "CentOS Linux 7 (64-bit)", "170.10.1.40", "issabel-pbx", 4, 8192, 85, 5, "toolsOk", "مرکز تلفن VoIP سازمان", "170.10.1.40"),
            new("vm-105", "SRV-NVR-HIK", "poweredOn", "Microsoft Windows Server 2019 (64-bit)", "170.10.1.50", "srv-nvr-hik", 6, 16384, 1850, 0, "toolsOk", "سرور ضبط دوربین‌های مداربسته", "170.10.1.50"),
            new("vm-106", "SRV-TEST-LEGACY", "poweredOff", "Microsoft Windows Server 2012 R2 (64-bit)", null, null, 2, 4096, 90, 10, "toolsNotRunning", "سرور آزمایشی غیرفعال", null)
        };

        return new EsxiHostTelemetryDto(
            true, null, conn.IpAddress == "170.10.1.2" ? "ESXI-HOST-02" : "ESXI-HOST-01",
            "VMware ESXi 7.0.3 build-20842708", "HPE", "ProLiant DL380 Gen10",
            $"CZ{202600 + seed}", "U30 v2.78",
            "Intel(R) Xeon(R) Gold 6230R CPU @ 2.10GHz", 40, 20,
            totalGhz, Math.Round(21.4 + minuteWave + seed % 6, 2),
            totalMem, Math.Round(usedMem, 2), 84.6,
            "connected", datastores, vms);
    }

    public async Task<(bool Success, string Message)> ExecuteVmPowerActionAsync(
        EsxiConnectionRequest conn, string moRefId, VmPowerAction action, CancellationToken ct = default)
    {
        await Task.Delay(400, ct);
        return (true, $"[شبیه‌ساز دمو] فرمان {action} برای ماشین {moRefId} اجرا و وضعیت قدرت به‌روزرسانی شد.");
    }
}

// ============================================================================
// 2. Sophos SFOS SNMPv3 Adapter (Fully Async, Auth/Priv Auto-Detection)
// ============================================================================

public sealed class SophosSnmpV3ProbeAdapter(ILogger<SophosSnmpV3ProbeAdapter> logger) : ISophosProbeAdapter
{
    public string ModeName => "SNMPv3 USM واقعی (SharpSnmpLib Async)";

    private const string SfosBase = "1.3.6.1.4.1.2604.5.1";

    internal static readonly (int Key, string Code, string Title)[] ServicesMap =
    [
        (1, "POP3", "سرویس POP3"), (2, "IMAP4", "سرویس IMAP4"), (3, "SMTP", "سرویس SMTP ایمیل"),
        (4, "FTP", "سرویس FTP"), (5, "HTTP", "پروکسی وب HTTP"), (6, "AV", "آنتی‌ویروس (AV)"),
        (7, "AS", "ضد هرزنامه (Anti-Spam)"), (8, "DNS", "سرویس DNS"), (9, "HA", "سرویس HA"),
        (10, "IPS", "جلوگیری از نفوذ (IPS)"), (11, "Apache", "وب‌سرور Apache"), (12, "NTP", "ساعت شبکه (NTP)"),
        (13, "Tomcat", "پنل مدیریت Tomcat"), (14, "SSLVPN", "سرویس SSL VPN"), (15, "IPSec", "سرویس IPSec VPN"),
        (16, "Database", "پایگاه داده داخلی"), (17, "Network", "سرویس شبکه"), (18, "Garner", "موتور لاگ Garner"),
        (19, "DRouting", "مسیریابی پویا"), (20, "SSHd", "سرویس SSH"), (21, "DGD", "تشخیص قطعی گیت‌وی (DGD)")
    ];

    internal static readonly (int Key, string Title)[] LicensesMap =
    [
        (1, "Base Firewall"), (2, "Network Protection"), (3, "Web Protection"), (4, "Email Protection"),
        (5, "Web Server Protection (WAF)"), (6, "Zero-Day / Sandstorm"), (7, "Enhanced Support"),
        (8, "Enhanced Plus Support"), (9, "Central Orchestration")
    ];

    public async Task<SophosPollSnapshot> PollAsync(SophosSnmpV3ConnectionRequest req, CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(req.IpAddress?.Trim(), out var ip))
            return SophosPollSnapshot.Fail("آدرس IP فایروال نامعتبر است.");
        if (string.IsNullOrWhiteSpace(req.AuthPassword) || req.AuthPassword.Length < 8)
            return SophosPollSnapshot.Fail("رمز احراز هویت SNMPv3 باید حداقل ۸ کاراکتر باشد و ثبت شده باشد.");

        var endpoint = new IPEndPoint(ip, req.SnmpPort is > 0 and <= 65535 ? req.SnmpPort : 161);
        var candidates = BuildAuthPrivCandidates(req.PreferredAuthProtocol, req.PreferredPrivProtocol, req.PrivPassword);
        string? lastError = null;

        foreach (var (authProto, privProto) in candidates)
        {
            ct.ThrowIfCancellationRequested();
            var privacy = BuildPrivacyProvider(authProto, req.AuthPassword, privProto, req.PrivPassword);
            var probe = await GetAsync(endpoint, req.Username.Trim(), ["1.3.6.1.2.1.1.3.0"], privacy, 2200, ct);
            if (probe.Success)
            {
                return await CollectFullSnapshotAsync(endpoint, req.Username.Trim(), authProto, privProto, privacy, ct);
            }

            lastError = probe.Error;
            if (!probe.IsAuthOrPrivMismatch) break; // Unreachable/timeout/unknown user: no need to iterate other crypto suites
        }

        return SophosPollSnapshot.Fail(lastError ?? "عدم دریافت پاسخ معتبر SNMPv3 از فایروال.");
    }

    internal static IReadOnlyList<(string Auth, string Priv)> BuildAuthPrivCandidates(string prefAuth, string prefPriv, string privPassword)
    {
        string[] privOrder = string.IsNullOrEmpty(privPassword) || privPassword.Length < 8
            ? ["NONE"]
            : [prefPriv.ToUpperInvariant(), "AES128", "AES256", "AES192", "DES"];

        var list = new List<(string, string)> { (prefAuth.ToUpperInvariant(), privOrder[0]) };
        if (privOrder.Length > 1)
        {
            list.Add((prefAuth.ToUpperInvariant(), "AES128"));
            list.Add((prefAuth.ToUpperInvariant(), "AES256"));
            list.Add(("SHA256", privOrder[0]));
            list.Add(("SHA512", privOrder[0]));
            list.Add(("SHA1", privOrder[0]));
            list.Add(("SHA256", "AES128"));
            list.Add(("SHA1", "AES128"));
        }
        return list.Distinct().Take(8).ToList();
    }

    internal static IPrivacyProvider BuildPrivacyProvider(string authProto, string authPass, string privProto, string privPass)
    {
#pragma warning disable CS0618 // SHA-1/MD5/DES kept strictly for legacy firewall SNMPv3 interoperability; SHA-256/AES128 are preferred defaults.
        IAuthenticationProvider auth = authProto.ToUpperInvariant() switch
        {
            "SHA1" => new SHA1AuthenticationProvider(new OctetString(authPass)),
            "SHA512" => new SHA512AuthenticationProvider(new OctetString(authPass)),
            "MD5" => new MD5AuthenticationProvider(new OctetString(authPass)),
            _ => new SHA256AuthenticationProvider(new OctetString(authPass))
        };
        IPrivacyProvider provider = privProto.ToUpperInvariant() switch
        {
            "AES256" => new AES256PrivacyProvider(new OctetString(privPass), auth),
            "AES192" => new AES192PrivacyProvider(new OctetString(privPass), auth),
            "DES" => new DESPrivacyProvider(new OctetString(privPass), auth),
            "NONE" => new DefaultPrivacyProvider(auth),
            _ => new AESPrivacyProvider(new OctetString(privPass), auth)
        };
#pragma warning restore CS0618
        return provider;
    }

    private static async Task<(bool Success, IList<Variable> Vars, string? Error, bool IsAuthOrPrivMismatch)> GetAsync(
        IPEndPoint ep, string user, IEnumerable<string> oids, IPrivacyProvider privacy, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs + 500);

            var discovery = Messenger.GetNextDiscovery(SnmpType.GetRequestPdu);
            var report = await discovery.GetResponseAsync(ep, cts.Token);
            var vars = oids.Select(o => new Variable(new ObjectIdentifier(o))).ToList();
            var msg = new GetRequestMessage(
                VersionCode.V3, Messenger.NextMessageId, Messenger.NextRequestId,
                new OctetString(user), OctetString.Empty, vars, privacy, Messenger.MaxMessageSize, report);

            var resp = await msg.GetResponseAsync(ep, cts.Token);
            if (resp is ReportMessage || resp.Pdu().Variables.Any(v => TrimDot(v.Id.ToString()).StartsWith("1.3.6.1.6.3.15.1.1.", StringComparison.Ordinal)))
            {
                var oid = TrimDot(resp.Pdu().Variables.FirstOrDefault()?.Id.ToString() ?? "");
                return (false, [], ExplainUsmReportOid(oid), IsUsmCredentialError(oid));
            }
            if (resp.Pdu().ErrorStatus.ToInt32() != 0)
                return (false, [], $"SNMP Error: {resp.Pdu().ErrorStatus}", false);
            return (true, resp.Pdu().Variables, null, false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (false, [], $"پورت UDP {ep.Port} روی {ep.Address} پاسخ نداد (Timeout).", false);
        }
        catch (SnmpTimeoutException)
        {
            return (false, [], $"پورت UDP {ep.Port} روی {ep.Address} پاسخ نداد (Timeout).", false);
        }
        catch (SocketException ex)
        {
            return (false, [], $"خطای شبکه SNMP ({ex.SocketErrorCode}).", false);
        }
        catch (Exception ex) when (ex is SnmpException or Lextm.SharpSnmpLib.Messaging.ErrorException or ArgumentException or DecryptionException)
        {
            return (false, [], Cut(ex.Message, 300), false);
        }
    }

    private async Task<List<Variable>> WalkAsync(IPEndPoint ep, string user, string rootOid, IPrivacyProvider privacy, CancellationToken ct)
    {
        var list = new List<Variable>();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(8));
            var discovery = Messenger.GetNextDiscovery(SnmpType.GetBulkRequestPdu);
            var report = await discovery.GetResponseAsync(ep, cts.Token);
            await Messenger.BulkWalkAsync(
                VersionCode.V3, ep, new OctetString(user), OctetString.Empty,
                new ObjectIdentifier(rootOid), list, 6500, WalkMode.WithinSubtree, privacy, report, cts.Token);
        }
        catch (Exception ex) when (ex is OperationCanceledException or SnmpTimeoutException or SnmpException or Lextm.SharpSnmpLib.Messaging.ErrorException or SocketException or DecryptionException)
        {
            // Partial subtree results are kept; a missing optional enterprise table (e.g. WiFi on non-WiFi models) is normal.
            if (!ct.IsCancellationRequested)
                logger.LogDebug("SNMPv3 walk زیردرخت {Root} روی {Ep} کامل نشد: {Type}", rootOid, ep, ex.GetType().Name);
        }
        return list;
    }

    private async Task<SophosPollSnapshot> CollectFullSnapshotAsync(
        IPEndPoint ep, string user, string authProto, string privProto, IPrivacyProvider privacy, CancellationToken ct)
    {
        var sfosVars = await WalkAsync(ep, user, SfosBase, privacy, ct);
        var sysVars = await WalkAsync(ep, user, "1.3.6.1.2.1.1", privacy, ct);
        var cpuVars = await WalkAsync(ep, user, "1.3.6.1.2.1.25.3.3.1.2", privacy, ct);
        var ifVars = await WalkAsync(ep, user, "1.3.6.1.2.1.2.2.1", privacy, ct);
        var ifXVars = await WalkAsync(ep, user, "1.3.6.1.2.1.31.1.1.1", privacy, ct);
        var arpVars = await WalkAsync(ep, user, "1.3.6.1.2.1.4.22.1.2", privacy, ct);
        var ipAddrVars = await WalkAsync(ep, user, "1.3.6.1.2.1.4.20.1", privacy, ct);
        var tcpVars = await WalkAsync(ep, user, "1.3.6.1.2.1.6", privacy, ct);
        var udpVars = await WalkAsync(ep, user, "1.3.6.1.2.1.7", privacy, ct);
        var routeVars = await WalkAsync(ep, user, "1.3.6.1.2.1.4.21.1", privacy, ct);

        var sfos = ToMap(sfosVars);
        var sys = ToMap(sysVars);
        var tcp = ToMap(tcpVars);
        var udp = ToMap(udpVars);

        // --- Interfaces (64-bit HC counters preferred, 32-bit fallback) ---
        var ifMap = ParseInterfaces(ifVars, ifXVars, ipAddrVars);

        // --- CPU ---
        var cores = cpuVars
            .Select(v => double.TryParse(v.Data.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out var d) ? Math.Clamp(d, 0, 100) : (double?)null)
            .Where(d => d.HasValue).Select(d => Math.Round(d!.Value, 1)).Take(32).ToList();
        var cpuAvg = GetLong(sfos, $"{SfosBase}.2.3.0", -1);
        if (cpuAvg < 0) cpuAvg = (long)Math.Round(cores.Count > 0 ? cores.Average() : 0);

        // --- Services & Licenses ---
        var services = ServicesMap.Select(s =>
        {
            var code = GetInt(sfos, $"{SfosBase}.3.{s.Key}.0");
            return new SophosServiceStatusItem(s.Code, s.Title, code, MapServiceStatus(code));
        }).ToList();

        var licenses = LicensesMap.Select(l =>
        {
            var code = GetInt(sfos, $"{SfosBase}.5.{l.Key}.1.0");
            var exp = GetStr(sfos, $"{SfosBase}.5.{l.Key}.2.0") ?? "---";
            return new SophosLicenseItem(l.Title, code, MapLicenseStatus(code), Cut(exp, 80));
        }).ToList();

        // --- IPsec Tunnels ---
        var tunnels = ParseIpsecTunnels(sfos);

        // --- ARP ---
        var arp = new List<SophosArpReading>();
        foreach (var v in arpVars.Take(4000))
        {
            var oid = TrimDot(v.Id.ToString());
            if (!oid.StartsWith("1.3.6.1.2.1.4.22.1.2.", StringComparison.Ordinal)) continue;
            var rest = oid["1.3.6.1.2.1.4.22.1.2.".Length..];
            var dot = rest.IndexOf('.');
            if (dot <= 0) continue;
            var ip = rest[(dot + 1)..];
            var mac = FormatRawMac(v.Data);
            if (!IpNetworkMath.IsValidIpv4(ip) || mac is null || mac == "00:00:00:00:00:00") continue;
            ifMap.TryGetValue(int.TryParse(rest[..dot], out var idx) ? idx : 0, out var iface);
            arp.Add(new SophosArpReading(ip, mac, iface?.Name));
        }

        var haState = GetInt(sfos, $"{SfosBase}.4.4.0", -1);
        var haText = MapHaState(haState);
        var uptimeTicks = GetLong(sys, "1.3.6.1.2.1.1.3.0", 0);

        var ext = new SophosExtendedMibDto
        {
            SysDescr = CutOrNull(GetStr(sys, "1.3.6.1.2.1.1.1.0"), 500),
            SysLocation = CutOrNull(GetStr(sys, "1.3.6.1.2.1.1.6.0"), 200),
            SysContact = CutOrNull(GetStr(sys, "1.3.6.1.2.1.1.4.0"), 150),
            FirewallCurrentDate = CutOrNull(GetStr(sfos, $"{SfosBase}.2.1.0"), 80),
            HttpHits = GetLong(sfos, $"{SfosBase}.2.7.0", 0),
            FtpHits = GetLong(sfos, $"{SfosBase}.2.8.0", 0),
            Pop3Hits = GetLong(sfos, $"{SfosBase}.2.9.1.0", 0),
            ImapHits = GetLong(sfos, $"{SfosBase}.2.9.2.0", 0),
            SmtpHits = GetLong(sfos, $"{SfosBase}.2.9.3.0", 0),
            HaLocalState = haText,
            HaPeerState = MapHaState(GetInt(sfos, $"{SfosBase}.4.5.0", -1)),
            HaMode = CutOrNull(GetStr(sfos, $"{SfosBase}.4.6.0"), 100),
            HaPortName = CutOrNull(GetStr(sfos, $"{SfosBase}.4.8.0"), 100),
            HaLocalIp = CutOrNull(GetStr(sfos, $"{SfosBase}.4.9.0"), 60),
            HaPeerIp = CutOrNull(GetStr(sfos, $"{SfosBase}.4.10.0"), 60),
            HaLoadBalancing = CutOrNull(GetStr(sfos, $"{SfosBase}.4.7.0"), 100),
            CpuTempC = ParseTemp(GetStr(sfos, $"{SfosBase}.9.2.0")),
            NpuTempC = ParseTemp(GetStr(sfos, $"{SfosBase}.9.1.0")),
            TcpEstablished = GetLong(tcp, "1.3.6.1.2.1.6.9.0", 0),
            TcpActiveOpens = GetLong(tcp, "1.3.6.1.2.1.6.5.0", 0),
            TcpPassiveOpens = GetLong(tcp, "1.3.6.1.2.1.6.6.0", 0),
            TcpAttemptFails = GetLong(tcp, "1.3.6.1.2.1.6.7.0", 0),
            TcpRetransSegs = GetLong(tcp, "1.3.6.1.2.1.6.12.0", 0),
            TcpInErrs = GetLong(tcp, "1.3.6.1.2.1.6.14.0", 0),
            UdpInDatagrams = GetLong(udp, "1.3.6.1.2.1.7.1.0", 0),
            UdpOutDatagrams = GetLong(udp, "1.3.6.1.2.1.7.4.0", 0),
            UdpNoPorts = GetLong(udp, "1.3.6.1.2.1.7.2.0", 0),
            UdpInErrors = GetLong(udp, "1.3.6.1.2.1.7.3.0", 0)
        };

        ParseSensors(sfos, ext);
        ext.Routes = ParseRoutes(routeVars, ifMap);

        var haPeer = GetStr(sfos, $"{SfosBase}.4.10.0");

        return new SophosPollSnapshot(
            true, null, authProto, privProto,
            CutOrNull(GetStr(sfos, $"{SfosBase}.1.2.0") ?? GetStr(sfos, $"{SfosBase}.1.1.0"), 150),
            CutOrNull(GetStr(sfos, $"{SfosBase}.1.3.0"), 100),
            CutOrNull(GetStr(sfos, $"{SfosBase}.1.4.0"), 150),
            CutOrNull(GetStr(sfos, $"{SfosBase}.1.5.0"), 100),
            CutOrNull(GetStr(sfos, $"{SfosBase}.1.6.0"), 100),
            Cut(FormatUptime(uptimeTicks), 120),
            CutOrNull(haText, 120),
            CutOrNull(haPeer, 60),
            Math.Clamp(cpuAvg, 0, 100), cores,
            Math.Clamp(GetLong(sfos, $"{SfosBase}.2.5.2.0", 0), 0, 100),
            Math.Max(0, GetLong(sfos, $"{SfosBase}.2.5.1.0", 0)),
            Math.Clamp(GetLong(sfos, $"{SfosBase}.2.5.4.0", 0), 0, 100),
            Math.Clamp(GetLong(sfos, $"{SfosBase}.2.4.2.0", 0), 0, 100),
            Math.Max(0, GetLong(sfos, $"{SfosBase}.2.4.1.0", 0)),
            Math.Max(0, GetInt(sfos, $"{SfosBase}.2.6.0")),
            services, licenses, ext,
            ifMap.Values.OrderBy(i => i.IfIndex).ToList(),
            tunnels, arp);
    }

    private static Dictionary<int, SophosInterfaceReading> ParseInterfaces(
        List<Variable> ifVars, List<Variable> ifXVars, List<Variable> ipAddrVars)
    {
        var rows = new Dictionary<int, MutableIf>();
        MutableIf Touch(int idx)
        {
            if (!rows.TryGetValue(idx, out var r)) rows[idx] = r = new MutableIf { IfIndex = idx };
            return r;
        }

        foreach (var v in ifVars)
        {
            if (!TryColIdx(TrimDot(v.Id.ToString()), "1.3.6.1.2.1.2.2.1", out var col, out var idx)) continue;
            var r = Touch(idx);
            var txt = v.Data.ToString()?.Trim();
            switch (col)
            {
                case 2: r.Descr = CutOrNull(txt, 120); break;
                case 5: if (long.TryParse(txt, out var sp) && r.SpeedMbps == 0) r.SpeedMbps = sp / 1_000_000; break;
                case 6: r.Mac = FormatRawMac(v.Data); break;
                case 8: r.IsUp = txt == "1"; break;
                case 10: if (ulong.TryParse(txt, out var i32)) r.In32 = i32; break;
                case 14: if (long.TryParse(txt, out var ie)) r.InErr = Math.Max(0, ie); break;
                case 16: if (ulong.TryParse(txt, out var o32)) r.Out32 = o32; break;
                case 20: if (long.TryParse(txt, out var oe)) r.OutErr = Math.Max(0, oe); break;
            }
        }

        foreach (var v in ifXVars)
        {
            if (!TryColIdx(TrimDot(v.Id.ToString()), "1.3.6.1.2.1.31.1.1.1", out var col, out var idx)) continue;
            var r = Touch(idx);
            var txt = v.Data.ToString()?.Trim();
            switch (col)
            {
                case 1: r.Name = CutOrNull(txt, 120); break;
                case 6: if (ulong.TryParse(txt, out var i64)) r.In64 = i64; break;
                case 10: if (ulong.TryParse(txt, out var o64)) r.Out64 = o64; break;
                case 15: if (long.TryParse(txt, out var hs) && hs > 0) r.SpeedMbps = hs; break;
                case 18: r.Alias = CutOrNull(txt, 200); break;
            }
        }

        // Map interface IP addresses (ipAdEntIfIndex = 1.3.6.1.2.1.4.20.1.2.<ip>)
        foreach (var v in ipAddrVars)
        {
            var oid = TrimDot(v.Id.ToString());
            if (!oid.StartsWith("1.3.6.1.2.1.4.20.1.2.", StringComparison.Ordinal)) continue;
            var ip = oid["1.3.6.1.2.1.4.20.1.2.".Length..];
            if (int.TryParse(v.Data.ToString(), out var idx) && rows.TryGetValue(idx, out var r) && r.IpAddress is null)
                r.IpAddress = ip;
        }

        return rows.Values
            .Where(r => !IsIgnoredKernelInterface(r.Name ?? r.Descr))
            .ToDictionary(r => r.IfIndex, r =>
            {
                var name = r.Name ?? r.Descr ?? $"if{r.IfIndex}";
                var combined = $"{name} {r.Alias} {r.IpAddress}".ToLowerInvariant();
                var role = combined.Contains("wan") ? "WAN"
                    : combined.Contains("dmz") ? "DMZ"
                    : combined.Contains("ha") ? "HA"
                    : combined.Contains("vpn") || combined.Contains("ssl") || combined.Contains("ipsec") ? "VPN"
                    : "LAN";
                return new SophosInterfaceReading(
                    r.IfIndex, name, r.Alias, r.IpAddress, r.Mac, role,
                    r.SpeedMbps, r.IsUp,
                    ToLongCounter(r.In64 ?? r.In32 ?? 0),
                    ToLongCounter(r.Out64 ?? r.Out32 ?? 0),
                    r.InErr, r.OutErr, r.In64.HasValue);
            });
    }

    private sealed class MutableIf
    {
        public int IfIndex;
        public string? Name, Descr, Alias, Mac, IpAddress;
        public long SpeedMbps, InErr, OutErr;
        public bool IsUp;
        public ulong? In64, Out64, In32, Out32;
    }

    private static long ToLongCounter(ulong value) => value > long.MaxValue ? long.MaxValue : (long)value;

    private static List<SophosIpsecReading> ParseIpsecTunnels(Dictionary<string, ISnmpData> sfos)
    {
        var policies = new Dictionary<int, (string? Name, string? Enc, string? Auth, string? Ike)>();
        foreach (var kv in sfos)
        {
            if (!TryColIdx(kv.Key, $"{SfosBase}.6.1.2.1.1", out var col, out var idx)) continue;
            policies.TryGetValue(idx, out var p);
            var t = kv.Value.ToString()?.Trim();
            if (col == 2) p.Name = t;
            else if (col == 5) p.Enc = t;
            else if (col == 6) p.Auth = t;
            else if (col == 11) p.Ike = t;
            policies[idx] = p;
        }
        var policyByName = policies.Values.Where(p => !string.IsNullOrWhiteSpace(p.Name)).ToDictionary(
            p => p.Name!,
            p => $"{p.Name} ({string.Join(" / ", new[] { p.Ike, p.Enc, p.Auth }.Where(x => !string.IsNullOrWhiteSpace(x)))})",
            StringComparer.OrdinalIgnoreCase);

        var rows = new Dictionary<int, (string? Name, string? Desc, string? Policy, string? Mode, string? Port, int Subs, int Status, bool Active)>();
        foreach (var kv in sfos)
        {
            if (!TryColIdx(kv.Key, $"{SfosBase}.6.1.1.1.1", out var col, out var idx)) continue;
            rows.TryGetValue(idx, out var r);
            var t = kv.Value.ToString()?.Trim();
            switch (col)
            {
                case 2: r.Name = t; break;
                case 3: r.Desc = t; break;
                case 4: r.Policy = t; break;
                case 5: r.Mode = t; break;
                case 7: r.Port = t; break;
                case 8: if (int.TryParse(t, out var subs)) r.Subs = subs; break;
                case 9: if (int.TryParse(t, out var st)) r.Status = st; break;
                case 10: r.Active = t == "1"; break;
            }
            rows[idx] = r;
        }

        return rows.Where(kv => !string.IsNullOrWhiteSpace(kv.Value.Name)).Select(kv =>
        {
            var r = kv.Value;
            var pol = r.Policy is not null && policyByName.TryGetValue(r.Policy, out var det) ? det : r.Policy;
            return new SophosIpsecReading(
                kv.Key, Cut(r.Name!, 200), CutOrNull(r.Desc, 400), CutOrNull(pol, 200),
                CutOrNull(r.Mode, 80), CutOrNull(r.Port, 80), Math.Max(0, r.Subs), r.Status, r.Active);
        }).ToList();
    }

    private static void ParseSensors(Dictionary<string, ISnmpData> sfos, SophosExtendedMibDto ext)
    {
        var fans = new Dictionary<int, (string? Name, int Rpm, string Status)>();
        foreach (var kv in sfos)
        {
            if (!TryColIdx(kv.Key, $"{SfosBase}.9.3.1", out var col, out var idx)) continue;
            fans.TryGetValue(idx, out var f);
            var t = kv.Value.ToString()?.Trim() ?? "";
            if (col == 2 && double.TryParse(new string(t.Where(c => char.IsAsciiDigit(c) || c == '.').ToArray()), NumberStyles.Any, CultureInfo.InvariantCulture, out var rpm))
                f.Rpm = (int)rpm;
            else if (col == 3) f.Status = t;
            else if (col == 1) f.Name = t;
            fans[idx] = f;
        }
        ext.Fans = fans.Select(kv => new SophosFanSensorItem(kv.Value.Name ?? $"Fan {kv.Key}", kv.Value.Rpm, kv.Value.Status ?? "OK")).ToList();

        var psus = new Dictionary<int, (string? Name, string Status)>();
        foreach (var kv in sfos)
        {
            if (!TryColIdx(kv.Key, $"{SfosBase}.9.4.1", out var col, out var idx)) continue;
            psus.TryGetValue(idx, out var p);
            var t = kv.Value.ToString()?.Trim() ?? "";
            if (col == 2) p.Status = t; else if (col == 1) p.Name = t;
            psus[idx] = p;
        }
        ext.PowerSupplies = psus.Select(kv =>
        {
            var st = string.IsNullOrWhiteSpace(kv.Value.Status) ? "OK" : kv.Value.Status;
            var healthy = st is "1" or "2" || st.Contains("ok", StringComparison.OrdinalIgnoreCase) || st.Contains("normal", StringComparison.OrdinalIgnoreCase);
            return new SophosPsuSensorItem(kv.Value.Name ?? $"PSU {kv.Key}", st, healthy);
        }).ToList();
    }

    private static List<SophosRouteEntryItem> ParseRoutes(List<Variable> routeVars, Dictionary<int, SophosInterfaceReading> ifMap)
    {
        var routes = new Dictionary<string, (string Dest, string Mask, string NextHop, int IfIdx, string Type, int Metric)>();
        foreach (var v in routeVars)
        {
            if (!TryColIdx(TrimDot(v.Id.ToString()), "1.3.6.1.2.1.4.21.1", out var col, out _)) continue;
            var oid = TrimDot(v.Id.ToString());
            var dest = oid[("1.3.6.1.2.1.4.21.1.".Length + col.ToString(CultureInfo.InvariantCulture).Length + 1)..];
            if (dest.StartsWith("127.")) continue;
            routes.TryGetValue(dest, out var r);
            r.Dest = dest;
            var t = v.Data.ToString()?.Trim() ?? "";
            switch (col)
            {
                case 7: r.NextHop = t; break;
                case 2: if (int.TryParse(t, out var ifIdx)) r.IfIdx = ifIdx; break;
                case 3: if (int.TryParse(t, out var met)) r.Metric = met; break;
                case 8: r.Type = t == "3" ? "Direct" : "Static/Indirect"; break;
                case 11: r.Mask = t; break;
            }
            routes[dest] = r;
        }
        return routes.Values.OrderBy(r => r.Dest == "0.0.0.0" ? 0 : 1).ThenBy(r => r.Dest).Take(250)
            .Select(r => new SophosRouteEntryItem(r.Dest, r.Mask ?? "", r.NextHop ?? "",
                ifMap.TryGetValue(r.IfIdx, out var i) ? i.Name : "", r.Type ?? "", r.Metric)).ToList();
    }

    internal static Dictionary<string, ISnmpData> ToMap(IEnumerable<Variable> vars)
    {
        var map = new Dictionary<string, ISnmpData>(StringComparer.Ordinal);
        foreach (var v in vars) map[TrimDot(v.Id.ToString())] = v.Data;
        return map;
    }

    private static bool TryColIdx(string fullOid, string tablePrefix, out int col, out int rowIdx)
    {
        col = 0; rowIdx = 0;
        var prefix = tablePrefix + ".";
        if (!fullOid.StartsWith(prefix, StringComparison.Ordinal)) return false;
        var parts = fullOid[prefix.Length..].Split('.');
        return parts.Length >= 2 && int.TryParse(parts[0], out col) && int.TryParse(parts[1], out rowIdx);
    }

    internal static string ExplainUsmReportOid(string oid) => oid switch
    {
        "1.3.6.1.6.3.15.1.1.1.0" => "تاخیر SNMP یا مشکل EngineID/Boots (usmStatsNotInTimeWindows). دوباره تلاش کنید.",
        "1.3.6.1.6.3.15.1.1.2.0" => "نام کاربری SNMPv3 روی فایروال یافت نشد (usmStatsUnknownUserNames).",
        "1.3.6.1.6.3.15.1.1.3.0" => "EngineID نامعتبر (usmStatsUnknownEngineIDs).",
        "1.3.6.1.6.3.15.1.1.4.0" => "هش احراز هویت SNMPv3 سازگار نیست — رمز Auth یا پروتکل (SHA256/SHA1) را بررسی کنید.",
        "1.3.6.1.6.3.15.1.1.5.0" => "رمز عبور Auth صحیح نیست (usmStatsWrongDigests).",
        "1.3.6.1.6.3.15.1.1.6.0" => "رمزگشایی Priv ناموفق بود — رمز Priv یا پروتکل (AES128/AES256) نادرست است.",
        _ => $"گزارش خطای SNMPv3 USM ({oid})"
    };

    private static bool IsUsmCredentialError(string oid) =>
        oid is "1.3.6.1.6.3.15.1.1.4.0" or "1.3.6.1.6.3.15.1.1.5.0" or "1.3.6.1.6.3.15.1.1.6.0";

    internal static string? FormatRawMac(ISnmpData data) =>
        data is OctetString os ? NetworkValidators.NormalizeMac(Convert.ToHexString(os.GetRaw())) : NetworkValidators.NormalizeMac(data.ToString());

    private static bool IsIgnoredKernelInterface(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return true;
        string[] ignored = ["lo", "dummy", "erspan", "ifb", "mvmgmt", "oct", "pport_", "imq", "teql", "gre", "gretap", "sit", "ip6tnl", "tunl", "ip_vti", "ip6_vti", "br-", "docker", "veth"];
        return ignored.Any(p => name.Trim().StartsWith(p, StringComparison.OrdinalIgnoreCase));
    }

    internal static string MapServiceStatus(int code) => code switch
    {
        1 => "متوقف (Stopped)", 2 => "در حال شروع", 3 => "فعال (Running)",
        4 => "در حال توقف", 5 => "خطا (Dead)", _ => "نامشخص"
    };

    internal static string MapLicenseStatus(int code) => code switch
    {
        1 => "فاقد اشتراک", 2 => "فعال (Subscribed)", 3 => "فعال (Active)", 4 => "منقضی شده", _ => "نامشخص"
    };

    private static string MapHaState(int code) => code switch
    {
        0 => "غیرفعال (Standalone)", 1 => "اصلی (Primary)", 2 => "کمکی (Auxiliary)",
        3 => "در حال همگام‌سازی", _ => "نامشخص"
    };

    private static double? ParseTemp(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = new string(raw.Where(c => char.IsAsciiDigit(c) || c is '.' or '-').ToArray());
        if (!double.TryParse(s, NumberStyles.Any, CultureInfo.InvariantCulture, out var d) || d <= 0) return null;
        return d > 150 ? Math.Round(d / 10.0, 1) : Math.Round(d, 1);
    }

    private static string FormatUptime(long hundredths)
    {
        var ts = TimeSpan.FromSeconds(hundredths / 100.0);
        return $"{(int)ts.TotalDays} روز و {ts.Hours:00}:{ts.Minutes:00}:{ts.Seconds:00}";
    }

    private static string? GetStr(Dictionary<string, ISnmpData> map, string oid) =>
        map.TryGetValue(oid, out var d) ? d.ToString()?.Trim() : null;

    private static int GetInt(Dictionary<string, ISnmpData> map, string oid, int fallback = 0) =>
        map.TryGetValue(oid, out var d) && int.TryParse(d.ToString(), out var v) ? v : fallback;

    private static long GetLong(Dictionary<string, ISnmpData> map, string oid, long fallback = 0) =>
        map.TryGetValue(oid, out var d) && long.TryParse(d.ToString(), out var v) ? v : fallback;

    private static string TrimDot(string oid) => oid.TrimStart('.');
    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
    private static string? CutOrNull(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : Cut(s.Trim(), max);
}

public sealed class SimulatedSophosProbeAdapter : ISophosProbeAdapter
{
    public string ModeName => "شبیه‌ساز دمو Sophos SFOS SNMPv3";

    public async Task<SophosPollSnapshot> PollAsync(SophosSnmpV3ConnectionRequest req, CancellationToken ct = default)
    {
        await Task.Delay(280, ct);
        if (string.IsNullOrWhiteSpace(req.AuthPassword) || req.AuthPassword.Length < 8)
            return SophosPollSnapshot.Fail("رمز SNMPv3 Auth ثبت نشده یا کمتر از ۸ کاراکتر است.");

        var isSecondary = req.IpAddress.Contains("30.1", StringComparison.Ordinal);
        var now = DateTime.UtcNow;
        var secondsToday = now.TimeOfDay.TotalSeconds;
        var wave = Math.Sin(secondsToday / 900.0);
        var cpu = Math.Round(Math.Clamp(34 + wave * 8 + (isSecondary ? -6 : 4), 5, 95), 1);
        var ram = Math.Round(61.5 + wave * 2.5, 1);

        var ifaces = new List<SophosInterfaceReading>
        {
            new(1, "Port1", "WAN-ISP1-Shatel", isSecondary ? "185.51.200.30" : "185.51.200.100", "D4:01:C3:22:10:01", "WAN", 1000, true,
                (long)(secondsToday * 14_500_000UL), (long)(secondsToday * 4_200_000UL), 0, 2, Is64BitCounter: true),
            new(2, "Port2", "LAN-Trunk-Core", "170.10.1.1", "D4:01:C3:22:10:02", "LAN", 10000, true,
                (long)(secondsToday * 4_400_000UL), (long)(secondsToday * 15_100_000UL), 1, 0, Is64BitCounter: true),
            new(3, "Port3", "DMZ-Servers", "170.10.10.1", "D4:01:C3:22:10:03", "DMZ", 1000, true,
                (long)(secondsToday * 1_100_000UL), (long)(secondsToday * 1_900_000UL), 0, 0, Is64BitCounter: true),
            new(4, "Port4", "HA-Sync", "169.254.1.1", "D4:01:C3:22:10:04", "HA", 1000, !isSecondary, 0, 0, 0, 0, Is64BitCounter: true)
        };

        var services = SophosSnmpV3ProbeAdapter.ServicesMap.Select(s =>
        {
            var code = s.Code == "Garner" && isSecondary ? 1 : 3;
            return new SophosServiceStatusItem(s.Code, s.Title, code, SophosSnmpV3ProbeAdapter.MapServiceStatus(code));
        }).ToList();

        var licenses = SophosSnmpV3ProbeAdapter.LicensesMap.Select(l =>
        {
            var code = l.Key == 9 ? 1 : 2;
            return new SophosLicenseItem(l.Title, code, SophosSnmpV3ProbeAdapter.MapLicenseStatus(code), l.Key == 9 ? "---" : "2027-09-14");
        }).ToList();

        var tunnels = isSecondary
            ? new List<SophosIpsecReading>()
            : new List<SophosIpsecReading>
            {
                new(1, "HO-TO-BRANCH-KARAJ", "تانل دفتر مرکزی به کارخانه کرج", "AES256-SHA256 (IKEv2)", "Tunnel", "Port1", 1, 1, true),
                new(2, "HO-TO-BRANCH-QAZVIN", "تانل دفتر مرکزی به شعبه قزوین", "AES256-SHA256 (IKEv2)", "Tunnel", "Port1", 0, 0, true)
            };

        var arp = new List<SophosArpReading>
        {
            new("170.10.1.20", "00:50:56:A1:10:20", "Port2"),
            new("170.10.1.21", "00:50:56:A1:10:21", "Port2"),
            new("170.10.2.15", "8C:16:45:2B:91:0A", "Port2"),
            new("170.10.2.42", "B8:27:EB:11:22:33", "Port2"),
            new("170.10.3.18", "F4:8E:38:7A:44:12", "Port2")
        };

        var ext = new SophosExtendedMibDto
        {
            SysDescr = isSecondary ? "SFOS 20.0.1 MR-1 on Sophos XG 310" : "SFOS 20.0.1 MR-1 on Sophos XGS 2100",
            SysLocation = "Datacenter Rack A - Unit 12",
            FirewallCurrentDate = now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            HttpHits = 1_420_500 + (long)(secondsToday * 18),
            FtpHits = 12,
            SmtpHits = 4_820 + (long)(secondsToday / 60),
            Pop3Hits = 0, ImapHits = 12_410 + (long)(secondsToday / 12),
            CpuTempC = Math.Round(48.5 + wave * 2, 1),
            NpuTempC = Math.Round(54.2 + wave * 2, 1),
            HaLocalState = isSecondary ? "کمکی (Auxiliary)" : "اصلی (Primary)",
            HaPeerState = isSecondary ? "اصلی (Primary)" : "کمکی (Auxiliary)",
            HaMode = "Active-Passive",
            HaPortName = "Port4",
            HaLocalIp = "169.254.1.1",
            HaPeerIp = "169.254.1.2",
            HaLoadBalancing = "Disabled",
            TcpEstablished = 1_840 + (int)(wave * 120),
            TcpActiveOpens = 2_450_120, TcpPassiveOpens = 980_440, TcpAttemptFails = 312, TcpRetransSegs = 1_104,
            UdpInDatagrams = 8_420_110, UdpOutDatagrams = 7_910_220, UdpNoPorts = 42,
            Fans =
            [
                new SophosFanSensorItem("FAN-1", 4120, "OK"),
                new SophosFanSensorItem("FAN-2", 4085, "OK")
            ],
            PowerSupplies = [new SophosPsuSensorItem("PSU-1", "OK", true)],
            Routes =
            [
                new SophosRouteEntryItem("0.0.0.0", "0.0.0.0", isSecondary ? "185.51.200.1" : "185.51.200.1", "Port1", "Static/Indirect", 10),
                new SophosRouteEntryItem("170.10.0.0", "255.255.0.0", "0.0.0.0", "Port2", "Direct", 0)
            ]
        };

        return new SophosPollSnapshot(
            true, null, req.PreferredAuthProtocol.ToUpperInvariant(), req.PreferredPrivProtocol.ToUpperInvariant(),
            isSecondary ? "XGS310" : "XGS2100", "SFOS 20.0.1 MR-1-Build.342",
            isSecondary ? "X3102SFAKE9002" : "X2100SFAKE9001",
            "2026.11.28.1", "2026.12.01.4",
            "14 روز و 06:22:10",
            isSecondary ? "کمکی (Auxiliary)" : "اصلی (Primary)",
            "169.254.1.2",
            cpu, [cpu - 3, cpu + 4, cpu - 1, cpu + 2],
            ram, 16_384, 2.1, 42.8, 150_000,
            isSecondary ? 8 : 37,
            services, licenses, ext, ifaces, tunnels, arp);
    }
}

// ============================================================================
// 3. Live Deep Security Audit Probe (WinRM EncodedCommand + Env Vars Only)
// ============================================================================

public sealed class WindowsDeepSecurityProbeAdapter(IConfiguration config, ILogger<WindowsDeepSecurityProbeAdapter> logger) : IDeepSecurityProbeAdapter
{
    public string ModeName => "WinRM / PowerShell Remoting واقعی";

    // Static read-only inspection script. Target host and forbidden-service keywords are read ONLY from
    // environment variables ($env:SHENASNAME_TARGET, $env:SHENASNAME_FORBIDDEN_SERVICES) — zero string interpolation.
    private const string StaticAuditScript = """
        $ErrorActionPreference = 'Stop'
        $target = $env:SHENASNAME_TARGET
        $forbiddenRaw = $env:SHENASNAME_FORBIDDEN_SERVICES
        $forbidden = @()
        if (-not [string]::IsNullOrWhiteSpace($forbiddenRaw)) { $forbidden = $forbiddenRaw -split "`n" | Where-Object { $_.Trim().Length -gt 0 } }

        $useCred = -not [string]::IsNullOrWhiteSpace($env:SHENASNAME_ADMIN_USER)
        if ($useCred) {
            $sec = ConvertTo-SecureString $env:SHENASNAME_ADMIN_PASS -AsPlainText -Force
            $cred = New-Object System.Management.Automation.PSCredential($env:SHENASNAME_ADMIN_USER, $sec)
        }

        $block = {
            param($kwList)
            $admins = @((Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }))
            $ie = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
            $proxyEnabled = ($null -ne $ie -and $ie.ProxyEnable -eq 1)
            $proxyServer = if ($proxyEnabled) { [string]$ie.ProxyServer } else { $null }
            $vpnNics = @((Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'VPN|TAP|TUN|WireGuard|OpenVPN|Wintun' -and $_.Status -eq 'Up' } | ForEach-Object { $_.InterfaceDescription }))
            $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
            $guest = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue
            $hf = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1
            $lastPatch = if ($hf -and $hf.InstalledOn) { ([DateTime]$hf.InstalledOn).ToUniversalTime().ToString('o') } else { $null }
            $tasks = @((Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
                $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' -and
                ($_.Actions | Where-Object { $_.Execute -match 'powershell|cmd\.exe|wscript|cscript|mshta|rundll32|AppData|Temp' })
            } | Select-Object -First 15 | ForEach-Object { "$($_.TaskPath)$($_.TaskName) -> $($_.Actions[0].Execute)" }))
            $matched = @()
            if ($kwList.Count -gt 0) {
                $procs = Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.ProcessName }
                $svcs = Get-Service -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.DisplayName)" }
                foreach ($kw in $kwList) {
                    $k = $kw.Trim()
                    $procs | Where-Object { $_ -like "*$k*" } | ForEach-Object { $matched += "Process: $_" }
                    $svcs | Where-Object { $_ -like "*$k*" } | ForEach-Object { $matched += "Service: $_" }
                }
                $matched = @($matched | Select-Object -Unique -First 10)
            }
            [pscustomobject]@{
                Admins = $admins
                ProxyEnabled = [bool]$proxyEnabled
                ProxyServer = $proxyServer
                VpnAdapters = $vpnNics
                SmbV1 = [bool]($smb -and $smb.EnableSMB1Protocol)
                GuestEnabled = [bool]($guest -and $guest.Enabled)
                LastPatchUtc = $lastPatch
                SuspiciousTasks = $tasks
                Matched = $matched
            } | ConvertTo-Json -Depth 4 -Compress
        }
        $p = @{ ComputerName = $target; ScriptBlock = $block; ArgumentList = @(,$forbidden); ErrorAction = 'Stop' }
        if ($useCred) { $p['Credential'] = $cred }
        Invoke-Command @p
        """;

    public async Task<DeepSecurityProbeOutput> ProbeAsync(
        int computerId, string machineName, string? ipAddress, string? domain,
        IReadOnlyList<string> forbiddenServiceKeywords, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return EmptyFail("اجرای واقعی Deep Audit نیازمند میزبانی سامانه روی Windows Server با ماژول WinRM فعال است.");

        var target = !string.IsNullOrWhiteSpace(ipAddress) && NetworkValidators.IsValidHostOrIp(ipAddress)
            ? ipAddress.Trim()
            : NetworkValidators.IsValidHostname(machineName) ? machineName.Trim() : null;
        if (target is null) return EmptyFail("آدرس IP یا نام میزبان معتبر برای اتصال WinRM وجود ندارد.");

        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(StaticAuditScript));
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = "powershell.exe",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded })
            psi.ArgumentList.Add(arg);

        // Never inherit ambient SHENASNAME_* variables from the hosting process environment.
        foreach (var key in new[] { "SHENASNAME_TARGET", "SHENASNAME_FORBIDDEN_SERVICES", "SHENASNAME_ADMIN_USER", "SHENASNAME_ADMIN_PASS" })
            psi.Environment.Remove(key);

        psi.Environment["SHENASNAME_TARGET"] = target;
        psi.Environment["SHENASNAME_FORBIDDEN_SERVICES"] = string.Join("\n", forbiddenServiceKeywords.Take(40));

        var cfgUser = config["RemoteManagement:Username"];
        var cfgPass = config["RemoteManagement:Password"];
        if (!string.IsNullOrWhiteSpace(cfgUser) && !string.IsNullOrWhiteSpace(cfgPass))
        {
            var dom = config["RemoteManagement:Domain"] ?? config["ActiveDirectory:Domain"] ?? domain;
            if (!cfgUser.Contains('\\') && !cfgUser.Contains('@') && !string.IsNullOrWhiteSpace(dom))
                cfgUser = $"{dom}\\{cfgUser}";
            psi.Environment["SHENASNAME_ADMIN_USER"] = cfgUser;
            psi.Environment["SHENASNAME_ADMIN_PASS"] = cfgPass;
        }

        using var proc = new System.Diagnostics.Process { StartInfo = psi };
        try
        {
            if (!proc.Start()) return EmptyFail("اجرای فرآیند PowerShell ممکن نشد.");
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(CancellationToken.None);
            var stderrTask = proc.StandardError.ReadToEndAsync(CancellationToken.None);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(25));
            try { await proc.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return EmptyFail("مهلت ۲۵ ثانیه‌ای ممیزی عمیق کلاینت به پایان رسید.");
            }

            var stdout = (await stdoutTask).Trim();
            if (proc.ExitCode != 0 || string.IsNullOrEmpty(stdout))
            {
                var err = (await stderrTask).Trim();
                logger.LogWarning("Deep Audit روی {Target} ناموفق بود (Exit={Code})", target, proc.ExitCode);
                return EmptyFail(string.IsNullOrEmpty(err) ? $"کد خروج {proc.ExitCode}" : Cut(err, 300));
            }

            using var json = JsonDocument.Parse(stdout.Length > 1_000_000 ? stdout[..1_000_000] : stdout);
            var r = json.RootElement;
            var allowedAdmins = new HashSet<string>(
                (config["SecurityAudit:AllowedLocalAdmins"] ?? "Administrator,Domain Admins,Enterprise Admins,SHENASNAME-IT-Admins")
                .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                StringComparer.OrdinalIgnoreCase);

            var admins = ReadStringArray(r, "Admins");
            var unauthorized = admins
                .Where(a => !allowedAdmins.Any(ok => a.Equals(ok, StringComparison.OrdinalIgnoreCase) || a.EndsWith($"\\{ok}", StringComparison.OrdinalIgnoreCase)))
                .Take(15).ToList();

            DateTime? patchUtc = null;
            if (r.TryGetProperty("LastPatchUtc", out var lp) && lp.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(lp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto))
                patchUtc = dto.UtcDateTime;

            return new DeepSecurityProbeOutput(
                true, "WinRM", null,
                unauthorized,
                r.TryGetProperty("ProxyEnabled", out var pe) && pe.ValueKind == JsonValueKind.True,
                r.TryGetProperty("ProxyServer", out var ps) && ps.ValueKind == JsonValueKind.String ? Cut(ps.GetString() ?? "", 150) : null,
                ReadStringArray(r, "VpnAdapters").Take(10).ToList(),
                r.TryGetProperty("SmbV1", out var sm) && sm.ValueKind == JsonValueKind.True,
                r.TryGetProperty("GuestEnabled", out var ge) && ge.ValueKind == JsonValueKind.True,
                patchUtc,
                ReadStringArray(r, "SuspiciousTasks").Take(15).ToList(),
                ReadStringArray(r, "Matched").Take(10).ToList());
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or JsonException or InvalidOperationException)
        {
            logger.LogWarning(ex, "خطا در ممیزی عمیق {Target}", target);
            return EmptyFail("خطا در اجرای ممیزی عمیق روی کلاینت.");
        }
    }

    private static IReadOnlyList<string> ReadStringArray(JsonElement root, string prop)
    {
        if (!root.TryGetProperty(prop, out var el)) return [];
        if (el.ValueKind == JsonValueKind.String) return [Cut(el.GetString() ?? "", 250)];
        if (el.ValueKind != JsonValueKind.Array) return [];
        return el.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String)
            .Select(x => Cut(x.GetString() ?? "", 250)).Where(s => s.Length > 0).ToList();
    }

    private static DeepSecurityProbeOutput EmptyFail(string err) =>
        new(false, "WinRM", Cut(err, 400), [], false, null, [], false, false, null, [], []);

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];
}

public sealed class SimulatedDeepSecurityProbeAdapter : IDeepSecurityProbeAdapter
{
    public string ModeName => "شبیه‌ساز دمو WinRM Deep Audit";

    public async Task<DeepSecurityProbeOutput> ProbeAsync(
        int computerId, string machineName, string? ipAddress, string? domain,
        IReadOnlyList<string> forbiddenServiceKeywords, CancellationToken ct = default)
    {
        await Task.Delay(450, ct);
        var risky = machineName.Contains("ENG", StringComparison.OrdinalIgnoreCase) || computerId % 5 == 0;
        var matched = risky && forbiddenServiceKeywords.Count > 0
            ? new[] { $"Process: {forbiddenServiceKeywords[0]}", $"Service: {forbiddenServiceKeywords[0]}Agent" }
            : [];

        return new DeepSecurityProbeOutput(
            true, "WinRM (شبیه‌ساز دمو)", null,
            risky ? ["CORP\\local.dev"] : [],
            risky, risky ? "10.10.10.5:8080" : null,
            risky ? ["TAP-Windows Adapter V9"] : [],
            false, false,
            DateTime.UtcNow.AddDays(risky ? -124 : -6),
            risky ? ["\\Updater\\AnyDeskAuto -> C:\\Users\\Public\\AppData\\update.ps1"] : [],
            matched);
    }
}
