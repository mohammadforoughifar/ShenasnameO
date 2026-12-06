using System.Collections.Frozen;
using System.Globalization;
using Shenasname.Core.DTOs;

namespace Shenasname.Core.Common;

/// <summary>
/// Pure, deterministic MAC analysis: OUI vendor lookup (233 built-in enterprise/mobile OUIs from the legacy system),
/// locally-administered randomized MAC detection (excluding Hyper-V / VMware / Docker virtual NICs),
/// and multi-signal device-type inference (banner -> open ports -> hostname/DHCP -> OUI -> subnet hint -> randomized fallback).
/// </summary>
public static class MacAnalyzer
{
    private const string OuiData =
        "001565=Yealink;805EC0=Yealink;805E0C=Yealink;249AD8=Yealink;E434D7=Yealink;C4FC22=Yealink;44DBD2=Yealink;" +
        "000B82=Grandstream;C074AD=Grandstream;0C383E=Fanvil;" +
        "1868CB=Hikvision;2857BE=Hikvision;4419B6=Hikvision;4C1F86=Hikvision;54C415=Hikvision;64DB8B=Hikvision;807C62=Hikvision;" +
        "A41437=Hikvision;BCAD28=Hikvision;C056E3=Hikvision;C42F90=Hikvision;D4E853=Hikvision;E0CA3C=Hikvision;EC71DB=Hikvision;" +
        "80BEAF=Hikvision;743FC2=Hikvision;240F9B=Hikvision;E8A0ED=Hikvision;D89685=Hikvision;C0517E=Hikvision;98DF82=Hikvision;" +
        "5803FB=Hikvision;4CBD8F=Hikvision;B4A382=Hikvision;" +
        "3C404F=Dahua;4C11BF=Dahua;9002A9=Dahua;A0BD1D=Dahua;E0508B=Dahua;" +
        "000C42=MikroTik;18FD74=MikroTik;2CC81B=MikroTik;488F5A=MikroTik;4C5E0C=MikroTik;64D154=MikroTik;6C3B6B=MikroTik;" +
        "744D28=MikroTik;B869F4=MikroTik;C4AD34=MikroTik;CC2DE0=MikroTik;D4CA6D=MikroTik;DC2C6E=MikroTik;E48D8C=MikroTik;" +
        "085531=MikroTik;789A18=MikroTik;" +
        "001B0D=Cisco;002304=Cisco;0026CB=Cisco;1C1D86=Cisco;34A84E=Cisco;58AC78=Cisco;70CA9B=Cisco;B0FAEB=Cisco;F4CF2E=Cisco;003C04=Cisco;" +
        "0418D6=Ubiquiti;18E829=Ubiquiti;24A43C=Ubiquiti;44D9E7=Ubiquiti;7483C2=Ubiquiti;788A20=Ubiquiti;B4FBE4=Ubiquiti;DC9FDB=Ubiquiti;F09FC2=Ubiquiti;" +
        "0023CD=TP-Link;14CC20=TP-Link;30B5C2=TP-Link;50C7BF=TP-Link;60E327=TP-Link;98DAC4=TP-Link;B0BE76=TP-Link;C025E9=TP-Link;E894F6=TP-Link;" +
        "00179A=D-Link;1C7EE5=D-Link;28107B=D-Link;C8BE19=D-Link;" +
        "00090F=Fortinet;085B0E=Fortinet;704CA5=Fortinet;906CAC=Fortinet;" +
        "005056=VMware;000C29=VMware;000569=VMware;001C14=VMware;00155D=Microsoft Hyper-V;080027=VirtualBox;" +
        "3CA82A=HPE / HP Server;9457A5=HPE / HP Server;D4C9EF=HPE / HP Server;EC9A74=HPE / HP Server;1458D0=HPE / HP Server;48DF37=HPE / HP Server;" +
        "002590=Supermicro;0CC47A=Supermicro;AC1F6B=Supermicro;" +
        "001B21=Intel;0024D7=Intel;3C970E=Intel;4851B7=Intel;6805CA=Intel;8086F2=Intel;A0369F=Intel;B4B676=Intel;D89EF3=Intel;" +
        "00E04C=Realtek;525400=Realtek/QEMU;7085C2=ASRock;A8A159=ASRock;" +
        "1C1B0D=Gigabyte;408D5C=Gigabyte;74D435=Gigabyte;B42E99=Gigabyte;E0D55E=Gigabyte;18C04D=Gigabyte;D85ED3=Gigabyte;" +
        "049226=ASUS;107B44=ASUS;1C872C=ASUS;2C56DC=ASUS;3085A9=ASUS;4CEDFB=ASUS;50465D=ASUS;704D7B=ASUS;A85E45=ASUS;F46D04=ASUS;" +
        "04421A=ASUS;581122=ASUS;08BFB8=ASUS;60CF84=ASUS;CC28AA=ASUS;244BFE=ASUS;D45D64=ASUS;FC3497=ASUS;38D547=ASUS;B06EBF=ASUS;" +
        "7C10C9=ASUS;F02F74=ASUS;C87F54=ASUS;04D4C4=ASUS;D8BBC1=MSI;00D861=MSI;2CF05D=MSI;4CD98F=MSI;" +
        "001422=Dell;14FEB5=Dell;180373=Dell;24B6FD=Dell;549F35=Dell;B8AC6F=Dell;D4BED9=Dell;" +
        "001CC4=HP;101F74=HP;2C44FD=HP;3C5282=HP;6C3BE5=HP;A0D3C1=HP;C8CBB8=HP;" +
        "0021CC=Lenovo;28D244=Lenovo;507B9D=Lenovo;54EE75=Lenovo;8C1645=Lenovo;C85B76=Lenovo;" +
        "001E8F=Canon;180CAC=Canon;2C9EFC=Canon;888717=Canon;0026AB=Epson;44D244=Epson;64EB8C=Epson;AC1826=Epson;" +
        "001BA9=Brother;30055C=Brother;B42200=Brother;00074D=Zebra;AC3FA4=Zebra;" +
        "001CB3=Apple;040CCE=Apple;18EE69=Apple;28CFE9=Apple;3C15C2=Apple;40331A=Apple;5CF938=Apple;705681=Apple;8863DF=Apple;" +
        "A45E60=Apple;BC52B7=Apple;D0E140=Apple;F0DCE2=Apple;" +
        "001632=Samsung;08ECA9=Samsung;183A2D=Samsung;244B81=Samsung;38AA3C=Samsung;5001BB=Samsung;68EBAE=Samsung;8425DB=Samsung;" +
        "A00798=Samsung;BC1485=Samsung;CC07AB=Samsung;E4121D=Samsung;F4428F=Samsung;" +
        "0C1DAF=Xiaomi;14F65A=Xiaomi;286C07=Xiaomi;34CE00=Xiaomi;50642B=Xiaomi;640980=Xiaomi;7C1DD9=Xiaomi;98FAE3=Xiaomi;B0E235=Xiaomi;F8A45F=Xiaomi;" +
        "00E0FC=Huawei;04F938=Huawei;2008ED=Huawei;34CDBE=Huawei;4846FB=Huawei;708BCD=Huawei;88CF98=Huawei;AC853D=Huawei;D46AA8=Huawei;F4E3FB=Huawei";

    private static readonly FrozenDictionary<string, string> BuiltInOuis = OuiData
        .Split(';', StringSplitOptions.RemoveEmptyEntries)
        .Select(s => s.Split('=', 2))
        .ToFrozenDictionary(p => p[0], p => p[1], StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> VirtualLocalOuis = new(StringComparer.OrdinalIgnoreCase)
    {
        "00155D", // Hyper-V
        "005056", // VMware
        "000C29", // VMware
        "0242AC"  // Docker bridge
    };

    public static bool IsLocallyAdministeredRandomizedMac(string? normalizedMac)
    {
        var mac = NetworkValidators.NormalizeMac(normalizedMac);
        if (mac is null) return false;
        if (!byte.TryParse(mac.AsSpan(0, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var firstOctet))
            return false;

        var isUnicast = (firstOctet & 0x01) == 0;
        var isLocal = (firstOctet & 0x02) != 0;
        if (!isUnicast || !isLocal) return false;

        var oui = mac.Replace(":", "")[..6];
        return !VirtualLocalOuis.Contains(oui);
    }

    public static string LookupVendor(string? mac, IReadOnlyDictionary<string, string>? extraOuis = null)
    {
        var norm = NetworkValidators.NormalizeMac(mac);
        if (norm is null) return "نامشخص";
        if (norm is "00:00:00:00:00:00" or "FF:FF:FF:FF:FF:FF") return "نامشخص";
        if (IsLocallyAdministeredRandomizedMac(norm)) return "مک تصادفی (گوشی/تبلت)";
        var oui = norm.Replace(":", "")[..6];
        if (extraOuis is not null && extraOuis.TryGetValue(oui, out var custom)) return custom;
        return BuiltInOuis.TryGetValue(oui, out var vendor) ? vendor : "سازنده ثبت‌نشده (OUI)";
    }

    public static MacAnalysisResult AnalyzeDevice(
        string? rawMac,
        string? hostname = null,
        IEnumerable<int>? openPorts = null,
        string? dhcpVendorClass = null,
        string? fingerprintBanner = null,
        string? subnetCategoryHint = null,
        IReadOnlyDictionary<string, string>? extraOuis = null)
    {
        var mac = NetworkValidators.NormalizeMac(rawMac);
        if (mac is null || mac is "00:00:00:00:00:00" or "FF:FF:FF:FF:FF:FF")
            return new MacAnalysisResult(string.Empty, false, false, "نامشخص", "Unknown", null);

        var randomized = IsLocallyAdministeredRandomizedMac(mac);
        var vendor = LookupVendor(mac, extraOuis);
        var ports = openPorts?.ToHashSet() ?? [];
        var host = (hostname ?? string.Empty).Trim().ToLowerInvariant();
        var v = vendor.ToLowerInvariant();
        var dhcp = (dhcpVendorClass ?? string.Empty).Trim().ToLowerInvariant();
        var banner = (fingerprintBanner ?? string.Empty).Trim().ToLowerInvariant();

        string type = "Unknown";
        string? hint = null;

        // 1) Fingerprint banner (highest priority)
        if (banner.Length > 0)
        {
            if (banner.Contains("yealink") || banner.Contains("sip-t")) (type, hint) = ("VoIP", fingerprintBanner);
            else if (banner.Contains("hikvision") || banner.Contains("ds-2cd") || banner.Contains("ds-7") || banner.Contains("dahua") || banner.Contains("ip camera") || banner.Contains("nvr")) (type, hint) = ("Camera", fingerprintBanner);
            else if (banner.Contains("ilo") || banner.Contains("esxi") || banner.Contains("vmware") || banner.Contains("idrac") || banner.Contains("windows server")) (type, hint) = ("Server", fingerprintBanner);
            else if (banner.Contains("mikrotik") || banner.Contains("routeros") || banner.Contains("cisco") || banner.Contains("tp-link") || banner.Contains("switch") || banner.Contains("unifi") || banner.Contains("ubiquiti") || banner.Contains("d-link")) (type, hint) = ("Network", fingerprintBanner);
            else if (banner.Contains("laserjet") || banner.Contains("printer") || banner.Contains("canon") || banner.Contains("epson") || banner.Contains("kyocera") || banner.Contains("brother") || banner.Contains("hp ")) (type, hint) = ("Printer", fingerprintBanner);
            else if (banner.Contains("zkteco") || banner.Contains("attendance") || banner.Contains("ups") || banner.Contains("apc")) (type, hint) = ("IoT", fingerprintBanner);
        }

        // 2) Open ports heuristics
        if (type == "Unknown")
        {
            if (ports.Contains(62078)) (type, hint) = ("Mobile-iOS", string.IsNullOrWhiteSpace(hostname) ? "Apple iPhone / iPad" : hostname);
            else if (ports.Contains(554) || ports.Contains(8000) || ports.Contains(37777))
                (type, hint) = ("Camera", !string.IsNullOrWhiteSpace(fingerprintBanner) ? fingerprintBanner : v.Contains("hikvision") ? "دوربین/NVR هایک‌ویژن" : v.Contains("dahua") ? "دوربین/NVR داهوا" : "دوربین تحت شبکه (IP Camera)");
            else if (ports.Contains(9100) || ports.Contains(631) || ports.Contains(515))
                (type, hint) = ("Printer", !string.IsNullOrWhiteSpace(fingerprintBanner) ? fingerprintBanner : !string.IsNullOrWhiteSpace(hostname) ? hostname : $"پرینتر شبکه ({vendor})");
            else if (ports.Contains(5060) && (v.Contains("yealink") || v.Contains("grandstream") || v.Contains("fanvil")))
                (type, hint) = ("VoIP", $"تلفن VoIP {vendor}");
            else if (ports.Contains(8291)) (type, hint) = ("Network", "روتر / آنتن MikroTik");
            else if (ports.Contains(445) || ports.Contains(3389))
                (type, hint) = (host.Contains("srv") || host.Contains("server") ? "Server" : "Windows", !string.IsNullOrWhiteSpace(hostname) ? hostname : $"رایانه ویندوزی ({vendor})");
        }

        // 3) Hostname / DHCP vendor class
        if (type == "Unknown")
        {
            if (host.Contains("iphone") || host.Contains("ipad") || host.Contains("apple-watch")) (type, hint) = ("Mobile-iOS", hostname);
            else if (host.Contains("macbook") || host.Contains("imac")) (type, hint) = ("Laptop", hostname);
            else if (host.Contains("galaxy") || host.Contains("sm-") || host.Contains("samsung") || host.Contains("redmi") || host.Contains("xiaomi") ||
                     host.Contains("poco") || host.Contains("mi-") || host.Contains("huawei") || host.Contains("honor") || host.Contains("android") ||
                     host.Contains("pixel") || host.Contains("oneplus") || host.Contains("nokia") || host.Contains("oppo") || host.Contains("vivo") ||
                     host.Contains("realme") || dhcp.Contains("android"))
                (type, hint) = ("Mobile-Android", string.IsNullOrWhiteSpace(hostname) ? "گوشی اندروید" : ExtractReadableMobileModel(hostname));
            else if (host.Contains("desktop-") || host.Contains("laptop-") || dhcp.Contains("msft"))
                (type, hint) = ("Windows", string.IsNullOrWhiteSpace(hostname) ? "سیستم ویندوز" : hostname);
        }

        // 4) OUI vendor (only if not randomized)
        if (type == "Unknown" && !randomized)
        {
            if (v.Contains("yealink") || v.Contains("grandstream") || v.Contains("fanvil")) (type, hint) = ("VoIP", $"تلفن ویپ {vendor}");
            else if (v.Contains("hikvision") || v.Contains("dahua") || v.Contains("axis")) (type, hint) = ("Camera", $"دوربین {vendor}");
            else if (v.Contains("mikrotik") || v.Contains("cisco") || v.Contains("ubiquiti") || v.Contains("tp-link") || v.Contains("d-link") || v.Contains("netgear") || v.Contains("aruba") || v.Contains("h3c") || v.Contains("fortinet")) (type, hint) = ("Network", $"تجهیز شبکه {vendor}");
            else if (v.Contains("vmware") || v.Contains("hyper-v") || v.Contains("supermicro") || v.Contains("hpe")) (type, hint) = ("Server", $"سرور / iLO ({vendor})");
            else if (v.Contains("apple")) (type, hint) = ("Mobile-iOS", string.IsNullOrWhiteSpace(hostname) ? "دستگاه اپل (iPhone / Mac)" : hostname);
            else if (v.Contains("samsung") || v.Contains("xiaomi") || v.Contains("huawei") || v.Contains("honor") || v.Contains("oppo") || v.Contains("realme") || v.Contains("oneplus") || v.Contains("motorola"))
                (type, hint) = ("Mobile-Android", string.IsNullOrWhiteSpace(hostname) ? $"موبایل {vendor}" : ExtractReadableMobileModel(hostname));
            else if (v.Contains("canon") || v.Contains("epson") || v.Contains("brother") || v.Contains("kyocera") || v.Contains("zebra") || v.Contains("xerox")) (type, hint) = ("Printer", $"پرینتر/اسکنر {vendor}");
            else if (v.Contains("intel") || v.Contains("realtek") || v.Contains("dell") || v.Contains("hp") || v.Contains("lenovo") || v.Contains("asus") || v.Contains("gigabyte") || v.Contains("msi") || v.Contains("acer") || v.Contains("biostar") || v.Contains("asrock"))
                (type, hint) = ("Windows", string.IsNullOrWhiteSpace(hostname) ? $"رایانه / مادربرد ({vendor})" : hostname);
        }

        // 5) Subnet hint & randomized fallback
        if (type == "Unknown" && !string.IsNullOrWhiteSpace(subnetCategoryHint) && subnetCategoryHint != "Unknown")
            (type, hint) = (subnetCategoryHint, string.IsNullOrWhiteSpace(fingerprintBanner) ? $"تجهیز در زون {subnetCategoryHint}" : fingerprintBanner);

        if (type == "Unknown" && randomized)
            (type, hint) = ("Mobile-RandomMAC", string.IsNullOrWhiteSpace(hostname) ? "موبایل/تبلت با قابلیت مک تصادفی فعال" : $"{hostname} (مک تصادفی)");

        if (string.IsNullOrWhiteSpace(hint) && !string.IsNullOrWhiteSpace(fingerprintBanner))
            hint = fingerprintBanner.Trim();

        return new MacAnalysisResult(mac, true, randomized, vendor, type, hint);
    }

    private static string ExtractReadableMobileModel(string hostname)
    {
        var h = hostname.Trim();
        return h.StartsWith("SM-", StringComparison.OrdinalIgnoreCase) ? $"Samsung {h.ToUpperInvariant()}" : h;
    }
}
