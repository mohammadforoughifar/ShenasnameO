using Shenasname.Core.DTOs;

namespace Shenasname.Web.Components.Shared;

public static class NetworkUi
{
    public static string RadarStatusFa(string? status) => status switch
    {
        "Authorized" => "مجاز",
        "Guest" => "مهمان موقت",
        "Blocked" => "بلاک‌شده",
        "IpMismatch" => "مغایرت IP",
        _ => "ناشناس (Rogue)"
    };

    public static string RadarStatusBadge(string? status) => status switch
    {
        "Authorized" => "bg-label-success",
        "Guest" => "bg-label-info",
        "Blocked" => "bg-label-dark",
        "IpMismatch" => "bg-label-warning",
        _ => "bg-label-danger"
    };

    public static string DeviceTypeFa(string? type) => type switch
    {
        "Mobile-iOS" => "موبایل/تبلت اپل",
        "Mobile-Android" => "موبایل اندروید",
        "Mobile-RandomMAC" => "موبایل (MAC تصادفی)",
        "Mobile" => "موبایل",
        "Laptop" => "لپ‌تاپ",
        "Windows" => "سیستم ویندوزی",
        "Server" => "سرور / مجازی‌ساز",
        "Camera" => "دوربین / NVR",
        "VoIP" => "تلفن VoIP",
        "Printer" => "پرینتر / اسکنر",
        "Network" => "تجهیز شبکه",
        "IoT" => "تجهیز IoT",
        "Tablet" => "تبلت",
        _ => "نامشخص"
    };

    public static string DeviceIcon(string? type) => type switch
    {
        "Mobile-iOS" or "Mobile-Android" or "Mobile-RandomMAC" or "Mobile" => "ti-device-mobile",
        "Laptop" or "Tablet" => "ti-device-laptop",
        "Windows" => "ti-device-desktop",
        "Server" => "ti-server-2",
        "Camera" => "ti-video",
        "VoIP" => "ti-phone-call",
        "Printer" => "ti-printer",
        "Network" => "ti-router",
        "IoT" => "ti-cpu",
        _ => "ti-help-hexagon"
    };

    public static string IpCellClass(IpAddressState state) => state switch
    {
        IpAddressState.RegisteredAndActive => "ip-active",
        IpAddressState.RegisteredOffline => "ip-offline",
        IpAddressState.UnregisteredActive => "ip-rogue",
        IpAddressState.GatewayOrReserved => "ip-gateway",
        IpAddressState.ManualReserved => "ip-reserved",
        _ => "ip-free"
    };

    public static string IpStateFa(IpAddressState state) => state switch
    {
        IpAddressState.RegisteredAndActive => "ثبت‌شده و فعال",
        IpAddressState.RegisteredOffline => "ثبت‌شده (آفلاین)",
        IpAddressState.UnregisteredActive => "فعال اما ثبت‌نشده!",
        IpAddressState.GatewayOrReserved => "گیت‌وی / رزرو سیستمی",
        IpAddressState.ManualReserved => "رزرو دستی",
        _ => "آزاد"
    };

    public static string CategoryFa(IpCategory cat) => cat switch
    {
        IpCategory.Computers => "سیستم‌ها و کلاینت‌ها",
        IpCategory.VoipPhones => "تلفن‌های VoIP",
        IpCategory.CctvCameras => "دوربین و NVR",
        IpCategory.ServersAndIlo => "سرورها و iLO",
        IpCategory.NetworkAndPrinters => "شبکه و پرینتر",
        _ => "سفارشی"
    };

    public static string NodeIcon(string? type) => type switch
    {
        "switch" => "ti-switch-3",
        "ups" => "ti-battery-charging",
        "mikrotik" => "ti-access-point",
        "camera" => "ti-video",
        "nvr" => "ti-device-tv",
        "server" => "ti-server-2",
        "printer" => "ti-printer",
        "voip" => "ti-phone-call",
        _ => "ti-device-desktop"
    };

    public static string TopologyStatusFa(string? status) => status switch
    {
        "Online" => "آنلاین و پایدار",
        "CascadedOffline" => "قطع زنجیره‌ای (والد آفلاین)",
        "Offline" => "آفلاین / عدم پاسخ",
        _ => "نامشخص"
    };

    /// <summary>Returns (barsLit 0..5, cssClassSuffix) from dBm signal strength.</summary>
    public static (int Lit, string Tone) SignalBars(int? dbm)
    {
        if (!dbm.HasValue) return (0, "bad");
        var s = dbm.Value;
        var lit = s >= -55 ? 5 : s >= -62 ? 4 : s >= -68 ? 3 : s >= -75 ? 2 : 1;
        var tone = s >= -62 ? "good" : s >= -70 ? "mid" : "bad";
        return (lit, tone);
    }
}
