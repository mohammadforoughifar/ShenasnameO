namespace Shenasname.Web.Components.Shared;

/// <summary>Shared Persian label &amp; Vuexy badge mappings for Phase 2 Group 2 pages.</summary>
public static class Group2Ui
{
    public static string SeverityBadge(string? sev) => sev switch
    {
        "Critical" => "bg-label-danger",
        "High" => "bg-label-warning",
        "Medium" => "bg-label-info",
        "Low" => "bg-label-secondary",
        "Warning" => "bg-label-warning",
        "Info" => "bg-label-info",
        _ => "bg-label-secondary"
    };

    public static string SeverityFa(string? sev) => sev switch
    {
        "Critical" => "بحرانی",
        "High" => "زیاد",
        "Medium" => "متوسط",
        "Low" => "کم",
        "Warning" => "هشدار",
        "Info" => "اطلاعاتی",
        _ => sev ?? "---"
    };

    public static string RiskBadge(int score) => score >= 80 ? "bg-label-success" : score >= 60 ? "bg-label-warning" : "bg-label-danger";
    public static string ProgressColor(int pct) => pct >= 85 ? "bg-danger" : pct >= 70 ? "bg-warning" : "bg-success";
    public static string ScoreProgressColor(int score) => score >= 80 ? "bg-success" : score >= 60 ? "bg-warning" : "bg-danger";

    public static string PowerBadge(string? state) => state switch
    {
        "poweredOn" => "bg-label-success",
        "suspended" => "bg-label-warning",
        _ => "bg-label-secondary"
    };

    public static string PowerFa(string? state) => state switch
    {
        "poweredOn" => "روشن",
        "suspended" => "معلق (Suspended)",
        _ => "خاموش"
    };

    public static string SmartBadge(string? status) => status switch
    {
        "PredFail" or "Unhealthy" or "Bad" or "Fail" => "bg-label-danger",
        "Warning" => "bg-label-warning",
        "OK" or "Healthy" or "Good" => "bg-label-success",
        _ => "bg-label-secondary"
    };

    public static string CategoryFa(string? cat) => cat switch
    {
        "Antivirus" => "آنتی‌ویروس",
        "ConfigRisk" => "پیکربندی ناامن",
        "Exfiltration" => "نشت داده / آپلود مشکوک",
        "DlpCloud" => "فضای ابری (DLP)",
        "DlpUsb" => "حافظه USB",
        "UnauthorizedApp" => "نرم‌افزار غیرمجاز",
        "ProxyVpn" => "پروکسی / VPN",
        "IpsecDown" => "قطعی تانل IPSec",
        "IpsecUp" => "اتصال تانل IPSec",
        "ServiceDown" => "توقف سرویس فایروال",
        "ServiceUp" => "شروع سرویس فایروال",
        "Interface" => "لینک اینترفیس",
        "System" => "وضعیت فایروال",
        "Auth" => "احراز هویت",
        _ when cat?.StartsWith("Policy:", StringComparison.Ordinal) == true => $"سیاست: {PolicyCategoryFa(cat[7..])}",
        _ => cat ?? "---"
    };

    public static string PolicyCategoryFa(string? cat) => cat switch
    {
        "CustomSoftware" => "نرم‌افزار ممنوعه",
        "CustomService" => "سرویس/پروسس فعال",
        "LocalAdmin" => "ادمین محلی غیرمجاز",
        "ProxyVpn" => "پروکسی / VPN",
        "SmbV1" => "پروتکل SMBv1",
        "GuestAccount" => "حساب Guest",
        "PatchLag" => "عقب‌ماندگی پچ",
        "SuspiciousTask" => "تسک مشکوک",
        _ => cat ?? "---"
    };

    public static string BottleneckTypeFa(string? type) => type switch
    {
        "StorageBottleneck" => "گلوگاه دیسک / ذخیره‌ساز",
        "RamBottleneck" => "گلوگاه حافظه RAM",
        "ThermalBottleneck" => "گلوگاه حرارتی",
        "CpuBottleneck" => "گلوگاه پردازنده",
        _ => type ?? "---"
    };

    public static string RoleBadge(string? role) => role switch
    {
        "WAN" => "bg-label-danger",
        "LAN" => "bg-label-success",
        "DMZ" => "bg-label-warning",
        "HA" => "bg-label-info",
        _ => "bg-label-secondary"
    };
}
