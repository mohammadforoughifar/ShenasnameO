namespace Shenasname.Core.Security;

/// <summary>
/// Single source of truth for every permission in the system.
/// Used by: policy registration (Program.cs), navigation menu, page [Authorize(Policy = ...)],
/// server-side service guards (ICurrentUserContext.EnsurePermissionAsync) and the user-management matrix.
/// Fixes the dual-list drift in the legacy system (AppPermissions vs UsersManagement vs MainLayout).
/// </summary>
public static class AppPermissions
{
    // Dashboard & Calendar
    public const string ViewDashboard = "ViewDashboard";
    public const string ViewCalendar = "ViewCalendar";
    public const string ManageCalendar = "ManageCalendar";

    // Clients & Hardware
    public const string ViewComputers = "ViewComputers";
    public const string ManageComputers = "ManageComputers";
    public const string DeleteComputers = "DeleteComputers";
    public const string ViewHardwareReports = "ViewHardwareReports";
    public const string ViewSecurityCenter = "ViewSecurityCenter";
    public const string ViewHardwareAlerts = "ViewHardwareAlerts";
    public const string ApproveHardwareAlerts = "ApproveHardwareAlerts";
    public const string ViewClientIntelligence = "ViewClientIntelligence";
    public const string ViewLifecycle = "ViewLifecycle";

    // Software licenses
    public const string ViewSoftwareLicenses = "ViewSoftwareLicenses";
    public const string ManageSoftwareLicenses = "ManageSoftwareLicenses";

    // Network & IPAM
    public const string ViewNetworkRadar = "ViewNetworkRadar";
    public const string ManageNetworkRadar = "ManageNetworkRadar";
    public const string ViewIpam = "ViewIpam";
    public const string ManageIpam = "ManageIpam";
    public const string ViewSwitches = "ViewSwitches";
    public const string ManageSwitches = "ManageSwitches";
    public const string ViewMikrotik = "ViewMikrotik";
    public const string ViewTopology = "ViewTopology";

    // Datacenter, Vault & Firewall
    public const string ViewDatacenter = "ViewDatacenter";
    public const string ManageDatacenter = "ManageDatacenter";
    public const string ViewVault = "ViewVault";
    public const string ManageVault = "ManageVault";
    public const string ViewSophos = "ViewSophos";

    // Printers, VoIP & UPS
    public const string ViewPrinters = "ViewPrinters";
    public const string ManagePrinters = "ManagePrinters";
    public const string DeletePrinters = "DeletePrinters";
    public const string ViewVoip = "ViewVoip";
    public const string ManageVoip = "ManageVoip";
    public const string ViewUps = "ViewUps";
    public const string ManageUps = "ManageUps";

    // CCTV & NVR
    public const string ViewCctv = "ViewCctv";
    public const string ManageCctv = "ManageCctv";
    public const string ViewCctvDiscovery = "ViewCctvDiscovery";

    // Org, Audit, Users & AI
    public const string ViewOrgDirectory = "ViewOrgDirectory";
    public const string ManageOrgDirectory = "ManageOrgDirectory";
    public const string ViewAuditLogs = "ViewAuditLogs";
    public const string ManageAuditLogs = "ManageAuditLogs";
    public const string ManageUsers = "ManageUsers";
    public const string UseCopilot = "UseCopilot";

    public sealed record PermissionDefinition(string Key, string Title, string Category, bool IsMenuLevel);

    public static readonly IReadOnlyList<PermissionDefinition> All =
    [
        new(ViewDashboard, "مشاهده داشبورد مدیریتی", "عمومی و داشبورد", true),
        new(ViewCalendar, "مشاهده تقویم و تسک‌ها", "عمومی و داشبورد", true),
        new(ManageCalendar, "مدیریت رویدادها و ارجاع بدون تایید", "عمومی و داشبورد", false),
        new(UseCopilot, "دسترسی به دستیار هوشمند (AI Copilot)", "عمومی و داشبورد", false),

        new(ViewComputers, "مشاهده لیست کلاینت‌ها و شناسنامه سیستم‌ها", "کلاینت‌ها و سخت‌افزار", true),
        new(ManageComputers, "ویرایش مالک، واحد سازمانی و کنترل از راه دور (Restart/Lock)", "کلاینت‌ها و سخت‌افزار", false),
        new(DeleteComputers, "حذف کلاینت‌ها از پایگاه داده", "کلاینت‌ها و سخت‌افزار", false),
        new(ViewClientIntelligence, "بررسی هوشمند سیستم‌ها", "کلاینت‌ها و سخت‌افزار", true),
        new(ViewHardwareReports, "مشاهده سلامت سخت‌افزار و دیسک", "کلاینت‌ها و سخت‌افزار", true),
        new(ViewSecurityCenter, "مشاهده مرکز امنیت کلاینت‌ها", "کلاینت‌ها و سخت‌افزار", true),
        new(ViewHardwareAlerts, "مشاهده هشدار جابه‌جایی قطعات", "کلاینت‌ها و سخت‌افزار", true),
        new(ApproveHardwareAlerts, "تایید یا رد جابه‌جایی قطعات سخت‌افزاری", "کلاینت‌ها و سخت‌افزار", false),
        new(ViewLifecycle, "مشاهده پیش‌بینی استهلاک و چرخه عمر", "کلاینت‌ها و سخت‌افزار", true),

        new(ViewSoftwareLicenses, "مشاهده لایسنس نرم‌افزارها", "لایسنس‌ها", true),
        new(ManageSoftwareLicenses, "مدیریت استخر، تخصیص و خرید لایسنس‌ها", "لایسنس‌ها", false),

        new(ViewNetworkRadar, "مشاهده رادار شبکه (آنلاین/ناشناس)", "شبکه، IPAM و ارتباطات", true),
        new(ManageNetworkRadar, "تایید/بلاک دستگاه‌های کشف‌شده در رادار", "شبکه، IPAM و ارتباطات", false),
        new(ViewIpam, "مشاهده مدیریت آی‌پی‌ها (IPAM)", "شبکه، IPAM و ارتباطات", true),
        new(ManageIpam, "مدیریت رنج‌های ساب‌نت و رزرو IP", "شبکه، IPAM و ارتباطات", false),
        new(ViewSwitches, "مشاهده سوئیچ‌های شبکه", "شبکه، IPAM و ارتباطات", true),
        new(ManageSwitches, "مدیریت سوئیچ‌ها، پورت‌ها و Uplink", "شبکه، IPAM و ارتباطات", false),
        new(ViewMikrotik, "مشاهده آنتن‌ها و تجهیزات میکروتیک", "شبکه، IPAM و ارتباطات", true),
        new(ViewTopology, "مشاهده توپولوژی و نقشه تعاملی شبکه", "شبکه، IPAM و ارتباطات", true),

        new(ViewDatacenter, "مشاهده دیتاسنتر، ESXi و سرویس‌ها", "مرکز داده و امنیت", true),
        new(ManageDatacenter, "مدیریت سرورهای مجازی و سرویس‌های دیتاسنتر", "مرکز داده و امنیت", false),
        new(ViewVault, "مشاهده و نمایش رمزهای عبور خزانه (Vault)", "مرکز داده و امنیت", true),
        new(ManageVault, "افزودن، ویرایش و حذف رمزهای عبور خزانه", "مرکز داده و امنیت", false),
        new(ViewSophos, "مشاهده مانیتور فایروال‌های Sophos", "مرکز داده و امنیت", true),

        new(ViewPrinters, "مشاهده پرینترها و سطح تونر", "پرینتر، تلفن و تغذیه", true),
        new(ManagePrinters, "افزودن و مدیریت پرینترها", "پرینتر، تلفن و تغذیه", false),
        new(DeletePrinters, "حذف پرینترها", "پرینتر، تلفن و تغذیه", false),
        new(ViewVoip, "مشاهده تلفن‌ها و داخلی‌های VoIP", "پرینتر، تلفن و تغذیه", true),
        new(ManageVoip, "مدیریت تخصیص داخلی‌های VoIP", "پرینتر، تلفن و تغذیه", false),
        new(ViewUps, "مشاهده دستگاه‌ها و باتری‌های UPS", "پرینتر، تلفن و تغذیه", true),
        new(ManageUps, "مدیریت UPSها و ثبت اسقاط باتری", "پرینتر، تلفن و تغذیه", false),

        new(ViewCctv, "مشاهده دوربین‌های سازمانی و گمرک و NVR", "نظارت تصویری", true),
        new(ManageCctv, "مدیریت و بارگذاری اکسل دوربین‌ها و NVR", "نظارت تصویری", false),
        new(ViewCctvDiscovery, "اسکن و کشف خودکار دوربین‌ها", "نظارت تصویری", true),

        new(ViewOrgDirectory, "مشاهده چارت سازمانی و پرسنل", "مدیریت، ممیزی و کاربران", true),
        new(ManageOrgDirectory, "مدیریت و تایید تغییرات چارت سازمانی", "مدیریت، ممیزی و کاربران", false),
        new(ViewAuditLogs, "مشاهده گزارش وقایع (Audit Trail)", "مدیریت، ممیزی و کاربران", true),
        new(ManageAuditLogs, "پاک‌سازی لاگ‌های قدیمی (با حفظ حداقل ۳۰ روز)", "مدیریت، ممیزی و کاربران", false),
        new(ManageUsers, "مدیریت کاربران و سطوح دسترسی", "مدیریت، ممیزی و کاربران", true),
    ];

    private static readonly HashSet<string> ValidKeys = All.Select(p => p.Key).ToHashSet(StringComparer.Ordinal);

    public static bool IsValid(string? key) => key is not null && ValidKeys.Contains(key);

    public static IEnumerable<IGrouping<string, PermissionDefinition>> ByCategory() =>
        All.GroupBy(p => p.Category);

    public static string TitleOf(string key) =>
        All.FirstOrDefault(p => p.Key == key)?.Title ?? key;
}

public static class AppClaimTypes
{
    public const string Permission = "shenasname:permission";
    public const string Department = "shenasname:department";
    public const string UserId = "shenasname:user_id";
    public const string AuthSource = "shenasname:auth_source";
}
