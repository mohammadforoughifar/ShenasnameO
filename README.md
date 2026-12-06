# سامانه پایش هوشمند فناوری اطلاعات و ارتباطات — شناسنامه تجهیزات (Shenasname)

بازسازی امن، تمیز و مرحله‌ای «سامانه شناسنامه تجهیزات و کلاینت‌ها» (شرکت عقاب افشان) روی **.NET 10 LTS + Blazor Server + EF Core 10** با حفظ ظاهر و فرم‌های **Vuexy RTL** و رفع کامل یافته‌های بحرانی ممیزی امنیتی (`ShenasnameO_Review.md`).

---

## ۱. وضعیت تحویل (فاز ۱ کامل + فاز ۲ گروه‌های ۱ شبکه و ۲ دیتاسنتر/امنیت تحویل‌شده)

| بخش | مسیر | وضعیت |
|---|---|---|
| ورود دو حالته (AD دامین / لوکال دمو) + خروج POST با Antiforgery | `/login` | ✅ کامل |
| داشبورد مدیریتی زنده (۶ ویجت، نمودارهای Chart.js محلی، بروزرسانی خودکار ۶۰ ثانیه) | `/` | ✅ کامل |
| شناسنامه کلاینت‌ها و سرورها (جستجوی Debounce، فیلتر واحد/آنلاین/امنیت/فاقد کد، نمای جدولی و کارتی، خروجی Excel) | `/computers` | ✅ کامل |
| برچسب QR/بارکد محلی با تنظیمات میلی‌متر و فونت (بدون ارسال داده به سرویس خارجی) + فایل RDP امن | `/computers`، `/computers/{id}/label.svg` | ✅ کامل |
| شناسنامه فنی کامل سیستم (CPU، اسلات‌های RAM، سلامت SMART دیسک، GPU، مانیتور، تجهیزات جانبی، NIC، نرم‌افزارها، سوابق، فرمان‌های کنترلی) | `/computer/{id}` | ✅ کامل |
| کنترل از راه دور امن (Restart / Shutdown / Logoff / Lock) با تایید دومرحله‌ای و ثبت ممیزی | در `/computer/{id}` | ✅ واقعی (WinRM/WMI بدون تزریق PS) + شبیه‌ساز دمو |
| هشدار جابه‌جایی و تحویل قطعات (تایید/رد با یادداشت و ثبت در سوابق شناسنامه) | `/hardware-alerts` | ✅ کامل |
| خزانه امن رمزهای عبور زیرساخت (AES-256-GCM + AAD، احراز هویت مجدد ۵ دقیقه‌ای، نمایش ۱۰ ثانیه‌ای، پاک‌سازی کلیپ‌بورد پس از ۲۵ ثانیه، تولید رمز قوی) | `/infrastructure-vault` | ✅ کامل |
| مدیریت کاربران و ماتریس دسترسی‌ها (منبع واحد ۴۳ مجوز، جلوگیری از حذف آخرین SuperAdmin، ابطال فوری نشست پس از تغییر مجوز) | `/users` | ✅ کامل |
| گزارش جامع وقایع (ماشین زمان تغییرات + نمایشگر Diff مقدار قبلی/جدید، لاگ نشست‌ها، تاریخچه غیرقابل‌حذف پاک‌سازی‌ها با حداقل ۳۰ روز نگهداری) | `/audit-logs` | ✅ کامل |
| دستیار هوشمند ICT (موتور پرسش فارسی روی داده واقعی + مسیریاب Ollama در عملیاتی، Sanitizer سخت‌گیرانه ضد XSS و مجوزمحور) | ویجت شناور | ✅ کامل |
| دریافت گزارش Agent شناسنامه با امضای HMAC-SHA256 و Diff-Sync قطعات | `POST /api/agent/inventory` | ✅ کامل |
| **فاز ۲ — رادار هوشمند شبکه** (۶ تب، KPI، اسکن زنده، تایید دائم/مهمان ≤۳۰ روز، بلاک/آنبلاک، تشخیص IP-Mismatch، همگام‌سازی MAC با شناسنامه، لاگ حضور، لیست مجاز یکپارچه) | `/network-radar` | ✅ کامل (فاز ۲ — گروه ۱) |
| **فاز ۲ — IPAM ماتریسی** (کارت ساب‌نت چندرنجی، ماتریس ۱۶×۱۶ با ۲۵۴ هاست، رزرو/آزادسازی، ویرایشگر ساب‌نت، نمایش داخلی SIP و مالک) | `/ip-management` | ✅ کامل (فاز ۲ — گروه ۱) |
| **فاز ۲ — سوئیچ‌های شبکه** (Core/Dist/Access، گارد ضدحلقه والد، SNMPv2c واقعی با `SharpSnmpLib` + شبیه‌ساز، Community رمزنگاری‌شده AES-256-GCM با AAD، شاسی فیزیکی پورت‌ها/LED/PoE/SFP، همسایه CDP/LLDP، خروجی و ویزارد ایمپورت اکسل ۱۸ ستونه) | `/switches` | ✅ کامل (فاز ۲ — گروه ۱) |
| **فاز ۲ — آنتن‌های MikroTik** (کارت لینک PtP دوسویه، سیگنال/Noise/SNR/CCQ/نرخ Tx-Rx، حفاظت از داده‌های دستی با مودال تایید/رد مغایرت اسکن مجدد) | `/mikrotik-antennas` | ✅ کامل (فاز ۲ — گروه ۱) |
| **فاز ۲ — توپولوژی زنده** (`vis-network` محلی، ۳ نمای Backbone/جامع/رادیویی، تفکیک قطعی ریشه‌ای از قطع زنجیره‌ای با گارد حلقه، بدون یال سرگردان در فیلتر موقعیت) | `/network-topology` | ✅ کامل (فاز ۲ — گروه ۱) |
| **فاز ۲ — نقشه تعاملی کارخانه** (پلان SVG محلی، لینک‌های زنده، درگ‌انددراپ Pointer Events سوئیچ/دوربین و ذخیره مختصات ۰–۱۰۰٪) | `/interactive-map` | ✅ کامل (فاز ۲ — گروه ۱) |
| **فاز ۲ — دیتاسنتر و ESXi** (۶ تب: هاست‌ها، VMها، وب‌سایت‌ها، سرویس‌ها، قفل‌های سخت‌افزاری با هشدار انقضای ۳۰ روزه، دیتابیس‌ها؛ SOAP واقعی VIM25 `/sdk` با صفحه‌بندی ۵۰۰تایی و Logout در `finally`، اکشن‌های Power/Shutdown/Reboot/Suspend، رمز AES-256-GCM با AAD `EsxiHost:{id}`، خروجی اکسل کامل کاتالوگ) | `/datacenter` | ✅ کامل (فاز ۲ — گروه ۲) |
| **فاز ۲ — مانیتور Sophos** (۸ تب: نمای کلی با نمودار ۶/۲۴/۷۲/۱۶۸ ساعته، کاربران Syslog + سوابق ورود/خروج + ثبت خروج دستی، اینترفیس‌ها با نرخ Counter64/32، تانل‌های IPsec، جدول MAC/ARP با ویرایش هویت، ۲۱ سرویس و ۹ لایسنس SFOS، MIBهای تکمیلی HA/دما/فن/PSU/TCP/UDP/Route/WiFi، رویدادها با تایید؛ SNMPv3 USM واقعی + UDP Syslog 5514 با Allowlist آدرس فایروال) | `/sophos-monitor` | ✅ کامل (فاز ۲ — گروه ۲) |
| **فاز ۲ — قوانین سفارشی امنیت و DLP** (سیاست نرم‌افزار نصب‌شده و سرویس/پروسس فعال، جریمه و شدت سفارشی، استثنای واحد و سیستم، ممیزی عمیق زنده WinRM ضدتزریق، آشتی Diff-Aware تخلفات با حفظ `DetectedAtUtc` و عدم پاک‌شدن یافته‌های عمیق در Heartbeat معمولی) | `/security-policies` | ✅ کامل (فاز ۲ — گروه ۲) |
| **فاز ۲ — مرکز امنیت کلاینت‌ها** (نمودار توزیع ریسک، امتیاز ترکیبی پایه + DLP نشت داده/ابر/USB/VPN/ریموت متفرقه + تخلف سیاست‌ها، تایید تک‌تک یافته‌ها، «نادیده‌گیری مبتنی بر امتیاز» ماندگار در دیتابیس با فعال‌سازی مجدد خودکار هنگام افت امتیاز یا ریسک جدید، اجرای Deep Audit زنده) | `/security-center` | ✅ کامل (فاز ۲ — گروه ۲) |
| **فاز ۲ — سلامت سخت‌افزار و گلوگاه‌ها** (۴ تب: سطح‌بندی ناوگان مدرن/استاندارد/منسوخ، گلوگاه‌های دیسک/RAM/حرارتی با رفع و بازگشایی خودکار در صورت تداوم، S.M.A.R.T و فرسودگی NVMe/SSD و دمای ≥۶۰°C و فضای C: <۱۰GB + تاریخچه اسنپ‌شات دیسک، ناهماهنگی منابع با واحدها) | `/hardware-health` | ✅ کامل (فاز ۲ — گروه ۲) |
| ۱۴ مسیر باقی‌مانده فاز ۲ (لایسنس ۴۵ فیلدی، ناوگان/استهلاک، پرینتر SNMP، VoIP/Issabel، UPS/باتری، دوربین/گمرک/NVR/Discovery، چارت پرسنل، تقویم) | منوهای اصلی | 🔒 مسیر و Policy اختصاصی فعال؛ فرم‌ها در گروه‌های ۳ تا ۵ فاز ۲ |

> **کیفیت ساخت:** `dotnet build` (Debug و Release) → **۰ خطا، ۰ هشدار** (حتی هشدار آسیب‌پذیری NuGet ندارد).  
> **تست‌ها:** `dotnet test` → **۷۱ تست پاس‌شده (۰ شکست)** شامل تست واحد امنیتی/شبکه/DLP/تشخیص سخت‌افزار/TLS/Syslog، یکپارچه SQLite فاز ۱ و ۲، و تست سرتاسری HTTP با `WebApplicationFactory`.  
> **Smoke زنده:** `python3 scripts/smoke_http.py` → **۵۹ بررسی HTTP پاس‌شده** (احراز هویت، CSRF، SSR هر ۱۱ صفحه فاز ۲، کنترل نقش admin/noc/viewer، HMAC Agent پایه + DLP/NVMe تا مرکز امنیت و قوانین).

---

## ۲. ساختار پروژه

```text
Shenasname/
├── Shenasname.sln
├── Directory.Build.props          # net10.0، Nullable، NuGetAudit=all/moderate، DebugType=embedded
├── dotnet-tools.json              # dotnet-ef 10.0.15
├── src/
│   ├── Shenasname.Core/           # بدون وابستگی به ASP.NET/EF: موجودیت‌ها، DTOها، قراردادها، AppPermissions، تحلیلگرهای Posture/Diagnostics/Syslog
│   ├── Shenasname.Infrastructure/ # EF Core (SQL Server + SQLite)، Migrations، ممیزی، رمزنگاری AES-GCM، Auth، سرویس‌ها، پروب‌های VIM25/SNMPv3/WinRM، Workerهای Syslog/Polling
│   └── Shenasname.Web/            # Blazor Web App (Interactive Server)، پایپ‌لاین امنیتی، اندپوینت‌ها، کامپوننت‌های Vuexy RTL، wwwroot کاملاً محلی
├── scripts/
│   └── smoke_http.py              # ۵۹ بررسی Smoke سرتاسری HTTP (فقط کتابخانه استاندارد پایتون)
└── tests/
    └── Shenasname.Tests/          # xUnit (۷۱ تست): SecurityUnitTests + ServiceIntegrationTests + Phase2NetworkTests + Phase2DatacenterSecurityTests + WebPipelineIntegrationTests
```

---

## ۳. اجرای سریع در حالت دمو (پیش‌فرض)

نیازمندی: **.NET 10 SDK** (`10.0.x`). هیچ سرویس خارجی، SQL Server یا CDN لازم نیست.

```bash
cd Shenasname
dotnet restore
dotnet run --project src/Shenasname.Web
# سپس باز کنید: http://localhost:5000
```

در حالت دمو:
- دیتابیس **SQLite** در `src/Shenasname.Web/App_Data/shenasname-demo.db` ساخته و با ۱۲ سیستم، ۴ کاربر، ۸ رکورد خزانه (رمزنگاری‌شده)، هشدارهای نمونه، زیرساخت شبکه فاز ۲ (۶ سوئیچ، ۲ UPS، ۶ آنتن PtP، دوربین/NVR/پرینتر/VoIP و ساب‌نت‌های IPAM) و داده‌های دیتاسنتر/امنیت گروه ۲ (۲ هاست ESXi و VMها، ۳ وب‌سایت/سرویس/قفل/دیتابیس، ۲ فایروال `Sophos100`/`Sophos30`، تانل قطع قزوین، ARP غیرمجاز، حمله Brute-Force روی `guest.vendor`، ۵ قانون امنیتی سازمانی، سناریوهای DLP آپلود ۴.۸GB / Psiphon / AnyDesk / Dropbox و دیسک PredFail و NVMe فرسوده ۶۳°C) سید می‌شود. اگر فایل دمو متعلق به طرحواره قدیمی (فاقد `NetworkSwitches` یا `EsxiHosts`) باشد، فقط در حالت دمو به‌صورت خودکار بازسازی می‌شود.
- کلید اصلی خزانه دمو یک بار به‌صورت تصادفی (۳۲ بایت CSPRNG) در `App_Data/vault-demo-v2.key` با مجوز `0600` ساخته می‌شود؛ هیچ کلیدی در سورس هاردکد نشده است.
- کنترل از راه دور، دایرکتوری پرسنل و پروب‌های شبکه، ESXi، Sophos SNMPv3 و Deep Audit WinRM با شبیه‌سازهای امن و تعاملی (تغییر وضعیت روشن/خاموش VM، روند تله‌متری زمان‌محور، یافته‌های ممیزی) پاسخ می‌دهند. در حالت عملیاتی `SnmpNetworkProbeAdapter`، `EsxiVimSoapProbeAdapter`، `SophosSnmpV3ProbeAdapter` و `WindowsDeepSecurityProbeAdapter` جایگزین می‌شوند.

### حساب‌های آزمایشی دمو

| نام کاربری | کلمه عبور | نقش / سطح دسترسی |
|---|---|---|
| `admin` | `Admin@12345` | مدیر ارشد (SuperAdmin) — دسترسی کامل |
| `noc` | `Noc@12345` | کارشناس NOC — داشبورد، کلاینت‌ها، کنترل از راه دور، هشدار قطعات، Copilot + مدیریت رادار/IPAM/سوئیچ/میکروتیک/توپولوژی + عملیات مرکز امنیت کلاینت‌ها و گزارش سخت‌افزار (بدون دسترسی به دیتاسنتر/Sophos و تعریف قانون) |
| `vaultadmin` | `Vault@12345` | مدیر زیرساخت — داشبورد، کلاینت‌ها، خزانه رمزها، لاگ‌ها، Copilot |
| `viewer` | `Viewer@12345` | فقط مشاهده — داشبورد و لیست کلاینت‌ها (برای تست ۴۰۳ و مخفی‌شدن منوها) |

> برای بازنشانی کامل داده‌های دمو، سرور را متوقف کرده و پوشه `src/Shenasname.Web/App_Data` را حذف کنید (این پوشه در `.gitignore` مستثنا شده و وارد گیت نمی‌شود).

---

## ۴. استقرار عملیاتی (SQL Server + Active Directory)

برای تغییر حالت کافی است متغیرهای محیطی زیر را تنظیم کنید (نمونه کامل در `src/Shenasname.Web/appsettings.Production.example.json`):

```bash
export App__Mode="Production"
export App__RequireHttps="true"
export App__BehindProxy="true"
export App__TrustedProxies__0="10.0.0.5"                     # IP معتبر Reverse Proxy / Load Balancer
export ConnectionStrings__DefaultConnection="Server=SQL_HOST;Database=ShenasnameDb;User Id=shenasname_app;Password=...;Encrypt=True;TrustServerCertificate=False"
export ActiveDirectory__Domain="oghab.com"
export ActiveDirectory__RequiredOu="IT"
export Vault__MasterKeyHexV2="$(openssl rand -hex 32)"       # ۶۴ کاراکتر Hex = ۳۲ بایت تصادفی؛ در Secret Manager نگهداری شود
export Security__DataProtectionCertThumbprint="THUMBPRINT"   # گواهی رمزنگاری کلیدهای DataProtection روی دیسک
export Security__FrameAncestors="'self'"
export Agent__SharedKey="MINIMUM_32_CHAR_RANDOM_SECRET"      # یا Agent__Keys__{agentId} به‌ازای هر Agent
```

نکات مهم عملیاتی:
1. **میزبان AD:** احراز هویت دامین از `System.DirectoryServices.AccountManagement` با `Negotiate | Signing | Sealing` استفاده می‌کند و در این نسخه نیازمند میزبانی **Windows Server** عضو دامین است. حساب غیرفعال یا خارج از `OU=IT` رد می‌شود.
2. **Migration خودکار:** در حالت عملیاتی، هنگام استارت‌آپ `Database.MigrateAsync()` اجرا می‌شود. برای اجرای دستی:
   ```bash
   dotnet tool restore
   dotnet tool run dotnet-ef -- database update --project src/Shenasname.Infrastructure --startup-project src/Shenasname.Web
   ```
3. **چرخش کلید خزانه بدون توقف سرویس:** کلید جدید را در `Vault__MasterKeyHexV2` و کلید قبلی را موقتاً در `Vault__LegacyKeyHexV1` قرار دهید. رکوردهای V1 هنگام اولین مشاهده شفافاً به V2 بازرمزنگاری می‌شوند؛ سپس `LegacyKeyHexV1` را حذف کنید.
4. **آداپتر Bizagi:** با تنظیم `ConnectionStrings__BizagiConnection` و در صورت نیاز `Bizagi__UserLookupQuery` (با پارامتر `@u`)، تخصیص خودکار کد پرسنلی/نام از ERP انجام می‌شود؛ اگر ERP در دسترس نباشد، ثبت گزارش Agent متوقف نمی‌شود.
5. **کنترل از راه دور واقعی:** روی Windows Server از WMI/WinRM استفاده می‌شود. در صورت نیاز می‌توان حساب سرویس را از طریق `RemoteManagement__Username` / `RemoteManagement__Password` / `RemoteManagement__Domain` یا مستقیماً با هویت App Pool (Kerberos) تعریف کرد. **هرگز مقدار هاست داخل متن PowerShell درج نمی‌شود**؛ اسکریپت ثابت با `-EncodedCommand` ارسال شده و هدف از متغیر محیطی فرزند خوانده می‌شود.
6. **Ollama (اختیاری):** با `Copilot__ApiUrl="http://OLLAMA_HOST:11434/v1/chat/completions"` و `Copilot__Model="qwen2.5:7b"` مسیریابی نیت سؤالات به Ollama سپرده می‌شود؛ در صورت قطع بودن، موتور محلی فارسی بدون خطا پاسخ می‌دهد.
7. **ESXi / vCenter (VIM25 SOAP):** هاست‌ها را در `/datacenter` ثبت کنید. ارتباط فقط روی TLS 1.2/1.3 با `/sdk` انجام می‌شود و **هیچ‌جا از `DangerousAcceptAnyServerCertificateValidator` استفاده نشده است**. گواهی منقضی/هنوز معتبر نشده/نام میزبان متفاوت همیشه رد می‌شود؛ برای گواهی داخلی یا `SHA-256 Thumbprint` گواهی را پین کنید و یا صراحتاً `AllowSelfSignedCert` آزمایشگاهی را بزنید. همگام‌سازی تکی/گروهی از دکمه‌های صفحه انجام می‌شود (Worker زمان‌بندی‌شده ESXi در این گروه فعال نیست).
8. **Sophos SFOS (SNMPv3 + Syslog):** روی فایروال یک کاربر SNMPv3 فقط‌خواندنی با `SHA256` + `AES128` بسازید و در `/sophos-monitor` ثبت کنید (در صورت عدم تطابق، حداکثر ۸ ترکیب USM استاندارد SFOS به‌ترتیب امن‌ترین امتحان و کشف‌شده ذخیره می‌شود). رمزهای Auth و Priv با AAD جداگانه (`SophosAuth:{id}` و `SophosPriv:{id}`) رمزنگاری می‌شوند. برای فعال‌سازی سرویس‌های پس‌زمینه:
   ```bash
   export SophosPolling__Enabled="true"
   export SophosPolling__IntervalSeconds="60"     # محدوده ۳۰..۳۶۰۰ ثانیه
   export SophosSyslog__Enabled="true"
   export SophosSyslog__UdpPort="5514"            # باز کردن فایروال سیستم‌عامل فقط برای IP فایروال‌ها توصیه می‌شود
   ```
   در SFOS مسیر `System Services > Log Settings > Syslog Servers` را روی IP سرور شناسنامه و پورت UDP `5514` با لاگ‌های Authentication تنظیم کنید. بسته‌های ناشناس بر اساس کش ۳۰ ثانیه‌ای IP فایروال‌ها و اینترفیس‌هایشان حذف می‌شوند؛ ۵ ورود ناموفق در ۲۴ ساعت یک هشدار High ایجاد می‌کند (بدون تکرار در پنجره) و حداکثر ۲۰۰ ردیف تاریخچه به‌ازای هر کاربر نگهداری می‌شود. (شنونده UDP پیاده‌سازی شده است؛ شنونده TCP/TLS Syslog در این گروه وجود ندارد.)
9. **ممیزی عمیق زنده (WinRM):** دکمه «اجرای ممیزی عمیق زنده» در `/security-center` روی Windows Server با همان اسکریپت ثابت `-EncodedCommand` و خواندن هدف/کلیدواژه‌ها صرفاً از متغیرهای محیطی فرزند (با پاک‌سازی متغیرهای محیطی والد) اجرا می‌شود و مهلت اجرا ۲۵ ثانیه است. اعتبار IP/Hostname هم در سرویس و هم در پروب پیش از اجرا بررسی می‌شود. فهرست ادمین‌های مجاز محلی با `SecurityAudit__AllowedLocalAdmins` (پیش‌فرض: `Administrator,Domain Admins,Enterprise Admins,SHENASNAME-IT-Admins`) قابل تنظیم است.
10. **ماتریس دسترسی گروه ۲ (`OperationalAccessGuard`):** مشاهده صفحات با `ViewDatacenter` / `ViewSophos` / `ViewSecurityCenter` / `ViewHardwareReports` کنترل می‌شود. عملیات دیتاسنتر، پایش/تنظیم Sophos و تعریف/استثنای قانون نیازمند `ManageDatacenter` است؛ تایید/نادیده‌گیری هشدار کلاینت و ممیزی زنده با `ManageComputers` یا `ManageDatacenter` و رسیدگی گلوگاه سخت‌افزار با `ApproveHardwareAlerts` یا `ManageComputers` مجاز است.

---

## ۵. پروتکل امن Agent شناسنامه

اندپوینت `POST /api/agent/inventory` دیگر باز و بدون احراز هویت نیست (رفع بحران **C4**):

- **هدرها:**
  - `X-Agent-Id`: شناسه Agent (مثلاً `agent-pc-01`)
  - `X-Agent-Timestamp`: زمان Unix به ثانیه (پنجره مجاز انحراف ساعت: **±۵ دقیقه** — ضد Replay)
  - `X-Agent-Signature`: Base64 از `HMAC-SHA256(key, "{agentId}\n{timestamp}\n{rawBodyBytes}")`
  - `Content-Type: application/json`
- حداکثر حجم بدنه: **۴ مگابایت**؛ محدودیت نرخ: **۱۲۰ درخواست در دقیقه به‌ازای هر IP**.
- اعتبارسنجی `DataAnnotations` + اعتبارسنجی سخت‌گیرانه IP/MAC/Hostname + برش طول فیلدها قبل از ذخیره.
- خطاها عمومی هستند و جزئیات داخلی سرور یا Connection String فاش نمی‌شود.
- **فیلدهای اختیاری گروه ۲ (سازگار با Agent قدیمی v1):**
  - `security`: `isRdpEnabled`, `activeCloudStorages`, `activeVirtualEnvironments`, `activeVpnTools`, `totalBytesSentToday`, `suspiciousUploadDetected`, `suspiciousProcessesInfo`, `connectedUsbDrivesCount`, `runningProcessesCsv` (تطبیق پروسس فعال با قوانین `ServiceOrProcess`).
  - `diagnostics`: `systemDriveFreeGb`, `systemDriveFreePercent`, `disks[]` (`deviceId`, `friendlyName`, `mediaType`, `model`, `sizeGb`, `healthStatus`, `predictFailure`, `wearPercent`, `estimatedLifeRemaining`, `temperatureCelsius`, `readErrorsTotal`, `writeErrorsTotal`, `isBootDrive`).
  - با هر گزارش، موتور `SecurityEvaluationEngine` به‌صورت Diff-Aware تخلفات سیاست‌ها، آسیب‌پذیری‌ها (با حفظ تایید اپراتور و شناسه/زمان تشخیص) و گلوگاه‌های سخت‌افزاری را آشتی می‌دهد و اسنپ‌شات سلامت دیسک را ذخیره می‌کند.

نمونه ارسال در PowerShell کلاینت:

```powershell
$agentId = "agent-pc-01"
$key     = [Text.Encoding]::UTF8.GetBytes($env:SHENASNAME_AGENT_KEY)
$body    = [Text.Encoding]::UTF8.GetBytes(($report | ConvertTo-Json -Depth 6 -Compress))
$ts      = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString()
$prefix  = [Text.Encoding]::UTF8.GetBytes("$agentId`n$ts`n")
$hmac    = [System.Security.Cryptography.HMACSHA256]::new($key)
$sig     = [Convert]::ToBase64String($hmac.ComputeHash($prefix + $body))

Invoke-RestMethod -Uri "https://shenasname.oghab.com/api/agent/inventory" -Method Post `
  -ContentType "application/json" -Body $body `
  -Headers @{ "X-Agent-Id" = $agentId; "X-Agent-Timestamp" = $ts; "X-Agent-Signature" = $sig }
```

---

## ۶. نگاشت رفع یافته‌های ممیزی امنیتی

| کد ممیزی | رفع انجام‌شده در بازسازی |
|---|---|
| **C1** کلید ثابت AES رمزها | AES-256-GCM با کلید نسخه‌دار + AAD (`Id + Username`)، کلید الزامی از محیط در عملیاتی، رد صریح کلید ضعیف قدیمی، بازرمزنگاری شفاف V1→V2 |
| **C2** باز بودن مدیریت کاربران / مجوزهای ناسازگار | یک کاتالوگ واحد (`AppPermissions.All` با ۴۳ مجوز یکتا)، ثبت خودکار Policy، `[Authorize(Policy=...)]` روی تمام صفحات + `EnsurePermissionAsync` در تمام سرویس‌ها + جلوگیری از قفل‌شدن آخرین SuperAdmin + ابطال کوکی با `AccessFingerprint` |
| **C3** احراز هویت مجدد خزانه با کاربر دلخواه | احراز هویت مجدد صرفاً با نام کاربری لاگین‌شده جاری (`shenasname:username`)، قفل ۵ دقیقه‌ای، مسدودسازی ۵ تلاش ناموفق، لاگ مشاهده/کپی |
| **C4** API باز Agent و افشای خطا | HMAC-SHA256 + پنجره زمانی ±۵ دقیقه + اعتبارسنجی DTO و شبکه + محدودیت حجم/نرخ + خطاهای عمومی |
| **C5** تزریق PowerShell / RCE | حذف کامل Interpolation هاست در اسکریپت؛ اسکریپت ثابت EncodedCommand + ارسال هدف از env + `IPAddress.TryParse`/Hostname سخت‌گیرانه + رد IPv4 عددی نامعتبر + لیست سفید ۴ اکشن |
| **C6** XSS در Copilot و `eval` | `HtmlSanitizer 11.0.75` با لیست سفید تگ‌های متنی، عدم خروج مقدار پایگاه داده به HTML خام، حذف `eval`، پرسش‌های مجوزمحور، هیچ دسترسی به رمزهای خزانه |
| **H7 / H8** ترتیب میدل‌ور، کوکی، خروج GET، هدرها | `ForwardedHeaders → HSTS/HTTPS → Static → RateLimit → AuthN → AuthZ → Antiforgery`، خروج POST، CSRF روی ورود/خروج، بررسی `returnUrl` محلی، RateLimit ورود (۶ در دقیقه)، CSP بدون `unsafe-eval` |
| **M9 و کارایی** | `AsSplitQuery` در جزئیات سیستم، Diff-Sync قطعات با `Signature` (حذف چرخه Delete-All/Re-Insert)، ایندکس‌های کامل، زمان یکپارچه UTC→UTC+03:30→جلالی، ممیزی کاربر واقعی در Circuit با ماسک رازها و ثبت ID واقعی پس از Save |
| **نشت QR خارجی** | حذف `api.qrserver.com` و تولید کاملاً محلی QR با `QRCoder` |
| **وابستگی CDN** | بومی‌سازی `Chart.js` و `vis-network` در `wwwroot/lib` تا در شبکه بسته سازمانی بدون اینترنت کار کند |

---

## ۷. دستورهای توسعه و تست

```bash
# بیلد کل سولوشن
dotnet build Shenasname.sln

# اجرای همه تست‌ها (۷۱ تست)
dotnet test Shenasname.sln

# اجرای Smoke سرتاسری روی سرور در حال اجرا
python3 scripts/smoke_http.py http://127.0.0.1:5000

# بیلد/تست در محیط‌های کم‌حافظه (مثل Sandbox ۲ گیگابایتی): اجرای تک‌نخی بدون نودهای مقیم MSBuild/Roslyn
DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1 dotnet test Shenasname.sln --no-restore \
  -m:1 -nodeReuse:false -p:UseSharedCompilation=false

# افزودن Migration جدید (SQL Server)
dotnet tool restore
dotnet tool run dotnet-ef -- migrations add <MigrationName> \
  --project src/Shenasname.Infrastructure --startup-project src/Shenasname.Web
```

---

## ۸. نقشه راه فاز ۲

ترتیب بازسازی ماژول‌ها (با حفظ دقیق فرم‌های استخراج‌شده از سورس دی‌کامپایل‌شده):
1. **شبکه و ارتباطات — ✅ تحویل‌شده:** رادار شبکه، مدیریت IPAM، سوئیچ‌ها (SNMPv2c با `SharpSnmpLib`)، آنتن‌های میکروتیک، توپولوژی و نقشه تعاملی (`vis-network` محلی). Migration عملیاتی: `20261206051849_Phase2_NetworkInfrastructure`.
2. **مرکز داده و امنیت — ✅ تحویل‌شده:** دیتاسنتر/ESXi (VIM25 SOAP + کاتالوگ وب‌سایت/سرویس/قفل/DB)، مانیتور Sophos (SNMPv3 SFOS + UDP Syslog 5514)، قوانین سفارشی امنیت/DLP + ممیزی عمیق WinRM، مرکز امنیت کلاینت‌ها با نادیده‌گیری ماندگار امتیازمحور، سلامت دیسک/سخت‌افزار و گلوگاه‌ها. Migration عملیاتی: `20261206071800_Phase2_DatacenterSecurity`.
3. **دارایی‌ها و ناوگان:** لایسنس نرم‌افزارها (۴۵ فیلد — رمزنگاری `AccessPassword` با همان سرویس AES-GCM خزانه)، بررسی هوشمند و پیشنهاد خرید، پیش‌بینی استهلاک، پرینترها (SNMP toner)، تلفن‌های VoIP (Issabel/AMI).
4. **نظارت تصویری و تغذیه:** دوربین‌ها، دوربین‌های گمرک، NVR، اسکن خودکار ONVIF/RTSP، دستگاه‌ها و باتری‌های UPS.
5. **سازمان و بهره‌وری:** مدیریت پرسنل و چارت سازمانی (همگام‌سازی Bizagi/HR)، لایوت واحدها، تقویم هوشمند و ارجاع تسک‌ها (با Migration استاندارد به‌جای `CREATE TABLE` زمان اجرا).
