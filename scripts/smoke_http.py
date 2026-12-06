#!/usr/bin/env python3
"""End-to-end HTTP smoke verification for Shenasname (Phase 1 + Phase 2 Group 1 & Group 2).
Usage: python3 scripts/smoke_http.py [http://127.0.0.1:5000]
Uses only Python stdlib. Exits non-zero on the first failed check.
"""
import urllib.request, urllib.parse, http.cookiejar, urllib.error, re, json, hmac, hashlib, base64, time, sys

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
AGENT_SECRET = b"local-dev-agent-hmac-key-2026-test-only"
PASSED = 0


def client():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check(label, cond, extra=""):
    global PASSED
    print(f"[{'PASS' if cond else 'FAIL'}] {label} {extra}")
    if not cond:
        raise SystemExit(f"Smoke check failed: {label}")
    PASSED += 1


def login(username, password):
    op = client()
    html = op.open(BASE + "/login").read().decode("utf-8")
    tok = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', html).group(1)
    data = urllib.parse.urlencode({
        "Username": username, "Password": password, "ReturnUrl": "/", "__RequestVerificationToken": tok
    }).encode()
    req = urllib.request.Request(BASE + "/account/login", data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    return op, op.open(req).read().decode("utf-8")


op_nr = urllib.request.build_opener(NoRedirect)
try:
    op_nr.open(BASE + "/")
    check("Unauth / redirects to /login", False)
except urllib.error.HTTPError as e:
    check("Unauth / redirects to /login", e.code == 302 and "/login" in e.headers.get("Location", ""), f"({e.code})")

op0 = client()
html = op0.open(BASE + "/login").read().decode("utf-8")
m = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', html)
check("GET /login 200 + antiforgery token", m is not None and "سامانه جامع فناوری اطلاعات" in html)

try:
    req = urllib.request.Request(BASE + "/account/login", data=b"Username=admin&Password=Admin%4012345", method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    op_nr.open(req)
    check("Login without CSRF blocked (400)", False)
except urllib.error.HTTPError as e:
    check("Login without CSRF blocked (400)", e.code == 400, f"({e.code})")

op, dash = login("admin", "Admin@12345")
check("Admin login + GET / dashboard SSR", "داشبورد مدیریتی پایش هوشمند" in dash and "عقاب افشان" in dash)

resp = op.open(BASE + "/login")
check("Security headers (CSP, nosniff)",
      resp.headers.get("X-Content-Type-Options") == "nosniff" and "object-src 'none'" in (resp.headers.get("Content-Security-Policy") or ""))

# ---- Phase 1 pages ----
for path, marker in [
    ("/computers", "شناسنامه کلاینت‌ها و سرورها"),
    ("/computer/1", "PC-ICT-01"),
    ("/infrastructure-vault", "خزانه امن رمزهای عبور"),
    ("/users", "مدیریت کاربران و سطوح دسترسی"),
    ("/audit-logs", "Audit Trail"),
    ("/hardware-alerts", "هشدار جابه‌جایی و تحویل"),
]:
    body = op.open(BASE + path).read().decode("utf-8")
    check(f"Admin GET {path}", marker in body)

r = op.open(BASE + "/computers/1/rdp")
rdp_body = r.read().decode("utf-8")
check("RDP download", "application/x-rdp" in (r.headers.get("Content-Type") or "") and "full address:s:170.10.0.21:3389" in rdp_body)

r = op.open(BASE + "/computers/1/label.svg?name=PC-ICT-01&ip=170.10.0.21&department=ICT")
svg = r.read().decode("utf-8")
check("Local QR label SVG", "image/svg+xml" in (r.headers.get("Content-Type") or "") and "<svg" in svg and "PC-ICT-01" in svg)

r = op.open(BASE + "/computers/export/excel")
xlsx = r.read()
check("Computers Excel export (.xlsx)", xlsx[:2] == b"PK" and len(xlsx) > 3000, f"({len(xlsx)} bytes)")

# ---- Phase 2 Group 1 pages (full SSR data + no PhaseRoadmap placeholder) ----
for path, markers in [
    ("/network-radar", ["رادار هوشمند شبکه، کشف دستگاه‌های ناشناس و پایش آنلاین/آفلاین"]),
    ("/ip-management", ["مرکز جامع مانیتورینگ ماتریسی شبکه و منابع مخابرات", "170.10.0", "ipam-grid"]),
    ("/switches", ["مدیریت سوئیچ‌های شبکه و ستون فقرات", "SW-CORE-01", "SW-DIST-02", "پنل پورت‌ها", "قطع زنجیره‌ای"]),
    ("/mikrotik-antennas", ["پایش آنتن‌ها و لینک‌های رادیویی MikroTik", "MT-HQ-01A", "OGHAB-HQ-PLANT"]),
    ("/network-topology", ["توپولوژی زنده شبکه و تحلیل علت ریشه‌ای", "mainTopologyCanvas", "تحلیل علت ریشه‌ای"]),
    ("/interactive-map", ["نقشه تعاملی دوربین‌ها و زیرساخت کارخانه", "factoryMapCanvas", 'data-map-node="sw_']),
]:
    body = op.open(BASE + path).read().decode("utf-8")
    check(f"Admin GET {path} (SSR data, no placeholder)",
          all(mk in body for mk in markers) and "فاز ۲ بازسازی" not in body)

check("Sidebar contains /interactive-map link", 'href="/interactive-map"' in op.open(BASE + "/").read().decode("utf-8"))

# ---- Phase 2 Group 2 pages (Datacenter, Sophos, Security Policies/Center, Hardware Health) ----
for path, markers in [
    ("/datacenter", ["دیتاسنتر، مجازی", "ESXI-HOST-01", "SRV-APP-BIZAGI", "HPE", "170.10.1.1"]),
    ("/sophos-monitor", ["مانیتورینگ فایروال", "Sophos100", "Sophos30", "sophosSysChart", "sophosWanChart"]),
    ("/security-policies", ["قوانین سفارشی امنیت", "ممنوعیت ابزارهای کنترل از راه دور متفرقه", "ممنوعیت فیلترشکن"]),
    ("/security-center", ["مرکز امنیت و پایش DLP", "PC-PRD-021", "PC-SAL-011", "secRiskChart"]),
    ("/hardware-health", ["سلامت سخت", "سطح‌بندی ناوگان", "PC-QC-004", "hwTierChart"]),
]:
    body = op.open(BASE + path).read().decode("utf-8")
    check(f"Admin GET {path} (Group 2 SSR data, no placeholder)",
          all(mk in body for mk in markers) and "فاز ۲ بازسازی" not in body)

admin_home = op.open(BASE + "/").read().decode("utf-8")
check("Admin sidebar contains all 5 Group 2 links",
      all(f'href="{h}"' in admin_home for h in ["/datacenter", "/sophos-monitor", "/security-policies", "/security-center", "/hardware-health"]))

for asset in [
    "/assets/vendor/css/rtl/core.css", "/assets/vendor/fonts/tabler-icons.css", "/assets/css/rtl.css",
    "/css/shenasname.css", "/js/shenasname.js", "/lib/chartjs/chart.umd.min.js",
    "/lib/vis-network/vis-network.min.js", "/lib/vis-network/vis-network.min.css",
]:
    r = op.open(BASE + asset)
    check(f"Static asset {asset}", r.status == 200 and len(r.read()) > 100)

# ---- NOC role: Phase 2 manage access, still blocked from /users ----
noc, _ = login("noc", "Noc@12345")
noc_sw = noc.open(BASE + "/switches").read().decode("utf-8")
check("NOC can manage /switches & sees /interactive-map", "افزودن سوئیچ" in noc_sw and 'href="/interactive-map"' in noc_sw)
noc_users = noc.open(BASE + "/users").read().decode("utf-8")
check("NOC blocked from /users", "دسترسی غیرمجاز" in noc_users)
noc_sec = noc.open(BASE + "/security-center").read().decode("utf-8")
check("NOC (ManageComputers) can operate /security-center", "ارزیابی مجدد ناوگان" in noc_sec and "دسترسی غیرمجاز" not in noc_sec)
noc_pol = noc.open(BASE + "/security-policies").read().decode("utf-8")
check("NOC can view policies but NOT author them (no ManageDatacenter)",
      "قوانین سفارشی امنیت" in noc_pol and "افزودن قانون امنیتی" not in noc_pol)
for denied in ["/datacenter", "/sophos-monitor"]:
    body = noc.open(BASE + denied).read().decode("utf-8")
    check(f"NOC blocked from {denied}", "دسترسی غیرمجاز" in body and "ESXI-HOST-01" not in body and "Sophos100" not in body)

# ---- Viewer role: read-only computers, blocked from Phase 2 & admin ----
op_v, _ = login("viewer", "Viewer@12345")
for denied in ["/users", "/switches", "/network-radar", "/ip-management",
               "/datacenter", "/sophos-monitor", "/security-policies", "/security-center", "/hardware-health"]:
    body = op_v.open(BASE + denied).read().decode("utf-8")
    check(f"Viewer blocked from {denied}", "دسترسی غیرمجاز" in body and "SW-CORE-01" not in body)
menu_v = op_v.open(BASE + "/computers").read().decode("utf-8")
check("Viewer sidebar hides admin/network links",
      all(href not in menu_v for href in ['href="/users"', 'href="/infrastructure-vault"', 'href="/switches"', 'href="/interactive-map"',
                                          'href="/datacenter"', 'href="/sophos-monitor"', 'href="/security-center"', 'href="/hardware-health"']))

dash_html = op.open(BASE + "/").read().decode("utf-8")
ltok = re.search(r'action="/account/logout"[^>]*>.*?name="__RequestVerificationToken"[^>]*value="([^"]+)"', dash_html, re.S)
check("Logout form has antiforgery token", ltok is not None)

# ---- Agent HMAC ingestion ----
payload = json.dumps({
    "machineName": "PC-SMOKE-AGENT", "ipv4Address": "170.10.9.250", "totalRamGB": 16,
    "networkAdapters": [{"name": "NIC", "ipAddress": "170.10.9.250", "macAddress": "AA:BB:CC:00:11:22", "isWifi": False, "isDhcp": True}]
}).encode()
try:
    req = urllib.request.Request(BASE + "/api/agent/inventory", data=payload, method="POST")
    req.add_header("Content-Type", "application/json")
    op_nr.open(req)
    check("Unsigned agent POST blocked (401)", False)
except urllib.error.HTTPError as e:
    check("Unsigned agent POST blocked (401)", e.code == 401, f"({e.code})")

ts = str(int(time.time()))
sig = base64.b64encode(hmac.new(AGENT_SECRET, f"agent-smoke\n{ts}\n".encode() + payload, hashlib.sha256).digest()).decode()
req = urllib.request.Request(BASE + "/api/agent/inventory", data=payload, method="POST")
req.add_header("Content-Type", "application/json")
req.add_header("X-Agent-Id", "agent-smoke")
req.add_header("X-Agent-Timestamp", ts)
req.add_header("X-Agent-Signature", sig)
agent_resp = json.loads(op_nr.open(req).read().decode())
check("HMAC-signed agent POST ingested", isinstance(agent_resp.get("computerId"), int) and agent_resp["computerId"] > 0)

body = op.open(BASE + "/computer/" + str(agent_resp["computerId"])).read().decode("utf-8")
check("Ingested agent PC visible on details page", "PC-SMOKE-AGENT" in body)

# ---- Group 2 Agent HMAC ingest: DLP signals + custom software policy + deep NVMe diagnostics ----
dlp_payload = json.dumps({
    "machineName": "PC-SMOKE-DLP", "ipv4Address": "170.10.9.251", "totalRamGB": 8,
    "cpuName": "Intel Core i5-10400", "operatingSystem": "Windows 11 Pro",
    "softwares": [{"name": "AnyDesk", "version": "8.0.12", "publisher": "AnyDesk Software GmbH"}],
    "disks": [{"model": "NVMe SmokeSSD", "interfaceType": "NVMe", "sizeGB": 500, "serialNumber": "SMK-NVME-1",
               "healthPercent": 5, "temperatureC": 65, "smartStatus": "OK", "freePercent": 50, "isSsd": True}],
    "security": {
        "antivirusEnabled": True, "antivirusName": "Defender", "antivirusUpToDate": True,
        "firewallEnabled": True, "uacEnabled": True, "bitLockerEnabled": True, "tpmEnabled": True,
        "smbV1Enabled": False, "guestAccountEnabled": False, "vpnAdapterDetected": False,
        "activeVpnTools": "Psiphon", "activeCloudStorages": "Dropbox",
        "suspiciousUploadDetected": True, "totalBytesSentToday": 3221225472,
        "runningProcessesCsv": "chrome,psiphon,anydesk"
    },
    "diagnostics": {
        "systemDriveFreeGb": 180.0,
        "disks": [{"deviceId": "\\\\.\\PHYSICALDRIVE0", "friendlyName": "NVMe SmokeSSD", "mediaType": "NVMe",
                   "model": "NVMe SmokeSSD", "sizeGb": 500, "healthStatus": 1, "predictFailure": False,
                   "wearPercent": 95, "estimatedLifeRemaining": 5, "temperatureCelsius": 65,
                   "readErrorsTotal": 0, "writeErrorsTotal": 2, "isBootDrive": True}]
    }
}).encode()
ts2 = str(int(time.time()))
sig2 = base64.b64encode(hmac.new(AGENT_SECRET, f"agent-smoke\n{ts2}\n".encode() + dlp_payload, hashlib.sha256).digest()).decode()
req2 = urllib.request.Request(BASE + "/api/agent/inventory", data=dlp_payload, method="POST")
req2.add_header("Content-Type", "application/json")
req2.add_header("X-Agent-Id", "agent-smoke")
req2.add_header("X-Agent-Timestamp", ts2)
req2.add_header("X-Agent-Signature", sig2)
dlp_resp = json.loads(op_nr.open(req2).read().decode())
check("Group 2 HMAC agent POST (DLP + NVMe diagnostics) ingested", isinstance(dlp_resp.get("computerId"), int) and dlp_resp["computerId"] > 0)

sec_body = op.open(BASE + "/security-center").read().decode("utf-8")
check("Group 2 agent PC surfaced in Security Center with DLP/VPN badges",
      "PC-SMOKE-DLP" in sec_body and "آپلود مشکوک" in sec_body and "بحرانی" in sec_body)
pol_body = op.open(BASE + "/security-policies").read().decode("utf-8")
check("Group 2 agent AnyDesk auto-matched against custom security policy", "PC-SMOKE-DLP" in pol_body)
hw_body = op.open(BASE + "/hardware-health").read().decode("utf-8")
check("Group 2 agent PC present in hardware fleet with NVMe disk", "PC-SMOKE-DLP" in hw_body and "SSD 500GB" in hw_body)

print(f"\nALL {PASSED} HTTP SMOKE CHECKS PASSED!")
