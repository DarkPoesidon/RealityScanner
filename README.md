# RealiTLScanner

RealiTLScanner is a Windows app and CLI tool for checking TLS targets and finding possible Xray Reality `serverName` / SNI domains.

It does **not** replace Xray. It helps with the first step: finding or testing public TLS/SNI behavior. After choosing a good candidate, test the full VLESS/Reality/XHTTP config with Xray.

## Downloads

- Portable app: `dist/RealiTLScanner-Portable.zip`
- Installer: `dist/RealiTLScanner-Setup.exe`
- Native GUI executable: `RealiTLScanner-Windows-App.exe`
- CLI executable: `RealiTLScanner.exe`

## What This Scanner Checks

For each target, the scanner connects to the selected port, performs a TLS handshake, and reports:

- IP address
- original target
- TLS version
- negotiated protocol / ALPN, such as `h2` or `http/1.1`
- TLS curve
- certificate domain
- certificate issuer
- country code when `Country.mmdb` is available

A good Reality SNI candidate usually has:

- `TLS 1.3`
- `h2`
- a real public certificate domain
- a trusted certificate issuer

## Two App Modes

### 1. Find New Reality SNI Domains

Use this mode when you do not know which domain to use as Reality `serverName`.

Steps:

1. Open `RealiTLScanner-Windows-App.exe`.
2. Select `Find new Reality SNI domains`.
3. Put public domains, IPs, or a target list in the target box.
4. Click `Beginner preset` or `Iran network preset`.
5. Click `Start`.
6. Look for rows marked `Good`.
7. Use the value in `Recommended SNI / Cert domain` as the Reality `serverName`.
8. Click `Copy selected recommended SNI` to copy it.

Example result:

```text
Status: Good
TLS: TLS 1.3
Protocol: h2
Recommended SNI / Cert domain: aws.amazon.com
Issuer: Amazon
```

In Xray Reality, this means you can test:

```json
"serverName": "aws.amazon.com"
```

### 2. Test My Existing Reality Config

Use this mode when you already have a Reality config and want to check if the visible TLS/SNI front answers correctly.

Example Reality config fields:

```json
"address": "api.example.com",
"port": 443,
"serverName": "aws.amazon.com"
```

App settings:

```text
Mode: Test my existing Reality config
Target: api.example.com
HTTPS port: 443
SNI override: aws.amazon.com
ALPN: h2,http/1.1
Require TLS 1.3: ON
Require HTTP/2: ON or OFF for debugging
Show all attempts: ON
```

If the result is `Good`, the TLS/SNI part is working. The scanner still does not verify Reality `publicKey`, `shortId`, UUID, XHTTP, or authentication.

## Beginner Preset

Use `Beginner preset` when you are not sure what to choose.

It sets:

```text
IPv6: OFF
Show all attempts: ON
Require TLS 1.3: ON
Require HTTP/2: ON
ALPN: h2,http/1.1
Curve: classic
Scan limit: 100
Speed: 8
Wait seconds: 10
```

## Iran Network Preset

Use `Iran network preset` for slower and more conservative scanning.

It sets:

```text
IPv6: OFF
Show all attempts: ON
Require TLS 1.3: ON
Require HTTP/2: ON
DNS resolver: 1.1.1.1
ALPN: h2,http/1.1
Curve: classic
Scan limit: 100
Speed: 4
Wait seconds: 15
```

If results are weak or empty, try:

```text
Require HTTP/2: OFF
DNS resolver: empty, 1.1.1.1, or 8.8.8.8
Speed: 2 or 4
Wait seconds: 20
```

## Reading The Result Table

- `Good`: target matched your selected rules.
- `Not match`: target connected, but did not match the selected requirements.
- `Failed`: DNS, TCP, timeout, or TLS handshake failed.
- `Recommended SNI / Cert domain`: the certificate domain to test as Reality `serverName`.
- `Why`: explains why the row is not good or confirms it was saved to CSV.

## Important Limits

RealiTLScanner can find and test TLS/SNI candidates. It cannot fully validate:

- VLESS UUID
- Reality `publicKey`
- Reality `shortId`
- `spiderX`
- XHTTP path/mode
- user authentication
- actual proxy traffic

For full validation, use Xray core after you choose a candidate.

## Do We Need Xray Core?

For finding SNI candidates: **No**.

For testing the complete Reality config: **Yes, useful**.

Best workflow:

1. Use RealiTLScanner to find `Good` SNI candidates.
2. Put the candidate into Xray as `serverName`.
3. Test the full config with Xray core or your client.

## CLI Examples

Show help:

```powershell
.\RealiTLScanner.exe -h
```

Scan one domain:

```powershell
.\RealiTLScanner.exe -addr www.microsoft.com -max 100 -out out.csv
```

Test an existing Reality front:

```powershell
.\RealiTLScanner.exe -addr api.example.com -sni aws.amazon.com -port 443 -alpn h2,http/1.1 -curve classic -max 1 -out out.csv
```

Use a custom DNS resolver:

```powershell
.\RealiTLScanner.exe -addr www.microsoft.com -dns 1.1.1.1 -max 100
```

## GeoIP

To enable country codes, put MaxMind-compatible `Country.mmdb` next to the executable.

---

# راهنمای فارسی RealiTLScanner

RealiTLScanner یک برنامه ویندوزی و ابزار خط فرمان برای بررسی TLS و پیدا کردن دامنه‌های مناسب برای Reality `serverName` / SNI است.

این برنامه جایگزین Xray نیست. کار اصلی آن پیدا کردن یا تست کردن رفتار TLS/SNI عمومی است. بعد از انتخاب یک گزینه خوب، باید کانفیگ کامل VLESS/Reality/XHTTP را با Xray تست کنید.

## فایل‌های خروجی

- نسخه پرتابل: `dist/RealiTLScanner-Portable.zip`
- نصب‌کننده: `dist/RealiTLScanner-Setup.exe`
- برنامه گرافیکی ویندوز: `RealiTLScanner-Windows-App.exe`
- نسخه خط فرمان: `RealiTLScanner.exe`

## این اسکنر چه چیزی را بررسی می‌کند؟

برای هر هدف، برنامه به پورت انتخاب‌شده وصل می‌شود، TLS handshake انجام می‌دهد و این اطلاعات را نشان می‌دهد:

- IP
- هدف اصلی
- نسخه TLS
- پروتکل مذاکره‌شده مثل `h2` یا `http/1.1`
- TLS curve
- دامنه داخل گواهی
- صادرکننده گواهی
- کد کشور در صورت وجود `Country.mmdb`

یک گزینه خوب برای Reality SNI معمولا این ویژگی‌ها را دارد:

- `TLS 1.3`
- `h2`
- دامنه واقعی و عمومی در گواهی
- صادرکننده معتبر گواهی

## دو حالت اصلی برنامه

### ۱. پیدا کردن دامنه جدید برای Reality SNI

وقتی هنوز نمی‌دانید چه دامنه‌ای را برای `serverName` استفاده کنید، از این حالت استفاده کنید.

مراحل:

1. برنامه `RealiTLScanner-Windows-App.exe` را باز کنید.
2. حالت `Find new Reality SNI domains` را انتخاب کنید.
3. دامنه‌ها، IPها یا لیست هدف‌ها را وارد کنید.
4. روی `Beginner preset` یا `Iran network preset` کلیک کنید.
5. روی `Start` کلیک کنید.
6. ردیف‌هایی که `Good` هستند را بررسی کنید.
7. مقدار ستون `Recommended SNI / Cert domain` را به عنوان Reality `serverName` تست کنید.
8. برای کپی سریع، روی `Copy selected recommended SNI` کلیک کنید.

مثال:

```text
Status: Good
TLS: TLS 1.3
Protocol: h2
Recommended SNI / Cert domain: aws.amazon.com
Issuer: Amazon
```

در Xray Reality می‌توانید این مقدار را تست کنید:

```json
"serverName": "aws.amazon.com"
```

### ۲. تست کانفیگ Reality موجود

وقتی یک کانفیگ Reality آماده دارید و می‌خواهید فقط بخش TLS/SNI آن را بررسی کنید، از این حالت استفاده کنید.

مثال از کانفیگ:

```json
"address": "api.example.com",
"port": 443,
"serverName": "aws.amazon.com"
```

تنظیمات برنامه:

```text
Mode: Test my existing Reality config
Target: api.example.com
HTTPS port: 443
SNI override: aws.amazon.com
ALPN: h2,http/1.1
Require TLS 1.3: روشن
Require HTTP/2: برای تست روشن، برای عیب‌یابی خاموش
Show all attempts: روشن
```

اگر نتیجه `Good` بود، بخش TLS/SNI درست جواب می‌دهد. اما برنامه هنوز `publicKey`، `shortId`، UUID، XHTTP و احراز هویت را تست نمی‌کند.

## تنظیم آماده برای کاربران مبتدی

دکمه `Beginner preset` این موارد را تنظیم می‌کند:

```text
IPv6: خاموش
Show all attempts: روشن
Require TLS 1.3: روشن
Require HTTP/2: روشن
ALPN: h2,http/1.1
Curve: classic
Scan limit: 100
Speed: 8
Wait seconds: 10
```

## تنظیم پیشنهادی برای شبکه ایران

دکمه `Iran network preset` اسکن را آرام‌تر و محافظه‌کارانه‌تر می‌کند:

```text
IPv6: خاموش
Show all attempts: روشن
Require TLS 1.3: روشن
Require HTTP/2: روشن
DNS resolver: 1.1.1.1
ALPN: h2,http/1.1
Curve: classic
Scan limit: 100
Speed: 4
Wait seconds: 15
```

اگر نتیجه کم بود یا چیزی پیدا نشد، این موارد را امتحان کنید:

```text
Require HTTP/2: خاموش
DNS resolver: خالی، 1.1.1.1 یا 8.8.8.8
Speed: 2 یا 4
Wait seconds: 20
```

## معنی ستون‌های نتیجه

- `Good`: هدف با قوانین انتخاب‌شده سازگار است.
- `Not match`: اتصال برقرار شده، اما با شرط‌ها سازگار نیست.
- `Failed`: مشکل DNS، اتصال، timeout یا TLS handshake وجود دارد.
- `Recommended SNI / Cert domain`: دامنه‌ای که می‌توانید به عنوان Reality `serverName` تست کنید.
- `Why`: دلیل خوب نبودن یا ذخیره شدن نتیجه را توضیح می‌دهد.

## محدودیت‌ها

RealiTLScanner می‌تواند گزینه‌های TLS/SNI را پیدا یا تست کند، اما این موارد را کامل بررسی نمی‌کند:

- VLESS UUID
- Reality `publicKey`
- Reality `shortId`
- `spiderX`
- مسیر و حالت XHTTP
- احراز هویت کاربر
- عبور واقعی ترافیک پروکسی

برای تست کامل باید بعد از انتخاب SNI، کانفیگ را با Xray core یا کلاینت خودتان بررسی کنید.

## آیا به Xray core نیاز داریم؟

برای پیدا کردن SNI: **خیر**.

برای تست کامل کانفیگ Reality: **بله، مفید است**.

روش درست:

1. با RealiTLScanner گزینه‌های `Good` را پیدا کنید.
2. مقدار پیشنهادی را در Xray به عنوان `serverName` قرار دهید.
3. کانفیگ کامل را با Xray یا کلاینت تست کنید.
