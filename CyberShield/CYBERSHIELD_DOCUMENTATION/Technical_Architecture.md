# 3. البنية التقنية وسيناريوهات عمل النظام (`Technical_Architecture.md`)

> **تنبيه تقني مهم**: يعتمد المشروع فعلياً في الـ Frontend على **HTML5 + CSS3 + Vanilla JavaScript** (بدون React أو أي Framework خارجي)، ويعتمد في الـ Backend على **C++17 (`cpp-httplib` + Windows CNG + WinHTTP + libpq)** (وليس Node.js أو Express).

---

## أولاً: شرح الواجهة الأمامية (`Frontend`)

### 1. HTML5 (الصفحات والمكونات)
- يتكون الموقع من 9 صفحات HTML مستقلة داخل مجلد `frontend/`:
  - `index.html`, `phishing.html`, `password-analyzer.html`, `vault.html`, `cryptography.html`, `reports.html`, `settings.html`, `login.html`, `register.html`.
- كل الصفحات الرئيسية تتشارك نفس الـ Layout:
  - `.app-container` &larr; يحتوي `.sidebar` (القائمة الجانبية الثابتة بعرض `260px`) + `.main-wrapper` (الشريط العلوي `.topbar` + منطقة المحتوى `.content-area`).
  - استخدام بطاقات موحدة `.glass-card`، نماذج `.form-group`، حقول `.form-input` و `.form-input-mono`، شارات حالة `.badge` (`badge-safe`, `badge-suspicious`, `badge-high-risk`, `badge-cyan`)، ونوافذ منبثقة `.modal-overlay` (مثل `#modal-add-entry` في الخزنة).

### 2. CSS3 (`frontend/css/style.css`)
- يستخدم متغيرات CSS (`:root`) لتوحيد الألوان الداكنة:
  - الخلفية الأساسية `--bg-primary: #070b14` والثانوية `--bg-secondary: #0d1527`.
  - ألوان التمييز: السيان `--accent-cyan: #00f2fe`، الأزرق `--accent-blue: #4facfe`، البنفسجي `--accent-purple: #8b5cf6`، الأخضر `--accent-safe: #10b981`، والتحذير/الخطر `#f59e0b` / `#ef4444`.
- يدعم التجاوب (`Responsive Design`) عبر Media Queries وCSS Grid (`repeat(auto-fit, minmax(...))`) وزر القائمة في الموبايل `.mobile-menu-btn`.

### 3. Vanilla JavaScript (`frontend/js/`)
- **`app.js` (`CyberShieldApp`)**: نواة الواجهة الأمامية بنمط IIFE Module Pattern:
  - `API_BASE`: يحدد عنوان الـ Backend تلقائياً (`window.location.origin` لو مفتوح عبر HTTP، أو `http://localhost:8080`).
  - `apiFetch(endpoint, options)`: يضيف تلقائياً `Content-Type: application/json` و `Authorization: Bearer <token>` لو المستخدم مسجل دخول، ويقرأ الرد ويحفظ `err.status` و `err.data` عند وجود خطأ HTTP (مثل 400 أو 403).
  - `showToast(message, type)`: يعرض إشعارات منبثقة (`success`, `error`, `info`).
  - `escapeHtml(str)`: يمنع ثغرات **XSS** عند عرض أي بيانات قادمة من المستخدم أو قاعدة البيانات داخل DOM.
  - `setupSidebar()` و `renderUserBadge()` و `copyToClipboard()`.
- **وحدات الصفحات**: `auth.js`, `phishing.js`, `password.js`, `vault.js`, `crypto.js`، بالإضافة إلى `<script>` مدمج في `index.html`, `reports.html`, `settings.html`.

---

## ثانياً: شرح الخادم الخلفي (`C++17 Backend`)

### 1. نقطة البداية وإدارة الخادم ([main.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/main.cpp))
- يقرأ إعدادات التشغيل من متغيرات البيئة أو ملف `.env` (إن وجد)، مع قيم افتراضية `PORT=8080` و `HOST=0.0.0.0` و `dbname=cybershield_db`.
- يتصل بقاعدة بيانات PostgreSQL عبر `Database::Instance().Connect(conn_str)`.
- ينشئ خادم `httplib::Server`، يسجل كل المسارات عبر `ApiRouter::RegisterRoutes(svr, frontend_dir)`، ويبدأ الاستماع على المنفذ `8080`.
- يقدم أيضاً ملفات الـ Frontend مباشرة عبر `svr.set_mount_point("/", frontend_dir)` لضمان عدم وجود مشاكل `file://` أو تعارض Origins.

### 2. التوجيه وCORS والمصادقة ([routes.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/routes.cpp) و [auth.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/auth.cpp))
- **CORS Headers**: دالة `SetCorsHeaders` تضيف `Access-Control-Allow-Origin: *` وترد على طلبات `OPTIONS /api/.*` بحالة `204`.
- **المصادقة (`GetCurrentUser` + `AuthManager`)**:
  - تقرأ `Authorization: Bearer <token>` (أو `?token=`).
  - `AuthManager::AuthenticateToken` تحسب `SHA-256(token)` وتبحث عن الـ Hash في جدول `user_sessions` مع التأكد أن `expires_at > CURRENT_TIMESTAMP`.
  - في حالة عدم إرسال Token (وضع الـ Demo)، ترجع `Database::Instance().GetUserById(1)` حتى تعمل لوحة التحكم والمعمل مباشرة.
- **التحقق من المدخلات ومعالجة الأخطاء (Validation & Error Handling)**:
  - كل Route مغلف بـ `try / catch (const std::exception& e)`.
  - يتحقق من عدم فراغ المدخلات، صيغة JSON، صحة أرقام `shift` و `rails` عبر `ParseStrictIntField`، صحة الـ Hex والطول في AES/RSA، وصحة صيغة الرابط والـ SSRF، ويرجع `400 Bad Request` أو `401 Unauthorized` أو `403 Forbidden` برسالة واضحة.

### 3. محركات المعالجة الأساسية
- **`PhishingDetector` ([phishing.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/phishing.cpp))**:
  - `ValidateUrlSyntax`: يسمح بـ `http` و `https` فقط ويمنع المسافات وأحرف التحكم والمنافذ الخاطئة.
  - `IsSsrfUnsafeDestination`: يمنع أسماء النطاقات الداخلية (`localhost`, `*.local`, `*.internal`) ويفحص الـ IP وعناوين DNS المحلولة via `getaddrinfo` (IPv4 و IPv6) لحظر Loopback و RFC1918 و `169.254.0.0/16` و `fc00::/7` و `fe80::/10`.
  - `ScanUrlLive`: يستخدم `WinHttpOpen` مع مهلة 4-5 ثوانٍ، يمنع التحويل التلقائي (`WINHTTP_OPTION_REDIRECT_POLICY_NEVER`) لفحص كل Redirect يدوياً ضد SSRF، ويجلب كود HTTP ومعلومات شهادة TLS.
- **`CryptoEngine` ([crypto.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/crypto.cpp))**:
  - ينفذ العمليات عبر **Windows CNG** (`BCryptOpenAlgorithmProvider`, `BCryptEncrypt`, `BCryptDecrypt`, `BCryptDeriveKeyPBKDF2`, `BCryptSignHash`, `BCryptVerifySignature`) و **CryptoAPI** (`CryptEncodeObjectEx`, `CryptDecodeObjectEx`, `CryptImportPublicKeyInfoEx2`).
- **`VaultManager` ([vault.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/vault.cpp))**:
  - يغلف عمليات الخزنة ويشتق مفتاحاً فريداً لكل عنصر عبر `CryptoEngine::DeriveKeyPbkdf2` + `EncryptAesGcm`.

---

## ثالثاً: كيف يعمل النظام كاملاً (سيناريوهات عملية خطوة بخطوة)

### السيناريو 1: فحص رابط في Dashboard (`Quick Threat Interceptor`)
1. المستخدم يكتب `https://example.com` في `#quick-scan-input` ويضغط **Scan**.
2. `index.html` يلتقط حدث `submit`، يعطّل الزر مؤقتاً، ويرسل `POST /api/dashboard/scan-url` عبر `CyberShieldApp.apiFetch`.
3. `routes.cpp` يستدعي `PhishingDetector::ScanUrlLive("https://example.com")`.
4. `ValidateUrlSyntax` تستخرج `scheme=https`, `host=example.com`, `port=443`, `path=/`.
5. `IsSsrfUnsafeDestination` تحل DNS الخاص بـ `example.com` وتتحقق أن الـ IP عام وليس داخلياً.
6. `WinHTTP` تتصل بـ `example.com:443` بمهلة 5 ثوانٍ، تستلم `HTTP 200 OK`، وتقرأ شهادة TLS (`Subject`, `Issuer`, `Expiry`).
7. المحرك الاستدلالي يحسب `risk_score = 0` (`safe`) ويبني `score_breakdown`.
8. `Database::AddPhishingScan` يحفظ الفحص في جدول `phishing_scans` في PostgreSQL، و`LogActivity` يسجله في `activity_logs`.
9. السيرفر يرجع JSON كامل للمتصفح، فتظهر النتيجة التفصيلية فوراً وتُستدعى `/api/dashboard/stats` و`/api/dashboard/activity` لتحديث الأرقام والجدول من PostgreSQL.

*(أما لو أدخل المستخدم `http://127.0.0.1:8080/api/health`، فإن الخطوة 5 تمنع الاتصال قبل فتح أي Socket، وتسجل `SSRF_BLOCKED` في `activity_logs`، ويرد السيرفر بكود `403` فتظهر شارة `SSRF BLOCKED` باللون الأحمر).*

---

### السيناريو 2: تحليل إيميل في `Email Threat Scanner`
1. المستخدم يفتح `phishing.html`، يضغط تبويب **Email Threat Scanner**، يكتب المرسل `alerts@gmail.com` ومحتوى الإيميل، ثم يضغط **Analyze Content**.
2. `phishing.js` يرسل `POST /api/phishing/analyze` بالبيانات `{ content, type: "email", sender }`.
3. `PhishingDetector::AnalyzeEmail` يحلل:
   - نطاق المرسل (`gmail.com`) + هل الإيميل يدّعي أنه بنك/PayPal مع استخدام بريد مجاني (+35 نقطة).
   - استخراج الروابط بالـ Regex وفحص كل رابط بـ `AnalyzeUrl` (+35 نقطة إذا كان الرابط عالي الخطورة).
   - عبارات الاستعجال وطلب كلمات المرور (+25 / +30 نقطة).
4. الدالة `RedactForStorage` تخفي أي كلمة مرور أو OTP في النص قبل استدعاء `AddPhishingScan`.
5. النتيجة تُحفظ في PostgreSQL وتعود للواجهة مع `Extracted Links Inspection` و`Sender Analysis`، ويتحدث جدول `Threat Scan History` تلقائياً.

---

### السيناريو 3: تشفير وفك تشفير رسالة بـ `AES-256-GCM`
1. في `cryptography.html`، يدخل المستخدم الرسالة والمفتاح السري ويضغط **Encrypt with AES-256-GCM**.
2. `crypto.js` يرسل `POST /api/crypto/aes/encrypt`.
3. الـ Backend يولد Salt عشوائي 16 بايت، يشتق مفتاح 256 بت عبر `PBKDF2-HMAC-SHA256` (100,000 دورة)، ثم يولد Nonce عشوائي 12 بايت ويشفر بـ `BCryptEncrypt` في وضع `BCRYPT_CHAIN_MODE_GCM` وينتج `ciphertext_hex` و`tag_hex` (16 بايت).
4. عند الضغط على **Decrypt Message**، يُرسل `{ ciphertext_hex, nonce_hex, tag_hex, salt_hex, key }` إلى `/api/crypto/aes/decrypt`.
5. يعيد السيرفر اشتقاق المفتاح بنفس الـ Salt، ويفك التشفير عبر `BCryptDecrypt`. إذا تطابق الـ Authentication Tag يعود النص الأصلي؛ وإذا تغير بايت واحد (بزر `Simulate Tampering`) يفشل التحقق ويرفض السيرفر فك التشفير برسالة `Authentication failed`.

---

### السيناريو 4: استخدام `Caesar Cipher` في المعمل
1. يفتح المستخدم تبويب **F. Caesar Cipher**، يحدد `Shift Key = 5` ويكتب `Hello, CyberShield!` ويضغط **Encrypt**.
2. `crypto.js` يتحقق أن الإزاحة عدد صحيح ويرسل `POST /api/crypto/classical/caesar` بـ `mode: "encrypt"`.
3. `CryptoEngine::CaesarEncrypt` يطبق $(x + 5) \bmod 26$ على الأحرف الإنجليزية فقط مع الحفاظ على حالة الحرف والمسافات وعلامات الترقيم، فينتج `Mjqqt, HdgjwXmnjqi!` ويسجل العملية في `cryptography_operations`.
4. عند فك التشفير بنفس المفتاح (`mode: "decrypt"`) يطبق $(x - 5 + 26) \bmod 26$ فيعود النص الأصلي `Hello, CyberShield!` تماماً.

---

### السيناريو 5: إضافة وكشف كلمة مرور في `Secure Password Vault`
1. يدخل المستخدم Master Password ($\ge 6$ أحرف) في `vault.html` ليفتح الواجهة ويبدأ عدّاد الـ 5 دقائق.
2. يضغط `+ Add Credential`، يملأ اسم الموقع واسم المستخدم وكلمة المرور، ويضغط **Encrypt & Save**.
3. `vault.js` يرسل البيانات مع الـ Master Password إلى `POST /api/vault/entries`.
4. `VaultManager::EncryptCredential` يشتق مفتاح 256 بت بـ PBKDF2 + Salt عشوائي، يشفر كلمة المرور بـ AES-256-GCM، ويحفظ النص المشفر فقط في `vault_entries`.
5. عند الضغط على **Reveal**، يرسل المتصفح البيانات المشفرة والـ Master Password إلى `POST /api/vault/entries/reveal` لفك التشفير وعرض الكلمة مؤقتاً.
