# 10. دليل خريطة الكود المصدري (`Source_Code_Guide.md`)

الدليل ده يربط كل ملف في المشروع بوظيفته، أهم الدوال جواه، الصفحة المتصلة بيه، الـ API، وجدول قاعدة البيانات، مع تحديد الملفات اللي يذاكرها كل عضو.

---

## أولاً: ملفات الخادم الخلفي (`CyberShield/backend/`)

| اسم الملف | المسار | الغرض | أهم الدوال / الكلاسات | الصفحة / الـ API المرتبط | جدول PostgreSQL |
|---|---|---|---|---|---|
| `main.cpp` | `backend/main.cpp` | نقطة تشغيل السيرفر، قراءة `.env`، الاتصال بـ PostgreSQL، وتشغيل `httplib::Server` | `main()`, `LoadEnvFile()` | كل الموقع (`:8080`) | كل الجداول |
| `routes.h` / `routes.cpp` | `backend/routes.cpp` | تعريف كل مسارات REST API + CORS + Validation + تقديم ملفات `frontend/` | `ApiRouter::RegisterRoutes`, `GetCurrentUser`, `SerializePhishingResult`, `ParseStrictIntField` | كل الـ `/api/*` | كل الجداول |
| `database.h` / `database.cpp` | `backend/database.cpp` | طبقة الاتصال بـ PostgreSQL عبر `libpq` (`PQexecParams`) + Memory Fallback | `Connect`, `EnsurePgConnection`, `AddPhishingScan`, `GetPhishingScans`, `GetDashboardStats`, `AddVaultEntry`, `LogActivity` | كل المسارات | الـ 9 جداول كلها |
| `crypto.h` / `crypto.cpp` | `backend/crypto.cpp` | محرك التشفير (Windows CNG + OpenSSL option) والشفرات الكلاسيكية | `Sha256`, `DeriveKeyPbkdf2`, `EncryptAesGcm`, `DecryptAesGcm`, `GenerateRsaKeyPair`, `EncryptRsaOaep`, `DecryptRsaOaep`, `SignMessage`, `VerifySignature`, `Caesar*`, `Substitution*`, `RailFence*` | `cryptography.html`, `vault.html`, `login.html` / `/api/crypto/*` | `cryptography_operations`, `vault_entries`, `users`, `user_sessions` |
| `phishing.h` / `phishing.cpp` | `backend/phishing.cpp` | فحص الروابط الحي (WinHTTP) + حماية SSRF + تحليل URL/Email/SMS + التنقيح | `ScanUrlLive`, `ValidateUrlSyntax`, `IsSsrfUnsafeDestination`, `Analyze`, `AnalyzeUrl`, `AnalyzeEmail`, `AnalyzeMessage`, `RedactForStorage` | `index.html`, `phishing.html` / `/api/dashboard/scan-url`, `/api/phishing/*` | `phishing_scans`, `activity_logs` |
| `auth.h` / `auth.cpp` | `backend/auth.cpp` | تسجيل الحسابات، تسجيل الدخول، التحقق من الـ Token، وتسجيل الخروج | `AuthManager::Register`, `Login`, `Logout`, `AuthenticateToken` | `login.html`, `register.html` / `/api/auth/*` | `users`, `user_sessions`, `password_vault`, `activity_logs` |
| `vault.h` / `vault.cpp` | `backend/vault.cpp` | إدارة خزنة كلمات المرور وتشفير/فك تشفير العناصر | `VaultManager::GetEntries`, `CreateEntry`, `UpdateEntry`, `DeleteEntry`, `EncryptCredential`, `DecryptCredential` | `vault.html` / `/api/vault/*` | `password_vault`, `vault_entries`, `activity_logs` |
| `password_analyzer.h` / `.cpp` | `backend/password_analyzer.cpp` | تحليل قوة كلمة المرور ومولد كلمات المرور على السيرفر | `PasswordAnalyzer::Analyze`, `GenerateStrongPassword`, `CalculateEntropy` | `/api/password/analyze`, `/api/password/generate` | `password_analysis`, `activity_logs` |
| `test_runner.cpp` | `backend/test_runner.cpp` | اختبارات الوحدة والتكامل الآلية للـ Backend | `TestCrypto`, `TestClassicalCiphers`, `TestPhishingAndSsrf`, `TestPasswordAnalyzer`, `TestVaultAndAuth` | يُشغّل عبر `cybershield_tests.exe` | In-memory |

---

## ثانياً: ملفات الواجهة الأمامية (`CyberShield/frontend/`)

| اسم الملف | المسار | الغرض | أهم الدوال / المعرفات | الـ API المرتبط | جدول PostgreSQL |
|---|---|---|---|---|---|
| `style.css` | `frontend/css/style.css` | نظام التصميم الداكن والأزرار والبطاقات والـ Responsive | `:root`, `.sidebar`, `.glass-card`, `.badge`, `.modal-overlay` | كل الصفحات | — |
| `app.js` | `frontend/js/app.js` | المكتبة الأساسية المشتركة (API, Auth, Toasts, XSS escape, Copy) | `CyberShieldApp.apiFetch`, `showToast`, `escapeHtml`, `copyToClipboard`, `logout` | كل الـ APIs | — |
| `index.html` | `frontend/index.html` | لوحة التحكم + فاحص الروابط السريع | `loadDashboardStats`, `loadDashboardActivity`, `renderScanResult`, `#quick-scan-form` | `/api/dashboard/stats`, `/api/dashboard/activity`, `/api/dashboard/scan-url` | `phishing_scans`, `vault_entries`, `activity_logs` |
| `phishing.html` + `phishing.js` | `frontend/phishing.html`, `frontend/js/phishing.js` | فاحص الروابط والإيميلات والرسائل + جدول التاريخ | `renderResult`, `loadHistory`, `renderHistoryTable`, `#phishing-scan-form` | `/api/phishing/analyze`, `/api/phishing/history` | `phishing_scans`, `activity_logs` |
| `password-analyzer.html` + `password.js` | `frontend/password-analyzer.html`, `frontend/js/password.js` | قياس Entropy ومولد كلمات مرور في المتصفح (Zero-knowledge) | `analyzeLocally`, `generateSecurePassword`, `updateBadge` | يعمل محلياً في المتصفح | — |
| `vault.html` + `vault.js` | `frontend/vault.html`, `frontend/js/vault.js` | الخزنة المشفرة + مؤقت القفل التلقائي 5 دقائق | `unlockVault`, `lockVault`, `startInactivityWatcher`, `loadVaultEntries`, `renderVaultTable` | `/api/vault/entries`, `/api/vault/entries/reveal` | `password_vault`, `vault_entries` |
| `cryptography.html` + `crypto.js` | `frontend/cryptography.html`, `frontend/js/crypto.js` | معمل التشفير الـ 8 أقسام (AES, RSA, SHA-256, Signatures, Learning, Caesar, Substitution, Rail Fence) | `generateRsaKeypair`, `computeSha256`, `runCaesar`, `runSubstitution`, `validateSubKeyUi` | `/api/crypto/*` | `cryptography_operations` |
| `reports.html` | `frontend/reports.html` | عرض وتوليد التقارير الأمنية | `loadReports`, `renderReports`, `#btn-generate-report` | `/api/reports`, `/api/reports/generate` | `security_reports`, `phishing_scans`, `vault_entries` |
| `settings.html` | `frontend/settings.html` | عرض إعدادات التشفير وزر مسح سجل الفحوصات | `#btn-purge-scans` | `DELETE /api/phishing/history` | `phishing_scans`, `activity_logs` |
| `login.html` & `register.html` + `auth.js` | `frontend/login.html`, `register.html`, `js/auth.js` | تسجيل الدخول وإنشاء الحسابات والتعبئة السريعة | `#login-form`, `#register-form`, `#btn-demo-admin`, `#btn-demo-analyst` | `/api/auth/login`, `/api/auth/register` | `users`, `user_sessions`, `password_vault` |

---

## ثالثاً: قاعدة البيانات والملفات المساندة

- [database.sql](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/database/database.sql): إنشاء الـ 9 جداول والفهارس والبيانات التجريبية الأولية.
- [BUILD.bat](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/BUILD.bat): يترجم `cybershield_server.exe` و`cybershield_tests.exe` مع `libpq.lib` و`bcrypt.lib` و`crypt32.lib` و`winhttp.lib` و`ws2_32.lib`.
- [START_SERVER.bat](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/START_SERVER.bat): يشغل PostgreSQL 17 ثم يشغل `cybershield_server.exe`.
- [config/.env.example](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/config/.env.example): نموذج متغيرات البيئة (المنفذ وإعدادات قاعدة البيانات).

---

## رابعاً: ماذا يذاكر كل عضو في الفريق؟

- **مسؤول المعمارية وDashboard**: `main.cpp`, `routes.cpp` (قسم Dashboard وCORS), `phishing.cpp` (`ScanUrlLive`, `IsSsrfUnsafeDestination`), `index.html`, `app.js`.
- **مسؤول كشف التصيد وكلمات المرور**: `phishing.cpp` (`AnalyzeUrl`, `AnalyzeEmail`, `AnalyzeMessage`, `RedactForStorage`), `phishing.html`, `phishing.js`, `password-analyzer.html`, `password.js`, `password_analyzer.cpp`.
- **مسؤول التشفير الحديث والخزنة**: `crypto.cpp` (AES, RSA, SHA-256, Signatures), `vault.cpp`, `cryptography.html` (أقسام A–D), `crypto.js`, `vault.html`, `vault.js`.
- **مسؤول التشفير الكلاسيكي ومركز التعلم**: `crypto.cpp` (`Caesar*`, `Substitution*`, `RailFence*`), `routes.cpp` (`/api/crypto/classical/*`), `cryptography.html` (أقسام E–H), `crypto.js`.
- **مسؤول قاعدة البيانات والتقارير والمصادقة**: `database.sql`, `database.cpp`, `auth.cpp`, `reports.html`, `settings.html`, `login.html`, `register.html`, `auth.js`.
