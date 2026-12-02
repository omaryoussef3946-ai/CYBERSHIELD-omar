# 1. نظرة عامة على مشروع CYBERSHIELD (`Project_Overview.md`)

## 1. ما هو CYBERSHIELD؟
**CYBERSHIELD** هو منصة ويب متكاملة للأمن السيبراني وإدارة التشفير التطبيقي (**Cybersecurity & Cryptography Management System**). المشروع يجمع في واجهة واحدة أدوات دفاعية حقيقية وتطبيقية:
- فحص الروابط المباشر (Live URL Scanning) مع حماية من هجمات SSRF.
- كشف التصيد الاحتيالي (Phishing Detection) للروابط والإيميلات والرسائل النصية (SMS).
- تحليل وتوليد كلمات المرور القوية (Password Strength Analyzer & CSPRNG Generator).
- خزنة كلمات مرور مشفرة بتقنية **AES-256-GCM** و **PBKDF2** (Secure Password Vault).
- معمل تشفير تعليمي تفاعلي (Cryptography Lab) يضم الخوارزميات الحديثة والكلاسيكية.
- تقارير أمنية وسجلات تدقيق (Security Reports & Activity Logs) مخزنة في قاعدة بيانات **PostgreSQL**.

---

## 2. ما المشكلة التي يحلها المشروع؟
المستخدم العادي، الطالب، ومحلل الأمن (Security Analyst) غالباً بيواجهوا 4 مشاكل متفرقة:
1. **انتشار روابط ورسائل التصيد (Phishing & Smishing)** بدون أداة واضحة تشرح للمستخدم *ليه* الرابط أو الرسالة خطيرة وبشكل شفاف.
2. **استخدام كلمات مرور ضعيفة أو متكررة** وتخزينها في ملفات نصية غير مشفرة.
3. **غياب الشفافية في فهم التشفير**: معظم المواقع بتتعامل مع التشفير كصندوق أسود، والطالب مش بيشوف بعينه يعني إيه Nonce و Authentication Tag و RSA-OAEP و التواقيع الرقمية وتأثير التلاعب (Tampering).
4. **مخاطر فحص الروابط من السيرفرات (SSRF)**: لو موقع بيفحص روابط بدون ضوابط، المهاجم يقدر يخلي السيرفر يفحص خدمات داخلية مثل `127.0.0.1` أو `192.168.x.x` أو `169.254.169.254`.

**CYBERSHIELD** بيحل المشاكل دي كلها في منصة واحدة آمنة، شفافة، ومبنية على كود حقيقي وقاعدة بيانات حقيقية.

---

## 3. الأهداف الرئيسية للمشروع
- توفير نظام عملي متكامل يطبق مبادئ **CIA Triad**:
  - **Confidentiality (السرية)**: عبر AES-256-GCM و RSA-2048 OAEP.
  - **Integrity (السلامة)**: عبر SHA-256 و GCM Authentication Tag.
  - **Authenticity & Non-Repudiation (الأصالة وعدم الإنكار)**: عبر التواقيع الرقمية (SHA256withRSA).
- تطبيق فحص روابط آمن ضد **SSRF** مع فحص الوصول الفعلي (Reachability) و HTTP Status و TLS.
- تطبيق قواعد بيانات **PostgreSQL** لتخزين الفحوصات والخزنة وسجلات الأنشطة والتقارير بدون تخزين أي كلمات مرور نصية (No Plaintext Passwords).
- تقديم معمل تعليمي يقارن عملياً بين التشفير الحديث الآمن والخوارزميات الكلاسيكية التاريخية.

---

## 4. من يمكنه استخدام النظام؟
- **مدير النظام (Administrator)**: مثل الحساب التجريبي `admin@cybershield.local` (Role: `admin`) لمتابعة التقارير وسجلات الأمان وفحص التهديدات وإدارة الخزنة.
- **محلل الأمن (Security Analyst)**: مثل الحساب التجريبي `analyst@cybershield.local` (Role: `user`) لفحص الروابط والإيميلات المشبوهة وإصدار تقارير التقييم.
- **المستخدم العادي / الطالب (Demo / Student User)**: يمكنه فتح الواجهة مباشرة في وضع العرض (`Guest User / DEMO` المرتبط افتراضياً بـ `user_id = 1` عند عدم إرسال Token) أو إنشاء حساب جديد من `register.html` لتجربة معمل التشفير وفحص الروابط وتحليل كلمات المرور.

---

## 5. الوحدات الرئيسية للمشروع (Main Modules)
1. **Unified Security Dashboard (`index.html`)**: لوحة التحكم والإحصائيات الحية وفاحص الروابط السريع.
2. **Phishing Detection System (`phishing.html`)**: فاحص الروابط، الإيميلات، والرسائل النصية + سجل الفحوصات.
3. **Password Analyzer & Generator (`password-analyzer.html`)**: قياس القوة والـ Entropy وتوليد كلمات مرور.
4. **Secure Password Vault (`vault.html`)**: خزنة حفظ الحسابات المشفرة بـ AES-256-GCM مع قفل تلقائي.
5. **Educational Cryptography Lab (`cryptography.html`)**: 8 أقسام تفاعلية للتشفير الحديث والكلاسيكي ومركز التعلم.
6. **Security Reports (`reports.html`)**: عرض وتوليد التقارير الأمنية من بيانات PostgreSQL.
7. **System Settings (`settings.html`)**: عرض إعدادات التشفير وقاعدة البيانات وتنظيف سجل الفحوصات.
8. **Authentication (`login.html` & `register.html`)**: تسجيل الدخول وإنشاء الحسابات وإدارة الجلسات.

---

## 6. كيف تعمل جميع الوحدات معاً؟
- أي فحص URL من الـ **Dashboard** أو أي فحص من **Phishing Detection** يتحفظ في جدول `phishing_scans` في PostgreSQL ويسجل حدثاً في `activity_logs`.
- إحصائيات الـ **Dashboard** تُقرأ مباشرة من PostgreSQL (`phishing_scans` + `vault_entries` + `password_analysis`).
- أي إضافة أو حذف في **Secure Password Vault** ينعكس فوراً في عدّاد `Encrypted Vault Items` بالـ Dashboard.
- صفحة **Security Reports** تجمع الأرقام الحقيقية من كل الجداول السابقة وتكوّن تقريراً تنفيذياً يُحفظ في `security_reports`.
- أي عملية تشفير أو توقيع أو تجزئة في **Cryptography Lab** تسجل حدثاً تدقيقياً في جدول `cryptography_operations`.

---

## 7. التقنيات المستخدمة فعلياً في المشروع (Actual Tech Stack)
> **مهم جداً للمناقشة**: لا يستخدم هذا المشروع React ولا Node.js ولا Express. التقنيات المستخدمة فعلياً هي:

- **Frontend**:
  - **HTML5** (9 صفحات منفصلة).
  - **CSS3** (ملف موحد `frontend/css/style.css` بنظام Dark Glassmorphism + CSS Variables).
  - **Vanilla JavaScript (ES6+)** (ملفات مستقلة بدون أي إطار عمل خارجي، تستخدم `Fetch API` و `Web Crypto API`).
- **Backend**:
  - **C++17** (مترجم عبر MSVC Visual Studio 2022 `cl.exe`).
  - **`cpp-httplib`** (`backend/include/httplib.h`): خادم HTTP REST API + تقديم الملفات الساكنة (`Static File Server`).
  - **`nlohmann::json`** (`backend/include/nlohmann/json.hpp`): تحليل وتوليد JSON.
  - **Windows CNG (`bcrypt.lib` & `crypt32.lib`)**: التنفيذ الفعلي لـ AES-256-GCM، PBKDF2-HMAC-SHA256، SHA-256، RSA-2048 OAEP، و SHA256withRSA Signatures (كما يحتوي الكود على دعم اختياري لـ OpenSSL عبر `#if defined(HAVE_OPENSSL)`).
  - **WinHTTP (`winhttp.lib`) & Winsock2 (`ws2_32.lib`)**: لحل DNS، تطبيق حماية SSRF، إرسال طلبات HTTP/HTTPS وفحص شهادات TLS.
- **Database**:
  - **PostgreSQL 17** (`cybershield_db`) متصل بالـ C++ Backend عبر مكتبة **`libpq`** (`libpq-fe.h` / `libpq.lib`) باستخدام استعلامات مؤمنة بـ `PQexecParams` لمنع SQL Injection.

---

## 8. دور كل طبقة (Frontend / Backend / PostgreSQL)
- **Frontend**: مسؤول عن واجهة المستخدم، التحقق المبدئي من المدخلات، إرسال طلبات `fetch` لـ REST API، عرض النتائج والتنبيهات، وفحص كلمات المرور محلياً في المتصفح (Zero-knowledge).
- **Backend (C++17)**: هو العقل الأمني؛ يستقبل الطلبات، يتحقق من الجلسات (`AuthManager`)، ينفذ فحص الروابط المحمي ضد SSRF، يشغّل خوارزميات التشفير الحقيقية، ينقّح البيانات الحساسة قبل التخزين، ويتواصل مع PostgreSQL.
- **PostgreSQL**: المخزن الدائم والموثوق للحسابات، الجلسات، الخزنة المشفرة، سجل الفحوصات، التقارير، وسجلات التدقيق.

---

## 9. الرسم المعماري الكامل للنظام (System Architecture Diagram)

```mermaid
flowchart LR
    User["المستخدم / المتصفح<br/>(Chrome / Edge)"] -->|"HTTP GET (HTML/CSS/JS)<br/>+ REST API JSON (fetch)"| Server["C++17 Backend Server<br/>(cpp-httplib :8080)"]

    subgraph BackendModules["وحدات الـ Backend (C++17)"]
        Routes["ApiRouter<br/>(routes.cpp)"]
        Auth["AuthManager<br/>(auth.cpp)"]
        Phish["PhishingDetector &amp; SSRF Guard<br/>(phishing.cpp + WinHTTP/Winsock2)"]
        Crypto["CryptoEngine<br/>(crypto.cpp + Windows CNG)"]
        Vault["VaultManager<br/>(vault.cpp)"]
        DBLayer["Database Layer<br/>(database.cpp + libpq)"]
    end

    Server --> Routes
    Routes --> Auth
    Routes --> Phish
    Routes --> Crypto
    Routes --> Vault
    Auth --> DBLayer
    Phish --> DBLayer
    Crypto --> DBLayer
    Vault --> DBLayer

    Phish -->|"HTTPS/HTTP Probe (4-5s Timeout)<br/>فقط للروابط العامة الآمنة"| Internet["الإنترنت العام<br/>(External Websites)"]
    DBLayer -->|"TCP :5432 (PQexecParams)"| PG[("PostgreSQL 17<br/>cybershield_db<br/>9 Tables")]
```
