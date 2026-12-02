# 4. توثيق قاعدة البيانات وواجهات الـ API (`Database_and_API_Documentation.md`)

## أولاً: قاعدة بيانات PostgreSQL (`cybershield_db`)

- **اسم قاعدة البيانات**: `cybershield_db` (الترميز `UTF8` على `localhost:5432`).
- **ملف الـ Schema**: [database.sql](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/database/database.sql).
- **طريقة الاتصال من الكود**: مكتبة `libpq` داخل [database.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/database.cpp) باستخدام `PQexecParams` (Parameterized Queries) لمنع SQL Injection، مع وجود In-Memory Fallback في حالة الاختبارات المنفصلة بدون قاعدة بيانات.

---

### شرح الجداول الـ 9 والعلاقات بينها

| # | اسم الجدول | المفتاح الأساسي (PK) | المفاتيح الأجنبية (FK) | الأعمدة الرئيسية وما يخزنه | الصفحات المستخدمة للجدول |
|---|---|---|---|---|---|
| 1 | `users` | `user_id` | — | `full_name`, `email` (Unique), `password_hash` (PBKDF2), `role` (`user`/`admin`/`analyst`), `created_at`, `account_status` | `login.html`, `register.html`, وكل الصفحات عبر `GetCurrentUser` |
| 2 | `user_sessions` | `session_id` | `user_id` &rarr; `users(user_id)` (`ON DELETE CASCADE`) | `session_token_hash` (SHA-256 للـ Token), `created_at`, `expires_at` | `login.html`, `register.html`, وزر Logout في كل الصفحات |
| 3 | `password_vault` | `vault_id` | `user_id` &rarr; `users(user_id)` (`ON DELETE CASCADE`) | `vault_name`, `created_at`, `last_unlocked_at` (حاوية خزنة المستخدم) | `vault.html`, `register.html` (تُنشأ تلقائياً) |
| 4 | `vault_entries` | `entry_id` | `vault_id` &rarr; `password_vault(vault_id)` (`ON DELETE CASCADE`) | `website_name`, `website_url`, `username`, `encrypted_password`, `encryption_nonce`, `authentication_tag`, `kdf_salt`, `created_at`, `updated_at` | `vault.html`, `index.html` (عدّاد الخزنة), `reports.html` |
| 5 | `phishing_scans` | `scan_id` | `user_id` &rarr; `users(user_id)` (`ON DELETE SET NULL`) | `submitted_content_type` (`url`/`email`/`message`), `submitted_content` (منقح), `risk_score` (0-100), `classification` (`safe`/`suspicious`/`high_risk`), `scan_date` | `index.html`, `phishing.html`, `settings.html`, `reports.html` |
| 6 | `password_analysis` | `analysis_id` | `user_id` &rarr; `users(user_id)` (`ON DELETE SET NULL`) | `strength_score` (0-100), `strength_level`, `analysis_date` (لا يحفظ كلمة المرور نفسها أبداً) | `reports.html` وAPI `/api/password/analyze` |
| 7 | `security_reports` | `report_id` | `user_id` &rarr; `users(user_id)` (`ON DELETE SET NULL`) | `report_type`, `report_summary`, `created_at` | `reports.html` |
| 8 | `activity_logs` | `activity_id` | `user_id` &rarr; `users(user_id)` (`ON DELETE SET NULL`) | `activity_type`, `activity_description`, `created_at` | `index.html` (جدول الأنشطة) وتُكتب من معظم العمليات |
| 9 | `cryptography_operations` | `operation_id` | `user_id` &rarr; `users(user_id)` (`ON DELETE SET NULL`) | `operation_type`, `algorithm_name`, `operation_status` (`success`/`failed`), `created_at` | `cryptography.html` (يسجل فيها كل استخدام للمعمل) |

---

### رسم ERD لقاعدة البيانات (Entity-Relationship Diagram)

```mermaid
erDiagram
    USERS ||--o{ USER_SESSIONS : "has active"
    USERS ||--o{ PASSWORD_VAULT : "owns"
    PASSWORD_VAULT ||--o{ VAULT_ENTRIES : "stores encrypted"
    USERS ||--o{ PHISHING_SCANS : "performs"
    USERS ||--o{ PASSWORD_ANALYSIS : "evaluates"
    USERS ||--o{ SECURITY_REPORTS : "generates"
    USERS ||--o{ ACTIVITY_LOGS : "triggers"
    USERS ||--o{ CRYPTOGRAPHY_OPERATIONS : "executes"

    USERS {
        int user_id PK
        varchar full_name
        varchar email UK
        varchar password_hash
        varchar role
        timestamptz created_at
        varchar account_status
    }
    USER_SESSIONS {
        int session_id PK
        int user_id FK
        varchar session_token_hash UK
        timestamptz created_at
        timestamptz expires_at
    }
    PASSWORD_VAULT {
        int vault_id PK
        int user_id FK
        varchar vault_name
        timestamptz created_at
        timestamptz last_unlocked_at
    }
    VAULT_ENTRIES {
        int entry_id PK
        int vault_id FK
        varchar website_name
        varchar website_url
        varchar username
        text encrypted_password
        varchar encryption_nonce
        varchar authentication_tag
        varchar kdf_salt
        timestamptz created_at
        timestamptz updated_at
    }
    PHISHING_SCANS {
        int scan_id PK
        int user_id FK
        varchar submitted_content_type
        text submitted_content
        int risk_score
        varchar classification
        timestamptz scan_date
    }
    PASSWORD_ANALYSIS {
        int analysis_id PK
        int user_id FK
        int strength_score
        varchar strength_level
        timestamptz analysis_date
    }
    SECURITY_REPORTS {
        int report_id PK
        int user_id FK
        varchar report_type
        text report_summary
        timestamptz created_at
    }
    ACTIVITY_LOGS {
        int activity_id PK
        int user_id FK
        varchar activity_type
        text activity_description
        timestamptz created_at
    }
    CRYPTOGRAPHY_OPERATIONS {
        int operation_id PK
        int user_id FK
        varchar operation_type
        varchar algorithm_name
        varchar operation_status
        timestamptz created_at
    }
```

### عمليات CRUD في `database.cpp`
- **Insert (`PQexecParams` + `RETURNING id`)**: `CreateUser`, `CreateSession`, `CreateVault`, `AddVaultEntry`, `AddPhishingScan`, `AddPasswordAnalysis`, `AddSecurityReport`, `LogActivity`, `LogCryptoOperation`.
- **Select**: `GetUserByEmail`, `GetUserById`, `GetSession` (مع شرط `expires_at > CURRENT_TIMESTAMP`), `GetVaultByUserId`, `GetVaultEntries`, `GetPhishingScans`, `GetSecurityReports`, `GetActivityLogs`, `GetDashboardStats` (يستخدم `COUNT(*) FILTER (WHERE ...)` و `INNER JOIN`).
- **Update**: `UpdateVaultEntry`.
- **Delete**: `DeleteSession`, `DeleteVaultEntry`, `DeletePhishingScan`, `ClearPhishingScans`.

---

## ثانياً: جدول كل واجهات الـ API الموجودة فعلياً في `routes.cpp`

| Endpoint | Method | الغرض | المدخلات (Request Body / Params) | الاستجابة المتوقعة (Response JSON) | الصفحة المتصلة |
|---|---|---|---|---|---|
| `/api/health` | `GET` | فحص حالة السيرفر واتصال PostgreSQL | لا يوجد | `{ success, status, database_connected, database_engine }` | متاح للمراقبة |
| `/api/auth/register` | `POST` | تسجيل مستخدم جديد وإنشاء خزنة | `{ full_name, email, password }` | `{ success, message, token, user }` | `register.html` |
| `/api/auth/login` | `POST` | تسجيل الدخول وإنشاء Session Token | `{ email, password }` | `{ success, message, token, user }` | `login.html` |
| `/api/auth/logout` | `POST` | إنهاء الجلسة وحذفها من `user_sessions` | Header `Authorization: Bearer ...` | `{ success, message }` | كل الصفحات (`Logout`) |
| `/api/dashboard/stats` | `GET` | جلب إحصائيات اللوحة من PostgreSQL | Token اختياري | `{ success, database_connected, total_scans, safe_urls, suspicious_urls, passwords_analyzed, encrypted_vault_entries }` | `index.html` |
| `/api/dashboard/activity` | `GET` | جلب آخر 10 أنشطة للمستخدم | Token اختياري | `{ success, activities: [...] }` | `index.html` |
| `/api/dashboard/scan-url` | `POST` | فحص رابط حي محمي من SSRF وحفظه | `{ url }` (أو `{ content }`) | `{ success, scan_id, risk_score, classification, live_scan, score_breakdown, warning_indicators, security_recommendations }` (أو `403` عند SSRF) | `index.html` |
| `/api/phishing/analyze` | `POST` | تحليل استدلالي لـ URL أو Email أو Message | `{ content, type, sender? }` | `{ success, scan_id, risk_score, classification, warning_indicators, score_breakdown, extracted_links, sender_analysis, live_scan }` | `phishing.html` |
| `/api/phishing/history` | `GET` | استرجاع آخر 50 فحص تصيد من PostgreSQL | Token اختياري | `{ success, scans: [...] }` | `phishing.html` |
| `/api/phishing/history/:id` | `DELETE` | حذف فحص تصيد محدد بالـ ID | Path param `scan_id` | `{ success: true/false }` | `phishing.html` |
| `/api/phishing/history` | `DELETE` | مسح كل سجل فحوصات المستخدم | Token اختياري | `{ success, purged_count }` | `settings.html` |
| `/api/password/analyze` | `POST` | تحليل كلمة مرور على السيرفر وحفظ التقييم | `{ password }` | `{ success, strength_score, strength_level, entropy_bits, ... }` | API متاح بالخادم |
| `/api/password/generate` | `POST` | توليد كلمة مرور عشوائية على السيرفر | `{ length?, symbols? }` | `{ success, generated_password }` | API متاح بالخادم |
| `/api/vault/entries` | `GET` | جلب كل عناصر الخزنة المشفرة | Token اختياري | `{ success, entries: [...] }` | `vault.html` |
| `/api/vault/entries` | `POST` | تشفير وإضافة عنصر جديد للخزنة | `{ website_name, website_url, username, plaintext_password, master_password }` | `{ success, entry_id }` | `vault.html` |
| `/api/vault/entries/:id` | `PUT` | تحديث عنصر في الخزنة | نفس حقول الإضافة + `entry_id` | `{ success }` | API موجود بالخادم |
| `/api/vault/entries/:id` | `DELETE` | حذف عنصر من الخزنة | Path param `entry_id` | `{ success }` | `vault.html` |
| `/api/vault/entries/reveal` | `POST` | فك تشفير كلمة مرور عنصر للمستخدم | `{ master_password, encrypted_password, encryption_nonce, authentication_tag, kdf_salt }` | `{ success, revealed_password }` | `vault.html` |
| `/api/crypto/aes/encrypt` | `POST` | تشفير AES-256-GCM مع PBKDF2 | `{ message, key }` | `{ success, algorithm, kdf, ciphertext_hex, nonce_hex, tag_hex, salt_hex }` | `cryptography.html` |
| `/api/crypto/aes/decrypt` | `POST` | فك تشفير AES-256-GCM والتحقق من Tag | `{ ciphertext_hex, nonce_hex, tag_hex, salt_hex, key }` | `{ success, decrypted_message, tag_verified }` | `cryptography.html` |
| `/api/crypto/rsa/generate` | `POST` | توليد زوج مفاتيح RSA-2048 PEM | `{ bits? }` | `{ success, key_size_bits, public_key_pem, private_key_pem }` | `cryptography.html` |
| `/api/crypto/rsa/encrypt` | `POST` | تشفير RSA-OAEP-SHA256 بالمفتاح العام | `{ public_key_pem, message }` | `{ success, algorithm, ciphertext_hex }` | `cryptography.html` |
| `/api/crypto/rsa/decrypt` | `POST` | فك تشفير RSA-OAEP-SHA256 بالمفتاح الخاص | `{ private_key_pem, ciphertext_hex }` | `{ success, algorithm, decrypted_message }` | `cryptography.html` |
| `/api/crypto/hash/sha256` | `POST` | حساب تجزئة SHA-256 | `{ text }` | `{ success, algorithm, digest_hex, digest_bits, is_one_way }` | `cryptography.html` |
| `/api/crypto/signature/sign` | `POST` | توقيع رسالة بـ SHA256withRSA | `{ message, private_key_pem }` | `{ success, algorithm, signature_hex }` | `cryptography.html` |
| `/api/crypto/signature/verify` | `POST` | التحقق من التوقيع الرقمي | `{ message, public_key_pem, signature_hex }` | `{ success, is_valid, verification_status }` | `cryptography.html` |
| `/api/crypto/classical/caesar` | `POST` | تشفير/فك تشفير Caesar Cipher | `{ mode, text, shift }` | `{ success, algorithm, mode, shift, result }` | `cryptography.html` |
| `/api/crypto/classical/substitution` | `POST` | تشفير/فك تشفير Substitution Cipher | `{ mode, text, key_alphabet }` | `{ success, algorithm, mode, normalized_key, result }` | `cryptography.html` |
| `/api/crypto/classical/railfence` | `POST` | تشفير/فك تشفير Rail Fence Cipher | `{ mode, text, rails }` | `{ success, algorithm, mode, rails, result }` | `cryptography.html` |
| `/api/reports` | `GET` | جلب التقارير الأمنية المحفوظة | Token اختياري | `{ success, reports: [...] }` | `reports.html` |
| `/api/reports/generate` | `POST` | توليد تقرير تدقيق فوري وحفظه في DB | Token اختياري | `{ success, report_id, report_type, report_summary }` | `reports.html` |
