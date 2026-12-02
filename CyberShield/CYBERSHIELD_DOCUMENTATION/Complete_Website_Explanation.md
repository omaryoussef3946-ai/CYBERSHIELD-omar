# 2. الشرح الكامل لكل صفحات الموقع (`Complete_Website_Explanation.md`)

في الملف ده هنشرح **كل صفحة** في الموقع بالتفصيل حسب الكود الفعلي، شامل: الغرض، كل قسم، كل زر، كل حقل إدخال، اللي بيحصل في الـ Backend، استخدام PostgreSQL، وإزاي تعرض الصفحة قدام الدكتور.

---

## قائمة التنقل الجانبية (Sidebar Navigation)
موجودة بشكل موحد في كل الصفحات الرئيسية (`index.html`, `phishing.html`, `password-analyzer.html`, `vault.html`, `cryptography.html`, `reports.html`, `settings.html`):
- **Core Operations**:
  1. `Dashboard` (`index.html`)
  2. `Phishing Detection` (`phishing.html`)
  3. `Password Analyzer` (`password-analyzer.html`)
  4. `Secure Password Vault` (`vault.html`)
  5. `Cryptography Lab` (`cryptography.html`)
- **Intelligence & Audit**:
  6. `Security Reports` (`reports.html`)
  7. `Settings` (`settings.html`)
- **أسفل القائمة (`Sidebar Footer`)**: يعرض اسم المستخدم الحالي ودوره (أو `Guest User / DEMO` لو مش مسجل دخول) + زر تسجيل الخروج (`btn-logout`) الذي يستدعي `POST /api/auth/logout` ويمسح `localStorage` ويحوّل المستخدم إلى `login.html`.

---

## الصفحة 1: لوحة التحكم — `Dashboard` ([index.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/index.html))

- **الغرض والمشكلة التي تحلها**: إعطاء نظرة موحدة ولحظية عن التهديدات، فحوصات التصيد، عناصر الخزنة المحمية، وسجل الأنشطة، مع أداة فحص فوري للروابط محمية ضد هجمات SSRF.
- **استخدام PostgreSQL**: **نعم** — تجلب الإحصائيات من `GET /api/dashboard/stats` وسجل الأنشطة من `GET /api/dashboard/activity`، وتحفظ كل فحص من الفاحص السريع في `phishing_scans` و`activity_logs`.
- **شرح الأقسام والعناصر**:
  1. **شريط الحالة العلوي (`db-status-badge`)**: يعرض `PostgreSQL Connected` لما يكون الاتصال بقاعدة البيانات شغال.
  2. **بطاقات الإحصائيات الـ 4**:
     - `Total Phishing Scans` (`#stat-total-scans`): إجمالي الصفوف في `phishing_scans` للمستخدم.
     - `Safe Destinations` (`#stat-safe-urls`): عدد السجلات المصنفة `safe`.
     - `Suspicious Threats` (`#stat-suspicious-urls`): عدد السجلات المصنفة `suspicious` أو `high_risk`.
     - `Encrypted Vault Items` (`#stat-vault-entries`): عدد السجلات في `vault_entries` المرتبطة بخزنة المستخدم.
  3. **قسم `Quick Threat Interceptor`**:
     - **حقل الإدخال**: `#quick-scan-input` (يدخل فيه المستخدم رابط موقع مثل `https://example.com`).
     - **زر `Full Inspector ->`**: رابط ينقل إلى صفحة `phishing.html`.
     - **زر `Scan` (`#quick-scan-btn`)**: عند الضغط عليه:
       1. يتأكد المتصفح إن الحقل مش فاضي.
       2. يرسل `POST /api/dashboard/scan-url` بالـ JSON `{ "url": "..." }`.
       3. الـ Backend يستدعي `PhishingDetector::ScanUrlLive`:
          - يتحقق من صيغة الرابط والبروتوكول (`http`/`https` فقط).
          - يتحقق من عدم كون الوجهة `localhost` أو IP خاص/محجوز (SSRF Check عبر `IsSsrfUnsafeDestination`).
          - لو الرابط عام وآمن من SSRF: يتصل به via WinHTTP بمهلة 4-5 ثوانٍ، يتتبع التحويلات الآمنة بحد أقصى 3 تحويلات، يقرأ كود الرد HTTP، ويفحص شهادة TLS في حالة HTTPS.
          - يحسب `risk_score` (0–100) ويحفظ الفحص في `phishing_scans` ويسجل النشاط في `activity_logs`.
       4. في الواجهة يظهر مربع النتيجة `#quick-scan-result` وفيه: Badge التصنيف (`LOW RISK` / `SUSPICIOUS` / `HIGH RISK` / `SSRF BLOCKED`)، درجة الخطورة من 100، حالة الوصول وكود HTTP (`Reachable (HTTP 200)` أو غير قابل للوصول)، حالة HTTPS وشهادة TLS (Subject/Issuer/Expiry)، الوجهة النهائية، قائمة المؤشرات بنقاطها، ثم يحدّث تلقائياً أرقام الإحصائيات وجدول الأنشطة.
  4. **قسم `Security Recommendations`**: 4 إرشادات أمنية (استخدام PBKDF2/Argon2id، تدوير كلمات المرور ذات entropy أقل من 60 بت، صد هجمات SSRF، وعدم اعتبار الوصول للموقع دليلاً على أمانه).
  5. **جدول `Recent Security Activities`**: يعرض آخر 10 أنشطة من `activity_logs` (Event ID, Activity Type, Description, Timestamp, Status).

---

## الصفحة 2: نظام كشف التصيد — `Phishing Detection System` ([phishing.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/phishing.html))

- **الغرض والمشكلة التي تحلها**: تحليل متعمق غير تفاعلي (لا يفتح الرابط تلقائياً) لثلاثة أنواع شائعة من هجمات التصيد: الروابط، الإيميلات، والرسائل النصية SMS، مع حفظ سجل منقح في قاعدة البيانات.
- **استخدام PostgreSQL**: **نعم** — تحفظ كل فحص في `phishing_scans` و`activity_logs`، وتعرض الجدول من `GET /api/phishing/history`، وتحذف بالـ `DELETE /api/phishing/history/:id`.
- **التبويبات الـ 3 والمدخلات والأزرار**:
  - **A. `Website URL Inspector`** (`data-type="url"`):
    - **المدخل**: `#scan-content` (رابط موقع).
    - **المؤشرات المحللة**: غياب HTTPS (+25)، وجود `@` (+35)، عنوان IP مباشر (+35)، منفذ غير قياسي (+15)، Punycode `xn--` (+30)، طول الرابط >75 (+15 أو >120 = +20)، ترميز `%` المتكرر (+15)، تكرار الشرطات `-` (+20)، تعدد النطاقات الفرعية >3 (+15)، TLD مشبوه (+20)، مختصرات الروابط (+20)، انتحال علامة تجارية (+40)، كلمات حصاد بيانات الدخول مثل `login/verify/banking` (حتى +25).
  - **B. `Email Threat Scanner`** (`data-type="email"`):
    - **المدخلات**: حقل اختياري `#scan-sender` (يظهر فقط في تبويب الإيميل) + `#scan-content` (رؤوس ومحتوى الإيميل).
    - **المؤشرات المحللة**: استخراج كل الروابط الموجودة في النص وفحص كل رابط، تحليل المرسل (صيغة غير صالحة +15، TLD خطر +25، اختلاف `From` عن `Reply-To` +30، استخدام بريد مجاني مثل `gmail.com` مع ذكر علامة تجارية/بنك +35)، عبارات الاستعجال (+25/+10)، طلبات كلمات مرور أو بطاقات (+30)، كلمات إغراء أو مرفقات خطرة مثل `.exe/.zip` (+15).
  - **C. `Message & SMS Analyzer`** (`data-type="message"`):
    - **المدخل**: `#scan-content` (نص رسالة SMS أو محادثة).
    - **المؤشرات المحللة**: استخراج وفحص الروابط والمختصرات (حتى +35)، طلبات OTP أو تجميد البطاقة (+35)، خدع الشحن والتوصيل مثل DHL/FedEx/Aramex (+25)، جوائز/استرداد أموال (+25)، وانتحال علامات تجارية (+20).
- **الأزرار**:
  - `Analyze Content` (`#btn-analyze-content`): يرسل `POST /api/phishing/analyze` بالـ `{ content, type, sender }`.
  - `Clear` (`#btn-clear-scan`): يفرّغ الحقول ويخفي كارت النتيجة.
  - `Delete` (بجانب كل صف في التاريخ): يطلب تأكيداً ثم يحذف السجل عبر `DELETE /api/phishing/history/:id`.
- **التصنيف (Classification)**:
  - `0 – 30` &larr; `safe` (منخفض الخطورة استدلالياً)
  - `31 – 70` &larr; `suspicious`
  - `71 – 100` &larr; `high_risk`
- **نتيجة التحليل المعروضة (`#scan-result-card`)**: درجة الخطورة الدائرية، شارة التصنيف، شارة `HTTPS PRESENT / NO HTTPS` (للروابط)، قائمة المؤشرات، تحليل المرسل، قائمة الروابط المستخرجة ودرجة كل رابط، تفصيل النقاط، التوصيات الأمنية، وإخلاء المسؤولية التعليمي.
- **تنقيح البيانات قبل الحفظ**: الدالة `RedactForStorage` تستبدل كلمات مثل `password=...` و`otp=...` وأرقام البطاقات والـ SSN بـ `[REDACTED]` قبل إدخالها في PostgreSQL.

---

## الصفحة 3: محلل كلمات المرور — `Password Analyzer` ([password-analyzer.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/password-analyzer.html))

- **الغرض والمشكلة التي تحلها**: قياس قوة كلمة المرور لحظياً وتوليد كلمات مرور قوية عشوائية دون إرسال كلمة المرور عبر الشبكة.
- **استخدام PostgreSQL**: **لا تستخدم الصفحة قاعدة البيانات حالياً** — التقييم والتوليد في [password.js](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/js/password.js) يتمان بالكامل داخل المتصفح (Zero-knowledge). *(ملاحظة تقنية: الـ Backend يحتوي على endpoints اختيارية `/api/password/analyze` و`/api/password/generate` في `routes.cpp` تحفظ التقييم فقط في جدول `password_analysis`، لكن صفحة الويب نفسها مصممة للعمل محلياً في المتصفح لحماية الخصوصية).*
- **القسم الأول (`Real-Time Password Strength Inspector`)**:
  - حقل `#pwd-input` + زر `Show / Hide` (`#btn-toggle-pwd`).
  - مع كل حرف تكتبه، تحسب دالة `analyzeLocally`:
    - **Entropy**: $E = L \times \log_2(\text{pool})$ حيث الـ pool يجمع 26 للـ Uppercase، و26 للـ Lowercase، و10 للأرقام، و32 للرموز.
    - **النقاط (0–100)**: الطول ($\ge 16$ = +35، $\ge 12$ = +25، $\ge 8$ = +15، أقل = +5) + تنوع الأنواع ($12 \times \text{variety}$)، ولو كانت ضمن قاموس من 20 كلمة مرور شائعة (`123456`, `password`, `qwerty`, `admin`...) ينخفض التقييم إلى `10` كحد أقصى.
    - **6 مؤشرات مرئية**: الطول ($\ge 12$)، A-Z، a-z، 0-9، الرموز، وفحص القاموس.
- **القسم الثاني (`Cryptographically Secure Password Generator`)**:
  - شريط طول `#gen-length` (من 8 إلى 64، الافتراضي 16) + خيار الرموز `#gen-symbols`.
  - زر `Generate Password`: يولد كلمة مرور باستخدام `window.crypto.getRandomValues` ويضمن وجود حرف على الأقل من كل فئة مختارة.
  - زر `Copy`: ينسخ كلمة المرور المولدة للحافظة.

---

## الصفحة 4: خزنة كلمات المرور — `Secure Password Vault` ([vault.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/vault.html))

- **الغرض والمشكلة التي تحلها**: حفظ بيانات دخول المواقع بشكل مشفر باستخدام AES-256-GCM دون تخزين كلمات المرور النصية أو Master Password في قاعدة البيانات.
- **استخدام PostgreSQL**: **نعم** — تقرأ وتضيف وتحذف من جدولي `password_vault` و `vault_entries` وتسجل في `activity_logs`.
- **الأقسام والأزرار**:
  1. **شاشة القفل (`#vault-unlock-screen`)**:
     - حقل `#master-password-input` + زر `Unlock Security Vault` (`#btn-unlock-vault`).
     - عند الضغط، تتأكد أن الطول $\ge 6$ أحرف ثم تفتح جدول الخزنة وتبدأ مؤقت القفل التلقائي **5 دقائق (`300` ثانية)** الذي يعود للصفر مع أي حركة ماوس أو كيبورد.
  2. **الشاشة المفتوحة (`#vault-unlocked-view`)**:
     - حقل بحث `#vault-search-input` (يفلتر الجدول بالاسم أو اسم المستخدم محلياً).
     - عدّاد `#autolock-countdown` وزر `Lock Vault` (يمسح Master Password من ذاكرة المتصفح ويقفل الشاشة).
     - زر `+ Add Credential` يفتح نافذة `#modal-add-entry` (تحتوي: Website Name, Website URL, Username, Secret Password). عند الضغط على `Encrypt & Save` يُرسل الطلب إلى `POST /api/vault/entries` حيث يشتق السيرفر مفتاحاً بـ PBKDF2-SHA256 ويشفر كلمة المرور بـ AES-256-GCM ويخزنها.
     - لكل صف في الجدول: زر `Copy` لاسم المستخدم، زر `Reveal / Hide` (يرسل `POST /api/vault/entries/reveal` مع الـ Master Password لفك التشفير وعرض الكلمة)، زر `Copy` لكلمة المرور (يفك التشفير وينسخ)، وزر `Delete` (`DELETE /api/vault/entries/:id`).
- **نقاط مهمة جداً بخصوص التنفيذ الفعلي (أمانة تقنية أمام الدكاترة)**:
  - التشفير وفك التشفير يتمّان في الـ **Backend** (`VaultManager` في `vault.cpp`) وليس في المتصفح.
  - شاشة `Unlock` في `vault.js` لا تتحقق من Master Password مقابل Hash مخزن؛ التحقق الحقيقي يحدث عند محاولة `Reveal` أو `Copy` عبر GCM Authentication Tag (لو الـ Master Password غلط، يفشل فك التشفير فوراً).
  - السجلان المبدئيان في `database.sql` (`GitHub Enterprise` و`Cloudflare Dashboard`) قيمهما المشفرة قيم تمثيلية ثابتة في ملف الـ SQL، لذا فك التشفير الفعلي يظهر عند إضافة عنصر جديد عبر `+ Add Credential`.
  - مسار التعديل `PUT /api/vault/entries/:id` موجود في الـ Backend لكن لا يوجد زر تعديل (Edit Modal) في واجهة `vault.html`.

---

## الصفحة 5: معمل التشفير التعليمي — `Cryptography Lab` ([cryptography.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/cryptography.html))

- **استخدام PostgreSQL**: **نعم** — كل عملية تشفير أو فك تشفير أو تجزئة أو توليد مفاتيح أو توقيع أو تجربة شفرة كلاسيكية تسجل صفاً في جدول `cryptography_operations`.
- **الأقسام الـ 8 (التفاصيل الخوارزمية كاملة في ملف `Cryptography_Explained.md`)**:
  - **A. `AES-256-GCM`**: إدخال النص والمفتاح المشترك &larr; زر `Encrypt with AES-256-GCM` &larr; عرض Ciphertext و Nonce (96-bit) و Tag (128-bit) و Salt (128-bit) &larr; زر `Decrypt Message`، زر `Simulate Tampering (1 Byte)` لتغيير أول حرف في النص المشفر لإثبات كشف التلاعب، أزرار `Copy` و `Clear`.
  - **B. `RSA-2048 & OAEP`**: زر `Generate New 2048-bit Keypair`، حقلان للمفتاح العام والخاص بصيغة PEM، نص التشفير (بحد أقصى 190 بايت)، زر `Encrypt with Public Key (RSA-OAEP)`، زر `Decrypt with Private Key`، أزرار `Copy` و `Clear`.
  - **C. `SHA-256`**: إدخال نص يحسب الهاش مباشرة أثناء الكتابة وعند التحميل أو عبر `Compute SHA-256 Digest` + أزرار `Copy Digest` و `Clear` + شرح أنه One-way Hash وليس تشفيراً.
  - **D. `Digital Signatures`**: زر `Generate Signing Keypair` (مرتبط بمفاتيح RSA)، حقل نص المستند، أزرار `Sign Message (Private Key)`، `Verify Signature (Public Key)`، `Corrupt Signature`، و`Clear`.
  - **E. `Encryption Learning Center`**: 9 بطاقات تعليمية تشرح المفاهيم الحديثة والفرق بينها وبين الكلاسيكية.
  - **F. `Caesar Cipher`**: حقل `Shift Key`، حقل النص، أزرار `Encrypt`, `Decrypt`, `Clear`, `Copy Output` + تحذير أنها خوارزمية تاريخية تعليمية فقط.
  - **G. `Substitution Cipher`**: حقل مفتاح 26 حرفاً إنجليزياً مع شارة تحقق حية (`26/26 Valid`) وزر `Randomize Key` + `Encrypt`, `Decrypt`, `Clear`, `Copy Output`.
  - **H. `Zigzag / Rail Fence Cipher`**: حقل عدد المسارات (`Rails >= 2`)، حقل الإدخال، حقل `Encrypted Output`، وحقل `Decrypted Output` + أزرار `Encrypt (Zigzag)`, `Decrypt Output`, `Clear`, ونسخ المخرجين.

---

## الصفحة 6: التقارير الأمنية — `Security Reports` ([reports.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/reports.html))

- **الغرض**: عرض ملخصات تنفيذية لحالة المنصة وتوليد تقارير تدقيق فورية.
- **البيانات المجمعة**: عدد الفحوصات الإجمالي، الآمنة، المشبوهة/عالية الخطورة، عناصر الخزنة، وكلمات المرور المحللة في `password_analysis`.
- **الأزرار**: زر `+ Generate New Audit Report` يرسل `POST /api/reports/generate` لحفظ تقرير جديد في جدول `security_reports` وعرضه مباشرة.
- **التصدير**: يتم تخزين التقارير في PostgreSQL وعرضها في الصفحة؛ **لا يوجد زر تصدير PDF/CSV** في الكود الحالي.
- **استخدام PostgreSQL**: **نعم** (`security_reports` + `activity_logs` + قراءة الإحصائيات).

---

## الصفحة 7: الإعدادات — `Settings` ([settings.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/settings.html))

- **العناصر المعروضة (Read-Only Config)**:
  1. `Symmetric Algorithm`: `AES-256-GCM (256-bit Key, 96-bit Nonce, 128-bit Tag)`
  2. `Key Derivation Algorithm`: `PBKDF2-HMAC-SHA256 / Argon2id (100,000 Iterations)` *(ملاحظة: الكود الفعلي في `crypto.cpp` ينفذ `PBKDF2-HMAC-SHA256` بـ 100,000 دورة)*
  3. `Vault Auto-Lock Timeout`: `300 Seconds (5 Minutes Inactivity)`
  4. `PostgreSQL Database Target`: `cybershield_db @ localhost:5432`
- **العنصر التفاعلي الوحيد**: زر **`Purge All Threat Scan Telemetry`** (`#btn-purge-scans`) يطلب تأكيداً ثم يرسل `DELETE /api/phishing/history` لمسح فحوصات التصيد الخاصة بالمستخدم من PostgreSQL ويسجل الحدث `TELEMETRY_PURGE` في `activity_logs`.

---

## الصفحة 8 و 9: تسجيل الدخول وإنشاء الحساب — `Login` & `Register` ([login.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/login.html), [register.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/register.html))

- **Login (`login.html`)**: حقول `email` و `password` + زر `Sign In to Dashboard` (`POST /api/auth/login`) + زرا تعبئة سريعة للحسابين التجريبيين (`Administrator` و `Analyst`). عند النجاح يحفظ `cybershield_auth_token` و `cybershield_auth_user` في `localStorage` ويحوّل لـ `index.html`.
- **Register (`register.html`)**: حقول `full_name`, `email`, `password` ($\ge 8$ أحرف), `confirm_password` + زر `Create Account` (`POST /api/auth/register`) الذي ينشئ المستخدم والخزنة ويسجل الدخول تلقائياً.
- **سلوك الجلسة الافتراضي**: لو المستخدم فتح الموقع بدون تسجيل دخول، الـ Frontend لا يجبره على التحويل لـ `login.html`، والـ Backend في `GetCurrentUser` يستخدم `user_id = 1` كحساب عرض افتراضي (`Guest User / DEMO`).
