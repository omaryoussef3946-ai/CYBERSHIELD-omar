# 8. قائمة التحقق للعرض العملي (`Practical_Demo_Checklist.md`)

قبل دخول قاعة المناقشة، تأكد إن السيرفر وPostgreSQL شغالين عبر `START_SERVER.bat` وإنك فاتح `http://localhost:8080/index.html` في المتصفح.

---

## 1. Dashboard (`http://localhost:8080/index.html`)
- **افتح**: `http://localhost:8080/index.html`.
- **تأكد بصرياً**: شارة `PostgreSQL Connected` ظاهرة والأرقام في البطاقات الأربع غير صفرية وتطابق قاعدة البيانات.
- **اختبار 1 (رابط HTTPS حقيقي)**:
  - **أدخل**: `https://example.com` في `Quick Threat Interceptor`.
  - **اضغط**: `Scan`.
  - **النتيجة المتوقعة**: ظهور `LOW RISK`، `Reachable (HTTP 200)`، `Valid TLS Certificate` + تفاصيل الشهادة، وزيادة عدّاد `Total Phishing Scans` بمقدار 1 وظهور سجل جديد في `Recent Security Activities`.
- **اختبار 2 (حماية SSRF)**:
  - **أدخل**: `http://192.168.1.50/login.php` أو `http://127.0.0.1:8080/api/health`.
  - **اضغط**: `Scan`.
  - **النتيجة المتوقعة**: ظهور شارة `SSRF BLOCKED` ورسالة الحظر الأحمر، وظهور حدث `SSRF_BLOCKED` في جدول الأنشطة.
- **اختبار 3 (رابط غير صالح)**:
  - **أدخل**: `not-a-valid-url` ← **اضغط** `Scan` ← رسالة خطأ توضيحية أن الرابط يجب أن يبدأ بـ `http://` أو `https://`.
- **النقطة التقنية للشرح**: الفاحص يتصل فقط بالروابط العامة بعد فحص DNS، وبمهلة زمنية، ولا يعتبر الوصول دليلاً على أمان الموقع.

---

## 2. Phishing Detection (`http://localhost:8080/phishing.html`)
*(ملاحظة: عند كتابة أمثلة الروابط التجريبية أدناه في الموقع، استبدل `hxxps` بـ `https` و`[.]` بنقطة `.`)*

- **اختبار A (Website URL Inspector)**:
  - **أدخل**: `hxxps://secure-login.paypal.account-verify[.]com/signin` ← **اضغط** `Analyze Content`.
  - **النتيجة المتوقعة**: `HIGH RISK THREAT`، درجة عالية (>= 71)، شارة `HTTPS PRESENT`، ومؤشر `Brand Spoofing Signature` + حفظه في `Threat Scan History`.
- **اختبار B (Email Threat Scanner)**:
  - **اضغط** تبويب `Email Threat Scanner`.
  - **أدخل Sender**: `alerts@gmail.com` و**المحتوى**: نص تحذير عاجل من PayPal يطلب التحقق من كلمة المرور `password=sample` عبر رابط `hxxps://paypal-verify[.]xyz/login`.
  - **اضغط**: `Analyze Content`.
  - **النتيجة المتوقعة**: `HIGH RISK THREAT`، ظهور `Sender Analysis`، وظهور `Extracted Links Inspection`، وفي جدول التاريخ بالأسفل يظهر `password=[REDACTED]`.
- **اختبار C (Message & SMS Analyzer)**:
  - **اضغط** تبويب `Message & SMS Analyzer`.
  - **أدخل**: رسالة توصيل طرد شحن DHL تطلب مشاركة OTP أو فتح الرابط `hxxps://bit[.]ly/sample-pkg` ← **اضغط** `Analyze Content`.
  - **النتيجة المتوقعة**: `HIGH RISK THREAT` مع مؤشرات OTP و Delivery Smishing والرابط المستخرج.

---

## 3. Password Analyzer (`http://localhost:8080/password-analyzer.html`)
- **اختبار 1**: اكتب `123456` في حقل كلمة المرور ← النتيجة `10/100` (`Very Weak`) وشارة `Dictionary Match!`.
- **اختبار 2**: اضغط `Generate Password` (بطول 16 مع الرموز) ← انسخها وضعها في خانة التحليل ← النتيجة `Strong / Very Strong` مع ارتفاع Entropy لأكثر من 95 بت وكل الشارات خضراء.
- **النقطة التقنية**: الفحص والتوليد في المتصفح بالكامل (`Zero-knowledge`).

---

## 4. Secure Password Vault (`http://localhost:8080/vault.html`)
- **أدخل Master Password**: مثلاً `VaultMaster#2026` ← **اضغط** `Unlock Security Vault`.
- **ملاحظة مهمة**: السجلان القدامى في Seed Data لهما قيم Hex تمثيلية؛ أضف عنصراً جديداً الآن لعرض التشفير وفك التشفير الحقيقي:
  - **اضغط** `+ Add Credential` ← أدخل `University Portal` / `https://portal.edu` / `student1` / `DemoPass#99` ← **اضغط** `Encrypt & Save`.
  - **اضغط** `Reveal` على الصف الجديد ← يظهر النص الأصلي فوراً.
  - جرّب الضغط على `Lock Vault` لإظهار إعادة القفل ومسح المفتاح.

---

## 5. Cryptography Lab (`http://localhost:8080/cryptography.html`)
- **A. AES-256-GCM**:
  1. اضغط `Encrypt with AES-256-GCM` ← يظهر Ciphertext, Nonce, Tag, Salt.
  2. اضغط `Decrypt Message` ← يعود النص الأصلي + `[AUTHENTICATED & DECRYPTED]`.
  3. اضغط `Simulate Tampering (1 Byte)` ثم `Decrypt Message` ← يرفض الفك بـ `[AUTHENTICATION REJECTED]`.
- **B. RSA-2048 & OAEP**:
  1. اضغط `Generate New 2048-bit Keypair` (انتظر ~1–2 ثانية).
  2. اضغط `Encrypt with Public Key (RSA-OAEP)` ثم `Decrypt with Private Key` ← يعود النص الأصلي.
- **C. SHA-256**:
  1. لاحظ وجود Hash بطول 64 حرفاً للنص الافتراضي.
  2. أضف علامة `!` في نهاية النص ← يتغير كامل الهاش فوراً (Avalanche Effect).
- **D. Digital Signatures**:
  1. اضغط `Sign Message (Private Key)` ثم `Verify Signature (Public Key)` ← `[VALID SIGNATURE]`.
  2. عدّل حرفاً في النص ثم اضغط `Verify Signature` ← `[INVALID SIGNATURE]`.
- **E. Learning Center**: استعرض الـ 9 بطاقات سريعاً.
- **F. Caesar Cipher**: Shift `5`، نص `Hello, CyberShield!` ← `Encrypt` (`Mjqqt, HdgjwXmnjqi!`) ← انقل الناتج لحقل الإدخال واضغط `Decrypt` ← يعود `Hello, CyberShield!`.
- **G. Substitution Cipher**: تأكد من شارة `26/26 Valid` ← `Encrypt` ← انقل الناتج واضغط `Decrypt` ← يعود النص الأصلي.
- **H. Zigzag / Rail Fence**: Rails `3`، نص `DEFEND THE EAST WALL!` ← اضغط `Encrypt (Zigzag)` (`DNHAW!EEDTEES ALF  TL`) ← اضغط `Decrypt Output` ← يعود النص الأصلي في حقل `Decrypted Output`.

---

## 6. Reports, Settings, Login (`reports.html`, `settings.html`, `login.html`)
- في **`reports.html`**: اضغط `+ Generate New Audit Report` ← يظهر التقرير الجديد في الأعلى بأرقام محدثة من PostgreSQL.
- في **`settings.html`**: استعرض الإعدادات، ولا تضغط `Purge` أثناء الـ Demo إلا لو عايز تعرض مسح السجل في آخر خطوة.
- في **`login.html`**: اضغط `Administrator` لملء البيانات تلقائياً ثم `Sign In to Dashboard` لإثبات تسجيل الدخول الحقيقي.