# 6. تقسيم الأدوار على أعضاء الفريق (`Team_Roles_and_Responsibilities.md`)

التقسيم ده مبني على الوحدات الفعلية للمشروع بحيث يكون **قابل للتعديل (Modular)**:
- **لو الفريق 5 أعضاء**: كل شخص يأخذ دوراً من الأدوار الخمسة بالضبط بدون تداخل.
- **لو الفريق 4 أعضاء**: يُدمج الدور 5 (Reports + Settings + Auth) مع الدور 1 (Dashboard & Architecture).
- **لو الفريق 3 أعضاء**:
  - عضو 1: الدور 1 + الدور 5 (Architecture, Dashboard, Auth, Reports, Settings).
  - عضو 2: الدور 2 (Phishing Detection + SSRF + Password Analyzer).
  - عضو 3: الدور 3 + الدور 4 (Cryptography Lab + Vault + PostgreSQL).

---

## الدور الأول: مهندس المعمارية ولوحة التحكم (`System Architect & Dashboard Lead`)
- **الوحدة المسندة**: Dashboard & Core Backend Architecture.
- **الصفحات والمميزات**: `index.html` (Stats Cards, Quick Threat Interceptor, Security Recommendations, Recent Security Activities), [app.js](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/js/app.js), [main.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/main.cpp), [routes.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/routes.cpp).
- **ما يجب فهمه ومذاكرته**:
  - كيف يعمل سيرفر `cpp-httplib` ويقدم الواجهة والـ REST APIs معاً على المنفذ `8080`.
  - آلية فحص الروابط الحي (`ScanUrlLive` بـ WinHTTP)، وحماية **SSRF** (منع `127.0.0.1` والشبكات الخاصة وفحص DNS وRedirects).
  - كيف تُحسب إحصائيات اللوحة من PostgreSQL (`GetDashboardStats`).
- **كيفية العرض قدام الدكتور**:
  - عرض أرقام الإحصائيات، فحص `https://example.com` وإظهار HTTP 200 وTLS، ثم فحص `http://127.0.0.1:8080` أو `http://192.168.1.50/login.php` وإظهار صد SSRF وتحديث الأرقام والأنشطة.
- **أسئلة متوقعة وإجاباتها**:
  - *س: ليه استخدمتوا C++ في الـ Backend؟* ج: لأداء عالٍ في التشفير والتحكم المباشر في الذاكرة والشبكة عبر Windows CNG وWinHTTP و`libpq`.
  - *س: يعني إيه SSRF وإزاي منعتوه؟* ج: Server-Side Request Forgery؛ بيحصل لو المهاجم خلى السيرفر يطلب عناوين داخلية. منعناه بحظر `localhost` وRFC1918 و`169.254.0.0/16` بعد حل الـ DNS وفحص كل Redirect قبل تنفيذه.

---

## الدور الثاني: مهندس كشف التصيد وأمن كلمات المرور (`Threat Detection & Password Security Lead`)
- **الوحدة المسندة**: Phishing Detection System & Password Analyzer.
- **الصفحات والمميزات**: `phishing.html` (URL Inspector, Email Scanner, SMS Analyzer, Scan History), `password-analyzer.html`, [phishing.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/phishing.cpp), [phishing.js](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/js/phishing.js), [password.js](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/js/password.js), [password_analyzer.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/password_analyzer.cpp).
- **ما يجب فهمه ومذاكرته**:
  - قواعد استخراج المؤشرات وحساب `risk_score` (0–100) وتصنيف (`safe`, `suspicious`, `high_risk`).
  - تحليل مرسل الإيميل واستخراج الروابط بالـ Regex + تنقيح البيانات (`RedactForStorage`).
  - حساب Shannon Entropy ($L \times \log_2(\text{pool})$) وتوليد كلمات المرور بـ `window.crypto.getRandomValues`.
- **كيفية العرض قدام الدكتور**:
  - فحص رابط مزيف، ثم إيميل مشبوه بمرسل `gmail.com`، ثم رسالة SMS تطلب OTP، وعرض السجل في PostgreSQL + تجربة كلمة مرور ضعيفة مقابل قوية في `password-analyzer.html`.
- **أسئلة متوقعة وإجاباتها**:
  - *س: هل الأداة بتفتح الروابط في صفحة Phishing Detection؟* ج: لأ، في `phishing.html` التحليل استدلالي ساكن 100% بدون تنفيذ أو فتح الرابط.
  - *س: هل كلمة المرور بتتحفظ في قاعدة البيانات في Password Analyzer؟* ج: لأ إطلاقاً، التقييم يتم محلياً في المتصفح (Zero-knowledge).

---

## الدور الثالث: مهندس التشفير الحديث (`Modern Cryptography & Vault Specialist`)
- **الوحدة المسندة**: Modern Cryptography Lab (A–D) & Secure Password Vault.
- **الصفحات والمميزات**: `cryptography.html` (AES-256-GCM, RSA-2048 OAEP, SHA-256, Digital Signatures), `vault.html`, [crypto.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/crypto.cpp), [vault.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/vault.cpp), [vault.js](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/js/vault.js).
- **ما يجب فهمه ومذاكرته**:
  - الفرق بين التشفير المتماثل (AES-256-GCM) وغير المتماثل (RSA-2048 OAEP) والتجزئة (SHA-256).
  - دور `Salt`، `PBKDF2 (100,000 iterations)`، `Nonce (12 bytes)`، و`GCM Tag (16 bytes)`.
  - آلية عمل التواقيع الرقمية (`SHA256withRSA`) ومؤقت القفل التلقائي (5 دقائق) في الخزنة.
- **كيفية العرض قدام الدكتور**:
  - تشفير وفك تشفير AES ثم الضغط على `Simulate Tampering` لإثبات رفض التعديل، توليد RSA-2048 وتشفر/فك تشفير، إثبات Avalanche Effect في SHA-256، توقيع وتزوير التوقيع، ثم إضافة عنصر جديد في الخزنة وفك تشفيره بـ `Reveal`.
- **أسئلة متوقعة وإجاباتها**:
  - *س: ليه AES-GCM أفضل من AES-CBC؟* ج: لأنه AEAD يوفر مصادقة مدمجة (Tag) تكتشف أي تلاعب في النص المشفر فوراً.
  - *س: ليه مينفعش نفك هاش SHA-256؟* ج: لأنها دالة ضغط أحادية الاتجاه تفقد المعلومات ولا تعتمد على مفتاح.

---

## الدور الرابع: مهندس التشفير الكلاسيكي ومركز التعلم (`Classical Cryptography & Learning Center Lead`)
- **الوحدة المسندة**: Classical Ciphers (F–H) & Encryption Learning Center (E).
- **الصفحات والمميزات**: أقسام E, F, G, H في `cryptography.html`، دوال `Caesar`, `Substitution`, `RailFence` في [crypto.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/crypto.cpp)، وواجهة التبويبات في [crypto.js](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/js/crypto.js).
- **ما يجب فهمه ومذاكرته**:
  - خوارزمية Caesar ($(x \pm k) \bmod 26$)، خوارزمية Substitution والتحقق من الـ 26 حرفاً وبناء الـ Inverse Map، وخوارزمية Zigzag/Rail Fence وتوزيع المسارات عند فك التشفير.
  - لماذا تعتبر هذه الشفرات غير آمنة اليوم (صغر Keyspace، Frequency Analysis).
- **كيفية العرض قدام الدكتور**:
  - تشفير وفك تشفير نص يحتوي على حروف كبيرة وصغيرة ومسافات وعلامات ترقيم في كل من Caesar و Substitution و Rail Fence، وإثبات أن `Decrypt(Encrypt(text)) == text`، مع تجربة مفتاح غير صالح في Substitution لإظهار Validation.
- **أسئلة متوقعة وإجاباتها**:
  - *س: إيه الفرق بين Substitution و Rail Fence؟* ج: الـ Substitution يبدل قيمة الحرف (Confusion)، أما Rail Fence يبدل موقع الحرف فقط (Transposition).
  - *س: ليه حاطين تحذير في التبويبات التلاتة؟* ج: لتوضيح أنهم لأغراض تعليمية فقط ولا يصلحوا لتأمين بيانات حقيقية في العصر الحديث.

---

## الدور الخامس: مهندس قاعدة البيانات والتقارير والمصادقة (`Database, Auth & Reporting Lead`)
- **الوحدة المسندة**: PostgreSQL Schema, Auth/Sessions, Reports, Settings.
- **الصفحات والمميزات**: [database.sql](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/database/database.sql), [database.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/database.cpp), [auth.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/auth.cpp), `login.html`, `register.html`, `reports.html`, `settings.html`.
- **ما يجب فهمه ومذاكرته**:
  - تصميم الـ 9 جداول وعلاقات `PK` و `FK` و `ON DELETE CASCADE / SET NULL`.
  - كيف تُحفظ الجلسات (`SHA-256(token)` وليس التوكن الخام) وكيف يتم منع SQL Injection عبر `PQexecParams`.
  - كيف تجمع `reports.html` التقارير وكيف ينفذ زر Purge في `settings.html`.
- **كيفية العرض قدام الدكتور**:
  - إظهار `login.html` والدخول بـ Demo Admin، توليد تقرير جديد في `reports.html`، إظهار الإعدادات في `settings.html`، وعرض الجداول الحية في PostgreSQL (`psql`).
- **أسئلة متوقعة وإجاباتها**:
  - *س: ليه بتخزنوا Hash للـ Session Token؟* ج: علشان لو قاعدة البيانات اتسربت، المهاجم ما يقدرش يسرق التوكن الأصلي وينتحل جلسات المستخدمين.
  - *س: إزاي بتحموا قاعدة البيانات من SQL Injection؟* ج: باستخدام `PQexecParams` لفصل نص الاستعلام عن قيم المعاملات (Parameterized Queries).
