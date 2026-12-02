# 5. الشرح التفصيلي لخوارزميات التشفير (`Cryptography_Explained.md`)

يضم معمل التشفير ([cryptography.html](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/frontend/cryptography.html)) **8 أقسام**: 4 خوارزميات حديثة (A–D)، مركز التعلم (E)، و3 شفرات كلاسيكية تعليمية (F–H). كل العمليات التشفيرية الفعلية تُنفّذ في الـ C++ Backend داخل [crypto.cpp](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/backend/crypto.cpp) باستخدام **Windows CNG** (`bcrypt.lib` و`crypt32.lib`).

---

## القسم الأول: التشفير الحديث (Modern Cryptography)

### A. AES-256-GCM (Authenticated Symmetric Encryption)
1. **ما هو ولماذا يُستخدم؟**
   هو معيار التشفير المتماثل الأكثر موثوقية حالياً (AES بمفتاح 256-bit) في وضع **Galois/Counter Mode (GCM)** الذي يوفر **AEAD** (تشفير مع مصادقة: سرية + سلامة معاً).
2. **المفاهيم والمعاملات**:
   - **Shared Secret Key / Password**: كلمة السر التي يدخلها المستخدم.
   - **Salt (16 bytes / 32 hex chars)**: قيمة عشوائية فريدة لكل عملية لمنع هجمات Rainbow Tables.
   - **PBKDF2-HMAC-SHA256 (100,000 iterations)**: دالة اشتقاق مفتاح (`DeriveKeyPbkdf2`) تحول كلمة المرور والـ Salt إلى مفتاح 32 بايت (256 بت).
   - **Nonce / IV (12 bytes / 24 hex chars)**: رقم عشوائي يُستخدم مرة واحدة فقط لكل تشفير (`BCryptGenRandom`) حتى لا ينتج نفس النص المشفر لو شفّرنا نفس الرسالة مرتين.
   - **Authentication Tag (16 bytes / 32 hex chars)**: بصمة مصادقة تثبت أن النص المشفر والـ Nonce لم يتم التلاعب بهما.
3. **كيف يعمل في الكود؟**
   - التشفير (`EncryptAesGcm`): يفتح مزود `BCRYPT_AES_ALGORITHM` بوضع `BCRYPT_CHAIN_MODE_GCM`، ينفذ `BCryptEncrypt` ويرجع `ciphertext_hex` و `nonce_hex` و `tag_hex`.
   - فك التشفير (`DecryptAesGcm`): يتحقق أولاً من صحة طول وترميز الـ Hex (`nonce` = 24 حرفاً، `tag` = 32 حرفاً، `salt` = 32 حرفاً)، ثم يستدعي `BCryptDecrypt`. لو تم تعديل بت واحد فقط يرفض النظام فك التشفير برسالة `Authentication failed`.
4. **كيف تعرضه قدام الدكتور؟**
   - اكتب رسالة ومفتاحاً واضغط `Encrypt with AES-256-GCM` &larr; اضغط `Decrypt Message` لإثبات استعادة الرسالة &larr; اضغط `Simulate Tampering (1 Byte)` ثم `Decrypt Message` لإثبات أن التلاعب يُكشف فوراً ويرفض النظام فك التشفير.
5. **المزايا والقيود**: سريع جداً وآمن، لكن يشترط مشاركة المفتاح السري بين الطرفين بأمان (مشكلة توزيع المفاتيح).

---

### B. RSA-2048 & OAEP (Asymmetric Encryption)
1. **ما هو ولماذا يُستخدم؟**
   تشفير غير متماثل يعتمد على مفتاحين مرتبطين رياضياً: **Public Key** (للتشفير ويمكن نشره للجميع) و **Private Key** (لفك التشفير ويجب أن يبقى سرياً). يُستخدم لحل مشكلة تبادل المفاتيح السرية (مثل تبادل مفتاح الجلسة في TLS).
2. **ما هو OAEP؟**
   **Optimal Asymmetric Encryption Padding (مع SHA-256)**: طبقة حشو عشوائية تضيف عشوائية للرسالة قبل التشفير بـ RSA، مما يمنع الهجمات على النمط المتكرر ويجعل تشفير نفس الرسالة ينتج مخرجاً مختلفاً كل مرة.
3. **كيف يعمل في الكود؟**
   - `GenerateRsaKeyPair(2048)`: يولد مفتاح RSA 2048-bit ويصدر العام بصيغة `-----BEGIN PUBLIC KEY-----` (X.509 SPKI) والخاص بصيغة `-----BEGIN RSA PRIVATE KEY-----` (PKCS#1).
   - `EncryptRsaOaep`: يستورد المفتاح العام بـ `CryptImportPublicKeyInfoEx2` ويشفر بـ `BCRYPT_PAD_OAEP` + `BCRYPT_SHA256_ALGORITHM`.
   - `DecryptRsaOaep`: يستورد المفتاح الخاص ويفك التشفير بنفس الحشو OAEP-SHA256.
4. **كيف تعرضه قدام الدكتور؟**
   - اضغط `Generate New 2048-bit Keypair` &larr; اضغط `Encrypt with Public Key (RSA-OAEP)` &larr; اضغط `Decrypt with Private Key`.
5. **المزايا والقيود**: يحل مشكلة تبادل المفاتيح، لكنه أبطأ من AES ومحدود الطول (لـ RSA-2048 مع OAEP-SHA256 أقصى حجم للرسالة هو **190 بايت** فقط)، لذلك في الأنظمة الحقيقية يُستخدم **Hybrid Encryption** (RSA لنقل مفتاح AES، وAES لتشفير البيانات الكبيرة).

---

### C. SHA-256 (Cryptographic Hash Function)
1. **ما هو ولماذا يُستخدم؟**
   دالة تجزئة تشفيرية (Hash Function) تحول أي نص بأي طول إلى بصمة ثابتة الطول (**256 bits = 64 Hex chars**). تُستخدم للتحقق من سلامة الملفات (Integrity)، وتخزين بصمات Session Tokens، وداخل التواقيع الرقمية.
2. **نقطة جوهرية للمناقشة**:
   **SHA-256 دالة أحادية الاتجاه (One-Way) وليست تشفيراً!** لا يوجد مفتاح ولا توجد عملية "فك هاش" (No Decryption).
3. **الخصائص**:
   - **Deterministic**: نفس المدخل يعطي نفس الناتج دائماً (مثلاً `"abc"` تعطي دائماً `ba7816bf...`).
   - **Avalanche Effect**: تغيير حرف واحد أو نقطة يغير قرابة 50% من البتات بشكل غير متوقع.
   - **Collision & Pre-image Resistance**: مستحيل عملياً عكس البصمة أو إيجاد مدخلين لهما نفس البصمة.
4. **كيف تعرضه قدام الدكتور؟**
   - افتح تبويب `C. SHA-256`، أظهر الهاش المحسوب تلقائياً، ثم أضف نقطة `.` أو غيّر حرفاً واحداً وشاهد البصمة تتغير بالكامل فوراً.

---

### D. Digital Signatures (`SHA256withRSA`)
1. **ما هي ولماذا تُستخدم؟**
   إثبات هوية المرسل (**Authenticity**)، ضمان عدم تعديل الرسالة (**Integrity**)، ومنع المرسل من إنكار توقيعه (**Non-Repudiation**).
2. **كيف تعمل خطوة بخطوة في الكود؟**
   - **التوقيع (`SignMessage`)**: يحسب السيرفر `SHA-256(message)` (32 بايت) ثم يوقع البصمة بالمفتاح الخاص (`BCryptSignHash` بوضع `BCRYPT_PAD_PKCS1` + SHA-256) لإنتاج التوقيع (512 حرف Hex لمفتاح 2048-bit).
   - **التحقق (`VerifySignature`)**: يحسب السيرفر `SHA-256(message)` من النص المستلم، ويستدعي `BCryptVerifySignature` بالمفتاح العام لمقارنة التوقيع.
3. **كيف تعرضها قدام الدكتور؟**
   - اضغط `Generate Signing Keypair` (أو استخدم مفتاح RSA) &larr; اضغط `Sign Message (Private Key)` &larr; اضغط `Verify Signature (Public Key)` ليظهر `[VALID SIGNATURE]` &larr; عدّل حرفاً في نص المستند أو اضغط `Corrupt Signature` ثم اضغط `Verify` ليظهر `[INVALID SIGNATURE]`.

---

## القسم الثاني: الخوارزميات الكلاسيكية (`Classical Cryptography — Educational Only`)

> **تحذير أمني أساسي**: الخوارزميات الثلاث التالية تاريخية وللشرح التعليمي فقط. **لا تصلح نهائياً لحماية أي بيانات حساسة حديثة** لأنها سهلة الكسر بالـ Brute-force أو تحليل التكرار (Frequency Analysis).

### F. Caesar Cipher
- **الفكرة**: استبدال كل حرف إنجليزي بحرف آخر يبعد عنه بمقدار ثابت `Shift Key` ($k$) في الأبجدية المكونة من 26 حرفاً.
- **المعادلات**:
  - التشفير: $E(x) = (x + k) \bmod 26$
  - فك التشفير: $D(x) = (x - k + 26) \bmod 26$
- **في الكود (`CaesarEncrypt` / `CaesarDecrypt`)**: يحفظ حالة الحرف (Capital/Small) ويترك المسافات والأرقام وعلامات الترقيم كما هي.
- **مثال**: نص `Hello, CyberShield!` مع `Shift = 5` &larr; `Mjqqt, HdgjwXmnjqi!`، وعند فك التشفير بـ `5` يعود `Hello, CyberShield!`.
- **القيود**: عدد المفاتيح الممكنة 25 فقط؛ يمكن كسرها في أجزاء من الثانية.

### G. Substitution Cipher
- **الفكرة**: استبدال كل حرف من `A–Z` بالحرف المقابل له في أبجدية مفتاحية مخصصة مكونة من **26 حرفاً إنجليزياً فريداً**.
- **في الكود (`ValidateSubstitutionKey`, `SubstitutionEncrypt`, `SubstitutionDecrypt`)**:
  - يتحقق أن المفتاح مكون من 26 حرفاً بدون أرقام أو رموز وبدون تكرار.
  - يبني مصفوفة عكسية `inverse[26]` لفك التشفير واستعادة النص الأصلي بدقة، مع الحفاظ على المسافات وعلامات الترقيم وحالة الأحرف.
- **مثال**: بالمفتاح `QWERTYUIOPASDFGHJKLZXCVBNM`، نص `Hello, CyberShield!` يصبح `Itssg, EnwtkLiotsr!`.
- **القيود**: رغم أن عدد المفاتيح $26! \approx 4 \times 10^{26}$، إلا أن الحرف نفسه يُستبدل بنفس الحرف دائماً، فتُكسر بسهولة بتحليل تكرار الحروف الإنجليزية (`E, T, A, O, I, N`).

### H. Zigzag / Rail Fence Cipher
- **الفكرة**: شفرة تبديل مواقع (**Transposition Cipher**) وليست استبدالاً؛ تكتب أحرف الرسالة بشكل متعرج (قطرياً للأسفل ثم للأعلى) على عدد محدد من المسارات (`Rails >= 2`)، ثم تقرأ كل مسار سطراً بسطر.
- **في الكود (`RailFenceEncrypt`, `RailFenceDecrypt`)**:
  - يتحقق أن `2 <= rails <= 100`.
  - يوزع كل حرف (بما في ذلك المسافات وعلامات الترقيم) على الـ Rail الحالي مع عكس الاتجاه عند الوصول للقمة أو القاع.
  - عند فك التشفير، يحسب طول كل Rail أولاً بنفس النمط المتعرج ثم يوزع النص المشفر على المسارات ويعيد قراءتها قطرياً لاسترجاع الرسالة الأصلية تماماً.
- **مثال**: نص `DEFEND THE EAST WALL!` مع `Rails = 3` &larr; `DNHAW!EEDTEES ALF  TL` وعند فك التشفير يعود `DEFEND THE EAST WALL!`.
- **القيود**: عدد المسارات الممكنة صغير جداً، ويسهل تخمينه أو كسره بتجربة كل قيم `rails`.
