# CYBERSHIELD – Complete Project Documentation & Presentation Guide

أهلاً بكم في التوثيق الفني الشامل لمشروع **CYBERSHIELD – Advanced Cybersecurity & Cryptography Management System**.  
المجلد ده مكتوب باللغة العربية الواضحة (باللهجة المصرية المبسطة مع الحفاظ على المصطلحات التقنية بالإنجليزية) ومبني بالكامل على **الكود الفعلي الموجود في المشروع** علشان كل عضو في الفريق يقدر يفهم النظام، يشرح دوره قدام الدكاترة، وينفّذ العرض العملي (Live Demo) بثقة.

---

## خريطة ملفات التوثيق (Documentation Navigation)

| # | اسم الملف | المحتوى والهدف | مناسب لمين؟ |
|---|---|---|---|
| 0 | [README.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/README.md) | دليل التنقل السريع بين ملفات التوثيق وتشغيل المشروع | كل الفريق |
| 1 | [Project_Overview.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Project_Overview.md) | ما هو CYBERSHIELD، المشكلة، الأهداف، الوحدات، التقنيات المستخدمة، والرسم المعماري | كل الفريق (خصوصاً المقدمة) |
| 2 | [Complete_Website_Explanation.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Complete_Website_Explanation.md) | شرح تفصيلي لكل صفحة في الموقع (كل قسم، حقل إدخال، زر، معالجة، وقاعدة البيانات) | كل الفريق |
| 3 | [Technical_Architecture.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Technical_Architecture.md) | شرح Frontend و C++17 Backend والـ Middleware والتحقق والأخطاء + سيناريوهات التنفيذ خطوة بخطوة | مسؤولي الـ Backend والـ Frontend |
| 4 | [Database_and_API_Documentation.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Database_and_API_Documentation.md) | شرح قاعدة بيانات PostgreSQL (`cybershield_db`) الـ 9 جداول + ERD + جدول كل الـ APIs | مسؤول قاعدة البيانات والربط |
| 5 | [Cryptography_Explained.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Cryptography_Explained.md) | شرح مفصل لكل خوارزميات التشفير الحديثة (AES-256-GCM, RSA-2048, SHA-256, Digital Signatures) والكلاسيكية (Caesar, Substitution, Rail Fence) | مسؤول معمل التشفير والخزنة |
| 6 | [Team_Roles_and_Responsibilities.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Team_Roles_and_Responsibilities.md) | تقسيم المشروع على أعضاء الفريق (قابل للتعديل حسب العدد) مع أسئلة وإجابات خاصة بكل دور | قائد الفريق وكل الأعضاء |
| 7 | [Project_Presentation_Script.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Project_Presentation_Script.md) | سكريبت كامل باللهجة المصرية للمناقشة أمام الدكاترة من المقدمة للخاتمة | كل الفريق يوم المناقشة |
| 8 | [Expected_Instructor_Questions.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Expected_Instructor_Questions.md) | أكثر من 45 سؤالاً متوقعاً من الدكاترة (أساسي ومتقدم) بإجابات دقيقة ومبسطة | كل الفريق للمراجعة |
| 9 | [Practical_Demo_Checklist.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Practical_Demo_Checklist.md) | قائمة تحقق عملية خطوة بخطوة لعرض كل صفحة في الموقع قدام الدكاترة | كل الفريق أثناء الـ Demo |
| 10 | [Source_Code_Guide.md](file:///d:/مشروع الدكتور 00عبد العزيز/CyberShield/CYBERSHIELD_DOCUMENTATION/Source_Code_Guide.md) | خريطة الكود المصدري بالكامل (اسم الملف، المسار، الدوال المهمة، الـ API، والجدول المرتبط) | كل الفريق لفهم الكود |

---

## ترتيب المذاكرة المقترح للفريق

1. **ابدأوا جميعاً بـ**: `Project_Overview.md` ثم `Complete_Website_Explanation.md`.
2. **قسموا الأدوار عبر**: `Team_Roles_and_Responsibilities.md`.
3. **كل عضو يذاكر الملفات المرتبطة بدوره** من: `Technical_Architecture.md` و`Database_and_API_Documentation.md` و`Cryptography_Explained.md` و`Source_Code_Guide.md`.
4. **قبل المناقشة بيومين**: راجعوا `Expected_Instructor_Questions.md` وتدربوا معاً على `Project_Presentation_Script.md` و`Practical_Demo_Checklist.md`.

---

## التشغيل السريع للمشروع

```powershell
# 1. ترجمة وبناء السيرفر (إذا لزم)
.\CyberShield\BUILD.bat

# 2. تشغيل قاعدة بيانات PostgreSQL والسيرفر
.\CyberShield\START_SERVER.bat
```

بعد تشغيل السيرفر، افتح المتصفح على:
- **لوحة التحكم**: `http://localhost:8080/index.html`
- **تسجيل الدخول**: `http://localhost:8080/login.html`
