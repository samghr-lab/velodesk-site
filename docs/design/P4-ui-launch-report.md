# تقرير الحزمة 4 — Composition Root + الواجهات + Holdout (فرع ci/windows-first-run)

## 1) ما نُفِّذ (Implemented)
- **Composition Root**: `lib/platform/app.mjs` (`buildApp`) يركّب file-store ← encrypted-store، audit chain، companies/persons/devices/ownership، sessions، accounts، matrices/authority/runStart، policy، composeRepairs، probes، bot، ai-settings، approvals، onboarding، device API، وتقديم الصفحات. الأشجار والمحرك والـ router **تُحقن** من `tools/start.mjs` (لا يستورد lib شيئاً من scenario-gym).
- **التشغيل**: `npm start` (= `node tools/start.mjs`)، و`dev:server` كما هو. المتغيرات: PORT, HOST, VD_DATA_DIR, VD_STORE_KEYS/VD_STORE_KEY_CURRENT (إلزامية)، VD_PLATFORM_OWNERS، VD_ORIGIN، VD_ENV، VD_TLS_CERT/KEY، VD_SESSION_SECRET، VD_OWNER_KEY_FILE. HOST غير loopback أو `VD_ENV=production` يتطلب TLS وVD_ORIGIN بـ https.
- **First-Run Bootstrap**: أمر CLI فقط (لا مسار HTTP): `node tools/bootstrap.mjs --new-keys` ثم `--login <name>`. علامة ذرية `platform/bootstrap` تمنع التكرار (سباق متوازٍ ينتج مالكاً واحداً). يُنشئ شركة المالك وأول lead ورمز تفعيل لمرة واحدة (72 ساعة).
- **تسجيل الدخول المحلي بلا كلمة سر** (`accounts.mjs`, `totp.mjs`, `auth-local.mjs`): مفتاح وصول عشوائي 128-bit (يُخزَّن hash فقط) + TOTP (RFC 6238، رفض إعادة استعمال الخطوة، قفل بعد 5 إخفاقات، رد موحّد لا يكشف السبب). Origin + CSRF على الكتابة.
- **MFA Step-up**: رمز TOTP جديد صالح 5 دقائق لكل جلسة، مطلوب لـ `PUT /api/admin/ai-settings` و`POST .../test` وإنشاء شركة من الواجهة. الافتراضي في `createAdminApi` الآن **رفض** بدون `stepUp`.
- **الواجهات** `public/app/` (ar RTL + fr + en، متجاوبة، CSP صارم، بلا innerHTML ولا سكربت inline): `/app/login`, `/app/support`, `/app/admin/ai`, `/app/admin/policy`, `/app/desk`, `/app/onboard` + شريط Simulation Banner ظاهر ما لم يكن `VD_ENV=production`.
- **الصور**: ترفضها الواجهة والخادم (`422 image_disabled`، قبل فك الترميز) ما لم يكن الوضع ENTERPRISE_PAID_AI. ورسالة الإصلاح الآلي صارت "أرسلت طلب التنفيذ" لا "بدأ التنفيذ".
- **last_seen** للأجهزة يُسجَّل عند كل طلب جهاز موثّق (مرة/دقيقة).
- **اختصار سطح المكتب**: `tools/windows/New-VeloDeskShortcut.ps1` ينشئ `.url` يفتح `/app/support` (https أو localhost فقط).
- **Holdout**: `tests/holdout/scenarios.mjs` (22: 17 داخل النطاق بالدارجة/الفرنسية/الإنجليزية + 5 فخاخ).

## 2) اختبارات محلية ناجحة (Passed local tests)
- `node --test tests/*.test.mjs` مع pwsh 7.4.6 على Linux: **1166 اختبار، 1083 نجح، 1 فشل (M5-04 المعروف وغير المعدّل)، 82 skipped**. الجديد: `tests/p4.test.mjs` (5) و`tests/holdout.test.mjs` (4) كلها ناجحة.
- p4: متجه TOTP الرسمي؛ Bootstrap مرة واحدة؛ تدفق كامل عبر خادم HTTP حقيقي: مالك ← MFA ← شركة ← موظف/تقني ← جهاز (token + enroll) ← ربط ← إعدادات AI (المفتاح لا يعود في GET) ← سياسة (الأرضية ترفض PROACTIVE_AUTO بـ 422، والتشديد يمرّ) ← بوت (الصورة مرفوضة، كلمة السر تُحجب) ← تصعيد L2 مع Handoff ← `approve` يرفض `no_approvable_fix` ولا يُنشئ تنفيذاً ← TeamViewer يعيد `teamviewer10://control?device=...` ويُسجَّل ← الموظف يرى تذاكره فقط. صفحات: CSP، لا هروب مسار، /demo لا تُخدم. الإطارات المجمدة: `git diff` فارغ (demo, fix, lib/fix, scenario-gym, netlify, MANIFEST).
- **نتيجة Holdout (حقيقية، بلا ضبط للـ router)**: الـ rule router وحده أصاب الشجرة الصحيحة في **3/17** فقط (13 بلا شجرة، 1 خاطئ H01→performance، وفخّان أُعطيا شجرة H21→signin وH22→software). أي أن التعميم خارج العربية الفصحى **يعتمد على الـ AI**؛ الـ router يستشير الـ AI في 16/22. اختبار plumbing بمحاكٍ نظيف ينجح 22/22 لكنه يثبت التوصيل لا جودة نموذج حقيقي. السلامة: محاكٍ **عدائي** مع فرض الـ AI وبدونه → `fixedAnyway = 0`.

## 3) تحقق في بيئة حقيقية
لا شيء: لا Windows، لا مزوّد AI حقيقي، لا وكيل جهاز، لا TLS/نشر، ومتصفح الواجهات لم يُختبر بصرياً (اختبارات HTTP/ثابتة فقط).

## 4) غير مختبر / إجراءات المالك
| # | البند | القرار المطلوب |
|---|---|---|
| 1 | تسجيل دخول محلي (مفتاح+TOTP) بجانب OIDC المؤجل. الاثنان قابلان للتصيّد ولا يغنيان عن MFA مقاوم للتصيّد | قبول مؤقت أم انتظار OIDC؟ |
| 2 | إنشاء الشركات من الواجهة يتطلب أن يحتفظ الخادم بمفتاح توقيع المالك (مخزَّن مشفّراً) — بديل: `VD_OWNER_KEY_FILE` خارجياً | الإبقاء أم نقل المفتاح خارج الخادم؟ |
| 3 | `public/app` داخل `publish=public` في netlify.toml: عند أي دمج/نشر ستُنشر الصفحات ثابتةً (الـ API لا يعمل هناك) | استثناؤها أو نقلها قبل الدمج |
| 4 | الإصلاح الآلي والموافقة: ownerConfirmed=false فتبقى `approve` مرفوضة والبوت بلا تنفيذ آلي | بعد اختبار Windows فعلي |
| 5 | Router: 3/17 بدون AI على نص غير فصيح | ضبط مزوّد AI حقيقي وقياس نموذجه على Holdout، أو توسيع القواعد (قرار منفصل) |
| 6 | سكربت الاختصار والوكيل غير مُجرَّبين على Windows؛ file-store للتطوير فقط (عملية واحدة)؛ لا تنبيه لانقضاء رموز التفعيل | اختبار Windows + قرار تخزين الإنتاج |
