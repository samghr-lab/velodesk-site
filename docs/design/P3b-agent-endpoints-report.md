# الحزمة 3ب: تقرير الوكيل المؤسسي ومسارات HTTP

الفرع `ci/windows-first-run` · التاريخ 2026-12-14 · لا دمج في `main`، لا نشر، لا PR.

## 0. الخلاصة

- مسارات الخادم المطلوبة مكتوبة ومختبَرة محلياً داخل العملية (memory store، مزودو ذكاء وهميون، حقائق جهاز وهمية).
- **سكربتات PowerShell الجديدة كلها في مستوى `classified / simulated`.** لم يُشغَّل أي منها على Windows أو Windows PowerShell 5.1، وغير موقّعة، ولم يُصلح أي Playbook جهازاً حقيقياً.
- **لا يوجد composition root** يبني هذه الخدمات ويشغّلها معاً (`composeServer` يستقبلها جاهزة). لا شيء منشور.
- مع الـ registry الحقيقي (`ownerConfirmed=false` كما أمرت): لا إصلاح آلي من البوت، وزر الموافقة يعيد `no_approvable_fix`. المسار الكامل مُثبت فقط بـ classifier اختباري.

## 1. الاختبارات

| التشغيل | الإجمالي | نجح | فشل | متخطّى |
|---|---|---|---|---|
| `node --test tests/*.test.mjs` | 1157 | 1040 | 1 | 116 |
| نفسه مع `VELODESK_PS_EXE` = pwsh 7.4.6 (Linux) | 1157 | 1074 | 1 | 82 |

- الفشل الوحيد في الحالتين هو `M5-04`، وبقي كما هو.
- `tests/p3b.test.mjs`: 26 اختباراً (24 بدون PowerShell، وكلها تنجح معه).
- ملاحظة: قلتَ إن pwsh غير متاح في الحاوية؛ نزّلت نسخة Linux مؤقتة خارج المستودع. هذا **ليس دليلاً على Windows**.

تغييرات على اختبارات قائمة (لم يُضعَف أي assertion):
- `agent-separation`: أضفت `probe-contract.mjs` و`policy-floor.mjs` إلى قائمة التصنيف `SHARED`.
- `s5-device-channel` و`s5-device-http` و`s5-integration` و`tools/win-vm-test/test-platform.mjs`: أضفت `autoGate` مفتوحاً بتعليق `TEST ONLY` لأنه صار إلزامياً.

## 2. المنفَّذ (implemented + passed local tests)

### فجوات 3أ
- `createOrderService` يرفض الإنشاء بدون `autoGate`. ويُعاد فحص البوابة **عند التسليم** (`claim`): إن أُغلقت بعد الإنشاء يصبح الطلب `failed_to_start / auto_gate_closed`.
- **`GEMINI_MODEL` الافتراضي `gemini-3.8-flash` لا `gemini-2.5-flash`**: صفحة [Gemini deprecations](https://ai.google.dev/gemini-api/docs/deprecations) تقصر 2.5-flash على من استعمله سابقاً. يبقى قابلاً للتغيير.
- `aiRouted`: الخادم يطلب Read-Only Probes. لا يُرفع `aiRouted` إلا إذا أثبتت **قراءات الجهاز وحدها** شروط `when` لورقة؛ بعدها تطبَّق البطاقة والسياسة.

### مبدّل الذكاء
- محوّل OpenAI (Responses API، `store:false`)، الافتراضي `gpt-6-luna`.
- `GET/PUT /api/admin/ai-settings` و`POST .../test`: slots ‏`l1 / l2 / fallback`، والوضعان مع تحذير `DEMO_FREE_AI`.
- المفاتيح مشفّرة AES-256-GCM عبر `lib/store/encrypted-store.mjs`؛ الردّ `hasKey` و`maskedKey` فقط.
- "المالك" = قائمة `personId` في الإعداد (`VD_PLATFORM_OWNERS`)، لأنه لا يوجد دور owner. قائمة فارغة = لا أحد.

### المسارات
- `POST /api/bot/message`: للموظف فقط، 30 رسالة/ساعة، صورة حتى 2MB تُنزع منها EXIF/XMP ولا تُخزَّن، والنص يمر على `redact.mjs` قبل التخزين. الجهاز من سجل الملكية، ولا يُقبل `deviceId` أو `facts` أو `fixId` من العميل.
- **إضافة لم تطلبها:** أوراق `G` تحتاج ملاحظات لا يقرأها الجهاز، فأضفت أسئلة نعم/لا. إجابة الموظف تفتح خطوات إرشاد فقط ولا تشغّل إصلاحاً. وأضفت حالة `RESOLVED_GUIDED`.
- `GET/PUT /api/policy`: قراءة للفنيين، كتابة لـ lead بـ revision وسجل تدقيق. أرضية المنصة: البطاقة الوحيدة القابلة للآلي هي `dns`.
- `POST /api/desk/tickets/:id/approve`: `lead` فقط، لا موافقة ذاتية، والجهاز يجب أن يكون لصاحب الطلب.
- `remote-session`: يعيد `teamviewer10://control?device=<أرقام>`.
- `POST /api/onboarding`: الشركة بسجل موقّع من المالك فقط؛ الموظفون والرمز والربط.

### ثغرتان قديمتان أغلقتُهما (خارج نص الأمر)
في `desk-http`، كان بإمكان جلسة موظف أن: (1) ترى كل تذاكر الشركة، (2) ترسل `diagnose / remediate / outcome` فتعلن "نجاح مُتحقَّق"، وأن تفتح تذكرة باسم غيرها. الآن الموظف يرى تذاكره فقط، وله `confirm / reject / escalate` فقط.

## 3. وكيل Windows ‏(`agent/enterprise/`) — `classified / simulated`

| المكوّن | المحتوى | ما اختُبر |
|---|---|---|
| `VeloDesk-Probes.ps1` | Probes للقراءة فقط + `teamviewer_client_id` | parse + مطابقة الأسماء مع عقد الخادم |
| `playbooks/` ‏(16) + runner | plan افتراضياً، `-Apply` يشترط Authenticode، نطاق الجهاز فقط، تحقق ثم rollback | parse + plan / رفض غير الموقّع / فشل التحقق بـ stubs (لـ `dns` و`spooler_device`) |
| `VeloDesk-EnterpriseAgent.ps1` | دورة الطلبات + Probe + 4 مراقبات + APIPA self-heal | stubs: إرسال المقاس فقط، طابور offline |

- `agent/device/VeloDesk-DeviceAgent.ps1` يُحمَّل بـ dot-source دون تعديل.
- **الـ Playbooks غير موصولة بالتنفيذ عن بعد:** الطلب الموقّع يحمل `fixId` من الـ catalog المجمّد فقط. يشغّلها فني على الجهاز.
- **APIPA self-heal معطّل افتراضياً** (`apipaSelfHeal`)، ولا يعمل حتى مع التفعيل قبل توقيع الملف.
- Rollback ليس موجوداً لكل Playbook ‏(`dns`, `print_stuck_job`, `outlook_offline_outbox`, `disk_smart`).
- خطوات بقيت يدوية: إيقاف Work Offline، حذف credentials المخزنة، اختيار جهاز الصوت الافتراضي.
- فجوات القياس: `work_offline` لا يُرسل أبداً، و`stuck_outlook_process` يُعرف فقط حين لا توجد العملية. لذلك `EM-1 / EM-2` لا تُثبتان آلياً.
- اتصالات خارجية من الجهاز: `1.1.1.1:443` وحلّ اسمين، و`w32tm` مع `time.windows.com`.

## 4. غير مختبَر / متبقٍّ

- أي شيء على Windows حقيقي، وأي مزوّد ذكاء حقيقي، وأي متصفح.
- `agent/enterprise` غير مضاف إلى أي GitHub Actions workflow.
- لقطة الشاشة تُرسل إلى مزوّد الذكاء بعد نزع الـ metadata فقط؛ **النص الظاهر داخل الصورة لا يُحجب**.
- إنشاء أول شركة عبر HTTP يحتاج جلسة مالك، أي وجود شخص مسبقاً.

## 5. قراراتك

| # | القرار | توصيتي |
|---|---|---|
| 1 | قبول `gemini-3.8-flash` بدل `2.5-flash` | قبول |
| 2 | توسيع الـ allowlist ليشغّل الخادم الـ Playbooks عن بعد | تأجيله حتى اختبارها على Windows |
| 3 | من يوقّع السكربتات (شهادة Authenticode) | شهادة اختبار للـ lab أولاً |
| 4 | تفعيل `apipaSelfHeal` | يبقى معطّلاً |
| 5 | اشتراط MFA لمسار إعدادات الذكاء | نعم قبل أي استعمال حقيقي |
| 6 | إرسال لقطات الشاشة إلى المزوّد | في `ENTERPRISE_PAID_AI` فقط |
| 7 | قبول قيود الموظف الجديدة في `desk-http` | قبول |

الخطوة التالية المقترحة: اختبار Windows فعلي للـ Probes ثم الـ Playbooks على VM، قبل `ownerConfirmed` وقبل الحزمة 4.
