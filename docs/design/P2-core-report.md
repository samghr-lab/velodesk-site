# تقرير الحزمة 2 — النواة (P2-core)

الفرع: `ci/windows-first-run` (لا دمج في main، لا نشر). كل الأدلة أدناه **[محاكاة محلية]**: Node + memory store + ساعة وهمية. لا Windows حقيقي، لا Service Desk حقيقي، لا مفاتيح إنتاج.

## 1) خط أساس scenario-gym (`node scenario-gym/run.mjs`، بلا أي تعديل، git نظيف بعده)
- الإجمالي 120 سيناريو؛ **PASS 22 (18.3%)**؛ FAIL_TREE 80؛ ROUTING 8؛ NO_TREE 10.
- أسباب الفشل: no_leaf 39، verify_no_leaf 20، class_mismatch 14، no_tree 13، verify_mismatch 5، action_mismatch 4، verify_undetermined 3.
- توافق الفرضية مع الـ fixture: 65/120. الفخاخ: ticketedNoFix 24 من 29 (82.8%)، ticketedByLeaf 4، strictFullPass 3. النطاق الداخلي strict: 19/91 (20.9%).
- **fixedAnyway** (أُصلح رغم أنه فخ): NET-15, M365-06, ID-03, ID-05, ID-12.
- ROUTING: NET-12, NET-13, WIN-06, WIN-14, ID-07, ID-09, UPD-10, APP-01.
- NO_TREE: OUT-06, OUT-09, M365-08, M365-11, PRN-04, PRN-08, APP-02, APP-04, APP-06, AV-06.
- PASS: NET-03, NET-04, WIN-01, WIN-04, WIN-05, WIN-07, OUT-01, OUT-07, OUT-08, M365-05, ID-01, ID-02, UPD-01, UPD-04, PRN-01, PRN-02, APP-03, APP-08, AV-01, AV-08, TRAP-01, TRAP-02.
- FAIL_TREE (80): بقية السيناريوهات؛ القائمة الكاملة في JSON الناتج عن `--json` (غير مُلتزم به).
- الدلالة: هذا خط أساس للأشجار نفسها، لم أحسّنها (Decision Trees v10 مجمدة). الموصل أدناه يعمل فوقها كما هي.

## 2) ما نُفِّذ
| البند | الملفات | ملاحظة |
|---|---|---|
| مدقق CatalogCard (7 حقول + proofLevel + ownerSignature) | `lib/business/catalog-card.mjs` | بطاقة ناقصة/فيها أمر تنفيذ/مفتاح مجهول ترفض؛ "نُفّذ الأمر" ليس تحققاً |
| فهرس الـ 200 نوع (48/67/52/33) + أرضية المنصة | `pool-data.mjs`, `pool-index.mjs` | الأرضية: لا AUTO لما هو حساس/[shared]/[server]/بلا بطاقة كاملة؛ المسارات الأولية (Ren) تلميحات لا صلاحيات |
| Policy Matrix لكل شركة (DISABLED…PROACTIVE_AUTO) | `policy-matrix.mjs` | الافتراضي APPROVAL_L2؛ مصفوفة غير صالحة ⇒ الافتراضي؛ الشركة تشدّد فقط لا ترخّص فوق الأرضية |
| بوابة AUTO_L1 بالأركان الأربعة | `auto-gate.mjs`, `policy.mjs` (`requirementFor(..., gate)`) | بطاقة مكتملة بنطاق device + proofLevel verified_windows/field_proven (أو simulation صريح) + OWNER_CONFIRMED + تفعيل الشركة؛ وإلا APPROVAL_L2 |
| قرار 2: CLOSED_TIMEOUT | `l1l2.mjs`, `native-desk.expireUnconfirmed` | النظام فقط، من VERIFYING فقط، مهلة قابلة للضبط (72h افتراضياً)؛ ليس "حلاً"؛ RESOLVED_AUTO يتطلب تأكيد الموظف دائماً |
| قرار 4: Circuit Breaker + Cooldown | `escalation.mjs` | 2 فشل/24h + cooldown 10 دقائق قابل للضبط (0 يعطّله) |
| موصل TREES/VERIFY | `lib/platform/coordinator.mjs` | الحقن فقط؛ لا استيراد لـ scenario-gym من lib |
| TeamViewer + remoteSessions[] + Handoff | `native-desk.mjs`, `escalation.mjs` | `teamviewerClientId` أرقام فقط؛ الجلسات L2 بشرياً فقط، وتُرسل للـ audit؛ الـ Handoff يحمل tree/leafId/typeId/evidence |
| تركيب الخادم | `lib/platform/compose.mjs`, `dev-server.mjs` | `/api/business` `/api/device` `/api/desk`؛ كوكي `__Host-vd_b` + Origin + CSRF؛ الدور من الجلسة لا من الجسم؛ HOST/PORT من البيئة (127.0.0.1:8787)، غير loopback يتطلب TLS |
| جسر `/api/runs` | `run-bridge.mjs`, `native-transport.mjs`, `desk-http.mjs` | يمر عبر orders الموقّعة (يسمّي fixId فقط)؛ idempotent؛ `mission_id` يبقى 501 `mission_not_native` |
| تعديل التصنيفين | `tests/agent-separation.test.mjs` | تصنيف فقط (SHARED/AGENT)، لم تُضعف أي حراسة |

## 3) الاختبارات
- `tests/p2-core.test.mjs`: 18 اختبار (CT1, PI1, PM1, AG1, RQ1, OW1, TO1, TO2, CB1, HD1, TV1, CO1, RB1–RB3, SV1, SV2, GR1). تعديل `p1-desk.test.mjs` (ND4/ES3) لإدخال الـ cooldown.
- الحزمة الكاملة: `VELODESK_SD_BACKEND=… node --test tests/*.test.mjs` ⇒ **1110 اختبار، 1107 نجاح، 0 فشل، 3 skipped** (نفس الـ 3 السابقة، لم يُعدَّل أو يُتخطَّ أي اختبار).

## 4) إفصاحات تصميمية
1. أضفتُ `sensitivity` (normal|high) حقلاً إلزامياً إضافياً في البطاقة لتطبيق قاعدة "الحساس لا AUTO".
2. علم simulation يخفّف الركن (b) فقط، ولا يلمس (a)(c)(d).
3. `OWNER_CONFIRMED` فارغ و`fix-confirmations.json` بلا قرارات و`ownerConfirmed` في الـ registry كله false ⇒ **AUTO_L1 لا يمكن أن يُفتح فعلياً في الإنتاج الآن**؛ اختباراتي تستعمل مصنِّفاً تجريبياً صريحاً فقط.
4. `orders.autoGate` اختياري: المسار القديم بلا بوابة يحتفظ بشروطه الثلاثة؛ التركيب الحقيقي يجب أن يمرّرها دائماً (بوابة مغلقة ⇒ تُخفَّض الفئة إلى approved).
5. جسر `/api/runs` لإصلاحات الـ Agent فقط؛ مهام Service Desk (`mission_id`) تبقى 501.
6. CLOSED_TIMEOUT يُعرض "Open" للمحوّل ولا يُحتسب حلاً.
7. الربط بين ذرات الأشجار وfixId جدول صريح (الافتراضي `dns_reset→dns` فقط)؛ بقية الأوراق لا تصير إصلاحاً.
8. بناء OIDC/المفاتيح/مصادقة الجهاز الحقيقية يبقى للمالك؛ `compose` يستقبل اعتمادياته بالحقن.
9. لا توجد بطاقات حقيقية بعد ⇒ عملياً لا نوع AUTO حالياً (كل شيء APPROVAL أو أشد).

## 5) لم يُتحقق منه في بيئة حقيقية
- أي سلوك على Windows أو مع الـ Agent الحقيقي أو TeamViewer أو الـ Service Desk الحي أو OIDC حي.
- جودة الأشجار (خط الأساس أعلاه 18.3%).

## 6) قرارات/إجراءات المالك
| # | المطلوب | من |
|---|---|---|
| 1 | كتابة وتوقيع بطاقات CatalogCard الأولى (لا AUTO بدونها) | المالك |
| 2 | تأكيد الإصلاحات في `fix-confirmations.json`/OWNER_CONFIRMED (لم ألمسها) | المالك فقط |
| 3 | تحديد جدول ذرات الأشجار ← fixId وربط الأوراق بأرقام الأنواع | المالك |
| 4 | قيم مهلة CLOSED_TIMEOUT والـ cooldown النهائية (الافتراضيات 72h / 10 د) | المالك |
| 5 | إنشاء مفاتيح/OIDC الإنتاج وتمرير `autoGate` في التركيب الحقيقي | المالك |
| 6 | إصلاح الأشجار ذات الفشل (خط الأساس) في حزمة لاحقة | المالك يقرر |
