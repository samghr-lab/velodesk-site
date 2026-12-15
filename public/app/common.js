/* Shared by every page under /app: language (ar RTL, fr, en), API calls with the session's CSRF token, header, simulation banner. Data is only ever set as text. */
const LANGS = ["ar", "fr", "en"];
const T = {
  su_title: ["طلب تجربة المنصة", "Demander un essai", "Request a trial"], su_company: ["اسم الشركة", "Nom de l'entreprise", "Company name"], su_contact: ["اسم المسؤول", "Nom du responsable", "Your name"], su_email: ["البريد الإلكتروني", "E-mail", "Email"], su_login: ["اسم الدخول المطلوب (أحرف لاتينية)", "Identifiant souhaité (lettres latines)", "Desired login name (latin letters)"],
  su_send: ["إرسال الطلب", "Envoyer la demande", "Send request"], su_saved: ["احفظ رمز المتابعة؛ لا يظهر مرة أخرى:", "Conservez ce code de suivi ; il ne sera plus affiché :", "Keep this status code; it is not shown again:"], su_check: ["متابعة الطلب", "Suivre la demande", "Check status"], su_code: ["رمز المتابعة", "Code de suivi", "Status code"],
  su_pending: ["قيد المراجعة من فريق VeloDesk.", "En cours d'examen par VeloDesk.", "Under review by VeloDesk."], su_rejected: ["تم رفض الطلب.", "Demande refusée.", "Request rejected."], su_accepted: ["تم قبول الطلب. رمز تفعيل حسابك (يظهر مرة واحدة) — استعمله في صفحة الدخول:", "Demande acceptée. Votre code d'activation (affiché une fois) — utilisez-le sur la page de connexion :", "Accepted. Your activation code (shown once) — use it on the sign-in page:"], su_trial: ["نهاية التجربة", "Fin de l'essai", "Trial ends"],
  su_note: ["لا يُنشأ أي حساب قبل موافقة المالك. لا ترسل كلمات سر.", "Aucun compte n'est créé avant l'accord du propriétaire. N'envoyez aucun mot de passe.", "No account is created before the owner accepts. Never send passwords."],
  nav_signups: ["الطلبات والاشتراكات", "Demandes et abonnements", "Sign-ups and plans"], accept: ["قبول", "Accepter", "Accept"], reject: ["رفض", "Refuser", "Reject"], days: ["أيام التجربة", "Jours d'essai", "Trial days"], reqs: ["طلبات التسجيل", "Demandes d'inscription", "Sign-up requests"], subs: ["الاشتراكات", "Abonnements", "Subscriptions"],
  a_activate: ["تفعيل (ACTIVE)", "Activer (ACTIVE)", "Activate (ACTIVE)"], a_suspend: ["إيقاف", "Suspendre", "Suspend"], a_extend: ["تمديد 7 أيام", "Prolonger 7 jours", "Extend 7 days"], a_end: ["إنهاء العرض", "Terminer l'essai", "End trial"], blocked: ["اشتراك شركتك متوقف أو منتهٍ. تواصل مع VeloDesk.", "L'abonnement de votre entreprise est suspendu ou expiré. Contactez VeloDesk.", "Your company's subscription is suspended or expired. Contact VeloDesk."],
  nav_perm: ["الأذونات والتدقيق", "Droits et audit", "Permissions and audit"], p_people: ["الأشخاص والأدوار", "Personnes et rôles", "People and roles"], p_policy: ["السياسة الحالية (غير الافتراضي)", "Politique actuelle (hors défaut)", "Current policy (non-default)"], p_audit: ["آخر الأحداث الموثّقة", "Derniers événements journalisés", "Latest audited events"], acct: ["الحساب", "Compte", "Account"], when: ["الوقت", "Heure", "Time"], what: ["الحدث", "Événement", "Event"], who: ["الفاعل", "Acteur", "Actor"],
  w_apipa: ["عنوان APIPA", "APIPA", "APIPA"], w_disk_low: ["القرص ممتلئ", "Disque plein", "Disk low"], w_smart_bad: ["SMART سيئ", "SMART défaillant", "SMART bad"], w_spooler_stopped: ["Spooler متوقف", "Spooler arrêté", "Spooler stopped"], w_tuntrust_down: ["TunTrust متوقف", "TunTrust arrêté", "TunTrust down"],
  w_note: ["المراقبات: الوكيل يبلّغ عن المشكلات الجديدة فقط ولا يبلّغ بزوالها، فما يظهر هو «آخر رصد» وليس حالة حية.", "Surveillance : l'agent signale seulement les nouveaux problèmes, jamais leur disparition ; c'est donc « dernière détection », pas un état en direct.", "Watchers: the agent reports only NEW problems, never that one went away, so this shows 'last detected', not a live state."],
  title: ["VeloDesk", "VeloDesk", "VeloDesk"],
  sim: ["وضع المحاكاة — غير موقَّع على Windows. لا يوجد ما يثبت تنفيذاً حقيقياً على أي جهاز.", "Mode simulation — non signé sous Windows. Aucune exécution réelle n'est prouvée.", "Simulation mode — not signed for Windows. No real execution on any device is proven."],
  login: ["تسجيل الدخول", "Connexion", "Sign in"], logout: ["خروج", "Déconnexion", "Sign out"], user: ["اسم الدخول", "Identifiant", "Login name"], key: ["مفتاح الوصول", "Clé d'accès", "Access key"],
  totp: ["رمز التطبيق (6 أرقام)", "Code de l'application (6 chiffres)", "Authenticator code (6 digits)"], activate: ["تفعيل حساب جديد", "Activer un nouveau compte", "Activate a new account"],
  code: ["رمز التفعيل", "Code d'activation", "Activation code"], next: ["التالي", "Suivant", "Next"], confirm: ["تأكيد", "Confirmer", "Confirm"],
  savekey: ["احفظ مفتاح الوصول في مدير كلمات السر الآن؛ لن يظهر مرة أخرى. ثم أضف السر في تطبيق التحقق.", "Enregistrez la clé d'accès dans votre gestionnaire maintenant ; elle ne sera plus affichée. Ajoutez ensuite le secret à l'application.", "Save the access key in your password manager now; it is not shown again. Then add the secret to your authenticator."],
  activated: ["تم التفعيل. يمكنك الدخول (انتظر الرمز التالي).", "Compte activé. Connectez-vous (attendez le code suivant).", "Activated. Sign in (wait for the next code)."],
  nav_support: ["الدعم", "Assistance", "Support"], nav_desk: ["التذاكر", "Tickets", "Desk"], nav_policy: ["السياسات", "Politiques", "Policy"], nav_ai: ["الذكاء", "IA", "AI"], nav_onboard: ["التسجيل", "Inscription", "Onboarding"],
  describe: ["صف المشكلة (لا تكتب أي كلمة سر أو رمز)", "Décrivez le problème (jamais de mot de passe)", "Describe the problem (never type a password or PIN)"], send: ["إرسال", "Envoyer", "Send"], refresh: ["تحديث", "Actualiser", "Refresh"], fresh: ["مشكلة جديدة", "Nouveau problème", "New problem"],
  yes: ["نعم", "Oui", "Yes"], no: ["لا", "Non", "No"], solved: ["تصلّحت", "C'est réparé", "It works now"], still: ["ما زالت", "Toujours en panne", "Still broken"],
  shot: ["صورة الخطأ (png / jpg)", "Capture de l'erreur (png / jpg)", "Error screenshot (png / jpg)"],
  shotoff: ["إرسال الصور معطل: لا يُسمح به إلا في وضع ENTERPRISE_PAID_AI.", "Envoi d'images désactivé : autorisé uniquement en mode ENTERPRISE_PAID_AI.", "Screenshots are disabled: allowed only in ENTERPRISE_PAID_AI mode."],
  only_role: ["هذه الصفحة ليست لدورك.", "Cette page n'est pas pour votre rôle.", "This page is not for your role."], saved: ["تم الحفظ.", "Enregistré.", "Saved."], error: ["تعذر التنفيذ", "Échec", "Failed"],
  mfa: ["تأكيد MFA (رمز جديد من التطبيق) — صالح 5 دقائق", "Confirmation MFA (nouveau code) — valable 5 minutes", "MFA confirmation (a fresh code) — valid 5 minutes"],
  mode: ["الوضع", "Mode", "Mode"], demo: ["DEMO_FREE_AI — تحذير: المزود المجاني قد يستعمل البيانات. لا ترسل بيانات حقيقية.", "DEMO_FREE_AI — attention : un service gratuit peut utiliser les données. Aucune donnée réelle.", "DEMO_FREE_AI — warning: a free tier may use the data. No real data."],
  ent: ["ENTERPRISE_PAID_AI", "ENTERPRISE_PAID_AI", "ENTERPRISE_PAID_AI"], none_ai: ["بدون ذكاء (قواعد فقط)", "Sans IA (règles seules)", "No AI (rules only)"], ack: ["أقر بشروط الخدمة غير المدفوعة", "J'accepte les conditions de l'offre gratuite", "I acknowledge the unpaid-tier terms"],
  provider: ["المزود", "Fournisseur", "Provider"], model: ["اسم الموديل (قابل للتعديل)", "Nom du modèle (modifiable)", "Model name (editable)"], apikey: ["مفتاح API (اتركه فارغاً للإبقاء)", "Clé API (vide = inchangée)", "API key (leave empty to keep)"], billed: ["مشروع Gemini بفوترة مفعلة", "Projet Gemini avec facturation", "Gemini project has billing enabled"],
  save: ["حفظ", "Enregistrer", "Save"], test: ["اختبار الاتصال", "Tester la connexion", "Test connection"], unset: ["غير محدد", "Non défini", "Not set"],
  cards: ["بطاقات الإصلاح", "Fiches de réparation", "Repair cards"], types: ["أنواع التذاكر", "Types de tickets", "Ticket types"], filter: ["بحث", "Filtrer", "Filter"], dflt: ["افتراضي (بموافقة L2)", "Par défaut (approbation L2)", "Default (L2 approval)"],
  DISABLED: ["معطل", "Désactivé", "Disabled"], GUIDE_ONLY: ["إرشاد", "Guidage", "Guide only"], APPROVAL_L2: ["بموافقة L2", "Approbation L2", "L2 approval"], AUTO_L1: ["آلي L1", "Auto L1", "Auto L1"], PROACTIVE_AUTO: ["استباقي", "Proactif", "Proactive"],
  locked: ["مقفل", "Verrouillé", "Locked"], nowin: ["غير مؤكد على Windows", "Non confirmé sous Windows", "Not confirmed on Windows"], noowner: ["المالك لم يؤكد", "Non confirmé par le propriétaire", "Owner has not confirmed"],
  devices: ["الأجهزة", "Appareils", "Devices"], host: ["الاسم", "Nom", "Host"], owner: ["صاحبه", "Utilisateur", "User"], seen: ["آخر ظهور", "Vu la dernière fois", "Last seen"], never: ["لم يتصل", "Jamais", "Never"], state: ["الحالة", "État", "State"],
  q1: ["طابور L1 (مراقبة)", "File L1 (suivi)", "L1 queue (watch)"], q2: ["طابور L2", "File L2", "L2 queue"], empty: ["لا شيء", "Rien", "Nothing"], open: ["فتح", "Ouvrir", "Open"],
  approve: ["موافقة وتشغيل الإصلاح", "Approuver et lancer la réparation", "Approve and run the fix"], refuse: ["رفض", "Refuser", "Refuse"], tv: ["فتح جلسة TeamViewer", "Ouvrir une session TeamViewer", "Open TeamViewer session"], take: ["أخذ التذكرة", "Prendre", "Take"], resolve: ["حُلت", "Résolu", "Resolved"], close: ["إغلاق", "Clore", "Close"],
  queued: ["الطلب أُرسل للجهاز؛ لم تصل نتيجة تنفيذ بعد.", "Demande envoyée à l'appareil ; aucun résultat reçu.", "Request queued for the device; no execution result yet."], tvlink: ["رابط الجلسة (سُجلت في التدقيق)", "Lien de session (journalisé)", "Session link (recorded in the audit)"],
  company: ["إنشاء شركة", "Créer une entreprise", "Create a company"], tid: ["معرّف الشركة", "Identifiant entreprise", "Company ID"], cname: ["اسم الشركة", "Nom de l'entreprise", "Company name"], lead: ["اسم المسؤول", "Nom du responsable", "Lead name"], llogin: ["اسم دخول المسؤول", "Identifiant du responsable", "Lead login name"],
  emp: ["إضافة موظف", "Ajouter un employé", "Add a person"], name: ["الاسم", "Nom", "Name"], role: ["الدور", "Rôle", "Role"], employee: ["موظف", "Employé", "Employee"], technician: ["تقني", "Technicien", "Technician"],
  token: ["رمز تسجيل الوكيل", "Jeton d'inscription de l'agent", "Agent enrollment token"], hostname: ["اسم الحاسوب", "Nom de l'ordinateur", "Computer name"], gen: ["توليد", "Générer", "Generate"],
  map: ["ربط الموظف بالجهاز", "Lier une personne à un appareil", "Map a person to a device"], giveonce: ["سلّم رمز التفعيل لصاحبه؛ يظهر مرة واحدة.", "Remettez ce code à la personne ; affiché une seule fois.", "Give this activation code to the person; shown once."],
  steps: ["خطوات التثبيت (مختبر فقط: السكربت غير موقَّع)", "Installation (laboratoire : script non signé)", "Install steps (lab only: the script is not signed)"], leadonly: ["رمز الجهاز والربط: لمسؤول الشركة (lead) فقط.", "Jeton et liaison : responsable (lead) uniquement.", "Device token and mapping: company lead only."],
};
let lang = "ar";
try { const l = localStorage.getItem("vd_lang"); if (LANGS.includes(l)) lang = l; } catch { /* per-viewer convenience only */ }
export const t = (k) => (T[k] ? T[k][LANGS.indexOf(lang)] : k);
const painters = [];
export function onLang(fn) { painters.push(fn); }
export const $ = (id) => document.getElementById(id);
export function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) { if (k === "on") for (const [n, f] of Object.entries(v)) e.addEventListener(n, f); else if (v !== undefined && v !== null) e[k] = v; }
  e.append(...kids.filter((x) => x !== null && x !== undefined && x !== false));
  return e;
}
export const L = (tag, key, props = {}) => el(tag, { ...props, textContent: t(key) }, ); /* translated element, repainted on language change */
let csrf = null;
export async function api(path, { method = "GET", body } = {}) {
  const headers = {}; if (body !== undefined) headers["content-type"] = "application/json"; if (csrf && method !== "GET") headers["x-csrf"] = csrf;
  try {
    const r = await fetch(path, { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
    let data = {}; try { data = await r.json(); } catch { /* no body */ }
    return { status: r.status, ok: r.ok, data };
  } catch { return { status: 0, ok: false, data: { error: "network" } }; }
}
export function say(node, res, okText) { node.className = res.ok ? "ok" : "bad"; node.textContent = res.ok ? okText || t("saved") : t("error") + ": " + (res.data.error || res.data.reason || res.status); }
function paint() {
  document.documentElement.lang = lang; document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  for (const n of document.querySelectorAll("[data-i18n]")) n.textContent = t(n.dataset.i18n);
  for (const f of painters) f();
}
/* step-up box used by the pages that change sensitive things */
export function stepUpBox(node) {
  const input = el("input", { inputMode: "numeric", autocomplete: "one-time-code", maxLength: 6 }), out = el("p"), label = el("label"), btn = el("button", { type: "button" });
  label.dataset.i18n = "mfa"; btn.dataset.i18n = "confirm";
  btn.addEventListener("click", async () => { const r = await api("/api/auth/step-up", { method: "POST", body: { totp: input.value } }); say(out, r, "MFA ✓"); input.value = ""; });
  node.append(label, input, btn, out); paint();
}
/* roles: null = no sign-in needed; "owner" = platform owner; or a list of person roles. Returns the status object, or null when the page must not continue. */
export async function boot(roles) {
  const s = (await api("/api/app/status")).data; csrf = s.csrf || null;
  const u = s.user;
  const nav = el("header", {}, el("strong", { textContent: "VeloDesk" }));
  const link = (href, key) => { const a = el("a", { href }); a.dataset.i18n = key; nav.append(a); };
  if (u) {
    link("/app/support", "nav_support");
    if (u.role !== "employee") { link("/app/desk", "nav_desk"); link("/app/admin/policy", "nav_policy"); }
    if (u.owner) { link("/app/admin/ai", "nav_ai"); link("/app/admin/signups", "nav_signups"); }
    if (u.owner || u.role === "lead") link("/app/onboard", "nav_onboard");
    if (u.role === "lead") link("/app/permissions", "nav_perm");
  }
  nav.append(el("span", { className: "sp" }));
  const pick = el("select", {}, ...LANGS.map((l) => el("option", { value: l, textContent: l.toUpperCase() })));
  pick.value = lang; pick.style.width = "auto"; pick.setAttribute("aria-label", "language");
  pick.addEventListener("change", () => { lang = pick.value; try { localStorage.setItem("vd_lang", lang); } catch { /* ignore */ } paint(); });
  nav.append(pick);
  if (u) { const out = el("button", { className: "alt", type: "button", on: { click: async () => { await api("/api/auth/logout", { method: "POST", body: {} }); location.href = "/app/login"; } } }); out.dataset.i18n = "logout"; nav.append(el("span", { className: "mute", textContent: u.name }), out); }
  document.body.prepend(nav);
  if (s.simulation !== false) { const b = el("div", { className: "banner", id: "sim" }); b.dataset.i18n = "sim"; document.body.prepend(b); }
  paint();
  if (s.blocked) { const m = document.querySelector("main"); m.replaceChildren(el("div", { className: "card bad", textContent: t("blocked") })); return null; }
  if (roles === null) return s;
  if (!u) { location.href = "/app/login"; return null; }
  const allowed = roles === "owner" ? u.owner : roles.includes(u.role) || (roles.includes("owner") && u.owner);
  if (!allowed) { const m = document.querySelector("main"); m.replaceChildren(el("div", { className: "card bad", textContent: t("only_role") })); return null; }
  return s;
}
export { paint };
