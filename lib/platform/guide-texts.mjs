/* Arabic wording of the GUIDED action atoms of the triage trees (owner order P3b). Words for the employee only: no command, no link, never a request for a password or PIN.
   An atom without a text gives the generic line; a test lists the G atoms of the trees and requires a text for each. */
export const GUIDE_TEXT = Object.freeze({
  cable_swap: "جرّب كابل شبكة آخر أو منفذاً آخر.", ip_auto: "اضبط عنوان الشبكة على «تلقائي» من إعدادات الشبكة.", network_profile_private: "في إعدادات الشبكة اختر نوع الشبكة «خاصة» إن كنت في مقر العمل.",
  signal_measure_move_closer: "اقترب من نقطة الـ Wi-Fi ولاحظ هل تتحسن الإشارة.", layout_fix_retry: "تأكد من لغة لوحة المفاتيح ومن زر Caps Lock ثم أعد المحاولة.", measure_logon_stages: "سجّل الوقت الذي تستغرقه كل مرحلة من الدخول.",
  mfa_notif_settings: "فعّل إشعارات تطبيق التحقق على هاتفك وتأكد من اتصال الهاتف بالإنترنت.", hello_pin_reset: "من إعدادات تسجيل الدخول أعد ضبط Windows Hello، ولا ترسل أي رمز لأي أحد.", fingerprint_reenroll: "من إعدادات تسجيل الدخول أعد تسجيل البصمة.",
  reader_driver_check: "تأكد من أن قارئ البطاقة موصول وأن ضوءه يعمل.", heat_clean_visit: "أطفئ الجهاز ودعه يبرد؛ قد يلزم تنظيف من طرف التقني.", name_top_consumer: "افتح «مدير المهام» وانظر أي برنامج يستهلك أكثر.",
  user_profile_branch: "جرّب الدخول بحساب آخر على نفس الجهاز إن كان ذلك مسموحاً.", teams_account_switch: "اخرج من Teams وادخل بحساب العمل الصحيح.", permission_request_guide: "اطلب الصلاحية من صاحب الملف أو من القناة الرسمية لشركتك.",
  update_from_official_only: "حدّث البرنامج من القناة الرسمية لشركتك فقط.", policy_evidence_pack: "احفظ لقطة للرسالة وأرسلها للفريق دون أي معلومة سرية.", printer_physical_check: "تأكد من الورق والغطاء ومن رسالة الخطأ على شاشة الطابعة.",
  wake_share_host: "تأكد من أن الجهاز المشارك للطابعة أو الملفات مشغّل.", nozzle_test_clean: "من قائمة الطابعة شغّل اختبار الفوهات ثم التنظيف.", toner_drum_fuser: "افحص الحبر وأسطوانة الطباعة حسب رسالة الطابعة.",
  account_check: "تأكد من أنك تستعمل حساب العمل الصحيح.", wait_measured: "انتظر عشر دقائق ثم أعد المحاولة ولاحظ هل تغيّر شيء.", owner_picks_merge: "افتح النسختين وقرر أنت أيهما يُحتفظ به قبل الدمج.",
  signature_save_default: "أعد حفظ التوقيع واجعله الافتراضي من إعدادات البريد.", shared_calendar_readd: "احذف التقويم المشترك من القائمة ثم أضفه من جديد.", mobile_account_readd: "احذف حساب العمل من الهاتف ثم أضفه من جديد.",
  ask_colleague_copy: "اطلب من زميل نسخة من الملف.", autorecover: "افتح البرنامج وانظر قائمة الملفات المستردة تلقائياً قبل حفظ أي شيء.", battery_exemption: "استثنِ التطبيق من توفير البطارية.",
  data_saver_dnd_off: "عطّل توفير البيانات ووضع عدم الإزعاج.", phone_time_auto: "اضبط الوقت والتاريخ في الهاتف على «تلقائي».", app_notifications_on: "فعّل إشعارات التطبيق.", account_remove_readd: "احذف الحساب من التطبيق ثم أضفه من جديد.",
  app_cache_reinstall: "امسح الذاكرة المؤقتة للتطبيق أو أعد تثبيته من المتجر الرسمي.", compliance_fix: "افتح تطبيق إدارة الأجهزة ونفّذ ما يطلبه لتصبح حالة الجهاز مطابقة.", check_privacy_shutter: "تأكد من أن غطاء الكاميرا مفتوح.",
  unmute_headset_button: "تأكد من زر كتم الصوت على السماعة.", port_check: "جرّب منفذاً آخر في الجهاز.", monitor_input_select: "اختر المدخل الصحيح من أزرار الشاشة.", kbd_receiver_repair: "انزع مستقبل لوحة المفاتيح أو الفأرة وأعد وصله، وتحقق من البطارية.",
  screen_source_select: "اختر مصدر العرض الصحيح من جهاز التحكم.", cable_reconnect: "افصل الكابلات وأعد وصلها جيداً.", wake_room_pc: "أيقظ جهاز القاعة وانتظر دقيقة.", join_from_room_device: "انضم للاجتماع من جهاز القاعة نفسه.",
  select_room_peripherals: "اختر ميكروفون وكاميرا وسماعة القاعة من إعدادات الاجتماع.", power_path_check: "تأكد من الكهرباء: المأخذ والشاحن والكابل.", detach_usb: "انزع كل أجهزة USB ثم أعد التشغيل.", read_beep_code: "عدّ الصفارات أو ومضات الضوء وأخبرنا بها.",
  battery_drain_reset: "افصل الشاحن، واضغط زر التشغيل ثلاثين ثانية، ثم وصل الشاحن وشغّل.", enable_offline_mode: "فعّل وضع العمل دون اتصال في البرنامج.", move_sales_to_spare: "انقل العمل المستعجل إلى جهاز احتياطي.",
  drawer_cable_setting_check: "تأكد من كابل درج النقود وإعداده في البرنامج.", power_on_back_server: "تأكد من أن الخادم المحلي في الخلف مشغّل.", scanner_reconfigure: "أعد ضبط قارئ الباركود بحسب ورقة إعداده.",
  close_documented: "سنغلق الطلب مع توثيق ما تم.", document_awareness_close: "اقرأ التنبيه الأمني الذي سيرسله الفريق، ولا تضغط على الرابط المشبوه.",
});
export const GENERIC_STEP = "هذه خطوة يشرحها لك فريق الدعم.";
export const guideSteps = (actions) => [...new Set((Array.isArray(actions) ? actions : []).map((a) => GUIDE_TEXT[String(a)] || GENERIC_STEP))].slice(0, 8);
/* One yes/no question per observation a GUIDED leaf needs and no probe can read. "Yes" sets the fact to the value the leaf tests; the answer can only ever open GUIDED steps. */
export const QUESTION_TEXT = Object.freeze({
  link_light: "هل ضوء منفذ الشبكة مطفأ؟", ip_conflict: "هل ظهرت رسالة «تعارض في عنوان الشبكة»؟", network_profile: "هل الشبكة مصنفة «عامة» في الإعدادات؟", lan_resources_hidden: "هل اختفت طابعات أو مجلدات الشبكة الداخلية؟",
  wifi_weak_signal: "هل إشارة الـ Wi-Fi ضعيفة (خط أو خطان)؟", caps_or_layout: "هل يمكن أن يكون السبب Caps Lock أو لغة لوحة المفاتيح؟", slow_logon_stage: "هل الدخول إلى الجهاز بطيء بشكل واضح؟", mfa: "هل لا تصلك إشعارات التحقق على هاتفك؟",
  hello_pin_forgot: "هل نسيت رمز Windows Hello؟ (لا ترسل أي رمز)", hello_fp: "هل لا يتعرف الجهاز على بصمتك؟", smartcard_reader: "هل لا يتعرف الجهاز على قارئ البطاقة؟", heat: "هل الجهاز ساخن جداً ومروحته تعمل بقوة؟",
  ram_saturated: "هل يبطؤ الجهاز عندما تفتح برامج كثيرة؟", other_user_works: "هل يعمل البرنامج عند زميل آخر أو بحساب آخر؟", teams_on_personal_account: "هل Teams داخل بحساب شخصي بدل حساب العمل؟", app_folder_permission_denied: "هل تظهر رسالة «ليست لديك صلاحية» على مجلد البرنامج؟",
  forced_update_prompt: "هل يطلب منك البرنامج تحديثاً إجبارياً؟", gpo_published: "هل الطابعة من الطابعات التي تضيفها الشركة تلقائياً؟", printer_off_cable_paper: "هل الطابعة مطفأة أو كابلها مفصول أو ينقصها ورق؟", share_host_off: "هل الجهاز المشارك للطابعة مطفأ؟",
  printer_type: "هل المشكلة في جودة الطباعة (ألوان أو خطوط) على هذه الطابعة؟", wrong_account: "هل أنت داخل بحساب غير حساب العمل؟", processing_hours: "هل رفعت الملف أو التسجيل منذ وقت قصير وما زال قيد المعالجة؟", conflict_copies: "هل ظهرت نسخ متعارضة من الملف؟",
  signature_resets: "هل يختفي توقيع البريد كل مرة؟", shared_calendar_not_syncing: "هل التقويم المشترك لا يتحدث؟", phone_only: "هل المشكلة في الهاتف فقط؟", copy_with_colleague: "هل توجد نسخة من الملف عند زميل؟", closed_unsaved: "هل أغلقت البرنامج دون حفظ؟",
  battery_opt_kills_app: "هل يتوقف التطبيق عندما تغلق شاشة الهاتف؟", data_saver_or_dnd: "هل توفير البيانات أو «عدم الإزعاج» مفعل في هاتفك؟", phone_clock_wrong: "هل وقت الهاتف خاطئ؟", app_notifications_blocked: "هل إشعارات التطبيق معطلة؟",
  work_account_stuck: "هل حساب العمل في الهاتف عالق ولا يتحدث؟", app_cache_or_space: "هل ذاكرة الهاتف ممتلئة أو التطبيق يتعطل عند الفتح؟", noncompliant_device: "هل تقول رسالة إن جهازك «غير مطابق» لسياسة الشركة؟", privacy_shutter_closed: "هل غطاء الكاميرا مغلق؟",
  headset_mute_button: "هل زر كتم الصوت على السماعة مفعل؟", wrong_port_or_hdmi_audio: "هل السماعة في منفذ خاطئ أو الصوت يخرج من الشاشة؟", monitor_input_wrong: "هل تظهر الشاشة «لا توجد إشارة»؟", wireless_kbd_lag: "هل لوحة المفاتيح أو الفأرة اللاسلكية تتأخر؟",
  screen_source_wrong: "هل شاشة القاعة تعرض مصدراً آخر؟", cable_unplugged: "هل يبدو أحد كابلات القاعة مفصولاً؟", room_pc_asleep: "هل جهاز القاعة في وضع السكون؟", meeting_not_joined_from_room: "هل انضممت للاجتماع من حاسوبك لا من جهاز القاعة؟",
  peripherals_not_room_ones: "هل الاجتماع يستعمل ميكروفون أو كاميرا غير الخاصة بالقاعة؟", power_path_unverified: "هل الجهاز لا يشتغل إطلاقاً ولم تتأكد بعد من الكهرباء والشاحن؟", external_usb_attached: "هل توجد أجهزة USB موصولة والجهاز لا يقلع؟", beep_or_led_pattern: "هل يصدر الجهاز صفارات أو ومضات ضوئية عند التشغيل؟",
  laptop_drain_untried: "هل هو حاسوب محمول لا يشتغل ولم تفصل عنه الشاحن مطولاً بعد؟", offline_mode_available: "هل يتيح البرنامج العمل دون اتصال؟", spare_register_works: "هل يوجد صندوق احتياطي يعمل؟", printer_prints_drawer_silent: "هل تطبع الطابعة لكن درج النقود لا يفتح؟",
  back_server_off: "هل الخادم المحلي في الخلف مطفأ؟", network_cable_suspect: "هل يبدو كابل الشبكة متضرراً أو مرتخياً؟", scanner_interface_reset: "هل توقف قارئ الباركود بعد إعادة تشغيله أو تغيير إعداده؟", av_quarantined_clean_scan: "هل عزل مضاد الفيروسات ملفاً ثم أظهر الفحص أن الجهاز سليم؟",
  vishing_call: "هل اتصل بك شخص يطلب معلومات أو رمزاً بحجة الدعم؟",
});
/* GUIDED leaves reachable from (tree, entry) whose every unmet condition has a question and that no probe reading contradicts */
export function guideCandidates(trees, tree, entry, facts = {}, limit = 5) {
  const t = trees && Object.prototype.hasOwnProperty.call(trees, tree) ? trees[tree] : null; if (!t) return [];
  const out = [];
  for (const leaf of t.leaves) {
    if (leaf.cls !== "G" || !(leaf.entries === "*" || !leaf.entries || leaf.entries.includes(entry))) continue;
    const set = {}, ask = []; let ok = true;
    for (const [k, want] of Object.entries(leaf.when || {})) {
      const value = want === "*" ? true : Array.isArray(want) ? want[0] : want;
      if (k in facts) { if (!(want === "*" ? facts[k] !== false : Array.isArray(want) ? want.includes(facts[k]) : facts[k] === want)) ok = false; }
      else if (QUESTION_TEXT[k]) { set[k] = value; ask.push(QUESTION_TEXT[k]); }
      else ok = false;
    }
    if (ok && ask.length) out.push({ leafId: leaf.id, set, question: ask.join(" وأيضاً: ") });
    if (out.length === limit) break;
  }
  return out;
}
