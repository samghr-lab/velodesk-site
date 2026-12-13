/* Wave-one catalog cards (16) + the action -> card / fixId table. Data only (shared track; no imports, no commands: commands live only in lib/fix/catalog.mjs).
   Every card has the seven mandatory fields. Only `dns` carries an owner signature (owner order P3a, 2026-12-13, evidence W7-1c on hosted windows-2025).
   The other fifteen are DRAFTS: proofLevel "classified" and NO ownerSignature, so validateCard reports them incomplete and the AUTO_L1 gate can never open for them.
   A draft may only TIGHTEN a route (its approvalFloor); it never loosens one. */
const card = (fixId, impactScope, approvalFloor, sensitivity, requiredEvidence, preconditions, verification, rollback, stop, extra = {}) => Object.freeze({
  fixId, impactScope, approvalFloor, sensitivity,
  requiredEvidence: Object.freeze(requiredEvidence), preconditions: Object.freeze(preconditions),
  verificationMethod: Object.freeze({ kind: verification[0], description: verification[1] }),
  rollbackPlan: Object.freeze({ description: rollback, tested: false }),
  stopAndEscalateRules: Object.freeze(stop), proofLevel: "classified", ...extra,
});

export const WAVE1_CARDS = Object.freeze({
  dns: card("dns", "device", "AUTO", "normal",
    ["names fail to resolve while the network by IP address works", "no other user or device reports the same fault"],
    ["the device is online", "no company-wide DNS or proxy incident is open"],
    ["measurement", "at least two names resolve after the repair in every repeat, after a failure was observed before it"],
    "nothing to restore: the resolver cache is refilled by the next queries", 
    ["names still fail after the repair", "the fault affects more than this device", "no failure could be observed before the repair"],
    { rollbackPlan: Object.freeze({ description: "nothing to restore: the resolver cache is refilled by the next queries (observed in W7-1c)", tested: true }), proofLevel: "verified_windows",
      ownerSignature: Object.freeze({ by: "Samer Gharbi", at: "2026-12-13T11:58:00Z", version: "1" }) }),
  apipa_dhcp: card("apipa_dhcp", "device", "APPROVAL", "normal", ["self-assigned 169.254 address or stale lease observed", "other devices on the segment get an address"], ["no other user is affected", "no static address is required by policy"],
    ["measurement", "an address from the network scope and a gateway reply"], "return to the previously recorded adapter settings", ["no address after renewal", "several devices affected: escalate to the network owner"]),
  proxy_hosts_autoip: card("proxy_hosts_autoip", "device", "APPROVAL", "normal", ["manual proxy, hosts entry or static address recorded before any change"], ["the setting is not imposed by company policy"],
    ["functional_test", "the blocked site opens in two browsers"], "restore the recorded proxy, hosts line or address", ["the setting returns by policy", "the entry looks deliberate or security related"]),
  wlan_vpn: card("wlan_vpn", "device", "APPROVAL", "normal", ["WLAN service state or VPN client state observed"], ["the user is not on a remote session that the change would cut"],
    ["functional_test", "networks are listed and the company resource opens"], "restore the previous service start type or VPN profile", ["service fails to start", "the VPN gateway is down for others"]),
  spooler_device: card("spooler_device", "device", "APPROVAL", "normal", ["spooler stopped on this device only"], ["the printer is not shared from a server", "no other user's job is in the queue"],
    ["user_observation", "the employee holds a printed page"], "stop the service again if it loops", ["the service stops again", "the fault is on a print server"]),
  print_stuck_job: card("print_stuck_job", "device", "APPROVAL", "normal", ["one job identified as stuck"], ["the job owner agrees to lose that job"],
    ["user_observation", "a new real job prints"], "the cancelled job must be sent again by its owner", ["several jobs fail from one application", "the queue belongs to a server"]),
  outlook_offline_outbox: card("outlook_offline_outbox", "device", "APPROVAL", "normal", ["webmail works while the desktop client does not"], ["the user saved open drafts"],
    ["functional_test", "a test message is sent and received"], "restore work-offline state; the stuck message is kept, never deleted", ["webmail fails too", "messages are rejected by the server"]),
  outlook_creds_ost: card("outlook_creds_ost", "device", "APPROVAL", "high", ["credential loop or data-file error message observed"], ["the mailbox is complete on the server", "local-only archives are identified and backed up"],
    ["functional_test", "the client opens and a test message is sent and received"], "keep the old data file until the employee confirms", ["a local PST holds the only copy", "sign-in asks for re-registration of MFA"]),
  onedrive_sync: card("onedrive_sync", "device", "APPROVAL", "normal", ["sync paused or stuck with a visible error"], ["local changes are listed and safe", "the account is the work account"],
    ["functional_test", "a test file goes to the web and back"], "local files stay in place; relink the previous folder", ["conflict copies appear", "files are missing locally"]),
  teams_cache: card("teams_cache", "device", "GUIDED", "normal", ["Teams misbehaves while the web client works"], ["no meeting is in progress"],
    ["functional_test", "sign in and place a test call"], "the cache is rebuilt at next sign-in", ["the web client fails too", "sign-in loops"]),
  teams_audio_mic: card("teams_audio_mic", "device", "APPROVAL", "normal", ["wrong default device or blocked privacy permission observed"], ["the headset is connected and its mute button is off"],
    ["user_observation", "the other side hears the employee and the employee hears the test tone"], "return to the previous default device and permission", ["the device is missing from the list", "company policy blocks the permission"]),
  disk_smart: card("disk_smart", "device", "APPROVAL", "normal", ["free space measured", "SMART status read and healthy"], ["SMART is healthy", "no user document is in the cleanup scope"],
    ["measurement", "free space before and after"], "deleted temporary files cannot be restored: user files are out of scope", ["SMART failing or clicking: stop all fixes and save the data first"]),
  startup_pending_reboot: card("startup_pending_reboot", "device", "APPROVAL", "normal", ["pending reboot or heavy startup list observed"], ["the employee saved their work and agreed to the restart"],
    ["measurement", "boot or login time before and after"], "re-enable the startup entry that was disabled", ["the device does not come back", "the disabled entry is a security agent"]),
  time_sync: card("time_sync", "device", "APPROVAL", "normal", ["clock skew measured against the policy limit"], ["a trusted time source is reachable"],
    ["measurement", "skew measured again after synchronisation"], "set the previous time source", ["skew returns after restart (suspect CMOS battery)"]),
  wu_reset: card("wu_reset", "device", "APPROVAL", "normal", ["update stuck or update service error observed"], ["a restore point exists", "free disk space is sufficient", "updates are not blocked by policy"],
    ["measurement", "the update finishes and its version is recorded"], "return to the restore point", ["the same failure code returns", "corruption codes: escalate"]),
  tuntrust: card("tuntrust", "device", "APPROVAL", "high", ["signing middleware service state observed", "token or card present"], ["the certificate is not expired", "no signing operation is running"],
    ["functional_test", "the middleware service runs and the certificate is detected on the token"], "reinstall the previous middleware version", ["the platform refuses the certificate", "the token is blocked after wrong PIN attempts"]),
});

/* action atom emitted by a tree leaf -> { cardId, fixId }. fixId is the Agent repair of the frozen catalog, or null: then the step stays a person's (approval or guidance).
   Deliberately NOT mapped: the catalog `network` (winsock reset), `printer` (purges the queue) and `update` (restart only) are not the same act as these cards. */
const M = (cardId, atoms, fixId = null) => atoms.map((a) => [a, Object.freeze({ cardId, fixId })]);
export const ACTION_TO_CARD = Object.freeze(Object.fromEntries([
  ...M("dns", ["dns_reset"], "dns"), ...M("apipa_dhcp", ["dhcp_renew", "service_restart:Dhcp"]), ...M("proxy_hosts_autoip", ["proxy_off", "hosts_clean", "ip_auto"]),
  ...M("wlan_vpn", ["service_restart:WlanSvc", "vpn_client_repair", "wifi_profile_forget"]), ...M("spooler_device", ["service_restart:Spooler"]), ...M("print_stuck_job", ["job_cancel_single"]),
  ...M("outlook_offline_outbox", ["work_offline_off", "process_kill_reopen", "outbox_clear_resend"]), ...M("outlook_creds_ost", ["credentials_clear", "ost_rebuild"]),
  ...M("onedrive_sync", ["sync_resume", "onedrive_reset"]), ...M("teams_cache", ["teams_cache_clear"]), ...M("teams_audio_mic", ["audio_default_device_set", "app_device_select", "privacy_permission_grant"]),
  ...M("disk_smart", ["temp_cleanup", "recycle_cleanup", "update_cleanup"]), ...M("startup_pending_reboot", ["startup_disable", "reboot_retry", "reboot_with_baseline"]),
  ...M("time_sync", ["time_sync"]), ...M("wu_reset", ["wu_reset", "service_restart:wuauserv"]), ...M("tuntrust", ["middleware_restart_install"]),
]));
