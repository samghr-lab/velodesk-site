#!/usr/bin/env bash
# Mutation check for F7 (run from the repo root): each mutant edits lib/integrity/key-acl.mjs or tools/seal.mjs and tests/key-acl.test.mjs MUST then fail.
set -u
T=tests/key-acl.test.mjs; K=lib/integrity/key-acl.mjs; S=tools/seal.mjs; cp $K /tmp/key-acl.orig; cp $S /tmp/seal.orig; surv=0; n=0
m() { # name file old new
  n=$((n+1)); python3 - "$2" "$3" "$4" <<'PY' || { echo "BAD MUTANT PATTERN: $1"; exit 3; }
import sys
f,old,new=sys.argv[1],sys.argv[2],sys.argv[3]; s=open(f,encoding='utf8').read()
if s.count(old)!=1: sys.exit(1)
open(f,'w',encoding='utf8').write(s.replace(old,new))
PY
  if node --test $T >/dev/null 2>&1; then echo "SURVIVED  $1"; surv=$((surv+1)); else echo "killed    $1"; fi
  cp /tmp/key-acl.orig $K; cp /tmp/seal.orig $S
}
m ka1-no-protected-check   $K 'if (!p.protected) problems.push("dacl_inherits_from_parent");' ''
m ka2-foreign-allowed      $K 'if (/^(A|OA|XA)$/.test(a.type) && !allow.has(a.sid)) problems.push("foreign_allow:" + a.sid);' ''
m ka3-dir-not-checked      $K 'if (!d.ok) fail("folder " + d.problems.join(","));' ''
m ka4-no-verify-before     $K 'if (!f1.ok) fail("file " + f1.problems.join(","));' ''
m ka5-no-verify-after      $K 'if (!f2.ok) fail("file_after_write " + f2.problems.join(","));' ''
m ka6-keep-file-on-fail    $K 'if (created) { try { fs.rmSync(file, { force: true }); } catch {} }' ''
m ka7-delete-child-ignored $K '0x2 | 0x4 | 0x10 | 0x40 | 0x100' '0x2 | 0x4 | 0x10 | 0x100'
m ka8-unknown-right-open   $K 'else { known = false; m |= 0xffffffff; }' 'else { known = false; }'
m ka9-garbage-open         $K 'return { mask: 0xffffffff, known: false };   // unparsable' 'return { mask: 0, known: false };   // unparsable'
m ka10-protected-always    $K 'protected: /P/.test(head)' 'protected: true'
m ka11-empty-dacl-ok       $K 'if (p.present && p.aces.length === 0) problems.push("empty_dacl");' ''
m ka12-use-skips-folder    $K 'if (!d.ok) throw new Error("key_folder_acl: " + d.problems.join(","));' ''
m ka13-create-allows-admin $K 'const creatorSet = (me) => [me, SID_SYSTEM];' 'const creatorSet = (me) => [me, SID_SYSTEM, SID_ADMINS];'
m ka14-posix-mode-unchecked $K 'if ((stat(file).mode & 0o077) !== 0) { fs.rmSync(file, { force: true }); throw new Error("key_file_not_owner_only"); }' ''
m ka15-posix-use-open      $K 'if (m !== 0) throw new Error("key_file_not_owner_only (mode "' 'if (false) throw new Error("key_file_not_owner_only (mode "'
m ka16-alias-not-mapped    $K 'if (ALIAS[t]) return ALIAS[t];' ''
m ka17-secret-before-lock  $K 'try { w.lockdown(file, me); } catch (e) { fail("lockdown: " + e.message); }' 'fs.writeFileSync(file, content); try { w.lockdown(file, me); } catch (e) { fail("lockdown: " + e.message); }'
m ka18-deny-counted        $K '/^(A|OA|XA)$/.test(a.type) && !allow.has' '/^(A|OA|XA|D)$/.test(a.type) && !allow.has'
m ka19-sid-failure-ignored $K 'catch (e) { fail("current_user_unknown: " + e.message); }' 'catch (e) { me = "S-1-5-18"; }'
m ka20-use-unverifiable-ok $K 'throw new Error("key_protection_unverifiable: " + e.message);' 'return true;'
m ka23-utf16-no-bom-unhandled $K 'return nul >= 4 ? b.toString("utf16le") : b.toString("utf8");' 'return b.toString("utf8");'
m ka25-la-alias-not-mapped $K 'if (m && t === "LA") return m[1] + "-500";' ''
m ka26-ctx-not-passed-dir $K 'evaluateKeyDir(w.getSddl(dir), { allowedSids: [me], currentSid: me })' 'evaluateKeyDir(w.getSddl(dir), { allowedSids: [me] })'
m ka27-lock-not-protected $K '$a.SetAccessRuleProtection($true,$false); ' '$a.SetAccessRuleProtection($false,$true); '
m ka28-sid-not-validated $K 'if (!/^S-1-[0-9-]+$/.test(sid)) throw new Error("bad SID");' ''
m ka29-path-in-command $K 'VD_ACL_PATH: p, VD_ACL_SID: sid' 'VD_ACL_SID: sid'
m ka30-psmodulepath-kept $K 'if (k.toUpperCase() === "PSMODULEPATH") delete e[k];' ''
m ka21-seal-no-use-check   $S 'if (kp) { try { assertKeyUsable(path.resolve(kp)); }' 'if (false) { try { assertKeyUsable(path.resolve(kp)); }'
m ka22-seal-plain-write    $S 'try { writeProtectedKey(dir, "velodesk-manifest-private.pem", k.privateKeyPem); }' 'try { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, "velodesk-manifest-private.pem"), k.privateKeyPem, { mode: 0o644 }); }'
git checkout -- public/MANIFEST.json 2>/dev/null; rm -f public/MANIFEST.json.sig   # a mutant that skips the use-check lets the CLI sign the real manifest: undo it
echo "mutants=$n survivors=$surv"; exit $surv
