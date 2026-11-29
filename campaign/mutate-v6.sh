#!/usr/bin/env bash
# Harness sensitivity for the v6 expectations (D5.4, D5.10, D6.4). Each mutant edits a COPY; the named event must change verdict.
set -u; ROOT=/home/claude/velodesk-site; M=/tmp/vs-v6
mut() { rm -rf $M; mkdir -p $M; (cd $ROOT && tar cf - --exclude=node_modules --exclude=.git --exclude=campaign/logs . ) | tar xf - -C $M
  f=$M/$3; b=$(md5sum $f|cut -d' ' -f1); sed -i "$4" $f; a=$(md5sum $f|cut -d' ' -f1)
  [ "$b" = "$a" ] && { echo "$1 NOMATCH"; return; }
  (cd $M && node campaign/run.mjs $2 v6 2>&1 | grep -E "\] DEVIATION" | grep -oE '^D[0-9]\.[0-9]+' | tr '\n' ' ' > /tmp/mv6-$1.txt)
  echo "$1 deviations now: $(cat /tmp/mv6-$1.txt)| must include: $5"; }
mut f1 D-05 lib/authority/authority.mjs 's/...(underExpired ? { underExpiredMatrix: true, flag:/...(false ? { underExpiredMatrix: true, flag:/' "D5.10 (flag missing from the chain)"
mut f2 D-05 lib/authority/authority.mjs 's/if (a.runId === runId) { ev("permit_spend_replay"/if (false) { ev("permit_spend_replay"/' "D5.4 (same-run replay no longer accepted)"
mut f3 D-05 lib/authority/authority.mjs 's/decision === "approve" \&\& (await matrices.status(companyId)).state === "expired"/false/' "D5.10 (flag never set)"
mut f4 D-06 lib/integrity/signed-result.mjs 's/issuedAtMs > nowMs + RESULT_CLOCK_SKEW_MS/false/' "D6.4 (future issuedAt accepted)"
mut f5 D-06 lib/integrity/signed-result.mjs 's/issuedAtMs < nowMs - CHALLENGE_TTL_MS - RESULT_CLOCK_SKEW_MS/false/' "D6.4 (old issuedAt accepted)"
mut f6 D-06 lib/integrity/signed-result.mjs 's/const RESULT_CLOCK_SKEW_MS = 10 \* 60 \* 1000/const RESULT_CLOCK_SKEW_MS = 5 * 60 * 1000/' "D6.4 (+7 min refused)"
