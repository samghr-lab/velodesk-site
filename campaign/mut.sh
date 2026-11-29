#!/usr/bin/env bash
# usage: mut.sh <name> <file> <python-expr old> <new> <test files...>  — replaces the exact string OLD by NEW in a COPY of the repo and runs the tests; KILLED = a test failed.
set -u; ROOT=/home/claude/velodesk-site; name=$1; file=$2; old=$3; new=$4; shift 4
M=/tmp/mut-$name; rm -rf $M; mkdir -p $M; (cd $ROOT && tar cf - --exclude=node_modules --exclude=.git --exclude=campaign/logs .) | tar xf - -C $M
OLD="$old" NEW="$new" FILE="$M/$file" python3 - <<'P' || { echo "$name NOMATCH"; exit 0; }
import os,sys
f=os.environ["FILE"]; s=open(f,encoding="utf8").read(); o=os.environ["OLD"]; n=os.environ["NEW"]
if s.count(o)!=1: sys.exit(1)
open(f,"w",encoding="utf8").write(s.replace(o,n))
P
out=$(cd $M && node --test "$@" 2>&1); fails=$(echo "$out" | grep -E "^not ok" | cut -c1-90 | head -3 | tr '\n' '|')
if echo "$out" | grep -qE "^# fail [1-9]"; then echo "$name KILLED  $fails"; else echo "$name SURVIVED"; fi
