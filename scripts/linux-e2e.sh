#!/usr/bin/env bash
# End-to-end on a real kernel: the enforcing daemon learns a normal writer, then
# must suspend a process that behaves like ransomware (inside a scratch
# directory), and release it with a signed token. Run as root in a throwaway VM.
set -euo pipefail

bin=$(realpath "${1:-target/debug/aegisd}")
work=$(mktemp -d)
state="$work/state"
data="$work/data"
listen=127.0.0.1:7891
mkdir -p "$data/documents"
for i in $(seq 300); do echo "quarterly figures $i" >"$data/documents/doc$i.docx"; done
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill -CONT "$p" 2>/dev/null || true; kill "$p" 2>/dev/null || true; done
  # Thaw and remove any containment groups this test left behind.
  if [ -n "${cg:-}" ]; then
    find "$cg" -type d -name 'aegis-q-*' -exec sh -c 'echo 0 >"$1/cgroup.freeze"' _ {} \; 2>/dev/null || true
    sleep 0.2
    find "$cg" -depth -type d -name 'aegis-q-*' -exec rmdir {} \; 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; sed 's/^/  daemon: /' "$work/daemon.log" >&2; exit 1; }
aegis() { "$bin" --state-dir "$state" "$@"; }
# The cgroup v2 mount: /sys/fs/cgroup on unified systems, /sys/fs/cgroup/unified on hybrid ones.
cg=$(awk '{for (i = 1; i <= NF; i++) if ($i == "-") { if ($(i+1) == "cgroup2") print $5; break }}' /proc/self/mountinfo | head -n1)
# True when the cgroup freezer holds the process.
frozen() {
  local rel
  [ -n "$cg" ] || return 1
  rel=$(sed -n 's/^0:://p' "/proc/$1/cgroup")
  grep -qx 'frozen 1' "$cg$rel/cgroup.events" 2>/dev/null
}
# Suspended by the freezer, or by SIGSTOP where there is no cgroup v2.
held() { frozen "$1" || [ "$(awk '{print $3}' "/proc/$1/stat")" = T ]; }

# The operator keys are made apart from the protected state, as on a real install.
"$bin" keygen --out "$work/keys" >/dev/null
aegis init --operator-pub "$work/keys/operator.pub" --recovery-pub "$work/keys/recovery.pub" >/dev/null
! ls "$state"/*.key >/dev/null 2>&1 || fail "init left a secret key in the state directory"
printf 'warmup_events = 600\n' >"$work/rules.toml"
"$bin" --state-dir "$state" daemon --enforce --watch "$data" --rules "$work/rules.toml" --listen "$listen" 2>"$work/daemon.log" &
daemon=$!
pids+=("$daemon")
for _ in $(seq 50); do aegis status --listen "$listen" >/dev/null 2>&1 && break; sleep 0.2; done
aegis status --listen "$listen" >/dev/null || fail "daemon did not start"
aegis check --listen "$listen" >/dev/null || fail "aegisd check reports a problem on a fresh daemon"

# Ordinary work: text files written by a long-lived process.
python3 - "$data" <<'PY' &
import os, random, sys, time
words = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"]
i = 0
while True:
    note = f"{sys.argv[1]}/note{i % 200}.txt"
    with open(note + ".tmp", "w") as f:
        f.write(" ".join(random.choice(words) for _ in range(random.randint(50, 400))))
    os.replace(note + ".tmp", note)
    if i % 25 == 24:
        os.remove(note)
    i += 1
    time.sleep(0.01)
PY
benign=$!
pids+=("$benign")

learned=0
for _ in $(seq 120); do
  learned=$(aegis status --listen "$listen" | python3 -c 'import json,sys; w=json.load(sys.stdin)["warmup"]["filesystem"]; print(int(w["learned"]>=w["needed"]))')
  [ "$learned" = 1 ] && break
  sleep 0.5
done
[ "$learned" = 1 ] || fail "baseline never finished learning"
sleep 5
[ "$(aegis incidents --listen "$listen")" = "[]" ] || fail "ordinary work raised an incident"

# Attack-like behaviour, confined to files it creates itself.
python3 - "$data" <<'PY' &
import os, sys, time
for i in range(2000):
    with open(f"{sys.argv[1]}/report{i}.docx.locked", "wb") as f:
        f.write(os.urandom(16384))
    time.sleep(0.05)
PY
attacker=$!
pids+=("$attacker")

stopped=0
for _ in $(seq 60); do
  held "$attacker" && { stopped=1; break; }
  sleep 0.25
done
[ "$stopped" = 1 ] || fail "attacker was not suspended"
if frozen "$attacker"; then
  # A sibling or watchdog sending SIGCONT must not undo the freezer.
  kill -CONT "$attacker"
  sleep 0.3
  frozen "$attacker" || fail "SIGCONT resumed a frozen process"
  echo "attacker frozen with the cgroup freezer; SIGCONT did not resume it"
else
  echo "no cgroup v2 freezer here; the attacker was stopped with SIGSTOP"
fi
written=$(find "$data" -name '*.locked' | wc -l)
echo "attacker suspended after $written file(s)"
[ "$written" -lt 100 ] || fail "suspension came too late"
held "$benign" && fail "the ordinary writer was suspended"

incident=$(aegis incidents --listen "$listen" | python3 -c "import json,sys; print([i['id'] for i in json.load(sys.stdin) if i['process']['pid']==$attacker][0])")
machine=$(cat "$state/machine.id")
aegis sign-unlock --key "$work/keys/operator.key" --incident-id "$incident" --machine-id "$machine" >"$work/token.json"
aegis verify-token --token "$work/token.json"
aegis emergency-unlock --incident-id "$incident" --token "$work/token.json" --listen "$listen"
sleep 0.5
held "$attacker" && fail "attacker was not resumed"
grep -qs aegis-q- "/proc/$attacker/cgroup" && fail "release left the attacker in a containment group"
if aegis emergency-unlock --incident-id "$incident" --token "$work/token.json" --listen "$listen" 2>/dev/null; then
  fail "a used token was accepted again"
fi

# Bulk deletion by itself is everyday work and must be left alone.
mkdir -p "$data/build"
for i in $(seq 200); do echo "object $i" >"$data/build/part$i.o"; done
python3 - "$data/build" <<'PY' &
import os, sys, time
time.sleep(1)
for name in os.listdir(sys.argv[1]):
    os.remove(os.path.join(sys.argv[1], name))
    time.sleep(0.02)
time.sleep(30)
PY
cleaner=$!
pids+=("$cleaner")
sleep 7
[ "$(find "$data/build" -type f | wc -l)" = 0 ] || fail "the cleanup was stopped"
held "$cleaner" && fail "bulk deletion was suspended"

# Disguising documents by renaming them, with no writes at all.
python3 - "$data/documents" <<'PY' &
import os, sys, time
time.sleep(1)
for name in os.listdir(sys.argv[1]):
    path = os.path.join(sys.argv[1], name)
    os.rename(path, path + ".locked")
    time.sleep(0.05)
time.sleep(30)
PY
renamer=$!
pids+=("$renamer")
stopped=0
for _ in $(seq 60); do
  held "$renamer" && { stopped=1; break; }
  sleep 0.25
done
[ "$stopped" = 1 ] || fail "renamer was not suspended"
renamed=$(find "$data/documents" -name '*.locked' | wc -l)
echo "renamer suspended after $renamed file(s)"
[ "$renamed" -lt 100 ] || fail "suspension of the renamer came too late"

# State must survive a clean restart.
kill -TERM "$daemon"
wait "$daemon" || fail "daemon did not stop cleanly"
test -s "$state/baseline.json" -a -s "$state/incidents.json" || fail "state was not saved"
echo "PASS"
