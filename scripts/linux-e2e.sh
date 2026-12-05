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
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; sed 's/^/  daemon: /' "$work/daemon.log" >&2; exit 1; }
aegis() { "$bin" --state-dir "$state" "$@"; }

aegis init >/dev/null
printf 'warmup_events = 600\n' >"$work/rules.toml"
"$bin" --state-dir "$state" daemon --enforce --watch "$data" --rules "$work/rules.toml" --listen "$listen" 2>"$work/daemon.log" &
daemon=$!
pids+=("$daemon")
for _ in $(seq 50); do aegis status --listen "$listen" >/dev/null 2>&1 && break; sleep 0.2; done
aegis status --listen "$listen" >/dev/null || fail "daemon did not start"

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
  [ "$(awk '{print $3}' "/proc/$attacker/stat")" = T ] && { stopped=1; break; }
  sleep 0.25
done
[ "$stopped" = 1 ] || fail "attacker was not suspended"
written=$(find "$data" -name '*.locked' | wc -l)
echo "attacker suspended after $written file(s)"
[ "$written" -lt 100 ] || fail "suspension came too late"
[ "$(awk '{print $3}' "/proc/$benign/stat")" != T ] || fail "the ordinary writer was suspended"

incident=$(aegis incidents --listen "$listen" | python3 -c "import json,sys; print([i['id'] for i in json.load(sys.stdin) if i['process']['pid']==$attacker][0])")
machine=$(cat "$state/machine.id")
aegis sign-unlock --key "$state/operator-keys/operator.key" --incident-id "$incident" --machine-id "$machine" >"$work/token.json"
aegis verify-token --token "$work/token.json"
aegis emergency-unlock --incident-id "$incident" --token "$work/token.json" --listen "$listen"
sleep 0.5
[ "$(awk '{print $3}' "/proc/$attacker/stat")" != T ] || fail "attacker was not resumed"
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
[ "$(awk '{print $3}' "/proc/$cleaner/stat")" != T ] || fail "bulk deletion was suspended"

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
  [ "$(awk '{print $3}' "/proc/$renamer/stat")" = T ] && { stopped=1; break; }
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
