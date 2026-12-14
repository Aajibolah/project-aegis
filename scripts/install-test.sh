#!/usr/bin/env bash
# Installs the service on a real systemd machine, checks that it observes other
# processes without touching them, and removes it. Run as root in a throwaway VM.
set -euo pipefail

bin=$(realpath "${1:-target/debug/aegisd}")
scripts=$(cd "$(dirname "$0")" && pwd)
[ ! -e /var/lib/aegis ] && [ ! -e /etc/aegis ] || { echo "refusing: aegis is already installed here" >&2; exit 1; }
data=$(mktemp -d /var/tmp/aegis-install.XXXXXX)
keys="$data.keys"
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  "$scripts/install.sh" --uninstall --purge --force >/dev/null 2>&1 || true
  rm -rf "$data" "$keys"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; journalctl -u aegisd.service -n 50 --no-pager >&2 || true; exit 1; }

# A new install without keys must be refused.
if "$scripts/install.sh" --binary "$bin" --watch "$data" >/dev/null 2>&1; then
  fail "installed without an operator key"
fi
"$bin" keygen --out "$keys" >/dev/null
"$scripts/install.sh" --binary "$bin" --watch "$data" --operator-pub "$keys/operator.pub" --recovery-pub "$keys/recovery.pub"
systemctl is-active --quiet aegisd || fail "service is not active"
test -s "$keys/operator.key" || fail "no operator key"
! ls /var/lib/aegis/*.key /var/lib/aegis/*/*.key >/dev/null 2>&1 || fail "a secret key is on the protected machine"
aegisd check >/dev/null || fail "aegisd check reports a problem"
enforcing() { grep -q '^AEGIS_OPTS=.*--enforce' /etc/aegis/aegisd.env; }
enforcing && fail "a new install must not enforce"
"$scripts/install.sh" --binary "$bin" --watch "$data" >/dev/null
enforcing && fail "changing the watch list switched enforcement on"
# An operator's choice to enforce survives a new watch list.
sed -i '/^AEGIS_OPTS=/s/"$/ --enforce"/' /etc/aegis/aegisd.env
"$scripts/install.sh" --binary "$bin" --watch "$data" >/dev/null
enforcing || fail "changing the watch list switched enforcement off"
sed -i 's/ --enforce"$/"/' /etc/aegis/aegisd.env
systemctl restart aegisd

# Installing again keeps identity and settings.
id=$(cat /var/lib/aegis/machine.id)
sed -i 's/^warmup_events = .*/warmup_events = 600/' /etc/aegis/rules.toml
"$scripts/install.sh" --binary "$bin"
[ "$(cat /var/lib/aegis/machine.id)" = "$id" ] || fail "reinstall replaced the identity"
grep -q "watch $data" /etc/aegis/aegisd.env || fail "reinstall replaced the watch list"
grep -q '^warmup_events = 600' /etc/aegis/rules.toml || fail "reinstall replaced the rules"

python3 - "$data" <<'PY' &
import random, sys, time
i = 0
while True:
    with open(f"{sys.argv[1]}/note{i % 200}.txt", "w") as f:
        f.write("alpha beta gamma " * random.randint(10, 100))
    i += 1
    time.sleep(0.01)
PY
pids+=("$!")
learned=0
for _ in $(seq 120); do
  learned=$(aegisd status | python3 -c 'import json,sys; w=json.load(sys.stdin)["warmup"]["filesystem"]; print(int(w["learned"]>=w["needed"]))')
  [ "$learned" = 1 ] && break
  sleep 0.5
done
[ "$learned" = 1 ] || fail "the service does not see other processes' writes"

python3 - "$data" <<'PY' &
import os, sys, time
for i in range(100):
    with open(f"{sys.argv[1]}/report{i}.docx.locked", "wb") as f:
        f.write(os.urandom(16384))
    time.sleep(0.05)
time.sleep(60)
PY
attacker=$!
pids+=("$attacker")
seen=0
for _ in $(seq 60); do
  seen=$(aegisd incidents | python3 -c "import json,sys; print(int(any(i['process']['pid']==$attacker and i['status']=='observed' for i in json.load(sys.stdin))))")
  [ "$seen" = 1 ] && break
  sleep 0.25
done
[ "$seen" = 1 ] || fail "no incident was recorded"
[ "$(awk '{print $3}' "/proc/$attacker/stat")" != T ] || fail "dry run suspended a process"
! grep -qs aegis-q- "/proc/$attacker/cgroup" || fail "dry run moved a process into a containment group"

"$scripts/install.sh" --uninstall
[ ! -e /usr/local/bin/aegisd ] && [ ! -e /etc/systemd/system/aegisd.service ] || fail "uninstall left files"
[ -e /var/lib/aegis/machine.id ] || fail "uninstall removed state without --purge"
"$scripts/install.sh" --uninstall --purge
[ ! -e /var/lib/aegis ] && [ ! -e /etc/aegis ] || fail "purge left files"
test -s "$keys/operator.key" || fail "purge removed operator keys"
echo "PASS"
