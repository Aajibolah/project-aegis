#!/usr/bin/env bash
# Installs or removes aegisd as a systemd service. A new install observes only.
#
#   sudo ./install.sh [--watch DIR]... [--binary PATH] [--keys-out DIR]
#   sudo ./install.sh --uninstall [--purge] [--force]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin_dest=/usr/local/bin/aegisd
unit=/etc/systemd/system/aegisd.service
conf=/etc/aegis
state=/var/lib/aegis

die() { echo "install: $*" >&2; exit 1; }
# Release archives are flat; a source checkout keeps files in subdirectories.
find_file() {
  local candidate
  for candidate in "$@"; do
    [ -f "$candidate" ] && { echo "$candidate"; return; }
  done
  die "cannot find $(basename "$1")"
}

binary="" keys_out=/root/aegis-keys uninstall=0 purge=0 force=0
watch=()
while [ $# -gt 0 ]; do
  case "$1" in
    --watch) [ $# -ge 2 ] || die "--watch needs a directory"; watch+=("$2"); shift 2 ;;
    --binary) [ $# -ge 2 ] || die "--binary needs a path"; binary=$2; shift 2 ;;
    --keys-out) [ $# -ge 2 ] || die "--keys-out needs a directory"; keys_out=$2; shift 2 ;;
    --uninstall) uninstall=1; shift ;;
    --purge) purge=1; shift ;;
    --force) force=1; shift ;;
    -h|--help) sed -n '2,5s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

[ "$(uname -s)" = Linux ] || die "only Linux is supported"
[ "$(id -u)" = 0 ] || die "run as root"
command -v systemctl >/dev/null || die "systemd is required"

if [ "$uninstall" = 1 ]; then
  # Removing the daemon would leave suspended processes with nothing to release them.
  if [ "$force" = 0 ] && [ -f "$state/incidents.json" ] &&
    grep -q '"status":"contained"' "$state/incidents.json"; then
    die "processes are still contained; release them first, or pass --force"
  fi
  systemctl disable --now aegisd.service 2>/dev/null || true
  rm -f "$unit" "$bin_dest"
  systemctl daemon-reload
  if [ "$purge" = 1 ]; then
    rm -rf "$conf" "$state"
    echo "Removed aegisd, its settings and its state. Operator keys were not touched."
  else
    echo "Removed aegisd. Settings in $conf and state in $state were kept."
  fi
  exit 0
fi

[ -n "$binary" ] || binary=$(find_file "$here/aegisd" "$here/../target/release/aegisd")
[ -x "$binary" ] || die "$binary is not an executable"
service_src=$(find_file "$here/aegisd.service" "$here/../packaging/aegisd.service")
rules_src=$(find_file "$here/default-rules.toml" "$here/../policy/default-rules.toml")
for dir in "${watch[@]}"; do
  [ -d "$dir" ] || die "$dir is not a directory"
  case "$dir" in
    /*) ;;
    *) die "--watch needs an absolute path" ;;
  esac
  case "$dir" in
    *[[:space:]\"\'\\\$]*) die "watched paths cannot contain spaces, quotes, backslashes or \$" ;;
  esac
done
command -v nft >/dev/null || echo "install: nft not found; connection blocking will not work" >&2

install -m 0755 "$binary" "$bin_dest"
install -d -m 0755 "$conf"
[ -f "$conf/rules.toml" ] || install -m 0644 "$rules_src" "$conf/rules.toml"
# Existing settings are kept unless new directories are given.
if [ ${#watch[@]} -gt 0 ] || [ ! -f "$conf/aegisd.env" ]; then
  [ ${#watch[@]} -gt 0 ] || watch=(/home)
  opts=""
  for dir in "${watch[@]}"; do opts+="${opts:+ }--watch $dir"; done
  # Keep enforcement on if the operator had already enabled it.
  # Only the settings line counts: the comment above it also names the flag.
  if grep -qs '^AEGIS_OPTS=.*--enforce' "$conf/aegisd.env"; then opts+=" --enforce"; fi
  printf '# Add --enforce after a trial period in dry run.\nAEGIS_OPTS="%s"\n' "$opts" >"$conf/aegisd.env"
fi

new_keys=0
if [ ! -f "$state/machine.id" ]; then
  "$bin_dest" init --keys-out "$keys_out" >/dev/null
  new_keys=1
fi

install -m 0644 "$service_src" "$unit"
systemctl daemon-reload
systemctl enable --quiet aegisd.service
systemctl restart aegisd.service

for _ in $(seq 50); do
  "$bin_dest" status >/dev/null 2>&1 && break
  sleep 0.2
done
if ! "$bin_dest" status >/dev/null 2>&1; then
  journalctl -u aegisd.service -n 30 --no-pager >&2 || true
  die "the service did not start"
fi

echo "aegisd is running. Settings: $conf  Logs: journalctl -u aegisd"
echo "Dashboard link: sudo aegisd dashboard"
if [ "$new_keys" = 1 ]; then
  echo "IMPORTANT: move the secret keys in $keys_out off this machine."
fi
