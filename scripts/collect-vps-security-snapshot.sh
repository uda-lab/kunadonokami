#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
  cat >&2 <<'USAGE'
usage: collect-vps-security-snapshot.sh [options] [output-dir]

Options:
  --include-raw-auth-log   copy /var/log/auth.log instead of a bounded slice
  --since SPEC             journal window for log artifacts, as accepted by
                           journalctl --since. default: 7 days ago
  -h, --help               show this help
USAGE
}

utc_now() {
  date -u +%Y-%m-%dT%H:%M:%SZ
}

# journalctl accepts a wide range of specs. Restrict to the characters those
# specs need and require an alphanumeric or '@' first character, so the value
# can never be read as an option by the commands it is passed to.
valid_since_spec() {
  local spec="$1" pattern='^[A-Za-z0-9@][A-Za-z0-9:+,./@_ -]*$'
  ((${#spec} <= 100)) && [[ "$spec" =~ $pattern ]]
}

INCLUDE_RAW_AUTH_LOG=0
SINCE="7 days ago"
OUT=""
while (($#)); do
  case "$1" in
    --include-raw-auth-log)
      INCLUDE_RAW_AUTH_LOG=1
      ;;
    --since)
      shift
      if (($# == 0)); then
        echo "error: --since requires a value" >&2
        usage
        exit 2
      fi
      SINCE="$1"
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    --)
      shift
      if (($# > 1)); then
        usage
        exit 2
      fi
      OUT="${1:-}"
      break
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      if [[ -n "$OUT" ]]; then
        echo "error: output-dir specified more than once" >&2
        usage
        exit 2
      fi
      OUT="$1"
      ;;
  esac
  shift
done

if ! valid_since_spec "$SINCE"; then
  echo "error: unsafe --since spec: $SINCE" >&2
  exit 2
fi

if [[ -z "$OUT" ]]; then
  OUT="security-snapshot-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ)"
fi

OUT="${OUT%/}"
if [[ -z "$OUT" || "$OUT" == "/" ]]; then
  echo "error: unsafe output directory: ${OUT:-<empty>}" >&2
  exit 2
fi
if [[ "$OUT" == -* ]]; then
  echo "error: output directory must not begin with '-': $OUT" >&2
  exit 2
fi
if [[ -L "$OUT" ]]; then
  echo "error: output directory must not be a symlink: $OUT" >&2
  exit 2
fi
if [[ -e "$OUT" && ! -d "$OUT" ]]; then
  echo "error: output path exists but is not a directory: $OUT" >&2
  exit 2
fi

mkdir -p "$OUT"
chmod 700 "$OUT"

STATUS_FILE="$OUT/collection-status.txt"
{
  echo "# collection-status"
  echo "# date_utc: $(utc_now)"
} >"$STATUS_FILE"

record_status() {
  local name="$1" exit_code="$2"
  echo "${exit_code} ${name}" >>"$STATUS_FILE"
}

write_cmd() {
  local name="$1"
  shift
  local rc=0
  {
    echo "# command: $*"
    echo "# date_utc: $(utc_now)"
    echo
    env LC_ALL=C TZ=UTC "$@"
  } >"$OUT/$name" 2>&1 || rc=$?
  record_status "$name" "$rc"
}

write_sudo_cmd() {
  local name="$1"
  shift
  local rc=0
  {
    echo "# command: sudo $*"
    echo "# date_utc: $(utc_now)"
    echo
    sudo env LC_ALL=C TZ=UTC "$@"
  } >"$OUT/$name" 2>&1 || rc=$?
  record_status "$name" "$rc"
}

write_sudo_file() {
  local name="$1" path="$2"
  local rc=0
  sudo env LC_ALL=C TZ=UTC cat "$path" >"$OUT/$name" 2>&1 || rc=$?
  record_status "$name" "$rc"
}

# Prefix a shell body with a presence test for the tool it needs, so an absent
# tool reports itself structurally (marker plus exit 127) instead of through
# whatever the host locale prints. An empty required_cmd means the body depends
# on nothing beyond the shell itself.
guarded_body() {
  local required_cmd="$1" shell_body="$2"
  if [[ -z "$required_cmd" ]]; then
    printf "%s" "$shell_body"
    return
  fi
  printf "command -v \"%s\" >/dev/null 2>&1 || { echo \"__KUNADONOKAMI_MISSING_TOOL__: %s\"; exit 127; }; %s" \
    "$required_cmd" "$required_cmd" "$shell_body"
}

write_sudo_shell_cmd() {
  local name="$1" required_cmd="$2" shell_body="$3"
  local rc=0
  {
    echo "# command: sudo bash -o pipefail -lc $shell_body"
    echo "# date_utc: $(utc_now)"
    echo
    sudo env LC_ALL=C TZ=UTC bash -o pipefail -lc "$(guarded_body "$required_cmd" "$shell_body")"
  } >"$OUT/$name" 2>&1 || rc=$?
  record_status "$name" "$rc"
}

# Unprivileged variant, for artifacts that describe the invoking operator rather
# than the system: under sudo, $HOME would resolve to root's.
write_shell_cmd() {
  local name="$1" required_cmd="$2" shell_body="$3"
  local rc=0
  {
    echo "# command: bash -o pipefail -lc $shell_body"
    echo "# date_utc: $(utc_now)"
    echo
    env LC_ALL=C TZ=UTC bash -o pipefail -lc "$(guarded_body "$required_cmd" "$shell_body")"
  } >"$OUT/$name" 2>&1 || rc=$?
  record_status "$name" "$rc"
}

{
  echo "host=$(hostname)"
  echo "date_utc=$(utc_now)"
  echo "kernel=$(uname -a)"
  echo "collector_user=$(id)"
  echo "journal_since=$SINCE"
  echo "snapshot_version=0"
} >"$OUT/meta.txt"

# SSH logs. Different distributions use either ssh or sshd as the unit name.
# Note: both units may be present on the same system and will contain duplicate
# events; reducers should de-duplicate by timestamp and message before analysis.
write_sudo_cmd journal-ssh.txt journalctl -u ssh --since "$SINCE" --no-pager --output short-iso --utc
write_sudo_cmd journal-sshd.txt journalctl -u sshd --since "$SINCE" --no-pager --output short-iso --utc

# How far back the journal actually retains. Without it, an empty result inside
# the requested window cannot be told apart from a window that predates the
# journal, and those readings support opposite conclusions.
write_sudo_shell_cmd journal-coverage.txt journalctl 'echo "coverage_tool=journalctl"; echo "# earliest_retained"; journalctl --no-pager --output short-iso --utc 2>/dev/null | head -n 3; echo "# disk_usage"; journalctl --disk-usage 2>&1 | head -n 5; echo "# boots"; journalctl --list-boots --no-pager --utc 2>&1 | head -n 50'

# Debian/Ubuntu auth log: opt-in only (--include-raw-auth-log) because copying
# the whole file can be broad. By default collect a bounded recent slice instead.
if [ "$INCLUDE_RAW_AUTH_LOG" -eq 1 ]; then
  write_sudo_file auth.log.txt /var/log/auth.log
else
  write_sudo_cmd auth.log.txt journalctl --identifier sshd --identifier sudo \
    --identifier sshd-session --since "$SINCE" --no-pager --output short-iso --utc
fi

# fail2ban state.
write_sudo_cmd fail2ban-status.txt fail2ban-client status
write_sudo_cmd fail2ban-sshd.txt fail2ban-client status sshd
_rc=0
sudo sh -c 'zgrep -h "Ban " /var/log/fail2ban.log* 2>/dev/null' >"$OUT/fail2ban-log.txt" 2>&1 || _rc=$?
record_status "fail2ban-log.txt" "$_rc"

# Listening services.
write_sudo_cmd ss-listening.txt ss -tulpn

# Firewall state, if tools exist.
write_sudo_cmd nft-list-ruleset.txt nft list ruleset
write_sudo_shell_cmd ufw-status.txt ufw 'ufw status verbose'
write_sudo_cmd iptables-save.txt iptables-save

# Systemd anomalies.
write_cmd systemctl-failed.txt systemctl --failed
write_cmd systemctl-running.txt systemctl list-units --type=service --state=running --no-pager

# SSH configuration.
write_sudo_file sshd_config.txt /etc/ssh/sshd_config
_rc=0; sudo sh -c 'ls -la /etc/ssh/sshd_config.d 2>/dev/null' >"$OUT/sshd_config_d_ls.txt" 2>&1 || _rc=$?
record_status "sshd_config_d_ls.txt" "$_rc"
_rc=0
sudo env LC_ALL=C TZ=UTC bash -o pipefail -lc '
shopt -s nullglob
files=(/etc/ssh/sshd_config.d/*.conf)
if ((${#files[@]} == 0)); then
  exit 0
fi
for file in "${files[@]}"; do
  echo "# file: $file"
  cat "$file"
  echo
done
' >"$OUT/sshd_config_d.txt" 2>&1 || _rc=$?
record_status "sshd_config_d.txt" "$_rc"

# Basic login history.
write_sudo_shell_cmd last.txt last 'last -a -n 200'
write_sudo_shell_cmd lastb.txt lastb 'lastb -a -n 200'
write_sudo_shell_cmd wtmpdb-last.txt wtmpdb 'wtmpdb last -R -n 200 --time-format iso'
write_sudo_shell_cmd lslogins-failed.txt lslogins 'lslogins --failed'

# Basic account hints. Avoid dumping secrets.
write_sudo_cmd passwd-users.txt awk -F: '{ print $1 ":" $3 ":" $7 }' /etc/passwd

# Integrity-relevant writable locations, shallow only. Units are enabled by
# symlink, so restricting the search to regular files would hide exactly the
# persistence mechanism a reviewer cares about; symlinks are printed with their
# targets.
write_sudo_shell_cmd cron-ls.txt ls 'ls -la /etc/cron* 2>/dev/null'
write_sudo_shell_cmd systemd-etc-ls.txt find 'find /etc/systemd/system -maxdepth 2 \( \( -type l -printf "%TY-%Tm-%Td %TH:%TM l %p -> %l\n" \) -o \( -type f -printf "%TY-%Tm-%Td %TH:%TM f %p\n" \) \) 2>/dev/null | sort'

# Container inventory. On a host whose operator account is in the docker group
# this is root-equivalent surface, so the images and published ports belong in
# the snapshot. The listing is bounded, so the full count is recorded separately:
# a reviewer must not read a truncated list as the whole inventory. A docker CLI
# that runs but fails - an unreachable daemon - exits nonzero rather than
# reporting an empty inventory.
write_sudo_shell_cmd docker-ps.txt docker 'out="$(docker ps -a --format "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}" 2>&1)"; rc=$?; if [ "$rc" -ne 0 ]; then echo "docker_error_exit=$rc"; printf "%s\n" "$out"; exit "$rc"; fi; echo "total_containers=$(printf "%s" "$out" | grep -c . || true)"; echo "# containers"; printf "%s\n" "$out" | head -n 200'
write_sudo_shell_cmd docker-images.txt docker 'out="$(docker image ls --format "{{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedAt}}" 2>&1)"; rc=$?; if [ "$rc" -ne 0 ]; then echo "docker_error_exit=$rc"; printf "%s\n" "$out"; exit "$rc"; fi; echo "total_images=$(printf "%s" "$out" | grep -c . || true)"; echo "# images"; printf "%s\n" "$out" | head -n 200'

# Patch and reboot state. "Not rebooted in months with N pending security
# updates" answers the "what changed while I was away" question as directly as
# the SSH log does.
write_shell_cmd uptime.txt uptime 'echo "boot_time=$(uptime -s 2>/dev/null)"; uptime'
# The marker file is absent on a host that needs no reboot, which is a normal
# empty result rather than a missing tool.
write_sudo_shell_cmd reboot-required.txt '' 'if [ -e /var/run/reboot-required ]; then echo "reboot_required=yes"; cat /var/run/reboot-required 2>/dev/null; else echo "reboot_required=no"; fi; if [ -e /var/run/reboot-required.pkgs ]; then echo "# reboot_required_packages"; head -n 100 /var/run/reboot-required.pkgs; fi'
# apt sorts by package name, so a bounded list can drop every security update
# past the boundary. The totals are counted over the whole output before it is
# bounded, and are what the reducer reports.
write_shell_cmd apt-upgradable.txt apt 'out="$(apt list --upgradable 2>/dev/null)"; rc=$?; if [ "$rc" -ne 0 ]; then echo "apt_error_exit=$rc"; exit "$rc"; fi; upgradable="$(printf "%s\n" "$out" | grep "upgradable from" || true)"; echo "unattended_upgrades_enabled=$(systemctl is-enabled unattended-upgrades 2>/dev/null || echo unknown)"; echo "unattended_upgrades_active=$(systemctl is-active unattended-upgrades 2>/dev/null || echo unknown)"; echo "total_upgradable=$(printf "%s" "$upgradable" | grep -c . || true)"; echo "total_security_upgradable=$(printf "%s" "$upgradable" | grep -c -- "-security" || true)"; echo "# upgradable"; printf "%s\n" "$upgradable" | head -n 200'

# Accepted SSH keys, as fingerprints rather than key material: the fingerprint
# is the form a reviewer can compare against known keys, and the mtime is the
# cheapest evidence that no key was added during an absence window.
write_shell_cmd authorized-keys.txt ssh-keygen 'keyfile="$HOME/.ssh/authorized_keys"; echo "path=$keyfile"; if [ ! -e "$keyfile" ]; then echo "authorized_keys_present=no"; elif [ ! -s "$keyfile" ]; then echo "authorized_keys_present=yes"; echo "authorized_keys_empty=yes"; stat -c "mode=%a owner=%U:%G size=%s mtime=%y" "$keyfile"; else echo "authorized_keys_present=yes"; stat -c "mode=%a owner=%U:%G size=%s mtime=%y" "$keyfile"; echo "# fingerprints"; ssh-keygen -lf "$keyfile" 2>&1 | head -n 100; fi'

# Archive.
OUT_PARENT="$(dirname "$OUT")"
OUT_BASE="$(basename "$OUT")"
ARCHIVE="${OUT}.tar.gz"
tar -czf "$ARCHIVE" -C "$OUT_PARENT" "$OUT_BASE"
chmod 600 "$ARCHIVE"
echo "Wrote $ARCHIVE"
