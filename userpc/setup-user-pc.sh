#!/usr/bin/env bash
# setup-user-pc.sh: prepare a Linux user PC for Cyber Chowki (SPEC 7.3, S-21, S-23, S-24).  Run it with sudo.
#
#   sudo ./setup-user-pc.sh --console 192.168.100.10:8443 --ssh-pubkey "ssh-ed25519 AAAA..." \
#        [--token T] [--cert-fingerprint F] [--also-allow-ssh-from IP]... [--no-ssh-firewall] [--create-shared-folder] [--acl-root FOLDER]... [--dry-run]
#
# What it does (every step is safe to repeat; running the script twice gives the same result):
#   1. installs openssh-server, nftables, python3 and sudo if missing
#   2. creates the low-privilege account "cyberchowki" (no password, key login only)
#   3. installs the Console's public key with a forced command and no-pty / no-forwarding options
#   4. installs /usr/local/bin/cyberchowki-helper and a sudoers rule that allows ONLY "cyberchowki-helper --root-stdin"
#   5. allows SSH (port 22) only from the Console IP (and any --also-allow-ssh-from address), in its own nftables table and, when ufw is installed and active,
#      also through ufw (comment "cyberchowki-console-ssh"; ufw that is inactive is never enabled; --remove-ufw-rules takes only those rules back)
#   4b. installs the "acl" package (setfacl/getfacl), creates the managed shared folder /srv/cyberchowki-share (root, mode 0750, only if it does not exist yet)
#       and records any --acl-root FOLDER (repeatable) as an extra managed folder for the "Folder and file access" feature
#   6. prints this PC's SSH host key fingerprint so you can confirm it in the Console (first connection)
# 7. installs the Agent (cyberchowki-agent, built on this PC or copied next to this script), its systemd service (Restart=always),
#    and enrolls it with --token / --cert-fingerprint. Enrollment happens once: running the script again keeps the existing device
#    identity unless you add --re-enroll with a NEW token. Options: --agent-binary PATH, --no-agent, --watch DIR (repeatable).
#
# WARNING: step 5 blocks SSH from every other address.  If you log in over SSH from another machine, add it with
# --also-allow-ssh-from, or use --no-ssh-firewall.  The VM's own console window is never affected.
set -euo pipefail
umask 022

HELPER_SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACCOUNT="cyberchowki"
AGENT_DST="/usr/local/bin/cyberchowki-agent"; AGENT_CONF_DIR="/etc/cyberchowki-agent"; AGENT_CONF="${AGENT_CONF_DIR}/agent.conf"; AGENT_STATE="/var/lib/cyberchowki-agent"
AGENT_LOG="/var/log/cyberchowki-agent.log"; AGENT_UNIT="/etc/systemd/system/cyberchowki-agent.service"
HELPER_DST="/usr/local/bin/cyberchowki-helper"
ACL_ROOT_DEFAULT="/srv/cyberchowki-share"; ACL_CONF_DIR="/etc/cyberchowki-helper"; ACL_ROOTS_FILE="${ACL_CONF_DIR}/acl-roots"; ACL_ROOTS=()
STATE_DIR="/var/lib/cyberchowki-helper"
SUDOERS_FILE="/etc/sudoers.d/cyberchowki"
FW_DIR="/etc/cyberchowki"
FW_FILE="${FW_DIR}/ssh-firewall.nft"
FW_UNIT="/etc/systemd/system/cyberchowki-firewall.service"

REMOVE_UFW=0; CONSOLE=""; PUBKEY=""; TOKEN=""; FINGERPRINT=""; AGENT_SRC=""; AGENT=1; REENROLL=0; WATCH=(); DRY=0; FIREWALL=1; SHARED=0; SKIP_INSTALL=0
ALSO_ALLOW=()

die()  { echo "ERROR: $*" >&2; exit 1; }
info() { echo "==> $*"; }
# run a command from an argument list; in --dry-run only print it (never eval, never a shell string)
run() { if [ "$DRY" = 1 ]; then echo "    [dry-run] $*"; else "$@"; fi; }

is_private_ipv4() {                       # 10/8, 172.16/12, 192.168/16, strict dotted quad without leading zeros
  local ip="$1" re='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$'
  [[ "$ip" =~ $re ]] || return 1
  local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
  (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
  (( a == 10 )) && return 0
  (( a == 172 && b >= 16 && b <= 31 )) && return 0
  (( a == 192 && b == 168 )) && return 0
  return 1
}

# ---- ufw (Fix B of NEXT_TASK_10). The nftables table below accepts SSH from the Console, but an "accept" in one base chain does not stop ufw's own
# chain from dropping the packet afterwards. So when ufw is installed AND active, the same rule is added through ufw (Console IP only, TCP 22 only,
# comment "cyberchowki-console-ssh"). ufw that is installed but inactive is left alone (never enabled). The Agent port needs no rule: the Agent connects OUT to the Console.
UFW_COMMENT="cyberchowki-console-ssh"
ufw_present() { command -v ufw >/dev/null 2>&1; }
ufw_is_active() { ufw_present && [ "$(ufw status 2>/dev/null | head -n 1 | tr 'A-Z' 'a-z')" = "status: active" ]; }
# our rules as "number<TAB>source" lines (IPv4 and IPv6), highest number first so deleting one does not shift the next
ufw_our_rules() {
  local line re='^\[ *([0-9]+)\] +(.*[^ ]) +ALLOW( IN)? +(.*[^ ]) +# '"$UFW_COMMENT"'[[:space:]]*$' src
  ufw status numbered 2>/dev/null | while IFS= read -r line; do
    if [[ "$line" =~ $re ]]; then src="${BASH_REMATCH[4]}"; src="${src% (v6)}"; printf '%s\t%s\n' "${BASH_REMATCH[1]}" "$src"; fi
  done | sort -rn
}
ufw_remove_ours() {                                  # removes ONLY rules carrying our comment; with a list of kept sources as arguments, rules for those sources stay
  local keep=("$@") n src k stay guard=0
  while [ "$guard" -lt 50 ]; do
    guard=$((guard+1)); local found=0
    while IFS=$'\t' read -r n src; do
      [ -n "$n" ] || continue; stay=0; for k in "${keep[@]:-}"; do [ -n "$k" ] && [ "$k" = "$src" ] && stay=1; done
      [ "$stay" = 1 ] && continue
      echo "    removing the old ufw rule #$n (source $src)"; run ufw --force delete "$n" >/dev/null; found=1; break           # numbers shift: look again after every delete
    done < <(ufw_our_rules)
    [ "$found" = 1 ] || break
  done
}
ufw_sync_console_ssh() {                             # arguments: the allowed SSH source addresses (Console IP and any --also-allow-ssh-from)
  if ! ufw_present; then echo "    ufw is not installed: nothing to add there"; return 0; fi
  if [ "$DRY" = 1 ]; then echo "    [dry-run] if ufw is active: ufw allow proto tcp from <each of: $*> to any port 22 comment ${UFW_COMMENT} (old rules with that comment and another source are replaced)"; return 0; fi
  if ! ufw_is_active; then echo "    ufw is installed but inactive: left as it is (not enabled). If you enable it later, run this script again."; return 0; fi
  ufw_remove_ours "$@"
  local ip; for ip in "$@"; do [ -n "$ip" ] || continue; run ufw allow proto tcp from "$ip" to any port 22 comment "$UFW_COMMENT" >/dev/null; done
  echo "    ufw is active: SSH (22/tcp) allowed through ufw only from: $* (rule comment: ${UFW_COMMENT})"
}

# ---- NEXT_TASK_15: the product was first installed under the names "choki" (without the w). Only the code below knows the old names.
# Order (nothing old is removed before the new install is proven to work; any failure leaves the OLD install working):
#   1. the normal steps above install the new account, files, units, sudoers rule, ufw rule and nft table
#   2. the helper's saved state (blocked ports, stored ufw rules) is copied to the new state file and re-applied under the new nft table
#   3. only then the old units, account, sudoers file, ufw rule and nft tables are removed
OLD_ACCOUNT="cyberchoki"
OLD_HELPER_DST="/usr/local/bin/cyberchoki-helper"; OLD_STATE_DIR="/var/lib/cyberchoki-helper"; OLD_ACL_CONF_DIR="/etc/cyberchoki-helper"
OLD_SUDOERS_FILE="/etc/sudoers.d/cyberchoki"; OLD_SSHD_DROPIN="/etc/ssh/sshd_config.d/00-cyberchoki.conf"; NEW_SSHD_DROPIN="/etc/ssh/sshd_config.d/00-cyberchowki.conf"
OLD_AGENT_DST="/usr/local/bin/cyberchoki-agent"; OLD_AGENT_CONF_DIR="/etc/cyberchoki-agent"; OLD_AGENT_STATE="/var/lib/cyberchoki-agent"; OLD_AGENT_LOG="/var/log/cyberchoki-agent.log"
OLD_AGENT_UNIT="/etc/systemd/system/cyberchoki-agent.service"; OLD_FW_UNIT="/etc/systemd/system/cyberchoki-firewall.service"; OLD_FW_DIR="/etc/cyberchoki"
OLD_UFW_COMMENT="cyberchoki-console-ssh"; OLD_NFT_TABLES=("cyberchoki_ssh" "cyberchoki" "cyberchoki_isolate"); NEW_NFT_SSH_TABLE="cyberchowki_ssh"; NEW_NFT_BLOCK_TABLE="cyberchowki"
old_install_present() {
  [ -e "$OLD_HELPER_DST" ] || [ -e "$OLD_STATE_DIR" ] || [ -e "$OLD_SUDOERS_FILE" ] || [ -e "$OLD_AGENT_UNIT" ] || [ -e "$OLD_FW_UNIT" ] || [ -d "$OLD_AGENT_STATE" ] || [ -d "$OLD_FW_DIR" ] || id "$OLD_ACCOUNT" >/dev/null 2>&1
}
# returns 0 = migrated (or nothing to migrate), 1 = stopped and left the old install working
migrate_old_install() {
  old_install_present || return 0
  info "Older install found (names without the w): moving to the new names. The old one stays until the new one is proven."
  local bad=() t
  [ "$DRY" = 1 ] && { echo "    [dry-run] would verify the new install, copy ${OLD_STATE_DIR}/state.json to ${STATE_DIR}/state.json, re-apply the blocks (${HELPER_DST} --restore), then remove the old units, account, sudoers file, ufw rule and nft tables"; return 0; }
  # --- verify the new install first
  id "$ACCOUNT" >/dev/null 2>&1 || bad+=("the account $ACCOUNT")
  [ -x "$HELPER_DST" ] || bad+=("the helper $HELPER_DST")
  [ -f "$SUDOERS_FILE" ] || bad+=("the sudoers rule $SUDOERS_FILE")
  if [ "$FIREWALL" = 1 ]; then nft list table inet "$NEW_NFT_SSH_TABLE" >/dev/null 2>&1 || bad+=("the nft table $NEW_NFT_SSH_TABLE"); [ -f "$FW_UNIT" ] || bad+=("the unit $FW_UNIT"); fi
  if [ "$AGENT" = 1 ]; then [ -f "$AGENT_UNIT" ] || bad+=("the unit $AGENT_UNIT"); fi
  if [ ${#bad[@]} -gt 0 ]; then
    echo "    NOT removing the old install: the new one is incomplete (missing: ${bad[*]})."
    echo "    The old install keeps working. Fix the problem above and run this script again."; return 1
  fi
  # --- 2. the helper's saved state (blocked ports, stored ufw rules) moves to the new place and is re-applied under the NEW nft table
  if [ -f "$OLD_STATE_DIR/state.json" ]; then
    install -d -m 0700 -o root -g root "$STATE_DIR" || { echo "    could not create $STATE_DIR; the old install is left as it is."; return 1; }
    if [ -f "$STATE_DIR/state.json" ]; then echo "    ${STATE_DIR}/state.json already exists: kept as it is (the old state file is not copied over it)"
    else
      cp -p "$OLD_STATE_DIR/state.json" "$STATE_DIR/state.json.new" && chmod 600 "$STATE_DIR/state.json.new" && mv -f "$STATE_DIR/state.json.new" "$STATE_DIR/state.json" \
        || { rm -f "$STATE_DIR/state.json.new"; echo "    could not copy the helper state; the old install is left as it is."; return 1; }
      echo "    copied the helper state (blocked ports, stored ufw rules) to ${STATE_DIR}/state.json"
    fi
    "$HELPER_DST" --restore || { echo "    the blocks could not be re-applied under the new table; the old install (and its blocks) is left as it is."; return 1; }
    echo "    the Console's port blocks are now active under the new nft table ($NEW_NFT_BLOCK_TABLE)"
  fi
  if [ -f "$OLD_ACL_CONF_DIR/acl-roots" ] && [ ! -f "$ACL_ROOTS_FILE" ]; then install -d -m 0755 -o root -g root "$ACL_CONF_DIR" && cp -p "$OLD_ACL_CONF_DIR/acl-roots" "$ACL_ROOTS_FILE" && echo "    copied the extra managed folders list"; fi
  if [ -f "$OLD_SSHD_DROPIN" ] && [ ! -f "$NEW_SSHD_DROPIN" ]; then install -d -m 0755 -o root -g root "$(dirname "$NEW_SSHD_DROPIN")"; cp -p "$OLD_SSHD_DROPIN" "$NEW_SSHD_DROPIN" || { echo "    could not copy the sshd drop-in; the old install is left as it is."; return 1; }; fi   # same content: the sshd protections stay exactly as they are
  # --- 3. only now take the old things away. The old Agent goes only when the new one is enrolled (otherwise this PC would have no Agent at all).
  if [ "$AGENT" = 1 ] && [ -f "$AGENT_STATE/device.json" ]; then
    systemctl disable --now cyberchoki-agent.service >/dev/null 2>&1 || true
    rm -f "$OLD_AGENT_UNIT" "$OLD_AGENT_DST"; rm -rf "$OLD_AGENT_STATE" "$OLD_AGENT_CONF_DIR"; rm -f "$OLD_AGENT_LOG"
    nft delete table inet cyberchoki_isolate 2>/dev/null || true
  elif [ -d "$OLD_AGENT_STATE" ] || [ -f "$OLD_AGENT_UNIT" ]; then
    echo "    The old Agent is still installed and running, because the new Agent is not enrolled yet."
    echo "    Press Reconnect for this PC in the Console and run the new command: it enrols the new Agent and then removes the old one."
  fi
  if [ -f "$OLD_FW_UNIT" ]; then systemctl disable --now cyberchoki-firewall.service >/dev/null 2>&1 || true; rm -f "$OLD_FW_UNIT"; fi
  rm -rf "$OLD_FW_DIR"
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -f "$OLD_SUDOERS_FILE" "$OLD_HELPER_DST" "$OLD_SSHD_DROPIN"
  if ufw_present; then local saved="$UFW_COMMENT"; UFW_COMMENT="$OLD_UFW_COMMENT"; ufw_remove_ours; UFW_COMMENT="$saved"; fi
  for t in "${OLD_NFT_TABLES[@]}"; do [ "$t" = cyberchoki_isolate ] || nft delete table inet "$t" 2>/dev/null || true; done       # the old block table goes only now, after the new one is active
  rm -rf "$OLD_STATE_DIR" "$OLD_ACL_CONF_DIR"
  if id "$OLD_ACCOUNT" >/dev/null 2>&1; then userdel -r "$OLD_ACCOUNT" >/dev/null 2>&1 || echo "    note: the old account $OLD_ACCOUNT could not be removed (is it logged in?). Remove it later with: sudo userdel -r $OLD_ACCOUNT"; fi
  echo "    the old install was removed; this PC now uses the new names."
  return 0
}

# sourced by the tests: stop here, so the functions above can be tried without running the script
if [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --console)               [ $# -ge 2 ] || die "--console needs a value"; CONSOLE="$2"; shift 2 ;;
    --ssh-pubkey)            [ $# -ge 2 ] || die "--ssh-pubkey needs a value"; PUBKEY="$2"; shift 2 ;;
    --token)                 [ $# -ge 2 ] || die "--token needs a value"; TOKEN="$2"; shift 2 ;;
    --cert-fingerprint)      [ $# -ge 2 ] || die "--cert-fingerprint needs a value"; FINGERPRINT="$2"; shift 2 ;;
    --also-allow-ssh-from)   [ $# -ge 2 ] || die "--also-allow-ssh-from needs a value"; ALSO_ALLOW+=("$2"); shift 2 ;;
    --no-ssh-firewall)       FIREWALL=0; shift ;;
    --agent-binary)          [ $# -ge 2 ] || die "--agent-binary needs a value"; AGENT_SRC="$2"; shift 2 ;;
    --no-agent)              AGENT=0; shift ;;
    --re-enroll)             REENROLL=1; shift ;;
    --watch)                 [ $# -ge 2 ] || die "--watch needs a value"; WATCH+=("$2"); shift 2 ;;
    --create-shared-folder)  SHARED=1; shift ;;
    --acl-root)              [ $# -ge 2 ] || die "--acl-root needs a value"; ACL_ROOTS+=("$2"); shift 2 ;;
    --skip-install)          SKIP_INSTALL=1; shift ;;
    --remove-ufw-rules)      REMOVE_UFW=1; shift ;;
    --dry-run)               DRY=1; shift ;;
    -h|--help)               usage; exit 0 ;;
    *)                       die "unknown option: $1 (try --help)" ;;
  esac
done

# ---------------------------------------------------------------- --remove-ufw-rules: take back ONLY the ufw rules this script added (matched by their comment)
if [ "$REMOVE_UFW" = 1 ]; then
  if [ "$DRY" = 0 ]; then [ "$(id -u)" = 0 ] || die "run this script with sudo"; fi
  if ! ufw_present; then echo "ufw is not installed: nothing to remove"; exit 0; fi
  if [ "$DRY" = 1 ]; then echo "    [dry-run] delete every ufw rule whose comment is ${UFW_COMMENT}"; exit 0; fi
  ufw_remove_ours; echo "Removed the ufw rules with the comment ${UFW_COMMENT} (no other rule was touched)."; exit 0
fi

# ---------------------------------------------------------------- validate every input before touching anything
[ -n "$CONSOLE" ] || die "--console IP[:PORT] is required"
CONSOLE_IP="${CONSOLE%%:*}"; CONSOLE_PORT="8443"
if [[ "$CONSOLE" == *:* ]]; then CONSOLE_PORT="${CONSOLE##*:}"; fi
is_private_ipv4 "$CONSOLE_IP" || die "the Console address must be a private IPv4 address (got '$CONSOLE_IP')"
[[ "$CONSOLE_PORT" =~ ^[0-9]{1,5}$ ]] && (( CONSOLE_PORT >= 1 && CONSOLE_PORT <= 65535 )) || die "bad Console port '$CONSOLE_PORT'"
[ -n "$PUBKEY" ] || die "--ssh-pubkey is required"
[[ "$PUBKEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/]+=*(\ [A-Za-z0-9._@-]{1,64})?$ ]] || die "--ssh-pubkey must be ONE ssh-ed25519 public key line"
[ -z "$TOKEN" ] || [[ "$TOKEN" =~ ^[0-9a-f]{64}$ ]] || die "--token must be 64 hex characters"
[ -z "$FINGERPRINT" ] || [[ "$FINGERPRINT" =~ ^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$ ]] || die "--cert-fingerprint must be 32 colon-separated hex bytes"
for ip in "${ALSO_ALLOW[@]:-}"; do [ -z "$ip" ] || is_private_ipv4 "$ip" || die "--also-allow-ssh-from needs a private IPv4 address (got '$ip')"; done
[ -n "$AGENT_SRC" ] || AGENT_SRC="$HELPER_SRC_DIR/cyberchowki-agent"
for w in "${WATCH[@]:-}"; do [ -z "$w" ] || [[ "$w" =~ ^/[A-Za-z0-9._/-]{1,200}$ && "$w" != *..* ]] || die "--watch needs a plain absolute folder path (got '$w')"; done
if [ "$AGENT" = 1 ] && [ -n "$TOKEN" ] && [ -z "$FINGERPRINT" ]; then die "--token needs --cert-fingerprint (the Agent pins the Console certificate)"; fi
for r in "${ACL_ROOTS[@]:-}"; do [ -z "$r" ] || python3 -I "$HELPER_SRC_DIR/cyberchowki-helper" --check-root "$r" >/dev/null || die "--acl-root '$r' is not an acceptable managed folder (absolute, plain characters, not a system folder, not a user's home, not the helper or agent folders)"; done
for f in cyberchowki-helper; do [ -f "$HELPER_SRC_DIR/$f" ] || die "$f must be in the same folder as this script"; done
if [ "$DRY" = 0 ]; then [ "$(id -u)" = 0 ] || die "run this script with sudo (or use --dry-run to see the steps)"; fi
[ "$DRY" = 0 ] || info "DRY RUN: nothing is changed, the commands are only printed"

# ---------------------------------------------------------------- 1. packages
info "1/7 packages"
if [ "$SKIP_INSTALL" = 1 ]; then echo "    skipped (--skip-install)"; else
  missing=()
  for p in openssh-server nftables python3 sudo acl; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
  if [ "${#missing[@]}" -gt 0 ]; then run apt-get install -y "${missing[@]}"; else echo "    already installed"; fi
fi

# ---------------------------------------------------------------- 2. account
info "2/7 account '$ACCOUNT' (no password, key login only)"
if [ "$DRY" = 0 ] && id "$ACCOUNT" >/dev/null 2>&1; then echo "    exists"; else run useradd --create-home --shell /bin/bash --comment "Cyber Chowki helper account" "$ACCOUNT"; fi
run usermod -p '*' "$ACCOUNT"                      # '*' = no valid password, but key logins still work (unlike a locked '!' account)
if [ "$DRY" = 0 ]; then
  if id -nG "$ACCOUNT" | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin|root'; then die "$ACCOUNT is in a privileged group; refusing to continue"; fi
fi

# ---------------------------------------------------------------- 3. authorized_keys with forced command
info "3/7 SSH key with forced command"
if [ "$DRY" = 1 ]; then HOME_DIR="/home/$ACCOUNT"; else HOME_DIR="$(getent passwd "$ACCOUNT" | cut -d: -f6)"; [ -n "$HOME_DIR" ] || die "cannot find the home of $ACCOUNT"; fi
AK_LINE="command=\"${HELPER_DST}\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ${PUBKEY}"
if [ "$DRY" = 1 ]; then
  echo "    [dry-run] write ${HOME_DIR}/.ssh/authorized_keys (mode 600, owner $ACCOUNT):"; echo "    $AK_LINE"
else
  install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "${HOME_DIR}/.ssh"
  tmp="$(mktemp)"; printf '%s\n' "$AK_LINE" > "$tmp"
  install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$tmp" "${HOME_DIR}/.ssh/authorized_keys"; rm -f "$tmp"     # one key per PC: always replaced
fi

# ---------------------------------------------------------------- 4. helper + sudoers
info "4/7 helper and sudoers rule"
python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$HELPER_SRC_DIR/cyberchowki-helper" || die "the helper has a syntax error"
run install -m 0755 -o root -g root "$HELPER_SRC_DIR/cyberchowki-helper" "$HELPER_DST"
run install -d -m 0700 -o root -g root "$STATE_DIR"
SUDOERS_BODY="# Cyber Chowki: the helper account may run exactly one command as root.
${ACCOUNT} ALL=(root) NOPASSWD: ${HELPER_DST} --root-stdin
Defaults:${ACCOUNT} !requiretty"
if [ "$DRY" = 1 ]; then
  echo "    [dry-run] validate with visudo -cf, then install ${SUDOERS_FILE} (mode 440):"; printf '%s\n' "$SUDOERS_BODY" | sed 's/^/    /'
else
  tmp="$(mktemp)"; printf '%s\n' "$SUDOERS_BODY" > "$tmp"
  visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "generated sudoers rule is invalid; nothing was installed"; }
  install -m 0440 -o root -g root "$tmp" "$SUDOERS_FILE"; rm -f "$tmp"
fi
# 4b. folder and file access: the managed shared folder and the extra managed folders (the helper refuses every path outside them)
info "    managed shared folder for \"Folder and file access\" (${ACL_ROOT_DEFAULT})"
if [ "$DRY" = 0 ] && [ -e "$ACL_ROOT_DEFAULT" ]; then echo "    exists, left exactly as it is (its permissions are not reset)"; else run install -d -m 0750 -o root -g root "$ACL_ROOT_DEFAULT"; fi
if [ ${#ACL_ROOTS[@]} -gt 0 ] && [ -n "${ACL_ROOTS[0]}" ]; then
  declare -A seen_root=(); root_lines=()
  if [ -f "$ACL_ROOTS_FILE" ]; then while IFS= read -r l; do l="${l%%#*}"; l="$(printf '%s' "$l" | xargs)"; [ -z "$l" ] || [ -n "${seen_root[$l]:-}" ] || { seen_root[$l]=1; root_lines+=("$l"); }; done < "$ACL_ROOTS_FILE"; fi
  for r in "${ACL_ROOTS[@]}"; do [ -z "$r" ] || [ -n "${seen_root[$r]:-}" ] || { seen_root[$r]=1; root_lines+=("$r"); }; [ "$DRY" = 1 ] || [ -d "$r" ] || echo "    note: $r does not exist yet (create it before using it)"; done
  ROOTS_BODY="# Extra managed folders for Cyber Chowki folder access (one absolute path per line). Written by setup-user-pc.sh --acl-root; only the admin of THIS PC changes it.
$(printf '%s\n' "${root_lines[@]}")"
  run install -d -m 0755 -o root -g root "$ACL_CONF_DIR"
  if [ "$DRY" = 1 ]; then echo "    [dry-run] write ${ACL_ROOTS_FILE} (mode 644):"; printf '%s\n' "$ROOTS_BODY" | sed 's/^/    /'
  else tmp="$(mktemp)"; printf '%s\n' "$ROOTS_BODY" > "$tmp"; install -m 0644 -o root -g root "$tmp" "$ACL_ROOTS_FILE"; rm -f "$tmp"; fi
fi
if [ "$SHARED" = 1 ]; then
  info "    --create-shared-folder: /srv/shared (left alone if it already exists)"
  if [ "$DRY" = 1 ] || [ ! -e /srv/shared ]; then run install -d -m 0755 -o root -g root /srv/shared; else echo "    exists"; fi
fi

# ---------------------------------------------------------------- 5. sshd + firewall
info "5/7 sshd and the SSH firewall"
if [ "$DRY" = 0 ]; then ssh-keygen -A >/dev/null 2>&1 || true; fi                # make sure host keys exist (adds only missing ones)
if [ "$DRY" = 1 ] || systemctl list-unit-files ssh.service >/dev/null 2>&1; then SSH_UNIT=ssh; else SSH_UNIT=sshd; fi
if [ "$DRY" = 0 ]; then sshd -t || die "sshd configuration is invalid; fix it first"; fi
run systemctl enable --now "$SSH_UNIT"
if [ "$DRY" = 0 ] && sshd -T 2>/dev/null | grep -qi '^pubkeyauthentication no'; then echo "    WARNING: sshd has PubkeyAuthentication disabled; the Console cannot log in"; fi

ALLOWED="$CONSOLE_IP"; for ip in "${ALSO_ALLOW[@]:-}"; do [ -z "$ip" ] || ALLOWED="$ALLOWED, $ip"; done
FW_BODY="# Managed by setup-user-pc.sh: SSH only from the Console. Delete the table with: nft delete table inet cyberchowki_ssh
add table inet cyberchowki_ssh
delete table inet cyberchowki_ssh
table inet cyberchowki_ssh {
  chain input {
    type filter hook input priority -50; policy accept;
    ip saddr { ${ALLOWED} } tcp dport 22 accept
    tcp dport 22 drop
  }
}"
UNIT_BODY="[Unit]
Description=Cyber Chowki firewall rules (SSH only from the Console, helper port blocks)
After=network-pre.target nftables.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f ${FW_FILE}
ExecStart=-${HELPER_DST} --restore

[Install]
WantedBy=multi-user.target"
if [ "$FIREWALL" = 1 ]; then
  if [ "$DRY" = 1 ]; then
    echo "    [dry-run] write ${FW_FILE}:"; printf '%s\n' "$FW_BODY" | sed 's/^/    /'
    echo "    [dry-run] write ${FW_UNIT}, then: nft -f ${FW_FILE}; systemctl daemon-reload; systemctl enable cyberchowki-firewall.service"
  else
    install -d -m 0755 -o root -g root "$FW_DIR"
    tmp="$(mktemp)"; printf '%s\n' "$FW_BODY" > "$tmp"
    nft -c -f "$tmp" || { rm -f "$tmp"; die "generated firewall rules are invalid; nothing was changed"; }     # syntax check first
    install -m 0644 -o root -g root "$tmp" "$FW_FILE"
    printf '%s\n' "$UNIT_BODY" > "$tmp"; install -m 0644 -o root -g root "$tmp" "$FW_UNIT"; rm -f "$tmp"
    systemctl daemon-reload; nft -f "$FW_FILE"; systemctl enable cyberchowki-firewall.service >/dev/null 2>&1
    echo "    SSH (port 22) is now allowed only from: ${ALLOWED}"
  fi
  read -r -a ALLOWED_LIST <<< "${ALLOWED//,/ }"; ufw_sync_console_ssh "${ALLOWED_LIST[@]}"          # with ufw active the nftables rule alone is not enough
else
  echo "    --no-ssh-firewall: SSH is not restricted; removing earlier rules if present"
  if [ "$DRY" = 1 ]; then echo "    [dry-run] nft delete table inet cyberchowki_ssh (if present); rm ${FW_FILE}"; else
    nft delete table inet cyberchowki_ssh 2>/dev/null || true; rm -f "$FW_FILE"; ufw_present && ufw_remove_ours
    UNIT_NO_FW="${UNIT_BODY/ExecStart=\/usr\/sbin\/nft -f ${FW_FILE}/ExecStart=-\/bin\/true}"
    tmp="$(mktemp)"; printf '%s\n' "$UNIT_NO_FW" > "$tmp"; install -m 0644 -o root -g root "$tmp" "$FW_UNIT"; rm -f "$tmp"; systemctl daemon-reload; systemctl enable cyberchowki-firewall.service >/dev/null 2>&1
  fi
fi

# ---------------------------------------------------------------- 6. the Agent
info "6/7 Agent (malware watcher, heartbeat, isolation) as a systemd service"
if [ "$AGENT" = 0 ]; then echo "    skipped (--no-agent)"; else
  [ -f "$AGENT_SRC" ] || [ "$DRY" = 1 ] || die "the Agent binary was not found at $AGENT_SRC (build it on this PC with: cmake -S . -B build && cmake --build build --target cyberchowki-agent, then copy build/cyberchowki-agent next to this script, or pass --agent-binary)"
  # watched folders: the invoking user's Downloads/Desktop/Documents, plus /tmp and removable media (SPEC 7.1)
  WATCH_ARGS=()
  OWNER="${SUDO_USER:-}"; OWNER_HOME=""; if [ -n "$OWNER" ] && [ "$OWNER" != root ]; then OWNER_HOME="$(getent passwd "$OWNER" | cut -d: -f6)"; fi
  if [ ${#WATCH[@]} -gt 0 ] && [ -n "${WATCH[0]}" ]; then for w in "${WATCH[@]}"; do WATCH_ARGS+=(--watch "$w"); done; else
    for d in Downloads Desktop Documents; do [ -n "$OWNER_HOME" ] && [ -d "$OWNER_HOME/$d" ] && WATCH_ARGS+=(--watch "$OWNER_HOME/$d"); done
    [ -d /root/Downloads ] && WATCH_ARGS+=(--watch /root/Downloads); WATCH_ARGS+=(--watch /tmp); for d in /media /run/media; do [ -d "$d" ] && WATCH_ARGS+=(--watch "$d"); done
  fi
  run install -m 0755 -o root -g root "$AGENT_SRC" "$AGENT_DST"
  run install -d -m 0700 -o root -g root "$AGENT_CONF_DIR" "$AGENT_STATE"
  UNIT_AGENT="[Unit]
Description=Cyber Chowki Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${AGENT_DST} run --config ${AGENT_CONF}
Restart=always
RestartSec=3
User=root
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target"
  if [ "$DRY" = 1 ]; then echo "    [dry-run] write ${AGENT_UNIT}:"; printf '%s\n' "$UNIT_AGENT" | sed 's/^/    /'; else
    tmp="$(mktemp)"; printf '%s\n' "$UNIT_AGENT" > "$tmp"; install -m 0644 -o root -g root "$tmp" "$AGENT_UNIT"; rm -f "$tmp"; systemctl daemon-reload; fi
  ENROLLED=0; [ "$DRY" = 0 ] && [ -f "$AGENT_STATE/device.json" ] && ENROLLED=1
  if [ "$ENROLLED" = 1 ] && [ "$REENROLL" = 1 ] && [ -n "$TOKEN" ]; then echo "    --re-enroll: removing the old device identity"; run systemctl stop cyberchowki-agent.service; rm -f "$AGENT_STATE/device.json" "$AGENT_CONF"; ENROLLED=0; fi
  if [ "$ENROLLED" = 1 ]; then echo "    already enrolled: keeping this PC's device identity (use --re-enroll with a new token to replace it)"
  elif [ -n "$TOKEN" ]; then
    echo "    enrolling with the Console at ${CONSOLE_IP}:${CONSOLE_PORT} (certificate pinned)"
    run "$AGENT_DST" enroll --console "${CONSOLE_IP}:${CONSOLE_PORT}" --token "$TOKEN" --cert-fingerprint "$FINGERPRINT" --config "$AGENT_CONF" --state-dir "$AGENT_STATE" --log "$AGENT_LOG" "${WATCH_ARGS[@]}" || die "enrollment failed (check the token is new, under 15 minutes old, and the fingerprint matches the Console)"
    [ "$DRY" = 1 ] || ENROLLED=1
  else echo "    WARNING: no --token given, so the Agent is installed but NOT enrolled and NOT started. Run this script again with the token from the Console."; fi
  if [ "$DRY" = 1 ] || [ "$ENROLLED" = 1 ]; then
    run systemctl enable cyberchowki-agent.service; run systemctl restart cyberchowki-agent.service
    [ "$DRY" = 1 ] || { sleep 1; echo "    Agent service: $(systemctl is-active cyberchowki-agent.service)"; }
  fi
fi

# ---------------------------------------------------------------- 6. host key fingerprint for the first connection
info "7/7 this PC's SSH host key (compare it with what the Console shows on the first connection)"
if [ "$DRY" = 1 ]; then echo "    [dry-run] ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256"; else
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print "    " $2 "   (" $4 ")"}'
fi
# ---------------------------------------------------------------- 8. older install (names without the w): only now, after the new install is complete
migrate_old_install || die "the older install was NOT removed and keeps working (see above). Fix the problem and run this script again."
echo
info "Done. Console: ${CONSOLE_IP}:${CONSOLE_PORT}.  Then press 'Check now' on the Permissions page in the Console."
[ "$AGENT" = 1 ] && echo "    The PC should turn Online in the Console within a few seconds."
