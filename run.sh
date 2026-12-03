#!/usr/bin/env bash
# ----------------------------------------------------------------------
# Adaptive Cyber Deception - single launcher (run on the Kali VM)
#
#   ./run.sh            start; asks whether to use the real SSH port
#   ./run.sh real       start on the real SSH port 22 (no prompt)
#   ./run.sh default    start on the honeypot port 2222 only (no prompt)
#   ./run.sh stop       stop everything and remove the port-22 redirect
#   ./run.sh status     show what is running
#
# "Real SSH port" means scanners and attackers that probe port 22 - the
# normal SSH port - reach the honeypot, so it looks like an ordinary server.
# It is done with an iptables redirect 22 -> 2222 (Cowrie still listens on
# 2222). Removing the redirect on stop puts port 22 back to normal.
# ----------------------------------------------------------------------
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
RUN="$ROOT/logs"
HONEYPOT="$ROOT/Honeypot"
COWRIE="$HONEYPOT/cowrie-env/bin/cowrie"
PORTFILE="$RUN/portmode"
REAL_PORT=22
HONEY_PORT=2222
PY=python3
mkdir -p "$RUN"
cd "$ROOT"

say()  { echo "[+] $*"; }
warn() { echo "[!] $*" >&2; }
die()  { echo "[-] $*" >&2; exit 1; }

# Cowrie refuses to run as root. When this script runs as root (sudo, or a
# root shell), run Cowrie as the user who owns the Honeypot folder instead.
# Cowrie starts "twistd" by name, so the virtualenv's bin/ must be on PATH
# (as if the virtualenv were activated).
cowrie() {
  local venv_path="$HONEYPOT/cowrie-env/bin:$PATH"
  mkdir -p "$HONEYPOT/var/log/cowrie" "$HONEYPOT/var/run" "$HONEYPOT/var/lib/cowrie/tty" "$HONEYPOT/var/lib/cowrie/downloads"
  if [ "$(id -u)" -eq 0 ]; then
    local u="${SUDO_USER:-}"
    [ -z "$u" ] || [ "$u" = root ] && u="$(stat -c %U "$HONEYPOT")"
    [ "$u" = root ] && die "Honeypot/ is owned by root; run: chown -R kali:kali \"$HONEYPOT\""
    chown -R "$u": "$HONEYPOT/var" "$HONEYPOT/etc" 2>/dev/null
    (cd "$HONEYPOT" && runuser -u "$u" -- env PATH="$venv_path" VIRTUAL_ENV="$HONEYPOT/cowrie-env" ./cowrie-env/bin/cowrie "$@")
  else
    (cd "$HONEYPOT" && PATH="$venv_path" VIRTUAL_ENV="$HONEYPOT/cowrie-env" ./cowrie-env/bin/cowrie "$@")
  fi
}

# ----------------------------------------------------------------------
# iptables redirect for the real SSH port
# ----------------------------------------------------------------------

have_redirect() {
  sudo iptables -t nat -C PREROUTING -p tcp --dport "$REAL_PORT" -j REDIRECT --to-port "$HONEY_PORT" 2>/dev/null
}

add_redirect() {
  command -v iptables >/dev/null || die "iptables not found; cannot use the real SSH port."
  if have_redirect; then
    say "Port-22 redirect already in place."
  else
    say "Redirecting port $REAL_PORT -> $HONEY_PORT (needs sudo)."
    sudo iptables -t nat -A PREROUTING -p tcp --dport "$REAL_PORT" -j REDIRECT --to-port "$HONEY_PORT" \
      || die "Could not add the iptables redirect."
  fi
  if ss -tlnp 2>/dev/null | grep -q ":$REAL_PORT "; then
    warn "A real SSH server is listening on port $REAL_PORT."
    warn "Inbound connections to $REAL_PORT will now reach the HONEYPOT, not that server."
    warn "Administer this VM from its console, or move your real sshd to another port first."
  fi
}

remove_redirect() {
  if have_redirect; then
    say "Removing the port-22 redirect."
    sudo iptables -t nat -D PREROUTING -p tcp --dport "$REAL_PORT" -j REDIRECT --to-port "$HONEY_PORT" 2>/dev/null
  fi
}

# ----------------------------------------------------------------------
# stop / status
# ----------------------------------------------------------------------

stop_pid() {
  local name="$1"
  if [ -f "$RUN/$name.pid" ] && kill -0 "$(cat "$RUN/$name.pid")" 2>/dev/null; then
    kill "$(cat "$RUN/$name.pid")" && say "Stopped $name."
  fi
  rm -f "$RUN/$name.pid"
}

do_stop() {
  stop_pid dashboard
  stop_pid collector
  [ -x "$COWRIE" ] && cowrie stop >/dev/null 2>&1
  say "Stopped Cowrie."
  if [ -f "$PORTFILE" ] && [ "$(cat "$PORTFILE")" = "real" ]; then
    remove_redirect
  fi
  rm -f "$PORTFILE"
  say "All stopped."
}

running() { [ -f "$RUN/$1.pid" ] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }

do_status() {
  for s in collector dashboard; do
    running "$s" && echo "    $s     : running (pid $(cat "$RUN/$s.pid"))" || echo "    $s     : stopped"
  done
  if [ -x "$COWRIE" ] && cowrie status >/dev/null 2>&1; then
    echo "    cowrie        : running"
  else
    echo "    cowrie        : stopped"
  fi
  [ -f "$PORTFILE" ] && echo "    port mode     : $(cat "$PORTFILE")"
  have_redirect 2>/dev/null && echo "    port 22       : redirected to the honeypot"
}

case "${1:-}" in
  stop)   do_stop;   exit 0 ;;
  status) do_status; exit 0 ;;
esac

# ----------------------------------------------------------------------
# choose the port
# ----------------------------------------------------------------------

MODE=""
case "${1:-}" in
  real)              MODE=real ;;
  default|2222|"")   MODE="${1:+default}" ;;
  *)                 die "Unknown option '$1' (use: real | default | stop | status)" ;;
esac

if [ -z "$MODE" ]; then
  if [ -t 0 ]; then
    echo
    echo "    Where should the honeypot accept connections?"
    echo "      [1] Real SSH port 22  - looks like a normal server to scanners/attackers (needs sudo)"
    echo "      [2] Port 2222 only    - safe default, connect with  ssh -p 2222"
    echo
    read -r -p "    Choose 1 or 2 [2]: " answer
    case "$answer" in
      1|real|REAL|r|R) MODE=real ;;
      *)               MODE=default ;;
    esac
  else
    MODE=default   # no terminal to ask: use the safe default
  fi
fi

# ----------------------------------------------------------------------
# first-run setup (safe to repeat)
# ----------------------------------------------------------------------

[ -x "$COWRIE" ] || die "Cowrie not found at $COWRIE. Run the one-time setup first:  bash setup.sh"
[ -s "$ROOT/mitre/enterprise-attack.json" ] || die "MITRE ATT&CK dataset missing. Run the one-time setup first:  bash setup.sh"

if ! "$PY" -c "import sqlite3,os; from backend.config import DB_PATH; \
    exit(0 if os.path.exists(DB_PATH) and sqlite3.connect(DB_PATH).execute(\
    \"select count(*) from sqlite_master where name='mitre_techniques'\").fetchone()[0] \
    and sqlite3.connect(DB_PATH).execute('select count(*) from mitre_techniques').fetchone()[0] else 1)" 2>/dev/null; then
  say "Loading MITRE ATT&CK data (first run)…"
  "$PY" -m backend.mitre_loader || die "MITRE load failed."
fi

SITE=$(ls -d "$HONEYPOT"/cowrie-env/lib/python3*/site-packages 2>/dev/null | tail -1)
if [ -z "$SITE" ] || [ ! -f "$SITE/acd.pth" ] || ! grep -q "ACD-HOOK" "$SITE/cowrie/shell/honeypot.py" 2>/dev/null; then
  say "Connecting the deception engine to Cowrie (first run)…"
  "$PY" scripts/install_cowrie_hook.py --fix-config || die "Hook install failed."
fi

# Offline GeoIP for the "Attackers" map. Tried once; on an offline VM see
# the top of backend/geoip.py, or run:  python3 -m backend.geoip --update
if [ ! -f "$ROOT/database/geoip.db" ] && [ ! -f "$RUN/geoip-skip" ]; then
  say "Downloading GeoIP data for the attacker map (first run, about 30 MB)…"
  if ! "$PY" -m backend.geoip --update; then
    warn "No GeoIP data - the map will stay empty. Retry later with: python3 -m backend.geoip --update"
    touch "$RUN/geoip-skip"
  fi
fi

# ----------------------------------------------------------------------
# start
# ----------------------------------------------------------------------

echo "$MODE" > "$PORTFILE"

say "Starting Cowrie on port $HONEY_PORT."
if ! out=$(cowrie start 2>&1); then
  if cowrie status >/dev/null 2>&1; then
    warn "Cowrie is already running."
  else
    echo "$out" | tail -5 >&2
    die "Cowrie failed to start (see above)."
  fi
fi

if [ "$MODE" = "real" ]; then
  add_redirect
fi

say "Starting event collector  (logs/collector.log)."
nohup "$PY" -m backend.event_collector > "$RUN/collector.log" 2>&1 &
echo $! > "$RUN/collector.pid"

say "Starting dashboard         (logs/dashboard.log)."
nohup "$PY" -m dashboard.app > "$RUN/dashboard.log" 2>&1 &
echo $! > "$RUN/dashboard.pid"

sleep 1
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "    =============================================================="
if [ "$MODE" = "real" ]; then
  echo "    Honeypot SSH : port 22   (ssh root@${IP:-<kali-ip>}  from another VM, password: password123)"
  echo "                   also on 2222"
else
  echo "    Honeypot SSH : port 2222 (ssh root@${IP:-127.0.0.1} -p 2222, password: password123)"
fi
echo "    Dashboard    : http://127.0.0.1:5000"
echo "    Live events  : tail -f logs/collector.log"
echo "    Stop         : ./run.sh stop"
echo "    =============================================================="
