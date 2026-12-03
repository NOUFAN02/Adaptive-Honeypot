#!/usr/bin/env bash
# ----------------------------------------------------------------------
# Adaptive Cyber Deception - one-time setup after cloning the repository.
#
#   bash setup.sh        then   ./run.sh
#
# Run as your normal user (not root): Cowrie refuses to run as root, and
# the files it writes must belong to you. Safe to run again.
#
# Needs: Linux (Kali / Debian / Ubuntu), Python 3.11+, python3-venv, curl.
# ----------------------------------------------------------------------
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
HONEYPOT="$ROOT/Honeypot"
VENV="$HONEYPOT/cowrie-env"
COWRIE_VERSION="3.1.7"          # the deception hook is tested against this release
MITRE_VERSION="20.1"
MITRE_URL="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-$MITRE_VERSION.json"

say()  { echo "[+] $*"; }
die()  { echo "[-] $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "Cowrie runs on Linux only. Use a Kali/Debian/Ubuntu VM (or WSL2 on Windows)."
[ "$(id -u)" -ne 0 ] || die "Run setup as your normal user, not root:  bash setup.sh"

# Python 3.11+ with venv
command -v python3 >/dev/null || die "python3 not found. Install it:  sudo apt install python3 python3-venv"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "Python 3.11 or newer is needed (found $(python3 -V 2>&1))."
python3 -c 'import venv, ensurepip' 2>/dev/null \
  || die "python3-venv is missing. Install it:  sudo apt install python3-venv"
command -v curl >/dev/null || die "curl not found. Install it:  sudo apt install curl"

chmod +x "$ROOT/run.sh" "$ROOT/setup.sh" "$ROOT/scripts/start.sh" 2>/dev/null || true

# 1. Cowrie in its own virtualenv
if [ -x "$VENV/bin/cowrie" ] && "$VENV/bin/python" -c "import cowrie" 2>/dev/null; then
  say "Cowrie already installed ($VENV)."
else
  say "Creating the Cowrie virtualenv…"
  rm -rf "$VENV"
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet --upgrade pip
  say "Installing Cowrie $COWRIE_VERSION (a minute or two)…"
  "$VENV/bin/pip" install --quiet "cowrie==$COWRIE_VERSION"
fi

# 2. Cowrie's runtime folders (not in git)
mkdir -p "$HONEYPOT/var/log/cowrie" "$HONEYPOT/var/lib/cowrie/tty" "$HONEYPOT/var/lib/cowrie/downloads" \
         "$ROOT/database" "$ROOT/logs"

# 3. MITRE ATT&CK dataset (about 55 MB, not in git)
if [ -s "$ROOT/mitre/enterprise-attack.json" ]; then
  say "MITRE ATT&CK dataset already present."
else
  say "Downloading MITRE ATT&CK v$MITRE_VERSION…"
  mkdir -p "$ROOT/mitre"
  curl -fL --progress-bar -o "$ROOT/mitre/enterprise-attack.json.part" "$MITRE_URL" \
    || die "Download failed. Get it manually from $MITRE_URL into mitre/enterprise-attack.json"
  mv "$ROOT/mitre/enterprise-attack.json.part" "$ROOT/mitre/enterprise-attack.json"
fi

echo
say "Setup complete. Start everything with:"
echo "      ./run.sh            (honeypot on port 2222)"
echo "      sudo ./run.sh real  (also catch connections to the real SSH port 22)"
