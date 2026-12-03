"""Central configuration: every path and tunable lives here.

Paths are derived from this file's location, so the project works the same
on the Kali VM (/home/kali/Desktop/AdaptiveCyberDeception) and on a copy
anywhere else. Override any path with an environment variable if needed.
"""

import os
from pathlib import Path

BASE_DIR = Path(os.environ.get("ACD_HOME", Path(__file__).resolve().parent.parent))

DB_PATH = Path(os.environ.get("ACD_DB", BASE_DIR / "database" / "deception.db"))

HONEYPOT_DIR = BASE_DIR / "Honeypot"
COWRIE_LOG = Path(
    os.environ.get("ACD_COWRIE_LOG", HONEYPOT_DIR / "var" / "log" / "cowrie" / "cowrie.json")
)

MITRE_FILE = BASE_DIR / "mitre" / "enterprise-attack.json"

# Cowrie's terminal recordings (one file per session, used for replay).
TTY_DIR = Path(os.environ.get("ACD_TTY_DIR", HONEYPOT_DIR / "var" / "lib" / "cowrie" / "tty"))

# Offline GeoIP data (built by: python3 -m backend.geoip --update).
GEOIP_DB = Path(os.environ.get("ACD_GEOIP_DB", BASE_DIR / "database" / "geoip.db"))

# Settings read by the in-Cowrie deception engine at the start of each session.
DECEPTION_SETTINGS = BASE_DIR / "deception" / "settings.json"

# Event collector
COLLECTOR_POLL_SECONDS = 0.5

# Bot-detection thresholds live in backend/profiling.py (shared with Cowrie).

# Dashboard
DASHBOARD_HOST = os.environ.get("ACD_DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT = int(os.environ.get("ACD_DASHBOARD_PORT", "5000"))
