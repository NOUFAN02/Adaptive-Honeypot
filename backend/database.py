"""SQLite schema and connection helper.

The backend is the only writer. WAL mode lets the dashboard read while the
collector writes.
"""

import sqlite3

from backend.config import DB_PATH


SCHEMA = """
CREATE TABLE IF NOT EXISTS attacker_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    source_ip TEXT,
    event_type TEXT,
    command TEXT,
    username TEXT,
    password TEXT,
    timestamp TEXT,
    raw_event TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_session ON attacker_events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_type ON attacker_events(event_type);

-- One row per SSH/Telnet connection, kept up to date by the profiler.
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    src_ip TEXT,
    protocol TEXT,
    client_version TEXT,
    start_time TEXT,
    end_time TEXT,
    duration_seconds REAL,
    login_success INTEGER DEFAULT 0,
    username TEXT,
    password TEXT,
    failed_logins INTEGER DEFAULT 0,
    command_count INTEGER DEFAULT 0,
    downloads INTEGER DEFAULT 0,
    adaptive_enabled INTEGER,
    intent TEXT,
    stage TEXT,
    threat_score INTEGER DEFAULT 0,
    engagement_level INTEGER DEFAULT 0,
    deception_actions INTEGER DEFAULT 0,
    baits_accessed INTEGER DEFAULT 0,
    honeytokens_used INTEGER DEFAULT 0
);

-- One row per behaviour found in a command. A chained command such as
-- "uname -a; cat /etc/shadow" produces one row per part.
CREATE TABLE IF NOT EXISTS behaviour_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    command_event_id INTEGER,
    segment_index INTEGER,
    session_id TEXT,
    command TEXT,
    segment TEXT,
    behaviour_key TEXT,
    behaviour TEXT,
    category TEXT,
    confidence TEXT,
    explanation TEXT,
    timestamp TEXT,
    mitre_technique_id TEXT,
    mitre_technique_name TEXT,
    mitre_tactic TEXT,
    UNIQUE(command_event_id, segment_index)
);
CREATE INDEX IF NOT EXISTS idx_analysis_session ON behaviour_analysis(session_id);

-- Every trap the deception engine set, as reported by Cowrie.
CREATE TABLE IF NOT EXISTS deception_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    src_ip TEXT,
    timestamp TEXT,
    action TEXT,
    target TEXT,
    trigger_command TEXT,
    trigger_behaviour TEXT,
    engagement_level INTEGER,
    details TEXT
);
CREATE INDEX IF NOT EXISTS idx_actions_session ON deception_actions(session_id);

-- Unique bait values. "accessed" = the attacker opened the file holding it;
-- "used" = the attacker later typed or logged in with the value itself.
CREATE TABLE IF NOT EXISTS honeytokens (
    token_id TEXT PRIMARY KEY,
    session_id TEXT,
    src_ip TEXT,
    token_type TEXT,
    value TEXT,
    location TEXT,
    planted_at TEXT,
    accessed INTEGER DEFAULT 0,
    accessed_at TEXT,
    used INTEGER DEFAULT 0,
    used_at TEXT,
    used_session TEXT,
    used_ip TEXT,
    used_context TEXT
);

-- Where each source IP is from (offline GeoIP, see backend/geoip.py).
-- scope: 'public', or 'private' for LAN / loopback / reserved addresses.
CREATE TABLE IF NOT EXISTS ip_info (
    ip TEXT PRIMARY KEY,
    scope TEXT,
    country_code TEXT,
    asn INTEGER,
    as_org TEXT,
    geoip_version TEXT
);

CREATE TABLE IF NOT EXISTS collector_state (
    log_path TEXT PRIMARY KEY,
    file_id TEXT,
    offset INTEGER
);

CREATE TABLE IF NOT EXISTS mitre_tactics (
    tactic_id TEXT PRIMARY KEY,
    tactic_name TEXT,
    short_name TEXT,
    description TEXT,
    url TEXT
);
CREATE TABLE IF NOT EXISTS mitre_techniques (
    technique_id TEXT PRIMARY KEY,
    technique_name TEXT,
    description TEXT,
    is_subtechnique INTEGER,
    platforms TEXT,
    url TEXT
);
CREATE TABLE IF NOT EXISTS mitre_technique_tactics (
    technique_id TEXT,
    tactic_id TEXT,
    PRIMARY KEY (technique_id, tactic_id)
);
"""


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def _migrate(connection):
    """Bring a database created by the first version of the project up to date."""

    event_columns = {r[1] for r in connection.execute("PRAGMA table_info(attacker_events)")}
    if event_columns and "password" not in event_columns:
        connection.execute("ALTER TABLE attacker_events ADD COLUMN password TEXT")

    # The old behaviour_analysis allowed one row per command. Its rows are
    # derived data, so the table is rebuilt and re-filled by the analyzer.
    # Bot/human detection was removed from the project.
    session_columns = {r[1] for r in connection.execute("PRAGMA table_info(sessions)")}
    for column in ("is_bot", "bot_reason"):
        if column in session_columns:
            connection.execute(f"ALTER TABLE sessions DROP COLUMN {column}")

    analysis_columns = {r[1] for r in connection.execute("PRAGMA table_info(behaviour_analysis)")}
    if analysis_columns and "segment_index" not in analysis_columns:
        connection.execute("DROP TABLE behaviour_analysis")


def initialize_database():
    connection = get_connection()
    _migrate(connection)
    connection.executescript(SCHEMA)
    connection.commit()
    connection.close()


def reset_runtime_data():
    """Delete everything derived from the Cowrie log (MITRE data is kept)."""
    connection = get_connection()
    for table in (
        "attacker_events",
        "sessions",
        "behaviour_analysis",
        "deception_actions",
        "honeytokens",
        "collector_state",
    ):
        connection.execute(f"DELETE FROM {table}")
    connection.commit()
    connection.close()


if __name__ == "__main__":
    initialize_database()
    print("Database initialized:", DB_PATH)
