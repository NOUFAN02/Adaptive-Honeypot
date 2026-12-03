"""Follow Cowrie's JSON log and turn it into analysed, profiled sessions.

    python -m backend.event_collector              follow the log (normal use)
    python -m backend.event_collector --once       import what is there, then exit
    python -m backend.event_collector --rebuild    wipe derived data and re-import
                                                   every log file (incl. rotated)

The read position is saved in the database, so a restart neither loses nor
duplicates events, and daily log rotation is followed.
"""

import argparse
import datetime
import fnmatch
import json
import os
import re
import time

from backend.behaviour_analyzer import analyze_event
from backend.command_parser import command_args, command_name, parse_command
from backend.config import COLLECTOR_POLL_SECONDS, COWRIE_LOG
from backend.database import get_connection, initialize_database, reset_runtime_data
from backend.geoip import GeoIP
from backend.profiling import SessionProfile

STORED_EVENTS = {
    "cowrie.session.connect",
    "cowrie.client.version",
    "cowrie.login.success",
    "cowrie.login.failed",
    "cowrie.command.input",
    "cowrie.command.failed",
    "cowrie.session.file_download",
    "cowrie.session.file_upload",
    "cowrie.direct-tcpip.request",
    "cowrie.session.closed",
    "cowrie.log.closed",          # names the terminal recording (session replay)
    "cowrie.deception.session",
    "cowrie.deception.action",
    "cowrie.deception.honeytoken",
}

READING_COMMANDS = {"cat", "less", "more", "head", "tail", "strings", "xxd", "od", "nl", "tac",
                    "vi", "vim", "nano", "grep", "egrep", "awk", "sed", "cut", "base64", "cp", "scp", "source"}
LISTING_COMMANDS = {"ls", "dir", "find", "tree", "stat", "file", "du"}

COLOURS = {"reset": "\033[0m", "red": "\033[91m", "yellow": "\033[93m", "green": "\033[92m", "cyan": "\033[96m"}
if os.name == "nt" and not os.environ.get("WT_SESSION"):
    COLOURS = {k: "" for k in COLOURS}


def _c(colour, text):
    return f"{COLOURS[colour]}{text}{COLOURS['reset']}"


def _epoch(timestamp):
    try:
        return datetime.datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError):
        return time.time()


class Collector:

    def __init__(self, connection, verbose=True):
        self.db = connection
        self.verbose = verbose
        self.profiles = {}
        self.session_home = {}
        self._load_tokens()
        self.geo = GeoIP()
        self.locate_all()

    def say(self, text):
        if self.verbose:
            print(text, flush=True)

    # ------------------------------------------------------------------
    # Profiles
    # ------------------------------------------------------------------

    def profile(self, session_id, src_ip):
        """In-memory profile, rebuilt from stored events after a restart."""

        profile = self.profiles.get(session_id)
        if profile is not None:
            return profile

        profile = SessionProfile(session_id, src_ip)
        row = self.db.execute("SELECT src_ip, start_time FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        start = row["start_time"] if row else None
        if src_ip:
            earlier = self.db.execute(
                "SELECT COUNT(*), MAX(engagement_level) FROM sessions WHERE src_ip = ? AND session_id != ? "
                "AND (? IS NULL OR start_time < ?)",
                (src_ip, session_id, start, start),
            ).fetchone()
            profile.previous_sessions = earlier[0] or 0
            profile.previous_max_level = earlier[1] or 0

        self.profiles[session_id] = profile

        # Replay anything already stored for this session.
        for event in self.db.execute(
            "SELECT raw_event FROM attacker_events WHERE session_id = ? ORDER BY id", (session_id,)
        ):
            self._feed_profile(profile, json.loads(event["raw_event"]))
        return profile

    def _feed_profile(self, profile, event, classifications=None):
        kind = event.get("eventid")
        if kind == "cowrie.client.version":
            profile.client_version = event.get("version")
        elif kind == "cowrie.login.success":
            profile.login_success = True
        elif kind == "cowrie.login.failed":
            profile.failed_logins += 1
        elif kind == "cowrie.command.input":
            from backend.classifier import classify_command
            profile.add_command(_epoch(event.get("timestamp")), event.get("input", ""),
                                classifications or classify_command(event.get("input", "")))
        elif kind == "cowrie.session.file_download":
            profile.downloads += 1
        elif kind == "cowrie.direct-tcpip.request":
            profile.direct_tcpip += 1

    def update_session(self, session_id):
        profile = self.profiles.get(session_id)
        if profile is None:
            return
        s = profile.summary()
        counts = self.db.execute(
            """
            SELECT
              (SELECT COUNT(*) FROM deception_actions WHERE session_id = :s AND action != 'level_change') AS actions,
              (SELECT COUNT(*) FROM honeytokens WHERE session_id = :s AND accessed = 1) AS accessed,
              (SELECT COUNT(*) FROM honeytokens WHERE used_session = :s) AS used
            """,
            {"s": session_id},
        ).fetchone()
        self.db.execute(
            """
            UPDATE sessions SET
                client_version = ?, login_success = ?, failed_logins = ?, command_count = ?,
                downloads = ?, intent = ?, stage = ?,
                threat_score = ?, engagement_level = MAX(engagement_level, ?),
                deception_actions = ?, baits_accessed = ?, honeytokens_used = ?
            WHERE session_id = ?
            """,
            (
                profile.client_version, int(profile.login_success), profile.failed_logins,
                len(profile.command_lines), profile.downloads,
                s["intent"], s["stage"], s["threat_score"], s["engagement_level"],
                counts["actions"], counts["accessed"], counts["used"], session_id,
            ),
        )

    # ------------------------------------------------------------------
    # Where attackers come from (offline GeoIP)
    # ------------------------------------------------------------------

    def locate(self, ip):
        if not ip:
            return
        info = self.geo.lookup(ip)
        if info["scope"] == "public" and not self.geo.loaded:
            return      # filled in by locate_all() once GeoIP data is installed
        self.db.execute(
            "INSERT OR REPLACE INTO ip_info (ip, scope, country_code, asn, as_org, geoip_version) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (ip, info["scope"], info["country_code"], info["asn"], info["as_org"], self.geo.version),
        )

    def locate_all(self):
        """Look up every source IP not yet located (or located with older GeoIP data)."""
        pending = [r[0] for r in self.db.execute(
            """
            SELECT DISTINCT s.src_ip FROM sessions s LEFT JOIN ip_info i ON i.ip = s.src_ip
            WHERE s.src_ip IS NOT NULL
              AND (i.ip IS NULL OR (i.scope = 'public' AND i.geoip_version IS NOT ?))
            """, (self.geo.version,))]
        for ip in pending:
            self.locate(ip)
        self.db.commit()
        if not self.geo.loaded:
            self.say("[!] No GeoIP data - attacker countries will not be shown. "
                     "Run: python3 -m backend.geoip --update")
        elif pending:
            self.say(f"[+] Located {len(pending)} source IP(s) ({self.geo.version}).")

    # ------------------------------------------------------------------
    # Honeytokens
    # ------------------------------------------------------------------

    def _load_tokens(self):
        self.tokens = [dict(r) for r in self.db.execute("SELECT * FROM honeytokens")]

    def check_honeytokens(self, session_id, src_ip, timestamp, command=None, username=None, password=None):
        """Mark bait as accessed (file opened) or used (value typed / logged in with)."""

        if not self.tokens:
            return

        if command is not None:
            segments = parse_command(command)
            for token in self.tokens:
                locations = [l.strip() for l in (token["location"] or "").split(",") if l.strip()]
                for segment in segments:
                    name = command_name(segment)
                    args = command_args(segment)
                    opened = [l for l in locations if any(_same_path(a, l) for a in args)]
                    opens_location = bool(opened)
                    location = opened[0] if opened else None

                    if opens_location and name in READING_COMMANDS and token["session_id"] == session_id:
                        if not token["accessed"]:
                            token["accessed"] = 1
                            self.db.execute(
                                "UPDATE honeytokens SET accessed = 1, accessed_at = ? WHERE token_id = ?",
                                (timestamp, token["token_id"]),
                            )
                            self.say(_c("yellow", f"    [BAIT OPENED] {location} ({token['token_type']})"))
                        break

                    if token["value"] and token["value"] in segment and name not in READING_COMMANDS | LISTING_COMMANDS:
                        self._token_used(token, session_id, src_ip, timestamp, f"Command: {command}")
                        break

        for value, how in ((username, "SSH login username"), (password, "SSH login password")):
            if not value:
                continue
            for token in self.tokens:
                if token["value"] == value:
                    self._token_used(token, session_id, src_ip, timestamp, how)

    def _token_used(self, token, session_id, src_ip, timestamp, context):
        if token["used"] and token["used_session"] == session_id:
            return
        token.update(used=1, used_session=session_id, used_ip=src_ip)
        self.db.execute(
            "UPDATE honeytokens SET used = 1, used_at = ?, used_session = ?, used_ip = ?, used_context = ? "
            "WHERE token_id = ?",
            (timestamp, session_id, src_ip, context, token["token_id"]),
        )
        origin = "same session" if token["session_id"] == session_id else f"stolen in session {token['session_id']} from {token['src_ip']}"
        self.say(_c("red", f"    [HONEYTOKEN USED] {token['token_type']} ({origin}) - {context}"))
        profile = self.profiles.get(session_id)
        if profile:
            profile.tokens_used += 1

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def process(self, event):
        kind = event.get("eventid", "")
        if kind not in STORED_EVENTS:
            return

        session_id = event.get("session")
        src_ip = event.get("src_ip")
        timestamp = event.get("timestamp")

        if kind == "cowrie.session.connect" or not self.db.execute(
            "SELECT 1 FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone():
            inserted = self.db.execute(
                "INSERT OR IGNORE INTO sessions (session_id, src_ip, protocol, start_time) VALUES (?, ?, ?, ?)",
                (session_id, src_ip, event.get("protocol"), timestamp),
            ).rowcount
            if inserted and not self.db.execute("SELECT 1 FROM ip_info WHERE ip = ?", (src_ip,)).fetchone():
                self.locate(src_ip)

        # Load (or rebuild) the profile before storing this event, so the
        # rebuild does not count it twice.
        profile = self.profile(session_id, src_ip)

        cursor = self.db.execute(
            """
            INSERT INTO attacker_events (session_id, source_ip, event_type, command, username, password, timestamp, raw_event)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (session_id, src_ip, kind, event.get("input"), event.get("username"),
             event.get("password"), timestamp, json.dumps(event)),
        )
        event_id = cursor.lastrowid
        classifications = None

        if kind == "cowrie.session.connect":
            self.say(_c("cyan", f"\n[CONNECT] {src_ip} session {session_id}"))

        elif kind in ("cowrie.login.success", "cowrie.login.failed"):
            ok = kind.endswith("success")
            self.say(f"[LOGIN {'OK' if ok else 'FAIL'}] {event.get('username')} / {event.get('password')}")
            if ok:
                self.db.execute("UPDATE sessions SET username = ?, password = ? WHERE session_id = ?",
                                (event.get("username"), event.get("password"), session_id))
            self.check_honeytokens(session_id, src_ip, timestamp,
                                   username=event.get("username"), password=event.get("password"))

        elif kind == "cowrie.command.input":
            command = event.get("input", "")
            classifications = analyze_event(self.db, event_id, session_id, command, timestamp)
            labels = ", ".join(c["behaviour"] for c in classifications if c["behaviour_key"] != "unclassified")
            self.say(f"[CMD] {command}" + (_c("green", f"  -> {labels}") if labels else ""))
            self.check_honeytokens(session_id, src_ip, timestamp, command=command)

        elif kind == "cowrie.session.file_download":
            self.say(_c("red", f"[DOWNLOAD] {event.get('url')} sha256={event.get('shasum')}"))

        elif kind == "cowrie.deception.session":
            self.db.execute("UPDATE sessions SET adaptive_enabled = ? WHERE session_id = ?",
                            (int(bool(event.get("adaptive_enabled"))), session_id))

        elif kind == "cowrie.deception.action":
            self.db.execute(
                """
                INSERT INTO deception_actions (session_id, src_ip, timestamp, action, target,
                    trigger_command, trigger_behaviour, engagement_level, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (session_id, src_ip, timestamp, event.get("action"), event.get("target"),
                 event.get("trigger_command"), event.get("trigger_behaviour"),
                 event.get("engagement_level"), event.get("details")),
            )
            if event.get("action") == "level_change":
                self.db.execute("UPDATE sessions SET engagement_level = MAX(engagement_level, ?) WHERE session_id = ?",
                                (event.get("engagement_level") or 0, session_id))
            self.say(_c("yellow", f"    [DECEPTION] {event.get('action')} {event.get('target')}"))

        elif kind == "cowrie.deception.honeytoken":
            self.db.execute(
                """
                INSERT INTO honeytokens (token_id, session_id, src_ip, token_type, value, location, planted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(token_id) DO UPDATE SET location = excluded.location
                """,
                (event.get("token_id"), session_id, src_ip, event.get("token_type"),
                 event.get("value"), event.get("location"), timestamp),
            )
            self._load_tokens()

        elif kind == "cowrie.session.closed":
            start = self.db.execute("SELECT start_time FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            duration = event.get("duration")
            if duration is None and start and start["start_time"]:
                duration = _epoch(timestamp) - _epoch(start["start_time"])
            self.db.execute("UPDATE sessions SET end_time = ?, duration_seconds = ? WHERE session_id = ?",
                            (timestamp, duration, session_id))
            self.say(_c("cyan", f"[CLOSED] session {session_id} after {float(duration or 0):.0f}s"))

        self._feed_profile(profile, event, classifications)
        self.update_session(session_id)
        self.db.commit()


def _same_path(arg, location):
    arg = arg.strip("'\"")
    if arg.startswith("~/"):
        arg = "/root" + arg[1:]
    if any(ch in arg for ch in "*?["):
        pattern = arg if arg.startswith("/") else "*/" + arg
        return fnmatch.fnmatch(location, pattern)
    return arg == location or (not arg.startswith("/") and location.endswith("/" + arg))


# ----------------------------------------------------------------------
# Reading the log
# ----------------------------------------------------------------------

def _file_id(path):
    st = os.stat(path)
    return f"{st.st_dev}:{st.st_ino}"


def _rotated_logs():
    """Rotated files (cowrie.json.2026-11-18 ...) oldest first, then the live one."""
    rotated = sorted(p for p in COWRIE_LOG.parent.glob(COWRIE_LOG.name + ".*") if re.search(r"\.\d{4}-\d{2}-\d{2}(_\d+)?$", p.name))
    return rotated + ([COWRIE_LOG] if COWRIE_LOG.exists() else [])


def _read_lines(collector, handle):
    count = 0
    while True:
        position = handle.tell()
        line = handle.readline()
        if not line:
            break
        if not line.endswith("\n"):
            # Partial line still being written: re-read it next time.
            handle.seek(position)
            break
        try:
            collector.process(json.loads(line))
            count += 1
        except json.JSONDecodeError:
            collector.say("[-] Skipped a malformed log line")
    return count


def import_all(collector):
    total = 0
    for path in _rotated_logs():
        with open(path, "r", encoding="utf-8") as handle:
            total += _read_lines(collector, handle)
            if path == COWRIE_LOG:
                _save_offset(collector.db, handle.tell())
    return total


def _save_offset(db, offset):
    db.execute(
        "INSERT INTO collector_state (log_path, file_id, offset) VALUES (?, ?, ?) "
        "ON CONFLICT(log_path) DO UPDATE SET file_id = excluded.file_id, offset = excluded.offset",
        (str(COWRIE_LOG), _file_id(COWRIE_LOG), offset),
    )
    db.commit()


def follow(collector, once=False):
    db = collector.db
    state = db.execute("SELECT file_id, offset FROM collector_state WHERE log_path = ?", (str(COWRIE_LOG),)).fetchone()
    offset = state["offset"] if state else 0

    while not COWRIE_LOG.exists():
        if once:
            print("[-] Cowrie log not found:", COWRIE_LOG)
            return
        time.sleep(2)

    if state and state["file_id"] != _file_id(COWRIE_LOG):
        offset = 0  # rotated while we were stopped

    handle = open(COWRIE_LOG, "r", encoding="utf-8")
    if offset > os.path.getsize(COWRIE_LOG):
        offset = 0  # truncated
    handle.seek(offset)

    try:
        while True:
            processed = _read_lines(collector, handle)
            if processed:
                _save_offset(db, handle.tell())
            if once:
                return
            time.sleep(COLLECTOR_POLL_SECONDS)

            # Rotation: the live file is now a different file, or shrank.
            try:
                if _file_id(COWRIE_LOG) != _file_id_of_handle(handle) or os.path.getsize(COWRIE_LOG) < handle.tell():
                    _read_lines(collector, handle)  # finish the old file
                    handle.close()
                    handle = open(COWRIE_LOG, "r", encoding="utf-8")
                    collector.say("[+] Log rotated, following the new file")
            except FileNotFoundError:
                time.sleep(1)
    finally:
        handle.close()


def _file_id_of_handle(handle):
    st = os.fstat(handle.fileno())
    return f"{st.st_dev}:{st.st_ino}"


def main():
    parser = argparse.ArgumentParser(description="Adaptive Cyber Deception - event collector")
    parser.add_argument("--once", action="store_true", help="process new events and exit")
    parser.add_argument("--rebuild", action="store_true", help="re-import all logs from scratch")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    initialize_database()
    connection = get_connection()
    collector = Collector(connection, verbose=not args.quiet)

    print("[+] Adaptive Cyber Deception - Event Collector")
    print("[+] Log:", COWRIE_LOG)

    if args.rebuild:
        reset_runtime_data()
        collector.profiles.clear()
        collector._load_tokens()
        count = import_all(collector)
        print(f"[+] Rebuilt from {count} log events")
        if args.once:
            return

    follow(collector, once=args.once)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[+] Collector stopped.")
