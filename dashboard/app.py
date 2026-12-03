"""Dashboard web server (standard library only - nothing to install).

    python -m dashboard.app                 then open http://127.0.0.1:5000

Read-only: it never changes the database. It listens on 127.0.0.1 by
default; do not expose it on the honeypot's public interface.
"""

import datetime
import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from backend.behaviour_knowledge import BEHAVIOUR_KNOWLEDGE, STAGE_ORDER
from backend.config import DASHBOARD_HOST, DASHBOARD_PORT, DB_PATH, DECEPTION_SETTINGS
from backend.database import get_connection, initialize_database
from backend.evaluation import compare, honeytoken_summary
from backend.geoip import ATTRIBUTION, GeoIP
from backend import replay

STATIC = Path(__file__).resolve().parent / "static"


def rows(connection, sql, params=()):
    return [dict(r) for r in connection.execute(sql, params).fetchall()]


# ----------------------------------------------------------------------
# API
# ----------------------------------------------------------------------

def api_overview(db, q):
    totals = db.execute(
        """
        SELECT COUNT(*) AS sessions,
               COUNT(DISTINCT src_ip) AS attackers,
               COALESCE(SUM(login_success), 0) AS logins,
               COALESCE(SUM(command_count), 0) AS commands,
               COALESCE(SUM(downloads), 0) AS downloads,
               MAX(start_time) AS last_seen
        FROM sessions
        """
    ).fetchone()
    actions = db.execute("SELECT COUNT(*) FROM deception_actions WHERE action != 'level_change'").fetchone()[0]

    behaviours = rows(db, """
        SELECT behaviour_key, behaviour, category, COUNT(*) AS hits, COUNT(DISTINCT session_id) AS sessions
        FROM behaviour_analysis WHERE behaviour_key != 'unclassified'
        GROUP BY behaviour_key ORDER BY hits DESC LIMIT 12
    """)
    intents = rows(db, """
        SELECT intent, COUNT(*) AS sessions FROM sessions
        WHERE intent IS NOT NULL GROUP BY intent ORDER BY sessions DESC
    """)
    return {
        "totals": dict(totals),
        "deception_actions": actions,
        "honeytokens": honeytoken_summary(db),
        "behaviours": behaviours,
        "intents": intents,
        "comparison": compare(db),
        "database": str(DB_PATH.name),
    }


def api_sessions(db, q):
    limit = min(int(q.get("limit", ["200"])[0]), 1000)
    return rows(db, """
        SELECT s.session_id, s.src_ip, s.start_time, s.duration_seconds, s.login_success, s.username, s.password,
               s.client_version, s.command_count, s.intent, s.stage, s.threat_score,
               s.engagement_level, s.adaptive_enabled, s.deception_actions, s.baits_accessed, s.honeytokens_used,
               s.failed_logins, s.downloads, i.scope AS ip_scope, i.country_code, i.asn, i.as_org
        FROM sessions s LEFT JOIN ip_info i ON i.ip = s.src_ip
        ORDER BY s.start_time DESC LIMIT ?
    """, (limit,))


def api_session(db, q):
    sid = q.get("id", [""])[0]
    session = db.execute(
        "SELECT s.*, i.scope AS ip_scope, i.country_code, i.asn, i.as_org "
        "FROM sessions s LEFT JOIN ip_info i ON i.ip = s.src_ip WHERE s.session_id = ?", (sid,)).fetchone()
    if session is None:
        return {"error": "not found"}
    recorded = bool(_ttylog_names(db, sid))

    events = rows(db, """
        SELECT id, event_type, command, username, password, timestamp, raw_event
        FROM attacker_events WHERE session_id = ? ORDER BY id
    """, (sid,))
    analysis = rows(db, """
        SELECT command_event_id, segment_index, segment, behaviour_key, behaviour, category, confidence,
               explanation, mitre_technique_id, mitre_technique_name, mitre_tactic
        FROM behaviour_analysis WHERE session_id = ? ORDER BY command_event_id, segment_index
    """, (sid,))
    by_event = {}
    for a in analysis:
        by_event.setdefault(a["command_event_id"], []).append(a)

    timeline = []
    for e in events:
        raw = json.loads(e["raw_event"])
        item = {"time": e["timestamp"], "type": e["event_type"]}
        if e["event_type"] == "cowrie.command.input":
            item.update(command=e["command"], analysis=by_event.get(e["id"], []))
        elif e["event_type"].startswith("cowrie.login"):
            item.update(username=e["username"], password=e["password"])
        elif e["event_type"] == "cowrie.deception.action":
            item.update(action=raw.get("action"), target=raw.get("target"), level=raw.get("engagement_level"),
                        details=raw.get("details"))
        elif e["event_type"] == "cowrie.session.file_download":
            item.update(url=raw.get("url"), shasum=raw.get("shasum"))
        elif e["event_type"] in ("cowrie.deception.honeytoken", "cowrie.log.closed"):
            continue
        elif e["event_type"] == "cowrie.client.version":
            item.update(version=raw.get("version"))
        elif e["event_type"] == "cowrie.direct-tcpip.request":
            item.update(target=f"{raw.get('dst_ip')}:{raw.get('dst_port')}")
        timeline.append(item)

    tokens = rows(db, """
        SELECT token_id, session_id, src_ip, token_type, value, location, accessed, used, used_session,
               used_ip, used_context, used_at
        FROM honeytokens WHERE session_id = ? OR used_session = ?
    """, (sid, sid))
    other = rows(db, """
        SELECT session_id, start_time, intent, threat_score FROM sessions
        WHERE src_ip = ? AND session_id != ? ORDER BY start_time
    """, (session["src_ip"], sid))

    return {"session": dict(session), "timeline": timeline, "honeytokens": tokens, "same_ip_sessions": other,
            "recorded": recorded}


def _ttylog_names(db, sid):
    names = []
    for r in db.execute("SELECT raw_event FROM attacker_events WHERE session_id = ? AND event_type = 'cowrie.log.closed' "
                        "ORDER BY id", (sid,)):
        name = json.loads(r["raw_event"]).get("ttylog")
        if name:
            names.append(name)
    return names


def _epoch(timestamp):
    try:
        return datetime.datetime.fromisoformat(str(timestamp).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def api_replay(db, q):
    """What the attacker's terminal showed, with timing, for the replay player.

    Uses Cowrie's terminal recording. Sessions without one (recording disabled,
    file deleted, or imported before this feature) fall back to the commands
    alone at their real timing - the output is then not available.
    """
    sid = q.get("id", [""])[0]
    names = _ttylog_names(db, sid)
    frames, missing = replay.load(names)
    if frames:
        return {"source": "recording", "frames": frames, "missing": missing}

    frames, last = [], None
    for c in db.execute("SELECT command, timestamp FROM attacker_events WHERE session_id = ? "
                        "AND event_type = 'cowrie.command.input' ORDER BY id", (sid,)):
        t = _epoch(c["timestamp"])
        delay = 0.0 if last is None or t is None else max(0.0, t - last)
        last = t if t is not None else last
        frames.append([round(delay, 3), "$ "])
        frames.append([0.4 if delay else 0.0, c["command"] + "\r\n"])
    return {"source": "commands" if frames else "none", "frames": frames, "missing": missing,
            "recorded": bool(names)}


def api_geo(db, q):
    """Where attackers connect from: per country and per network (ASN)."""
    countries = rows(db, """
        SELECT i.country_code, COUNT(*) AS sessions, COUNT(DISTINCT s.src_ip) AS attackers,
               COALESCE(SUM(s.login_success), 0) AS logins, COALESCE(SUM(s.command_count), 0) AS commands,
               MAX(s.threat_score) AS max_threat, ROUND(AVG(s.threat_score)) AS avg_threat
        FROM sessions s JOIN ip_info i ON i.ip = s.src_ip
        WHERE i.scope = 'public' AND i.country_code IS NOT NULL
        GROUP BY i.country_code ORDER BY sessions DESC
    """)
    networks = rows(db, """
        SELECT i.asn, MAX(i.as_org) AS as_org, COUNT(*) AS sessions, COUNT(DISTINCT s.src_ip) AS attackers,
               GROUP_CONCAT(DISTINCT i.country_code) AS countries
        FROM sessions s JOIN ip_info i ON i.ip = s.src_ip
        WHERE i.scope = 'public' AND i.asn IS NOT NULL
        GROUP BY i.asn ORDER BY sessions DESC LIMIT 15
    """)
    unplaced = dict(db.execute("""
        SELECT COALESCE(SUM(i.scope = 'private'), 0) AS private,
               COALESCE(SUM(i.ip IS NULL OR (i.scope = 'public' AND i.country_code IS NULL)), 0) AS unknown
        FROM sessions s LEFT JOIN ip_info i ON i.ip = s.src_ip
    """).fetchone())
    geo = GeoIP()
    return {"countries": countries, "networks": networks, "unplaced": unplaced,
            "geoip_loaded": geo.loaded, "geoip_version": geo.version, "attribution": ATTRIBUTION}


def api_attack(db, q):
    """ATT&CK coverage: every technique the knowledge base can detect, with hits."""
    hits = {}
    for r in db.execute("""
        SELECT behaviour_key, COUNT(*) AS hits, COUNT(DISTINCT session_id) AS sessions
        FROM behaviour_analysis GROUP BY behaviour_key
    """):
        hits[r["behaviour_key"]] = (r["hits"], r["sessions"])

    names = {r["technique_id"]: r["technique_name"] for r in db.execute(
        "SELECT technique_id, technique_name FROM mitre_techniques")}

    columns = {stage: [] for stage in STAGE_ORDER}
    for key, data in BEHAVIOUR_KNOWLEDGE.items():
        if not data["mitre"]:
            continue
        h, s = hits.get(key, (0, 0))
        for technique in data["mitre"]:
            columns.setdefault(data["category"], []).append({
                "technique_id": technique,
                "technique_name": names.get(technique, data["name"]),
                "behaviour": data["name"],
                "hits": h,
                "sessions": s,
            })
    return [{"tactic": t, "techniques": sorted(v, key=lambda x: -x["hits"])} for t, v in columns.items() if v]


def api_honeytokens(db, q):
    return rows(db, """
        SELECT token_id, session_id, src_ip, token_type, value, location, planted_at,
               accessed, accessed_at, used, used_at, used_session, used_ip, used_context
        FROM honeytokens ORDER BY used DESC, accessed DESC, planted_at DESC LIMIT 500
    """)


def api_actions(db, q):
    return rows(db, """
        SELECT session_id, src_ip, timestamp, action, target, trigger_command, trigger_behaviour, engagement_level
        FROM deception_actions ORDER BY id DESC LIMIT 200
    """)


def api_meta(db, q):
    last = db.execute("SELECT MAX(start_time) FROM sessions").fetchone()[0]
    mitre = db.execute("SELECT COUNT(*) FROM mitre_techniques").fetchone()[0]
    hour_ago = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")
    counts = db.execute("""
        SELECT (SELECT COUNT(*) FROM sessions) AS sessions,
               (SELECT COUNT(*) FROM sessions WHERE end_time IS NULL AND start_time >= ?) AS active,
               (SELECT COUNT(*) FROM honeytokens WHERE used = 1) AS tokens_used,
               (SELECT COUNT(*) FROM deception_actions WHERE action != 'level_change') AS actions
    """, (hour_ago,)).fetchone()
    try:
        mode = json.loads(DECEPTION_SETTINGS.read_text(encoding="utf-8")).get("mode", "adaptive")
    except (OSError, ValueError):
        mode = "adaptive"
    geo = GeoIP()
    return {"database": DB_PATH.name, "last_seen": last, "mitre_loaded": mitre > 0, "mitre_techniques": mitre,
            "mode": mode, "geoip": geo.version, **dict(counts)}


ROUTES = {
    "/api/meta": api_meta,
    "/api/overview": api_overview,
    "/api/sessions": api_sessions,
    "/api/session": api_session,
    "/api/attack": api_attack,
    "/api/honeytokens": api_honeytokens,
    "/api/actions": api_actions,
    "/api/replay": api_replay,
    "/api/geo": api_geo,
}


class Handler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        # Attacker-supplied text is displayed: forbid any script not ours.
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ROUTES:
            db = get_connection()
            try:
                data = ROUTES[url.path](db, parse_qs(url.query))
                self._send(200, json.dumps(data, default=str).encode(), "application/json")
            except Exception as error:
                self._send(500, json.dumps({"error": str(error)}).encode(), "application/json")
            finally:
                db.close()
            return

        name = "index.html" if url.path in ("/", "") else url.path.lstrip("/")
        path = (STATIC / name).resolve()
        if STATIC not in path.parents or not path.is_file():
            self._send(404, b"Not found", "text/plain")
            return
        ctype = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self._send(200, path.read_bytes(), ctype)


def main():
    initialize_database()
    server = ThreadingHTTPServer((DASHBOARD_HOST, DASHBOARD_PORT), Handler)
    print(f"[+] Dashboard on http://{DASHBOARD_HOST}:{DASHBOARD_PORT}  (database: {DB_PATH})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Dashboard stopped.")


if __name__ == "__main__":
    main()
