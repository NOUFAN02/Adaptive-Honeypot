"""Evaluation: does adaptive deception keep attackers engaged and reveal more?

Compares sessions run with adaptive deception against static (plain Cowrie)
sessions. Only sessions that logged in and ran commands count.

    python -m backend.evaluation

Run the honeypot in "ab" mode (deception/settings.json) so both groups face
the same attackers over the same period; otherwise the comparison is biased.
"""

from backend.database import get_connection, initialize_database

METRICS = [
    ("sessions", "Sessions"),
    ("avg_commands", "Commands per session"),
    ("avg_duration", "Session length (s)"),
    ("avg_ttps", "Distinct techniques revealed"),
    ("bait_rate", "Sessions that opened bait (%)"),
]


def compare(connection=None):
    own = connection is None
    connection = connection or get_connection()

    rows = connection.execute(
        """
        SELECT s.session_id, s.adaptive_enabled, s.command_count,
               s.duration_seconds, s.baits_accessed,
               (SELECT COUNT(DISTINCT behaviour_key) FROM behaviour_analysis b
                WHERE b.session_id = s.session_id AND b.behaviour_key != 'unclassified') AS ttps
        FROM sessions s
        WHERE s.login_success = 1 AND s.command_count > 0 AND s.adaptive_enabled IS NOT NULL
        """
    ).fetchall()

    if own:
        connection.close()

    result = {}
    for mode, flag in (("adaptive", 1), ("static", 0)):
        group = [r for r in rows if r["adaptive_enabled"] == flag]
        n = len(group)
        result[mode] = {
            "sessions": n,
            "avg_commands": round(sum(r["command_count"] for r in group) / n, 1) if n else 0,
            "avg_duration": round(sum(r["duration_seconds"] or 0 for r in group) / n, 1) if n else 0,
            "avg_ttps": round(sum(r["ttps"] for r in group) / n, 1) if n else 0,
            "bait_rate": round(100 * sum(1 for r in group if r["baits_accessed"]) / n) if n else 0,
        }
    return result


def honeytoken_summary(connection=None):
    own = connection is None
    connection = connection or get_connection()
    row = connection.execute(
        """
        SELECT COUNT(*) AS issued,
               COALESCE(SUM(accessed), 0) AS accessed,
               COALESCE(SUM(used), 0) AS used,
               COALESCE(SUM(CASE WHEN used = 1 AND used_session != session_id THEN 1 ELSE 0 END), 0) AS used_elsewhere
        FROM honeytokens
        """
    ).fetchone()
    if own:
        connection.close()
    return dict(row)


def print_report():
    initialize_database()
    data = compare()

    print("\n=== ADAPTIVE vs STATIC (sessions that logged in and ran commands) ===")
    print(f"{'Metric':<34}{'Adaptive':>10}{'Static':>10}")
    for key, label in METRICS:
        print(f"{label:<34}{data['adaptive'][key]:>10}{data['static'][key]:>10}")

    tokens = honeytoken_summary()
    print("\n=== HONEYTOKENS ===")
    print(f"Issued: {tokens['issued']}   opened: {tokens['accessed']}   used: {tokens['used']}"
          f"   used from another session: {tokens['used_elsewhere']}")

    try:
        from tests.test_classifier import evaluate
        accuracy, total, correct, _ = evaluate(verbose=False)
        print(f"\n=== CLASSIFIER ===\nLabelled segments: {total}   correct: {correct}   accuracy: {accuracy:.1%}")
    except ImportError:
        pass

    if min(data["adaptive"]["sessions"], data["static"]["sessions"]) < 10:
        print("\nNote: fewer than 10 sessions in a group - treat differences as indicative only.")


if __name__ == "__main__":
    print_report()
