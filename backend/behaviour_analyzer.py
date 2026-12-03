"""Store the behaviour + MITRE analysis of command events.

The collector calls analyze_event() as each command arrives. Running this
module directly re-analyses every stored command, which is useful after the
knowledge base changes:

    python -m backend.behaviour_analyzer
"""

from backend.classifier import classify_command
from backend.database import get_connection, initialize_database
from backend.mitre_mapper import get_techniques


def _mitre_fields(technique_ids):
    techniques = get_techniques(technique_ids)
    if not techniques:
        return None, None, None

    tactics = []
    for technique in techniques:
        for tactic in technique["tactics"]:
            if tactic["tactic_name"] not in tactics:
                tactics.append(tactic["tactic_name"])

    return (
        ", ".join(t["technique_id"] for t in techniques),
        ", ".join(t["technique_name"] for t in techniques),
        ", ".join(tactics),
    )


def analyze_event(connection, event_id, session_id, command, timestamp):
    """Classify one command event and store one row per command part.

    Returns the list of classifications so the caller can use them.
    """

    results = classify_command(command)

    for result in results:
        technique_ids, technique_names, tactics = _mitre_fields(result["mitre"])

        connection.execute(
            """
            INSERT INTO behaviour_analysis (
                command_event_id, segment_index, session_id, command, segment,
                behaviour_key, behaviour, category, confidence, explanation,
                timestamp, mitre_technique_id, mitre_technique_name, mitre_tactic
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(command_event_id, segment_index) DO UPDATE SET
                segment = excluded.segment,
                behaviour_key = excluded.behaviour_key,
                behaviour = excluded.behaviour,
                category = excluded.category,
                confidence = excluded.confidence,
                explanation = excluded.explanation,
                mitre_technique_id = excluded.mitre_technique_id,
                mitre_technique_name = excluded.mitre_technique_name,
                mitre_tactic = excluded.mitre_tactic
            """,
            (
                event_id,
                result["segment_index"],
                session_id,
                command,
                result["segment"],
                result["behaviour_key"],
                result["behaviour"],
                result["category"],
                result["confidence"],
                result["explanation"],
                timestamp,
                technique_ids,
                technique_names,
                tactics,
            ),
        )

    return results


def reanalyze_all():
    """Rebuild behaviour_analysis from every stored command event."""

    initialize_database()
    connection = get_connection()
    connection.execute("DELETE FROM behaviour_analysis")

    events = connection.execute(
        """
        SELECT id, session_id, command, timestamp
        FROM attacker_events
        WHERE event_type = 'cowrie.command.input' AND command IS NOT NULL
        ORDER BY id
        """
    ).fetchall()

    for event in events:
        analyze_event(connection, event["id"], event["session_id"], event["command"], event["timestamp"])

    connection.commit()
    connection.close()
    return len(events)


def display_results(limit=20):
    connection = get_connection()
    rows = connection.execute(
        "SELECT * FROM behaviour_analysis ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    connection.close()

    print("\n========== BEHAVIOUR ANALYSIS ==========\n")
    for row in rows:
        print("Session:   ", row["session_id"])
        print("Command:   ", row["command"])
        if row["segment"] != row["command"]:
            print("Part:      ", row["segment"])
        print("Behaviour: ", row["behaviour"], f"({row['confidence']})")
        print("MITRE:     ", row["mitre_technique_id"], "-", row["mitre_technique_name"])
        print("Tactic:    ", row["mitre_tactic"])
        print("Why:       ", row["explanation"])
        print("-" * 60)


if __name__ == "__main__":
    count = reanalyze_all()
    print(f"[+] Re-analysed {count} command events.")
    display_results()
