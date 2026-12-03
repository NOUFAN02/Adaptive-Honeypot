"""Look up ATT&CK techniques (and their tactics) in the local MITRE tables."""

from functools import lru_cache

from backend.database import get_connection


@lru_cache(maxsize=512)
def get_technique(technique_id):
    """Return {technique_id, technique_name, url, tactics: [...]} or None."""

    connection = get_connection()
    try:
        row = connection.execute(
            "SELECT technique_id, technique_name, url FROM mitre_techniques WHERE technique_id = ?",
            (technique_id,),
        ).fetchone()
        if row is None:
            return None

        tactics = connection.execute(
            """
            SELECT t.tactic_id, t.tactic_name, t.short_name
            FROM mitre_technique_tactics AS r
            JOIN mitre_tactics AS t ON r.tactic_id = t.tactic_id
            WHERE r.technique_id = ?
            """,
            (technique_id,),
        ).fetchall()

        return {
            "technique_id": row["technique_id"],
            "technique_name": row["technique_name"],
            "url": row["url"],
            "tactics": [dict(t) for t in tactics],
        }
    finally:
        connection.close()


def get_techniques(technique_ids):
    return [t for t in (get_technique(i) for i in technique_ids) if t]


def check_knowledge_base():
    """List technique IDs in the knowledge base that the dataset lacks."""

    from backend.behaviour_knowledge import BEHAVIOUR_KNOWLEDGE

    missing = []
    for key, data in BEHAVIOUR_KNOWLEDGE.items():
        for technique_id in data["mitre"]:
            if get_technique(technique_id) is None:
                missing.append((key, technique_id))
    return missing


if __name__ == "__main__":
    problems = check_knowledge_base()
    if problems:
        for key, technique_id in problems:
            print(f"[-] {key}: {technique_id} not found in the MITRE dataset")
    else:
        print("[+] Every technique in the knowledge base exists in the MITRE dataset.")
