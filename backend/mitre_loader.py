import json
import sqlite3



# --------------------------------------------------
# PATH CONFIGURATION
# --------------------------------------------------

from backend.config import DB_PATH, MITRE_FILE


# --------------------------------------------------
# HELPER: GET OFFICIAL MITRE ID
# --------------------------------------------------

def get_mitre_id(obj):

    references = obj.get("external_references", [])

    for reference in references:

        if reference.get("source_name") == "mitre-attack":

            return reference.get("external_id")

    return None


# --------------------------------------------------
# 1. INITIALIZE MITRE TABLES
# --------------------------------------------------

def initialize_tables():

    connection = sqlite3.connect(DB_PATH)

    connection.executescript("""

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

    """)

    connection.commit()
    connection.close()


# --------------------------------------------------
# 2. LOAD MITRE DATASET
# --------------------------------------------------

def load_dataset():

    print("\n[+] Loading MITRE ATT&CK dataset...")

    if not MITRE_FILE.exists():

        print("[-] MITRE dataset not found.")
        return

    with open(MITRE_FILE, "r", encoding="utf-8") as file:

        dataset = json.load(file)

    objects = dataset.get("objects", [])

    print("[+] Total STIX objects:", len(objects))


    # Separate tactics and techniques

    tactics = {}
    techniques = []

    for obj in objects:

        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        obj_type = obj.get("type")

        if obj_type == "x-mitre-tactic":

            tactic_id = get_mitre_id(obj)

            if tactic_id:

                tactics[obj.get("x_mitre_shortname")] = {

                    "id": tactic_id,

                    "name": obj.get("name"),

                    "short_name": obj.get("x_mitre_shortname"),

                    "description": obj.get("description", ""),

                    "url": next(
                        (
                            ref.get("url")
                            for ref in obj.get("external_references", [])
                            if ref.get("source_name") == "mitre-attack"
                        ),
                        None
                    )
                }


        elif obj_type == "attack-pattern":

            technique_id = get_mitre_id(obj)

            if technique_id:

                techniques.append(obj)


    connection = sqlite3.connect(DB_PATH)

    cursor = connection.cursor()


    # Clear previously imported MITRE data

    cursor.execute("DELETE FROM mitre_technique_tactics")
    cursor.execute("DELETE FROM mitre_techniques")
    cursor.execute("DELETE FROM mitre_tactics")


    # --------------------------------------------------
    # 3. INSERT TACTICS
    # --------------------------------------------------

    for tactic in tactics.values():

        cursor.execute("""

            INSERT INTO mitre_tactics (

                tactic_id,
                tactic_name,
                short_name,
                description,
                url

            )

            VALUES (?, ?, ?, ?, ?)

        """, (

            tactic["id"],
            tactic["name"],
            tactic["short_name"],
            tactic["description"],
            tactic["url"]

        ))


    # --------------------------------------------------
    # 4. INSERT TECHNIQUES
    # --------------------------------------------------

    technique_count = 0
    relationship_count = 0

    for technique in techniques:

        technique_id = get_mitre_id(technique)

        technique_name = technique.get("name")

        description = technique.get("description", "")

        is_subtechnique = int(
            technique.get("x_mitre_is_subtechnique", False)
        )

        platforms = json.dumps(
            technique.get("x_mitre_platforms", [])
        )

        url = next(

            (
                ref.get("url")
                for ref in technique.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
            ),

            None

        )


        cursor.execute("""

            INSERT INTO mitre_techniques (

                technique_id,
                technique_name,
                description,
                is_subtechnique,
                platforms,
                url

            )

            VALUES (?, ?, ?, ?, ?, ?)

        """, (

            technique_id,
            technique_name,
            description,
            is_subtechnique,
            platforms,
            url

        ))

        technique_count += 1


        # --------------------------------------------------
        # 5. MAP TECHNIQUES TO TACTICS
        # --------------------------------------------------

        phases = technique.get("kill_chain_phases", [])

        for phase in phases:

            if phase.get("kill_chain_name") != "mitre-attack":
                continue

            tactic_short_name = phase.get("phase_name")

            tactic = tactics.get(tactic_short_name)

            if tactic:

                cursor.execute("""

                    INSERT OR IGNORE INTO mitre_technique_tactics (

                        technique_id,
                        tactic_id

                    )

                    VALUES (?, ?)

                """, (

                    technique_id,
                    tactic["id"]

                ))

                relationship_count += 1


    connection.commit()
    connection.close()


    print("\n========== MITRE IMPORT SUMMARY ==========")

    print("Tactics imported:", len(tactics))

    print("Techniques imported:", technique_count)

    print("Technique-tactic relationships:", relationship_count)

    print("\n[+] MITRE ATT&CK dataset imported successfully.")


# --------------------------------------------------
# MAIN
# --------------------------------------------------

if __name__ == "__main__":

    initialize_tables()

    load_dataset()
