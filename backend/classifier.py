"""Turn a command line into behaviours. No database access.

Standard library only: this module is also imported inside Cowrie by the
deception engine, so it must stay fast and dependency free.
"""

import re

from backend.behaviour_knowledge import BEHAVIOUR_KNOWLEDGE
from backend.command_parser import parse_command

EVIDENCE_RANK = {"weak": 1, "medium": 2, "strong": 3}

# Compile once.
_COMPILED = [
    (key, data, indicator, re.compile(indicator["pattern"]))
    for key, data in BEHAVIOUR_KNOWLEDGE.items()
    for indicator in data["indicators"]
]


def classify_segment(segment):
    """Best behaviour for one simple command, or None.

    Order of preference: stronger evidence, then the more serious behaviour,
    then the more specific (longer) pattern.
    """

    text = segment.strip().lower()
    best = None
    best_rank = None

    for key, data, indicator, regex in _COMPILED:
        if not regex.search(text):
            continue
        rank = (
            EVIDENCE_RANK[indicator["evidence"]],
            data["weight"],
            len(indicator["pattern"]),
        )
        if best_rank is None or rank > best_rank:
            best_rank = rank
            best = {
                "behaviour_key": key,
                "behaviour": data["name"],
                "category": data["category"],
                "mitre": list(data["mitre"]),
                "weight": data["weight"],
                "confidence": indicator["evidence"].capitalize(),
                "explanation": indicator["description"],
            }

    return best


UNCLASSIFIED = {
    "behaviour_key": "unclassified",
    "behaviour": "Unclassified Activity",
    "category": None,
    "mitre": [],
    "weight": 0,
    "confidence": "Low",
    "explanation": "No matching behaviour indicator was found.",
}


def classify_command(line):
    """Classify every simple command in a line.

    Returns a list of dicts, one per segment, each with "segment_index" and
    "segment" plus the behaviour fields (UNCLASSIFIED when nothing matched).
    """

    results = []
    for index, segment in enumerate(parse_command(line or "")):
        match = classify_segment(segment) or dict(UNCLASSIFIED)
        match["segment_index"] = index
        match["segment"] = segment
        results.append(match)
    return results


def identify_behaviour(command):
    """Most serious behaviour in a line (kept for the original hook/API)."""

    matches = [m for m in classify_command(command) if m["behaviour_key"] != "unclassified"]
    if not matches:
        return dict(UNCLASSIFIED)
    return max(matches, key=lambda m: (m["weight"], EVIDENCE_RANK[m["confidence"].lower()]))
