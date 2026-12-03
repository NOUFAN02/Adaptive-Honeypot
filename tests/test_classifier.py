"""Classifier accuracy on a hand-labelled set of real-world attacker commands.

Run from the project root:  python -m tests.test_classifier
Prints per-segment accuracy and every mismatch. Exit code 1 if below 90%.
"""

import csv
import sys
from pathlib import Path

from backend.classifier import classify_command

DATA = Path(__file__).with_name("labelled_commands.csv")


def evaluate(verbose=True):
    total = correct = 0
    mismatches = []

    with open(DATA, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            expected = row["expected"].split(";")
            got = [m["behaviour_key"] for m in classify_command(row["command"])]

            for i, exp in enumerate(expected):
                total += 1
                actual = got[i] if i < len(got) else "<missing>"
                if actual == exp:
                    correct += 1
                else:
                    mismatches.append((row["command"], i, exp, actual))

            if len(got) > len(expected):
                mismatches.append((row["command"], len(expected), "<none>", got[len(expected):]))

    accuracy = correct / total if total else 0.0

    if verbose:
        for command, index, exp, actual in mismatches:
            print(f"MISMATCH  {command!r} part {index}: expected {exp}, got {actual}")
        print(f"\nSegments: {total}   correct: {correct}   accuracy: {accuracy:.1%}")

    return accuracy, total, correct, mismatches


if __name__ == "__main__":
    accuracy, *_ = evaluate()
    sys.exit(0 if accuracy >= 0.9 else 1)
