"""Deception settings, read from deception/settings.json at each new session
(so changes apply without restarting Cowrie).

mode:
  "adaptive"  every session gets adaptive deception
  "static"    plain Cowrie (baseline) - still classified and profiled
  "ab"        each session is randomly adaptive or static, for evaluation
max_level:   cap on engagement (0 observe .. 3 deep)
"""

import json
import random
from pathlib import Path

SETTINGS_FILE = Path(__file__).with_name("settings.json")

DEFAULTS = {"mode": "adaptive", "max_level": 3, "ab_adaptive_ratio": 0.5}


def load_settings(protocol=None):
    settings = dict(DEFAULTS)
    try:
        settings.update(json.loads(SETTINGS_FILE.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass

    mode = settings.get("mode", "adaptive")
    if mode == "ab":
        settings["adaptive"] = random.random() < float(settings.get("ab_adaptive_ratio", 0.5))
    else:
        settings["adaptive"] = mode != "static"

    settings["max_level"] = max(0, min(3, int(settings.get("max_level", 3))))
    return settings
