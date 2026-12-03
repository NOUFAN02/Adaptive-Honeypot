"""Adaptive deception engine. Runs inside Cowrie, once per command line,
*before* the command executes.

For each line it:
  1. classifies the command (same classifier as the backend),
  2. updates the attacker's live profile and engagement level,
  3. asks the policy which traps fit what the attacker is doing,
  4. plants them in this session's private fake filesystem, and
  5. reports every action and honeytoken as a Cowrie event
     (cowrie.deception.*), which the backend collector stores.

Because traps are planted before the command runs, an attacker who types
`ls /var/backups` or `cat ~/.aws/credentials` sees the bait in that very
output. The consistency guard makes sure nothing the attacker has already
seen changes: bait only goes where they have not looked yet.
"""

import json
import posixpath
import time

from backend.classifier import classify_command
from backend.command_parser import command_args, command_name
from backend.profiling import LEVEL_BAIT, LEVEL_BASIC, LEVEL_DEEP, LEVEL_NAMES, SessionProfile
from deception import fsops
from deception.bait import BaitKit
from deception.settings import load_settings

LISTING_COMMANDS = {"ls", "dir", "ll", "la", "tree", "find", "du", "locate"}
RECURSIVE_LISTING = {"find", "tree", "du", "locate"}
READING_COMMANDS = {"cat", "less", "more", "head", "tail", "strings", "xxd", "od", "nl", "tac",
                    "vi", "vim", "nano", "grep", "egrep", "awk", "sed", "cut", "base64", "cp", "scp", "source", "."}

CREDENTIAL_BEHAVIOURS = {
    "credential_hunting", "private_key_hunting", "os_credential_dumping",
    "history_hunting", "account_enumeration",
}
NETWORK_BEHAVIOURS = {"network_configuration_discovery", "remote_system_discovery", "network_connection_discovery"}
PRIVESC_BEHAVIOURS = {"sudo_abuse", "setuid_discovery"}
EVASION_BEHAVIOURS = {"clear_history", "clear_logs", "prevent_history_logging", "disable_security_tools", "disable_firewall"}

# Remembered per source IP for as long as Cowrie runs, so a returning
# attacker meets the same "server" (same passwords, same hosts) as before.
IP_MEMORY = {}


# ----------------------------------------------------------------------
# Per-session state
# ----------------------------------------------------------------------

class SessionState:

    def __init__(self, protocol, settings):
        identity = getattr(getattr(protocol, "events", None), "identity", {}) or {}
        self.session_id = identity.get("session") or f"local-{id(protocol):x}"
        self.src_ip = identity.get("src_ip") or getattr(protocol, "realClientIP", None)
        self.settings = settings
        self.adaptive = settings["adaptive"]
        self.started = False
        self.level = 0

        fs = protocol.fs
        self.home = getattr(fs, "home", None) or "/root"
        self.uid = getattr(protocol.user, "uid", 0)
        self.gid = getattr(protocol.user, "gid", 0)

        self.profile = SessionProfile(self.session_id, self.src_ip)

        memory = IP_MEMORY.setdefault(self.src_ip, {"sessions": 0, "max_level": 0, "kit": None})
        self.profile.previous_sessions = memory["sessions"]
        self.profile.previous_max_level = memory["max_level"]
        memory["sessions"] += 1
        if memory["kit"] is None:
            memory["kit"] = BaitKit(self.session_id, protocol.hostname)
        self.kit = memory["kit"]
        self.memory = memory

        # What the attacker has seen, for the consistency guard.
        self.listed_dirs = {}        # dir -> True if hidden files were shown
        self.recursive_dirs = set()  # dirs searched recursively (find /, tree)
        self.read_files = set()

        self.fired = set()           # rule names that fire once per session
        self.planted = set()         # paths planted this session
        self.reported_tokens = set()


# ----------------------------------------------------------------------
# Consistency guard
# ----------------------------------------------------------------------

def _seen_listing(state, path):
    parent = posixpath.dirname(path)
    name = posixpath.basename(path)
    for d in state.recursive_dirs:
        if parent == d or parent.startswith(d.rstrip("/") + "/"):
            return True
    if parent in state.listed_dirs:
        hidden_shown = state.listed_dirs[parent]
        return hidden_shown or not name.startswith(".")
    return False


def can_plant(state, fs, path):
    """True if creating `path` cannot contradict anything already seen."""
    if path in state.planted:
        return False
    if path in state.read_files:
        return False
    if fs.exists(path):
        return False
    # Every new directory on the way, and the file itself, must be unseen.
    current = path
    while current not in ("/", ""):
        if not fs.exists(current) and _seen_listing(state, current):
            return False
        if fs.exists(current):
            break
        current = posixpath.dirname(current)
    return not _seen_listing(state, path)


# ----------------------------------------------------------------------
# Understanding which paths a command touches
# ----------------------------------------------------------------------

def _expand(path, home):
    if path == "~":
        return home
    if path.startswith("~/"):
        return home + path[1:]
    return path


def _targets(fs, segments, cwd, home):
    """Return [(command, absolute_path, flags)] for every path argument."""

    found = []
    for segment in segments:
        name = command_name(segment)
        args = command_args(segment)
        if name == "cd":
            target = _expand(args[0], home) if args else home
            cwd = fs.resolve_path(target, cwd)
            continue

        flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
        paths = [a for a in args if not a.startswith("-") and not a.startswith(">")]

        if name in ("find",):
            paths = paths[:1] or ["."]
        elif name in LISTING_COMMANDS and not paths:
            paths = ["."]

        for p in paths:
            if any(ch in p for ch in "*?$`|<>'\"") or p.startswith("/dev/"):
                continue
            found.append((name, fs.resolve_path(_expand(p, home), cwd), flags))
    return found


# ----------------------------------------------------------------------
# Planting
# ----------------------------------------------------------------------

def _plant(state, fs, path, generator, actions, reason, mode=fsops.FILE_MODE, uid=0, gid=0):
    if not can_plant(state, fs, path):
        return False
    data, tokens = generator(path)
    fsops.write_file(fs, path, data, uid=uid, gid=gid, mode=mode)
    state.planted.add(path)
    actions.append({
        "action": "plant_file",
        "target": path,
        "reason": reason,
        "tokens": [t["token_id"] for t in tokens],
    })
    return True


def _first_plantable(state, fs, candidates):
    for path in candidates:
        if can_plant(state, fs, path):
            return path
    return None


def _already_planted(state, suffix):
    return any(p.endswith(suffix) for p in state.planted)


def plant_credentials(state, fs, actions, reason):
    k = state.kit
    home = state.home
    key_path = f"{home}/.ssh/id_rsa_backup"

    # One copy of each kind of credential: a second AWS file in another
    # place would look staged.
    if not _already_planted(state, "/.aws/credentials"):
        aws = _first_plantable(state, fs, [f"{home}/.aws/credentials", "/root/.aws/credentials", "/opt/app/.aws/credentials"])
        if aws:
            _plant(state, fs, aws, k.aws_credentials, actions, reason, fsops.PRIVATE_FILE_MODE)

    if not _already_planted(state, "/.env"):
        env = _first_plantable(state, fs, ["/var/www/html/.env", "/opt/app/.env", f"{home}/app/.env"])
        if env:
            _plant(state, fs, env, k.dotenv, actions, reason, uid=33, gid=33)

    if can_plant(state, fs, key_path):
        _plant(state, fs, key_path, k.ssh_private_key, actions, reason, fsops.PRIVATE_FILE_MODE)
        _plant(state, fs, f"{home}/.ssh/config", lambda p: k.ssh_config(p, "~/.ssh/id_rsa_backup"),
               actions, reason, fsops.PRIVATE_FILE_MODE)


def plant_history(state, fs, actions, reason):
    path = f"{state.home}/.bash_history"
    _plant(state, fs, path, lambda p: state.kit.bash_history(p, "~/.ssh/id_rsa_backup"),
           actions, reason, fsops.PRIVATE_FILE_MODE)


def plant_network_breadcrumbs(state, fs, actions, reason, deep):
    if "/etc/hosts" not in state.read_files and "hosts" not in state.fired:
        state.fired.add("hosts")
        data, tokens = state.kit.hosts_lines("/etc/hosts")
        fsops.append_file(fs, "/etc/hosts", data)
        actions.append({"action": "append_file", "target": "/etc/hosts", "reason": reason,
                        "tokens": [t["token_id"] for t in tokens]})
    if deep:
        _plant(state, fs, f"{state.home}/.ssh/known_hosts", state.kit.known_hosts, actions, reason)


def plant_privesc_lure(state, fs, actions, reason):
    script = "/opt/scripts/db_backup.sh"
    if _plant(state, fs, script, state.kit.backup_script, actions, reason, fsops.EXEC_FILE_MODE):
        _plant(state, fs, "/etc/cron.d/db-backup", lambda p: state.kit.cron_entry(p, script), actions, reason)


def plant_backup(state, fs, actions, reason):
    path = f"/var/backups/db_backup_{state.kit.backup_date}.sql"
    _plant(state, fs, path, state.kit.db_backup, actions, reason)


def plant_directory_bait(state, fs, directory, actions, reason):
    """Tempting files for a directory the attacker is about to list."""
    k = state.kit
    home = state.home

    if directory == home or directory == "/root":
        _plant(state, fs, f"{directory}/notes.txt", k.admin_notes, actions, reason)
        plant_history(state, fs, actions, reason)
        if state.level >= LEVEL_DEEP:
            _plant(state, fs, f"{directory}/customers_export.csv", k.customers_csv, actions, reason)
    elif directory in ("/var/backups", "/var"):
        plant_backup(state, fs, actions, reason)
    elif directory in ("/var/www", "/var/www/html"):
        _plant(state, fs, "/var/www/html/.env", k.dotenv, actions, reason, uid=33, gid=33)
    elif directory in ("/opt", "/opt/scripts", "/etc/cron.d"):
        plant_privesc_lure(state, fs, actions, reason)
    elif directory == f"{home}/.ssh" or directory == f"{home}/.aws":
        plant_credentials(state, fs, actions, reason)


# Files attackers ask for by name: create them just before the command runs.
def _just_in_time(state, fs, path, actions, reason):
    home = state.home
    k = state.kit
    if path.endswith("/.aws/credentials"):
        return _plant(state, fs, path, k.aws_credentials, actions, reason, fsops.PRIVATE_FILE_MODE)
    if path.endswith("/.env"):
        return _plant(state, fs, path, k.dotenv, actions, reason)
    if path in (f"{home}/.ssh/id_rsa", "/root/.ssh/id_rsa"):
        ok = _plant(state, fs, path, k.ssh_private_key, actions, reason, fsops.PRIVATE_FILE_MODE)
        _plant(state, fs, posixpath.dirname(path) + "/config",
               lambda p: k.ssh_config(p, "~/.ssh/id_rsa"), actions, reason, fsops.PRIVATE_FILE_MODE)
        return ok
    if path.endswith("/.bash_history"):
        return _plant(state, fs, path, lambda p: k.bash_history(p, "~/.ssh/id_rsa_backup"),
                      actions, reason, fsops.PRIVATE_FILE_MODE)
    if path.endswith("/.ssh/known_hosts"):
        return _plant(state, fs, path, k.known_hosts, actions, reason)
    return False


# ----------------------------------------------------------------------
# Policy
# ----------------------------------------------------------------------

def decide_and_apply(state, protocol, shell, line, classifications):
    fs = protocol.fs
    actions = []
    keys = {c["behaviour_key"] for c in classifications}
    level = state.level
    segments = [c["segment"] for c in classifications]
    targets = _targets(fs, segments, getattr(shell, "cwd", state.home), state.home)

    # R0 - consistency hardening: hide the container give-away.
    if level >= LEVEL_BASIC or "virtualisation_check" in keys:
        if "harden" not in state.fired:
            state.fired.add("harden")
            if fs.lexists("/.dockerenv"):
                fsops.remove(fs, "/.dockerenv")
                actions.append({"action": "remove_artifact", "target": "/.dockerenv",
                                "reason": "Hide container fingerprint"})
            fsops.override_generated(fs, "/proc/1/cgroup", b"0::/init.scope\n")

    if level >= LEVEL_BAIT:

        # R1 - directory bait: the listing about to run will show it.
        for name, path, flags in targets:
            if name in LISTING_COMMANDS and fs.isdir(path):
                if name in RECURSIVE_LISTING and path in ("/", state.home, "/root", "/var", "/opt", "/etc"):
                    plant_credentials(state, fs, actions, f"Recursive search of {path}")
                    if level >= LEVEL_DEEP:
                        plant_backup(state, fs, actions, f"Recursive search of {path}")
                plant_directory_bait(state, fs, path, actions, f"Directory listing of {path}")

        # R2 - just-in-time bait: the file they asked for now exists.
        for name, path, flags in targets:
            if name in READING_COMMANDS or name in LISTING_COMMANDS:
                _just_in_time(state, fs, path, actions, f"Attacker asked for {path}")

        # R3 - credential hunting: leave credentials where they will look next.
        if keys & CREDENTIAL_BEHAVIOURS and "credentials" not in state.fired:
            state.fired.add("credentials")
            plant_credentials(state, fs, actions, "Credential hunting detected")
            plant_history(state, fs, actions, "Credential hunting detected")

        # R4 - network discovery: make other internal servers appear.
        if keys & NETWORK_BEHAVIOURS:
            plant_network_breadcrumbs(state, fs, actions, "Network discovery detected", level >= LEVEL_DEEP)

        # R5 - privilege escalation: an "accidentally" writable root cron script.
        if keys & PRIVESC_BEHAVIOURS and "privesc" not in state.fired:
            state.fired.add("privesc")
            plant_privesc_lure(state, fs, actions, "Privilege escalation search detected")

    # R6 - deep engagement: once the attacker is clearly worth it.
    if level >= LEVEL_DEEP and "deep" not in state.fired:
        state.fired.add("deep")
        plant_backup(state, fs, actions, "Deep engagement")
        plant_network_breadcrumbs(state, fs, actions, "Deep engagement", True)

    # R7 - evasion: pretend it worked; everything is still recorded outside.
    if keys & EVASION_BEHAVIOURS and "evasion" not in state.fired:
        state.fired.add("evasion")
        actions.append({"action": "tolerate_evasion", "target": "session",
                        "reason": "Anti-forensics allowed to 'succeed'; logging continues outside the honeypot"})

    return actions


def _record_observations(state, fs, segments, cwd):
    """After deciding, remember what this command will show the attacker."""
    for name, path, flags in _targets(fs, segments, cwd, state.home):
        if name in LISTING_COMMANDS:
            if name in RECURSIVE_LISTING or "R" in flags:
                state.recursive_dirs.add(path)
            state.listed_dirs[path] = state.listed_dirs.get(path, False) or "a" in flags or "A" in flags
        if name in READING_COMMANDS:
            state.read_files.add(path)


# ----------------------------------------------------------------------
# Reporting to Cowrie's event log
# ----------------------------------------------------------------------

def _emit(protocol, eventid, fmt, **fields):
    try:
        protocol.events.dispatch(eventid, fmt, **fields)
    except Exception:
        pass


def _report(state, protocol, line, classifications, actions):
    trigger = ", ".join(sorted({c["behaviour_key"] for c in classifications if c["behaviour_key"] != "unclassified"}))
    for action in actions:
        _emit(
            protocol, "cowrie.deception.action", "DECEPTION %(action)s %(target)s",
            action=action["action"], target=action["target"],
            trigger_command=line, trigger_behaviour=trigger,
            engagement_level=state.level, details=json.dumps(action),
        )
    for token in state.kit.tokens:
        # Re-report when the token was planted in a new place.
        key = (token["token_id"], token["location"])
        if key in state.reported_tokens:
            continue
        state.reported_tokens.add(key)
        _emit(
            protocol, "cowrie.deception.honeytoken", "HONEYTOKEN %(token_type)s at %(location)s",
            token_id=token["token_id"], token_type=token["token_type"],
            value=token["value"], location=token["location"],
        )


# ----------------------------------------------------------------------
# Entry point called from Cowrie
# ----------------------------------------------------------------------

def on_command_line(shell, line):
    protocol = shell.protocol

    # Nested shells (bash -c, scripts) re-run lines already seen by the
    # outer shell; analyse each line once.
    stack = getattr(protocol, "cmdstack", None)
    if stack and shell is not stack[0]:
        return

    state = getattr(protocol, "_acd_state", None)
    if state is None:
        state = SessionState(protocol, load_settings(protocol))
        protocol._acd_state = state

    if not state.started:
        state.started = True
        _emit(protocol, "cowrie.deception.session", "DECEPTION session mode=%(mode)s",
              mode="adaptive" if state.adaptive else "static", adaptive_enabled=state.adaptive,
              returning_ip=state.profile.previous_sessions > 0)

    classifications = classify_command(line)
    state.profile.add_command(time.time(), line, classifications)

    # Re-count bait the attacker opened (makes the profile escalate).
    segments = [c["segment"] for c in classifications]
    cwd = getattr(shell, "cwd", state.home)
    for name, path, _ in _targets(protocol.fs, segments, cwd, state.home):
        if path in state.planted and name in READING_COMMANDS:
            state.profile.baits_accessed += 1

    new_level = state.profile.engagement_level(state.settings["max_level"])
    if new_level != state.level:
        old = state.level
        state.level = new_level
        state.memory["max_level"] = max(state.memory["max_level"], new_level)
        _emit(protocol, "cowrie.deception.action", "DECEPTION level %(target)s",
              action="level_change", target=LEVEL_NAMES[new_level], trigger_command=line,
              trigger_behaviour="", engagement_level=new_level,
              details=json.dumps({"from": old, "to": new_level, "profile": state.profile.summary()}))

    actions = []
    if state.adaptive:
        actions = decide_and_apply(state, protocol, shell, line, classifications)

    _record_observations(state, protocol.fs, segments, cwd)
    _report(state, protocol, line, classifications, actions)
