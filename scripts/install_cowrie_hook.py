"""Connect the adaptive deception engine to Cowrie. Safe to run repeatedly.

What it does:
  1. Writes acd.pth into the Cowrie virtualenv so Cowrie can import this
     project's `backend` and `deception` packages (no PYTHONPATH needed).
  2. Patches cowrie/shell/honeypot.py with one guarded call to
     deception.hook.on_command_line(), placed just before each command
     line is executed. The untouched original is kept as honeypot.py.bak.
  3. With --fix-config, makes the fake server's identity consistent
     (Debian 12 everywhere: hostname, `ssh -V`, kernel, SSH banner).

Usage (from the project root, on the machine that runs Cowrie):
    python3 scripts/install_cowrie_hook.py --fix-config
    python3 scripts/install_cowrie_hook.py --uninstall
Then restart Cowrie.
"""

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HONEYPOT = ROOT / "Honeypot"
CONFIG = HONEYPOT / "etc" / "cowrie.cfg"

MARKER = "# ACD-HOOK"
ANCHOR = '"cowrie.command.input", "CMD: %(input)s", input=line\n        )\n'
HOOK = (
    f"        {MARKER}: adaptive cyber deception (scripts/install_cowrie_hook.py)\n"
    "        try:\n"
    "            from deception.hook import on_command_line as _acd_hook\n"
    "            _acd_hook(self, line)\n"
    "        except Exception:\n"
    "            pass\n"
)

CONSISTENT_IDENTITY = {
    "hostname": "web-prod-02",
    "ssh_version": "OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.13 30 Jan 2024",
}


def site_packages():
    found = sorted(HONEYPOT.glob("cowrie-env/lib/python3*/site-packages"))
    if not found:
        sys.exit(f"[-] No Cowrie virtualenv found under {HONEYPOT / 'cowrie-env'}")
    return found[-1]


def honeypot_py(sp):
    path = sp / "cowrie" / "shell" / "honeypot.py"
    if not path.exists():
        sys.exit(f"[-] {path} not found - is Cowrie installed in the virtualenv?")
    return path


def strip_old_experiment(text):
    """Remove the first prototype hook (identify_behaviour + decoy mkdir)."""
    text = text.replace("from backend.behaviour_analyzer import identify_behaviour\n", "")
    text = re.sub(
        r"\n[ \t]*# Adaptive deception: respond to system information discovery\n.*?"
        r"error=error,\n\s*\)\n",
        "\n",
        text,
        flags=re.S,
    )
    return text


def install(fix_config):
    sp = site_packages()

    pth = sp / "acd.pth"
    pth.write_text(str(ROOT) + "\n", encoding="utf-8")
    print(f"[+] {pth} -> {ROOT}")

    target = honeypot_py(sp)
    backup = target.with_suffix(".py.bak")
    if not backup.exists():
        shutil.copy2(target, backup)
        print(f"[+] Original saved as {backup.name}")

    text = target.read_text(encoding="utf-8")
    text = strip_old_experiment(text)

    if MARKER in text:
        print("[=] Hook already installed")
    else:
        if text.count(ANCHOR) != 1:
            sys.exit("[-] Could not find the command-input dispatch in honeypot.py; "
                     "this Cowrie version needs the hook added by hand.")
        text = text.replace(ANCHOR, ANCHOR + HOOK)
        print("[+] Hook installed in", target)

    target.write_text(text, encoding="utf-8")

    if fix_config:
        fix_identity()


def fix_identity():
    text = CONFIG.read_text(encoding="utf-8")
    backup = CONFIG.with_suffix(".cfg.before-acd")
    if not backup.exists():
        shutil.copy2(CONFIG, backup)
    for key, value in CONSISTENT_IDENTITY.items():
        text, n = re.subn(rf"(?m)^{key}\s*=.*$", f"{key} = {value}", text, count=1)
        print(f"[{'+' if n else '-'}] {key} = {value}")
    CONFIG.write_text(text, encoding="utf-8")


def uninstall():
    sp = site_packages()
    target = honeypot_py(sp)
    backup = target.with_suffix(".py.bak")
    if backup.exists():
        shutil.copy2(backup, target)
        print("[+] Restored original honeypot.py")
    (sp / "acd.pth").unlink(missing_ok=True)
    print("[+] Removed acd.pth")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fix-config", action="store_true", help="make hostname/versions consistent")
    parser.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    uninstall() if args.uninstall else install(args.fix_config)
