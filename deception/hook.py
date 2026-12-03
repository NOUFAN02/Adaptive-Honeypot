"""The single function Cowrie calls. Kept tiny so the patch in Cowrie's
honeypot.py never needs to change when the engine does.

A failure here must never break the attacker's shell (that would reveal the
honeypot), so every error is caught and only logged.
"""

from twisted.logger import Logger

_log = Logger()


def on_command_line(shell, line):
    try:
        from deception.engine import on_command_line as run
        run(shell, line)
    except Exception:
        _log.failure("Adaptive deception engine error")
