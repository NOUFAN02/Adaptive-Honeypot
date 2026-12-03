"""Read Cowrie's terminal recordings (ttylogs) for the dashboard's session replay.

Cowrie records everything it sends to the attacker's terminal in
var/lib/cowrie/tty/<sha256>, and names that file in the cowrie.log.closed
event. The format is a series of records:

    struct "<iLiiLL"  op, tty, length, direction, sec, usec   then `length` bytes

op 3 = write; direction 2 = output to the attacker (what their screen showed,
including the echo of what they typed).

    python3 -m backend.replay <ttylog file>     print a recording as text
"""

import codecs
import re
import struct
import sys
from pathlib import Path

from backend.config import TTY_DIR

RECORD = struct.Struct("<iLiiLL")
OP_WRITE, TYPE_OUTPUT = 3, 2
MAX_BYTES = 12 * 1024 * 1024          # Cowrie's own default limit is 10 MiB
MERGE_GAP = 0.015                     # writes closer than this play as one frame
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def find_ttylog(name):
    """Path of a recording named in a cowrie.log.closed event, or None.

    Only the file name is used, and only inside TTY_DIR, so a log line can never
    point the dashboard at another file.
    """
    base = Path(str(name or "")).name
    if not SAFE_NAME.match(base):
        return None
    path = TTY_DIR / base
    return path if path.is_file() else None


def read_frames(path):
    """[[seconds since previous frame, text], ...] of what the attacker saw."""

    data = Path(path).read_bytes()[:MAX_BYTES]
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    frames, last, offset = [], None, 0
    while offset + RECORD.size <= len(data):
        op, _tty, length, direction, sec, usec = RECORD.unpack_from(data, offset)
        offset += RECORD.size
        chunk = data[offset:offset + length]
        offset += length
        if op != OP_WRITE or direction != TYPE_OUTPUT or not chunk:
            continue
        stamp = sec + usec / 1e6
        text = decoder.decode(chunk)
        delay = 0.0 if last is None else max(0.0, stamp - last)
        last = stamp
        if frames and delay < MERGE_GAP:
            frames[-1][1] += text
        else:
            frames.append([round(delay, 3), text])
    return frames


def load(ttylog_names):
    """Frames from one or more recordings (a session can have several channels)."""

    frames, missing = [], []
    for name in ttylog_names:
        path = find_ttylog(name)
        if path is None:
            missing.append(Path(str(name)).name)
            continue
        part = read_frames(path)
        if frames and part:
            part[0][0] = 0.5          # short pause between two recordings
        frames.extend(part)
    return frames, missing


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    for delay, text in read_frames(sys.argv[1]):
        sys.stdout.write(text)
    print()
