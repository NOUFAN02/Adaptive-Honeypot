"""Small helpers for changing one session's fake filesystem.

Cowrie gives every connection its own copy of the filesystem (copy-on-write),
so whatever is planted here is seen only by the attacker it was planted for.
"""

import posixpath
import random
import time

# Positions in a Cowrie filesystem node (see cowrie/shell/fs.py).
A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_DIR, T_FILE = 1, 2

DIR_MODE = 0o40755
FILE_MODE = 0o100644
PRIVATE_FILE_MODE = 0o100600
EXEC_FILE_MODE = 0o100777        # world-writable root script: a privesc lure


def _past(days_min=3, days_max=120):
    """A believable modification time in the past."""
    return time.time() - random.randint(days_min * 86400, days_max * 86400) - random.randint(0, 86399)


def makedirs(fs, path, uid=0, gid=0):
    """mkdir -p inside the fake filesystem."""
    current = ""
    for part in [p for p in path.split("/") if p]:
        current += "/" + part
        if not fs.exists(current):
            fs.mkdir(current, uid, gid, 4096, DIR_MODE, _past(30, 400))


def write_file(fs, path, data, uid=0, gid=0, mode=FILE_MODE, ctime=None):
    """Create or overwrite a file with the given bytes."""
    makedirs(fs, posixpath.dirname(path), uid, gid)
    fs.mkfile(path, uid, gid, len(data), mode, ctime or _past())
    node = fs.getfile(path, follow_symlinks=False)
    node[A_CONTENTS] = data
    node[A_SIZE] = len(data)
    node[A_REALFILE] = None


def append_file(fs, path, data):
    """Append bytes to an existing file, keeping its owner and mode."""
    existing = fs.file_contents(path) if fs.exists(path) else b""
    if fs.exists(path):
        fs._ensure_private_fs()
        node = fs.getfile(path)
        node[A_CONTENTS] = existing + data
        node[A_SIZE] = len(existing) + len(data)
        node[A_REALFILE] = None
    else:
        write_file(fs, path, data)


def remove(fs, path):
    if fs.exists(path) or fs.lexists(path):
        fs.remove(path)


def override_generated(fs, path, data):
    """Make a /proc-style file return fixed contents."""
    if fs.exists(path):
        fs.generated_files[path] = lambda: data
