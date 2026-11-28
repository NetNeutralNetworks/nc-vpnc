"""Write configuration files idempotently."""

from __future__ import annotations

import errno
import logging
import os
import secrets
import stat
import threading
from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader

logger = logging.getLogger("vpnc")

# Held while reading and then writing a tenant's configuration files (the API
# and the reconciler's NPTv6 prefixes), so no change is lost.
CONFIG_LOCK = threading.RLock()

# Files with secrets (pre-shared and private keys) and their directories.
SECRET_FILE_MODE = 0o600
SECRET_DIR_MODE = 0o700
# Other files, also for daemons with their own user (vpncmangle): not the
# unit's umask (077).
FILE_MODE = 0o644


def templates(module_file: str) -> Environment:
    """Return the Jinja environment of the templates directory next to a module."""
    # Config files, not HTML: values must be written as they are.
    return Environment(
        loader=FileSystemLoader(Path(module_file).parent / "templates"),
        autoescape=False,  # noqa: S701
    )


def to_yaml(data: Any) -> str:  # noqa: ANN401
    """Return data as a YAML document, as in the configuration files."""
    return yaml.safe_dump(data, explicit_start=True, explicit_end=True)


def open_regular(path: Path) -> int | None:
    """Open a regular file to read; None if it's missing or something else.

    Safe in a directory of another user: a symbolic link isn't followed, a FIFO
    doesn't block.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as err:
        if err.errno == errno.ELOOP:
            return None
        raise
    if stat.S_ISREG(os.fstat(fd).st_mode):
        return fd
    os.close(fd)
    return None


def ensure_file(path: Path, content: str, *, secret: bool = False) -> bool:
    """Write a file only if its content differs; return whether it was written.

    Unchanged files aren't rewritten, so file watchers don't reload them; a
    written file shows up as moved. A secret file is only readable by its owner,
    others by everyone.
    """
    mode = SECRET_FILE_MODE if secret else FILE_MODE
    if (fd := open_regular(path)) is not None:
        with os.fdopen(fd, encoding="utf-8") as handle:
            if handle.read() == content:
                if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
                    os.fchmod(fd, mode)
                return False
    # Replaced in one step, so readers never see a partly written file. The
    # name isn't matched by the file watchers, and is new: an existing file
    # or symbolic link isn't written to.
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(temporary, flags, SECRET_FILE_MODE)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return True


def secure_tree(directory: Path) -> None:
    """Make a directory with secrets, and all in it, only accessible by root.

    Owned by another user, that user could replace what vpnc writes there.
    """
    if directory.is_symlink() or not directory.is_dir():
        return
    os.chown(directory, 0, 0)
    directory.chmod(SECRET_DIR_MODE)
    for path in directory.rglob("*"):
        if path.is_symlink():
            continue
        os.chown(path, 0, 0)
        path.chmod(SECRET_DIR_MODE if path.is_dir() else SECRET_FILE_MODE)


def remove_stale_pid_files(*paths: Path) -> None:
    """Remove PID files whose process doesn't run: one named as the file.

    E.g. charon for charon.pid, starter for starter.charon.pid. Left from an
    unclean stop, the PID may be another process's now; in a restarted container
    even a new daemon's. Init scripts then don't start the daemon, or stop the
    other process.
    """
    for path in paths:
        name = path.name.split(".", 1)[0]
        try:
            pid = path.read_text().strip()
            if Path(f"/proc/{pid}/comm").read_text().strip() == name:
                continue
        except OSError:
            if not path.exists():
                continue
        logger.warning("Removing %s: %s doesn't run.", path, name)
        path.unlink(missing_ok=True)
