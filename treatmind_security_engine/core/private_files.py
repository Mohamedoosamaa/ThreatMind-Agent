"""Files and folders with assessment data that only their owner can read.

On Windows nothing changes: files there keep the rights of the folder they are in.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


def private_database(path: str | os.PathLike) -> None:
    """Prepare an SQLite database before it is opened.

    SQLite gives its ``-wal`` and ``-shm`` files the rights the database has at that moment, so a new
    database must be private before SQLite touches it. An existing one loses the rights of other users.
    """
    if os.name != "posix" or str(path) == ":memory:":
        return
    path = Path(path).resolve()  # SQLite follows links too and puts its side files next to the real file
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    except FileExistsError:
        for name in (path, f"{path}-wal", f"{path}-shm"):
            _remove_other_rights(name)


def private_directory(path: str | os.PathLike) -> Path:
    """Create a folder and its missing parents for the owner only. Folders that exist keep their rights."""
    path = Path(path)
    missing = []
    for folder in (path, *path.parents):
        if folder.exists():
            break
        missing.append(folder)
    for folder in reversed(missing):
        if os.name == "posix":
            folder.mkdir(mode=0o700, exist_ok=True)
        else:
            folder.mkdir(exist_ok=True)
    path.mkdir(exist_ok=True)  # raises if something else has this name
    return path


def open_private(path: str | os.PathLike, mode: str = "w", *, restrict_existing: bool = False, **options):
    """``open()`` that creates a missing file for the owner only.

    ``restrict_existing`` also removes the rights of other users from a file that is already there. Leave it off for a
    path the operator chose, which can be a shared file on purpose.
    """
    stream = open(path, mode, opener=lambda name, flags: os.open(name, flags, 0o600), **options)
    if restrict_existing:
        try:
            _remove_other_rights(stream.fileno())
        except BaseException:
            stream.close()
            raise
    return stream


def _remove_other_rights(file: str | os.PathLike | int) -> None:
    if os.name != "posix":
        return
    try:
        information = os.stat(file)
        # Only regular files of this user: never a device such as /dev/null, and nobody can change a file of someone else.
        if stat.S_ISREG(information.st_mode) and information.st_mode & 0o077 and os.geteuid() in (information.st_uid, 0):
            os.chmod(file, stat.S_IMODE(information.st_mode) & 0o700)
    except FileNotFoundError:
        pass  # SQLite removed its side file in the meantime
