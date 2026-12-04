# SPDX-License-Identifier: Elastic-2.0
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
#
# Licensed under the Elastic License 2.0 (ELv2).
# You may not provide this software as a hosted or managed service
# to third parties without a commercial license.
# Commercial license: contact@piqrypt.com

"""
Sûreté des fichiers d'état (lecture, modification, écriture).

Trois outils, utilisés par tout code qui réécrit un fichier d'état :

- locked(path)           verrou inter-processus et inter-threads sur un fichier annexe
                         ``<path>.lock`` (fcntl sur POSIX, msvcrt sous Windows), attente bornée,
                         réentrant dans un même thread ;
- atomic_write_bytes /
  atomic_write_json      temporaire unique dans le même dossier, flush, fsync, os.replace,
                         nouvelles tentatives bornées sous Windows (PermissionError) ;
- read_json_strict       fichier absent = vide ; fichier illisible ou de mauvais type =
                         exception, le fichier reste intact octet pour octet.

Les lecteurs seuls gardent leur tolérance actuelle (journaliser et continuer). Seuls les
écrivains refusent d'écraser un état illisible.

Les fichiers ``.lock`` ne sont jamais supprimés (supprimer un verrou en service ouvre une
course). Le verrou ne protège que les écrivains qui l'utilisent.
"""

import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Tuple, Union

from aiss.exceptions import PiQryptError

try:
    import fcntl  # POSIX
    _MSVCRT = None
except ImportError:  # Windows
    fcntl = None
    import msvcrt as _MSVCRT

DEFAULT_LOCK_TIMEOUT = 30.0
_POLL_INTERVAL = 0.01
_REPLACE_RETRIES = 40
_REPLACE_RETRY_DELAY = 0.025

PathLike = Union[str, "os.PathLike[str]"]


class StateFileError(PiQryptError):
    """Erreur sur un fichier d'état."""


class StateLockTimeout(StateFileError):
    """Le verrou d'un fichier d'état n'a pas pu être pris dans le délai imparti."""


class StateFileUnreadable(StateFileError):
    """Le fichier d'état existe mais est illisible ou de mauvais type. Il n'est pas modifié."""


# ─── Verrou ───────────────────────────────────────────────────────────────────

_guard = threading.Lock()
_thread_locks: Dict[str, threading.RLock] = {}
_held: Dict[str, list] = {}  # clé -> [profondeur, fd]


def _lock_key(lock_path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(lock_path)))


def _file_lock(fd: int, lock_path: Path, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    if _MSVCRT is not None and os.fstat(fd).st_size == 0:
        try:
            os.write(fd, b"0")
        except OSError:
            pass
    while True:
        try:
            if _MSVCRT is None:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                os.lseek(fd, 0, os.SEEK_SET)
                _MSVCRT.locking(fd, _MSVCRT.LK_NBLCK, 1)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise StateLockTimeout(
                    f"Cannot lock '{lock_path}' within {timeout:g}s: another process "
                    "holds it. Retry later; if no other PiQrypt process is running, "
                    "check for a stuck process."
                )
            time.sleep(_POLL_INTERVAL)


def _file_unlock(fd: int) -> None:
    try:
        if _MSVCRT is None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        else:
            os.lseek(fd, 0, os.SEEK_SET)
            _MSVCRT.locking(fd, _MSVCRT.LK_UNLCK, 1)
    except OSError:
        pass


@contextmanager
def locked(path: PathLike, timeout: float = DEFAULT_LOCK_TIMEOUT) -> Iterator[None]:
    """Prend le verrou exclusif associé à ``path`` (fichier annexe ``<path>.lock``)."""
    lock_path = Path(str(path) + ".lock")
    key = _lock_key(lock_path)
    with _guard:
        tlock = _thread_locks.setdefault(key, threading.RLock())
    if not tlock.acquire(timeout=timeout):
        raise StateLockTimeout(
            f"Cannot lock '{lock_path}' within {timeout:g}s: another thread holds it."
        )
    try:
        state = _held.get(key)
        if state is not None:
            state[0] += 1
            try:
                yield
            finally:
                state[0] -= 1
            return
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            _file_lock(fd, lock_path, timeout)
            _held[key] = [1, fd]
            try:
                yield
            finally:
                _held.pop(key, None)
                _file_unlock(fd)
        finally:
            os.close(fd)
    finally:
        tlock.release()


# ─── Écriture atomique ────────────────────────────────────────────────────────

def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        dfd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def atomic_write_bytes(path: PathLike, data: bytes, mode: int = 0o600) -> None:
    """Écrit ``data`` dans ``path`` : tout l'ancien contenu ou tout le nouveau, jamais un mélange."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(_REPLACE_RETRIES):
            try:
                os.replace(str(tmp), str(target))
                break
            except PermissionError:
                if attempt == _REPLACE_RETRIES - 1:
                    raise
                time.sleep(_REPLACE_RETRY_DELAY)
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    _fsync_dir(target.parent)


def atomic_write_json(path: PathLike, obj: Any, indent: int = 2, mode: int = 0o600) -> None:
    atomic_write_bytes(path, json.dumps(obj, indent=indent).encode("utf-8"), mode)


# ─── Lecture stricte ──────────────────────────────────────────────────────────

def read_json_strict(
    path: PathLike,
    expected_type: type,
    empty: Callable[[], Any],
) -> Any:
    """
    Lit un fichier JSON d'état.

    Absent -> ``empty()``. Illisible, non JSON ou de type différent de ``expected_type`` ->
    StateFileUnreadable ; le fichier n'est pas touché.
    """
    p = Path(path)
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        return empty()
    except OSError as exc:
        raise StateFileUnreadable(f"Cannot read state file '{p}': {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise StateFileUnreadable(
            f"State file '{p}' is not valid JSON ({exc}); left untouched. "
            "Restore it from a backup or move it aside."
        ) from exc
    if not isinstance(data, expected_type):
        raise StateFileUnreadable(
            f"State file '{p}' holds a {type(data).__name__}, expected "
            f"{expected_type.__name__}; left untouched."
        )
    return data


__all__: Tuple[str, ...] = (
    "locked", "atomic_write_bytes", "atomic_write_json", "read_json_strict",
    "StateFileError", "StateLockTimeout", "StateFileUnreadable", "DEFAULT_LOCK_TIMEOUT",
)
