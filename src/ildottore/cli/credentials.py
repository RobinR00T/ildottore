"""Reading a credential kept outside the environment (u12 A-145, MEJ-29).

``AGENTS.md`` §3: a secret in a plain environment variable leaks through ``ps``,
``/proc/<pid>/environ`` and shell history. An ``auth_ref`` may therefore also name

* ``file:///ABSOLUTE/PATH``: a regular file that the user running the scan owns and that no group
  or other user can read or write (mode ``600`` or ``400``, and on macOS no extended ACL). The
  path is walked one directory at a time from ``/`` (``openat``), the way OpenSSH's
  ``StrictModes`` judges a key's directories: every directory must be owned by root or by the
  user and writable by no one else unless it is sticky, and a symbolic link on the way must be
  owned by root or by the user, so no other local user can steer the read to a file of the
  user's choosing by swapping a directory or planting a link. The file itself is never a link,
  its type is checked before it is opened (a device or a FIFO is never opened), and its owner,
  mode and size are checked again on the open descriptor, which must be the file the walk saw.
  At most :data:`MAX_CREDENTIAL_BYTES` are read; a larger file is refused, never cut.
* ``keychain://NAME``: the generic password the user's keychain search list (the login keychain,
  by default) files under service :data:`SERVICE` and account ``NAME``, the entry ``dottore web
  --key-store keychain`` writes (ADR-0030). It is read through ``/usr/bin/security`` by absolute
  path, with a fixed argv and no shell: the name is checked against ``ENV_NAME`` before it
  reaches the argv, and the key reaches no argv.
* ``secret://NAME``: the same name in this computer's own store, so a scope a team shares names
  every analyst's own key. On a computer with the macOS keychain it is ``keychain://NAME``;
  elsewhere it is the file ``NAME`` in :func:`secret_keys_dir` (``~/.config/ildottore/keys``,
  or ``$ILDOTTORE_KEYS_DIR``, an absolute path), read as ``file://`` is. The keychain or the
  directory is chosen by the computer, never by the file that names the key.

Nothing here quotes a credential. A problem names the reference (a path or a name) and why;
the CLI shows the reference through ``wiring.shown_auth_ref``. Checking that a value can be sent
(stripped, no control character) stays in ``wiring.resolve_auth_ref``, one place for every scheme.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import stat
import subprocess  # nosec B404 - a fixed binary and argv, never a shell
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Final

from ildottore.shared.credential_refs import (
    FILE_SCHEME,
    NO_CREDENTIAL_NAME,
    file_path_of,
    is_env_name,
    keychain_name_of,
    reference_shape_problem,
    secret_name_of,
)

__all__ = [
    "KEYS_DIR_VARIABLE",
    "MAX_CREDENTIAL_BYTES",
    "SECURITY",
    "SERVICE",
    "Runner",
    "key_file_names",
    "keychain_available",
    "keychain_password",
    "read_credential_file",
    "read_reference",
    "reference_problem",
    "run_security",
    "secret_keys_dir",
]

#: The keychain service every key is filed under (the console's, ADR-0030).
SERVICE: Final = "ildottore"
#: The system's keychain tool; an absolute path, so ``PATH`` cannot swap it.
SECURITY: Final = "/usr/bin/security"
#: Seconds a keychain call may take (a locked keychain can prompt; nothing waits on it).
TIMEOUT_S: Final = 15.0
#: The variable that moves the directory ``secret://`` reads key files from.
KEYS_DIR_VARIABLE: Final = "ILDOTTORE_KEYS_DIR"
#: The largest credential file read. A key, a JWT or a PEM block fits; a log does not.
MAX_CREDENTIAL_BYTES: Final = 16 * 1024

#: ``(argv, stdin) -> (exit status, stdout)``; tests pass a fake, never the real keychain.
Runner = Callable[[list[str], str | None], tuple[int, str]]

#: ``O_NOFOLLOW``, ``O_DIRECTORY``, ``openat`` and an owner to compare with: POSIX only.
_POSIX: Final = (
    hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "geteuid")
    and os.open in os.supports_dir_fd
)
_CLOEXEC: Final = getattr(os, "O_CLOEXEC", 0)
#: macOS's ``ACL_TYPE_EXTENDED`` (``<sys/acl.h>``), the only ACL type it has.
_ACL_TYPE_EXTENDED: Final = 0x00000100


class _Refused(Exception):
    """Why a credential file is not read; never holds a byte of it."""


def run_security(argv: list[str], stdin: str | None) -> tuple[int, str]:
    """Run the keychain tool: ``argv`` as given, no shell, bounded by :data:`TIMEOUT_S`.

    Its output is decoded here and nowhere else, so a byte that is not UTF-8 is refused without
    the decoder's message, which quotes it.
    """

    try:
        done = subprocess.run(  # noqa: S603 # nosec B603 - fixed binary and argv, no shell
            argv,
            input=None if stdin is None else stdin.encode("utf-8"),
            capture_output=True,
            timeout=TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"the keychain did not answer: {type(exc).__name__}") from None
    try:
        out = done.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the keychain answered with text that is not UTF-8") from None
    return done.returncode, out


def keychain_available() -> bool:
    """Whether this computer has the macOS keychain tool."""

    return sys.platform == "darwin" and Path(SECURITY).is_file()


def keychain_password(name: str, runner: Runner = run_security) -> str | None:
    """The key filed under ``name``, or ``None`` when the keychain holds none."""

    code, out = runner([SECURITY, "find-generic-password", "-s", SERVICE, "-a", name, "-w"], None)
    value = out.rstrip("\n")
    return value if code == 0 and value else None


def _keychain_holds(name: str, runner: Runner) -> bool:
    """Whether the keychain files an entry under ``name``; its password is not read (no ``-w``)."""

    code, _ = runner([SECURITY, "find-generic-password", "-s", SERVICE, "-a", name], None)
    return code == 0


# --- file:// --------------------------------------------------------------------------------


def _trusted(uid: int) -> bool:
    return uid in (0, os.geteuid())


def _directory_problem(info: os.stat_result, where: str) -> str | None:
    if not _trusted(info.st_uid):
        return f"lies under a directory another user owns ({where})"
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not info.st_mode & stat.S_ISVTX:
        return f"lies under a directory others can write ({where})"
    return None


def _file_mode_problem(info: os.stat_result) -> str | None:
    if not stat.S_ISREG(info.st_mode):
        return "is not a regular file"
    if info.st_uid != os.geteuid():
        return "is not owned by the user running the scan"
    if info.st_mode & 0o077:
        return (
            f"can be read or written by others (mode {stat.S_IMODE(info.st_mode):04o}); "
            "chmod 600 it"
        )
    if info.st_size > MAX_CREDENTIAL_BYTES:
        return f"is over {MAX_CREDENTIAL_BYTES:,} bytes"
    return None


def _has_extended_acl(fd: int) -> bool:
    """Whether macOS lists an access control entry for the file (outside its mode bits).

    Linux keeps a POSIX ACL in the group bits (its mask), which :func:`_file_mode_problem` reads.
    An answer that is neither "an ACL" nor "none" (``ENOENT``) counts as one: fail closed.
    """

    if sys.platform != "darwin":
        return False
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, _ACL_TYPE_EXTENDED)
    if acl:
        libc.acl_free(acl)
        return True
    return ctypes.get_errno() != 2  # ENOENT: no ACL


def _os_problem(exc: OSError) -> str:
    if isinstance(exc, FileNotFoundError):
        return "does not exist"
    if isinstance(exc, NotADirectoryError):
        return "has a path component that is not a directory"
    return f"cannot be read ({exc.strerror or type(exc).__name__})"


def _open_parent(path: str) -> tuple[int, str]:
    """The open directory that holds ``path``'s file, walked from ``/``, and the file's name."""

    *directories, name = path.split("/")[1:]
    flags = os.O_RDONLY | os.O_DIRECTORY | _CLOEXEC
    fd = os.open("/", flags)
    try:
        problem = _directory_problem(os.fstat(fd), "/")
        walked = ""
        for part in directories:
            if problem is not None:
                break
            walked += "/" + part
            link = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(link.st_mode) and not _trusted(link.st_uid):
                problem = f"lies under a symbolic link another user owns ({walked})"
                break
            # A link owned by root or the user is followed; where it leads is judged next.
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            problem = _directory_problem(os.fstat(fd), walked)
    except BaseException:
        os.close(fd)
        raise
    if problem is not None:
        os.close(fd)
        raise _Refused(problem)
    return fd, name


def _open_checked(path: str) -> int:
    """An open descriptor on the credential file at ``path``, every check passed."""

    if not _POSIX:
        raise _Refused("cannot be checked on this system (file:// needs a POSIX system)")
    shape = reference_shape_problem(FILE_SCHEME + path)
    if shape is not None:  # the walk starts at `/`: a relative or dotted path is refused here
        raise _Refused(f"is not named by a usable path: {shape}")
    try:
        parent, name = _open_parent(path)
    except OSError as exc:
        raise _Refused(_os_problem(exc)) from None
    try:
        seen = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISLNK(seen.st_mode):
            raise _Refused("is a symbolic link; name the file itself")
        problem = _file_mode_problem(seen)  # before any open: a device is never opened
        if problem is not None:
            raise _Refused(problem)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC
        fd = os.open(name, flags, dir_fd=parent)
    except OSError as exc:
        raise _Refused(_os_problem(exc)) from None
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (seen.st_dev, seen.st_ino):
            raise _Refused("changed while it was being checked")
        problem = _file_mode_problem(info)
        if problem is not None:
            raise _Refused(problem)
        if _has_extended_acl(fd):
            raise _Refused("has an access control list (ls -le shows it); remove it: chmod -N")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _file_problem(path: str) -> str | None:
    """Why ``path`` cannot be read as a credential, its bytes left unread, else ``None``."""

    try:
        os.close(_open_checked(path))
    except _Refused as exc:
        return str(exc)
    return None


def read_credential_file(path: str) -> str:
    """The text of the credential file at ``path``, read on the descriptor the checks passed."""

    try:
        fd = _open_checked(path)
    except _Refused as exc:
        raise ValueError(f"the credential file {exc}") from None
    try:
        chunks: list[bytes] = []
        left = MAX_CREDENTIAL_BYTES + 1
        while left > 0 and (chunk := os.read(fd, left)):
            chunks.append(chunk)
            left -= len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > MAX_CREDENTIAL_BYTES:  # grew between the status and the read
        raise ValueError(f"the credential file is over {MAX_CREDENTIAL_BYTES:,} bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the credential file is not UTF-8 text") from None


# --- secret:// ------------------------------------------------------------------------------


def secret_keys_dir() -> Path:
    """Where ``secret://`` reads key files on a computer without the macOS keychain.

    ``$ILDOTTORE_KEYS_DIR`` when set (as ``ILDOTTORE_TARGETS_DIR`` moves the target profiles),
    else ``~/.config/ildottore/keys``. The operator's environment chooses it, never a file.
    """

    configured = os.environ.get(KEYS_DIR_VARIABLE, "").strip()
    if configured:
        try:
            directory = Path(configured).expanduser()
        except RuntimeError:  # `~user` naming no user
            raise ValueError(f"{KEYS_DIR_VARIABLE} names the home of a user there is not") from None
    else:
        try:
            home = Path.home()
        except RuntimeError:  # no HOME and no password entry: say so, never guess a directory
            raise ValueError(f"there is no home directory; set {KEYS_DIR_VARIABLE}") from None
        directory = home / ".config" / "ildottore" / "keys"
    # Checked as a file:// path is, so the console writes where every scan reads (absolute,
    # one spelling, no '..'): a relative one would follow whichever directory a process starts in.
    shape = reference_shape_problem(FILE_SCHEME + str(directory))
    if shape is not None:
        raise ValueError(f"{KEYS_DIR_VARIABLE} or the home directory gives {shape}")
    return directory


def _secret_file(name: str) -> str:
    """The key file ``secret://NAME`` reads (``NAME`` has the variable shape, checked)."""

    return str(secret_keys_dir() / name)


def key_file_names(directory: Path) -> list[str]:
    """The keys a directory of ``secret://`` key files holds, by name; ``[]`` before it exists.

    The directory is walked from ``/`` as a key file's is (owner, others' write, links), so it is
    judged before the console writes a key into it. It must hold key files only, a 0600 regular
    file named like a variable each: a directory such as ``~`` or ``~/.ssh`` named by mistake is
    refused, never listed, read, overwritten or emptied through the console.
    """

    try:
        fd, _ = _open_parent(str(directory / "_"))
    except FileNotFoundError:
        return []
    except _Refused as exc:
        raise ValueError(f"the keys directory {directory} {exc}") from None
    except OSError as exc:
        raise ValueError(f"the keys directory {directory} {_os_problem(exc)}") from None
    names = []
    try:
        for name in sorted(os.listdir(fd)):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            problem = _file_mode_problem(info)
            if name.startswith(".") and problem is None:
                continue  # a write in progress (a 0600 temporary file), never a key
            if problem is None and (not is_env_name(name) or name == NO_CREDENTIAL_NAME):
                problem = "is not named like a variable"
            if problem is not None:
                raise ValueError(
                    f"the keys directory {directory} holds {name!r}, which {problem}; it may "
                    "hold key files only (0600, one per variable name)"
                )
            names.append(name)
    finally:
        os.close(fd)
    return names


# --- every scheme ---------------------------------------------------------------------------


def _read_keychain(name: str, runner: Runner) -> str:
    if not keychain_available():
        raise ValueError("keychain:// needs the macOS keychain, which this computer does not have")
    value = keychain_password(name, runner)
    if value is None:
        raise ValueError(f"the keychain holds no entry {name} under service {SERVICE}")
    return value


def _keychain_problem(name: str, runner: Runner) -> str | None:
    if not keychain_available():
        return "names a keychain entry, and this computer has no macOS keychain"
    try:
        held = _keychain_holds(name, runner)
    except ValueError as exc:  # a locked keychain that did not answer: say so, do not abort
        return f"names a keychain entry, and {exc}"
    if not held:
        return f"names a keychain entry the keychain does not hold (service {SERVICE})"
    return None


def read_reference(auth_ref: str, *, runner: Runner | None = None) -> str | None:
    """The raw credential a ``file://``, ``keychain://`` or ``secret://`` reference names.

    ``None`` for any other scheme (the caller's question). Raises ``ValueError`` when the
    reference cannot name a credential or the credential cannot be read; the reason never holds
    the value.
    """

    shape = reference_shape_problem(auth_ref)
    if shape is not None:
        raise ValueError(shape)
    path = file_path_of(auth_ref)
    if path is not None:
        return read_credential_file(path)
    name = keychain_name_of(auth_ref)
    if name is not None:
        return _read_keychain(name, runner or run_security)
    name = secret_name_of(auth_ref)
    if name is None:
        return None
    if keychain_available():
        return _read_keychain(name, runner or run_security)
    return read_credential_file(_secret_file(name))


def reference_problem(auth_ref: str, *, runner: Runner | None = None) -> str | None:
    """Why a ``file://``, ``keychain://`` or ``secret://`` credential would not be read.

    ``None`` when it would. Reads no secret: a file is checked and its bytes left unread, the
    keychain is asked whether it holds the entry. ``None`` for every other scheme too, which has
    its own check (``unset_variable``) or is refused where it is read.
    """

    shape = reference_shape_problem(auth_ref)
    if shape is not None:
        return shape
    path = file_path_of(auth_ref)
    if path is not None:
        problem = _file_problem(path)
        return None if problem is None else f"names a file that {problem}"
    name = keychain_name_of(auth_ref)
    if name is not None:
        return _keychain_problem(name, runner or run_security)
    name = secret_name_of(auth_ref)
    if name is None:
        return None
    if keychain_available():
        return _keychain_problem(name, runner or run_security)
    try:
        path = _secret_file(name)
    except ValueError as exc:
        return f"names a key file, and {exc}"
    problem = _file_problem(path)
    return None if problem is None else f"names the key file {path}, which {problem}"
