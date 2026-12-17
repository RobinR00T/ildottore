"""API keys in the macOS keychain instead of a key file (u12 A-139, ADR-0030).

``dottore web --key-store keychain`` keeps each key as a generic password of the login keychain,
service :data:`SERVICE`, account the variable's name, through the system's own ``/usr/bin/security``
(no new dependency). The 0600 key file stays the default, and the only store on Linux.

* **A key never reaches a command line.** Writing goes through ``security -i``, which reads its
  command from standard input; reading prints the key to the console's pipe
  (``find-generic-password -w``). ``ps`` and the shell history see the variable's name only.
* **Names are kept apart.** The keychain has no listing of one service's accounts that does not
  dump the whole keychain, so the variables' names (never a key) are kept in an index file beside
  the key file (0600). A name in the index the keychain no longer holds reads as missing.
* **A write is read back.** ``security -i`` does not report a failed inner command in its exit
  status, so a stored key is read back and compared before the console says it is kept.
* A key holding a quote or a backslash is refused here (the interactive parser would read them),
  never echoed; such a key goes in the key file.
"""

from __future__ import annotations

import json
import subprocess  # nosec B404 - a fixed binary and argv, never a shell
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Final

from ildottore.cli.web.setup import KeyStore, write_private
from ildottore.shared.credential_refs import is_env_name
from ildottore.shared.files import read_text_capped

__all__ = ["SECURITY", "SERVICE", "KeychainStore", "keychain_available"]

#: The keychain service every key is filed under.
SERVICE: Final = "ildottore"
#: The system's keychain tool; an absolute path, so ``PATH`` cannot swap it.
SECURITY: Final = "/usr/bin/security"
#: Seconds a keychain call may take (a locked keychain can prompt; the console does not wait).
TIMEOUT_S: Final = 15.0

#: ``(argv, stdin) -> (exit status, stdout)``; tests pass a fake, never the real keychain.
Runner = Callable[[list[str], str | None], tuple[int, str]]


def _run(argv: list[str], stdin: str | None) -> tuple[int, str]:
    try:
        done = subprocess.run(  # noqa: S603 # nosec B603 - fixed binary and argv, no shell
            argv,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"the keychain did not answer: {type(exc).__name__}") from None
    return done.returncode, done.stdout


def keychain_available() -> bool:
    """Whether this computer has the macOS keychain tool."""

    return sys.platform == "darwin" and Path(SECURITY).is_file()


class KeychainStore(KeyStore):
    """Keys in the keychain; their names in ``index`` (0600)."""

    def __init__(self, index: Path, *, runner: Runner | None = None) -> None:
        super().__init__(index)
        self._runner = runner or _run

    # -- the names ---------------------------------------------------------------------------

    def _index(self) -> list[str]:
        if not self.path.is_file():
            return []
        try:
            data = json.loads(read_text_capped(self.path))
        except json.JSONDecodeError as exc:
            raise ValueError(f"the keychain index {self.path} is not JSON") from exc
        if not isinstance(data, list) or not all(isinstance(n, str) for n in data):
            raise ValueError(f"the keychain index {self.path} is not a list of names")
        return [n for n in data if is_env_name(n)]

    def _write_index(self, names: set[str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_private(self.path, json.dumps(sorted(names)).encode("utf-8"))

    # -- the keychain ------------------------------------------------------------------------

    def _get(self, name: str) -> str | None:
        code, out = self._runner(
            [SECURITY, "find-generic-password", "-s", SERVICE, "-a", name, "-w"], None
        )
        value = out.rstrip("\n")
        return value if code == 0 and value else None

    def _read(self) -> dict[str, str]:
        found = {}
        for name in self._index():
            value = self._get(name)
            if value is not None:
                found[name] = value
        return found

    def _names(self) -> set[str]:
        return set(self._read())

    def check_key(self, key: str) -> str:
        key = super().check_key(key)
        if any(c in key for c in "\"'\\"):
            raise ValueError(
                "a key with a quote or a backslash cannot go in the keychain from here; "
                "use the key file (--key-store file)"
            )
        return key

    def _put(self, name: str, key: str) -> None:
        command = f"add-generic-password -U -s {SERVICE} -a {name} -w {key}\n"
        self._runner([SECURITY, "-i"], command)
        if self._get(name) != key:
            raise ValueError(f"the keychain did not keep the key of {name} (is it locked?)")
        self._write_index({*self._index(), name})

    def _remove(self, name: str) -> bool:
        names = set(self._index())
        if name not in names:
            return False
        self._runner([SECURITY, "delete-generic-password", "-s", SERVICE, "-a", name], None)
        if self._get(name) is not None:
            raise ValueError(f"the keychain still holds the key of {name}")
        names.discard(name)
        self._write_index(names)
        return True
