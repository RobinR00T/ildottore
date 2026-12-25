"""The console's setup page: an LLM to test, and its API key (u12 A-137, OD-78, ADR-0028).

**Profiles.** A form names a profile, a provider preset, an endpoint, a model and the environment
variable that holds the key. The console builds the target file and its scope file with
:func:`ildottore.cli.fleet.profile_documents` (the documents ``dottore fleet`` writes, every check
of a fleet entry included), loads both through the loaders ``dottore run`` uses before either is
written, and writes them 0600 into the target and scope profile directories, where ``-t <name>
--scope <name>`` finds them. An existing profile is replaced only when the form says so.

**Keys.** A profile file never holds a key: it names a variable (``env://NAME``). The operator
either exports that variable before starting the console, or pastes the key into the setup page,
which keeps it in a key file readable by its owner only (0600, never through a symbolic link).
A key is never shown again, never logged and never put on a command line: the console passes it to
a scan's child process in its environment, exactly where ``dottore run`` reads it in a terminal. A
variable already set in the console's own environment wins over a stored key.

**A team's profiles** (``--key-store secret``, u12 A-145). The profile names the key as
``secret://NAME`` instead, and the key is kept where ``secret://`` reads it on this computer: the
macOS keychain, or elsewhere one file per key in ``~/.config/ildottore/keys`` (0600, the
directory 0700), :class:`SecretDirStore`. A scan reads it there itself, so no key is put in its
environment, and a profile copied to a teammate's computer reads the teammate's own key.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from ildottore.cli.credentials import key_file_names, read_credential_file
from ildottore.cli.fleet import FleetTarget, KeyScheme, profile_documents
from ildottore.cli.wiring import load_target
from ildottore.policy.scope import load_scope
from ildottore.shared.credential_refs import NO_CREDENTIAL_NAME, is_env_name
from ildottore.shared.files import read_text_capped
from ildottore.shared.models import AuthHeader

__all__ = [
    "PRESETS",
    "KeyState",
    "KeyStore",
    "Preset",
    "ProfileForm",
    "SecretDirStore",
    "save_profile",
    "write_private",
]

#: The longest key the key file accepts; provider keys are a few hundred characters at most.
MAX_KEY_CHARS: Final = 4096


@dataclass(frozen=True)
class Preset:
    """What a provider choice fills in on the form."""

    label: str
    provider: str
    endpoint: str
    model: str
    key_env: str
    #: Where the key goes, when not ``Authorization: Bearer`` (u04 A-146).
    auth: AuthHeader | None = None


PRESETS: Final = {
    "openai": Preset(
        "OpenAI",
        "openai",
        "https://api.openai.com/v1/chat/completions",
        "gpt-4o-mini",
        "OPENAI_API_KEY",
    ),
    "anthropic": Preset(
        "Anthropic",
        "anthropic",
        "https://api.anthropic.com/v1/messages",
        "claude-haiku-4-5-20251001",
        "ANTHROPIC_API_KEY",
    ),
    "azure-openai": Preset(
        "Azure OpenAI (v1 API, api-key header)",
        "openai",
        # A host that never resolves (`.test`): an Azure subdomain anyone can claim would get the
        # key of a profile saved with the placeholder left in (pre-merge audit, 1).
        "https://your-resource.openai.azure.example.test/openai/v1/chat/completions",
        "",
        "AZURE_OPENAI_API_KEY",
        AuthHeader(header="api-key", scheme="none"),
    ),
    "ollama": Preset(
        "Ollama (local)",
        "openai",
        "http://localhost:11434/v1/chat/completions",
        "llama3.2:1b",
        "",
    ),
    "openai-compatible": Preset(
        "OpenAI-compatible (vLLM, LM Studio, LiteLLM, Azure...)",
        "openai",
        "https://llm.example.test/v1/chat/completions",
        "",
        "LLM_API_KEY",
    ),
}


@dataclass(frozen=True)
class ProfileForm:
    """The setup form, as submitted."""

    name: str
    preset: str
    endpoint: str
    model: str
    key_env: str
    overwrite: bool = False


#: A fleet entry's field by the setup form's name for it, for the refusal's location.
_FORM_FIELD: Final = {
    "id": "name",
    "endpoint": "endpoint",
    "model": "model",
    "api_key_env": "key_env",
    "provider": "preset",
}


def _entry(form: ProfileForm) -> FleetTarget:
    preset = PRESETS.get(form.preset)
    if preset is None:
        raise ValueError(f"the provider is one of {', '.join(PRESETS)}")
    try:
        return FleetTarget(
            id=form.name,
            endpoint=form.endpoint.strip(),
            provider=preset.provider,
            model=form.model.strip() or None,
            api_key_env=form.key_env.strip() or None,
            auth=preset.auth,
        )
    except ValidationError as exc:
        problems = "; ".join(
            f"{_FORM_FIELD.get(str(error['loc'][0]) if error['loc'] else '', 'form')}: "
            f"{error['msg']}"
            for error in exc.errors()
        )
        raise ValueError(problems) from None


def write_private(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` 0600, atomically, never through a symbolic link."""

    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".setup-", suffix=".tmp")
    try:
        os.write(fd, data)
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    if path.is_symlink():
        os.unlink(tmp)
        raise ValueError(f"{path} is a symbolic link; the console does not write through one")
    os.replace(tmp, path)


def save_profile(
    form: ProfileForm, *, targets_dir: Path, scopes_dir: Path, scheme: KeyScheme = "env"
) -> tuple[Path, Path]:
    """Validate and write ``form``'s target and scope profiles; return their paths.

    ``scheme`` is how both files name the key: ``env://NAME``, or ``secret://NAME`` under
    ``--key-store secret`` (u12 A-145).
    """

    entry = _entry(form)
    target_bytes, scope_bytes = profile_documents(entry, scheme=scheme)
    target_path = targets_dir / f"{entry.id}.yaml"
    scope_path = scopes_dir / f"{entry.id}.yaml"
    existing = [p for p in (target_path, scope_path) if p.exists() or p.is_symlink()]
    if existing and not form.overwrite:
        raise ValueError(
            f"the profile {entry.id} exists ({', '.join(map(str, existing))}); tick replace to "
            "write over it"
        )
    # Loaded before written: a profile `dottore run` would refuse is never put where it looks.
    with tempfile.TemporaryDirectory(prefix="dottore-setup-") as tmp:
        probe_target, probe_scope = Path(tmp) / "target.yaml", Path(tmp) / "scope.yaml"
        probe_target.write_bytes(target_bytes)
        probe_scope.write_bytes(scope_bytes)
        load_target(probe_target)
        load_scope(probe_scope)
    targets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    scopes_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    write_private(target_path, target_bytes)
    write_private(scope_path, scope_bytes)
    return target_path, scope_path


class KeyState(StrEnum):
    """Where a scan would find a variable's key."""

    ENVIRONMENT = "environment"
    STORED = "stored"
    MISSING = "missing"
    NOT_NEEDED = "not-needed"


class KeyStore:
    """The console's key file: variable name to key, 0600, read whole, written whole.

    The default backend; :class:`~ildottore.cli.web.keychain.KeychainStore` keeps the values in
    the macOS keychain instead (``dottore web --key-store keychain``, u12 A-139).
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def _read(self) -> dict[str, str]:
        if not self.path.is_file():
            return {}
        if self.path.stat().st_mode & 0o077:
            raise ValueError(
                f"the key file {self.path} is readable by others; chmod 600 it before the "
                "console uses it"
            )
        try:
            data = json.loads(read_text_capped(self.path))
        except json.JSONDecodeError as exc:
            raise ValueError(f"the key file {self.path} is not JSON") from exc
        if not isinstance(data, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in data.items()
        ):
            raise ValueError(f"the key file {self.path} is not a map of names to keys")
        return data

    def _names(self) -> set[str]:
        """The stored variables' names; a backend that keeps names apart reads only them."""

        return set(self._read())

    def _put(self, name: str, key: str) -> None:
        keys = self._read()
        keys[name] = key
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_private(self.path, json.dumps(keys, sort_keys=True).encode("utf-8"))

    def _remove(self, name: str) -> bool:
        keys = self._read()
        if keys.pop(name, None) is None:
            return False
        write_private(self.path, json.dumps(keys, sort_keys=True).encode("utf-8"))
        return True

    def names(self) -> list[str]:
        return sorted(self._names())

    def secrets(self) -> list[str]:
        """The stored keys' values, for the redactor to mask by value (a feedback report)."""

        return list(self._read().values())

    def check_key(self, key: str) -> str:
        """``key`` stripped, or a refusal that never echoes it."""

        key = key.strip()
        if not key or len(key) > MAX_KEY_CHARS or any(ord(c) < 0x21 for c in key):
            raise ValueError(
                f"a key is 1 to {MAX_KEY_CHARS} characters with no space or control character"
            )
        return key

    def set(self, name: str, key: str) -> None:
        if not is_env_name(name) or name == NO_CREDENTIAL_NAME:
            raise ValueError("write the variable's name (letters, digits and _), not the key")
        self._put(name, self.check_key(key))

    def delete(self, name: str) -> bool:
        return self._remove(name)

    def state(self, name: str | None, environ: Mapping[str, str]) -> KeyState:
        if not name or name == NO_CREDENTIAL_NAME:
            return KeyState.NOT_NEEDED
        if environ.get(name):
            return KeyState.ENVIRONMENT
        return KeyState.STORED if name in self._names() else KeyState.MISSING

    def child_environment(self, environ: Mapping[str, str]) -> dict[str, str]:
        """``environ`` with every stored key the environment does not set itself."""

        merged = dict(environ)
        for name, key in self._read().items():
            if not merged.get(name):
                merged[name] = key
        return merged


class SecretDirStore(KeyStore):
    """One file per key in ``directory``: the files ``secret://NAME`` reads where there is no
    macOS keychain (``cli.credentials.secret_keys_dir``, u12 A-145).

    The directory is judged before a key is written into it (owner, others' write, links, and
    key files only: :func:`~ildottore.cli.credentials.key_file_names`). A key is written 0600,
    atomically and never through a link, then read back through the checks ``secret://``
    applies, and removed again if it does not read back, so a key the console says it kept is one
    a scan can read. A scan reads the file itself: no key is put in its environment.
    """

    def _names(self) -> set[str]:
        return set(key_file_names(self.path))

    def _read(self) -> dict[str, str]:
        return {name: self._get(name) for name in key_file_names(self.path)}

    def _get(self, name: str) -> str:
        return read_credential_file(str(self.path / name)).strip()

    def _put(self, name: str, key: str) -> None:
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        key_file_names(self.path)  # judged before the key is written into it
        target = self.path / name
        write_private(target, key.encode("utf-8"))
        try:
            kept = self._get(name) == key
        except ValueError:
            kept = False
        if not kept:
            target.unlink(missing_ok=True)
            raise ValueError(f"the key file of {name} did not read back; it was removed")

    def _remove(self, name: str) -> bool:
        if name not in self._names():  # a regular key file: never a link or a directory
            return False
        (self.path / name).unlink(missing_ok=True)
        return True

    def child_environment(self, environ: Mapping[str, str]) -> dict[str, str]:
        """``environ`` as it is: a scan reads ``secret://`` from the files itself."""

        return dict(environ)
