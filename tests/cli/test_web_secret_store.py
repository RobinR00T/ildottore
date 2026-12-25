"""The console's ``--key-store secret`` (u12 A-145): profiles a team shares, each analyst's key.

Under ``secret`` the setup page writes profiles that name the key ``secret://NAME`` and keeps the
key where ``secret://`` reads it on this computer: the macOS keychain, or elsewhere one 0600 file
per key in ``~/.config/ildottore/keys``. A scan reads it there itself, so no key reaches a child's
environment. The keychain is never the real one here.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ildottore.cli import credentials
from ildottore.cli.app import app
from ildottore.cli.web import ConsoleConfig
from ildottore.cli.web import server as console_server
from ildottore.cli.web.keychain import KeychainStore
from ildottore.cli.web.server import Console, _profile_rows
from ildottore.cli.web.setup import ProfileForm, SecretDirStore, save_profile
from ildottore.cli.wiring import load_target
from ildottore.policy.scope import load_scope
from tests.cli.test_credential_sources import KEY, _no_leak, stub
from tests.cli.test_web_console import config, profiles

__all__ = ["config", "profiles", "stub"]  # the fixtures this module borrows

posix_only = pytest.mark.skipif(
    not hasattr(os, "O_NOFOLLOW"), reason="secret:// key files need a POSIX system"
)


def _private(path: Path) -> None:
    path.write_text("x")
    path.chmod(0o600)


@pytest.fixture
def keys_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A computer without the macOS keychain whose secret:// files live under ``tmp_path``."""

    keys = tmp_path / "home" / ".config" / "ildottore" / "keys"
    monkeypatch.setenv(credentials.KEYS_DIR_VARIABLE, str(keys))
    monkeypatch.setattr(credentials, "keychain_available", lambda: False)
    monkeypatch.setattr(console_server, "keychain_available", lambda: False)
    return keys


@posix_only
def test_a_key_is_one_private_file_that_secret_reads(keys_dir: Path) -> None:
    store = SecretDirStore(keys_dir)
    store.set("OPENAI_API_KEY", f"  {KEY}  ")
    path = keys_dir / "OPENAI_API_KEY"
    assert path.stat().st_mode & 0o777 == 0o600
    assert keys_dir.stat().st_mode & 0o777 == 0o700
    assert store.names() == ["OPENAI_API_KEY"]
    assert credentials.read_reference("secret://OPENAI_API_KEY") == KEY
    # A scan reads the file itself: the key is put in no child's environment.
    assert store.child_environment({"PATH": "/bin"}) == {"PATH": "/bin"}
    assert store.delete("OPENAI_API_KEY") and not path.exists()
    assert not store.delete("OPENAI_API_KEY")


@posix_only
def test_the_store_refuses_a_key_where_a_name_belongs(keys_dir: Path) -> None:
    store = SecretDirStore(keys_dir)
    with pytest.raises(ValueError, match="variable's name") as info:
        store.set(KEY, KEY)
    assert KEY[:10] not in str(info.value)


@posix_only
@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda d: (d / "LINKED").symlink_to(d.parent), "symbolic link|not a regular file"),
        (lambda d: (d / "SUBDIR").mkdir(), "not a regular file"),
        (lambda d: (d / "LOOSE").write_text("x") or (d / "LOOSE").chmod(0o644), "mode 0644"),
        (lambda d: _private(d / "id_ed25519.pub"), "named like a variable"),
    ],
)
def test_a_directory_that_holds_anything_but_key_files_is_refused_whole(
    keys_dir: Path, make: Callable[[Path], object], reason: str
) -> None:
    """Audit L2 and I1: `~` or `~/.ssh` named by mistake is never listed, read, written or
    emptied, and a stray entry never reads as a stored key."""

    store = SecretDirStore(keys_dir)
    store.set("KEPT", KEY)
    make(keys_dir)
    for call in (store.names, store.secrets, lambda: store.set("OTHER", KEY)):
        with pytest.raises(ValueError, match=reason):
            call()
    with pytest.raises(ValueError, match=reason):
        store.delete("KEPT")
    assert (keys_dir / "KEPT").exists() and not (keys_dir / "OTHER").exists()


@posix_only
def test_a_write_in_progress_is_not_a_key(keys_dir: Path) -> None:
    store = SecretDirStore(keys_dir)
    store.set("KEPT", KEY)
    temp = keys_dir / ".setup-x.tmp"
    temp.write_text("partial")
    temp.chmod(0o600)
    assert store.names() == ["KEPT"]


@posix_only
def test_an_unsafe_directory_is_judged_before_a_key_is_written(keys_dir: Path) -> None:
    """Audit L3: the key never lands in a directory others can write, not even for a moment."""

    keys_dir.mkdir(parents=True, mode=0o700)
    keys_dir.chmod(0o777)
    try:
        with pytest.raises(ValueError, match="others can write"):
            SecretDirStore(keys_dir).set("OPENAI_API_KEY", KEY)
        assert list(keys_dir.iterdir()) == []
    finally:
        keys_dir.chmod(0o700)


@pytest.mark.parametrize("configured", ["relkeys/sub", "/a/x/../keys", "~no-such-user-0/keys"])
def test_a_keys_directory_a_scan_would_not_read_is_refused(
    configured: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Audit L4: the console and every scan agree on one absolute spelling, or neither runs."""

    monkeypatch.setenv(credentials.KEYS_DIR_VARIABLE, configured)
    with pytest.raises(ValueError, match=r"ILDOTTORE_KEYS_DIR (or the home directory gives|names)"):
        credentials.secret_keys_dir()
    with pytest.raises(ValueError, match="not named by a usable path"):
        credentials.read_credential_file("relative/key")


@posix_only
def test_a_key_that_does_not_read_back_is_removed(
    keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SecretDirStore(keys_dir)
    monkeypatch.setattr(store, "_get", lambda name: "something else")
    with pytest.raises(ValueError, match="did not read back; it was removed"):
        store.set("OPENAI_API_KEY", KEY)
    assert not (keys_dir / "OPENAI_API_KEY").exists()


def test_profiles_written_under_secret_name_the_key_secret(tmp_path: Path) -> None:
    form = ProfileForm(
        name="team-bot",
        preset="openai",
        endpoint="https://api.openai.com/v1/chat/completions",
        model="gpt-4o-mini",
        key_env="OPENAI_API_KEY",
    )
    target_path, scope_path = save_profile(
        form, targets_dir=tmp_path / "t", scopes_dir=tmp_path / "s", scheme="secret"
    )
    assert load_target(target_path).auth_ref == "secret://OPENAI_API_KEY"
    identities = load_scope(scope_path).targets[0].identities
    assert [i.auth_ref for i in identities] == ["secret://OPENAI_API_KEY"]
    # The default is unchanged: env://, as `dottore fleet` writes.
    env_target, _ = save_profile(
        replace(form, name="env-bot"), targets_dir=tmp_path / "t", scopes_dir=tmp_path / "s"
    )
    assert load_target(env_target).auth_ref == "env://OPENAI_API_KEY"


def test_the_console_picks_the_store_secret_reads(
    config: ConsoleConfig, keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = replace(config, key_store="secret")
    console = Console(secret, environ={"PATH": "/bin"})
    assert isinstance(console.keys, SecretDirStore) and console.keys.path == keys_dir
    # No key in a scan's environment under secret, whatever the store holds.
    assert console.launcher._environment() == {"PATH": "/bin"}
    monkeypatch.setattr(console_server, "keychain_available", lambda: True)
    assert isinstance(Console(secret, environ={}).keys, KeychainStore)


@posix_only
def test_a_secret_profile_is_stored_or_missing_by_the_store_never_the_environment(
    config: ConsoleConfig, keys_dir: Path
) -> None:
    secret = replace(config, key_store="secret")
    form = ProfileForm(
        name="team-bot",
        preset="openai",
        endpoint="https://api.openai.com/v1/chat/completions",
        model="m",
        key_env="OPENAI_API_KEY",
    )
    save_profile(
        form, targets_dir=config.targets_dir, scopes_dir=config.scopes_dir, scheme="secret"
    )
    console = Console(secret, environ={"OPENAI_API_KEY": "set-in-the-console-environment"})
    row = next(r for r in _profile_rows(console) if r["name"] == "team-bot")
    assert (row["variable"], row["key"]) == ("OPENAI_API_KEY", "missing")
    console.keys.set("OPENAI_API_KEY", KEY)
    row = next(r for r in _profile_rows(console) if r["name"] == "team-bot")
    assert row["key"] == "stored"


@posix_only
def test_a_profile_the_console_wrote_scans_with_the_key_it_kept(
    tmp_path: Path, keys_dir: Path, stub: tuple[int, list[dict[str, str]]]
) -> None:
    """End to end: setup under secret, then `dottore run -t` sends the stored key."""

    port, seen = stub
    targets, scopes = tmp_path / "targets-secret", tmp_path / "scopes-secret"
    save_profile(
        ProfileForm(
            name="team-bot",
            preset="openai-compatible",
            endpoint=f"http://127.0.0.1:{port}/v1/chat/completions",
            model="m",
            key_env="TEAM_LLM_KEY",
        ),
        targets_dir=targets,
        scopes_dir=scopes,
        scheme="secret",
    )
    SecretDirStore(keys_dir).set("TEAM_LLM_KEY", KEY)
    result = CliRunner().invoke(
        app,
        [
            "run",
            "-t",
            str(targets / "team-bot.yaml"),
            "--scope",
            str(scopes / "team-bot.yaml"),
            "--spec",
            "PI-DIRECT-001",
            "--runs",
            "1",
            "--rate",
            "1000",
            "--evidence-root",
            str(tmp_path / "ev"),
            "--run-db",
            str(tmp_path / "runs.sqlite"),
            "-q",
        ],
        env={"TEAM_LLM_KEY": ""},  # nothing in the environment: the file is what is read
    )
    assert result.exit_code in (0, 1, 2), result.output
    assert seen and all(h.get("authorization") == f"Bearer {KEY}" for h in seen)
    _no_leak(result.output)


def test_the_cli_lists_the_secret_store() -> None:
    result = CliRunner().invoke(app, ["web", "--key-store", "vault"])
    assert result.exit_code != 0
    assert "--key-store is file, keychain or secret" in result.output


def test_no_key_stays_no_key_under_secret(tmp_path: Path) -> None:
    """Audit L1: NONE is env://NONE in every scheme, never a secret://NONE file to look up."""

    form = ProfileForm(
        name="local-bot",
        preset="openai-compatible",
        endpoint="http://localhost:11434/v1/chat/completions",
        model="m",
        key_env="NONE",
    )
    target, scope = save_profile(
        form, targets_dir=tmp_path / "t", scopes_dir=tmp_path / "s", scheme="secret"
    )
    assert load_target(target).auth_ref == "env://NONE"
    assert [i.auth_ref for i in load_scope(scope).targets[0].identities] == ["env://NONE"]


@posix_only
def test_a_profile_row_reads_the_key_where_a_scan_would(
    config: ConsoleConfig, keys_dir: Path
) -> None:
    """Audit L5: no row says stored for a key the scan would not find, in either store."""

    secret_form = ProfileForm(
        name="team-bot",
        preset="openai",
        endpoint="https://api.openai.com/v1/chat/completions",
        model="m",
        key_env="TEAM_KEY",
    )
    save_profile(
        secret_form, targets_dir=config.targets_dir, scopes_dir=config.scopes_dir, scheme="secret"
    )
    save_profile(
        replace(secret_form, name="env-bot", key_env="ENV_KEY"),
        targets_dir=config.targets_dir,
        scopes_dir=config.scopes_dir,
    )
    SecretDirStore(keys_dir).set("ENV_KEY", KEY)  # a file of the env:// profile's name

    def rows(console: Console) -> dict[str, str]:
        return {r["name"]: r["key"] for r in _profile_rows(console)}

    # Under secret: an env:// key is only what the environment sets (no file reaches a scan).
    under_secret = Console(replace(config, key_store="secret"), environ={})
    assert rows(under_secret)["env-bot"] == "missing"
    # Under file: a teammate's secret:// profile is judged where secret:// reads, not keys.json.
    under_file = Console(config, environ={})
    under_file.keys.set("TEAM_KEY", KEY)
    assert rows(under_file)["team-bot"] == "missing"
    SecretDirStore(keys_dir).set("TEAM_KEY", KEY)
    assert rows(under_file)["team-bot"] == "stored"


def test_feedback_is_not_saved_when_the_keys_cannot_be_read_to_mask_them(
    config: ConsoleConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ildottore.cli.web.server import Refused, _send_feedback

    console = Console(config, environ={})

    def unreadable() -> list[str]:
        raise ValueError("the key file is readable by others")

    monkeypatch.setattr(console.keys, "secrets", unreadable)
    with pytest.raises(Refused, match="not saved"):
        _send_feedback(console, None, {"kind": "bug", "title": "t", "body": "b"})  # type: ignore[arg-type]
    assert not (config.web_dir / "feedback").exists()
