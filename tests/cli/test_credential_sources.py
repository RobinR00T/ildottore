"""A credential kept out of the environment: ``file://`` and ``keychain://`` (u12 A-145, MEJ-29).

``AGENTS.md`` §3 says a secret does not belong in a plain environment variable; until A-145 an
``auth_ref`` could name nothing else. These tests pin what the two new schemes read, what they
refuse before anything is sent, and that no refusal quotes a credential.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from ildottore.cli import credentials, wiring
from ildottore.redactor import Redactor
from ildottore.shared.credential_refs import (
    MAX_FILE_REFERENCE_CHARS,
    reference_shape_problem,
)
from tests.cli.test_credential_variables import KEY, _files, _no_leak, _run, stub

__all__ = ["stub"]  # the loopback endpoint fixture, re-used

posix_only = pytest.mark.skipif(
    not hasattr(os, "O_NOFOLLOW"), reason="file:// credentials need a POSIX system"
)
as_root = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads any mode"
)


def _key_file(directory: Path, text: str = KEY + "\n", mode: int = 0o600) -> Path:
    path = directory / "key"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


# --- the shape of a reference (shared, no I/O) ----------------------------------------------


@pytest.mark.parametrize(
    ("ref", "reason"),
    [
        ("file://relative/key", "absolute path"),
        ("file://host/key", "absolute path"),
        ("file:///a/../etc/key", "'..' segment"),
        ("file:///a/\nkey", "control character"),
        ("file:///" + "a" * MAX_FILE_REFERENCE_CHARS, "at most"),
        (f"keychain://{KEY}", "letters, digits and _"),
        ("keychain://", "letters, digits and _"),
    ],
)
def test_a_reference_that_can_name_no_credential_is_refused_by_shape(ref: str, reason: str) -> None:
    problem = reference_shape_problem(ref)
    assert problem is not None and reason in problem
    assert KEY[:10] not in problem


@pytest.mark.parametrize(
    "ref", ["file:///home/me/.keys/openai", "keychain://OPENAI_API_KEY", "env://X", "vault://x"]
)
def test_a_well_formed_reference_and_other_schemes_are_not_this_question(ref: str) -> None:
    assert reference_shape_problem(ref) is None


# --- file:// --------------------------------------------------------------------------------


@posix_only
def test_a_private_file_is_read_stripped_and_masked_by_value(
    tmp_path: Path, no_known_secrets: None
) -> None:
    path = _key_file(tmp_path)
    assert wiring.resolve_auth_ref(f"file://{path}") == KEY
    # Registered with the redactor before it was returned, as an environment variable's is.
    assert KEY not in Redactor().redact_text(f"httpx said: Bearer {KEY}")


@posix_only
@as_root
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o620, 0o602])
def test_a_file_others_can_read_or_write_is_refused_without_reading_it(
    tmp_path: Path, mode: int
) -> None:
    path = _key_file(tmp_path, mode=mode)
    problem = credentials.reference_problem(f"file://{path}")
    assert problem is not None and f"mode {mode:04o}" in problem and "chmod 600" in problem
    with pytest.raises(ValueError, match="can be read or written by others") as info:
        wiring.resolve_auth_ref(f"file://{path}")
    assert KEY[:10] not in str(info.value)


@posix_only
def test_a_symbolic_link_a_directory_a_fifo_and_a_missing_file_are_refused(
    tmp_path: Path,
) -> None:
    real = _key_file(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(real)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    cases = {
        link: "symbolic link",
        tmp_path: "not a regular file",
        fifo: "not a regular file",  # opened without blocking: never waited on
        tmp_path / "absent": "does not exist",
    }
    for path, reason in cases.items():
        assert reason in (credentials.reference_problem(f"file://{path}") or ""), path
        with pytest.raises(ValueError) as info:
            wiring.resolve_auth_ref(f"file://{path}")
        assert KEY[:10] not in str(info.value)


@posix_only
def test_a_symbolic_link_is_refused_at_read_time_too(tmp_path: Path) -> None:
    """The read opens with ``O_NOFOLLOW``: a link swapped in after the check is not followed."""

    link = tmp_path / "link"
    link.symlink_to(_key_file(tmp_path))
    with pytest.raises(ValueError, match="symbolic link"):
        credentials.read_reference(f"file://{link}")


@posix_only
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("x" * (credentials.MAX_CREDENTIAL_BYTES + 1), "over 16,384 bytes"),
        ("   \n", "is empty"),
        (KEY[:20] + "\n" + KEY[20:], "control character"),
    ],
)
def test_an_oversized_empty_or_multi_line_file_is_refused_unquoted(
    tmp_path: Path, text: str, reason: str
) -> None:
    path = _key_file(tmp_path, text=text)
    with pytest.raises(ValueError, match=reason) as info:
        wiring.resolve_auth_ref(f"file://{path}")
    assert KEY[:10] not in str(info.value)


@posix_only
def test_bytes_that_are_not_utf8_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "key"
    path.write_bytes(b"\xff\xfe" + KEY.encode())
    path.chmod(0o600)
    with pytest.raises(ValueError, match="not UTF-8"):
        wiring.resolve_auth_ref(f"file://{path}")


def test_an_unsupported_scheme_names_the_four_supported_ones() -> None:
    with pytest.raises(
        ValueError, match="env://, file://, keychain:// and secret:// are supported"
    ):
        wiring.resolve_auth_ref("vault://kv/live")


# --- keychain:// (a fake `security`, never the real keychain) --------------------------------


@pytest.fixture
def keychain(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[list[str]]]:
    """A keychain holding ``OPENAI_API_KEY``; records every argv it is run with."""

    calls: list[list[str]] = []

    def fake(argv: list[str], stdin: str | None) -> tuple[int, str]:
        calls.append(argv)
        assert stdin is None and KEY not in " ".join(argv)
        held = argv[argv.index("-a") + 1] == "OPENAI_API_KEY"
        if not held:
            return 44, ""
        return 0, (KEY + "\n") if "-w" in argv else "attributes\n"

    monkeypatch.setattr(credentials, "keychain_available", lambda: True)
    monkeypatch.setattr(credentials, "run_security", fake)
    yield calls


def test_a_keychain_entry_is_read_through_the_fixed_tool(
    keychain: list[list[str]], no_known_secrets: None
) -> None:
    assert wiring.resolve_auth_ref("keychain://OPENAI_API_KEY") == KEY
    assert keychain == [
        [
            credentials.SECURITY,
            "find-generic-password",
            "-s",
            "ildottore",
            "-a",
            "OPENAI_API_KEY",
            "-w",
        ]
    ]
    assert KEY not in Redactor().redact_text(KEY)


def test_a_missing_keychain_entry_is_refused_and_its_presence_asked_without_the_password(
    keychain: list[list[str]],
) -> None:
    with pytest.raises(ValueError, match="holds no entry OTHER_KEY"):
        wiring.resolve_auth_ref("keychain://OTHER_KEY")
    keychain.clear()
    assert "does not hold" in (credentials.reference_problem("keychain://OTHER_KEY") or "")
    assert credentials.reference_problem("keychain://OPENAI_API_KEY") is None
    # The presence check never asks for the password.
    assert keychain and all("-w" not in argv for argv in keychain)


def test_keychain_is_refused_where_there_is_no_macos_keychain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(credentials, "keychain_available", lambda: False)
    with pytest.raises(ValueError, match="needs the macOS keychain"):
        wiring.resolve_auth_ref("keychain://OPENAI_API_KEY")
    assert "no macOS keychain" in (credentials.reference_problem("keychain://OPENAI_API_KEY") or "")


# --- the loaders and a live run ------------------------------------------------------------


@pytest.mark.parametrize("ref", ["file://relative/key", f"keychain://{KEY}"])
def test_a_target_file_reference_of_the_wrong_shape_is_refused_unquoted(
    tmp_path: Path, ref: str
) -> None:
    _files(tmp_path, 9, target_ref=ref, identities=(("default", "env://NONE"),))
    result = _run(tmp_path, "--dry-run")
    assert result.exit_code == 3, result.output
    assert "'auth_ref': a " in result.output and "(not shown here)" in result.output
    _no_leak(result.output)


@pytest.mark.parametrize("ref", ["file://relative/key", f"keychain://{KEY}"])
def test_a_scope_identity_reference_of_the_wrong_shape_is_refused_unquoted(
    tmp_path: Path, ref: str
) -> None:
    _files(tmp_path, 9, target_ref=None, identities=(("default", ref),))
    result = _run(tmp_path, "--dry-run")
    assert result.exit_code == 3, result.output
    assert "identity 'default': auth_ref: a " in result.output.replace("\n", "")
    _no_leak(result.output)


@posix_only
def test_a_live_run_sends_the_file_credential(
    tmp_path: Path, stub: tuple[int, list[dict[str, str]]]
) -> None:
    port, seen = stub
    ref = f"file://{_key_file(tmp_path)}"
    _files(tmp_path, port, target_ref=ref, identities=(("default", ref),))
    result = _run(tmp_path)
    assert result.exit_code in (0, 1, 2), result.output
    assert seen and all(h.get("authorization") == f"Bearer {KEY}" for h in seen)
    _no_leak(result.output)


@posix_only
@as_root
def test_a_live_run_refuses_a_readable_file_before_sending_anything(
    tmp_path: Path, stub: tuple[int, list[dict[str, str]]]
) -> None:
    port, seen = stub
    ref = f"file://{_key_file(tmp_path, mode=0o644)}"
    _files(tmp_path, port, target_ref=ref, identities=(("default", ref),))
    result = _run(tmp_path)
    assert result.exit_code == 3, result.output
    assert "names a file that can be read or written by others" in result.output.replace("\n", "")
    assert seen == []
    _no_leak(result.output)


@posix_only
def test_a_dry_run_warns_about_a_missing_file_and_goes_on(
    tmp_path: Path, stub: tuple[int, list[dict[str, str]]]
) -> None:
    port, seen = stub
    ref = f"file://{tmp_path / 'absent'}"
    _files(tmp_path, port, target_ref=ref, identities=(("default", ref),))
    result = _run(tmp_path, "--dry-run")
    assert result.exit_code == 0, result.output
    assert "names a file that does not exist" in result.output.replace("\n", "")
    assert seen == []


def test_the_web_console_keychain_reads_through_the_same_code() -> None:
    """One way to ask ``security`` for a key: the console's store and ``keychain://`` share it."""

    from ildottore.cli.web import keychain as console

    assert console.SECURITY is credentials.SECURITY and console.SERVICE == credentials.SERVICE
    assert console.keychain_available is credentials.keychain_available
    assert sys.modules["ildottore.cli.credentials"] is credentials


# --- the A-145 pre-merge audit -------------------------------------------------------------


@posix_only
@as_root
def test_a_directory_others_can_write_is_refused_unless_sticky(tmp_path: Path) -> None:
    """LOW 2: another user who can write a directory on the way could swap it for a link."""

    shared = tmp_path / "shared"
    shared.mkdir()
    key = _key_file(shared)
    shared.chmod(0o777)
    try:
        problem = credentials.reference_problem(f"file://{key}")
        assert problem is not None and "lies under a directory others can write" in problem
        shared.chmod(0o1777)  # sticky, as /tmp: no one else can rename or replace our entry
        assert credentials.reference_problem(f"file://{key}") is None
    finally:
        shared.chmod(0o700)


@posix_only
def test_a_directory_link_of_the_user_is_followed_and_where_it_leads_is_judged(
    tmp_path: Path,
) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    _key_file(real)
    (tmp_path / "via").symlink_to(real)
    assert credentials.read_reference(f"file://{tmp_path / 'via' / 'key'}") == KEY + "\n"


@posix_only
def test_a_link_another_user_owns_on_the_way_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The chain of LOW 2: a link planted by someone else is never followed."""

    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    _key_file(real)
    via = tmp_path / "via"
    via.symlink_to(real)
    planted = os.lstat(via).st_ino
    lstat = os.stat

    def foreign(path: object, *args: object, **kwargs: object) -> os.stat_result:
        info = lstat(path, *args, **kwargs)  # type: ignore[arg-type]
        if info.st_ino != planted:
            return info
        fields = list(info)
        fields[4] = info.st_uid + 1  # st_uid: someone else's link
        return os.stat_result(fields)

    monkeypatch.setattr(credentials.os, "stat", foreign)
    problem = credentials.reference_problem(f"file://{via / 'key'}")
    assert problem is not None and "symbolic link another user owns" in problem


@posix_only
def test_a_device_is_refused_before_it_is_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    """INFO 6: a device node's type is read from its status; ``open`` is never called on it."""

    opened: list[object] = []
    real_open = os.open

    def spy(path: object, *args: object, **kwargs: object) -> int:
        opened.append(path)
        return real_open(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(credentials.os, "open", spy)
    assert "not a regular file" in (credentials.reference_problem("file:///dev/null") or "")
    assert "null" not in opened


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS keeps ACLs outside the mode bits")
def test_a_macos_acl_that_lets_others_read_is_refused(tmp_path: Path) -> None:
    """LOW 1: ``chmod +a "everyone allow read"`` leaves the mode at 0600."""

    import subprocess

    key = _key_file(tmp_path)
    assert credentials.reference_problem(f"file://{key}") is None
    subprocess.run(  # noqa: S603 - a fixed binary and argv
        ["/bin/chmod", "+a", "everyone allow read", str(key)], check=True
    )
    problem = credentials.reference_problem(f"file://{key}")
    assert problem is not None and "access control list" in problem
    with pytest.raises(ValueError, match="access control list"):
        wiring.resolve_auth_ref(f"file://{key}")


@pytest.mark.parametrize("ref", ["file:///a//key", "file:///a/./key", "file:///a/key/"])
def test_one_file_has_one_spelling(ref: str) -> None:
    """INFO 5: the scope matches references by exact text, so a second spelling is refused."""

    assert "empty, '.' or '..' segment" in (reference_shape_problem(ref) or "")


def test_a_credential_is_never_read_for_a_target_the_scope_does_not_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LOW 3: fail closed, before any file or keychain is touched."""

    from ildottore.policy.scope import load_scope
    from ildottore.shared.models import Target

    _files(tmp_path, 9, target_ref=None, identities=(("default", "env://NONE"),))
    scope = load_scope(tmp_path / "scope.yaml")
    monkeypatch.setattr(wiring, "read_reference", lambda *_a, **_k: pytest.fail("read"))
    stranger = Target(id="stranger", type="chatbot", auth_ref="file:///home/me/.ssh/key")
    with pytest.raises(ValueError, match="'stranger' is not in the scope"):
        wiring._authorized_api_key(scope, stranger)
    with pytest.raises(ValueError, match="not in the scope"):
        wiring.check_target_credential(scope, stranger, sends=False)
    wiring._authorize_credential(
        scope, Target(id="stranger", type="chatbot", auth_ref="env://NONE")
    )


@posix_only
def test_a_key_nothing_will_send_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LOW 4: an offline mock or a stdio server is sent no key, so none is read."""

    from ildottore.policy.scope import load_scope
    from ildottore.shared.models import Target

    ref = f"file://{_key_file(tmp_path)}"
    _files(tmp_path, 9, target_ref=ref, identities=(("default", ref),))
    scope = load_scope(tmp_path / "scope.yaml")
    monkeypatch.setattr(wiring, "read_reference", lambda *_a, **_k: pytest.fail("read"))
    wiring.check_target_credential(
        scope, Target(id="stub", type="chatbot", auth_ref=ref), sends=False
    )


def test_keychain_output_that_is_not_utf8_is_refused_unquoted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """INFO 7: the decoder's message would quote the byte."""

    import subprocess

    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess([], 0, stdout=b"sk-\xff-secret\n", stderr=b"")

    monkeypatch.setattr(credentials.subprocess, "run", fake_run)
    with pytest.raises(ValueError, match="not UTF-8") as info:
        credentials.run_security([credentials.SECURITY], None)
    assert "0xff" not in str(info.value) and info.value.__cause__ is None


def test_a_keychain_that_does_not_answer_is_a_problem_not_an_abort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """INFO 8: a locked keychain timing out makes a dry run warn, not stop."""

    def silent(_argv: list[str], _stdin: str | None) -> tuple[int, str]:
        raise ValueError("the keychain did not answer: TimeoutExpired")

    monkeypatch.setattr(credentials, "keychain_available", lambda: True)
    problem = credentials.reference_problem("keychain://OPENAI_API_KEY", runner=silent)
    assert problem == ("names a keychain entry, and the keychain did not answer: TimeoutExpired")


@posix_only
def test_a_read_refusal_names_the_reference(tmp_path: Path) -> None:
    """INFO 9: with several identities the operator learns which one failed."""

    ref = f"file://{tmp_path / 'absent'}"
    with pytest.raises(ValueError) as info:
        wiring.resolve_auth_ref(ref)
    assert str(info.value) == f"auth_ref '{ref}': the credential file does not exist"


# --- secret://: one name in a shared scope, each analyst's own store ------------------------


def _keys_dir(root: Path, monkeypatch: pytest.MonkeyPatch, text: str = KEY + "\n") -> Path:
    keys = root / "keys"
    keys.mkdir(mode=0o700, parents=True)
    _key_file(keys, text=text).rename(keys / "OPENAI_API_KEY")
    monkeypatch.setenv(credentials.KEYS_DIR_VARIABLE, str(keys))
    monkeypatch.setattr(credentials, "keychain_available", lambda: False)
    return keys


@posix_only
def test_secret_reads_the_key_file_where_there_is_no_keychain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_known_secrets: None
) -> None:
    _keys_dir(tmp_path, monkeypatch)
    assert wiring.resolve_auth_ref("secret://OPENAI_API_KEY") == KEY
    assert credentials.reference_problem("secret://OPENAI_API_KEY") is None
    assert KEY not in Redactor().redact_text(KEY)


@posix_only
def test_secret_key_files_get_every_file_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = _keys_dir(tmp_path, monkeypatch)
    problem = credentials.reference_problem("secret://OTHER_KEY")
    assert problem == f"names the key file {keys / 'OTHER_KEY'}, which does not exist"
    if os.geteuid() != 0:
        (keys / "OPENAI_API_KEY").chmod(0o644)
        assert "chmod 600" in (credentials.reference_problem("secret://OPENAI_API_KEY") or "")
        with pytest.raises(ValueError, match="can be read or written by others") as info:
            wiring.resolve_auth_ref("secret://OPENAI_API_KEY")
        assert KEY[:10] not in str(info.value)


def test_secret_uses_the_keychain_where_there_is_one(keychain: list[list[str]]) -> None:
    assert wiring.resolve_auth_ref("secret://OPENAI_API_KEY") == KEY
    assert keychain[-1][-3:] == ["-a", "OPENAI_API_KEY", "-w"]
    assert "does not hold" in (credentials.reference_problem("secret://OTHER_KEY") or "")


def test_the_keys_directory_defaults_under_the_home_and_moves_with_its_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(credentials.KEYS_DIR_VARIABLE, raising=False)
    assert credentials.secret_keys_dir() == Path.home() / ".config" / "ildottore" / "keys"
    monkeypatch.setenv(credentials.KEYS_DIR_VARIABLE, "relative/keys")
    monkeypatch.setattr(credentials, "keychain_available", lambda: False)
    problem = credentials.reference_problem("secret://OPENAI_API_KEY")
    assert problem is not None and "ILDOTTORE_KEYS_DIR" in problem and "absolute path" in problem


@pytest.mark.parametrize("ref", [f"secret://{KEY}", "secret://../x", "secret://"])
def test_a_secret_name_of_the_wrong_shape_is_refused_unquoted(ref: str) -> None:
    problem = reference_shape_problem(ref)
    assert problem is not None and "secret:// name" in problem and KEY[:10] not in problem


@posix_only
def test_one_shared_scope_sends_each_analysts_own_key(
    tmp_path: Path, stub: tuple[int, list[dict[str, str]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The point of secret://: the same scope and target files, two analysts, two keys."""

    port, seen = stub
    _files(
        tmp_path,
        port,
        target_ref="secret://OPENAI_API_KEY",
        identities=(("default", "secret://OPENAI_API_KEY"),),
    )
    shared = {name: (tmp_path / name).read_text() for name in ("scope.yaml", "target.yaml")}
    for analyst, key in (("ana", "sk-ana-" + KEY[7:]), ("luis", "sk-luis-" + KEY[8:])):
        seen.clear()
        _keys_dir(tmp_path / analyst, monkeypatch, text=key + "\n")
        result = _run(tmp_path)
        assert result.exit_code in (0, 1, 2), result.output
        assert seen and all(h.get("authorization") == f"Bearer {key}" for h in seen)
        assert {n: (tmp_path / n).read_text() for n in shared} == shared


def test_no_home_directory_is_a_problem_not_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    def homeless() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.delenv(credentials.KEYS_DIR_VARIABLE, raising=False)
    monkeypatch.setattr(credentials.Path, "home", homeless)
    monkeypatch.setattr(credentials, "keychain_available", lambda: False)
    problem = credentials.reference_problem("secret://OPENAI_API_KEY")
    assert problem == "names a key file, and there is no home directory; set ILDOTTORE_KEYS_DIR"
    with pytest.raises(ValueError, match="no home directory"):
        wiring.resolve_auth_ref("secret://OPENAI_API_KEY")
