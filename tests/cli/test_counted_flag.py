"""The counted ``-v`` flag starts on every typer the package allows (typer 0.29, 2026-12-09).

typer 0.29 reworked its core: an option takes no ``click_type`` and has no ``.type``, and
``cli/app.py`` built one at import, so a fresh install of ``dottore`` died with a ``TypeError``
before any command ran. ``_counted()`` now reads which typer it has off ``typer.Option``'s
signature; both branches are driven here, whichever typer is installed;
``tests/cli/test_run_store_errors.py`` checks the help the installed one shows.
"""

from __future__ import annotations

import inspect
from typing import Any

import pytest
import typer

from ildottore.cli import app as app_mod


def test_the_counted_flag_counts() -> None:
    options = app_mod._counted()
    assert options["count"] is True
    assert ("click_type" in options) != ("metavar" in options)


def test_a_typer_without_click_type_gets_an_empty_metavar(monkeypatch: pytest.MonkeyPatch) -> None:
    real = inspect.signature(typer.Option)
    params = [p for name, p in real.parameters.items() if name != "click_type"]

    def option(*args: Any, **kwargs: Any) -> Any:  # pragma: no cover - never called
        raise AssertionError

    option.__signature__ = real.replace(parameters=params)  # type: ignore[attr-defined]
    monkeypatch.setattr(app_mod.typer, "Option", option)
    assert app_mod._counted() == {"count": True, "metavar": ""}
