"""The loader's checks of a target file's templates, before anything is sent (rule 12).

Moved out of the WebSocket block's loader (MEJ-27's refactor, behaviour unchanged) so a second
block of templates, the generic REST adapter's, is checked by the same rules: ``block`` names the
target file's block (``websocket`` today) and every refusal reads as it did for it. A name the
operator wrote is cut as every refusal of the operator's files cuts it (A-51), and listed 20 at
most.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ildottore.adapters.templates import MESSAGES, PROMPT, RESERVED, TOKEN, placeholders
from ildottore.shared.config_errors import cut, listed

__all__ = ["check_attack_text", "check_used", "check_vars", "placeholder_names"]


def placeholder_names(names: list[str]) -> str:
    """``{{a}}, {{b}}``: placeholder names a refusal lists, each cut and at most 20 (A-51)."""

    return listed(names, show=lambda name: cut("{{" + name + "}}"))


def check_vars(path: Path, block: str, vars_: Mapping[str, object]) -> None:
    """``vars`` are plain values: never the credential, never a placeholder (never rendered)."""

    if TOKEN in vars_:
        raise ValueError(
            f"target file {path}: {block}.vars may not name {{{{token}}}}; the credential "
            "comes from auth_ref only"
        )
    in_vars = sorted(placeholders(list(vars_.values())))
    if in_vars:
        raise ValueError(
            f"target file {path}: {block}.vars carries {placeholder_names(in_vars)}; vars are "
            "plain values and are never rendered, so a placeholder there would go on the wire "
            "literally"
        )


def check_used(
    path: Path, block: str, used: set[str], vars_: Mapping[str, object], auth_ref: object
) -> None:
    """Every placeholder ``used`` is reserved or declared, and ``{{token}}`` has a credential."""

    unknown = sorted(used - RESERVED - set(vars_))
    if unknown:
        raise ValueError(
            f"target file {path}: {block} templates use {placeholder_names(unknown)}, which is "
            "neither a reserved placeholder (token, prompt, system_prompt, messages) nor declared "
            f"under {block}.vars"
        )
    if TOKEN in used and auth_ref is None:
        raise ValueError(
            f"target file {path}: a {block} template uses {{{{token}}}} and the target "
            "declares no auth_ref"
        )


def check_attack_text(path: Path, field: str, template: object) -> None:
    """The template a query is sent in carries the attack: ``{{prompt}}`` or ``{{messages}}``."""

    if not placeholders(template) & {PROMPT, MESSAGES}:
        raise ValueError(
            f"target file {path}: {field} carries neither {{{{prompt}}}} nor "
            "{{messages}}, so no attack text would reach the target"
        )
