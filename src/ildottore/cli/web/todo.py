"""The console's TODO page: the operator's own list and the console's roadmap (u12 A-138).

The list is the operator's: items added, ticked and deleted in the browser, kept in
``<workdir>/web/todo.json`` (0600). A new list starts with the console's open decisions so it is
not empty on the first visit. The roadmap is read-only: what the console does and what is still
open (OD-78), as this version ships it.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from ildottore.cli.web.setup import write_private
from ildottore.shared.files import read_text_capped

__all__ = ["ROADMAP", "TodoItem", "TodoStore"]

MAX_ITEMS: Final = 200
MAX_TEXT: Final = 300
_ID: Final = re.compile(r"[0-9a-f]{8}")

#: The roadmap, by i18n key and state: done in this version, or open (OD-78, the owner's call).
ROADMAP: Final = (
    ("roadmap.runs", "done"),
    ("roadmap.scan", "done"),
    ("roadmap.setup", "done"),
    ("roadmap.settings", "done"),
    ("roadmap.live", "done"),
    ("roadmap.schedules", "done"),
    ("roadmap.feedback", "done"),
    ("roadmap.statuses", "open"),
    ("roadmap.team", "open"),
    ("roadmap.keychain", "open"),
    ("roadmap.mcp", "open"),
)

#: The items a new list starts with: the open part of the roadmap.
SEED: Final = tuple(key for key, state in ROADMAP if state == "open")


@dataclass(frozen=True)
class TodoItem:
    item_id: str
    text: str
    done: bool = False
    created: str = ""


class TodoStore:
    """The list file: read whole, written whole, 0600."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self, seed: tuple[str, ...] = ()) -> list[TodoItem]:
        """The list; a list never written starts with ``seed`` (written then)."""

        if not self.path.is_file():
            items = [self._item(text) for text in seed]
            if items:
                self._save(items)
            return items
        try:
            data = json.loads(read_text_capped(self.path))
        except json.JSONDecodeError as exc:
            raise ValueError(f"the TODO file {self.path} is not JSON") from exc
        if not isinstance(data, list):
            raise ValueError(f"the TODO file {self.path} is not a list")
        items = []
        for raw in data:
            if (
                isinstance(raw, dict)
                and isinstance(raw.get("item_id"), str)
                and _ID.fullmatch(raw["item_id"])
                and isinstance(raw.get("text"), str)
            ):
                items.append(
                    TodoItem(
                        item_id=raw["item_id"],
                        text=raw["text"][:MAX_TEXT],
                        done=raw.get("done") is True,
                        created=str(raw.get("created") or ""),
                    )
                )
        return items

    def add(self, text: str) -> TodoItem:
        text = " ".join(text.split())
        if not text or len(text) > MAX_TEXT:
            raise ValueError(f"an item is 1 to {MAX_TEXT} characters")
        items = self.load()
        if len(items) >= MAX_ITEMS:
            raise ValueError(f"at most {MAX_ITEMS} items; delete some first")
        item = self._item(text)
        self._save([*items, item])
        return item

    def toggle(self, item_id: str) -> bool:
        items = self.load()
        found = False
        for index, item in enumerate(items):
            if item.item_id == item_id:
                items[index] = replace(item, done=not item.done)
                found = True
        if found:
            self._save(items)
        return found

    def delete(self, item_id: str) -> bool:
        items = self.load()
        kept = [i for i in items if i.item_id != item_id]
        if len(kept) == len(items):
            return False
        self._save(kept)
        return True

    @staticmethod
    def _item(text: str) -> TodoItem:
        return TodoItem(
            item_id=secrets.token_hex(4),
            text=text,
            created=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )

    def _save(self, items: list[TodoItem]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_private(self.path, json.dumps([asdict(i) for i in items], indent=2).encode("utf-8"))
