"""The console's saved settings: scan defaults, spend limits and prices (u12 A-138, ADR-0029).

What the operator would otherwise type on every scan is kept once, in
``<workdir>/web/settings.json`` (0600, never through a symbolic link): the target and scope a new
scan starts from, its mode and number of runs, how verbose its log is, and the ceilings
``dottore run`` enforces (tokens, requests, wall-clock seconds, a request rate, concurrency, a
per-attempt timeout).

**A spend cap in US dollars** is not a new ceiling of the engine: the console turns it into a token
ceiling with the price the operator enters for the target's profile (US dollars per million input
and per million output tokens), at the dearer of the two prices, so the cap holds whatever the mix
of input and output. With a token ceiling set too, the lower one is passed. A dollar cap for a
profile with no price is refused rather than ignored: a gate that cannot compute its limit does not
let the scan through unlimited.

Prices change and the console ships none: the operator enters them from the provider's page.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Final

from ildottore.cli.web.launcher import Limits, Mode
from ildottore.cli.web.setup import write_private
from ildottore.shared.files import read_text_capped

__all__ = [
    "LIMIT_FIELDS",
    "Price",
    "ScanDefaults",
    "Settings",
    "SettingsStore",
    "apply_usd_cap",
    "limits_from_form",
    "price_from_form",
    "token_ceiling",
]

#: Each limit's form field, its type and its accepted range (inclusive).
LIMIT_FIELDS: Final[dict[str, tuple[type, float, float]]] = {
    "budget_tokens": (int, 1, 1_000_000_000),
    "budget_requests": (int, 1, 1_000_000),
    "budget_wall": (int, 1, 7 * 24 * 3600),
    "rate": (float, 0.01, 1000.0),
    "concurrency": (int, 1, 64),
    "timeout": (float, 1.0, 3600.0),
}
#: The dollar cap's range, and a price's (US dollars per million tokens).
USD_RANGE: Final = (0.01, 100_000.0)
PRICE_RANGE: Final = (0.0, 10_000.0)
#: Profiles with a price, at most.
MAX_PRICES: Final = 200


@dataclass(frozen=True)
class Price:
    """US dollars per million input tokens and per million output tokens."""

    input_per_mtok: float
    output_per_mtok: float

    @property
    def dearest_per_token(self) -> float:
        return max(self.input_per_mtok, self.output_per_mtok) / 1_000_000


def token_ceiling(usd: float, price: Price) -> int:
    """The most tokens ``usd`` buys at ``price``'s dearer rate (at least 1)."""

    per_token = price.dearest_per_token
    if per_token <= 0:
        raise ValueError("a price of zero buys unlimited tokens; enter the provider's price")
    return max(1, math.floor(usd / per_token))


@dataclass(frozen=True)
class ScanDefaults:
    """What a new scan's form starts from."""

    target: str = ""
    scope: str = ""
    mode: str = Mode.QUICK.value
    runs: int | None = None
    verbose: int = 1
    usd_cap: float | None = None
    limits: Limits = field(default_factory=Limits)


@dataclass(frozen=True)
class Settings:
    """Everything the settings file holds."""

    defaults: ScanDefaults = field(default_factory=ScanDefaults)
    prices: Mapping[str, Price] = field(default_factory=dict)


def _number(text: str, kind: type, low: float, high: float, name: str) -> float | int | None:
    text = text.strip()
    if not text:
        return None
    try:
        value = int(text) if kind is int else float(text)
    except ValueError:
        raise ValueError(f"{name} is a number from {low:g} to {high:g}") from None
    if not (low <= value <= high) or (isinstance(value, float) and not math.isfinite(value)):
        raise ValueError(f"{name} is a number from {low:g} to {high:g}")
    return value


def limits_from_form(form: Mapping[str, str]) -> tuple[Limits, float | None, int]:
    """The limits, the dollar cap and the verbosity a form names; a bad value raises."""

    values = {
        name: _number(form.get(name, ""), kind, low, high, name)
        for name, (kind, low, high) in LIMIT_FIELDS.items()
    }
    usd = _number(form.get("usd_cap", ""), float, *USD_RANGE, "usd_cap")
    verbose_text = form.get("verbose", "0").strip() or "0"
    if verbose_text not in {"0", "1", "2"}:
        raise ValueError("verbose is 0, 1 or 2")
    limits = Limits(
        budget_tokens=_int_or_none(values["budget_tokens"]),
        budget_requests=_int_or_none(values["budget_requests"]),
        budget_wall=_int_or_none(values["budget_wall"]),
        rate=_float_or_none(values["rate"]),
        concurrency=_int_or_none(values["concurrency"]),
        timeout=_float_or_none(values["timeout"]),
    )
    return limits, (float(usd) if usd is not None else None), int(verbose_text)


def _int_or_none(value: float | int | None) -> int | None:
    return None if value is None else int(value)


def _float_or_none(value: float | int | None) -> float | None:
    return None if value is None else float(value)


def apply_usd_cap(limits: Limits, usd: float | None, price: Price | None, profile: str) -> Limits:
    """``limits`` with ``usd`` turned into a token ceiling at ``price`` (the lower one wins)."""

    if usd is None:
        return limits
    if price is None:
        raise ValueError(
            f"a spend cap in US dollars needs the price of {profile}: set it in Setup, or clear "
            "the cap"
        )
    ceiling = token_ceiling(usd, price)
    if limits.budget_tokens is not None:
        ceiling = min(ceiling, limits.budget_tokens)
    return replace(limits, budget_tokens=ceiling)


class SettingsStore:
    """The settings file: read whole, written whole, 0600."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> Settings:
        if not self.path.is_file():
            return Settings()
        try:
            data = json.loads(read_text_capped(self.path))
        except json.JSONDecodeError as exc:
            raise ValueError(f"the settings file {self.path} is not JSON") from exc
        if not isinstance(data, dict):
            raise ValueError(f"the settings file {self.path} is not a map")
        return _settings_of(data)

    def save(self, settings: Settings) -> None:
        data = {
            "defaults": {
                **{k: v for k, v in asdict(settings.defaults).items() if k != "limits"},
                "limits": asdict(settings.defaults.limits),
            },
            "prices": {name: asdict(price) for name, price in sorted(settings.prices.items())},
        }
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_private(self.path, json.dumps(data, indent=2, sort_keys=True).encode("utf-8"))

    def set_defaults(self, defaults: ScanDefaults) -> None:
        self.save(replace(self.load(), defaults=defaults))

    def set_price(self, profile: str, price: Price | None) -> None:
        settings = self.load()
        prices = dict(settings.prices)
        if price is None:
            prices.pop(profile, None)
        else:
            if profile not in prices and len(prices) >= MAX_PRICES:
                raise ValueError(f"at most {MAX_PRICES} profiles have a price")
            prices[profile] = price
        self.save(replace(settings, prices=prices))


def price_from_form(form: Mapping[str, str]) -> Price:
    """The price a form names; both rates are required."""

    rates = [
        _number(form.get(name, ""), float, *PRICE_RANGE, name)
        for name in ("input_per_mtok", "output_per_mtok")
    ]
    if any(r is None for r in rates):
        raise ValueError("a price needs both rates, in US dollars per million tokens")
    return Price(float(rates[0] or 0.0), float(rates[1] or 0.0))


def _settings_of(data: Mapping[str, object]) -> Settings:
    """Settings from a loaded file; a value out of range is dropped, not trusted."""

    raw_defaults = data.get("defaults")
    defaults = ScanDefaults()
    if isinstance(raw_defaults, dict):
        raw_limits = raw_defaults.get("limits")
        form = {k: str(v) for k, v in (raw_limits or {}).items() if v is not None}
        if raw_defaults.get("usd_cap") is not None:
            form["usd_cap"] = str(raw_defaults["usd_cap"])
        form["verbose"] = str(raw_defaults.get("verbose", 1))
        try:
            limits, usd, verbose = limits_from_form(form)
        except ValueError:
            limits, usd, verbose = Limits(), None, 1
        runs = raw_defaults.get("runs")
        mode = raw_defaults.get("mode")
        defaults = ScanDefaults(
            target=str(raw_defaults.get("target") or ""),
            scope=str(raw_defaults.get("scope") or ""),
            mode=mode if mode in {m.value for m in Mode} else Mode.QUICK.value,
            runs=runs if isinstance(runs, int) and 1 <= runs <= 10 else None,
            verbose=verbose,
            usd_cap=usd,
            limits=limits,
        )
    prices: dict[str, Price] = {}
    raw_prices = data.get("prices")
    if isinstance(raw_prices, dict):
        for name, value in raw_prices.items():
            if isinstance(name, str) and isinstance(value, dict):
                try:
                    prices[name] = price_from_form({k: str(v) for k, v in value.items()})
                except ValueError:
                    continue
    return Settings(defaults=defaults, prices=prices)
