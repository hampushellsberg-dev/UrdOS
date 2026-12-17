# SPDX-License-Identifier: GPL-3.0-or-later
# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

"""urdos-build: the configuration, read from TOML and held value by value to its specification.

Every value the file may hold is named in SCHEMA below with the clause it is held to. A key the schema does not name is
refused (a value mistyped would otherwise be dropped without a word), and so is a value the card's specification or this
card does not allow; every refusal names where it is in the file, what is wrong and the clause. Two kinds are kept apart:
"refused" (a clause or the card's own check forbids the value) and "not built" (the specification allows it, this card has
no place for it yet). A build with any refusal writes nothing.
"""
from __future__ import annotations

import pathlib
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any

FORMAT = 1


@dataclass(frozen=True)
class Refusal:
    where: str
    what: str
    clause: str
    kind: str = "refused"  # or "not built"

    def __str__(self) -> str:
        return f"{self.kind}: {self.where}: {self.what} ({self.clause})"


class Refused(Exception):
    def __init__(self, refusals: list[Refusal]):
        super().__init__("\n".join(str(r) for r in refusals))
        self.refusals = refusals


@dataclass
class Checker:
    """Collects refusals while a configuration is read; `base` is the folder relative paths are taken from."""
    base: pathlib.Path
    refusals: list[Refusal] = field(default_factory=list)

    def refuse(self, where: str, what: str, clause: str, kind: str = "refused") -> None:
        self.refusals.append(Refusal(where, what, clause, kind))

    def path(self, where: str, value: Any, clause: str = "urdos-build: a file the user supplies") -> pathlib.Path | None:
        if not isinstance(value, str) or not value:
            self.refuse(where, "is no file name", clause)
            return None
        p = pathlib.Path(value).expanduser()
        p = p if p.is_absolute() else self.base / p
        if not p.is_file():
            self.refuse(where, f"names no file ({p})", clause)
            return None
        return p


# ---- small readers ----

def hex_octets(c: Checker, where: str, value: Any, sizes: range | tuple[int, ...], clause: str) -> bytes | None:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9A-Fa-f]{2})*", value):
        c.refuse(where, "is no even run of hexadecimal digits", clause)
        return None
    octets = bytes.fromhex(value)
    if len(octets) not in sizes:
        c.refuse(where, f"has {len(octets)} octets, not {describe(sizes)}", clause)
        return None
    return octets


def describe(sizes: range | tuple[int, ...]) -> str:
    if isinstance(sizes, range):
        return f"{sizes.start} to {sizes.stop - 1}"
    return " or ".join(str(s) for s in sizes)


def integer(c: Checker, where: str, value: Any, low: int, high: int, clause: str) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        c.refuse(where, f"is not a whole number of {low} to {high}", clause)
        return None
    return value


def boolean(c: Checker, where: str, value: Any, clause: str) -> bool | None:
    if not isinstance(value, bool):
        c.refuse(where, "is not true or false", clause)
        return None
    return value


def choice(c: Checker, where: str, value: Any, choices: dict[str, Any] | tuple[str, ...], clause: str) -> Any:
    if not isinstance(value, str) or value not in choices:
        c.refuse(where, f"is none of {', '.join(sorted(choices))}", clause)
        return None
    return choices[value] if isinstance(choices, dict) else value


# RFC 1035 clause 2.3.4 ("labels 63 octets or less", "names 255 octets or less") and clause 2.3.1's preferred syntax
# (letters, digits, hyphen; a letter or digit at each end of a label).
FQDN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def fqdn(c: Checker, where: str, value: Any, clause: str) -> str | None:
    if not isinstance(value, str) or not value:
        c.refuse(where, "is no FQDN", clause)
        return None
    labels = value.rstrip(".").split(".")
    if len(value.encode("ascii", "replace")) > 255 or len(labels) < 2 or not all(FQDN_LABEL.fullmatch(lab) for lab in labels):
        c.refuse(where, f"{value!r} is no FQDN: labels of letters, digits and hyphens, 63 octets each, 255 in all, "
                        "at least two (RFC 1035 clauses 2.3.1 and 2.3.4)", clause)
        return None
    return value


def known_keys(c: Checker, where: str, table: Any, allowed: set[str], clause: str = "urdos-build's configuration format, "
               "site-docs/configuration/urdos-build.md") -> dict[str, Any]:
    if not isinstance(table, dict):
        c.refuse(where, "is no table", clause)
        return {}
    for key in table:
        if key not in allowed:
            c.refuse(f"{where}.{key}" if where else key, "is no key of this table", clause)
    return table


def load(path: pathlib.Path) -> tuple[dict[str, Any], Checker]:
    """A configuration file read; a file that does not read or is no TOML is a refusal, not a traceback."""
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except OSError as error:
        raise Refused([Refusal(str(path), f"does not read: {error.strerror}", "urdos-build")]) from None
    except tomllib.TOMLDecodeError as error:
        raise Refused([Refusal(str(path), f"is no TOML: {error}", "TOML v1.0.0")]) from None
    return data, Checker(base=path.resolve().parent)


def loads(text: str, base: pathlib.Path) -> tuple[dict[str, Any], Checker]:
    """A configuration given as text (the GUI's editor, a pipe); relative paths are taken from `base`."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise Refused([Refusal("<text>", f"is no TOML: {error}", "TOML v1.0.0")]) from None
    return data, Checker(base=base.resolve())
