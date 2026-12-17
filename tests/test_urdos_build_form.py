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

"""The fields of urdos-build's window (tools/urdos_build/form.py) and the change of one setting in a file's text
(tools/urdos_build/tomledit.py). test_urdos_build_form.py, with no argument.

- The fields are the keys the reader takes, table by table and in both directions: what plan.py and ipae.py hand to
  known_keys is recorded while they read configurations that reach every table, and a key has a field or a reason in
  form.NO_FIELD.
- A default shown is the plan's: a configuration with the key left out and one with the default written read the same.
- A change reads back as the change and nothing else, and the file's comments stay, for every field of the form.
"""
from __future__ import annotations

import copy
import pathlib
import re
import sys
import tomllib

TREE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TREE / "tools"))
from urdos_build import api, config, form, ipae, plan, tomledit  # noqa: E402

checks = failures = 0


def check(ok: bool, what: str, more: str = "") -> None:
    global checks, failures
    checks += 1
    if not ok:
        failures += 1
        print(f"FAILED: {what}" + (f": {more}" if more else ""))


KEY = {"key_version": "30", "key_identifier": "01", "components": [{"type": "88", "data": "00" * 16}]}
WHOLE = {
    "format": 1, "board": {}, "os": {"keys": {"operational": "a.pem", "root": "b.pem", "make": True}},
    "identity": {"form": "make", "number": 1, "ci": [], "nist": {}, "brp": {}, "ecasd": {}},
    "isd_r": {"rat": [{"operators": [{"mcc_mnc": "EEEEEE"}]}], "eim": [{"eim_id": "1"}], "keys": [KEY]},
    "isd_a": {"keys": [KEY]}, "ipae": {}, "profile": {}, "store": {}, "hpsim": {},
}
# Defaults the card has and the plan does not name: the image tool's and the core's (ports/host/slot.c, register page UX-05).
CARD_DEFAULTS = {"isd_r.fault_limit", "isd_r.key_dek_policy", "isd_r.eim_inject_port", "isd_a.life_cycle", "hpsim.poll_interval"}


def read(values: dict) -> tuple[plan.Plan, list[str]]:
    c = config.Checker(base=pathlib.Path("/nonexistent"))
    return plan.read(copy.deepcopy(values), c), [str(r) for r in c.refusals]


def tables() -> dict[str, set[str]]:
    """Each table's keys, as the reader hands them to known_keys."""
    out: dict[str, set[str]] = {}
    real = config.known_keys

    def spy(c, where, table, allowed, *rest):  # noqa: ANN001, ANN202
        out.setdefault(re.sub(r"\[\d+\]", "[]", where), set()).update(allowed)
        return real(c, where, table, allowed, *rest)
    plan.known_keys = ipae.known_keys = spy
    try:
        for kind in ("make", "import", "card"):
            read({**WHOLE, "identity": {**WHOLE["identity"], "form": kind}})
    finally:
        plan.known_keys = ipae.known_keys = real
    return out


def test_fields() -> None:
    taken = tables()
    places = form.places()
    for table, keys in sorted(taken.items()):
        for key in sorted(keys):
            place = f"{table}.{key}" if table else key
            inner = any(p.startswith((place + ".", place + "[]")) for p in places)
            check((place in places or inner) != (place in form.NO_FIELD), "a key has a field or a reason for none, and one of them", place)
    known = {f"{table}.{key}" if table else key for table, keys in taken.items() for key in keys}
    check(set(places) <= known, "every field is a key of the reader", str(sorted(set(places) - known)))
    check(set(form.NO_FIELD) <= known, "every key without a field is one of the reader's", str(sorted(set(form.NO_FIELD) - known)))
    listed = [f["key"] for s in form.sections() for f in s["fields"]]
    check(len(listed) == len(set(listed)), "a field is in one section")
    for place, f in places.items():
        check({"choice", "set"} & {f["kind"]} == set() or bool(f["options"]), "a choice has choices", place)
        check({"list", "group"} & {f["kind"]} == set() or bool(f["fields"]), "a table has fields", place)
        for other in [*f.get("when", {}), *([f["unless"]] if "unless" in f else [])]:
            check(other in places, "a field depends on a field", f"{place}: {other}")
    for place, words in (("board.target", plan.TARGETS), ("board.applications", plan.APPLICATIONS), ("os.impact", plan.IMPACTS),
                         ("isd_a.life_cycle", plan.SD_LIFE_CYCLES), ("isd_r.eim[].protocols", ipae.PROTOCOLS),
                         ("isd_r.eim[].eim_id_type", ipae.ID_TYPES)):
        check({o["value"] for o in places[place]["options"]} == set(words), "the choices shown are the reader's", place)
    for place in ("isd_a.keys[].key_access",):
        check({int(o["value"], 16) for o in places[place]["options"]} == plan.KEY_ACCESS, "the choices shown are the reader's", place)


def test_defaults() -> None:
    for place, f in form.places().items():
        if "default" not in f or "[]" in place or place in CARD_DEFAULTS:
            continue
        without = tomledit.changed(WHOLE, tomledit.path_of(place), None, True)
        given = tomledit.changed(without, tomledit.path_of(place), f["default"], False)
        check(read(without) == read(given), "the default shown is what the reader takes", f"{place}: {f['default']!r}")
    values = tomllib.loads(form.NEW)
    _, refused = read(values)
    check(not any("is no key" in r or "format" in r.split(":")[1] for r in refused), "a new card's text has the reader's keys alone", str(refused))


def sample(f: dict, place: str) -> object:  # noqa: ARG001
    if f["kind"] in ("number",):
        return 7
    if f["kind"] == "flag":
        return True
    if f["kind"] == "set":
        return [f["options"][-1]["value"]]
    if f["kind"] == "choice":
        return f["options"][-1]["value"]
    return ["one", "two"] if f["kind"] in ("files", "texts") else "a \"text\" # with marks"


def test_changes() -> None:
    text = api.example()
    values = tomllib.loads(text)
    notes = text.count("#")
    for place, f in form.places().items():
        at = place.replace("[]", "[0]")
        if f["kind"] in ("list", "group"):
            continue
        value = sample(f, place)
        done = tomledit.apply(text, at, value)
        want = tomledit.changed(values, tomledit.path_of(at), value, False)
        added = value.count("#") if isinstance(value, str) else 0
        check(done["values"] == want == tomllib.loads(done["text"]), "a change reads back as made", at)
        check(done["comments_kept"] and done["text"].count("#") == notes + added, "and the comments stay", at)
        gone = tomledit.apply(done["text"], at, remove=True)
        check(gone["values"] == tomledit.changed(want, tomledit.path_of(at), None, True) == tomllib.loads(gone["text"]) and gone["comments_kept"],
              "a setting is taken out", at)
    for place in ("isd_a.keys", "isd_r.rat"):
        one = tomledit.apply(text, f"{place}[0]", remove=True)
        check(one["comments_kept"] and tomllib.loads(one["text"]) == one["values"], "an item of a list is taken out", place)
    check("rat" not in tomledit.apply(text, "isd_r.rat[0]", remove=True)["values"]["isd_r"], "the last item takes the list with it")
    check(tomledit.apply(text, "isd_r.rat", [])["values"]["isd_r"]["rat"] == [], "an empty list is written where it is asked for")
    off = tomledit.apply(text, "isd_a", remove=True)
    check("isd_a" not in off["values"] and off["comments_kept"] and "[profile]" in off["text"], "a table and its lists are taken out")
    # Forms the editing does not follow: written anew, and said.
    for odd, at in (('# note\nos.version = "1.0.0"\n', "os.version"), ('# note\n[os]\nversion = """1.0.0"""\n', "os.impact")):
        r = tomledit.apply(odd, at, "2")
        check(not r["comments_kept"] and tomllib.loads(r["text"]) == r["values"], "a form not followed is written anew, and said", odd)
    # Whatever the editing makes is read back: a text that says something else is never handed out.
    real, tomledit.edited = tomledit.edited, lambda *_: "format = 2\n"
    try:
        r = tomledit.apply(text, "isd_r.fault_limit", 11)
    finally:
        tomledit.edited = real
    check(r["values"]["isd_r"]["fault_limit"] == 11 and tomllib.loads(r["text"]) == r["values"] and not r["comments_kept"],
          "an edit that went wrong is not handed out")
    for bad in ("", "a..b", "isd_a.keys[x]", "[0"):
        try:
            tomledit.path_of(bad)
            check(False, "no place of a configuration", bad)
        except ValueError:
            check(True, "no place of a configuration")
    many = 'list = [ # first\n  "a", # with ] in it\n  "b" ]  # after\nnext = 1\n'
    r = tomledit.apply(many, "next", 2)
    check(r["comments_kept"] and r["text"] == many.replace("1", "2"), "a list over several lines is passed whole", r["text"])


test_fields()
test_defaults()
test_changes()
print(f"urdos-build form: {checks} checks, {failures} failed")
sys.exit(1 if failures else 0)
