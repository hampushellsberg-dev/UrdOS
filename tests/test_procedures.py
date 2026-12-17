#!/usr/bin/env python3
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

"""UrdOS test: the procedure tables of design/procedures/ held to the code and to the recorded runs.

tools/procedures.py reads the tables and checks that every cited file:line holds its symbol and every cited test exists.
This test runs that check, and then:

1. Every field=name(value) of a results cell is a row of the code table the field is made of (FIELDS: the X-macro of the
   header that the card's encoders use): the value is there, and the words of the code's name are the document's. A
   result the card does not produce is written on a row whose verdict is NEW, row or excluded, whose value may be missing.
2. A row that gives both bppCommandId and errorReason gives a pair Table 4a of SGP.22 v2.7 clause 2.5.6.1 authorises, by
   the code's own table (URDOS_ES10_ERROR_REASONS' functions against URDOS_ES10_BPP_COMMANDS' column).
3. Every sequence a row cites ("sgp33 <Table 5 row> #NN") is in tests/conformance/sgp33_v1.2_sequences.tsv, the record
   of the last run of the SGP.33-1 v1.2 cases (SGP.23 v1.14's sequences; tests/test_sgp33_record.py writes and holds it),
   with a module that runs it (tests/conformance/sgp33_v1.2_verdicts.tsv); a row the card carries out cites only HELD
   sequences; a FAILED one is cited only by a NEW, row or reading verdict, and a reading cites one.
4. Every recorded sequence (but those the document voids, NOT APPLICABLE) of the Table 5 rows a table names in design/procedures/index.tsv (its sgp33 column) is cited by
   a row of that table: what the suites ran of a procedure is in its table.
5. The checks themselves: one good row passes them all, and each of 25 faults planted in a copy of it (PLANTED: a symbol
   off its line, a test that is not there, a value or a pair the code's tables refuse, a FAILED sequence on a step the
   card carries out, ...) is found with the words of its problem.

Usage: test_procedures.py
"""
from __future__ import annotations

import csv
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import procedures  # noqa: E402

RECORD = ROOT / "tests" / "conformance" / "sgp33_v1.2_sequences.tsv"
VERDICTS = ROOT / "tests" / "conformance" / "sgp33_v1.2_verdicts.tsv"

ES10 = "core/include/urdos/es10.h"
ES10_PROFILE = "core/include/urdos/es10_profile.h"
ES10_RSP = "core/include/urdos/es10_rsp.h"
ES10_INFO = "core/include/urdos/es10_info.h"
EIM_CODEC = "core/include/urdos/eim_codec.h"
ESIPA = "core/include/urdos/esipa.h"
# field -> (header, X-macro, the SET argument of a table of several sets or None). The document's field names.
FIELDS = {
    "bppCommandId": (ES10_PROFILE, "URDOS_ES10_BPP_COMMANDS", None),
    "errorReason": (ES10, "URDOS_ES10_ERROR_REASONS", None),
    "peStatus": (ES10_PROFILE, "URDOS_ES10_PE_STATUS_REASONS", None),
    "profileInfoListError": (ES10_PROFILE, "URDOS_ES10_PROFILES_ERRORS", None),
    "enableResult": (ES10_PROFILE, "URDOS_ES10_ENABLE_RESULTS", None),
    "disableResult": (ES10_PROFILE, "URDOS_ES10_DISABLE_RESULTS", None),
    "deleteResult": (ES10_PROFILE, "URDOS_ES10_DELETE_RESULTS", None),
    "setNicknameResult": (ES10_PROFILE, "URDOS_ES10_NICKNAME_RESULTS", None),
    "deleteNotificationStatus": (ES10_PROFILE, "URDOS_ES10_REMOVE_RESULTS", None),
    "authenticateErrorCode": (ES10_RSP, "URDOS_ES10_AUTHENTICATE_ERRORS", None),
    "downloadErrorCode": (ES10_RSP, "URDOS_ES10_DOWNLOAD_ERRORS", None),
    "cancelSessionReason": (ES10_RSP, "URDOS_ES10_CANCEL_REASONS", None),
    "cancelSessionError": (ES10_RSP, "URDOS_ES10_CANCEL_ERRORS", None),
    "setDefaultDpAddressResult": (ES10_INFO, "URDOS_ES10_SET_DEFAULT_DP_ADDRESS_RESULTS", None),
    "resetResult": (ES10_INFO, "URDOS_ES10_MEMORY_RESET_RESULTS", None),
    "resetEimResult": (ES10_INFO, "URDOS_ES10_RESET_EIM_RESULTS", None),
    "resetImmediateEnableConfigResult": (ES10_INFO, "URDOS_ES10_RESET_IEC_RESULTS", None),
    "getCertsError": (ES10_INFO, "URDOS_ES10_CERTS_ERRORS", None),
    "resetOptions": (ES10_INFO, "URDOS_ES10_RESET_OPTIONS", None),
    "euiccPackageErrorCode": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "PACKAGE_ERROR"),
    "euiccPackageUnsignedErrorCode": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "PACKAGE_UNSIGNED_ERROR"),
    "processingTerminated": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "TERMINATED"),
    "enableProfileResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "ENABLE"),
    "disableProfileResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "DISABLE"),
    "deleteProfileResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "DELETE"),
    "configureImmediateEnableResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "CONFIGURE_IMMEDIATE"),
    "addEimResultCode": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "ADD_EIM"),
    "deleteEimResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "DELETE_EIM"),
    "updateEimResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "UPDATE_EIM"),
    "listEimError": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "LIST_EIM"),
    "rollbackProfileResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "ROLLBACK"),
    "setFallbackAttributeResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "SET_FALLBACK"),
    "unsetFallbackAttributeResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "UNSET_FALLBACK"),
    "addInitialEimError": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "ADD_INITIAL"),
    "immediateEnableResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "IMMEDIATE_ENABLE"),
    "cmdResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "PROFILE_ROLLBACK"),
    "configImmediateEnableResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "IMMEDIATE_ENABLING"),
    "executeFallbackMechanismResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "EXECUTE_FALLBACK"),
    "returnFromFallbackResult": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "RETURN_FROM_FALLBACK"),
    "connectivityParametersError": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "CONNECTIVITY"),
    "eimIdType": (EIM_CODEC, "URDOS_EIM_CODE_TABLE", "ID_TYPE"),
    "eimSupportedProtocol": (EIM_CODEC, "URDOS_EIM_PROTOCOL_TABLE", None),
    "eimPackageError": (ESIPA, "URDOS_ESIPA_PACKAGE_ERRORS", None),
    "provideEimPackageResultError": (ESIPA, "URDOS_ESIPA_PROVIDE_ERRORS", None),
    "initiateAuthenticationErrorEsipa": (ESIPA, "URDOS_ESIPA_INITIATE_ERRORS", None),
    "authenticateClientErrorEsipa": (ESIPA, "URDOS_ESIPA_AUTHENTICATE_ERRORS", None),
    "getBoundProfilePackageErrorEsipa": (ESIPA, "URDOS_ESIPA_BPP_ERRORS", None),
    "cancelSessionErrorEsipa": (ESIPA, "URDOS_ESIPA_CANCEL_ERRORS", None),
    "profileDownloadError": (ESIPA, "URDOS_ESIPA_DOWNLOAD_ERRORS", None),
}
TOKEN = re.compile(r"\b([a-zA-Z][A-Za-z0-9]*)=([A-Za-z][A-Za-z0-9-]*)\((\d+)\)")
NUMBER = re.compile(r"^(0x[0-9A-Fa-f]+|\d+)u?$")
IDENT = re.compile(r"^[A-Z][A-Z0-9_]*$")


def words(name: str) -> list[str]:
    """camelCase, UPPER_SNAKE and hyphens into lower-case words; an acronym before a word is a word of its own."""
    spaced = name
    if re.search(r"[a-z]", name):
        spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", spaced)
        spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return [w.lower() for w in re.split(r"[\s_\-]+", spaced) if w]


def macro_rows(header: str, macro: str, wanted_set: str | None) -> dict[int, str]:
    """value -> NAME of each X(...) of the X-macro, the prefix every name shares taken off."""
    text = (ROOT / header).read_text(encoding="utf-8")
    m = re.search(rf"^#define {macro}\(X\)(.*?)(?<!\\)\n", text, re.M | re.S)
    if not m:
        raise SystemExit(f"{header}: no #define {macro}(X)")
    body = re.sub(r"/\*.*?\*/", " ", m.group(1), flags=re.S)
    rows: dict[int, str] = {}
    for call in re.finditer(r"\bX\(((?:[^()\"]|\"[^\"]*\")*)\)", body):
        args = [a.strip() for a in re.findall(r'"[^"]*"|[^,]+', call.group(1))]
        if wanted_set is not None:
            if not args or args[0] != wanted_set:
                continue
            args = args[1:]
        value = next((a for a in args if NUMBER.match(a)), None)
        name = next((a for a in args if IDENT.match(a)), None)
        if value is None or name is None:
            continue
        number = int(value.rstrip("u"), 0)
        rows.setdefault(number, name)
    if not rows:
        raise SystemExit(f"{header}: {macro} {wanted_set or ''} has no rows")
    split = [words(n) for n in rows.values()]
    common = 0
    while all(len(s) > common + 1 and s[common] == split[0][common] for s in split):
        common += 1
    return {v: "_".join(words(n)[common:]).upper() for v, n in rows.items()}


def name_matches(document: str, code: str) -> bool:
    """The code's name, its words run together, is a run of the document's (the code may drop "installFailedDueTo"), or
    every word of it is a word of the document's (the code may drop one in the middle: SERVER_ADDRESS_ABSENT_IN_ALLOW_LIST)."""
    doc = words(document)
    return "".join(words(code)) in "".join(doc) or all(w in doc for w in words(code))


def read_record() -> dict[tuple[str, str], str]:
    out = {}
    with RECORD.open(newline="") as handle:
        for cells in csv.reader(handle, delimiter="\t"):
            if cells and not cells[0].startswith("#") and len(cells) >= 4:
                key = (cells[1], cells[2])
                # A sequence two modules run (a rerun) holds where every run of it holds.
                if out.get(key, "HELD") == "HELD":
                    out[key] = cells[3]
    return out


def verdict_rows() -> set[str]:
    with VERDICTS.open(newline="") as handle:
        rows = {cells[0] for cells in csv.reader(handle, delimiter="\t") if cells and not cells[0].startswith("#")}
    # A case given in parts is "<case>/<part>" there and "<case>.<part>" in the record.
    return rows | {r.replace("/", ".") for r in rows}


def table_4a() -> tuple[dict[int, int], dict[int, int]]:
    """errorReason value -> the functions mask; bppCommandId value -> its column bit, from the code's tables."""
    reasons: dict[int, int] = {}
    columns: dict[int, int] = {}
    bits = {"URDOS_ES10_4A_INITIALISE": 1, "URDOS_ES10_4A_CONFIGURE": 2, "URDOS_ES10_4A_METADATA": 4,
            "URDOS_ES10_4A_REPLACE": 8, "URDOS_ES10_4A_LOAD": 16, "URDOS_ES10_4A_EVERY": 31}
    for header, macro, into, at in ((ES10, "URDOS_ES10_ERROR_REASONS", reasons, 2), (ES10_PROFILE, "URDOS_ES10_BPP_COMMANDS", columns, 2)):
        text = (ROOT / header).read_text(encoding="utf-8")
        body = re.search(rf"^#define {macro}\(X\)(.*?)(?<!\\)\n", text, re.M | re.S).group(1)
        for call in re.finditer(r"\bX\(([^()]*)\)", body):
            args = [a.strip() for a in call.group(1).split(",")]
            mask = 0
            for part in args[at].split("|"):
                mask |= bits[part.strip()]
            into[int(args[0].rstrip("u"), 0)] = mask
    return reasons, columns


class Context:
    """The code's tables and the record, read once."""

    def __init__(self) -> None:
        self.cache: dict[str, dict[int, str]] = {}
        self.reasons, self.columns = table_4a()
        self.record = read_record()
        self.performed = verdict_rows()
        self.tokens = 0
        self.pairs = 0
        self.held = 0


def result_problems(row: procedures.Row, ctx: Context, cited: set[tuple[str, str]]) -> list[str]:
    """Checks 1 to 3 of the module's text for one row; the sequences it cites are added to `cited`."""
    problems: list[str] = []
    fields: dict[str, list[int]] = {}
    for field, value_name, value in TOKEN.findall(row["results"]):
        if field not in FIELDS:
            problems.append(f"{row.where()}: {field}= is no field of FIELDS (write it in words)")
            continue
        ctx.tokens += 1
        header, macro, wanted = FIELDS[field]
        key = f"{macro}/{wanted}"
        if key not in ctx.cache:
            ctx.cache[key] = macro_rows(header, macro, wanted)
        code = ctx.cache[key].get(int(value))
        fields.setdefault(field, []).append(int(value))
        if code is None:
            if row.kind() in ("card", "reading"):
                problems.append(f"{row.where()}: {field}={value_name}({value}) is not in {macro} ({header}), and the verdict is {row.kind()}")
        elif not name_matches(value_name, code):
            problems.append(f"{row.where()}: {field}={value_name}({value}): the code's {macro} names {value} {code}")
    for command in fields.get("bppCommandId", []):
        for reason in fields.get("errorReason", []):
            ctx.pairs += 1
            if command in ctx.columns and reason in ctx.reasons and not (ctx.columns[command] & ctx.reasons[reason]):
                problems.append(f"{row.where()}: Table 4a does not authorise errorReason {reason} for bppCommandId {command}")
    for ref in row.test_refs():
        m = procedures.TEST_SGP33.match(ref)
        if not m:
            continue
        if m.group(1) not in ctx.performed:
            problems.append(f"{row.where()}: {ref}: Table 5 row {m.group(1)} is performed by no module (sgp33_v1.2_verdicts.tsv)")
        for seq in m.group(2).split(","):
            outcome = ctx.record.get((m.group(1), seq))
            cited.add((m.group(1), seq))
            if outcome is None:
                problems.append(f"{row.where()}: {m.group(1)} {seq} is not in the record")
            elif row.kind() == "card" and outcome != "HELD":
                problems.append(f"{row.where()}: {m.group(1)} {seq} is recorded {outcome}, and the verdict is card")
            elif row.kind() == "reading" and outcome not in ("HELD", "FAILED"):
                problems.append(f"{row.where()}: {m.group(1)} {seq} is recorded {outcome} under a reading")
            elif outcome == "HELD":
                ctx.held += 1
    cites = [(m.group(1), seq) for m in map(procedures.TEST_SGP33.match, row.test_refs()) if m for seq in m.group(2).split(",")]
    if row.kind() == "reading" and cites and not any(ctx.record.get(c) == "FAILED" for c in cites):
        problems.append(f"{row.where()}: a reading, and no sequence it cites is recorded FAILED")
    return problems


# One good row of the tables, and the faults planted in it that the checks must find (the checks held to themselves):
# (what is changed, the column, the new cell, words the problem must hold).
GOOD = ["2", "ISD-R", "smdpSign of 'BF23'", "the signature", "-",
        "PIR errorResult bppCommandId=initialiseSecureChannel(0) errorReason=invalidSignature(2)", "p178", "card",
        "core/src/rsp_session.c:1097-1101 (URDOS_ES10_REASON_INVALID_SIGNATURE)", "sgp33 4.2.3.2.1 #02; tests/test_download_replay.py:errors"]
PLANTED = [
    ("a symbol not on its lines", "code", "core/src/rsp_session.c:1023 (URDOS_ES10_REASON_INVALID_SIGNATURE)", "is not on lines"),
    ("a line beyond its file", "code", "core/src/rsp_session.c:99999 (URDOS_ES10_REASON_INVALID_SIGNATURE)", "not in core/src/rsp_session.c"),
    ("a file that is not there", "code", "core/src/no_such_file.c:1 (x)", "no file"),
    ("a citation without its symbol", "code", "core/src/rsp_session.c:603", "is not file:line (symbol)"),
    ("a range that cites nothing", "code", "core/src/rsp_session.c:518-618 (URDOS_ES10_REASON_INVALID_SIGNATURE)", "more than 60 lines"),
    ("no code for the card's step", "code", "-", "its code or its test is missing"),
    ("no test for the card's step", "test", "-", "its code or its test is missing"),
    ("a C test that is not there", "test", "tests/test_es10_rsp.c:test_no_such_thing", "no function"),
    ("a Python test that is not there", "test", "tests/test_download_replay.py:no_such_case", "no def"),
    ("a test in no known form", "test", "the replay", "is none of"),
    ("a verdict not in the list", "verdict", "maybe", "verdict 'maybe'"),
    ("a sheet row that is not there", "verdict", "row A999", "no row A999"),
    ("a new row that is not written", "verdict", "NEW W999", "W999 is not in"),
    ("a reading whose sequence is recorded HELD", "verdict", "reading", "no sequence it cites is recorded FAILED"),
    ("the card's verdict for another's step", "actor", "SM-DP+", "verdict card for the actor"),
    ("code cited for a step of others", "verdict", "others", "the card takes no part"),
    ("a page in no known form", "page", "page 178", "is not pNNN"),
    ("a value the code's table names otherwise", "results", "errorReason=invalidSignature(3)", "names 3"),
    ("a value the code's table does not have", "results", "errorReason=invalidSignature(99)", "is not in URDOS_ES10_ERROR_REASONS"),
    ("a field no code table holds", "results", "fooResult=ok(0)", "no field of FIELDS"),
    ("a pair Table 4a does not authorise", "results", "bppCommandId=initialiseSecureChannel(0) errorReason=installFailedDueToDataMismatch(13)", "Table 4a does not authorise"),
    ("a sequence the record does not have", "test", "sgp33 4.2.3.2.1 #77; tests/test_download_replay.py:errors", "not in the record"),
    ("a FAILED sequence on the card's step", "test", "sgp33 4.2.5.2.1 #10; tests/test_download_replay.py:errors", "recorded FAILED, and the verdict is card"),
    ("a VOID sequence on the card's step", "test", "sgp33 4.2.5.2.1 #06; tests/test_download_replay.py:errors", "recorded NOT APPLICABLE"),
    ("a Table 5 row no module performs", "test", "sgp33 4.2.99.2.1 #01; tests/test_download_replay.py:errors", "performed by no module"),
]


def self_test(ctx: Context) -> list[str]:
    """The good row passes every check, and each planted fault is found with its words."""
    ids = procedures.sheet_ids()
    added = procedures.new_rows([])
    out: list[str] = []

    def problems_of(cells: list[str]) -> list[str]:
        row = procedures.Row("planted", 0, cells)
        return procedures.row_problems(row, ids, added, set()) + result_problems(row, ctx, set())

    good = problems_of(list(GOOD))
    if good:
        out.append(f"self test: the good row has problems: {good}")
    for what, column, cell, words_of in PLANTED:
        cells = list(GOOD)
        cells[procedures.COLUMNS.index(column)] = cell
        found = problems_of(cells)
        if not any(words_of in p for p in found):
            out.append(f"self test: {what} ({column} {cell!r}) is not found: {found}")
    return out


def main() -> int:
    # A tree may hold no design/, which this test reads;
    # there it is skipped (77).
    if not (ROOT / "design").is_dir():
        print("procedures: skipped: no design/ in this tree")
        return 77
    problems: list[str] = []
    index, tables, _ = procedures.check(problems)
    ctx = Context()
    problems += self_test(ctx)
    ctx.tokens = ctx.pairs = ctx.held = 0
    cited: dict[str, set[tuple[str, str]]] = {}
    for name, rows in tables.items():
        cited[name] = set()
        for row in rows:
            problems += result_problems(row, ctx, cited[name])
    for entry in index:
        if entry["sgp33"] == "-":
            continue
        for case in entry["sgp33"].split(","):
            # A sequence the document voids (NOT APPLICABLE in the record) has no step to hold.
            sequences = sorted(seq for (row, seq), outcome in ctx.record.items() if row == case.strip() and outcome != "NOT APPLICABLE")
            if not sequences:
                problems.append(f"index.tsv {entry['file']}: Table 5 row {case} has no recorded sequence")
            for seq in sequences:
                if (case.strip(), seq) not in cited.get(entry["file"], set()):
                    problems.append(f"{entry['file']}: the recorded sequence {case.strip()} {seq} is cited by no row")
    for p in problems[:300]:
        print(p)
    if len(problems) > 300:
        print(f"... and {len(problems) - 300} more")
    rows = sum(len(r) for r in tables.values())
    print(f"test_procedures: {len(tables)} tables, {rows} rows; {ctx.tokens} result fields held to {len(ctx.cache)} code tables; "
          f"{ctx.pairs} Table 4a pairs; {ctx.held} citations of HELD sequences; {len(PLANTED)} planted faults found; {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
