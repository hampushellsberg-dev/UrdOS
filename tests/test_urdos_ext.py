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

"""UrdOS test: the UrdOS alternatives of SGP.32 v1.3's eUICC Package.

The module asn1/urdos-sgp32-extensions.asn is compiled by asn1tools with SGP.32 v1.3's and the SGP.22 modules pySim
carries (tools/vectors/eim_codec.py's loader), and every alternative is encoded and decoded by it: each operation and
result, the capability element of EUICCInfo2 and the terminal's PollNowRequest and PollNowResponse. Then the card, through
urdos-host as an IPAd's ES10b LoadEuiccPackage ('BF51', SGP.32 v1.3 clause 5.9.1): each operation in a package signed
with the SGP.26 test eIM key (tests/sgp33_eim.py, the eIM configured by AddInitialEim), the card's signed result decoded
by the module and verified with the card's key over the signed data and '84 01 00'; the errors of clause 5.9.1 (a bad
signature, an old counter, another EID) and the refusals (a setting out of its range, two that do not agree, the
fallback and the rollback under SGP.32's own conditions). GetEUICCInfo2 carries urdosExtensions [PRIVATE 20].

Every request and every answer of the card is written to tests/data/urdos_ext_vectors.json in hex (--write), and the
test fails when what it makes now differs from the file: the code and the vectors cannot drift apart. The keys are the
published SGP.26 test keys and the tests' own image identity; nothing else.

With a fourth argument, an urdos-host built with -Dipae=false (tools/check.sh), the card without the IPAe reads every
alternative as an operation it does not know: processingTerminated with unknownOrDamagedCommand (clause 5.9.1).

Usage: test_urdos_ext.py <urdos-mkimage> <urdos-host> <work dir> [<urdos-host without the IPAe>] [--write]
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import sgp33_eim as E  # noqa: E402
import sgp33_lib  # noqa: E402

MODULE = ROOT / "asn1" / "urdos-sgp32-extensions.asn"
VECTORS = ROOT / "tests" / "data" / "urdos_ext_vectors.json"
WITH_CI1 = "EIM_CONFIG_DATA1_WITH_CiPKId"
NAME = "UrdosSgp32ExtensionsV1"
DEFAULTS = {"firstSeconds": 30, "pollSeconds": 3600, "retrySeconds": 60, "waitSeconds": 30, "lostPollSeconds": 60,
            "rollbackAfter": 5, "lossAttempts": 5, "flags": (b"\xe0", 3)}
problems: list[str] = []
checks = 0


def check(cond: bool, what: str, detail: str = "") -> None:
    global checks
    checks += 1
    if not cond:
        problems.append(what + (f": {detail}" if detail else ""))


def compiled():
    """SGP.32 v1.3 with the SGP.22 modules (tools/vectors/eim_codec.py's loader), and this module beside them."""
    import asn1tools
    import pySim.esim

    found = importlib.util.spec_from_file_location("urdos_ext_eim_codec", ROOT / "tools" / "vectors" / "eim_codec.py")
    eim_codec = importlib.util.module_from_spec(found)
    found.loader.exec_module(eim_codec)
    if not E.SGP32.exists():
        raise E.Unavailable(f"the SGP.32 v1.3 module is not at {E.SGP32}")
    _spec, parsed = eim_codec.load(pathlib.Path(pySim.esim.__file__).resolve().parent / "asn1" / "rsp", E.SGP32)
    parsed.update(asn1tools.parse_string(MODULE.read_text(encoding="utf-8")))
    return asn1tools.compile_dict(parsed, codec="der").modules[NAME]


def round_trip(m, name: str, value, head: str) -> bytes:
    data = m[name].encode(value)
    check(m[name].decode(data) == value, f"{name} {str(value)[:60]} comes back as it went in", str(m[name].decode(data))[:120])
    check(data.hex().upper().startswith(head), f"{name} {str(value)[:40]} begins '{head}'", data.hex().upper()[:16])
    return data


def test_module(m) -> None:
    """Every alternative, by the module alone (the tags are those of urdos/ipae_ext.h)."""
    round_trip(m, "UrdosEco", ("ipaeReadSettings", {}), "F000")
    round_trip(m, "UrdosEco", ("ipaeSetSettings", {"pollSeconds": 7200, "flags": (b"\x80", 1)}), "F1")
    round_trip(m, "UrdosPsmo", ("ipaeExecuteFallback", {}), "F200")
    round_trip(m, "UrdosPsmo", ("ipaeProfileRollback", {}), "F300")
    # The standard alternatives keep SGP.32 v1.3's own tags (page 204: getRAT [6]; page 205: enableResult [3]).
    round_trip(m, "UrdosPsmo", ("psmo", ("getRAT", {})), "A600")
    round_trip(m, "UrdosEco", ("eco", ("listEim", {})), "AB00")
    round_trip(m, "UrdosEuiccResultData", ("ipaeReadSettingsResult", DEFAULTS), "F0")
    round_trip(m, "UrdosEuiccResultData", ("ipaeSetSettingsResult", {"setSettingsResult": 1, "refusedSetting": 1}), "F1")
    round_trip(m, "UrdosEuiccResultData", ("ipaeExecuteFallbackResult", 6), "D20106")
    round_trip(m, "UrdosEuiccResultData", ("ipaeProfileRollbackResult", 1), "D30101")
    round_trip(m, "UrdosEuiccResultData", ("result", ("enableResult", 0)), "830100")
    round_trip(m, "UrdosExtensions", {"moduleVersion": 1, "operations": (b"\xf0", 4), "pollNow": None}, "F4")
    round_trip(m, "PollNowRequest", {}, "FF6000")
    round_trip(m, "PollNowResponse", {"pollNowResult": 4}, "FF6003800104")


def package(m, session, counter: int, kind: str, items: list, eid: bytes | None = None, signature: bytes | None = None) -> bytes:
    signed = {"eimId": E.TEST_EIM_ID1, "eidValue": eid or session.eid, "counterValue": counter, "euiccPackage": (kind, items)}
    tbs = m["UrdosEuiccPackageSigned"].encode(signed)
    sig = E.dl.sign(E.eim_key(), tbs + E.TOKEN_ZERO) if signature is None else signature
    request = m["UrdosEuiccPackageRequest"].encode({"euiccPackageSigned": signed, "eimSignature": sig})
    check(request == E.dl.tlv(0xBF51, tbs + E.dl.tlv(0x5F37, sig)), "the request is euiccPackageSigned and eimSignature in 'BF51'")
    return request


def answer(m, session, step: str, data: bytes, sw: int):
    """The card's EuiccPackageResult decoded by the module; a signed one verified with the card's key (clause 5.9.1)."""
    check(sw == 0x9000, f"{step}: '90 00'", f"{sw:04X}")
    try:
        choice, value = m["UrdosEuiccPackageResult"].decode(data)
    except Exception as err:  # noqa: BLE001
        check(False, f"{step}: the answer reads as UrdosEuiccPackageResult", f"{data[:24].hex()} {err}")
        return None, None
    if choice in ("euiccPackageResultSigned", "euiccPackageErrorSigned"):
        outer = E.isdr.one_tlv(data, 0xBF51)
        body = E.isdr.one_tlv(outer, 0xA0 if choice == "euiccPackageResultSigned" else 0xA1)
        parts = E.isdr.tlvs(body)
        check(E.dl.verifies(session.key(), parts[1][1], parts[0][2] + E.TOKEN_ZERO), f"{step}: the card's signature verifies")
    return choice, value


def results_of(value) -> list:
    return value["euiccPackageResultDataSigned"]["euiccResult"]


def case_card(ipad, identity, m, made: dict) -> None:
    session, more = E.prepare(ipad, identity, "urdos extensions", configs=(WITH_CI1,))
    check(not more, "the initial condition", "; ".join(more))
    counter = E.S_COUNTER_VALUE

    def run(name: str, kind: str, items: list, **kw):
        nonlocal counter
        request = package(m, session, counter, kind, items, **kw)
        data, sw = session.send(request)
        made["requests"][name] = request.hex().upper()
        made["answers"][name] = data.hex().upper()
        counter += 1
        return answer(m, session, name, data, sw)

    choice, value = run("read_settings", "ecoList", [("ipaeReadSettings", {})])
    check(choice == "euiccPackageResultSigned" and results_of(value) == [("ipaeReadSettingsResult", DEFAULTS)],
          "ipaeReadSettings: every setting, the defaults", str(value)[:200])
    choice, value = run("set_settings", "ecoList", [("ipaeSetSettings", {"pollSeconds": 7200, "lossAttempts": 4})])
    check(results_of(value) == [("ipaeSetSettingsResult", {"setSettingsResult": 0})], "ipaeSetSettings: ok", str(value)[:200])
    choice, value = run("read_after_set", "ecoList", [("ipaeReadSettings", {})])
    check(results_of(value) == [("ipaeReadSettingsResult", dict(DEFAULTS, pollSeconds=7200, lossAttempts=4))],
          "ipaeReadSettings after the set: the two changed, the rest as they were", str(value)[:200])
    choice, value = run("set_out_of_range", "ecoList", [("ipaeSetSettings", {"pollSeconds": 0})])
    check(results_of(value) == [("ipaeSetSettingsResult", {"setSettingsResult": 1, "refusedSetting": 1})],
          "ipaeSetSettings pollSeconds 0: outOfRange, refusedSetting 1 (pollSeconds)", str(value)[:200])
    choice, value = run("set_not_consistent", "ecoList", [("ipaeSetSettings", {"retrySeconds": 8000})])
    check(results_of(value) == [("ipaeSetSettingsResult", {"setSettingsResult": 2, "refusedSetting": 2})],
          "ipaeSetSettings retrySeconds above pollSeconds: notConsistent, refusedSetting 2", str(value)[:200])
    choice, value = run("read_after_refusals", "ecoList", [("ipaeReadSettings", {})])
    check(results_of(value) == [("ipaeReadSettingsResult", dict(DEFAULTS, pollSeconds=7200, lossAttempts=4))],
          "the refused sets changed nothing", str(value)[:200])
    # The common initial state has no profile enabled: the fallback is commandError, as ExecuteFallbackMechanism's.
    choice, value = run("fallback_refused", "psmoList", [("ipaeExecuteFallback", {})])
    check(results_of(value) == [("ipaeExecuteFallbackResult", 7)], "ipaeExecuteFallback with no enabled profile: commandError(7)",
          str(value)[:200])
    # No rollback granted (clause 5.9.16): rollbackNotAllowed.
    choice, value = run("rollback_refused", "psmoList", [("ipaeProfileRollback", {})])
    check(results_of(value) == [("ipaeProfileRollbackResult", 1)], "ipaeProfileRollback without a grant: rollbackNotAllowed(1)",
          str(value)[:200])
    # A standard PSMO and a UrdOS one in one list: both run, in order.
    choice, value = run("mixed", "psmoList", [("psmo", ("getRAT", {})), ("ipaeProfileRollback", {})])
    check(len(results_of(value)) == 2 and results_of(value)[1] == ("ipaeProfileRollbackResult", 1),
          "a list of getRAT and ipaeProfileRollback: two results", str(value)[:200])
    # The errors of clause 5.9.1, before any operation.
    choice, value = run("bad_signature", "ecoList", [("ipaeReadSettings", {})], signature=bytes(64))
    check(choice == "euiccPackageErrorUnsigned" and value.get("eimId") == E.TEST_EIM_ID1, "a bad signature: euiccPackageErrorUnsigned",
          str(value)[:120])
    counter -= 1  # the counter was not taken
    choice, value = run("wrong_eid", "ecoList", [("ipaeReadSettings", {})], eid=bytes.fromhex("89049032123451234512345678901235"))
    check(choice == "euiccPackageErrorSigned" and value["euiccPackageErrorDataSigned"]["euiccPackageErrorCode"] == 3,
          "another EID: invalidEid(3)", str(value)[:160])
    counter -= 1
    counter = E.S_COUNTER_VALUE
    choice, value = run("old_counter", "ecoList", [("ipaeReadSettings", {})])
    check(choice == "euiccPackageErrorSigned" and value["euiccPackageErrorDataSigned"]["euiccPackageErrorCode"] == 4,
          "a counter not above the last: replayError(4)", str(value)[:160])
    # The capability: urdosExtensions [PRIVATE 20] last in EUICCInfo2, every operation and pollNow.
    data, sw = ipad.store_data(bytes.fromhex("BF2200"))
    at = data.rfind(bytes.fromhex("F4"))
    made["answers"]["euicc_info2_extensions"] = data[at:].hex().upper() if at >= 0 else ""
    try:
        caps = m["UrdosExtensions"].decode(data[at:]) if at >= 0 else None
    except Exception:  # noqa: BLE001
        caps = None
    check(caps == {"moduleVersion": 1, "operations": (b"\xf0", 4), "pollNow": None},
          "GetEUICCInfo2 carries urdosExtensions: version 1, the four operations, pollNow", str(caps))
    # iotSpecificInfo 'B4' with iotVersion 1.3.0, fallbackSupported [2] and
    # fallbackAllowedUpdateSupported [3] (SGP.32 v1.3 clause 5.9.2, page
    # 126); ecallSupported [1] too, the Emergency Mechanism being built.
    check(bytes.fromhex("B40D" "A005" "0403010300" "8100" "8200" "8300") in data,
          "with the IPAe, iotSpecificInfo declares ecallSupported, fallbackSupported and fallbackAllowedUpdateSupported", data.hex())


def top_tags(data: bytes) -> list[int]:
    """The tags of the members of the outermost TLV (EUICCInfo2 'BF22'), first octet of each tag; [] when it does not parse."""
    def head(at: int) -> tuple[int, int, int]:
        tag = data[at]
        at += 1
        if tag & 0x1F == 0x1F:
            while data[at] & 0x80:
                at += 1
            at += 1
        n = data[at]
        at += 1
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(data[at:at + k], "big")
            at += k
        return tag, at, n
    try:
        _tag, at, n = head(0)
        end, tags = at + n, []
        while at < end:
            tag, at, n = head(at)
            tags.append(tag)
            at += n
        return tags if at == end else []
    except IndexError:
        return []


def case_no_ipae(ipad, identity, m, made: dict) -> None:
    session, more = E.prepare(ipad, identity, "urdos extensions without the IPAe", configs=(WITH_CI1,))
    check(not more, "the initial condition (no IPAe)", "; ".join(more))
    for number, (name, kind, item) in enumerate((("read_settings", "ecoList", ("ipaeReadSettings", {})),
                                                ("fallback", "psmoList", ("ipaeExecuteFallback", {})))):
        request = package(m, session, E.S_COUNTER_VALUE + number, kind, [item])
        data, sw = session.send(request)
        made["answers"][f"no_ipae_{name}"] = data.hex().upper()
        choice, value = answer(m, session, f"no IPAe {name}", data, sw)
        check(value is not None and results_of(value) == [("result", ("processingTerminated", 2))],
              f"without the IPAe, {name}: processingTerminated unknownOrDamagedCommand", str(value)[:160])
    data, sw = ipad.store_data(bytes.fromhex("BF2200"))
    tags = top_tags(data)
    check(sw == 0x9000 and tags and 0xF4 not in tags,
          "without the IPAe, EUICCInfo2 has no urdosExtensions (the card has none of the module)", f"{sw:04X} {tags}")
    check(bytes.fromhex("B40D" "A005" "0403010300" "8100" "8200" "8300") in data,
          "without the IPAe, iotSpecificInfo has ecallSupported and the fallback flags too, the Emergency and Fallback Mechanisms being built", data.hex())


def main(argv: list[str]) -> int:
    write = "--write" in argv
    args = [a for a in argv[1:] if a != "--write"]
    if len(args) not in (3, 4):
        print(__doc__)
        return 2
    mkimage, host, work = args[0], args[1], pathlib.Path(args[2]).resolve()
    try:
        m = compiled()
        E.prepared()
        work.mkdir(parents=True, exist_ok=True)
        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable, E.Unavailable) as err:
        print(f"skipped: the UrdOS extensions: {err}")
        return 77
    test_module(m)
    made: dict = {"module": "UrdosSgp32ExtensionsV1", "requests": {}, "answers": {}}
    for which, runner in ((host, case_card), (args[3] if len(args) == 4 else None, case_no_ipae)):
        if which is None:
            continue
        copy = work / f"{runner.__name__}.flash"
        shutil.copy(flash, copy)
        ipad = sgp33_lib.Ipad(which, copy)
        try:
            runner(ipad, identity, m, made)
        finally:
            ipad.close()
    text = json.dumps(made, indent=1, sort_keys=True) + "\n"
    if write:
        VECTORS.write_text(text, encoding="utf-8")
        print(f"written: {VECTORS}")
    elif not VECTORS.is_file():
        # The vectors are signed with the SGP.26 test eIM key and are not part of the source: where the tree does not keep
        # them, they are written beside the run for whoever wants them, and the card is held to its checks above only.
        (work / VECTORS.name).write_text(text, encoding="utf-8")
        print(f"{VECTORS.relative_to(ROOT)} is not kept in this tree (SGP.26 test material): the vectors of this run are "
              f"in {work / VECTORS.name}, not compared")
    else:
        kept = json.loads(VECTORS.read_text(encoding="utf-8"))
        for part in ("requests", "answers"):
            for name, value in made[part].items():
                check(kept.get(part, {}).get(name) == value, f"the vector {part}/{name} is what the code makes now (run with --write)",
                      f"{(kept.get(part, {}).get(name) or '')[:40]} against {value[:40]}")
    for p in problems:
        print("FAILED", p)
    print(f"the UrdOS extensions: {checks} checks, {len(problems)} failed")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
