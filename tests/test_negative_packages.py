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

"""UrdOS test: eUICC Packages that are wrong, end to end through the card (urdos-host), and what each one leaves behind.

SGP.32 v1.3 clause 5.9.1 (pages 123 to 125) has the eUICC check a package in this order: the eimId (unknown: an unsigned
error with that eimId), the size, the eimSignature over euiccPackageSigned and the associationToken data object (invalid:
an unsigned error, with the associationToken "If and only if an association token is configured for the eIM"), the EID
(a signed invalidEid), the counter (not greater than the stored one: a signed replayError); then it resets the rollback
grant, executes the PSMOs or eCOs, and only then signs the result with "the next (not used) value of the sequence
number", increments that number and stores the counter. Clause 2.11.2.1 (pages 39 and 40) keeps a signed result until
the IPA deletes it and keeps no error result; clause 2.11.1.1 (page 31) has the eUICC return "the same eimId,
eimTransactionId and counterValue"; clause 2.11.1.1.1 (page 31) answers a counterValue beyond the eUICC's maximum with
counterValueOutOfRange. A data field that is not DER is '6A 80' (SGP.22 v2.7 clause 5.7.2, page 199).

SGP.33-1 v1.2 4.2.24.2.2 (tests/test_sgp33_eimconf.py) and tests/test_eim_damaged_item.py hold the answer to one fault at
a time. This file holds what they do not: that a refused package leaves nothing behind (the Notifications, the kept
results and the eIM list octet for octet as before; the counter where it was, shown by a package with a lower counter
than the refused one being taken; the sequence number not used, shown by the next result taking exactly the one after
the last), the order of the checks when several fail, the association token in the unsigned error, damaged envelopes,
a package and a result asked for twice, and the rollback grant (kept by a refused package, reset by a taken one).

Requests and expected answers are encoded with asn1tools on the SGP.32 v1.3 module (tests/sgp33_eim.py's codec), signed
with Python's cryptography (the SGP.26 eIM key, deterministic ECDSA); each signed answer is verified with the public key
of the image's CERT.EUICC.ECDSA. A sequence whose problems are all one of FINDINGS is reported as a recorded finding and
does not fail the run; a recorded finding that no longer shows fails it, so that the record is brought up to date.

Usage: test_negative_packages.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file>
       [--flip <case> <sequence> <answer> <offset>]] [--only <case>]
Exit 77 (skipped) without pySim, asn1tools, the SGP.32 v1.3 module or the SGP.26 certificates.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_download as dl  # noqa: E402
import sgp33_eim as E  # noqa: E402
import sgp33_lib  # noqa: E402

WITH_CI1 = "EIM_CONFIG_DATA1_WITH_CiPKId"
TX = bytes.fromhex("0102030405060708")
NO_TOKEN = bytes.fromhex("840100")
LIST_EIM = E.ecos(("listEim", {}))
# deleteEim [9] whose length claims one octet more than the list holds (as tests/test_eim_damaged_item.py).
DAMAGED_ECO = bytes.fromhex("A9038000")
# RetrieveNotificationsList: all Notifications, and all eUICC Package Results (SGP.32 v1.3 clause 5.9.11, page 134).
RETRIEVE_ALL = bytes.fromhex("BF2B00")
RETRIEVE_RESULTS = bytes.fromhex("BF2B04A0028200")
GET_EIM_CONFIG = bytes.fromhex("BF5500")
# The highest value an INTEGER of the card's counter takes is its choice (clause 2.11.1.1.1); 2^32 is beyond this card's.
BEYOND = 1 << 32



# ---- the signer and the packages -----------------------------------------------------------------------------------

def token_object(token: int | None) -> bytes:
    """The associationToken data object (clause 2.11.1.1, page 31; associationToken [4] INTEGER of the module): '84 01 00'
    when none is configured. Held to asn1tools' encoding of the same member."""
    if token is None:
        return NO_TOKEN
    content = token.to_bytes((token.bit_length() + 8) // 8, "big", signed=True)
    obj = bytes([0x84, len(content)]) + content
    if not E.codec().encode("EuiccPackageErrorUnsigned", {"eimId": "x", "associationToken": token}).endswith(obj):
        raise RuntimeError(f"the associationToken object of {token} is not asn1tools'")
    return obj


def other_key():
    """A P-256 key that is no eIM's of the card, made from a fixed value."""
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.derive_private_key(int.from_bytes(hashlib.sha256(b"not the eIM").digest(), "big") % (2 ** 255), ec.SECP256R1())


def signed_tbs(eid: bytes, counter: int, euicc_package: tuple, eim_id: str, tx: bytes | None) -> bytes:
    return E.codec().encode("EuiccPackageSigned", E.signed_value(eid, counter, euicc_package, eim_id, tx))


def package(session, counter: int, euicc_package: tuple, eim_id: str = E.TEST_EIM_ID1, tx: bytes | None = None, eid: bytes | None = None,
            token: int | None = None, key=None, signature: bytes | None = None) -> bytes:
    """EuiccPackageRequest signed over euiccPackageSigned and the associationToken object of `token`."""
    signed = E.signed_value(session.eid if eid is None else eid, counter, euicc_package, eim_id, tx)
    tbs = E.codec().encode("EuiccPackageSigned", signed)
    if signature is None:
        signature = dl.sign(key or E.eim_key(), tbs + token_object(token))
    request = E.codec().encode("EuiccPackageRequest", {"euiccPackageSigned": signed, "eimSignature": signature})
    if request != dl.tlv(0xBF51, tbs + dl.tlv(0x5F37, signature)):
        raise RuntimeError("EuiccPackageRequest is not euiccPackageSigned and eimSignature in 'BF51'")
    return request


def add_second() -> tuple:
    """An eCO that leaves a trace if it runs: addEim of #EIM_CONFIG_DATA2 (SGP.33-1 v1.2 Annex A, page 147)."""
    return E.ecos(("addEim", E.config("EIM_CONFIG_DATA2")))


# ---- the answers ---------------------------------------------------------------------------------------------------

def decoded(data: bytes):
    try:
        return E.codec().decode("EuiccPackageResult", data)
    except Exception:  # noqa: BLE001  (the card's octets that do not read are the problem reported)
        return None


def unsigned(step: str, data: bytes, sw: int, eim_id: str, tx: bytes | None = None, token: int | None = None) -> list[str]:
    """euiccPackageErrorUnsigned { eimId, [eimTransactionId], [associationToken] }, the DER of exactly that, '9000'."""
    value = {"eimId": eim_id}
    if tx is not None:
        value["eimTransactionId"] = tx
    if token is not None:
        value["associationToken"] = token
    want = E.codec().encode("EuiccPackageResult", ("euiccPackageErrorUnsigned", value))
    problems = [] if sw == 0x9000 else [f"{step}: SW {sw:04X}, not 9000"]
    if data != want:
        problems.append(f"{step}: {decoded(data) or data.hex().upper()}, not euiccPackageErrorUnsigned {value}")
    return problems


def signed(step: str, session, data: bytes, sw: int, kind: str, value: dict, token: int | None, sw_rule: str = "9000") -> list[str]:
    """A signed answer ("error": euiccPackageErrorSigned, "result": euiccPackageResultSigned) whose signed data is the DER
    of `value` exactly, its signature verified with #PK_EUICC_ECDSA over those octets and the token object."""
    choice, data_name, sign_name, tag = E.KINDS[kind]
    problems = []
    if sw_rule == "91XX" and sw >> 8 != 0x91:
        problems.append(f"{step}: SW {sw:04X}, not 91XX")
    elif sw_rule == "9000" and sw != 0x9000:
        problems.append(f"{step}: SW {sw:04X}, not 9000")
    try:
        parts = E.isdr.tlvs(E.isdr.one_tlv(E.isdr.one_tlv(data, 0xBF51) or b"", tag) or b"")
    except ValueError:
        parts = []
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x5F37:
        return problems + [f"{step}: {decoded(data) or data.hex().upper()}, not {choice}"]
    tbs, signature = parts[0][2], parts[1][1]
    want = E.codec().encode(E._type_of(data_name), value)
    if tbs != want:
        got = E.codec().decode(E._type_of(data_name), tbs)
        problems.append(f"{step}: {data_name} {got}, not {value}")
    if not dl.verifies(session.key(), signature, tbs + token_object(token)):
        problems.append(f"{step}: {sign_name} does not verify with #PK_EUICC_ECDSA over {data_name} and {token_object(token).hex().upper()}")
    return problems


def error_value(counter: int, code: int, tx: bytes | None = None, eim_id: str = E.TEST_EIM_ID1) -> dict:
    return E.error(eim_id, counter, code, tx)


def result_value(counter: int, seq: int, results: list, tx: bytes | None = None, eim_id: str = E.TEST_EIM_ID1) -> dict:
    value = {"eimId": eim_id, "counterValue": counter}
    if tx is not None:
        value["eimTransactionId"] = tx
    value["seqNumber"] = seq
    value["euiccResult"] = results
    return value


LISTED_ONE = [("listEimResult", ("eimIdList", [{"eimId": E.TEST_EIM_ID1}]))]


# ---- the card's state ----------------------------------------------------------------------------------------------

def snapshot(session) -> dict:
    """What a refused package may not change: every Notification, every kept result, the eIM list, as the card gives them."""
    out = {}
    for name, request in (("Notifications", RETRIEVE_ALL), ("eUICC Package Results", RETRIEVE_RESULTS), ("eIM list", GET_EIM_CONFIG)):
        data, sw = session.ipad.store_data(request)
        out[name] = (sw, data)
    return out


def unchanged(step: str, before: dict, after: dict) -> list[str]:
    return [f"{step}: {name} changed: {before[name][1].hex().upper()[:80]} became {after[name][1].hex().upper()[:80]}"
            for name in before if before[name] != after[name]]


def kept_results(session) -> list[bytes]:
    """The kept eUICC Package Results, each whole as the card lists it; RuntimeError for an answer that is no
    RetrieveNotificationsListResponse euiccPackageResultList whose every item reads as an EuiccPackageResult."""
    data, sw = session.ipad.store_data(RETRIEVE_RESULTS)
    outer = E.isdr.one_tlv(data, 0xBF2B)
    inner = E.isdr.one_tlv(outer, 0xA2) if outer is not None else None
    try:
        items = [whole for _, _, whole in E.isdr.tlvs(inner)] if sw == 0x9000 and inner is not None else None
    except ValueError:
        items = None
    if items is None or any(decoded(item) is None for item in items):
        raise RuntimeError(f"RetrieveNotificationsList(euiccPackageResults) answered {sw:04X} {data.hex().upper()[:60]}")
    return items


def seq_of(data: bytes) -> int:
    value = decoded(data)
    if value is None or value[0] != "euiccPackageResultSigned":
        return -1
    return value[1]["euiccPackageResultDataSigned"]["seqNumber"]


def taken(step: str, session, counter: int, seq: int, token: int | None) -> list[str]:
    """A listEim package with `counter` taken, its result with exactly `seq`: the counter did not move past it, and no
    number was used since the last result."""
    data, sw = session.send(package(session, counter, LIST_EIM, token=token))
    return signed(step, session, data, sw, "result", result_value(counter, seq, LISTED_ONE), token)


# ---- the set-up ----------------------------------------------------------------------------------------------------

def start(ipad, identity, seed: str, token: bool = False) -> tuple:
    """The card with #EIM_CONFIG_DATA1_WITH_CiPKId (counterValue 1; with `token` an association token asked for by
    associationToken -1, clause 5.9.4), IC1 and IC2, then a listEim package with counter 2 taken. (session, token,
    problems, the result's sequence number)."""
    if token:
        session, problems = E.prepare(ipad, identity, seed)
        entry = dict(E.config(WITH_CI1, ci=session.ci), associationToken=-1)
        data, sw = session.send(E.codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": [entry]}), script=True)
        try:
            kind, items = E.codec().decode("AddInitialEimResponse", data)
            given = items[0][1] if kind == "addInitialEimOk" and items[0][0] == "associationToken" else None
        except Exception:  # noqa: BLE001
            given = None
        if sw != 0x9000 or given is None or data != E.codec().encode("AddInitialEimResponse", ("addInitialEimOk", [("associationToken", given)])):
            problems.append(f"initial condition AddInitialEim with a token asked for: {sw:04X} {data.hex().upper()}")
    else:
        session, problems = E.prepare(ipad, identity, seed, configs=(WITH_CI1,))
        given = None
    problems += E.ic(ipad)
    if problems:
        return session, given, problems, -1
    data, sw = session.send(package(session, 2, LIST_EIM, token=given))
    seq = seq_of(data)
    session.first = data
    problems += signed("initial condition: listEim, counter 2", session, data, sw, "result", result_value(2, seq, LISTED_ONE), given)
    return session, given, ["initial condition: " + p for p in problems], seq


def refused_leaves_nothing(ipad, identity, seed: str, request, check, with_token: bool = False) -> list[str]:
    """The shape of a refused package: start; the state; the package (request(session, token) -> octets), its answer held
    by check(data, sw, session, token); the state again, unchanged; then a listEim with counter 3, below the refused
    package's counter wherever it has one, taken with the next sequence number."""
    session, token, problems, seq = start(ipad, identity, seed, with_token)
    if problems:
        return problems
    before = snapshot(session)
    data, sw = session.send(request(session, token))
    problems += check(data, sw, session, token)
    problems += unchanged("after it", before, snapshot(session))
    problems += taken("then a listEim with counter 3", session, 3, seq + 1, token)
    return problems


# ---- the cases -----------------------------------------------------------------------------------------------------

def case_signature(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """A bad eimSignature: the unsigned error with the eimId and the eimTransactionId (clause 2.11.2.1, page 42: the same
    eimTransactionId "also" in the errors), the associationToken only where one is configured (clause 5.9.1, page 124);
    the addEim it carries not run, nothing stored, the counter 16 not taken. #01 64 random octets; #02 a valid signature by
    a key that is no eIM's; #03 the eIM's own signature over '84 01 00' while a token is configured; #04 over the token
    plus one; #05 random octets with a token configured; #06 63 random octets, one fewer than r and s of the card's own
    signatures; #07 the right signature with one octet of the addEim changed after signing."""
    sixteen = 16
    rnd = hashlib.sha256(b"random signature").digest() * 2

    def flipped(session, token):
        request = package(session, sixteen, add_second(), tx=TX, token=token)
        at = request.find(E.TEST_EIM_ID2.encode())
        return request[:at] + b"T" + request[at + 1:]

    def bad(token_expected: bool):
        return lambda data, sw, session, token: unsigned("the answer", data, sw, E.TEST_EIM_ID1, TX, token if token_expected else None)

    return E.run(ipad, {
        "#01 random": lambda: refused_leaves_nothing(ipad, identity, "neg sig 01", lambda s, t: package(s, sixteen, add_second(), tx=TX, signature=rnd), bad(False)),
        "#02 another key": lambda: refused_leaves_nothing(ipad, identity, "neg sig 02", lambda s, t: package(s, sixteen, add_second(), tx=TX, key=other_key()), bad(False)),
        "#03 over no token": lambda: refused_leaves_nothing(ipad, identity, "neg sig 03", lambda s, t: package(s, sixteen, add_second(), tx=TX, token=None), bad(True), True),
        "#04 over another token": lambda: refused_leaves_nothing(ipad, identity, "neg sig 04", lambda s, t: package(s, sixteen, add_second(), tx=TX, token=t + 1), bad(True), True),
        "#05 random with a token": lambda: refused_leaves_nothing(ipad, identity, "neg sig 05", lambda s, t: package(s, sixteen, add_second(), tx=TX, signature=rnd), bad(True), True),
        "#06 63 octets": lambda: refused_leaves_nothing(ipad, identity, "neg sig 06", lambda s, t: package(s, sixteen, add_second(), tx=TX, signature=rnd[:63]), bad(False)),
        "#07 changed after signing": lambda: refused_leaves_nothing(ipad, identity, "neg sig 07", flipped, bad(False)),
    })


def case_identity(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """An unknown eimId: the unsigned error with the eimId received and no associationToken even while the configured eIM
    has one (the token is "configured for the eIM", and there is none); another EID: invalidEid, signed over the data and
    the configured eIM's token object, with the package's eimTransactionId and counterValue. Nothing stored, the counter
    16 not taken."""
    def unknown(data, sw, session, token):
        return unsigned("the answer", data, sw, E.TEST_EIM_ID2, TX)

    def other_eid(data, sw, session, token):
        return signed("the answer", session, data, sw, "error", error_value(16, 3, TX), token)

    return E.run(ipad, {
        "unknown eimId": lambda: refused_leaves_nothing(ipad, identity, "neg id 01", lambda s, t: package(s, 16, add_second(), eim_id=E.TEST_EIM_ID2, tx=TX, token=t), unknown, True),
        "another EID": lambda: refused_leaves_nothing(ipad, identity, "neg id 02", lambda s, t: package(s, 16, add_second(), tx=TX, eid=E.EID2), other_eid),
        "another EID, a token": lambda: refused_leaves_nothing(ipad, identity, "neg id 03", lambda s, t: package(s, 16, add_second(), tx=TX, eid=E.EID2, token=t), other_eid, True),
    })


def case_counter(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """The counter after a listEim with counter 2: 2 again and 1 are replayError (not greater than the stored one, clause
    5.9.1), signed with the counterValue received; 2^32, beyond the card's, counterValueOutOfRange (clause 2.11.1.1.1) with
    the counterValue received (clause 2.11.1.1, page 31); -1 is no greater than the stored counter: replayError, with -1.
    Nothing stored; a listEim with counter 3 then taken with the next sequence number (so 2^32 was not stored either)."""
    def replay(counter: int):
        return lambda data, sw, session, token: signed("the answer", session, data, sw, "error", error_value(counter, 4, TX), token)

    def out_of_range(data, sw, session, token):
        return signed("the answer", session, data, sw, "error", error_value(BEYOND, 6, TX), token)

    return E.run(ipad, {
        "equal": lambda: refused_leaves_nothing(ipad, identity, "neg cnt 01", lambda s, t: package(s, 2, add_second(), tx=TX), replay(2)),
        "below": lambda: refused_leaves_nothing(ipad, identity, "neg cnt 02", lambda s, t: package(s, 1, add_second(), tx=TX), replay(1)),
        "beyond the card": lambda: refused_leaves_nothing(ipad, identity, "neg cnt 03", lambda s, t: package(s, BEYOND, add_second(), tx=TX), out_of_range),
        "minus one": lambda: refused_leaves_nothing(ipad, identity, "neg cnt 04", lambda s, t: package(s, -1, add_second(), tx=TX), replay(-1)),
    })


def case_order(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """Several faults at once, answered by the first check of clause 5.9.1 that fails: an unknown eimId with a random
    signature, another EID and counter 0: unsigned with that eimId; a random signature with another EID and counter 0:
    unsigned, with the token; another EID and counter 0: invalidEid with counterValue 0; counter 0 and a damaged list:
    replayError (the counter is checked before anything runs). Each leaves nothing behind."""
    rnd = hashlib.sha256(b"order").digest() * 2

    def damaged(session, token):
        tbs = signed_tbs(session.eid, 0, ("ecoList", []), E.TEST_EIM_ID1, TX)
        body = dl.inner(tbs)
        if body[-2:] != b"\xA1\x00":
            raise RuntimeError("the empty ecoList is not the last member of euiccPackageSigned")
        tbs = dl.tlv(0x30, body[:-2] + dl.tlv(0xA1, DAMAGED_ECO))
        return dl.tlv(0xBF51, tbs + dl.tlv(0x5F37, dl.sign(E.eim_key(), tbs + token_object(token))))

    return E.run(ipad, {
        "eimId first": lambda: refused_leaves_nothing(
            ipad, identity, "neg ord 01", lambda s, t: package(s, 0, add_second(), eim_id=E.TEST_EIM_ID2, tx=TX, eid=E.EID2, signature=rnd),
            lambda data, sw, s, t: unsigned("the answer", data, sw, E.TEST_EIM_ID2, TX), True),
        "signature before EID": lambda: refused_leaves_nothing(
            ipad, identity, "neg ord 02", lambda s, t: package(s, 0, add_second(), tx=TX, eid=E.EID2, signature=rnd),
            lambda data, sw, s, t: unsigned("the answer", data, sw, E.TEST_EIM_ID1, TX, t), True),
        "EID before counter": lambda: refused_leaves_nothing(
            ipad, identity, "neg ord 03", lambda s, t: package(s, 0, add_second(), tx=TX, eid=E.EID2, token=t),
            lambda data, sw, s, t: signed("the answer", s, data, sw, "error", error_value(0, 3, TX), t), True),
        "counter before the list": lambda: refused_leaves_nothing(
            ipad, identity, "neg ord 04", damaged, lambda data, sw, s, t: signed("the answer", s, data, sw, "error", error_value(0, 4, TX), t), True),
    })


def case_envelope(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """Octets that are no DER EuiccPackageRequest: '6A 80' with no data (SGP.22 v2.7 clause 5.7.2, page 199), nothing
    stored, the counter where it was. A package with counter 16 cut or extended: one octet behind it; its last 70 octets
    cut; no eimSignature; the eimSignature under '5F38'; euiccPackageSigned's length one too long."""
    def longer(tbs: bytes) -> bytes:
        """euiccPackageSigned whose length field says one octet more than it holds (short or one-octet long form)."""
        if tbs[1] < 0x7F:
            return tbs[:1] + bytes([tbs[1] + 1]) + tbs[2:]
        if tbs[1] == 0x81 and tbs[2] < 0xFF:
            return tbs[:2] + bytes([tbs[2] + 1]) + tbs[3:]
        raise RuntimeError(f"euiccPackageSigned's length {tbs[1:4].hex()} is not a form this test changes")

    def shaped(how):
        def request(session, token):
            good = package(session, 16, add_second(), tx=TX)
            tbs = dl.children(dl.inner(good))[0][1]
            sig = dl.children(dl.inner(good))[1][1]
            return {"behind": good + b"\x00",
                    "cut": good[:-70],
                    "no signature": dl.tlv(0xBF51, tbs),
                    "another tag": dl.tlv(0xBF51, tbs + b"\x5F\x38" + sig[2:]),
                    "length": dl.tlv(0xBF51, longer(tbs) + sig)}[how]
        return request

    def refused(data, sw, session, token):
        return [] if (sw, data) == (0x6A80, b"") else [f"the answer: {sw:04X} {data.hex().upper()[:60]}, not 6A80 without data"]

    return E.run(ipad, {how: (lambda how=how: refused_leaves_nothing(ipad, identity, f"neg env {how}", shaped(how), refused))
                        for how in ("behind", "cut", "no signature", "another tag", "length")})


def case_damaged_list(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """A signed package whose list holds the addEim and then an item that runs past its list: the addEim runs and stays
    (only an interruption reverts a package, clause 5.9.1 page 125), its result first, then processingTerminated
    unknownOrDamagedCommand; the result signed with the next sequence number and kept once; the counter taken (the same
    counter again is replayError and changes nothing)."""
    def sequence() -> list[str]:
        session, token, problems, seq = start(ipad, identity, "neg dmg 01")
        if problems:
            return problems
        tbs = signed_tbs(session.eid, 3, add_second(), E.TEST_EIM_ID1, TX)
        body = dl.inner(tbs)
        items = dl.inner(dl.children(body)[-1][1])
        tbs = dl.tlv(0x30, body[:len(body) - len(dl.children(body)[-1][1])] + dl.tlv(0xA1, items + DAMAGED_ECO))
        request = dl.tlv(0xBF51, tbs + dl.tlv(0x5F37, dl.sign(E.eim_key(), tbs + NO_TOKEN)))
        data, sw = session.send(request)
        want = result_value(3, seq + 1, [("addEimResult", ("addEimResultCode", 0)), ("processingTerminated", 2)], TX)
        problems += signed("the package", session, data, sw, "result", want, None)
        listed = kept_results(session)
        if listed.count(data) != 1:
            problems.append(f"the result is listed {listed.count(data)} times among the {len(listed)} kept, not once")
        if sorted(listed) != sorted([session.first, data]):
            problems.append(f"the kept results are not the first listEim's and this one, octet for octet ({len(listed)} kept)")
        # The addEim's entry as GetEimConfigurationData gives it: no euiccCiPKId given, the first of the signing list
        # (SGP.32 v1.3 clause 5.9.4, page 128, as the addEim of clause 3.5.1.1 takes it).
        problems += E.eim_list("the eIM list", *session.ipad.store_data(GET_EIM_CONFIG),
                               [E.get_eim_entry(E.TEST_EIM_ID1, session.ci, True), E.get_eim_entry(E.TEST_EIM_ID2, session.ci, True)],
                               "#TEST_EIM_ID1 and #TEST_EIM_ID2")
        before = snapshot(session)
        data, sw = session.send(request)
        problems += signed("the same package again", session, data, sw, "error", error_value(3, 4, TX), None)
        problems += unchanged("after it", before, snapshot(session))
        return problems

    return E.run(ipad, {"#01": sequence})


def case_twice(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """A package and a result asked for twice. #01 the same addEim package twice: the first taken, the second replayError
    (not associatedEimAlreadyExists: the counter is checked before anything runs), not kept, the first result listed once.
    #02 the kept results retrieved twice: the same octets, each the one the card answered; removed by its number, ok; the
    same number again nothingToDelete (SGP.22 v2.7 clause 5.7.11, page 210, through SGP.32 v1.3 clause 5.9.12, page 135);
    the list then empty."""
    def same_package() -> list[str]:
        session, token, problems, seq = start(ipad, identity, "neg twice 01")
        if problems:
            return problems
        request = package(session, 3, add_second(), tx=TX)
        first, sw = session.send(request)
        problems += signed("the first", session, first, sw, "result", result_value(3, seq + 1, [("addEimResult", ("addEimResultCode", 0))], TX), None)
        before = snapshot(session)
        data, sw = session.send(request)
        problems += signed("the second", session, data, sw, "error", error_value(3, 4, TX), None)
        problems += unchanged("after the second", before, snapshot(session))
        if sorted(kept_results(session)) != sorted([session.first, first]):
            problems.append("the kept results are not the first listEim's and the first addEim's, each once")
        return problems

    def retrieved() -> list[str]:
        session, token, problems, seq = start(ipad, identity, "neg twice 02")
        if problems:
            return problems
        data, sw = session.send(package(session, 3, LIST_EIM))
        problems += signed("a second result", session, data, sw, "result", result_value(3, seq + 1, LISTED_ONE), None)
        one, two = kept_results(session), kept_results(session)
        if one != two or sorted(one) != sorted([session.first, data]):
            problems.append(f"retrieved twice: {len(one)} and {len(two)} results, the same: {one == two}, the two answered: {sorted(one) == sorted([session.first, data])}")
        c = E.codec()
        for number, want in ((seq, 0), (seq, 1), (seq + 1, 0), (seq + 1, 1)):
            answer, sw = session.ipad.store_data(c.encode("NotificationSentRequest", {"seqNumber": number}))
            if sw != 0x9000 or answer != c.encode("NotificationSentResponse", {"deleteNotificationStatus": want}):
                problems.append(f"RemoveNotificationFromList({number}): {sw:04X} {answer.hex().upper()}, not deleteNotificationStatus {want}")
        data, sw = session.ipad.store_data(RETRIEVE_RESULTS)
        if (sw, data) != (0x9000, c.encode("RetrieveNotificationsListResponse", ("euiccPackageResultList", []))):
            problems.append(f"after both were removed: {sw:04X} {data.hex().upper()[:60]}, not an empty euiccPackageResultList")
        return problems

    return E.run(ipad, {"#01 the same package": same_package, "#02 a result retrieved twice": retrieved})


def case_rollback_grant(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """The rollback grant of an enable with rollbackFlag: clause 5.9.1 resets it only after the counter check, so packages
    refused for their signature, their EID or their counter keep it and ProfileRollback then answers ok (clause 5.9.16,
    page 138); a package that is taken resets it, and ProfileRollback answers rollbackNotAllowed. PROFILE_OPERATIONAL1
    Enabled and PROFILE_OPERATIONAL2 installed (SGP.23 v1.14 Annex E, by tests/sgp33_download.py); the enable of
    PROFILE_OPERATIONAL2 with rollbackFlag, its REFRESH (UICC Reset) and IC1 / IC2 again."""
    def granted(seed: str) -> tuple:
        session, problems = E.prepare(ipad, identity, seed, installs=(1, 2), configs=(WITH_CI1,), enabled=1)
        if problems:
            return session, problems, 0
        problems += E.ic(ipad)
        counter = session.next_counter
        data, sw = session.send(package(session, counter, E.psmos(("enable", {"iccid": E.ICCID_OP_PROF2, "rollbackFlag": None}))))
        session.highest = seq_of(data)
        problems += signed("the enable with rollbackFlag", session, data, sw, "result", result_value(counter, session.highest, [("enableResult", 0)]), None, "91XX")
        if problems:
            return session, problems, counter
        problems += E.fetch_refresh("its REFRESH", ipad, sw, E.REFRESH_UICC_RESET)[1]
        problems += E.ic(ipad)
        return session, problems, counter

    def rollback(session, step: str, want: int, counter: int) -> list[str]:
        """ProfileRollback without refreshFlag: cmdResult `want`; with ok the new result (clause 5.9.16, page 138: the
        enable's result and rollbackResult, a sequence number not used before), signed; with an error none."""
        data, sw = session.ipad.store_data(E.codec().encode("ProfileRollbackRequest", {"refreshFlag": False}))
        try:
            value = E.codec().decode("ProfileRollbackResponse", data)
        except Exception:  # noqa: BLE001
            value = {}
        if sw >> 8 not in (0x90, 0x91) or value.get("cmdResult") != want:
            return [f"{step}: ProfileRollback {sw:04X} {data.hex().upper()[:40]}, not cmdResult {want}"]
        if want != 0:
            return [] if "eUICCPackageResult" not in value else [f"{step}: a result beside rollbackNotAllowed"]
        whole = E.isdr.one_tlv(data, 0xBF58)
        result = whole[3:] if whole is not None and whole[:3] == bytes.fromhex("020100") else b""
        seq = seq_of(result)
        problems = signed(f"{step}: its result", session, result, 0x9000, "result",
                          result_value(counter, seq, [("enableResult", 0), ("rollbackResult", 0)]), None)
        return problems + ([] if seq > session.highest else [f"{step}: seqNumber {seq}, not above {session.highest}"])

    def kept_by_refusals() -> list[str]:
        session, problems, counter = granted("neg rb 01")
        if problems:
            return problems
        rnd = hashlib.sha256(b"rb").digest() * 2
        data, sw = session.send(package(session, counter + 5, LIST_EIM, signature=rnd))
        problems += unsigned("a random signature", data, sw, E.TEST_EIM_ID1)
        data, sw = session.send(package(session, counter + 5, LIST_EIM, eid=E.EID2))
        problems += signed("another EID", session, data, sw, "error", error_value(counter + 5, 3), None)
        data, sw = session.send(package(session, counter, LIST_EIM))
        problems += signed("the same counter", session, data, sw, "error", error_value(counter, 4), None)
        data, sw = session.send(package(session, counter + 5, LIST_EIM, eim_id=E.TEST_EIM_ID2))
        problems += unsigned("an unknown eimId", data, sw, E.TEST_EIM_ID2)
        return problems + rollback(session, "after the refused packages", 0, counter)

    def reset_by_one_taken() -> list[str]:
        session, problems, counter = granted("neg rb 02")
        if problems:
            return problems
        data, sw = session.send(package(session, counter + 1, LIST_EIM))
        # Above the enable's number: the Notifications of the switch took the ones between (one counter for both, SGP.22 v2.7
        # clause 3.5, page 114).
        seq = seq_of(data)
        problems += signed(f"a listEim with counter {counter + 1}", session, data, sw, "result", result_value(counter + 1, seq, LISTED_ONE), None)
        problems += [] if seq > session.highest else [f"its seqNumber {seq}, not above the enable's {session.highest}"]
        session.highest = max(session.highest, seq)
        return problems + rollback(session, "after a package taken", 1, counter)

    return E.run(ipad, {"kept by refused packages": kept_by_refusals, "reset by a package taken": reset_by_one_taken})


CASES = [case_signature, case_identity, case_counter, case_order, case_envelope, case_damaged_list, case_twice, case_rollback_grant]

# Behaviours the card shows that the pages read here say otherwise of: (case, sequence) -> the one
# problem, whole, that the sequence has while the finding stands; any other problem beside it or instead
# of it fails the sequence. None is open: the two findings (the error carried the stored counter, not
# the one received; -1 was answered counterValueOutOfRange, not replayError) are fixed in the card.
FINDINGS: dict = {}


# ---- the run -------------------------------------------------------------------------------------------------------

def outcome(case: str, sequence: str, problems: list[str], findings: dict) -> str:
    finding = findings.get((case, sequence))
    if finding is not None:
        if not problems:
            return "FINDING GONE"
        return "FINDING (recorded)" if problems == [finding] else "FAILED"
    return E.verdict(problems)


def no_counted_fault(mkimage: str, flash: pathlib.Path) -> list[str]:
    """No input may cause a counted countermeasure fault, or the card's self-destruct is a remote kill switch.
    The card's flash after a case, as `urdos-mkimage --faults` reads it: OPERATIONAL and no fault counted."""
    run = subprocess.run([mkimage, "--faults", str(flash)], capture_output=True, text=True, timeout=60)
    line = run.stdout.strip()
    if run.returncode != 0 or not line.startswith("life-cycle OPERATIONAL, faults 0,"):
        return [f"the card after the case: {line or run.stderr.strip()}"]
    return []


def main(cases: list | None = None, findings: dict | None = None, title: str = "wrong eUICC Packages on the card") -> int:
    cases = CASES if cases is None else cases
    findings = FINDINGS if findings is None else findings
    args = sys.argv[1:]
    if len(args) < 3:
        print(__doc__)
        return 2
    mkimage, host, work = args[0], args[1], pathlib.Path(args[2]).resolve()
    options = args[3:]

    def option(name: str, count: int = 1):
        if name not in options:
            return None
        at = options.index(name)
        return options[at + 1] if count == 1 else options[at + 1:at + 1 + count]

    record, replay, only, flip = option("--record"), option("--replay"), option("--only"), option("--flip", 4)
    try:
        import pySim.esim.rsp  # noqa: F401

        E.prepared()
        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable, E.Unavailable) as err:
        print(f"skipped: {err}")
        return E.SKIP
    recorded = json.loads(pathlib.Path(replay).read_text()) if replay else {}
    kept = {}
    counts: dict[str, int] = {}
    for case in cases:
        if only and case.__name__ != only:
            continue
        if replay:
            flipped = (flip[1], int(flip[2]), int(flip[3])) if flip and flip[0] == case.__name__ else None
            ipad = object.__new__(sgp33_lib.Ipad)
            ipad.card = E.ReplayCard(recorded.get(case.__name__, {}), strict=flipped is None, flip=flipped)
            ipad.channel = 0
        else:
            copy = work / f"{case.__name__}.flash"
            shutil.copy(flash, copy)
            ipad = sgp33_lib.Ipad(host, copy)
            if record:
                ipad.card = E.RecordingCard(ipad.card)
        try:
            results = case(ipad, identity)
        finally:
            ipad.close()
        if record and not replay:
            kept[case.__name__] = ipad.card.record
        if not replay:
            faulted = no_counted_fault(mkimage, copy)
            if faulted:
                counts["FAILED"] = counts.get("FAILED", 0) + 1
                print(f"FAILED {case.__name__} no counted fault: {'; '.join(faulted)}")
        for sequence, problems in results.items():
            kind = outcome(case.__name__, sequence, problems, findings)
            counts[kind] = counts.get(kind, 0) + 1
            print(f"{kind} {case.__name__} {sequence}" + (f": {'; '.join(problems)}" if problems else ""))
    if record:
        pathlib.Path(record).write_text(json.dumps(kept))
    print(f"{title}: " + ", ".join(f"{v} {k.lower()}" for k, v in sorted(counts.items())))
    return 1 if counts.get("FAILED", 0) or counts.get("FINDING GONE", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
