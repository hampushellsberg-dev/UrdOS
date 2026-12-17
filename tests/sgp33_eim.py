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

"""UrdOS: the S_eIM of the SGP.33-1 v1.2 eUICC Package cases (tests/test_sgp33_esep.py, tests/test_sgp33_eimconf.py, G7).

SGP.33-1 v1.2 writes the eUICC Package cases (clauses 4.2.24, 4.2.25, 4.2.30 to 4.2.39) with its own constants (Annex A,
pages 147 to 150), dynamic content (Annex B, pages 152 and 153), methods (Annex C.1, pages 154 to 172), procedures
(Annex C.2, pages 173 and 174) and responses (Annex D.1.2, pages 175 to 183, and D.3.1, pages 185 to 189); the
profiles and the S_SM-DP+ that installs them are SGP.23 v1.14's (tests/sgp33_download.py), the ProfileInfo values of
the ES10b reads tests/test_sgp33_isdr.py's.

The S_eIM signs with SGP.26 Variant O's eIM key (#PK_S_EIMsign_ECDSA of #EIM_PUBLIC_KEY_DATA_PK, Annex A page 149:
EIM/SK_S_EIMsign_ECDSA_NIST.pem), deterministically (RFC 6979, sgp33_download.sign), over euiccPackageSigned followed
by the associationToken data object; no configuration of Annex A asks for a token, so that object is '84 01 00'
(SGP.32 v1.3 clause 2.11.1.1, page 31). Requests and expected answers are encoded with asn1tools on the SGP.32 v1.3
module of the specification library and the modules it imports (tools/vectors/eim_codec.py `load`), each value read
back and held to what went in; what the module cannot write (#UNKNOWN_TLV in a list, deleteEim without its eimId) is put
together from tags and lengths beside a valid encoding of the same package. A signed answer is held octet for octet
to the annex value with the card's seqNumber, and its signature is verified with #PK_EUICC_ECDSA over the card's own
octets (SGP.32 v1.3 clause 2.11.2.1, pages 42 and 43): the certificate of the image's identity (an IUT setting) of the
curve of the CI the eIM's configuration names.

Every random value (#S_EIM_TRANSACTION_ID, #CI_PKI_RANDOM, #S_EIM_SIGN_RANDOM) is drawn from a seed, so a run with the
same card answers sends the same commands: the record and the replay of main() rest on that.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import pathlib
import random
import shutil
import sys
import traceback

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sgp33_download as dl  # noqa: E402
import sgp33_lib  # noqa: E402
import test_sgp33_isdr as isdr  # noqa: E402

SKIP = 77
NA = "not applicable: "
WAIT = "WAITING: "
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
SGP32 = LIBRARY / "_assets" / "SGP.32-v1.3" / "SGP.32-v1.3.asn1"

# ---- SGP.33-1 v1.2 Annex A (pages 147 to 150) and Annex B (pages 152 and 153) ------------------------------------------

TEST_EIM_ID1 = "testeim1"
TEST_EIM_ID2 = "testeim2"
# Page 150 gives the 129 characters over three lines of the table.
TEST_EIM_ID129 = ("testeim1234567890abcdefghijklmnopqrstuvwxyz12" "34567890abcdefghijklmnopqrstuvwxyz1234567890a"
                  "bcdefghijklmnopqrstuvwxyz1234567890abcd")
assert len(TEST_EIM_ID129) == 129
EIM_FQDN_NAME = "eimfqdn.example.com"
EIM_COUNTER_OUT_OF_RANGE = 8388608
# #UNKNOWN_TLV: "arbitrary 5 byte data with context-specific tag 127".
UNKNOWN_TLV = bytes.fromhex("9F7F050102030405")
TAGS_AID_PROFILENAME = bytes.fromhex("4F92")
# Annex B: S_LOW_CNTR_VALUE "any counter value lower than <S_COUNTER_VALUE>", S_COUNTER_VALUE "sufficiently smaller than
# #EIM_COUNTER_OUT_OF_RANGE". S_LOW_CNTR_VALUE is 1, the counterValue of #EIM_CONFIG_DATA1_WITH_CiPKId (page 147), so that
# LoadEUICCPackage_ErrorCases #04 sends a counter no greater than the stored one; the packages an initial condition
# needs take the values between the two.
S_LOW_CNTR_VALUE = 1
S_COUNTER_VALUE = 16
# SGP.23 v1.14 Annex A: #EID2 (page 662), #ICCID_OP_PROFX (page 664).
EID2 = bytes.fromhex("89049032112341234012345678901375")
ICCID_OP_PROFX = bytes.fromhex("98920901436587 09FFFF".replace(" ", ""))
# SGP.23 v1.14 Annex A (page 663): #ICCID_OP_PROF1 to 3, as tests/sgp33_download.py has them.
ICCID_OP_PROF1, ICCID_OP_PROF2, ICCID_OP_PROF3 = dl.ICCID_OP_PROF1, dl.ICCID_OP_PROF2, dl.ICCID_OP_PROF3
# The associationToken data object of a configuration without a token (SGP.32 v1.3 clause 2.11.1.1, page 31).
TOKEN_ZERO = bytes.fromhex("840100")
# SGP.33-1 v1.2 Annex D.2.1 (page 184).
SELECT_ICCID = bytes.fromhex("00A4000C022FE2")
_TP_STATE_CHANGED_DATA = bytes.fromhex("FF FF FF FF FF FF 1F FF FF 03 02 FF FF 9F FF EF DF FF 0F FF 0F FF FF 0F FF 03 00 3F 7F FF 03 FF FF 20"
                                       .replace(" ", ""))
TERMINAL_PROFILE_STATE_CHANGED = bytes([0x80, 0x10, 0x00, 0x00, len(_TP_STATE_CHANGED_DATA)]) + _TP_STATE_CHANGED_DATA
# Byte 34 bit 6: REFRESH with "eUICC Profile State Change" mode (TS 102 223 v18.3 clause 5.2, page 34).
assert len(_TP_STATE_CHANGED_DATA) == 34 and _TP_STATE_CHANGED_DATA[33] & 0x20
# TS 102 223 v18.3 clause 8.6 (page 150): REFRESH qualifiers '04' UICC Reset, '09' eUICC Profile State Change.
REFRESH_UICC_RESET = 0x04
REFRESH_STATE_CHANGE = 0x09


class Unavailable(Exception):
    """The SGP.32 v1.3 module or the SGP.26 eIM key is not on this machine."""


# ---- the codec -----------------------------------------------------------------------------------------------------

def lost(value, back, path: str = "") -> str | None:
    """Where `back` (a value decoded again) lacks or changes a member of `value`; None when every member is there.
    asn1tools drops a member its module does not have without a word, and adds a DEFAULT on decoding."""
    if isinstance(value, dict):
        if not isinstance(back, dict):
            return path or "/"
        for key, member in value.items():
            if key not in back:
                return f"{path}/{key}"
            where = lost(member, back[key], f"{path}/{key}")
            if where:
                return where
        return None
    if isinstance(value, (list, tuple)):
        if not isinstance(back, (list, tuple)) or len(value) != len(back):
            return path or "/"
        for index, (a, b) in enumerate(zip(value, back)):
            where = lost(a, b, f"{path}[{index}]")
            if where:
                return where
        return None
    if isinstance(value, (bytes, bytearray)):
        return None if bytes(value) == bytes(back) else path or "/"
    return None if value == back else path or "/"


class Codec:
    """SGP32Definitions of SGP.32 v1.3 with the modules it imports, through tools/vectors/eim_codec.py's Reference."""

    def __init__(self, ref, spec) -> None:
        self.ref = ref
        self.spec = spec

    def encode(self, name: str, value) -> bytes:
        try:
            encoded = bytes(self.ref.kind(name).encode(value))
        except Exception as error:  # noqa: BLE001  (an encoder error is the test's, never the card's)
            raise RuntimeError(f"{name}: not encoded: {error}") from error
        where = lost(self.ref.plain(value), self.decode(name, encoded))
        if where:
            raise RuntimeError(f"{name}: the encoding lost {where}")
        return encoded

    def decode(self, name: str, data: bytes):
        return self.ref.plain(self.ref.kind(name).decode(data))


@functools.lru_cache(maxsize=1)
def codec() -> Codec:
    import importlib.util

    import pySim.esim

    # tools/vectors/eim_codec.py by its path, as tests/test_sgp33_eim_package.py loads it: that folder's other modules
    # have names (check, notify, bsp) a sys.path entry would let shadow others in the record's process.
    found = importlib.util.spec_from_file_location("urdos_sgp33_eim_codec", HERE.parent / "tools" / "vectors" / "eim_codec.py")
    eim_codec = importlib.util.module_from_spec(found)
    found.loader.exec_module(eim_codec)
    if not SGP32.exists():
        raise Unavailable(f"the SGP.32 v1.3 module is not at {SGP32}")
    folder = pathlib.Path(pySim.esim.__file__).resolve().parent / "asn1" / "rsp"
    try:
        spec, _ = eim_codec.load(folder, SGP32)
    except SystemExit as stop:
        raise RuntimeError(f"the SGP.32 v1.3 module does not compile with pySim's: {stop}") from None
    return Codec(eim_codec.Reference(spec), spec)


# ---- the S_eIM's key and the configurations of Annex A ------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def eim_key():
    """SK_S_EIMsign_ECDSA of SGP.26 Variant O, NIST P-256; its public half is the PK file beside it."""
    from cryptography.hazmat.primitives import serialization

    folder = sgp33_lib.VARIANT / "EIM"
    if not (folder / "SK_S_EIMsign_ECDSA_NIST.pem").exists():
        raise Unavailable(f"the SGP.26 eIM key is not in {folder}")
    key = serialization.load_pem_private_key((folder / "SK_S_EIMsign_ECDSA_NIST.pem").read_bytes(), None)
    public = serialization.load_pem_public_key((folder / "PK_S_EIMsign_ECDSA_NIST.pem").read_bytes())
    if public.public_numbers() != key.public_key().public_numbers():
        raise RuntimeError("PK_S_EIMsign_ECDSA_NIST is not the public half of SK_S_EIMsign_ECDSA_NIST")
    return key


@functools.lru_cache(maxsize=1)
def eim_spki() -> bytes:
    from cryptography.hazmat.primitives import serialization

    return eim_key().public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pk_data():
    """#EIM_PUBLIC_KEY_DATA_PK: eimPublicKey #PK_S_EIMsign_ECDSA (page 149)."""
    return ("eimPublicKey", codec().decode("SubjectPublicKeyInfo", eim_spki()))


def config(name: str, ci: bytes | None = None, random_ci: bytes | None = None) -> dict:
    """The EimConfigurationData values of Annex A.1 (pages 147 to 149) by their names; ci is <EUICC_CI_PK_ID_TO_BE_USED>,
    random_ci #CI_PKI_RANDOM."""
    common = {"eimFqdn": EIM_FQDN_NAME, "eimIdType": 3}
    values = {
        "EIM_CONFIG_DATA_NO_EIM_ID": lambda: {"eimId": "", "counterValue": 1},
        "EIM_CONFIG_DATA1": lambda: {"eimId": TEST_EIM_ID1, **common, "counterValue": S_LOW_CNTR_VALUE, "eimPublicKeyData": pk_data()},
        "EIM_CONFIG_DATA1_WITH_CiPKId": lambda: {"eimId": TEST_EIM_ID1, **common, "counterValue": 1, "eimPublicKeyData": pk_data(),
                                                 "euiccCiPKId": ci},
        "EIM_CONFIG_DATA1_UPDATE_COUNTER": lambda: {"eimId": TEST_EIM_ID1, "counterValue": S_COUNTER_VALUE + 1},
        "EIM_CONFIG_DATA1_UPDATE_LOWER_COUNTER": lambda: {"eimId": TEST_EIM_ID1, "counterValue": 0},
        "EIM_CONFIG_DATA1_UPDATE_UKNOWN_EUICC_CI_PKID": lambda: {"eimId": TEST_EIM_ID1, "euiccCiPKId": random_ci},
        "EIM_CONFIG_DATA2": lambda: {"eimId": TEST_EIM_ID2, **common, "counterValue": S_LOW_CNTR_VALUE, "eimPublicKeyData": pk_data()},
        "EIM_CONFIG_DATA2_WITH_CiPKId": lambda: {"eimId": TEST_EIM_ID2, **common, "counterValue": 1, "eimPublicKeyData": pk_data(),
                                                 "euiccCiPKId": ci},
        "EIM_CONFIG_DATA2_ADD_UKNOWN_EUICC_CI_PKID": lambda: {"eimId": TEST_EIM_ID2, **common, "counterValue": 1, "eimPublicKeyData": pk_data(),
                                                              "euiccCiPKId": random_ci},
        "EIM_CONFIG_DATA2_UPDATE_COUNTER": lambda: {"eimId": TEST_EIM_ID2, "counterValue": S_COUNTER_VALUE + 1},
        "EIM_CONFIG_DATA2_EIM_ID_129_CHARACTERS": lambda: {"eimId": TEST_EIM_ID129, "counterValue": 1},
    }
    value = values[name]()
    if any(v is None for v in value.values()):
        raise RuntimeError(f"#{name}: a CI identifier it needs was not given")
    return value


def get_eim_entry(eim_id: str, ci: bytes, with_key: bool) -> dict:
    """#EIM_CONFIG_DATA_LIST1_GET_EIM / _LIST2_GET_EIM (pages 147 and 148): eimId, eimFqdn, eimIdType 3, eimPublicKeyData
    ("optional"), eimSupportedProtocol 4 (the eimProprietary bit, SGP.32 v1.3 clause 2.11.1.1.1 page 33, the value the
    eUICC assigns when none was given, page 34), euiccCiPKId; no counterValue (SGP.32 v1.3 clause 5.9.18, page 141)."""
    entry = {"eimId": eim_id, "eimFqdn": EIM_FQDN_NAME, "eimIdType": 3}
    if with_key:
        entry["eimPublicKeyData"] = pk_data()
    entry["eimSupportedProtocol"] = (b"\x08", 5)
    entry["euiccCiPKId"] = ci
    return entry


class Draws:
    """The dynamic content of Annex B drawn from a seed: #S_EIM_TRANSACTION_ID, #CI_PKI_RANDOM, #S_EIM_SIGN_RANDOM."""

    def __init__(self, seed: str) -> None:
        self.random = random.Random(hashlib.sha256(seed.encode()).digest())

    def transaction_id(self) -> bytes:
        # TransactionId ::= OCTET STRING (SIZE(1..16)) (SGP.22 v2.7 clause 2.4a, page 36): 16 octets.
        return bytes(self.random.getrandbits(8) for _ in range(16))

    def ci_pki_random(self) -> bytes:
        """Annex B page 152: different from every CI identifier of SGP.26, of the same length (20 octets)."""
        known = isdr.all_sgp26_ci_ids()
        while True:
            value = bytes(self.random.getrandbits(8) for _ in range(20))
            if value not in known:
                return value

    def sign_random(self) -> bytes:
        """Annex B page 152: "Random eIM signature with a size corresponding to a valid one" (64 octets, R || S)."""
        return bytes(self.random.getrandbits(8) for _ in range(64))


# ---- the methods of Annex C.1 --------------------------------------------------------------------------------------

def signed_value(eid: bytes, counter: int, euicc_package: tuple, eim_id: str, transaction: bytes | None) -> dict:
    value = {"eimId": eim_id, "eidValue": eid, "counterValue": counter}
    if transaction is not None:
        value["eimTransactionId"] = transaction
    value["euiccPackage"] = euicc_package
    return value


def package(eid: bytes, counter: int, euicc_package: tuple, eim_id: str = TEST_EIM_ID1, transaction: bytes | None = None,
            signature: bytes | None = None) -> bytes:
    """EuiccPackageRequest (SGP.32 v1.3 clause 2.11.1.1, page 30): euiccPackageSigned and eimSignature, the signature
    #S_EIM_SIGNATURE over the euiccPackageSigned TLV and '84 01 00' unless another is given (#S_EIM_SIGN_RANDOM)."""
    c = codec()
    signed = signed_value(eid, counter, euicc_package, eim_id, transaction)
    tbs = c.encode("EuiccPackageSigned", signed)
    eim_signature = dl.sign(eim_key(), tbs + TOKEN_ZERO) if signature is None else signature
    request = c.encode("EuiccPackageRequest", {"euiccPackageSigned": signed, "eimSignature": eim_signature})
    if request != dl.tlv(0xBF51, tbs + dl.tlv(0x5F37, eim_signature)):
        raise RuntimeError("EuiccPackageRequest is not euiccPackageSigned and eimSignature in 'BF51'")
    return request


def raw_package(eid: bytes, counter: int, kind: str, items: bytes, eim_id: str = TEST_EIM_ID1, transaction: bytes | None = None) -> bytes:
    """A package whose psmoList or ecoList holds octets the module cannot write (MTD_EUICC_PKG_REQUEST_INVALID_ECO /
    _PSMO, pages 167 and 168; deleteEim without its eimId, page 159): the TLVs of the same package with an empty list
    and the list's TLV given those items, signed as package() signs. The construction is held to asn1tools first: with
    the items of a valid list it gives package()'s octets."""

    def built(content: bytes) -> bytes:
        empty = codec().encode("EuiccPackageSigned", signed_value(eid, counter, (kind, []), eim_id, transaction))
        body = dl.inner(empty)
        tag = body[-2]
        if body[-1] != 0 or tag not in (0xA0, 0xA1):
            raise RuntimeError(f"the empty {kind} is not the last member of euiccPackageSigned")
        tbs = dl.tlv(0x30, body[:-2] + dl.tlv(tag, content))
        return dl.tlv(0xBF51, tbs + dl.tlv(0x5F37, dl.sign(eim_key(), tbs + TOKEN_ZERO)))

    probe = ("listEim", {}) if kind == "ecoList" else ("getRAT", {})
    valid = package(eid, counter, (kind, [probe]), eim_id, transaction)
    tbs = dl.children(dl.inner(valid))[0][1]
    valid_items = dl.inner(dl.children(dl.inner(tbs))[-1][1])
    if built(valid_items) != valid:
        raise RuntimeError("the hand-built package is not asn1tools' for the same valid list")
    return built(items)


def enable(iccid: bytes) -> tuple:
    return ("enable", {"iccid": iccid})


def disable(iccid: bytes) -> tuple:
    return ("disable", {"iccid": iccid})


def delete(iccid: bytes) -> tuple:
    return ("delete", {"iccid": iccid})


def psmos(*items) -> tuple:
    return ("psmoList", list(items))


def ecos(*items) -> tuple:
    return ("ecoList", list(items))


# ---- the eUICC's answers -------------------------------------------------------------------------------------------

KINDS = {"result": ("euiccPackageResultSigned", "euiccPackageResultDataSigned", "euiccSignEPR", 0xA0),
         "error": ("euiccPackageErrorSigned", "euiccPackageErrorDataSigned", "euiccSignEPE", 0xA1)}


@functools.lru_cache(maxsize=4)
def euicc_public(identity: pathlib.Path, ci: bytes):
    """#PK_EUICC_ECDSA: the public key of the image identity's CERT.EUICC.ECDSA of the curve of the CI `ci` (an IUT
    setting, SGP.33-1 v1.2 Annex G.1.2 / G.1.3 page 192), that certificate verified under the identity's CERT.EUM.ECDSA
    and that one under the SGP.26 CI certificate."""
    from cryptography import x509

    curve = isdr.ci_curves().get(ci)
    if curve is None:
        raise RuntimeError(f"<EUICC_CI_PK_ID_TO_BE_USED> {ci.hex().upper()} is no SGP.26 Variant O CI")
    tag = "nist" if curve == "NIST" else "brp"
    euicc = x509.load_der_x509_certificate((identity / f"cert_euicc_{tag}.der").read_bytes())
    eum = x509.load_der_x509_certificate((identity / f"cert_eum_{tag}.der").read_bytes())
    root = x509.load_der_x509_certificate((sgp33_lib.VARIANT / f"CI/CERT_CI_SIG_{curve}.der").read_bytes())
    euicc.verify_directly_issued_by(eum)
    eum.verify_directly_issued_by(root)
    return euicc.public_key()


class Session:
    """What a sequence knows of its card: the EID (#EID1, IUT setting), <EUICC_CI_PK_ID_TO_BE_USED>, the highest
    sequence number the card has used so far (a new one is above it, SGP.22 v2.7 clause 3.5 page 114, SGP.32 v1.3
    clause 5.9.1 page 124), the S_eIM's draws, the
    ISD-P AIDs (<ISD_P_AIDn>, SGP.23 v1.14 Annex B page 684) and the next counter value an initial condition may take."""

    def __init__(self, ipad, identity: pathlib.Path, seed: str) -> None:
        self.ipad = ipad
        self.identity = identity
        self.eid = (identity / "eid").read_bytes()
        self.ci: bytes = b""
        self.highest = 0
        self.draws = Draws(seed)
        self.aids: dict[int, bytes] = {}
        self.next_counter = S_LOW_CNTR_VALUE + 1
        # The signed eUICC Package Results the card answered, which it keeps until they are removed (SGP.32 v1.3 clause
        # 2.11.2.1, page 39); the error results are not kept (page 40).
        self.kept: list[bytes] = []

    def key(self):
        return euicc_public(self.identity, self.ci)

    def send(self, request: bytes, script: bool = False) -> tuple[bytes, int]:
        """MTD_STORE_DATA, or MTD_STORE_DATA_SCRIPT where the step names it. A request longer than 255 octets cannot be
        one MTD_STORE_DATA (Lc of one octet, Annex C.1 page 172); it goes as MTD_STORE_DATA_SCRIPT (page 172 and 173:
        "breaking the data into smaller components (if needed)"), whose last block is MTD_STORE_DATA's command."""
        scripted = script or len(request) > 255
        return self.ipad.store_data_script(request) if scripted else self.ipad.store_data(request)

    def check(self, step: str, data: bytes, sw: int, sw_rule: str, kind: str, expected: dict, choose=None) -> list[str]:
        """A signed answer of the kind ("result": euiccPackageResultSigned, "error": euiccPackageErrorSigned) held to the
        annex value `expected` (its EuiccPackageResultDataSigned or EuiccPackageErrorDataSigned without seqNumber): the
        SW by the step's rule ('91XX' or '9000'); the answer's octets equal to the DER of the value with the card's
        seqNumber and the card's signature; the signature verified with #PK_EUICC_ECDSA over the signed data object as
        sent and the associationToken object '84 01 00'; seqNumber above every one the card used before. choose(value
        decoded) may fill in what the annex leaves open (an optional member, the order of a list it does not check)."""
        problems = []
        if sw_rule == "91XX":
            if sw >> 8 != 0x91:
                problems.append(f"{step}: SW {sw:04X}, not '91XX'")
        elif sw != 0x9000:
            problems.append(f"{step}: SW {sw:04X}, not '9000'")
        choice, data_name, sign_name, tag = KINDS[kind]
        outer = isdr.one_tlv(data, 0xBF51)
        body = isdr.one_tlv(outer, tag) if outer is not None else None
        try:
            parts = isdr.tlvs(body) if body is not None else []
        except ValueError:
            parts = []
        if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x5F37:
            return problems + [f"{step}: {data[:40].hex().upper()} ({len(data)} octets) is not EuiccPackageResult {choice}"]
        signed, signature = parts[0][2], parts[1][1]
        if kind == "result":
            self.kept.append(data)
        try:
            got = codec().decode(_type_of(data_name), signed)
        except Exception:  # noqa: BLE001
            return problems + [f"{step}: {signed[:40].hex().upper()} does not read as {data_name}"]
        want = dict(expected)
        if kind == "result":
            want = {k: v for k, v in want.items() if k != "euiccResult"}
            want["seqNumber"] = got.get("seqNumber", -1)
            want["euiccResult"] = expected["euiccResult"]
            if choose is not None:
                want = choose(got, want)
        wanted = codec().encode(_type_of(data_name), want)
        if signed != wanted:
            problems.append(f"{step}: {data_name} {_describe(got)}, not {_describe(want)}"
                            + ("" if got != want else f" (octets {signed.hex().upper()}, not {wanted.hex().upper()})"))
        elif data != codec().encode("EuiccPackageResult", (choice, {data_name: want, sign_name: signature})):
            problems.append(f"{step}: the answer around {data_name} is not DER of {choice}")
        if not dl.verifies(self.key(), signature, signed + TOKEN_ZERO):
            problems.append(f"{step}: {sign_name} does not verify with #PK_EUICC_ECDSA over {data_name} and '84 01 00'")
        if kind == "result":
            number = got.get("seqNumber", -1)
            if number <= self.highest:
                problems.append(f"{step}: seqNumber {number}, not above {self.highest}, the highest the card used before")
            self.highest = max(self.highest, number)
        return problems

    def check_unsigned(self, step: str, data: bytes, sw: int, eim_id: str) -> list[str]:
        """"SW=0x9000 with response data: MTD_EUICC_PKG_ERROR_UNSIGNED(paramEIMId)" (page 166): euiccPackageErrorUnsigned
        { eimId }, the DER of exactly that."""
        want = codec().encode("EuiccPackageResult", ("euiccPackageErrorUnsigned", {"eimId": eim_id}))
        return isdr.exact(step, f"MTD_EUICC_PKG_ERROR_UNSIGNED({eim_id})", data, sw, want)


def _type_of(member: str) -> str:
    return {"euiccPackageResultDataSigned": "EuiccPackageResultDataSigned",
            "euiccPackageErrorDataSigned": "EuiccPackageErrorDataSigned"}[member]


def _describe(value) -> str:
    text = repr(value)
    return text if len(text) < 400 else text[:400] + "..."


def eim_list(step: str, data: bytes, sw: int, expected: list[dict], name: str) -> list[str]:
    """response GetEimConfigurationDataResponse ::= { eimConfigurationDataList { the expected entries } } with '9000':
    the card's entries matched to the expected ones by eimId in the card's order (SGP.33-1 v1.2 clause 2.2.3.4, page 20:
    the order of eimConfigurationDataList is not checked; #03 of 4.2.30.2.1 names both orders), eimPublicKeyData kept
    where the card gives it ("optional" in #EIM_CONFIG_DATA_LIST1_GET_EIM, page 147; SGP.32 v1.3 clause 5.9.18 page 141:
    the eUICC MAY provide it), then the whole answer the DER of that value."""
    problems = isdr.sw_problem(step, sw)
    try:
        got = codec().decode("GetEimConfigurationDataResponse", data)["eimConfigurationDataList"]
    except Exception:  # noqa: BLE001
        return problems + [f"{step}: {data[:40].hex().upper()} does not read as GetEimConfigurationDataResponse"]
    left = [dict(e) for e in expected]
    ordered = []
    for entry in got:
        match = next((e for e in left if e["eimId"] == entry.get("eimId")), None)
        if match is None:
            continue
        left.remove(match)
        if "eimPublicKeyData" not in entry:
            match.pop("eimPublicKeyData", None)
        ordered.append(match)
    want = codec().encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": ordered + left})
    if data != want:
        problems.append(f"{step}: {_describe(got)}, not {name} {_describe(ordered + left)}"
                        + ("" if got != ordered + left else f" (octets {data.hex().upper()}, not {want.hex().upper()})"))
    return problems


def result(eim_id: str, counter: int, results: list, transaction: bytes | None = None) -> dict:
    """euiccPackageResultDataSigned { eimId, counterValue, [eimTransactionId,] seqNumber SEQ_NUMBER, euiccResult } of the
    annex values (#ENABLE_RES_OK_1 and the like): seqNumber is the card's (Session.check)."""
    value = {"eimId": eim_id, "counterValue": counter}
    if transaction is not None:
        value["eimTransactionId"] = transaction
    value["euiccResult"] = results
    return value


def error(eim_id: str, counter: int, code: int, transaction: bytes | None = None) -> dict:
    """euiccPackageErrorDataSigned { eimId, counterValue, euiccPackageErrorCode } (MTD_EUICC_PKG_ERROR_SIGNED and _2,
    pages 155, 168 and 169; #PACKAGE_RES_ERROR_CODE_REPLAY_ERROR, page 179)."""
    value = {"eimId": eim_id, "counterValue": counter}
    if transaction is not None:
        value["eimTransactionId"] = transaction
    value["euiccPackageErrorCode"] = code
    return value


# ---- ProfileInfo of a listProfileInfo result (SGP.32 v1.3's ProfileInfo, clause 4.4) -------------------------------

def list_profile(number: int, aid: bytes, state: int) -> dict:
    """#PROFILE_INFOn_LISTPROFILE (SGP.33-1 v1.2 Annex D.1.2, page 180): iccid, isdpAid, profileState,
    serviceProviderName, profileName, profileClass operational; ecallIndication FALSE, fallbackAttribute FALSE and
    fallbackAllowed FALSE marked OPTIONAL (Session.check's choose fills them per the card's answer)."""
    return {"iccid": isdr.ICCID[number], "isdpAid": aid, "profileState": state, "serviceProviderName": isdr.SP_NAME[number],
            "profileName": isdr.PROFILE_NAME[number], "profileClass": 2}


# ecallIndication BOOLEAN OPTIONAL, fallbackAllowed BOOLEAN OPTIONAL: absent or FALSE. fallbackAttribute is BOOLEAN DEFAULT
# FALSE (SGP.32 v1.3 module): in DER a value equal to its DEFAULT is absent (X.690 (02/2021) clause 11.5), so only its
# absence is the annex's "fallbackAttribute FALSE" in DER.
OPTIONAL_FALSE = ("ecallIndication", "fallbackAllowed")


def choose_profiles(expected: list[dict], key: str, optional: bool):
    """A choose() for Session.check over listProfileInfoResult profileInfoListOk: the card's order (SGP.33-1 v1.2 clause
    2.2.3.4, page 20: the order of profileInfoListOk is not checked), each expected ProfileInfo matched by `key` and, for
    the default tag list (optional), given ecallIndication / fallbackAllowed FALSE where the card's has the member."""

    def choose(got: dict, want: dict) -> dict:
        try:
            listed = got["euiccResult"][0][1][1]
            items = list(listed) if isinstance(listed, list) else []
        except (KeyError, IndexError, TypeError):
            items = []
        left = [dict(e) for e in expected]
        ordered = []
        for item in items:
            match = next((e for e in left if e.get(key) == item.get(key)), None)
            if match is None:
                continue
            left.remove(match)
            for member in OPTIONAL_FALSE if optional else ():
                if member in item:
                    match[member] = False
            ordered.append(match)
        ordered += left
        out = dict(want)
        kind, value = want["euiccResult"][0]
        out["euiccResult"] = [(kind, ("profileInfoListOk", ordered))] + list(want["euiccResult"][1:])
        return out

    return choose


# ---- the procedures ------------------------------------------------------------------------------------------------

def ic(ipad) -> list[str]:
    """IC1 and IC2: PROC_EUICC_INITIALIZATION_SEQUENCE and PROC_OPEN_LOGICAL_CHANNEL_AND_SELECT_ISDR (page 173)."""
    return ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()


def init_state_changed(ipad, reset: bool = True) -> list[str]:
    """PROC_EUICC_INITIALIZATION_SEQUENCE_eUICCProfileStateChanged (pages 173 and 174): RESET and an ATR; [SELECT_MF],
    an FCP template and '9000'; [TERMINAL_CAPABILITY_IPAd] '9000'; [TERMINAL_PROFILE_eUICCProfileStateChanged] (page
    184), the toolkit initialisation, then '9000'. reset=False runs its steps 2 to 4 ("Execute IC1 from step 2 to step
    4")."""
    import tca_initialise

    problems = []
    if reset:
        ipad.card.reset()
        if not ipad.card.atr:
            problems.append("IC1 step 1: no ATR")
    ipad.channel = 0
    data, sw = ipad.card.send(sgp33_lib.SELECT_MF)
    if sw != 0x9000 or not data or data[0] != 0x62:
        problems.append(f"IC1 step 2: SELECT_MF answered {sw:04X} {data.hex().upper()}")
    _, sw = ipad.card.send(sgp33_lib.TERMINAL_CAPABILITY_IPAD)
    if sw != 0x9000:
        problems.append(f"IC1 step 3: TERMINAL_CAPABILITY_IPAd answered {sw:04X}")
    _, sw = ipad.card.send(TERMINAL_PROFILE_STATE_CHANGED)
    for _ in range(16):
        if sw >> 8 != 0x91:
            break
        command, fsw = ipad.card.send(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
        if fsw != 0x9000:
            problems.append(f"IC1 step 4: FETCH answered {fsw:04X}")
            break
        response = tca_initialise.terminal_response(command)
        _, sw = ipad.card.send(bytes([0x80, 0x14, 0x00, 0x00, len(response)]) + response)
    if sw != 0x9000:
        problems.append(f"IC1 step 4: the toolkit initialisation ended with {sw:04X}")
    return problems


def fetch_refresh(step: str, ipad, sw: int, qualifier: int) -> tuple[bytes, list[str]]:
    """FETCH 'XX' after '91XX': one REFRESH proactive command (TS 102 223 v18.3 clause 6.6.13 page 86, type '01') with the
    qualifier ('04' UICC Reset, '09' eUICC Profile State Change, clause 8.6 page 150), device identities UICC to
    terminal. The command, for its TERMINAL RESPONSE."""
    if sw >> 8 != 0x91:
        return b"", [f"{step}: no FETCH: the command before answered {sw:04X}, not '91XX'"]
    command, fsw = ipad.card.send(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
    problems = isdr.sw_problem(step, fsw)
    body = isdr.one_tlv(command, 0xD0)
    if body is None or len(command) != sw & 0xFF:
        return command, problems + [f"{step}: FETCH gave {command.hex().upper()}, not one proactive command of {sw & 0xFF} octets"]
    try:
        objects = {t & 0x7F: v for t, v, _ in isdr.tlvs(body)}
    except ValueError as err:
        return command, problems + [f"{step}: the proactive command: {err}"]
    details = objects.get(0x01, b"")
    if len(details) != 3 or details[1] != 0x01 or details[2] != qualifier:
        problems.append(f"{step}: command details {details.hex().upper()}, not REFRESH ('01') with qualifier '{qualifier:02X}'")
    if objects.get(0x02) != bytes.fromhex("8182"):
        problems.append(f"{step}: device identities {objects.get(0x02, b'').hex().upper()}, not UICC to terminal '8182'")
    return command, problems


def terminal_response_performed(command: bytes) -> bytes:
    """TERMINAL RESPONSE "command performed successfully" to a proactive command (TS 102 223 v18.3 clause 6.8, page 101: its
    command details, device identities terminal to UICC '82 81', result '00')."""
    body = isdr.one_tlv(command, 0xD0) or b""
    details = next((whole for t, _, whole in isdr.tlvs(body) if t & 0x7F == 0x01), b"")
    data = details + bytes.fromhex("82028281" "830100")
    return bytes([0x80, 0x14, 0x00, 0x00, len(data)]) + data


def select_iccid_read(step: str, ipad, want_sw: int, iccid: bytes | None) -> list[str]:
    """[SELECT_ICCID] (page 184) on the basic channel answered want_sw; then, with an ICCID, [READ_BINARY] with
    <L>='0A' answered that ICCID and '9000'."""
    _, sw = ipad.card.send(SELECT_ICCID)
    problems = isdr.sw_problem(f"{step} [SELECT_ICCID]", sw, want_sw)
    if iccid is not None:
        data, sw = ipad.card.send(bytes.fromhex("00B000000A"))
        problems += isdr.exact(f"{step} [READ_BINARY] <L>='0A'", "the ICCID", data, sw, iccid)
    return problems


def profile_by_aid(step: str, session: Session, name: str, expected: list[dict]) -> list[str]:
    """MTD_STORE_DATA(MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>)) (page 170): profileInfoListOk with the expected
    ProfileInfo (tests/test_sgp33_isdr.py's listed and profile_info: the default tag list over the profile's metadata)."""
    data, sw = session.ipad.store_data(isdr.info_request(searchCriteria=("isdpAid", session.aids[1])))
    return isdr.listed(step, name, data, sw, expected)


def cleared(step: str, session: Session) -> list[str]:
    """No Notification and no eUICC Package Result stored: each one listed by RetrieveNotificationsList (all
    Notifications; searchCriteria euiccPackageResults, SGP.32 v1.3 clause 5.9.11 page 134) and removed by
    RemoveNotificationFromList with its seqNumber (clause 5.9.12, page 135), answered ok; both lists then empty."""
    c = codec()
    problems = []
    for label, request in (("Notifications", {}), ("eUICC Package Results", {"searchCriteria": ("euiccPackageResults", None)})):
        encoded = c.encode("RetrieveNotificationsListRequest", request)
        data, sw = session.ipad.store_data(encoded)
        try:
            kind, items = c.decode("RetrieveNotificationsListResponse", data)
        except Exception:  # noqa: BLE001
            return problems + [f"{step}: RetrieveNotificationsList ({label}) answered {sw:04X} {data[:24].hex().upper()}"]
        if request:
            from collections import Counter

            listed = [whole for _, _, whole in isdr.tlvs(isdr.one_tlv(isdr.one_tlv(data, 0xBF2B) or b"", 0xA2) or b"")]
            if Counter(listed) != Counter(session.kept):
                problems.append(f"{step}: RetrieveNotificationsList listed {len(listed)} eUICC Package Results, not the "
                                f"{len(session.kept)} signed ones the card answered, octet for octet")
            session.kept = []
        numbers = []
        for item in items if isinstance(items, list) else []:
            choice, value = item
            if choice == "profileInstallationResult":
                numbers.append(value["profileInstallationResultData"]["notificationMetadata"]["seqNumber"])
            elif choice == "otherSignedNotification":
                numbers.append(value["tbsOtherNotification"]["seqNumber"])
            elif choice == "euiccPackageResultSigned":
                numbers.append(value["euiccPackageResultDataSigned"]["seqNumber"])
        for number in numbers:
            session.highest = max(session.highest, number)
            answer, sw = session.ipad.store_data(c.encode("NotificationSentRequest", {"seqNumber": number}))
            if sw != 0x9000 or answer != c.encode("NotificationSentResponse", {"deleteNotificationStatus": 0}):
                problems.append(f"{step}: RemoveNotificationFromList({number}) answered {sw:04X} {answer.hex().upper()}")
        data, sw = session.ipad.store_data(encoded)
        empty = c.encode("RetrieveNotificationsListResponse", ("euiccPackageResultList", []) if request else ("notificationList", []))
        if sw != 0x9000 or data != empty:
            problems.append(f"{step}: the {label} are not all removed: {sw:04X} {data[:24].hex().upper()}")
    return problems


def prepare(ipad, identity: pathlib.Path, seed: str, installs: tuple = (), configs: tuple = (), enabled: int | None = None,
            add: str = "initial") -> tuple[Session, list[str]]:
    """The initial conditions, built through the card's functions before IC1 (problems prefixed "initial condition"):
    the Common Initial State of SGP.33-1 v1.2 Annex G.1.1 (tests/test_sgp33_isdr.py's emptied: the image's profile
    deleted); IC1 and IC2; <EUICC_CI_PK_ID_TO_BE_USED> from #R_EUICC_INFO1 (the first CI of euiccCiPKIdListForSigning);
    each PROFILE_OPERATIONALn installed by the default downloading process (clause 2.2.3.2, page 19;
    sgp33_download.install); the eIM configurations of Annex A by AddInitialEim (SGP.32 v1.3 clause 5.9.4), answered
    addInitialEimOk with one addOk each; the profile to be Enabled enabled by an eUICC Package (clause 2.2.3.3, pages 19
    and 20: the ICCID, REFRESH in UICC Reset mode) with a counter below <S_COUNTER_VALUE>; the Notifications and eUICC
    Package Results removed (Annex G.1.1: both lists empty); each profile's state read back."""
    from pySim.esim import rsp

    session = Session(ipad, identity, seed)
    problems = isdr.emptied(ipad)
    problems += [f"initial condition: {p}" for p in ic(ipad)]
    data, sw = ipad.store_data(bytes.fromhex("BF2000"))
    session.ci = isdr.info1_first_signing("initial condition #R_EUICC_INFO1", data, sw, problems) or b""
    for number in installs:
        aid, more = dl.install(ipad, identity, number, f"{seed}/PROFILE_OPERATIONAL{number}", conf="EMPTY", step="initial condition")
        if more:
            return session, problems + more
        session.aids[number] = aid
    if configs:
        entries = [config(name, ci=session.ci) for name in configs]
        data, sw = session.send(codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": entries}), script=True)
        want = codec().encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)] * len(entries)))
        problems += isdr.exact("initial condition AddInitialEim", "addInitialEimOk", data, sw, want)
    if enabled is not None:
        counter = session.next_counter
        session.next_counter += 1
        iccid = isdr.ICCID[enabled]
        data, sw = session.send(package(session.eid, counter, psmos(enable(iccid))))
        problems += session.check(f"initial condition enable PROFILE_OPERATIONAL{enabled}", data, sw, "91XX", "result",
                                  result(TEST_EIM_ID1, counter, [("enableResult", 0)]))
        _, more = fetch_refresh("initial condition REFRESH", ipad, sw, REFRESH_UICC_RESET)
        problems += more + [f"initial condition: {p}" for p in ic(ipad)]
    problems += cleared("initial condition", session)
    if installs:
        data, sw = ipad.store_data(rsp.asn1.encode("ProfileInfoListRequest", {"tagList": bytes.fromhex("5A9F70")}))
        problems += isdr.listed("initial condition (the states built)", "the profiles installed", data, sw,
                                [{"iccid": isdr.ICCID[n], "profileState": 1 if n == enabled else 0} for n in installs])
    return session, ["initial condition: " + p if not p.startswith("initial condition") else p for p in problems]


# ---- the run, the record and the replay ----------------------------------------------------------------------------

def begin(ipad, key: str) -> None:
    """A fresh card for a sequence: the case's flash copy as it was given (tests/test_sgp33_isdr.py's fresh_card), or the
    recording / replaying card's own begin."""
    if hasattr(ipad.card, "begin"):
        ipad.card.begin(key)
        ipad.channel = 0
        return
    isdr.fresh_card(ipad)


def run(ipad, sequences: dict) -> dict[str, list[str]]:
    """Each sequence on a fresh card; a string instead of a function is the document's reason for no test ("not
    applicable: ..."); an exception (SystemExit included: the vectors' codec ends that way) is the sequence's problem."""
    out = {}
    for name, sequence in sequences.items():
        if isinstance(sequence, str):
            out[name] = [NA + sequence]
            continue
        try:
            begin(ipad, name)
            out[name] = sequence()
        except (Exception, SystemExit) as err:  # noqa: BLE001
            out[name] = [f"exception {type(err).__name__}: {err} at line {traceback.extract_tb(err.__traceback__)[-1].lineno}"]
    return out


class RecordingCard:
    """The live card, every power-up and exchange kept per sequence (begin starts a new list on the pristine flash)."""

    def __init__(self, card) -> None:
        self.card = card
        self.host, _, self.file = card.process.args[:3]
        self.pristine = pathlib.Path(self.file).read_bytes()
        self.record: dict[str, list] = {}
        self.events: list = []
        self._wrap()

    def _wrap(self) -> None:
        original = self.card._raw

        def raw(apdu: bytes) -> tuple[bytes, int]:
            data, sw = original(apdu)
            self.events.append(["apdu", apdu.hex(), data.hex(), sw])
            return data, sw

        self.card._raw = raw
        self.atr = self.card.atr

    def begin(self, key: str) -> None:
        import tca_card

        self.card.close()
        pathlib.Path(self.file).write_bytes(self.pristine)
        self.card = tca_card.OfflineCard(self.host, self.file)
        self.events = [["reset", self.card.atr.hex()]]
        self.record[key] = self.events
        self._wrap()

    def send(self, apdu: bytes):
        return self.card.send(apdu)

    def reset(self) -> None:
        self.card.reset()
        self.atr = self.card.atr
        self.events.append(["reset", self.card.atr.hex()])

    def close(self) -> None:
        self.card.close()


class ReplayCard:
    """Recorded answers, per sequence, in their order. strict: each command has to be the recorded one. flip: (key,
    answer number, offset): one octet of that answer of that sequence changed (the teeth of SGP.33-1's checks)."""

    def __init__(self, record: dict, strict: bool, flip: tuple | None = None) -> None:
        self.record = record
        self.strict = strict
        self.flip = flip
        self.events: list = []
        self.at = 0
        self.atr = b""
        self.key = ""

    def begin(self, key: str) -> None:
        import copy

        if key not in self.record:
            raise RuntimeError(f"replay: no record of {key}")
        self.key = key
        self.events = copy.deepcopy(self.record[key])
        self.at = 0
        if self.flip and self.flip[0] == key:
            answers = [e for e in self.events if e[0] == "apdu" and e[2]]
            data = bytearray.fromhex(answers[self.flip[1]][2])
            data[self.flip[2] % len(data)] ^= 0x01
            answers[self.flip[1]][2] = data.hex()
        self.reset()

    def _next(self, kind: str) -> list:
        if self.at >= len(self.events) or self.events[self.at][0] != kind:
            raise RuntimeError(f"replay: {kind} where the record of {self.key} has "
                               f"{self.events[self.at][0] if self.at < len(self.events) else 'nothing'} (event {self.at})")
        event = self.events[self.at]
        self.at += 1
        return event

    def _raw(self, apdu: bytes) -> tuple[bytes, int]:
        event = self._next("apdu")
        if self.strict and bytes.fromhex(event[1]) != apdu:
            raise RuntimeError(f"replay: command {apdu.hex()[:40]} where the record of {self.key} has {event[1][:40]} (event {self.at - 1})")
        return bytes.fromhex(event[2]), event[3]

    def send(self, apdu: bytes) -> tuple[bytes, int]:
        data, sw = self._raw(apdu)
        if sw >> 8 == 0x6C and len(apdu) == 5:
            data, sw = self._raw(apdu[:4] + bytes([sw & 0xFF]))
        collected = data
        while sw >> 8 == 0x61:
            more, sw = self._raw(bytes([apdu[0] & 0x03, 0xC0, 0x00, 0x00, sw & 0xFF]))
            collected += more
        return collected, sw

    def reset(self) -> None:
        self.atr = bytes.fromhex(self._next("reset")[1])

    def close(self) -> None:
        pass


def prepared() -> None:
    """What the cases need before the first card: the module, the eIM key, the icons of SGP.23 Annex H."""
    codec()
    eim_key()
    for number in (1, 2, 3):
        isdr.icon_of(number)


def main(cases: list, title: str, doc: str) -> int:
    """Usage: <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file> [--flip <case> <seq> <n> <offset>]]
    [--only <case>]."""
    args = sys.argv[1:]
    if len(args) < 3:
        print(doc)
        return 2
    mkimage, host, work = args[0], args[1], pathlib.Path(args[2]).resolve()
    options = args[3:]

    def option(name: str, count: int = 1):
        if name not in options:
            return None
        at = options.index(name)
        return options[at + 1] if count == 1 else options[at + 1:at + 1 + count]

    record, replay, only = option("--record"), option("--replay"), option("--only")
    flip = option("--flip", 4)
    try:
        import pySim.esim.rsp  # noqa: F401

        prepared()
        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable, Unavailable) as err:
        print(f"skipped: {title}: {err}")
        return SKIP
    recorded = json.loads(pathlib.Path(replay).read_text()) if replay else {}
    kept = {}
    counts = {"HELD": 0, "NOT APPLICABLE": 0, "WAITING": 0, "FAILED": 0}
    for case in cases:
        if only and case.__name__ != only:
            continue
        if replay:
            flipped = (flip[1], int(flip[2]), int(flip[3])) if flip and flip[0] == case.__name__ else None
            ipad = object.__new__(sgp33_lib.Ipad)
            ipad.card = ReplayCard(recorded.get(case.__name__, {}), strict=flipped is None, flip=flipped)
            ipad.channel = 0
        else:
            copy = work / f"{case.__name__}.flash"
            shutil.copy(flash, copy)
            ipad = sgp33_lib.Ipad(host, copy)
            if record:
                ipad.card = RecordingCard(ipad.card)
        try:
            results = case(ipad, identity)
        finally:
            ipad.close()
        if record and not replay:
            kept[case.__name__] = ipad.card.record
        for sequence, problems in results.items():
            kind = verdict(problems)
            counts[kind] += 1
            print(f"{kind} {case.__name__} {sequence}" + (f": {'; '.join(problems)}" if kind != "HELD" else ""))
    if record:
        pathlib.Path(record).write_text(json.dumps(kept))
    print(f"{title}: " + ", ".join(f"{v} {k.lower()}" for k, v in counts.items()))
    return 1 if counts["FAILED"] else 0


def verdict(problems: list[str]) -> str:
    """As tests/test_sgp33_record.py's outcome()."""
    if not problems:
        return "HELD"
    if all(p.startswith(NA) for p in problems):
        return "NOT APPLICABLE"
    if all(p.startswith(WAIT) for p in problems):
        return "WAITING"
    return "FAILED"
