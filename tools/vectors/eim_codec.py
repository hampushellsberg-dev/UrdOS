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

"""UrdOS: the vectors of tests/test_eim_codec.c (tests/vectors/eim_codec.inc), written by a second implementation.

The second implementation is asn1tools on the ASN.1 module of GSMA SGP.32 v1.3 (the copy the specification library
unpacked from the document) together with the modules it imports from: the SGP.22 version 2 module and the two PKIX
modules, as pySim has them. Every value is encoded, decoded again and compared member for member with what went in,
because asn1tools drops a member its module does not have without a word; a vector that lost one ends the run.

Where pySim's SGP.22 module differs from the text of SGP.22 v2.7, the text wins. One place is used here:
ProfileInfoListRequest has a third member, iotSpecificTagList [APPLICATION 29] (SGP.22 v2.7 clause 5.7.15, page 216),
which pySim's module lacks; the definition of the page is put in its place before the modules are compiled.

What asn1tools cannot write (a member left out that the module has in every value, an encoding that is not DER, a
member out of its order) is put together here from tags, lengths and contents, with the outcome the codec owes for it
and the clause that says so. The builder of those is held to asn1tools on every whole package before it is used.

Usage:
    eim_codec.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/eim_codec.inc]
    eim_codec.py --check <the two inputs> tests/vectors/eim_codec.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import asn1tools

# ---- the modules ----

V27_PROFILE_INFO_LIST_REQUEST = """ProfileInfoListRequest ::= [45] SEQUENCE { -- Tag 'BF2D'
    searchCriteria [0] CHOICE {
        isdpAid [APPLICATION 15] OctetTo16, -- AID of the ISD-P, tag '4F'
        iccid Iccid, -- ICCID, tag '5A'
        profileClass [21] ProfileClass -- Tag '95'
    } OPTIONAL,
    tagList [APPLICATION 28] OCTET STRING OPTIONAL, -- tag '5C'
    iotSpecificTagList [APPLICATION 29] OCTET STRING OPTIONAL -- tag '5D'
}
"""


def load(pysim_rsp: pathlib.Path, sgp32: pathlib.Path):
    texts = [p.read_text(encoding="utf-8") for p in sorted(pysim_rsp.iterdir()) if p.name.endswith(".asn")]
    text = "\n".join(texts) + "\n" + sgp32.read_text(encoding="utf-8", errors="replace")
    pattern = re.compile(r"ProfileInfoListRequest ::= \[45\] SEQUENCE \{.*?\n\}\n", re.S)
    found = pattern.findall(text)
    if len(found) != 1 or "iotSpecificTagList" in found[0]:
        sys.exit("the SGP.22 module is not the one this script knows: ProfileInfoListRequest")
    text = pattern.sub(lambda _m: V27_PROFILE_INFO_LIST_REQUEST, text)
    parsed = asn1tools.parse_string(text)
    return asn1tools.compile_dict(parsed, codec="der"), parsed


# ---- octets ----


def tlv(tag: str, content: bytes = b"") -> bytes:
    """A value from its tag (hex) and content, with the length in its shortest form (X.690 clause 10.1)."""
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return bytes.fromhex(tag) + length + content


def first(data: bytes) -> tuple[bytes, bytes, bytes]:
    """The first value of data: its tag, its content, what is behind it."""
    at = 1
    if data[0] & 0x1F == 0x1F:
        while data[at] & 0x80:
            at += 1
        at += 1
    tag = data[:at]
    length = data[at]
    at += 1
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[at : at + count], "big")
        at += count
    return tag, data[at : at + length], data[at + length :]


def content(data: bytes) -> bytes:
    tag, inner, rest = first(data)
    assert rest == b"", "one value expected"
    return inner


def integer(value: int) -> bytes:
    """The content of an INTEGER (X.690 clause 8.3)."""
    return value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True)


# ---- the second implementation, with the member check ----


class Reference:
    def __init__(self, spec):
        self.spec = spec
        self.count = 0

    @staticmethod
    def plain(value):
        if isinstance(value, dict):
            return {k: Reference.plain(v) for k, v in value.items()}
        if isinstance(value, (list,)):
            return [Reference.plain(v) for v in value]
        if isinstance(value, tuple):
            return tuple(Reference.plain(v) for v in value)
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        return value

    def kind(self, name: str):
        """The type by its name; SGP.32's own where both modules have one of the name (ProfileInfo)."""
        return self.spec.modules["SGP32Definitions"].get(name) or self.spec.types[name]

    def decode(self, name: str, encoded: bytes):
        return self.plain(self.kind(name).decode(encoded))

    def encode(self, name: str, value, defaults=None) -> bytes:
        encoded = self.kind(name).encode(value)
        back = self.decode(name, encoded)
        want = self.plain(value)
        # Only a DEFAULT that the caller names may appear by itself in what comes back.
        for path in defaults or ():
            path(want)
        if back != want:
            sys.exit(f"{name}: the encoding does not hold what went in\n  in:   {want}\n  back: {back}")
        self.count += 1
        return bytes(encoded)


def hexs(data) -> str:
    if data is None:
        return "NULL"
    # A string literal of more than 4095 characters is more than a C99 compiler has to take, and the tree builds pedantic.
    if len(data) > 2000:
        sys.exit(f"a vector of {len(data)} octets: too long for one string literal of the test")
    return '"' + bytes(data).hex().upper() + '"'


# ---- fixed material ----

# A certificate and a public key made once for these vectors (C=XX, O=Test, CN=eim.example.test; P-256; the key pair
# is of no use to anyone): the codec hands them through as octets and looks into neither.
CERTIFICATE = bytes.fromhex(
    "3082017F30820125A00302010202020102300A06082A8648CE3D0403023037310B3009060355040613025858310D300B060355040A0C0454"
    "6573743119301706035504030C1065696D2E6578616D706C652E74657374301E170D3236303130313030303030305A170D33363031303130"
    "30303030305A3037310B3009060355040613025858310D300B060355040A0C04546573743119301706035504030C1065696D2E6578616D70"
    "6C652E746573743059301306072A8648CE3D020106082A8648CE3D0301070342000441F648F9333C0CA0C05EA11237154BCE9A72D43ED115"
    "278050F2E932D539197C9FC9EAFBF8087BEAB64B8F619C90EE75747454C7BC96270617D7BE575AE28AC3A321301F301D0603551D0E041604"
    "147C5B8A60F09E3DCC78D92B9AF42E16FB28855A0F300A06082A8648CE3D0403020348003045022100F36942073FBB28013EC4769F35A941"
    "D27F3468FB324F53C2150079034E71F16F022056F5D21CDFCA1FB56D7CCA6492AAD86D5DE21606F932F2733DF7710526CD7394"
)
PUBLIC_KEY = bytes.fromhex(
    "3059301306072A8648CE3D020106082A8648CE3D0301070342000441F648F9333C0CA0C05EA11237154BCE9A72D43ED115278050F2E932D5"
    "39197C9FC9EAFBF8087BEAB64B8F619C90EE75747454C7BC96270617D7BE575AE28AC3"
)
EID = bytes.fromhex("89049032123451234512345678901235")
ICCID = bytes.fromhex("98882002143658709214")
ICCID2 = bytes.fromhex("98882002143658709224")
CI_PKID = bytes(range(0xC0, 0xD4))
SIGNATURE = bytes((7 * i + 1) & 0xFF for i in range(64))
LONG_ID = "\u00e9" * 128  # 128 characters of two octets each: the bound counts characters (X.680 clause 51.5.4)

INTEGER_ABSENT, INTEGER_VALUE, INTEGER_MINUS_ONE, INTEGER_OUTSIDE = 0, 1, 2, 3
KEY_ABSENT, KEY_PUBLIC, KEY_CERTIFICATE = 0, 1, 2
FINE, END, BAD, DAMAGED, REFUSED = "URDOS_EIM_FINE", "URDOS_EIM_END", "URDOS_EIM_BAD", "URDOS_EIM_DAMAGED", "URDOS_EIM_REFUSED"

# The sets of result codes: the constant's prefix in urdos/eim_codec.h and where the INTEGER stands in the module.
SETS = [
    ("PACKAGE_ERROR", "EuiccPackageErrorCode"),
    ("PACKAGE_UNSIGNED_ERROR", "EuiccPackageUnsignedErrorCode"),
    ("TERMINATED", "EuiccResultData.processingTerminated"),
    ("ENABLE", "EnableProfileResult"),
    ("DISABLE", "DisableProfileResult"),
    ("DELETE", "DeleteProfileResult"),
    ("PROFILE_LIST", "ProfileInfoListError"),
    ("CONFIGURE_IMMEDIATE", "ConfigureImmediateEnableResult"),
    ("ADD_EIM", "AddEimResult.addEimResultCode"),
    ("DELETE_EIM", "DeleteEimResult"),
    ("UPDATE_EIM", "UpdateEimResult"),
    ("LIST_EIM", "ListEimResult.listEimError"),
    ("ROLLBACK", "RollbackProfileResult"),
    ("SET_FALLBACK", "SetFallbackAttributeResult"),
    ("UNSET_FALLBACK", "UnsetFallbackAttributeResult"),
    ("SET_DP_ADDRESS", "SetDefaultDpAddressResponse.setDefaultDpAddressResult"),
    ("ADD_INITIAL", "AddInitialEimResponse.addInitialEimError"),
    ("IMMEDIATE_ENABLE", "ImmediateEnableResponse.immediateEnableResult"),
    ("PROFILE_ROLLBACK", "ProfileRollbackResponse.cmdResult"),
    ("IMMEDIATE_ENABLING", "ConfigureImmediateProfileEnablingResponse.configImmediateEnableResult"),
    ("EXECUTE_FALLBACK", "ExecuteFallbackMechanismResponse.executeFallbackMechanismResult"),
    ("RETURN_FROM_FALLBACK", "ReturnFromFallbackResponse.returnFromFallbackResult"),
    ("CONNECTIVITY", "ConnectivityParametersError"),
    ("ID_TYPE", "EimIdType"),
]
# The alternative of EuiccResultData that carries a set, where a set is a result of a PSMO or an eCO.
RESULT_OF = {
    "TERMINATED": "processingTerminated",
    "ENABLE": "enableResult",
    "DISABLE": "disableResult",
    "DELETE": "deleteResult",
    "PROFILE_LIST": "listProfileInfoResult",
    "CONFIGURE_IMMEDIATE": "configureImmediateEnableResult",
    "ADD_EIM": "addEimResult",
    "DELETE_EIM": "deleteEimResult",
    "UPDATE_EIM": "updateEimResult",
    "LIST_EIM": "listEimResult",
    "ROLLBACK": "rollbackResult",
    "SET_FALLBACK": "setFallbackAttributeResult",
    "UNSET_FALLBACK": "unsetFallbackAttributeResult",
    "SET_DP_ADDRESS": "setDefaultDpAddressResult",
}
RESULT_KINDS = [
    "enableResult",
    "disableResult",
    "deleteResult",
    "listProfileInfoResult",
    "getRATResult",
    "configureImmediateEnableResult",
    "addEimResult",
    "deleteEimResult",
    "updateEimResult",
    "listEimResult",
    "rollbackResult",
    "setFallbackAttributeResult",
    "unsetFallbackAttributeResult",
    "processingTerminated",
    "setDefaultDpAddressResult",
]
PSMO = {
    "enable": 3,
    "disable": 4,
    "delete": 5,
    "listProfileInfo": 45,
    "getRAT": 6,
    "configureImmediateEnable": 7,
    "setFallbackAttribute": 8,
    "unsetFallbackAttribute": 9,
    "setDefaultDpAddress": 101,
}
ECO = {"addEim": 0x108, "deleteEim": 0x109, "updateEim": 0x10A, "listEim": 0x10B}


def snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).upper()


def named_numbers(parsed, place: str) -> list[tuple[str, int]]:
    """The named numbers of an INTEGER of the SGP.32 module, by its type or by Type.member."""
    types = parsed["SGP32Definitions"]["types"]
    names = place.split(".")
    node = types[names[0]]
    for member in names[1:]:
        while node["type"] in types:
            node = types[node["type"]]
        node = next(m for m in node["members"] if isinstance(m, dict) and m.get("name") == member)
    if node["type"] != "INTEGER" or "named-numbers" not in node:
        sys.exit(f"{place}: not an INTEGER of named numbers")
    return sorted(node["named-numbers"].items(), key=lambda row: row[1])


# ---- EimConfigurationData ----


def protocols_mask(value) -> int:
    data, bits = value
    return sum(1 << i for i in range(min(bits, 5)) if data[i // 8] & (0x80 >> (i % 8)))


def state_of(value, minus_one: bool) -> tuple[int, int]:
    if value is None:
        return INTEGER_ABSENT, 0
    if 0 <= value <= 0xFFFFFFFF:
        return INTEGER_VALUE, value
    if value == -1 and minus_one:
        return INTEGER_MINUS_ONE, 0
    return INTEGER_OUTSIDE, 0


def characters(octets: bytes | None) -> int:
    return -1 if octets is None else len(octets.decode("utf-8"))


class Config:
    """One EimConfigurationData: what asn1tools is given, or octets put together by hand, and what the codec has to read."""

    def __init__(self, ref: Reference, value: dict | None = None, raw: bytes | None = None, expect: dict | None = None):
        self.value = value
        if value is not None:
            self.encoded = ref.encode("EimConfigurationData", value)
            key = value.get("eimPublicKeyData")
            tls = value.get("trustedPublicKeyDataTls")
            proprietary = value.get("eSipaProprietaryProtocolInformation")
            counter = state_of(value.get("counterValue"), False)
            token = state_of(value.get("associationToken"), True)
            self.expect = {
                "eim_id": value["eimId"].encode("utf-8"),
                "fqdn": value["eimFqdn"].encode("utf-8") if "eimFqdn" in value else None,
                "id_type": value.get("eimIdType", -1),
                "counter_state": counter[0],
                "counter": counter[1],
                # Not in the row: what updateEim's item d answers (clause 3.5.2, page 91), read by codes().
                "negative": isinstance(value.get("counterValue"), int) and value["counterValue"] < 0,
                "token_state": token[0],
                "token": token[1],
                "key_kind": KEY_ABSENT if key is None else (KEY_PUBLIC if key[0] == "eimPublicKey" else KEY_CERTIFICATE),
                "key": None if key is None else content(PUBLIC_KEY if key[0] == "eimPublicKey" else CERTIFICATE),
                "tls_kind": KEY_ABSENT if tls is None else (KEY_PUBLIC if tls[0] == "trustedEimPkTls" else KEY_CERTIFICATE),
                "tls": None if tls is None else content(PUBLIC_KEY if tls[0] == "trustedEimPkTls" else CERTIFICATE),
                "protocols": protocols_mask(value["eimSupportedProtocol"]) if "eimSupportedProtocol" in value else -1,
                "ci_pkid": value.get("euiccCiPKId"),
                "indirect": 1 if "indirectProfileDownload" in value else 0,
                "proprietary": None if proprietary is None else content(ref.encode("VendorSpecificExtension", proprietary)),
            }
        else:
            self.encoded = raw
            self.expect = expect
        self.index = -1

    # The faults the text names a code for, in the text's order (SGP.32 v1.3 clauses 5.9.4, 3.5.1.1 and 3.5.1.3).
    def codes(self) -> tuple[int, int, int]:
        e = self.expect
        id_fine = 1 <= characters(e["eim_id"]) <= 128
        counter_fine = e["counter_state"] != INTEGER_OUTSIDE
        token_fine = e["token_state"] in (INTEGER_ABSENT, INTEGER_MINUS_ONE)
        initial = 6 if not counter_fine else 7 if not id_fine else 5 if not token_fine else 0
        add = 7 if not id_fine else 6 if not counter_fine else 5 if not token_fine else 0
        nothing = (
            e["counter_state"] == INTEGER_ABSENT
            and e["key_kind"] == KEY_ABSENT
            and e["id_type"] < 0
            and e["fqdn"] is None
            and e["protocols"] < 0
            and e["tls_kind"] == KEY_ABSENT
            and e["ci_pkid"] is None
            and not e["indirect"]
        )
        # updateEim's item d (clause 3.5.2, page 91): a counter lower than the stored one
        # without new eimPublicKeyData is commandError; a negative counter is lower than any.
        lower = not counter_fine and e.get("negative", False) and e["key_kind"] == KEY_ABSENT
        update = 1 if not id_fine else 7 if e["token_state"] != INTEGER_ABSENT else 7 if nothing else 7 if lower else 6 if not counter_fine else 0
        return initial, add, update

    def row(self) -> str:
        e = self.expect
        initial, add, update = self.codes()
        return "{ %s, %s, %d, %d, %dul, %d, %dul, %d, %s, %d, %s, %d, %s, %d, %s, %d, %d, %d }" % (
            hexs(e["eim_id"]),
            hexs(e["fqdn"]),
            e["id_type"],
            e["counter_state"],
            e["counter"],
            e["token_state"],
            e["token"],
            e["key_kind"],
            hexs(e["key"]),
            e["tls_kind"],
            hexs(e["tls"]),
            e["protocols"],
            hexs(e["ci_pkid"]),
            e["indirect"],
            hexs(e["proprietary"]),
            initial,
            add,
            update,
        )


class Out:
    def __init__(self):
        self.lines: list[str] = []
        self.configs: list[Config] = []
        self.operations: list[str] = []
        self.results: list[str] = []
        self.id_infos: list[str] = []
        self.added: list[str] = []

    def config(self, c: Config) -> int:
        if c.index < 0:
            c.index = len(self.configs)
            self.configs.append(c)
        return c.index

    def table(self, kind: str, name: str, rows: list[str]) -> None:
        self.lines.append(f"static const {kind} {name}[] = {{")
        self.lines.extend(f"    {row}," for row in rows)
        if not rows:
            self.lines.append("    { 0 },")
        self.lines.append("};")
        self.lines.append(f"static const unsigned {name}_COUNT = {len(rows)}u;")
        self.lines.append("")


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, parsed = load(pysim_rsp, sgp32)
    ref = Reference(spec)
    out = Out()
    certificate = spec.decode("Certificate", CERTIFICATE)
    public_key = spec.decode("SubjectPublicKeyInfo", PUBLIC_KEY)
    if (
        bytes(spec.encode("Certificate", certificate)) != CERTIFICATE
        or bytes(spec.encode("SubjectPublicKeyInfo", public_key)) != PUBLIC_KEY
    ):
        sys.exit("the fixed certificate or key does not come back from the PKIX module as it went in")

    # A tagged reference to a tagged CHOICE has one tag, not two (X.680 clause 31.2.7, X.690 clause 8.14.4). asn1tools
    # as its author publishes it writes two and reads two, so a round trip does not show it: held to octets by hand.
    probe = bytes(
        spec.encode("ProfileRollbackResponse", {"cmdResult": 0, "eUICCPackageResult": ("euiccPackageErrorUnsigned", {"eimId": "e"})})
    )
    by_hand = tlv("BF58", tlv("02", b"\x00") + tlv("BF51", tlv("A2", tlv("80", b"e"))))
    if probe != by_hand:
        sys.exit("this asn1tools gives a tagged CHOICE under a tag two tags: its vectors would be wrong, none is written")

    # ---- the tables of named numbers, from the module ----
    enum_rows = []
    numbers: dict[str, list[tuple[str, int]]] = {}
    for prefix, place in SETS:
        rows = named_numbers(parsed, place)
        numbers[prefix] = rows
        for name, value in rows:
            c_name = snake(name[len("eimIdType") :] if prefix == "ID_TYPE" else name)
            enum_rows.append(f'{{ "{prefix}", "{c_name}", {value}u }}')
    out.table("vec_set", "VEC_SETS", [f'{{ "{prefix}", "{place}" }}' for prefix, place in SETS])
    out.table("vec_number", "VEC_NUMBERS", enum_rows)
    bits = parsed["SGP32Definitions"]["types"]["EimSupportedProtocol"]["named-bits"]
    out.table("vec_number", "VEC_PROTOCOL_BITS", [f'{{ "PROTOCOL", "{snake(name[len("eim") :])}", {int(bit)}u }}' for name, bit in bits])

    # A member that is None is the extension marker, which EXTENSIBILITY IMPLIED puts behind the last member (X.680 clause 13.4).
    def members_of(name: str) -> list[dict]:
        members = parsed["SGP32Definitions"]["types"][name]["members"]
        if members[-1] is not None or any(m is None for m in members[:-1]):
            sys.exit(f"{name}: the extension marker is not where the codec takes it to be")
        return members[:-1]

    psmo_tags = {m["name"]: m["tag"]["number"] for m in members_of("Psmo")}
    eco_tags = {m["name"]: m["tag"]["number"] for m in members_of("Eco")}
    if psmo_tags != PSMO or {k: 0x100 | v for k, v in eco_tags.items()} != ECO:
        sys.exit("Psmo or Eco of the module is not the list this script has")
    out.table("vec_number", "VEC_PSMO", [f'{{ "PSMO", "{snake(name)}", {number}u }}' for name, number in psmo_tags.items()])
    out.table("vec_number", "VEC_ECO", [f'{{ "ECO", "{snake(name)}", {number}u }}' for name, number in eco_tags.items()])
    result_members = members_of("EuiccResultData")
    if [m["name"] for m in result_members] != RESULT_KINDS:
        sys.exit("EuiccResultData of the module is not the list this script has")
    kind_rows = []
    for m in result_members:
        kind = m["name"][: -len("Result")] if m["name"].endswith("Result") else m["name"]
        kind_rows.append(f'{{ "RESULT", "{snake(kind)}", {m.get("tag", {}).get("number", 0)}u }}')
    out.table("vec_number", "VEC_RESULT_KINDS", kind_rows)

    # ---- one response for every named number ----
    answer_head = {"eimId": "eim1", "counterValue": 1}

    def package_result(results: list) -> bytes:
        return ref.encode(
            "EuiccPackageResult",
            (
                "euiccPackageResultSigned",
                {"euiccPackageResultDataSigned": {**answer_head, "seqNumber": 7, "euiccResult": results}, "euiccSignEPR": b"\x5a" * 4},
            ),
        )

    def one_result(prefix: str, value: int) -> bytes:
        alternative = RESULT_OF[prefix]
        inner = {
            "ADD_EIM": ("addEimResultCode", value),
            "LIST_EIM": ("listEimError", value),
            "PROFILE_LIST": ("profileInfoListError", value),
            "SET_DP_ADDRESS": {"setDefaultDpAddressResult": value},
        }.get(prefix, value)
        return package_result([(alternative, inner)])

    response_config = {"eimId": "eim1", "eimSupportedProtocol": (b"\x08", 5), "euiccCiPKId": CI_PKID}
    code_rows = []
    for prefix, _place in SETS:
        for _name, value in numbers[prefix]:
            if prefix in RESULT_OF:
                encoded = one_result(prefix, value)
            elif prefix == "PACKAGE_ERROR":
                encoded = ref.encode(
                    "EuiccPackageResult",
                    (
                        "euiccPackageErrorSigned",
                        {"euiccPackageErrorDataSigned": {**answer_head, "euiccPackageErrorCode": value}, "euiccSignEPE": b"\x5a" * 4},
                    ),
                )
            elif prefix == "PACKAGE_UNSIGNED_ERROR":
                encoded = ref.encode(
                    "EuiccPackageResult", ("euiccPackageErrorUnsigned", {"eimId": "eim1", "euiccPackageUnsignedErrorCode": value})
                )
            elif prefix == "ADD_INITIAL":
                encoded = ref.encode("AddInitialEimResponse", ("addInitialEimError", value))
            elif prefix == "IMMEDIATE_ENABLE":
                encoded = ref.encode("ImmediateEnableResponse", {"immediateEnableResult": value})
            elif prefix == "PROFILE_ROLLBACK":
                if value == 0:
                    continue  # ok carries a package result: VEC_ROLLBACKS
                encoded = ref.encode("ProfileRollbackResponse", {"cmdResult": value})
            elif prefix == "IMMEDIATE_ENABLING":
                encoded = ref.encode("ConfigureImmediateProfileEnablingResponse", {"configImmediateEnableResult": value})
            elif prefix == "EXECUTE_FALLBACK":
                encoded = ref.encode("ExecuteFallbackMechanismResponse", {"executeFallbackMechanismResult": value})
            elif prefix == "RETURN_FROM_FALLBACK":
                encoded = ref.encode("ReturnFromFallbackResponse", {"returnFromFallbackResult": value})
            elif prefix == "CONNECTIVITY":
                encoded = ref.encode("GetConnectivityParametersResponse", ("connectivityParametersError", value))
            elif prefix == "ID_TYPE":
                encoded = ref.encode(
                    "GetEimConfigurationDataResponse", {"eimConfigurationDataList": [{**response_config, "eimIdType": value}]}
                )
            else:
                sys.exit(f"no response for the set {prefix}")
            code_rows.append(f'{{ "{prefix}", {value}u, {hexs(encoded)} }}')
    out.table("vec_code", "VEC_CODES", code_rows)

    # ---- EimConfigurationData ----
    vendor = [{"vendorOid": "2.999.10", "vendorSpecificData": tlv("04", b"\xaa\xbb")}]
    full = {
        "eimId": "eim1",
        "eimFqdn": "eim.example.test",
        "eimIdType": 2,
        "counterValue": 5,
        "associationToken": -1,
        "eimPublicKeyData": ("eimPublicKey", public_key),
        "trustedPublicKeyDataTls": ("trustedCertificateTls", certificate),
        "eimSupportedProtocol": (b"\x88", 5),
        "euiccCiPKId": CI_PKID,
        "indirectProfileDownload": None,
        "eSipaProprietaryProtocolInformation": vendor,
    }
    least = {"eimId": "e", "counterValue": 0, "eimPublicKeyData": ("eimCertificate", certificate)}
    c_full = Config(ref, full)
    c_least = Config(ref, least)
    c_long = Config(
        ref,
        {
            "eimId": LONG_ID,
            "counterValue": 0x7FFFFF,
            "eimPublicKeyData": ("eimPublicKey", public_key),
            "trustedPublicKeyDataTls": ("trustedEimPkTls", public_key),
        },
    )
    c_all_bits = Config(
        ref,
        {
            "eimId": "\u20ac-eim",
            "eimIdType": 1,
            "counterValue": 0xFFFFFFFF,
            "eimSupportedProtocol": (b"\xf8", 5),
            "eimPublicKeyData": ("eimCertificate", certificate),
        },
    )
    c_no_bits = Config(
        ref,
        {
            "eimId": "eim3",
            "eimIdType": 3,
            "counterValue": 128,
            "eimSupportedProtocol": (b"", 0),
            "eimPublicKeyData": ("eimPublicKey", public_key),
        },
    )
    c_one_bit = Config(ref, {"eimId": "eim4", "counterValue": 255, "eimSupportedProtocol": (b"\x80", 1), "associationToken": -1})
    c_counter_beyond = Config(ref, {"eimId": "eim5", "counterValue": 0x100000000})
    c_counter_negative = Config(ref, {"eimId": "eim5", "counterValue": -1})
    c_token_five = Config(ref, {"eimId": "eim6", "counterValue": 1, "associationToken": 5})
    c_token_negative = Config(ref, {"eimId": "eim6", "counterValue": 1, "associationToken": -2})
    c_id_beyond = Config(ref, {"eimId": "x" * 129, "counterValue": 1})
    c_id_empty = Config(ref, {"eimId": "", "counterValue": 1})
    # No eimId: the module has it in every value, the text names a code for its absence.
    without_id = dict(Config(ref, {"eimId": "x", "counterValue": 9, "eimIdType": 2}).expect, eim_id=None)
    c_no_id = Config(ref, raw=tlv("30", tlv("82", b"\x02") + tlv("83", b"\x09")), expect=without_id)
    both = dict(Config(ref, {"eimId": "x", "counterValue": 0x100000000}).expect, eim_id=None)
    c_no_id_counter_beyond = Config(ref, raw=tlv("30", tlv("83", integer(0x100000000))), expect=both)
    # updateEim
    u_counter = Config(ref, {"eimId": "eim1", "counterValue": 77})
    u_indirect = Config(ref, {"eimId": "eim1", "indirectProfileDownload": None})
    u_nothing = Config(ref, {"eimId": "eim1"})
    u_proprietary = Config(ref, {"eimId": "eim1", "eSipaProprietaryProtocolInformation": vendor})
    u_token = Config(ref, {"eimId": "eim1", "counterValue": 2, "associationToken": -1})
    u_counter_beyond = Config(ref, {"eimId": "eim1", "counterValue": 1 << 40})
    u_counter_negative = Config(ref, {"eimId": "eim1", "counterValue": -3})
    u_counter_negative_key = Config(ref, {"eimId": "eim1", "counterValue": -3, "eimPublicKeyData": ("eimPublicKey", public_key)})
    u_fqdn = Config(ref, {"eimId": "eim1", "eimFqdn": ""})
    u_key = Config(ref, {"eimId": "eim1", "trustedPublicKeyDataTls": ("trustedEimPkTls", public_key)})
    u_no_id = Config(
        ref, raw=tlv("30", tlv("83", b"\x09")), expect=dict(Config(ref, {"eimId": "x", "counterValue": 9}).expect, eim_id=None)
    )
    # What GetEimConfigurationData answers with (clause 5.9.18): no counterValue, the token as the card made it.
    r_full = Config(ref, {k: v for k, v in full.items() if k != "counterValue"} | {"associationToken": 3})
    r_least = Config(ref, {"eimId": "e", "eimIdType": 3, "eimSupportedProtocol": (b"\x08", 5), "euiccCiPKId": CI_PKID})
    r_other = Config(
        ref,
        {
            "eimId": LONG_ID,
            "eimIdType": 1,
            "eimSupportedProtocol": (b"", 0),
            "euiccCiPKId": b"",
            "associationToken": 0xFFFFFFFF,
            "eimPublicKeyData": ("eimCertificate", certificate),
            "trustedPublicKeyDataTls": ("trustedEimPkTls", public_key),
            "eimFqdn": "",
        },
    )

    # ---- AddInitialEim: requests ----
    def add_initial(name: str, entries: list[Config], status: str, code: int) -> str:
        if all(c.value is not None for c in entries):
            encoded = ref.encode("AddInitialEimRequest", {"eimConfigurationDataList": [c.value for c in entries]})
            assert encoded == tlv("BF57", tlv("A0", b"".join(c.encoded for c in entries)))
        else:
            encoded = tlv("BF57", tlv("A0", b"".join(c.encoded for c in entries)))
        indices = [out.config(c) for c in entries]
        assert indices == list(range(indices[0], indices[0] + len(indices))) if indices else True
        return f'{{ "{name}", {hexs(encoded)}, {status}, {code}, {indices[0] if indices else 0}, {len(indices)} }}'

    initial_rows = [
        add_initial("one entry with every member", [c_full], FINE, 0),
        add_initial("the least the clause asks for, then the bounds", [c_least, c_long, c_all_bits, c_no_bits, c_one_bit], FINE, 0),
        add_initial("an empty list", [], FINE, 0),
        add_initial("a counter beyond 32 bits", [c_counter_beyond], REFUSED, 6),
        add_initial("a negative counter", [c_counter_negative], REFUSED, 6),
        add_initial("a token that is not -1", [c_token_five], REFUSED, 5),
        add_initial("a negative token that is not -1", [c_token_negative], REFUSED, 5),
        add_initial("an eimId of 129 characters", [c_id_beyond], REFUSED, 7),
        add_initial("an empty eimId", [c_id_empty], REFUSED, 7),
        add_initial("no eimId", [c_no_id], REFUSED, 7),
        add_initial("no eimId and a counter beyond: the counter is checked first", [c_no_id_counter_beyond], REFUSED, 6),
    ]
    # The checks of clause 5.9.4 go over the whole list one after the other, so the check that comes first decides, not
    # the entry that comes first: the counter of any entry, then the eimId of any entry, then the token.
    token_then_id = [
        Config(ref, least),
        Config(ref, {"eimId": "eim6", "counterValue": 1, "associationToken": 5}),
        Config(ref, {"eimId": "", "counterValue": 1}),
    ]
    initial_rows.append(
        add_initial("a fine entry, a token of 5, an empty eimId: the eimId is checked before the token", token_then_id, REFUSED, 7)
    )
    id_then_counter = [
        Config(ref, {"eimId": "x" * 129, "counterValue": 1}),
        Config(ref, {"eimId": "eim5", "counterValue": 0x100000000}),
        Config(ref, {"eimId": "eim6", "counterValue": 1, "associationToken": 5}),
    ]
    initial_rows.append(
        add_initial("an eimId beyond its size, a counter beyond, a token of 5: the counter is checked first", id_then_counter, REFUSED, 6)
    )
    two_tokens = [
        Config(ref, {"eimId": "eim6", "counterValue": 1, "associationToken": 5}),
        Config(ref, {"eimId": "eim7", "counterValue": 1, "associationToken": -2}),
    ]
    initial_rows.append(add_initial("two tokens that are not -1", two_tokens, REFUSED, 5))
    out.table("vec_add_initial", "VEC_ADD_INITIAL", initial_rows)

    # ---- GetEimConfigurationData ----
    get_rows = []
    for name, value in (
        ("every eIM", {}),
        ("one eIM", {"searchCriteria": ("eimId", "eim1")}),
        ("128 characters", {"searchCriteria": ("eimId", LONG_ID)}),
    ):
        wanted = value["searchCriteria"][1].encode("utf-8") if value else None
        get_rows.append(f'{{ "{name}", {hexs(ref.encode("GetEimConfigurationDataRequest", value))}, {hexs(wanted)} }}')
    out.table("vec_get_config", "VEC_GET_CONFIG", get_rows)

    def config_list(name: str, entries: list[Config]) -> str:
        encoded = ref.encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": [c.value for c in entries]})
        indices = [out.config(c) for c in entries]
        assert not indices or indices == list(range(indices[0], indices[0] + len(indices)))
        return f'{{ "{name}", {hexs(encoded)}, {indices[0] if indices else 0}, {len(indices)} }}'

    list_rows = [config_list("no eIM", []), config_list("three, in their order", [r_full, r_least, r_other])]
    list_rows.append(config_list("one", [Config(ref, r_least.value)]))
    out.table("vec_config_list", "VEC_CONFIG_LISTS", list_rows)

    # ---- LoadEuiccPackage: requests ----
    def operation(
        kind: int,
        status: str = FINE,
        code: int = 0,
        iccid=None,
        rollback=0,
        search=0,
        criterion=None,
        profile_class=0,
        tag_list=None,
        iot_tag_list=None,
        enable=0,
        oid=None,
        smdp_address=None,
        address=None,
        eim_id=None,
        config: Config | None = None,
    ) -> str:
        return "{ 0x%Xu, %s, %d, %s, %d, %d, %s, %d, %s, %s, %d, %s, %s, %s, %s, %d }" % (
            kind,
            status,
            code,
            hexs(iccid),
            rollback,
            search,
            hexs(criterion),
            profile_class,
            hexs(tag_list),
            hexs(iot_tag_list),
            enable,
            hexs(oid),
            hexs(smdp_address),
            hexs(address),
            hexs(eim_id),
            -1 if config is None else out.config(config),
        )

    def package(
        name: str,
        signed: dict | None,
        operations: list[tuple],
        raw_head: bytes | None = None,
        eco: bool = False,
        counter_state: int = INTEGER_VALUE,
    ) -> str:
        """operations: (what asn1tools is given or None, octets or None, the row the codec owes)."""
        pieces = []
        for value, raw, _row in operations:
            if raw is None:
                wrapped = ref.encode(
                    "EuiccPackageRequest",
                    {
                        "euiccPackageSigned": {
                            "eimId": "e",
                            "eidValue": EID,
                            "counterValue": 0,
                            "euiccPackage": ("ecoList" if eco else "psmoList", [value]),
                        },
                        "eimSignature": b"",
                    },
                )
                # The operation as asn1tools wrote it, taken out of a package of one: behind eimId, eidValue and counterValue.
                rest = first(content(wrapped))[1]
                for _ in range(3):
                    rest = first(rest)[2]
                raw = first(rest)[1]
            pieces.append(raw)
        head = signed if signed is not None else {"eimId": "eim1", "eidValue": EID, "counterValue": 1}
        listed = tlv("A1" if eco else "A0", b"".join(pieces))
        if raw_head is None:
            raw_head = tlv("80", head["eimId"].encode("utf-8")) + tlv("5A", head["eidValue"]) + tlv("81", integer(head["counterValue"]))
            if "eimTransactionId" in head:
                raw_head += tlv("82", head["eimTransactionId"])
        signed_octets = tlv("30", raw_head + listed)
        encoded = tlv("BF51", signed_octets + tlv("5F37", SIGNATURE))
        if all(value is not None for value, _raw, _row in operations):
            whole = ref.encode(
                "EuiccPackageRequest",
                {
                    "euiccPackageSigned": {
                        **head,
                        "euiccPackage": ("ecoList" if eco else "psmoList", [value for value, _raw, _row in operations]),
                    },
                    "eimSignature": SIGNATURE,
                },
            )
            if whole != encoded:
                sys.exit(f"{name}: the package put together by hand is not the one asn1tools writes")
        first_row = len(out.operations)
        out.operations.extend(row for _value, _raw, row in operations)
        counter = head["counterValue"] if counter_state == INTEGER_VALUE else 0
        return '{ "%s", %s, %s, %s, %s, %d, %dul, %s, %d, %s, %d, %d }' % (
            name,
            hexs(encoded),
            hexs(signed_octets),
            hexs(head["eimId"].encode("utf-8")),
            hexs(head["eidValue"]),
            counter_state,
            counter,
            hexs(head.get("eimTransactionId")),
            1 if eco else 0,
            hexs(SIGNATURE),
            first_row,
            len(operations),
        )

    def psmo(name: str, value: dict, **expect) -> tuple:
        return ((name, value), None, operation(PSMO[name], **expect))

    def eco(name: str, value: dict, **expect) -> tuple:
        return ((name, value), None, operation(ECO[name], **expect))

    def eco_config(name: str, c: Config, use: int) -> tuple:
        code = c.codes()[use]
        row = operation(ECO[name], status=REFUSED if code else FINE, code=code, config=c)
        if c.value is None:
            return (None, tlv("A8" if name == "addEim" else "AA", content(c.encoded)), row)
        return ((name, c.value), None, row)

    aid = bytes.fromhex("A0000005591010FFFFFFFF8900001100")
    oid_text, oid_octets = "2.999.1234567.1", bytes.fromhex("8837CBAD0701")
    if content(bytes(spec.encode("ConfigureImmediateProfileEnablingRequest", {"defaultSmdpOid": oid_text}))) != tlv("81", oid_octets):
        sys.exit("the object identifier of the vectors is not what the script says it is")
    package_rows = [
        package(
            "every PSMO",
            {"eimId": "eim1", "eidValue": EID, "counterValue": 300, "eimTransactionId": b"\x01\x02\x03"},
            [
                psmo("enable", {"iccid": ICCID, "rollbackFlag": None}, iccid=ICCID, rollback=1),
                psmo("disable", {"iccid": ICCID2}, iccid=ICCID2),
                psmo("delete", {"iccid": ICCID}, iccid=ICCID),
                psmo(
                    "listProfileInfo",
                    {"searchCriteria": ("iccid", ICCID), "tagList": b"\x5a\x9f\x70"},
                    search=2,
                    criterion=ICCID,
                    tag_list=b"\x5a\x9f\x70",
                ),
                psmo("getRAT", {}),
                psmo(
                    "configureImmediateEnable",
                    {"immediateEnableFlag": None, "defaultSmdpOid": oid_text, "defaultSmdpAddress": "smdp.example.test"},
                    enable=1,
                    oid=oid_octets,
                    smdp_address=b"smdp.example.test",
                ),
                psmo("setFallbackAttribute", {"iccid": ICCID2}, iccid=ICCID2),
                psmo("unsetFallbackAttribute", {}),
                psmo("setDefaultDpAddress", {"defaultDpAddress": "dp.example.test"}, address=b"dp.example.test"),
            ],
        ),
        package(
            "the PSMOs with their members absent and in each form",
            {"eimId": "e", "eidValue": EID, "counterValue": 0},
            [
                psmo("enable", {"iccid": ICCID}, iccid=ICCID),
                psmo("listProfileInfo", {}),
                psmo(
                    "listProfileInfo",
                    {"searchCriteria": ("isdpAid", aid), "iotSpecificTagList": b"\x9f\x01"},
                    search=1,
                    criterion=aid,
                    iot_tag_list=b"\x9f\x01",
                ),
                psmo("listProfileInfo", {"searchCriteria": ("isdpAid", b"\xa0")}, search=1, criterion=b"\xa0"),
                psmo(
                    "listProfileInfo",
                    {"searchCriteria": ("profileClass", 2), "tagList": b"", "iotSpecificTagList": b""},
                    search=3,
                    profile_class=2,
                    tag_list=b"",
                    iot_tag_list=b"",
                ),
                psmo("listProfileInfo", {"tagList": b"\x5a"}, tag_list=b"\x5a"),
                psmo("configureImmediateEnable", {}),
                psmo("configureImmediateEnable", {"defaultSmdpOid": "2.999"}, oid=b"\x88\x37"),
                psmo("configureImmediateEnable", {"defaultSmdpAddress": ""}, smdp_address=b""),
                psmo("configureImmediateEnable", {"immediateEnableFlag": None}, enable=1),
                psmo("setDefaultDpAddress", {"defaultDpAddress": ""}, address=b""),
            ],
        ),
        package(
            "every eCO",
            None,
            [
                eco_config("addEim", c_full, 1),
                eco("deleteEim", {"eimId": "eim2"}, eim_id=b"eim2"),
                eco_config("updateEim", u_counter, 2),
                eco("listEim", {}),
            ],
            eco=True,
        ),
        package("no PSMO", None, []),
        package("no eCO", None, [], eco=True),
        package(
            "the bounds: 128 characters, 16 octets, the counter the text asks for at least",
            {"eimId": LONG_ID, "eidValue": EID, "counterValue": 0x7FFFFF, "eimTransactionId": bytes(range(16))},
            [psmo("getRAT", {})],
        ),
        package(
            "the largest counter the card holds",
            {"eimId": "eim1", "eidValue": EID, "counterValue": 0xFFFFFFFF, "eimTransactionId": b"\x00"},
            [psmo("getRAT", {})],
        ),
        package(
            "a counter beyond 32 bits: read, and told",
            {"eimId": "eim1", "eidValue": EID, "counterValue": 0x100000000},
            [psmo("getRAT", {})],
            counter_state=INTEGER_OUTSIDE,
        ),
        package(
            "a negative counter: the same",
            {"eimId": "eim1", "eidValue": EID, "counterValue": -1},
            [psmo("getRAT", {})],
            counter_state=INTEGER_OUTSIDE,
        ),
        package(
            "eCOs the text names a code for, and the one behind each is still read",
            None,
            [
                eco_config("addEim", c_id_beyond, 1),
                eco_config("addEim", c_id_empty, 1),
                eco_config("addEim", c_no_id, 1),
                eco_config("addEim", c_counter_beyond, 1),
                eco_config("addEim", c_token_five, 1),
                eco_config("addEim", c_token_negative, 1),
                eco_config("addEim", c_no_id_counter_beyond, 1),
                eco_config("addEim", c_least, 1),
                eco_config("addEim", c_one_bit, 1),
                eco_config("updateEim", u_indirect, 2),
                eco_config("updateEim", u_nothing, 2),
                eco_config("updateEim", u_proprietary, 2),
                eco_config("updateEim", u_token, 2),
                eco_config("updateEim", u_counter_beyond, 2),
                eco_config("updateEim", u_counter_negative, 2),
                eco_config("updateEim", u_counter_negative_key, 2),
                eco_config("updateEim", u_fqdn, 2),
                eco_config("updateEim", u_key, 2),
                eco_config("updateEim", u_no_id, 2),
                eco_config("updateEim", c_id_beyond, 2),
                (None, tlv("A9"), operation(ECO["deleteEim"], status=REFUSED, code=7)),
                eco("deleteEim", {"eimId": ""}, eim_id=b""),
                eco("deleteEim", {"eimId": "y" * 200}, eim_id=b"y" * 200),
                eco("listEim", {}),
            ],
            eco=True,
        ),
    ]
    out.table("vec_package", "VEC_PACKAGES", package_rows)

    # ---- requests that are refused, or read although they are not what the module's author would write ----
    def envelope(operations: bytes, eco_list: bool = False) -> bytes:
        signed = tlv("80", b"eim1") + tlv("5A", EID) + tlv("81", b"\x01") + tlv("A1" if eco_list else "A0", operations)
        return tlv("BF51", tlv("30", signed) + tlv("5F37", SIGNATURE))

    def request_parts(**change) -> bytes:
        """EuiccPackageRequest from its parts, any of them replaced."""
        parts = {
            "id": tlv("80", b"eim1"),
            "eid": tlv("5A", EID),
            "counter": tlv("81", b"\x01"),
            "tid": tlv("82", b"\x09"),
            "list": tlv("A0", tlv("A6")),
            "behind_list": b"",
            "signature": tlv("5F37", SIGNATURE),
            "behind": b"",
            "tag": "BF51",
            "signed_tag": "30",
        }
        parts.update(change)
        signed = parts["id"] + parts["eid"] + parts["counter"] + parts["tid"] + parts["list"] + parts["behind_list"]
        return tlv(parts["tag"], tlv(parts["signed_tag"], signed) + parts["signature"] + parts["behind"])

    def entry(*members: bytes) -> bytes:
        """AddInitialEimRequest of one entry made of these members."""
        return tlv("BF57", tlv("A0", tlv("30", b"".join(members))))

    ident = tlv("80", b"eim1")
    cases: list[tuple[str, str, bytes, str, int]] = []

    def case(name: str, function: str, octets: bytes, status: str, code: int = 0) -> None:
        cases.append((name, function, octets, status, code))

    # The functions with a refresh flag: BOOLEAN in DER (X.690 clauses 8.2 and 11.1), the member's tag, the order.
    for function, tag in (
        ("IMMEDIATE_ENABLE", "BF5A"),
        ("ROLLBACK", "BF58"),
        ("EXECUTE_FALLBACK", "BF5D"),
        ("RETURN_FROM_FALLBACK", "BF5E"),
    ):
        case("refreshFlag FALSE", function, tlv(tag, tlv("80", b"\x00")), FINE)
        case(
            "a member behind the last: passed over (X.680 clause 13.4)",
            function,
            tlv(tag, tlv("80", b"\xff") + tlv("85") + tlv("A7", tlv("04", b"x"))),
            FINE,
        )
        case("TRUE that is not 'FF' is BER, not DER", function, tlv(tag, tlv("80", b"\x01")), BAD)
        case("a BOOLEAN of two octets", function, tlv(tag, tlv("80", b"\xff\xff")), BAD)
        case("a BOOLEAN of no octet", function, tlv(tag, tlv("80")), BAD)
        case("no refreshFlag", function, tlv(tag), BAD)
        case("refreshFlag under the universal tag", function, tlv(tag, tlv("01", b"\xff")), BAD)
        case("refreshFlag twice", function, tlv(tag, tlv("80", b"\xff") + tlv("80", b"\xff")), BAD)
        case("an unknown member before refreshFlag", function, tlv(tag, tlv("85") + tlv("80", b"\xff")), BAD)
        case("the request of another function", function, tlv("BF5B", tlv("80", b"\xff")), BAD)
        case("an octet behind the request", function, tlv(tag, tlv("80", b"\xff")) + b"\x00", BAD)
        case("a member that is cut", function, tlv(tag, b"\x80\x02\xff"), BAD)
        case("the constructed form of the member", function, tlv(tag, tlv("A0", b"\xff")), BAD)
    # ConfigureImmediateProfileEnabling: NULL, OBJECT IDENTIFIER (X.690 clauses 8.8.2 and 8.19.2), UTF8String (RFC 3629 clause 4).
    case("members behind the last", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("80") + tlv("83", b"\x01")), FINE)
    case("NULL with content", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("80", b"\x00")), BAD)
    case("an object identifier of no octet", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("81")), BAD)
    case("an object identifier whose last subidentifier does not end", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("81", b"\x88\x37\x81")), BAD)
    case("a subidentifier with a leading '80'", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("81", b"\x88\x37\x80\x01")), BAD)
    case("a first subidentifier with a leading '80'", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("81", b"\x80\x01")), BAD)
    case("an address that is not UTF-8", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("82", b"a\xffb")), BAD)
    case("the address before the object identifier", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("82", b"a") + tlv("81", b"\x88\x37")), BAD)
    case("the flag twice", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("80") + tlv("80")), BAD)
    case("the flag behind an unknown member", "CONFIGURE_IMMEDIATE", tlv("BF59", tlv("85") + tlv("80")), BAD)
    case("another function's tag", "CONFIGURE_IMMEDIATE", tlv("BF5A", tlv("80")), BAD)
    # GetConnectivityParameters
    case("nothing in it", "CONNECTIVITY", tlv("BF5F"), FINE)
    case("a member behind the last", "CONNECTIVITY", tlv("BF5F", tlv("80", b"\x01")), FINE)
    case("content that is not DER", "CONNECTIVITY", tlv("BF5F", b"\x80\x05\x01"), BAD)
    case("another function's tag", "CONNECTIVITY", tlv("BF5E"), BAD)
    case("an octet behind", "CONNECTIVITY", tlv("BF5F") + b"\x00", BAD)
    # GetEimConfigurationData
    case("a member behind searchCriteria", "GET_CONFIG", tlv("BF55", tlv("A0", ident) + tlv("81", b"\x01")), FINE)
    case("an alternative of searchCriteria the card does not know", "GET_CONFIG", tlv("BF55", tlv("A0", tlv("81", b"eim1"))), BAD)
    case("searchCriteria with nothing in it", "GET_CONFIG", tlv("BF55", tlv("A0")), BAD)
    case("searchCriteria with two values", "GET_CONFIG", tlv("BF55", tlv("A0", ident + ident)), BAD)
    case("searchCriteria twice", "GET_CONFIG", tlv("BF55", tlv("A0", ident) + tlv("A0", ident)), BAD)
    case("an eimId of no character", "GET_CONFIG", tlv("BF55", tlv("A0", tlv("80"))), BAD)
    case("an eimId of 129 characters", "GET_CONFIG", tlv("BF55", tlv("A0", tlv("80", b"x" * 129))), BAD)
    case(
        "an eimId of 128 characters of four octets each",
        "GET_CONFIG",
        tlv("BF55", tlv("A0", tlv("80", "\U0001f600".encode("utf-8") * 128))),
        FINE,
    )
    case("an eimId that is not UTF-8", "GET_CONFIG", tlv("BF55", tlv("A0", tlv("80", b"\xc3"))), BAD)
    case("another function's tag", "GET_CONFIG", tlv("BF57", tlv("A0", ident)), BAD)
    # AddInitialEim and the members of EimConfigurationData
    counter = tlv("83", b"\x01")
    case("a member behind the list", "ADD_INITIAL", tlv("BF57", tlv("A0", tlv("30", ident + counter)) + tlv("81", b"\x00")), FINE)
    case("members behind the last of an entry", "ADD_INITIAL", entry(ident, counter, tlv("8B", b"\x01"), tlv("AC", tlv("80"))), FINE)
    case(
        "eimIdType 0 and 255: read, the caller's to judge",
        "ADD_INITIAL",
        tlv("BF57", tlv("A0", tlv("30", ident + tlv("82", b"\x00") + counter) + tlv("30", ident + tlv("82", b"\x00\xff") + counter))),
        FINE,
    )
    case("a bit the module does not name", "ADD_INITIAL", entry(ident, counter, tlv("87", b"\x02\x04")), FINE)
    case("two octets of bits", "ADD_INITIAL", entry(ident, counter, tlv("87", b"\x07\x08\x80")), FINE)
    case("no list", "ADD_INITIAL", tlv("BF57"), BAD)
    case("the list twice", "ADD_INITIAL", tlv("BF57", tlv("A0") + tlv("A0")), BAD)
    case("the list under another tag", "ADD_INITIAL", tlv("BF57", tlv("A1", tlv("30", ident + counter))), BAD)
    case("an entry that is no SEQUENCE", "ADD_INITIAL", tlv("BF57", tlv("A0", tlv("31", ident + counter))), BAD)
    case("an entry that is cut", "ADD_INITIAL", tlv("BF57", tlv("A0", b"\x30\x09" + ident)), BAD)
    case(
        "the second entry is not the type: it decides, not the first one's code",
        "ADD_INITIAL",
        tlv("BF57", tlv("A0", tlv("30", tlv("80") + counter) + tlv("30", ident + tlv("83")))),
        BAD,
    )
    case("a counter not in its shortest form", "ADD_INITIAL", entry(ident, tlv("83", b"\x00\x05")), BAD)
    case("a negative counter not in its shortest form", "ADD_INITIAL", entry(ident, tlv("83", b"\xff\x80")), BAD)
    case("a counter of no octet", "ADD_INITIAL", entry(ident, tlv("83")), BAD)
    case("a token not in its shortest form", "ADD_INITIAL", entry(ident, counter, tlv("84", b"\xff\xff")), BAD)
    case("eimIdType 256", "ADD_INITIAL", entry(ident, tlv("82", b"\x01\x00"), counter), BAD)
    case("a negative eimIdType", "ADD_INITIAL", entry(ident, tlv("82", b"\xff"), counter), BAD)
    case("the counter before eimIdType", "ADD_INITIAL", entry(ident, counter, tlv("82", b"\x01")), BAD)
    case("eimFqdn twice", "ADD_INITIAL", entry(ident, tlv("81", b"a"), tlv("81", b"a"), counter), BAD)
    case("an unknown member in the middle", "ADD_INITIAL", entry(ident, tlv("8B", b"\x01"), counter), BAD)
    case("eimId behind an unknown member", "ADD_INITIAL", entry(tlv("8B", b"\x01"), ident, counter), BAD)
    case("an eimFqdn that is not UTF-8", "ADD_INITIAL", entry(ident, tlv("81", b"\x80"), counter), BAD)
    for name, octets in (
        ("a lone continuation octet", b"\x80"),
        ("'C0' and 'C1' begin no character", b"\xc0\x80"),
        ("the same", b"\xc1\xbf"),
        ("a longer form of a shorter character", b"\xe0\x80\x80"),
        ("the same in four octets", b"\xf0\x8f\xbf\xbf"),
        ("a surrogate", b"\xed\xa0\x80"),
        ("beyond U+10FFFF", b"\xf4\x90\x80\x80"),
        ("'F5' begins no character", b"\xf5\x80\x80\x80"),
        ("a character that is cut", b"a\xe2\x82"),
        ("a second octet that is no continuation", b"\xc3\x28"),
        ("a third octet that is no continuation", b"\xe2\x82\x28"),
        ("a fourth octet that is no continuation", b"\xf0\x9f\x98\x28"),
    ):
        case("eimId that is not UTF-8: " + name, "ADD_INITIAL", entry(tlv("80", octets), counter), BAD)
    for name, octets in (
        ("the first and the last character of two octets", "\u0080\u07ff".encode("utf-8")),
        ("of three octets, around the surrogates", "\u0800\ud7ff\ue000\uffff".encode("utf-8")),
        ("of four octets", "\U00010000\U0010ffff".encode("utf-8")),
    ):
        case("eimId: " + name, "ADD_INITIAL", entry(tlv("80", octets), counter), FINE)
    key = tlv("A0", content(PUBLIC_KEY))
    case(
        "eimPublicKeyData with an alternative the card does not know",
        "ADD_INITIAL",
        entry(ident, counter, tlv("A5", tlv("A2", content(PUBLIC_KEY)))),
        BAD,
    )
    case("eimPublicKeyData with nothing in it", "ADD_INITIAL", entry(ident, counter, tlv("A5")), BAD)
    case("eimPublicKeyData with two alternatives", "ADD_INITIAL", entry(ident, counter, tlv("A5", key + key)), BAD)
    case("eimPublicKeyData without the tag of the alternative", "ADD_INITIAL", entry(ident, counter, tlv("A5", PUBLIC_KEY)), BAD)
    case(
        "trustedPublicKeyDataTls with an alternative the card does not know",
        "ADD_INITIAL",
        entry(ident, counter, tlv("A6", tlv("A2", content(PUBLIC_KEY)))),
        BAD,
    )
    case("trustedPublicKeyDataTls before eimPublicKeyData", "ADD_INITIAL", entry(ident, counter, tlv("A6", key), tlv("A5", key)), BAD)
    for name, octets in (
        ("more than seven unused bits", b"\x08\x80"),
        ("32 unused bits", b"\x20\x81"),
        ("255 unused bits", b"\xff\x81"),
        ("an unused bit that is 1", b"\x03\x0c"),
        ("a trailing 0 bit", b"\x03\x10"),
        ("eight 0 bits", b"\x00\x00"),
        ("no bit, yet unused bits", b"\x01"),
        ("no octet at all", b""),
        ("a second octet of 0 bits", b"\x00\x08\x00"),
    ):
        case("eimSupportedProtocol that is not DER: " + name, "ADD_INITIAL", entry(ident, counter, tlv("87", octets)), BAD)
    case("indirectProfileDownload with content", "ADD_INITIAL", entry(ident, counter, tlv("89", b"\x00")), BAD)
    case(
        "eSipaProprietaryProtocolInformation that is not DER inside", "ADD_INITIAL", entry(ident, counter, tlv("AA", b"\x30\x05\x80")), BAD
    )
    case("another function's tag", "ADD_INITIAL", tlv("BF55", tlv("A0", tlv("30", ident + counter))), BAD)
    # LoadEuiccPackage: the envelope
    case("the parts as this script puts them together", "PACKAGE", request_parts(), FINE)
    case(
        "a member behind the list, and one behind the signature",
        "PACKAGE",
        request_parts(behind_list=tlv("85", b"\x01"), behind=tlv("86")),
        FINE,
    )
    case("no signature", "PACKAGE", request_parts(signature=b""), BAD)
    case("the signature under another tag", "PACKAGE", request_parts(signature=tlv("5F38", SIGNATURE)), BAD)
    case("the signature twice", "PACKAGE", request_parts(behind=tlv("5F37", SIGNATURE)), BAD)
    case("the signed part under another tag", "PACKAGE", request_parts(signed_tag="31"), BAD)
    case(
        "the signed part twice",
        "PACKAGE",
        tlv("BF51", tlv("30", tlv("80", b"e") + tlv("5A", EID) + tlv("81", b"\x01") + tlv("A0")) * 2 + tlv("5F37", SIGNATURE)),
        BAD,
    )
    case("no eimId", "PACKAGE", request_parts(id=b""), BAD)
    case("an eimId of no character", "PACKAGE", request_parts(id=tlv("80")), BAD)
    case("an eimId of 129 characters", "PACKAGE", request_parts(id=tlv("80", b"x" * 129)), BAD)
    case("an eimId that is not UTF-8", "PACKAGE", request_parts(id=tlv("80", b"\xff")), BAD)
    case("no EID", "PACKAGE", request_parts(eid=b""), BAD)
    case("an EID of 15 octets", "PACKAGE", request_parts(eid=tlv("5A", EID[:15])), BAD)
    case("an EID of 17 octets", "PACKAGE", request_parts(eid=tlv("5A", EID + b"\x00")), BAD)
    case("no counter", "PACKAGE", request_parts(counter=b""), BAD)
    case("a counter not in its shortest form", "PACKAGE", request_parts(counter=tlv("81", b"\x00\x01")), BAD)
    case("a counter of no octet", "PACKAGE", request_parts(counter=tlv("81")), BAD)
    case("a transaction identifier of no octet", "PACKAGE", request_parts(tid=tlv("82")), BAD)
    case("a transaction identifier of 17 octets", "PACKAGE", request_parts(tid=tlv("82", bytes(17))), BAD)
    case("the transaction identifier before the counter", "PACKAGE", request_parts(counter=tlv("82", b"\x09"), tid=tlv("81", b"\x01")), BAD)
    case("no list", "PACKAGE", request_parts(list=b""), BAD)
    case("a list of a kind the card does not know", "PACKAGE", request_parts(list=tlv("A2", tlv("A6"))), BAD)
    case("both lists", "PACKAGE", request_parts(list=tlv("A0", tlv("A6")) + tlv("A1", tlv("AB"))), BAD)
    case("both lists, the other way round", "PACKAGE", request_parts(list=tlv("A1", tlv("AB")) + tlv("A0", tlv("A6"))), BAD)
    case("the list in its primitive form", "PACKAGE", request_parts(list=tlv("80", tlv("A6"))), BAD)
    case("another function's tag", "PACKAGE", request_parts(tag="BF52"), BAD)
    case("the indefinite form", "PACKAGE", b"\xbf\x51\x80" + content(request_parts()) + b"\x00\x00", BAD)
    # LoadEuiccPackage: the operations. What cannot be read is unknownOrDamagedCommand (clause 5.9.1), never '6A 80'.
    iccid = tlv("5A", ICCID)
    # A list item that is no whole value: the envelope reads, the item is unknownOrDamagedCommand (clause 5.9.1), after
    # the items before it.
    case("an operation that ends behind the list", "PSMO", envelope(b"\xa6\x03\x05\x00"), DAMAGED)
    case("an operation that is half a tag", "PSMO", envelope(b"\xbf"), DAMAGED)
    case("a getRAT, then an operation that ends behind the list", "PSMO", envelope(tlv("A6") + b"\xa6\x03\x05\x00"), DAMAGED)
    case("deleteEim whose length runs past the list", "ECO", envelope(b"\xa9\x03\x80\x00", eco_list=True), DAMAGED)
    case("an unknown PSMO", "PSMO", envelope(tlv("AA")), DAMAGED)
    case("an eCO in the list of PSMOs", "PSMO", envelope(tlv("AB")), DAMAGED)
    case("a PSMO in its primitive form", "PSMO", envelope(tlv("83", iccid)), DAMAGED)
    case("a PSMO under an application tag", "PSMO", envelope(tlv("63", iccid)), DAMAGED)
    case("tag number 259 is not enable", "PSMO", envelope(tlv("BF8203", iccid)), DAMAGED)
    case(
        "a fine PSMO, then an unknown one, then a fine one that is not reached",
        "PSMO",
        envelope(tlv("A6") + tlv("B0") + tlv("A9")),
        DAMAGED,
    )
    case(
        "members behind the last of a PSMO",
        "PSMO",
        envelope(
            tlv("A3", iccid + tlv("05") + tlv("80", b"\x01")) + tlv("A4", iccid + tlv("05")) + tlv("A6", tlv("80")) + tlv("A9", tlv("30"))
        ),
        END,
    )
    for tag, name in (("A3", "enable"), ("A4", "disable"), ("A5", "delete"), ("A8", "setFallbackAttribute")):
        case(name + " without an ICCID", "PSMO", envelope(tlv(tag)), DAMAGED)
        case(name + " with an ICCID of 9 octets", "PSMO", envelope(tlv(tag, tlv("5A", ICCID[:9]))), DAMAGED)
        case(name + " with an ICCID of 11 octets", "PSMO", envelope(tlv(tag, tlv("5A", ICCID + b"\x00"))), DAMAGED)
        case(name + " with the ICCID twice", "PSMO", envelope(tlv(tag, iccid + iccid)), DAMAGED)
        case(name + " with the ICCID under [0]", "PSMO", envelope(tlv(tag, tlv("80", ICCID))), DAMAGED)
        case(name + " that is not DER inside", "PSMO", envelope(tlv(tag, iccid + b"\x05")), DAMAGED)
    case("enable with a rollbackFlag that has content", "PSMO", envelope(tlv("A3", iccid + tlv("05", b"\x00"))), DAMAGED)
    case("enable with the rollbackFlag before the ICCID", "PSMO", envelope(tlv("A3", tlv("05") + iccid)), DAMAGED)
    case("enable with the rollbackFlag twice", "PSMO", envelope(tlv("A3", iccid + tlv("05") + tlv("05"))), DAMAGED)
    case("listProfileInfo with a criterion the card does not know", "PSMO", envelope(tlv("BF2D", tlv("A0", tlv("96", b"\x01")))), DAMAGED)
    case("listProfileInfo with no criterion in searchCriteria", "PSMO", envelope(tlv("BF2D", tlv("A0"))), DAMAGED)
    case("listProfileInfo with two criteria", "PSMO", envelope(tlv("BF2D", tlv("A0", iccid + iccid))), DAMAGED)
    case("listProfileInfo with an AID of 17 octets", "PSMO", envelope(tlv("BF2D", tlv("A0", tlv("4F", bytes(17))))), DAMAGED)
    case("listProfileInfo with an AID of no octet", "PSMO", envelope(tlv("BF2D", tlv("A0", tlv("4F")))), DAMAGED)
    case("listProfileInfo with an ICCID of 9 octets", "PSMO", envelope(tlv("BF2D", tlv("A0", tlv("5A", ICCID[:9])))), DAMAGED)
    case("listProfileInfo with a class not in its shortest form", "PSMO", envelope(tlv("BF2D", tlv("A0", tlv("95", b"\x00\x02")))), DAMAGED)
    case("listProfileInfo with a negative class", "PSMO", envelope(tlv("BF2D", tlv("A0", tlv("95", b"\x80")))), DAMAGED)
    case(
        "listProfileInfo with the tag lists in the other order",
        "PSMO",
        envelope(tlv("BF2D", tlv("5D", b"\x01") + tlv("5C", b"\x5a"))),
        DAMAGED,
    )
    case("listProfileInfo with the tag list twice", "PSMO", envelope(tlv("BF2D", tlv("5C", b"\x5a") + tlv("5C", b"\x5a"))), DAMAGED)
    case(
        "listProfileInfo with the criterion behind the tag list",
        "PSMO",
        envelope(tlv("BF2D", tlv("5C", b"\x5a") + tlv("A0", iccid))),
        DAMAGED,
    )
    case("getRAT that is not DER inside", "PSMO", envelope(tlv("A6", b"\x80\x01")), DAMAGED)
    case("unsetFallbackAttribute that is not DER inside", "PSMO", envelope(tlv("A9", b"\x1f")), DAMAGED)
    case("configureImmediateEnable with a flag that has content", "PSMO", envelope(tlv("A7", tlv("80", b"\x00"))), DAMAGED)
    case("configureImmediateEnable with an object identifier that does not end", "PSMO", envelope(tlv("A7", tlv("81", b"\x88"))), DAMAGED)
    case("configureImmediateEnable with an address that is not UTF-8", "PSMO", envelope(tlv("A7", tlv("82", b"\xfe"))), DAMAGED)
    case("configureImmediateEnable with its members out of order", "PSMO", envelope(tlv("A7", tlv("81", b"\x88\x37") + tlv("80"))), DAMAGED)
    case("setDefaultDpAddress without the address", "PSMO", envelope(tlv("BF65")), DAMAGED)
    case("setDefaultDpAddress with an address that is not UTF-8", "PSMO", envelope(tlv("BF65", tlv("80", b"\xc0\xaf"))), DAMAGED)
    case("setDefaultDpAddress with the address under the universal tag", "PSMO", envelope(tlv("BF65", tlv("0C", b"a"))), DAMAGED)
    case("setDefaultDpAddress with the address twice", "PSMO", envelope(tlv("BF65", tlv("80", b"a") + tlv("80", b"a"))), DAMAGED)
    case("an unknown eCO", "ECO", envelope(tlv("AC"), True), DAMAGED)
    case("a PSMO in the list of eCOs", "ECO", envelope(tlv("A3", iccid), True), DAMAGED)
    case("tag number 264 is not addEim", "ECO", envelope(tlv("BF8208", ident + counter), True), DAMAGED)
    case("an eCO in its primitive form", "ECO", envelope(tlv("8B"), True), DAMAGED)
    case("an eCO under a private tag", "ECO", envelope(tlv("EB"), True), DAMAGED)
    case("members behind the last of an eCO", "ECO", envelope(tlv("AB", tlv("80")) + tlv("A9", ident + tlv("81", b"\x01")), True), END)
    case("addEim that is not the type", "ECO", envelope(tlv("A8", ident + tlv("83")), True), DAMAGED)
    case("addEim with an eimId that is not UTF-8", "ECO", envelope(tlv("A8", tlv("80", b"\xff") + counter), True), DAMAGED)
    case("addEim with its members out of order", "ECO", envelope(tlv("A8", counter + ident), True), DAMAGED)
    case("updateEim that is not the type", "ECO", envelope(tlv("AA", ident + tlv("87", b"\x08\x00")), True), DAMAGED)
    case("updateEim with a key of an unknown kind", "ECO", envelope(tlv("AA", ident + tlv("A5", tlv("A3"))), True), DAMAGED)
    case("deleteEim with an eimId that is not UTF-8", "ECO", envelope(tlv("A9", tlv("80", b"\xe0\x80\x80")), True), DAMAGED)
    case("deleteEim with the eimId twice", "ECO", envelope(tlv("A9", ident + ident), True), DAMAGED)
    case("deleteEim that is not DER inside", "ECO", envelope(tlv("A9", b"\x80\x04e"), True), DAMAGED)
    case("listEim that is not DER inside", "ECO", envelope(tlv("AB", b"\x9f"), True), DAMAGED)
    case("deleteEim without an eimId is commandError (clause 3.5.1.2)", "ECO", envelope(tlv("A9"), True), REFUSED, 7)
    case("addEim without an eimId is commandError (clause 3.5.1.1)", "ECO", envelope(tlv("A8", counter), True), REFUSED, 7)
    case("updateEim without an eimId is eimNotFound (clause 3.5.1.3)", "ECO", envelope(tlv("AA", counter), True), REFUSED, 1)
    out.table(
        "vec_case",
        "VEC_CASES",
        ['{ "%s", F_%s, %s, %s, %d }' % (name, function, hexs(octets), status, code) for name, function, octets, status, code in cases],
    )

    # ---- the requests of the remaining functions ----
    refresh_rows = []
    for function, name in (
        ("IMMEDIATE_ENABLE", "ImmediateEnableRequest"),
        ("ROLLBACK", "ProfileRollbackRequest"),
        ("EXECUTE_FALLBACK", "ExecuteFallbackMechanismRequest"),
        ("RETURN_FROM_FALLBACK", "ReturnFromFallbackRequest"),
    ):
        for flag in (True, False):
            refresh_rows.append(f"{{ F_{function}, {hexs(ref.encode(name, {'refreshFlag': flag}))}, {1 if flag else 0} }}")
    out.table("vec_refresh", "VEC_REFRESH", refresh_rows)
    immediate_rows = []
    for value in (
        {},
        {"immediateEnableFlag": None},
        {"defaultSmdpOid": "2.999"},
        {"defaultSmdpAddress": "smdp.example.test"},
        {"immediateEnableFlag": None, "defaultSmdpOid": oid_text, "defaultSmdpAddress": ""},
        {"defaultSmdpOid": "1.3.6.1.4.1.99999.127.128", "defaultSmdpAddress": "\u00e9.example.test"},
    ):
        encoded = ref.encode("ConfigureImmediateProfileEnablingRequest", value)
        oid = None
        if "defaultSmdpOid" in value:
            members = content(encoded)
            while members:
                tag, inner, members = first(members)
                if tag == b"\x81":
                    oid = inner
        address = value["defaultSmdpAddress"].encode("utf-8") if "defaultSmdpAddress" in value else None
        immediate_rows.append(f"{{ {hexs(encoded)}, {1 if 'immediateEnableFlag' in value else 0}, {hexs(oid)}, {hexs(address)} }}")
    out.table("vec_immediate", "VEC_IMMEDIATE", immediate_rows)
    out.lines.append(f"static const char VEC_CONNECTIVITY_REQUEST[] = {hexs(ref.encode('GetConnectivityParametersRequest', {}))};")
    out.lines.append("")

    # ---- the eUICC Package Result ----
    profile_one = ref.encode("ProfileInfo", {"iccid": ICCID, "profileState": 1, "profileName": "one", "fallbackAttribute": True})
    profile_two = ref.encode(
        "ProfileInfo",
        {"iccid": ICCID2, "isdpAid": aid, "profileState": 0, "serviceProviderName": "Test", "profileClass": 2},
        defaults=[lambda want: want.setdefault("fallbackAttribute", False)],
    )
    profile_icon = ref.encode(
        "ProfileInfo",
        {"iccid": ICCID, "iconType": 0, "icon": bytes(i & 0xFF for i in range(700))},
        defaults=[lambda want: want.setdefault("fallbackAttribute", False)],
    )
    rule = ref.encode(
        "ProfilePolicyAuthorisationRule",
        {"pprIds": (b"\x40", 2), "allowedOperators": [{"mccMnc": b"\x00\xf1\x10", "gid1": b"", "gid2": b""}], "pprFlags": (b"\x80", 1)},
    )
    rule_two = ref.encode("ProfilePolicyAuthorisationRule", {"pprIds": (b"\x20", 3), "allowedOperators": [], "pprFlags": (b"", 0)})

    def result(kind: str, with_data: int = 0, code: int = 0, token: int = 0, data: bytes | None = None, eims: list | None = None) -> str:
        first_eim = len(out.id_infos)
        for eim_id, id_type in eims or []:
            out.id_infos.append(f"{{ {hexs(eim_id)}, {id_type} }}")
        return f"{{ {RESULT_KINDS.index(kind)}, {with_data}, {code}u, {token}ul, {hexs(data)}, {first_eim}, {len(eims or [])} }}"

    def signed_answer(name: str, head: dict, seq: int, results: list[tuple]) -> str:
        """results: (what asn1tools is given, the row the codec is given)."""
        data = {**head, "seqNumber": seq, "euiccResult": [value for value, _row in results]}
        encoded = ref.encode(
            "EuiccPackageResult", ("euiccPackageResultSigned", {"euiccPackageResultDataSigned": data, "euiccSignEPR": SIGNATURE})
        )
        tbs = ref.encode("EuiccPackageResultDataSigned", data)
        if tbs not in encoded:
            sys.exit(f"{name}: the data that is signed is not in the result as it stands alone")
        first_row = len(out.results)
        out.results.extend(row for _value, row in results)
        return '{ "%s", %s, %s, %s, %dul, %s, %dul, %d, %d, %s, 0, 0u }' % (
            name,
            hexs(encoded),
            hexs(tbs),
            hexs(head["eimId"].encode("utf-8")),
            head["counterValue"],
            hexs(head.get("eimTransactionId")),
            seq,
            first_row,
            len(results),
            hexs(SIGNATURE),
        )

    def error_answer(name: str, head: dict, code: int) -> str:
        data = {**head, "euiccPackageErrorCode": code}
        encoded = ref.encode(
            "EuiccPackageResult", ("euiccPackageErrorSigned", {"euiccPackageErrorDataSigned": data, "euiccSignEPE": SIGNATURE})
        )
        tbs = ref.encode("EuiccPackageErrorDataSigned", data)
        if tbs not in encoded:
            sys.exit(f"{name}: the data that is signed is not in the error as it stands alone")
        return '{ "%s", %s, %s, %s, %dul, %s, 0ul, 0, 0, %s, 1, %du }' % (
            name,
            hexs(encoded),
            hexs(tbs),
            hexs(head["eimId"].encode("utf-8")),
            head["counterValue"],
            hexs(head.get("eimTransactionId")),
            hexs(SIGNATURE),
            code,
        )

    # What asn1tools read back, so that fallbackAttribute (DEFAULT FALSE) is in each value that is compared again.
    profiles = [ref.decode("ProfileInfo", p) for p in (profile_one, profile_two)]
    rules = [ref.decode("ProfilePolicyAuthorisationRule", r) for r in (rule, rule_two)]
    every = [
        (("enableResult", 0), result("enableResult")),
        (("disableResult", 2), result("disableResult", code=2)),
        (("deleteResult", 21), result("deleteResult", code=21)),
        (
            ("listProfileInfoResult", ("profileInfoListOk", profiles)),
            result("listProfileInfoResult", with_data=1, data=profile_one + profile_two),
        ),
        (("getRATResult", rules), result("getRATResult", with_data=1, data=rule + rule_two)),
        (("configureImmediateEnableResult", 0), result("configureImmediateEnableResult")),
        (("addEimResult", ("associationToken", 3)), result("addEimResult", with_data=1, token=3)),
        (("addEimResult", ("addEimResultCode", 0)), result("addEimResult")),
        (("deleteEimResult", 2), result("deleteEimResult", code=2)),
        (("updateEimResult", 0), result("updateEimResult")),
        (
            ("listEimResult", ("eimIdList", [{"eimId": "eim1", "eimIdType": 2}, {"eimId": LONG_ID}, {"eimId": "eim3", "eimIdType": 1}])),
            result("listEimResult", with_data=1, eims=[(b"eim1", 2), (LONG_ID.encode("utf-8"), -1), (b"eim3", 1)]),
        ),
        (("rollbackResult", 0), result("rollbackResult")),
        (("setFallbackAttributeResult", 3), result("setFallbackAttributeResult", code=3)),
        (("unsetFallbackAttributeResult", 0), result("unsetFallbackAttributeResult")),
        (("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0}), result("setDefaultDpAddressResult")),
        (("processingTerminated", 2), result("processingTerminated", code=2)),
    ]
    icon = ref.decode("ProfileInfo", profile_icon)
    answer_rows = [
        signed_answer("every kind of result", {"eimId": "eim1", "counterValue": 300, "eimTransactionId": b"\x01\x02\x03"}, 128, every),
        signed_answer("no result", {"eimId": "e", "counterValue": 0}, 0, []),
        signed_answer(
            "the forms with nothing in them, the error forms, the bounds",
            {"eimId": LONG_ID, "counterValue": 0xFFFFFFFF, "eimTransactionId": bytes(range(16))},
            0xFFFFFFFF,
            [
                (("listProfileInfoResult", ("profileInfoListOk", [])), result("listProfileInfoResult", with_data=1, data=b"")),
                (("getRATResult", []), result("getRATResult", with_data=1, data=b"")),
                (("listEimResult", ("eimIdList", [])), result("listEimResult", with_data=1)),
                (("listProfileInfoResult", ("profileInfoListError", 11)), result("listProfileInfoResult", code=11)),
                (("listEimResult", ("listEimError", 127)), result("listEimResult", code=127)),
                (("addEimResult", ("associationToken", 0xFFFFFFFF)), result("addEimResult", with_data=1, token=0xFFFFFFFF)),
                (("addEimResult", ("addEimResultCode", 127)), result("addEimResult", code=127)),
                (("processingTerminated", 1), result("processingTerminated", code=1)),
            ],
        ),
        signed_answer(
            "a result longer than 255 and than 65535 octets is not: one of 700",
            {"eimId": "eim1", "counterValue": 2},
            3,
            [
                (("listProfileInfoResult", ("profileInfoListOk", [icon])), result("listProfileInfoResult", with_data=1, data=profile_icon)),
            ],
        ),
        error_answer("a signed error", {"eimId": "eim1", "counterValue": 300, "eimTransactionId": b"\x01\x02\x03"}, 4),
        error_answer("a signed error without a transaction identifier", {"eimId": LONG_ID, "counterValue": 0xFFFFFFFF}, 3),
    ]
    out.table("vec_answer", "VEC_ANSWERS", answer_rows)
    unsigned_rows = []
    for value in (
        {"eimId": "eim1"},
        {"eimId": "eim1", "eimTransactionId": b"\x01\x02\x03"},
        {"eimId": "eim1", "associationToken": 2},
        {"eimId": LONG_ID, "eimTransactionId": bytes(range(16)), "associationToken": 0xFFFFFFFF, "euiccPackageUnsignedErrorCode": 15},
        {"eimId": "e", "euiccPackageUnsignedErrorCode": 127},
        {"eimId": "e", "associationToken": 0},
    ):
        encoded = ref.encode("EuiccPackageResult", ("euiccPackageErrorUnsigned", value))
        unsigned_rows.append(
            "{ %s, %s, %s, %d, %dul, %du }"
            % (
                hexs(encoded),
                hexs(value["eimId"].encode("utf-8")),
                hexs(value.get("eimTransactionId")),
                1 if "associationToken" in value else 0,
                value.get("associationToken", 0),
                value.get("euiccPackageUnsignedErrorCode", 0),
            )
        )
    out.table("vec_unsigned", "VEC_UNSIGNED", unsigned_rows)
    # The associationToken data object that is signed behind the data: [4] INTEGER as EuiccPackageErrorUnsigned has it.
    token_rows = []
    for token in (0, 1, 127, 128, 255, 256, 0x7FFF, 0x8000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        whole = ref.encode("EuiccPackageErrorUnsigned", {"eimId": "e", "associationToken": token})
        token_rows.append(f"{{ {token}ul, {hexs(first(content(whole))[2])} }}")
    out.table("vec_token", "VEC_TOKENS", token_rows)

    # ---- AddInitialEim: responses ----
    def added(name: str, entries: list[int | None]) -> str:
        encoded = ref.encode(
            "AddInitialEimResponse", ("addInitialEimOk", [("addOk", None) if e is None else ("associationToken", e) for e in entries])
        )
        first_row = len(out.added)
        out.added.extend("{ %d, %dul }" % ((0, 0) if e is None else (1, e)) for e in entries)
        return f'{{ "{name}", {hexs(encoded)}, {first_row}, {len(entries)} }}'

    out.table(
        "vec_added_list",
        "VEC_ADDED_LISTS",
        [
            added("nothing", []),
            added("a token, then addOk", [1, None]),
            added("addOk", [None]),
            added("the forms of a token", [0xFFFFFFFF, 128, None, 0, 127, None, 0x100]),
        ],
    )

    # ---- ProfileRollback and GetConnectivityParameters: responses ----
    rollback_rows = []
    for inner in (
        (
            "euiccPackageResultSigned",
            {
                "euiccPackageResultDataSigned": {
                    **answer_head,
                    "seqNumber": 9,
                    "euiccResult": [("enableResult", 0), ("rollbackResult", 0)],
                },
                "euiccSignEPR": SIGNATURE,
            },
        ),
        ("euiccPackageErrorUnsigned", {"eimId": "e"}),
    ):
        package_result_octets = ref.encode("EuiccPackageResult", inner)
        response = ref.encode("ProfileRollbackResponse", {"cmdResult": 0, "eUICCPackageResult": inner})
        rollback_rows.append(f"{{ {hexs(response)}, {hexs(package_result_octets)} }}")
    out.table("vec_rollback", "VEC_ROLLBACKS", rollback_rows)
    connectivity_rows = []
    for params in (None, b"", b"\x35\x07\x02\x00\x00\x03\x00\x00\x02", bytes(range(200))):
        value = {} if params is None else {"httpParams": params}
        connectivity_rows.append(
            f"{{ {hexs(ref.encode('GetConnectivityParametersResponse', ('connectivityParameters', value)))}, {hexs(params)} }}"
        )
    out.table("vec_connectivity", "VEC_CONNECTIVITY", connectivity_rows)

    # ---- the rows the tables above point into ----
    tail = Out()
    tail.table("vec_config", "VEC_CONFIGS", [c.row() for c in out.configs])
    tail.table("vec_operation", "VEC_OPERATIONS", out.operations)
    tail.table("vec_result", "VEC_RESULTS", out.results)
    tail.table("vec_id_info", "VEC_ID_INFOS", out.id_infos)
    tail.table("vec_added", "VEC_ADDED", out.added)

    header = [
        C_HEADER + "/*",
        " * UrdOS tests: the vectors of tests/test_eim_codec.c. Written by tools/vectors/eim_codec.py; not edited by hand.",
        " *",
        " * The octets are asn1tools' own, from the ASN.1 module of GSMA SGP.32 v1.3 and the modules it imports from (SGP.22",
        " * version 2 and PKIX, as pySim has them; ProfileInfoListRequest as SGP.22 v2.7 clause 5.7.15 has it). Each value was",
        " * decoded again and compared member for member with what went in before it was written here. VEC_CASES, and the rows",
        " * of the other tables that asn1tools cannot write, are put together by the script from tags, lengths and contents.",
        f" * {ref.count} values encoded and read back; {len(cases)} cases by hand.",
        " */",
        "",
    ]
    return "\n".join(header + tail.lines + out.lines).rstrip("\n") + "\n"


def main(argv: list[str]) -> int:
    check = "--check" in argv
    args = [a for a in argv[1:] if a != "--check"]
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    text = build(pathlib.Path(args[0]), pathlib.Path(args[1]))
    if len(args) == 2:
        sys.stdout.write(text)
        return 0
    target = pathlib.Path(args[2])
    if check:
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            print(f"{target} is not what this script writes")
            return 1
        print(f"{target}: as written")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"{target}: {len(text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
