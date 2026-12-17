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

"""UrdOS test: packages encoded by an outside encoder, installed by the card's own interpreter.

Usage: test_pkg_t20.py <urdos-pkgdump> <urdos-pkgstore> <work dir> [<urdos-mkimage> <tools/upp2prov.py>]
       (exit 77 without pySim or asn1tools, and in a tree that has no tools/data/PEDefinitions-3.4.1.asn)

The packages are made with pySim's SAIP module (its ProfileElement type, the module of TCA v3.3.1 that pySim carries)
where pySim has the element, and with asn1tools on the TCA v3.4.1 module itself (tools/data/PEDefinitions-3.4.1.asn)
for PE-SSIM and ssimParameters, which pySim's module lacks; never by hand. What the card answers is decoded with
asn1tools on the same v3.4.1 module: the EUICCResponses one after the other (C30, clause 8.11).

  1. An IoT Minimal Profile (TCA v3.4.1 clause 7.5): the header with iotOptions, PE-PUKCodes and PE-PINCodes right after
     it, PE-IoT, PE-OPT-IoT, the ADF USIM's PIN codes, PE-AKAParameter, PE-EAP under the ADF USIM, PE-End. Installed;
     the answer one EUICCResponse with the ok; then on the store with the power cut at every 7th flash operation
     (tests/pkg_store.c, three ways each): whole or not at all.
  2. A Full Profile with twenty PE-NonStandard, none mandated: fifteen warnings kept in two EUICCResponses of eight
     (the second ending with the ok and a statusMessage of the five only counted), as asn1tools decodes them.
  3. A Full Profile with PE-SSIM and its PE-AKAParameter with ssimParameters (asn1tools, v3.4.1): installed; on the
     store with the power cut.
  4. A Full Profile with iotOptions refused (no PE-IoT), and a PE-IoT in a Full Profile refused: invalid-request-format.
  5. (T's NEW row of the workstation path) The two routes for the IoT Minimal Profile of 1: made
     into an image by the card's interpreter (urdos-mkimage --package) and by tools/upp2prov.py's
     script (Annex A 9.10's notes written a second time there), the two images the same line by
     line of urdos-mkimage --list; and the tool refuses what 4 has the card refuse.
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys

SKIP = 77
HERE = pathlib.Path(__file__).resolve().parent
MODULE = HERE.parent / "tools" / "data" / "PEDefinitions-3.4.1.asn"

ICCID = bytes.fromhex("988802214365870921F3")
PIX = bytes.fromhex("1002FFFFFFFF89")
K = bytes.fromhex("465B5CE8B199B49FAA5F0A2EE238A6BC")
OPC = bytes.fromhex("CD63CB71954A9F4E48A5994E37A02BAF")


def module():
    """The v3.4.1 module as tools/saip_gen.py compiles it (its two list DEFAULTs, which asn1tools has no syntax for, OPTIONAL)."""
    sys.path.insert(0, str(HERE.parent / "tools"))
    import saip_gen

    return saip_gen.compiled()


def header(number: int, mandated: bool = False) -> dict:
    h = {"identification": number}
    if mandated:
        h["mandated"] = None
    return h


def iot_package(enc, eap_arr: bytes | None = None, codes: bool = True, iot_extra: dict | None = None,
                opt_iot: dict | None = None, order=None) -> bytes:
    """An IoT Minimal Profile, every element by the encoder `enc` (pySim's SAIP module). `eap_arr`: DF EAP's access rule
    reference (part 5: a record of the ADF's EF ARR, which links to the eight of '2F06'; the template's '14' is none).
    `codes` False: no PE-PUKCodes and no PE-PINCodes, so that the card makes the defaults of clause 8.5.1 (part 5).
    `iot_extra`: members added to PE-IoT; `opt_iot`: PE-OPT-IoT's members in place of DF 5GS and its first EF; `order`: a
    function that rearranges the list of elements (part 5)."""
    df_eap = {"fileID": bytes.fromhex("5F50"), "pinStatusTemplateDO": bytes.fromhex("01810A")}
    if eap_arr is not None:
        df_eap["securityAttributesReferenced"] = eap_arr
    elements = [
        ("header", {"major-version": 3, "minor-version": 3, "iccid": ICCID,
                    "eUICC-Mandatory-services": {"usim": None, "milenage": None},
                    "eUICC-Mandatory-GFSTEList": ["2.23.143.1.2.17"], "iotOptions": {"pix": PIX}}),
        ("pukCodes", {"puk-Header": header(1), "pukCodes": [{"keyReference": 1, "pukValue": b"12345678"}]}),
        ("pinCodes", {"pin-Header": header(2), "pinCodes": ("pinconfig", [
            {"keyReference": 1, "pinValue": bytes.fromhex("31323334FFFFFFFF"), "unblockingPINReference": 1},
            {"keyReference": 10, "pinValue": b"55555555"}])}),
        ("iot", {"iot-header": header(3, True), "templateID": "2.23.143.1.2.17",
                 "ef-imsi": [("fillFileContent", bytes.fromhex("080910100000000010"))],
                 "ef-acc": [("fillFileContent", bytes.fromhex("0001"))], **(iot_extra or {})}),
        ("opt-iot", {"optiot-header": header(4), "templateID": "2.23.143.1.2.18",
                     **(opt_iot if opt_iot is not None else {"df-df-5gs": [], "ef-5gs3gpploci": []})}),
        ("pinCodes", {"pin-Header": header(5), "pinCodes": ("pinconfig", [
            {"keyReference": 129, "pinValue": bytes.fromhex("39393939FFFFFFFF")}])}),
        ("akaParameter", {"aka-header": header(6), "algoConfiguration": ("algoParameter", {
            "algorithmID": 1, "algorithmOptions": b"\x01", "key": K, "opc": OPC})}),
        ("eap", {"eap-header": header(7), "templateID": "2.23.143.1.2.12",
                 "df-eap": [("fileDescriptor", df_eap)],
                 "ef-eapstatus": []}),
        ("end", {"end-header": header(8)}),
    ]
    if not codes:
        elements = [e for e in elements if e[0] not in ("pukCodes", "pinCodes")]
    if order is not None:
        elements = order(elements)
    return b"".join(enc("ProfileElement", e) for e in elements)


def full_header(services: dict | None = None) -> tuple:
    return ("header", {"major-version": 3, "minor-version": 3, "iccid": ICCID,
                       "eUICC-Mandatory-services": services or {"usim": None, "milenage": None},
                       "eUICC-Mandatory-GFSTEList": []})


def mf_elements() -> list:
    """The MF by generic file management, PIN 1 and ADM 1 (clauses 8.3.5 and 8.5.1)."""
    return [
        ("genericFileManagement", {"gfm-header": header(1), "fileManagementCMD": [[
            ("createFCP", {"fileDescriptor": bytes.fromhex("7821"), "fileID": bytes.fromhex("3F00"),
                           "securityAttributesReferenced": bytes.fromhex("2F0601"), "pinStatusTemplateDO": bytes.fromhex("010A")}),
            ("createFCP", {"fileDescriptor": bytes.fromhex("42210010"), "fileID": bytes.fromhex("2F06"),
                           "securityAttributesReferenced": bytes.fromhex("2F0601"), "efFileSize": bytes.fromhex("20")}),
            ("fillFileContent", bytes.fromhex("8001019000"))]]}),
        ("pinCodes", {"pin-Header": header(2), "pinCodes": ("pinconfig", [
            {"keyReference": 1, "pinValue": bytes.fromhex("31323334FFFFFFFF")},
            {"keyReference": 10, "pinValue": b"55555555"}])}),
    ]


def warnings_package(enc) -> bytes:
    elements = [full_header(), *mf_elements()]
    for i in range(20):
        elements.append(("nonStandard", {"nonStandard-header": header(100 + i), "issuerID": "2.999.1", "content": bytes([i])}))
    elements.append(("end", {"end-header": header(999)}))
    return b"".join(enc("ProfileElement", e) for e in elements)


def ssim_package(enc) -> bytes:
    """PE-SSIM as TCA test PE PE-SSIM-by-Template-1 (test specification v3.4, page 334) and its AKA parameters."""
    elements = [full_header({"usim": None, "milenage": None, "ssim-Eap-Aka-prime": None}), *mf_elements(),
                ("ssim", {"ssim-header": header(10, True), "templateID": "2.23.143.1.2.19",
                          "adf-ssim": [("fileDescriptor", {"fileID": bytes.fromhex("7FF5"),
                                                           "dfName": bytes.fromhex("A000000087100CFF33FF018900000100"),
                                                           "pinStatusTemplateDO": bytes.fromhex("010A")})],
                          "ef-arr": [("fileDescriptor", {"linkPath": bytes.fromhex("2F06")})],
                          "ef-eapId": [("fileDescriptor", {"efFileSize": bytes.fromhex("12")}),
                                       ("fillFileContent", bytes.fromhex("801030353535343434333333323232313131"))],
                          "ef-nssai": [("fileDescriptor", {"efFileSize": bytes.fromhex("04")}), ("fillFileContent", bytes.fromhex("AAAAAAAA"))],
                          "ef-eapStatus": [("fileDescriptor", {"efFileSize": bytes.fromhex("05")})]}),
                ("akaParameter", {"aka-header": header(11), "algoConfiguration": ("algoParameter", {
                    "algorithmID": 1, "algorithmOptions": b"\x01", "key": K, "opc": OPC}),
                    "ssimParameters": {"networkName": "WLAN", "keyDerivationFunctions": [b"\x01"]}}),
                ("end", {"end-header": header(12)})]
    return b"".join(enc("ProfileElement", e) for e in elements)


def dump(pkgdump: str, package: pathlib.Path) -> dict:
    run = subprocess.run([pkgdump, str(package)], capture_output=True, text=True, timeout=60)
    text = run.stdout
    m = re.search(r"^response:(.*)$", text, re.M)
    statuses = [tuple(int(x) for x in re.findall(r"\d+", line)) for line in re.findall(r"^status .*$", text, re.M)]
    return {"installed": "installed: yes" in text, "response": bytes.fromhex(m.group(1).replace(" ", "")) if m else b"",
            "statuses": statuses, "text": text}


def responses(spec, data: bytes) -> list:
    """The EUICCResponses one after the other, each decoded on its own (asn1tools, v3.4.1)."""
    out = []
    at = 0
    while at < len(data):
        if data[at] != 0x30:
            raise ValueError("not an EUICCResponse")
        first = data[at + 1]
        head, size = (2, first) if first < 0x80 else (2 + (first & 0x7F), int.from_bytes(data[at + 2:at + 2 + (first & 0x7F)], "big"))
        out.append(spec.decode("EUICCResponse", data[at:at + head + size]))
        at += head + size
    return out


# The identifiers of Annex A 9.10.2's files under the ADF USIM (page 106): its EFs, DF 5GS and DF SAIP (whose EFs are
# listed under them, so their own identifiers stand third in a path too).
OPT_IOT_FIDS = {"6F3B", "6F3C", "6F42", "6F43", "6F46", "6F56", "6F61", "6F62", "6FD9", "6FE3", "6FE4", "5FC0", "5FD0"}


def saip_templates_members(type_name: str) -> list:
    """The File members of an element of the v3.4.1 module (tools/saip_templates.py), name, tag, optional."""
    sys.path.insert(0, str(HERE.parent / "tools"))
    import saip_gen
    import saip_templates

    return saip_templates.members_of(saip_gen.compiled(), saip_gen, type_name)


def listed(mkimage: str, image: pathlib.Path) -> list[str]:
    """What urdos-mkimage --list says of an image, but for what each route draws at random: the card's seed (object kind
    4, URDOS_OBJECT_SEED) and the value of a blocked PIN (ADM1 "using a random value and set in blocked state", clause
    8.5.1: the card's installation draws it from its generator, 'FF' octets in an image, the tool from the workstation's)."""
    out = subprocess.run([mkimage, "--list", str(image)], capture_output=True, text=True).stdout
    lines = []
    for line in out.splitlines():
        if line.startswith("object kind=4 ") or (line.startswith("pin ") and " left=0 " in line):
            line = re.sub(r" data=\S+| value=\S+", " <random>", line)
        if line.strip():
            lines.append(line)
    return lines


def main() -> int:
    if len(sys.argv) not in (4, 6):
        print(__doc__)
        return 2
    pkgdump, pkgstore, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    mkimage, upp2prov = (sys.argv[4], sys.argv[5]) if len(sys.argv) == 6 else (None, None)
    try:
        from pySim.esim import saip
        import asn1tools  # noqa: F401
    except ImportError:
        print("skipped: pySim or asn1tools is missing")
        return SKIP
    # This tree holds no tools/data/PEDefinitions-3.4.1.asn,
    # which tools/saip_gen.py compiles for this test; there it is skipped (77), as the
    # tests that read design/ are.
    if not (HERE.parent / "tools" / "data" / "PEDefinitions-3.4.1.asn").is_file():
        print("package t20: skipped: no tools/data/PEDefinitions-3.4.1.asn in this tree")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    spec = module()
    failures = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures
        print(("ok    " if ok else "FAIL  ") + what + ("" if ok else f": {detail}"))
        failures += 0 if ok else 1

    # 1. The IoT Minimal Profile, pySim's encoding.
    iot = work / "iot.der"
    iot.write_bytes(iot_package(saip.asn1.encode))
    d = dump(pkgdump, iot)
    r = responses(spec, d["response"])
    check("IoT Minimal Profile installed", d["installed"], d["text"])
    check("IoT: one EUICCResponse, the ok alone", len(r) == 1 and r[0]["peStatus"] == [{"status": 0}] and "profileInstallationAborted" not in r[0], str(r))
    # The same bytes as the v3.4.1 module encodes them: pySim's module has the IoT elements under the same tags.
    check("IoT: v3.4.1 module encodes the same octets", iot_package(spec.encode) == iot.read_bytes())
    store = subprocess.run([pkgstore, str(iot), "page", "7"], capture_output=True, text=True, timeout=900)
    check("IoT: power cut at every 7th flash operation, page store", store.returncode == 0, store.stdout[-400:] + store.stderr[-400:])

    # 2. Twenty warnings.
    warn = work / "warnings.der"
    warn.write_bytes(warnings_package(saip.asn1.encode))
    d = dump(pkgdump, warn)
    r = responses(spec, d["response"])
    check("warnings: installed", d["installed"], d["text"])
    check("warnings: two EUICCResponses", len(r) == 2, str(r))
    if len(r) == 2:
        first, second = r
        check("warnings: eight PEStatus in the first, each pe-not-supported with its PE",
              len(first["peStatus"]) == 8 and all(s["status"] == 1 and s["identification"] == 100 + i for i, s in enumerate(first["peStatus"])),
              str(first))
        check("warnings: seven and the ok in the second", len(second["peStatus"]) == 8 and second["peStatus"][-1] == {"status": 0} and
              [s.get("identification") for s in second["peStatus"][:7]] == list(range(108, 115)), str(second))
        check("warnings: the five only counted, in the statusMessage", second.get("statusMessage") == "5 further warnings not listed", str(second))
        check("warnings: no profileInstallationAborted", all("profileInstallationAborted" not in x for x in r))

    # 3. PE-SSIM with ssimParameters (asn1tools, v3.4.1).
    ssim = work / "ssim.der"
    ssim.write_bytes(ssim_package(spec.encode))
    d = dump(pkgdump, ssim)
    check("SSIM installed", d["installed"], d["text"])
    store = subprocess.run([pkgstore, str(ssim), "sector", "5"], capture_output=True, text=True, timeout=900)
    check("SSIM: power cut at every 5th flash operation, sector store", store.returncode == 0, store.stdout[-400:] + store.stderr[-400:])
    if mkimage is not None:
        # The provisioning script's line for an SSIM's EAP-AKA' parameters (ports/host/provision.c ssimeap) makes
        # the object the card's interpreter makes from ssimParameters, octet for octet: the package's image and a
        # script's SSIM with the same parameters ("WLAN", KDF '01'), their object of kind 15 (URDOS_OBJECT_SSIM_EAP)
        # the same line of urdos-mkimage --list; the line refused on an ADF that is no SSIM.
        made_img, script_img, script = work / "ssim.card.img", work / "ssim.script.img", work / "ssim.prov"
        for f in (made_img, script_img, script):
            f.unlink(missing_ok=True)
        made = subprocess.run([mkimage, "--package", str(ssim), str(made_img)], capture_output=True, text=True, timeout=120)
        check("SSIM: the card's interpreter makes the image", made.returncode == 0, made.stderr[-300:])
        lines = (HERE / "data" / "reference.prov").read_text().splitlines()
        body = [line for line in lines if line.strip() != "end"]
        ssim_adf = ["adf  7FF5 name=A000000087100CFF33FF018900000100 arr=2F06:01 lcs=05 pins=010A0B shareable=1",
                    "ssimeap in=3F00/7FF5 kdfs=01 name=" + b"WLAN".hex().upper()]
        script.write_text("\n".join(body + ssim_adf + ["end"]) + "\n")
        built = subprocess.run([mkimage, str(script), str(script_img)], capture_output=True, text=True, timeout=120)
        check("SSIM: urdos-mkimage builds a script with the ssimeap line", built.returncode == 0, built.stderr[-300:])
        if made.returncode == 0 and built.returncode == 0:
            want = [line for line in listed(mkimage, made_img) if line.startswith("object kind=15 ")]
            got = [line for line in listed(mkimage, script_img) if line.startswith("object kind=15 ")]
            check("SSIM: one parameters object on the package's image, on the SSIM",
                  len(want) == 1 and " owner=3F00/ADF:A000000087100CFF33FF018900000100 " in want[0],
                  str(want))
            check("SSIM: the script's object the same as the interpreter's", got == want, f"{got} != {want}")
        for bad, why in (("ssimeap in=3F00/7FD0 kdfs=01", "no SSIM is there"), ("ssimeap in=3F00/7FF5 kdfs=", "kdfs="),
                         ("ssimeap in=3F00/7FF5 kdfs=01 name=4", "name=")):
            script.write_text("\n".join(body + ssim_adf[:1] + [bad, "end"]) + "\n")
            script_img.unlink(missing_ok=True)
            refused = subprocess.run([mkimage, str(script), str(script_img)], capture_output=True, text=True, timeout=120)
            check(f"SSIM: '{bad}' refused ({why})", refused.returncode != 0 and why in refused.stderr, refused.stderr[-300:])

    # 4. The order of clauses 7.4 and 7.5.
    no_iot = work / "no_iot.der"
    elements = [("header", {"major-version": 3, "minor-version": 3, "iccid": ICCID, "eUICC-Mandatory-services": {},
                            "eUICC-Mandatory-GFSTEList": [], "iotOptions": {"pix": PIX}}), *mf_elements(), ("end", {"end-header": header(9)})]
    no_iot.write_bytes(b"".join(saip.asn1.encode("ProfileElement", e) for e in elements))
    d = dump(pkgdump, no_iot)
    r = responses(spec, d["response"])
    check("iotOptions without PE-IoT (and with PE-MF's place taken by generic file management): refused",
          not d["installed"] and r and r[-1]["peStatus"][-1]["status"] == 5 and "profileInstallationAborted" in r[-1], str(r))
    iot_in_full = work / "iot_in_full.der"
    elements = [full_header(), ("iot", {"iot-header": header(3), "templateID": "2.23.143.1.2.17",
                                        "ef-imsi": [("fillFileContent", bytes.fromhex("080910100000000010"))],
                                        "ef-acc": [("fillFileContent", bytes.fromhex("0001"))]}), ("end", {"end-header": header(9)})]
    iot_in_full.write_bytes(b"".join(saip.asn1.encode("ProfileElement", e) for e in elements))
    d = dump(pkgdump, iot_in_full)
    r = responses(spec, d["response"])
    check("PE-IoT in a Full Profile: refused", not d["installed"] and r and r[-1]["peStatus"][-1]["status"] == 5, str(r))

    # 5. The two routes for the IoT Minimal Profile.
    if mkimage is not None:
        image, oracle, script = work / "iot.card.img", work / "iot.oracle.img", work / "iot.prov"
        for f in (image, oracle, script):
            f.unlink(missing_ok=True)
        # Part 1's package but for DF EAP's access rule: its template's record '14' is no record of the eight the ADF's
        # EF ARR links to, which the card's interpreter does not look at (the profile maker's, as REPORT D5) and the
        # provisioning script's end does (clause 9.2.7).
        routes = work / "iot_routes.der"
        routes.write_bytes(iot_package(saip.asn1.encode, eap_arr=b"\x07"))
        # And the same without the codes: PIN1, the ADF USIM's local PIN1 and ADM1 blocked are the defaults of clause 8.5.1.
        bare = work / "iot_bare.der"
        bare.write_bytes(iot_package(saip.asn1.encode, eap_arr=b"\x07", codes=False))
        # The three examples of clause 9.10.3 (pages 108 and 109) on PE-IoT's EF ARR, the second also with an ADF EF ARR
        # of its own (an empty linkPath, note 5), a file not created and a template file of another size; and every
        # member of PE-OPT-IoT (9.10.2, 26 of 26), encoded with the v3.4.1 module, whose member names they are.
        h = bytes.fromhex
        examples = {
            1: {"ef-arr": [("fillFileOffset", 35), ("fillFileContent", h("11")), ("fillFileOffset", 10), ("fillFileContent", h("4A"))]},
            2: {"ef-arr": [("fileDescriptor", {"fileDescriptor": h("42210025"), "efFileSize": h("014D")}), ("fillFileOffset", 296),
                           ("fillFileContent", h("800103A406830101950108800158A40683010A950108840132A406830101950108"))],
                "ef-arr-usim": [("fileDescriptor", {"fileDescriptor": h("42210021"), "efFileSize": h("0108"), "linkPath": b""}),
                                ("fillFileContent", h("80015EA40683010A950108"))],
                "ef-netpar": [("doNotCreate", None)],
                "ef-ad": [("fileDescriptor", {"efFileSize": h("05")})]},
            # Example 3 with its size on one octet: as printed ('00DE'), it breaks clause 8.3.2's rule (page 27), below.
            3: {"ef-arr": [("fileDescriptor", {"fileDescriptor": h("42210025"), "efFileSize": h("DE"),
                                               "proprietaryEFInfo": {"fillPattern": h("FF")}}),
                           ("fillFileContent", h("8001019000800102A406830101950108800158A40683010A950108")), ("fillFileOffset", 10),
                           ("fillFileContent", h("800101A40683010195010880015AA40683010A950108")), ("fillFileOffset", 15),
                           ("fillFileContent", h("80015BA40683010A950108")), ("fillFileOffset", 26),
                           ("fillFileContent", h("800101900080015A9700")), ("fillFileOffset", 27),
                           ("fillFileContent", h("800103A406830101950108800158A40683010A950108")), ("fillFileOffset", 15),
                           ("fillFileContent", h("800111A40683010195010880014AA40683010A950108"))]},
        }
        # What each example leaves in EF ARR '2F06', record by record (the rule, then 'FF' to the record's end).
        defaults = ["8001019000800102A406830101950108800158A40683010A950108", "800101A40683010195010880015AA40683010A950108",
                    "80015BA40683010A950108", "800103A406830101950108800158A40683010A950108", "800101900080015AA40683010A950108",
                    "8001019000800118A40683010A9501088001429700", "80015EA40683010A950108",
                    "800101A406830101950108800102A406830181950108800158A40683010A950108"]
        expected_arr = {
            1: (33, defaults[:1] + ["800111A40683010195010880014AA40683010A950108"] + defaults[2:]),
            2: (37, defaults + ["800103A406830101950108800158A40683010A950108840132A406830101950108"]),
            3: (37, ["8001019000800102A406830101950108800158A40683010A950108", "800101A40683010195010880015AA40683010A950108",
                     "80015BA40683010A950108", "800101900080015A9700", "800103A406830101950108800158A40683010A950108",
                     "800111A40683010195010880014AA40683010A950108"]),
        }
        packages = [(routes, "", 5, None), (bare, " (no codes: the defaults)", 3, None)]
        # Example 3 leaves six rules, and the template's MF, ADF and DFs name rule 7 (9.10.1, page 105):
        # the card's interpreter installs it, the provisioning script's end refuses it (TS 102 221 clause
        # 9.2.7). Example 3 as printed, efFileSize '00DE': the card and the tool refuse it (clause 8.3.2).
        for n, extra in examples.items():
            pkg = work / f"iot_example{n}.der"
            pkg.write_bytes(iot_package(saip.asn1.encode, eap_arr=b"\x07", iot_extra=extra))
            packages.append((pkg, f" (clause 9.10.3.{n}'s example)", 5, n))
        printed = work / "iot_example3_printed.der"
        printed_arr = [("fileDescriptor", {**dict(examples[3]["ef-arr"])["fileDescriptor"], "efFileSize": h("00DE")})] + examples[3]["ef-arr"][1:]
        printed.write_bytes(iot_package(saip.asn1.encode, eap_arr=b"\x07", iot_extra={"ef-arr": printed_arr}))
        opt_members = [name for name, _tag, _optional in saip_templates_members("PE-OPT-IoT")]
        every = work / "iot_opt_every.der"
        every.write_bytes(iot_package(spec.encode, eap_arr=b"\x07", opt_iot={m: [] for m in opt_members}))
        packages.append((every, f" (PE-OPT-IoT's {len(opt_members)} members)", 5, None))
        for package, what, pins, example in packages:
            for f in (image, oracle, script):
                f.unlink(missing_ok=True)
            made = subprocess.run([mkimage, "--package", str(package), str(image)], capture_output=True, text=True)
            converted = subprocess.run([sys.executable, upp2prov, str(package), str(script)], capture_output=True, text=True)
            built = subprocess.run([mkimage, str(script), str(oracle)], capture_output=True, text=True) if converted.returncode == 0 else None
            if example == 3:
                check(f"IoT routes{what}: the script refused at its end for rule 7", built is not None and built.returncode != 0 and
                      "record 7 does not exist" in built.stderr, "" if built is None else built.stderr[-300:])
                built = None
            check(f"IoT routes{what}: the card's interpreter installs it", made.returncode == 0, made.stderr[-300:])
            check(f"IoT routes{what}: tools/upp2prov.py converts it (Annex A 9.10 from the template table and its notes)",
                  converted.returncode == 0, converted.stderr[-300:])
            if example != 3:
                check(f"IoT routes{what}: urdos-mkimage builds the script", built is not None and built.returncode == 0,
                      "" if built is None else built.stderr[-300:])
            if example == 3 and made.returncode == 0:
                ours = listed(mkimage, image)
                length, rules = expected_arr[3]
                arr = next((line for line in ours if line.startswith("file 3F00/2F06 ")), "")
                data = bytes.fromhex(re.search(r" data=([0-9A-F]+)", arr).group(1)) if " data=" in arr else b""
                want = b"".join(bytes.fromhex(r) + b"\xFF" * (length - len(bytes.fromhex(r))) for r in rules)
                check(f"IoT routes{what}: EF ARR '2F06' as the example has it, {len(rules)} records of {length}", data == want,
                      f"{data.hex().upper()} against {want.hex().upper()}")
            if made.returncode == 0 and built is not None and built.returncode == 0:
                ours, theirs = listed(mkimage, image), listed(mkimage, oracle)
                check(f"IoT routes{what}: the two images the same, line by line ({len(ours)} lines)", ours == theirs and len(ours) > 30,
                      f"{len(ours)} and {len(theirs)} lines; differing: {sorted(set(ours) ^ set(theirs))[:4]}")
                if example is not None:
                    length, rules = expected_arr[example]
                    arr = next((line for line in ours if line.startswith("file 3F00/2F06 ")), "")
                    data = bytes.fromhex(re.search(r" data=([0-9A-F]+)", arr).group(1)) if " data=" in arr else b""
                    want = b"".join(bytes.fromhex(r) + b"\xFF" * (length - len(bytes.fromhex(r))) for r in rules)
                    check(f"IoT routes{what}: EF ARR '2F06' as the example has it, {len(rules)} records of {length}", data == want,
                          f"{data.hex().upper()} against {want.hex().upper()}")
                if "members)" in what:
                    made_opt = [line for line in ours if line.startswith("file 3F00/ADF:") and line.split()[1].count("/") >= 2 and
                                line.split()[1].split("/")[2] in OPT_IOT_FIDS]
                    check(f"IoT routes{what}: every file of 9.10.2 made", len(made_opt) == len(opt_members), f"{len(made_opt)} files")
                codes_listed = [line for line in ours if line.startswith(("pin ", "puk "))]
                check(f"IoT routes{what}: {pins} codes" + (", ADM1 blocked" if pins == 3 else ""), len(codes_listed) == pins and
                      (pins != 3 or any(line.startswith("pin 0A in=3F00 ") and " left=0 " in line for line in codes_listed)), str(codes_listed))
        # Further cases, each one branch of the tool held to the card: what both make the same, what both refuse.
        def moved(name: str, before: str):
            def order(elements: list) -> list:
                piece = next(e for e in elements if e[0] == name and (name != "pinCodes" or e[1]["pinCodes"][1][0]["keyReference"] == 129))
                rest = [e for e in elements if e is not piece]
                at = next(i for i, e in enumerate(rest) if e[0] == before)
                return rest[:at] + [piece] + rest[at:]
            return order
        def inserted(element: tuple, before: str):
            def order(elements: list) -> list:
                at = next(i for i, e in enumerate(elements) if e[0] == before)
                return elements[:at] + [element] + elements[at:]
            return order
        same_cases = (
            # Clause 8.5.1: the PIN context after PE-IoT is the ADF USIM; the local PIN1 there is the package's.
            ("a local PIN1 right after PE-IoT", iot_package(saip.asn1.encode, eap_arr=b"\x07", order=moved("pinCodes", "opt-iot"))),
            # doNotCreate "has no effect for the creation of files in the MF" (clause 8.3.2): EF ICCID is made.
            ("doNotCreate for EF ICCID", iot_package(saip.asn1.encode, eap_arr=b"\x07", iot_extra={"ef-iccid": [("doNotCreate", None)]})),
            # Note 6: EF UMPC keeps the room for what the platform says when the profile gives less.
            ("EF UMPC of 3 octets", iot_package(saip.asn1.encode, eap_arr=b"\x07", iot_extra={"ef-umpc": [("fileDescriptor", {"efFileSize": h("03")})]})),
            # After the codes, PE-IoT's mf member may bring its pinStatusTemplateDO, which is passed over.
            ("PE-IoT's mf member with a pinStatusTemplateDO after the codes",
             iot_package(saip.asn1.encode, eap_arr=b"\x07", iot_extra={"mf": [("fileDescriptor", {"pinStatusTemplateDO": h("010B")})]})),
            # A high update file with a pattern of the profile's: proprietaryEFInfo there, its specialFileInformation is its
            # DEFAULT '00' (clause 8.3.2, page 26) on both routes, not the template's high update.
            ("EF Keys with a fill pattern", iot_package(saip.asn1.encode, eap_arr=b"\x07",
                                                       iot_extra={"ef-keys": [("fileDescriptor", {"proprietaryEFInfo": {"fillPattern": h("0F")}})]})),
        )
        refused_cases = (
            ("PE-OPT-IoT before PE-IoT", iot_package(saip.asn1.encode, eap_arr=b"\x07", order=moved("opt-iot", "iot"))),
            ("an MF made by generic file management before PE-IoT",
             iot_package(saip.asn1.encode, eap_arr=b"\x07", codes=False, order=inserted(mf_elements()[0], "iot"))),
            # PE-IoT's mf member may change nothing else of the MF the codes before it were made in.
            ("PE-IoT's mf member with an access rule after the codes",
             iot_package(saip.asn1.encode, eap_arr=b"\x07", iot_extra={"mf": [("fileDescriptor", {"securityAttributesReferenced": h("06")})]})),
        )
        for n, (what, octets) in enumerate(same_cases):
            pkg = work / f"iot_same{n}.der"
            pkg.write_bytes(octets)
            for f in (image, oracle, script):
                f.unlink(missing_ok=True)
            made = subprocess.run([mkimage, "--package", str(pkg), str(image)], capture_output=True, text=True)
            converted = subprocess.run([sys.executable, upp2prov, str(pkg), str(script)], capture_output=True, text=True)
            built = subprocess.run([mkimage, str(script), str(oracle)], capture_output=True, text=True) if converted.returncode == 0 else None
            fine = made.returncode == 0 and built is not None and built.returncode == 0
            ours, theirs = (listed(mkimage, image), listed(mkimage, oracle)) if fine else ([], [])
            check(f"IoT routes ({what}): both install, the two images the same line by line", fine and ours == theirs and len(ours) > 30,
                  (made.stderr + converted.stderr + ("" if built is None else built.stderr))[-300:] if not fine else
                  f"differing: {sorted(set(ours) ^ set(theirs))[:4]}")
        for n, (what, octets) in enumerate(refused_cases):
            pkg = work / f"iot_refused{n}.der"
            pkg.write_bytes(octets)
            d = dump(pkgdump, pkg)
            out = subprocess.run([sys.executable, upp2prov, str(pkg), str(work / "refused.prov")], capture_output=True, text=True)
            check(f"IoT routes ({what}): the card and the tool refuse it", not d["installed"] and out.returncode == 1 and "refused" in out.stderr,
                  d["text"][-200:] + out.stderr[-200:])
        d = dump(pkgdump, printed)
        r = responses(spec, d["response"])
        check("IoT routes: clause 9.10.3.3's example as printed (efFileSize '00DE'): the card answers bad-values",
              not d["installed"] and r and r[-1]["peStatus"][-1]["status"] == 3, str(r))
        for name, why in ((no_iot, "iotOptions without PE-IoT"), (iot_in_full, "PE-IoT in a Full Profile"),
                          (printed, "clause 9.10.3.3's example as printed (efFileSize '00DE')")):
            out = subprocess.run([sys.executable, upp2prov, str(name), str(work / "refused.prov")], capture_output=True, text=True)
            check(f"IoT routes: the tool refuses {why} as the card does", out.returncode == 1 and "refused" in out.stderr, out.stderr[-300:])
    print(f"test_pkg_t20.py: {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
