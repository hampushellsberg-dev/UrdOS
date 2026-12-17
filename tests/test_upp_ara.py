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

"""UrdOS test: a profile package's access rule applications through the workstation path.

Usage: test_upp_ara.py <urdos-mkimage> <urdos-host> <work directory>   (exit 77 without pySim or the library's TS.48 package)

The package is the GSMA test profile with a security domain and RFM, edited as tests/test_upp_sd.py edits it (no
CSIM, its DES keys typed AES). pySim's SAIP module adds a PE-Application (TCA v3.4.1 clause 8.7, pages 59 to 62)
after the last PE-RFM, in one way per variant, and rewrites the package: an ARA-M instance (GPD_SPE_013 v1.1.0.10
clause 2.1, page 18: the load file 'A00000015141434C', the module and the instance 'A00000015141434C00') whose
processData stores a rule by STORE DATA (Table 5-1, Command-Store-REF-AR-DO of Table 5-2), an ARA-C beside it, a
package whose EF DIR has the PKCS#15 application, an application that is no ARA, and the refusals.
tools/upp2prov.py makes the script (its `ara` and `ararule` lines are what is read off the element),
urdos-mkimage the image, and urdos-host answers GET DATA [All] from the ARA-M (Table 4-1, 'FF 40') under T = 1
with the rules. The card's own interpreter (urdos-mkimage --package) makes the same instances of the resident ARA
from the element, and its image answers GET DATA [All] and [Specific] as the script's does; every refusal of the
tool is the interpreter's too (not installed). The OS ARA-M reads the ARF always: no `arf=1` is written.
"""
from __future__ import annotations

import copy
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tools"))

try:
    from pySim.esim.saip import ProfileElementApplication, ProfileElementSequence
except ImportError:
    print("pySim's SAIP module is not installed")
    raise SystemExit(77)

import saip_edit  # noqa: E402
import upp2prov  # noqa: E402

LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
PACKAGE = LIBRARY / "_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV.rename2der"
ELF = bytes.fromhex("A00000015141434C")
ARA_M = bytes.fromhex("A00000015141434C00")
ARA_C = bytes.fromhex("A00000015141434C01")
MNO_SD = bytes.fromhex("A000000151000000")
# An EF DIR record of the PKCS#15 application (PKCS #15 v1.1 clause 5.4.1): aid, path 3F00/7F50.
PKCS15_RECORD = bytes.fromhex("6114" "4F0CA000000063504B43532D3135" "51043F007F50")


def do(tag: int, value: bytes) -> bytes:
    n = len(value)
    return bytes([tag]) + (bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])) + value


def ref_ar_do(aid: bytes, apdu: int) -> bytes:
    """SEAC Table 6-6: REF-AR-DO { REF-DO { AID-REF-DO, DeviceAppID-REF-DO of 20 octets }, AR-DO { APDU-AR-DO, NFC-AR-DO } }."""
    return do(0xE2, do(0xE1, do(0x4F, aid) + do(0xC1, b"\x11" * 20)) + do(0xE3, do(0xD0, bytes([apdu])) + do(0xD1, b"\x01")))


RULE_M = ref_ar_do(bytes.fromhex("A00000015101"), 1)
RULE_C = ref_ar_do(bytes.fromhex("A00000015102"), 0)
# Table 4-3: GET DATA [Specific] answers the AR-DO of the REF-DO asked, 'FF 50' around it.
SPECIFIC_M = "FF5008" + RULE_M[-8:].hex().upper() + "9000"
SPECIFIC_C = "FF5008" + RULE_C[-8:].hex().upper() + "9000"


def store(rule: bytes, p1: int = 0x90, cla: int = 0x80, ins: int = 0xE2, command_type: int = 0xF0, lc_delta: int = 0) -> bytes:
    """STORE DATA (Table 5-1) with one Command-Store-REF-AR-DO (Table 5-2), P1 '90': the last block, BER-TLV, case 3."""
    data = do(command_type, rule)
    return bytes([cla, ins, p1, 0x00, len(data) + lc_delta]) + data


def raw(data: bytes) -> bytes:
    """STORE DATA, P1 '90', around `data` as it is."""
    return bytes([0x80, 0xE2, 0x90, 0x00, len(data)]) + data


def instance(aid: bytes = ARA_M, package: bytes = ELF, rules: list[bytes] | None = None, **members) -> dict:
    out = {"applicationLoadPackageAID": package, "classAID": ARA_M, "instanceAID": aid, "applicationPrivileges": bytes(3),
           "lifeCycleState": b"\x07", "applicationSpecificParametersC9": b""}
    if rules:
        out["processData"] = rules
    for name, value in members.items():
        if value is None:
            out.pop(name, None)
        else:
            out[name] = value
    return out


def variant(base: bytes, instances: list[dict], load_block: dict | None = None, pkcs15_dir: bool = False, ident: int = 90,
            sd_lcs: bytes | None = None) -> bytes:
    """The package with a PE-Application of `instances` (and `load_block`) after its last PE-RFM; EF DIR given a record of
    the PKCS#15 application after its last one when `pkcs15_dir`; the MNO-SD's lifeCycleState `sd_lcs` when given."""
    sequence = ProfileElementSequence.from_der(base)
    if sd_lcs is not None:
        sd = next(pe for pe in sequence.pe_list if pe.type == "securityDomain")
        decoded = copy.deepcopy(dict(sd.decoded))
        decoded["instance"] = dict(decoded["instance"], lifeCycleState=sd_lcs)
        sd.decoded = decoded
        # pySim encodes the keys from its own objects, made at decoding (tests/test_upp_sd.py variant).
        sd._post_decode()
    if pkcs15_dir:
        mf = next(pe for pe in sequence.pe_list if pe.type == "mf")
        content = list(mf.decoded["ef-dir"])
        last = [value for key, value in content if key == "fillFileContent"][-1]
        mf.decoded["ef-dir"] = content + [("fillFileOffset", 33 - len(last)), ("fillFileContent", PKCS15_RECORD)]
    decoded: dict = {"app-Header": {"identification": ident}}
    if load_block is not None:
        decoded["loadBlock"] = load_block
    if instances:
        decoded["instanceList"] = copy.deepcopy(instances)
    sequence.insert_after_pe([pe for pe in sequence.pe_list if pe.type == "rfm"][-1], ProfileElementApplication(decoded=decoded))
    return sequence.to_der()


# name, instances, load block, PKCS#15 in EF DIR, the reason a refusal names (None: taken)
REFUSALS = [
    ("processData is no STORE DATA", [instance(rules=[bytes.fromhex("80CA00FF00")])], None, "no STORE DATA"),
    ("STORE DATA under secure messaging ('84')", [instance(rules=[store(RULE_M, cla=0x84)])], None, "CLA '80'"),
    ("an Lc that is not the data field", [instance(rules=[store(RULE_M, lc_delta=1)])], None, "Lc that is not"),
    ("P1 of DGIs ('88')", [instance(rules=[store(RULE_M, p1=0x88)])], None, "not BER-TLV"),
    ("a Block-DO first", [instance(rules=[raw(do(0xE7, bytes.fromhex("0000")) + do(0xF0, RULE_M))])], None, "Block-DOs"),
    ("Command-Delete-AR-DO ('F1')", [instance(rules=[store(RULE_M, command_type=0xF1)])], None, "Command_Type 'F1'"),
    ("Command-Store with b1 of P1 set ('91')", [instance(rules=[store(RULE_M, p1=0x91)])], None, "with b1 set"),
    ("not the last block ('10')", [instance(rules=[store(RULE_M, p1=0x10)])], None, "not the last block"),
    ("a length of 'F0' that does not read ('83')", [instance(rules=[bytes.fromhex("80E2900005F083000001")])], None, "does not read"),
    ("a rule longer than the card keeps", [instance(rules=[bytes.fromhex("80E2900005F0820201E2")])], None, "the card keeps 512"),
    ("a rule cut short", [instance(rules=[bytes.fromhex("80E2900006F010E2010000")])], None, "with 4 in the command"),
    ("'F0' around no REF-AR-DO", [instance(rules=[store(bytes.fromhex("E10100"))])], None, "without a REF-AR-DO"),
    ("a load block of the ARA's load file", [instance()], {"loadPackageAID": ELF, "loadBlockObject": b"\x01\x00\x00"}, "load block of the ARA's load file"),
    ("extradited to no domain", [instance(extraditeSecurityDomainAID=bytes.fromhex("A000000151999999"))], None, "no domain made before it"),
    ("the Security Domain privilege", [instance(applicationPrivileges=bytes.fromhex("800000"))], None, "Security Domain privilege"),
    ("privileges of two bytes", [instance(applicationPrivileges=bytes.fromhex("0000"))], None, "of 2 bytes"),
    ("lifeCycleState '0F'", [instance(lifeCycleState=b"\x0f")], None, "lifeCycleState 0F"),
    ("toolkit parameters", [instance(applicationParameters={"uiccToolkitApplicationSpecificParametersField": bytes.fromhex("0000000000000000")})],
     None, "toolkit or access parameters"),
    ("the ARA-M twice", [instance(), instance()], None, "a second time"),
    # The module is the class; the module's AID is the OS ARA-M's alone; the ARA's parameters.
    ("an ARA instance of another class", [instance(classAID=bytes.fromhex("A00000015141434C01"))], None, "not its module"),
    ("the ARA-M's AID under another load file", [instance(package=bytes.fromhex("A0000001510A"))], None, "is the OS ARA-M's"),
    ("an implicit selection parameter", [instance(systemSpecificParameters={"implicitSelectionParameter": b"\x01"})], None, "implicit selection"),
    ("the Card Reset privilege", [instance(applicationPrivileges=bytes.fromhex("040000"))], None, "does not take"),
    ("an ARA-C with the MNO-SD's AID", [instance(MNO_SD)], None, "AID of a security domain"),
]


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    if not PACKAGE.is_file():
        print(f"the TS.48 package is not at {PACKAGE}")
        return 77
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    base = saip_edit.join(saip_edit.des_as_aes(saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(PACKAGE.read_bytes())))))
    failures = checks = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print(f"FAILED: {what} {detail}"[:400])

    def script_of(name: str, der: bytes) -> tuple[list[str] | None, upp2prov.Builder | None, str]:
        try:
            builder = upp2prov.build(der)
            return builder.lines(), builder, ""
        except upp2prov.Refused as refusal:
            return None, None, str(refusal)

    def image_of(name: str, lines: list[str]) -> tuple[pathlib.Path | None, str]:
        script, made = work / f"{name}.prov", work / f"{name}.img"
        script.write_text("\n".join(lines) + "\n", encoding="ascii")
        made.unlink(missing_ok=True)
        run = subprocess.run([mkimage, str(script), str(made)], capture_output=True, text=True, timeout=120)
        return (made if run.returncode == 0 else None), run.stderr.strip()[-300:]

    def interpreted(name: str, der: bytes) -> tuple[pathlib.Path | None, str]:
        """The package through the card's own interpreter (urdos-mkimage --package): the image, or None and why."""
        package, card_image = work / f"{name}.der", work / f"{name}.card.img"
        package.write_bytes(der)
        card_image.unlink(missing_ok=True)
        run = subprocess.run([mkimage, "--package", str(package), str(card_image)], capture_output=True, text=True, timeout=120)
        installed = run.returncode == 0 and "\ninstalled" in "\n" + run.stderr + run.stdout
        return (card_image if installed and card_image.exists() else None), (run.stderr + run.stdout).strip()[-300:]

    def specific(made: pathlib.Path, rule: bytes) -> str:
        """GET DATA [Specific] (Table 4-1, 'FF 50') for the REF-DO of `rule`, under T = 1: its answer in hex."""
        ref_do = rule[2:2 + 2 + rule[3]]
        lines = ["on", "00A4040009" + ARA_M.hex().upper(), "80CADF2107E405E603010200",
                 f"80CAFF50{len(ref_do):02X}{ref_do.hex().upper()}00", "off"]
        run = subprocess.run([host, "--image", str(made), "--t1", "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True,
                             timeout=120)
        got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        return got[2] if run.returncode == 0 and len(got) > 2 else "none:" + run.stdout[-200:] + run.stderr[-200:]

    def all_rules(made: pathlib.Path) -> str:
        """GET DATA [All] from the ARA-M after an ACE of v1.2's [Config], under T = 1: its answer in hex."""
        lines = ["on", "00A4040009" + ARA_M.hex().upper(), "80CADF2107E405E603010200", "80CAFF4000", "off"]
        run = subprocess.run([host, "--image", str(made), "--t1", "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True,
                             timeout=120)
        got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        return got[2] if run.returncode == 0 and len(got) > 2 else "none:" + run.stdout[-200:] + run.stderr[-200:]

    # The package as it is: no ara line, nothing named "application" (it has no PE-Application).
    lines, builder, reason = script_of("unchanged", base)
    check("unchanged: taken, no ara line", lines is not None and not any(line.startswith(("ara ", "ararule ")) for line in lines), reason)

    # 1. The ARA-M with a rule in its processData.
    der = variant(base, [instance(rules=[store(RULE_M)])])
    lines, builder, reason = script_of("ara-m", der)
    want = f"ara  kind=m aid={ARA_M.hex().upper()} sd=0 lc=07 privileges=000000"
    check("ara-m: the ara line", lines is not None and want in lines, reason or str([line for line in lines or [] if line.startswith("ara")]))
    check("ara-m: the ararule line", lines is not None and f"ararule aid={ARA_M.hex().upper()} rule={RULE_M.hex().upper()}" in lines)
    check("ara-m: no application named as left out", builder is not None and "application" not in builder.skipped, str(builder and builder.skipped))
    if lines is not None:
        made, why = image_of("ara-m", lines)
        check("ara-m: urdos-mkimage takes the script", made is not None, why)
        if made is not None:
            answer = all_rules(made)
            check("ara-m: GET DATA [All] answers the rule", answer == ("FF40" + f"{len(RULE_M):02X}" + RULE_M.hex().upper() + "9000"), answer)
        # The card's interpreter makes the instance and its rule; both images answer [All] and [Specific] alike.
        card_image, why = interpreted("ara-m", der)
        check("ara-m: the card's interpreter installs the package", card_image is not None, why)
        if card_image is not None and made is not None:
            check("ara-m: [All] from the interpreter's image as from the script's", all_rules(card_image) == all_rules(made), all_rules(card_image))
            check("ara-m: [Specific] of the rule's target", specific(card_image, RULE_M) == specific(made, RULE_M) == SPECIFIC_M, specific(card_image, RULE_M))

    # 2. An ARA-C beside it, the ARA-M extradited to the MNO-SD by name: both rules from the ARA-M
    # (the ARA-C registered at its creation), through the script and through the card's interpreter.
    der = variant(base, [instance(rules=[store(RULE_M)], extraditeSecurityDomainAID=MNO_SD), instance(ARA_C, rules=[store(RULE_C)])])
    lines, builder, reason = script_of("ara-c", der)
    check("ara-c: the ARA-C's line", lines is not None and f"ara  kind=c aid={ARA_C.hex().upper()} sd=0 lc=07 privileges=000000" in lines, reason)
    check("ara-c: its rule", lines is not None and f"ararule aid={ARA_C.hex().upper()} rule={RULE_C.hex().upper()}" in lines)
    if lines is not None:
        made, why = image_of("ara-c", lines)
        check("ara-c: urdos-mkimage takes the script", made is not None, why)
        if made is not None:
            answer = all_rules(made)
            check("ara-c: GET DATA [All] answers both rules", RULE_M.hex().upper() in answer and RULE_C.hex().upper() in answer and answer.endswith("9000"),
                  answer)
            card_image, why = interpreted("ara-c", der)
            check("ara-c: the card's interpreter installs the package", card_image is not None, why)
            if card_image is not None:
                check("ara-c: [All] from the interpreter's image as from the script's", all_rules(card_image) == answer, all_rules(card_image))
                check("ara-c: [Specific] of the ARA-C's rule", specific(card_image, RULE_C) == specific(made, RULE_C) == SPECIFIC_C,
                      specific(card_image, RULE_C))
    # Without any ARA in the package the OS ARA-M answers still: no rule, 'FF 40 00'.
    made, why = image_of("unchanged", script_of("unchanged", base)[0] or [])
    check("unchanged: the OS ARA-M answers without an instance", made is not None and all_rules(made) == "FF40009000", why if made is None else all_rules(made))

    # 3. EF DIR with the PKCS#15 application. The OS ARA-M reads the ARF always: the line is the same
    # as without it. The profile has no DF '7F50', so the ARF EF DIR references leads nowhere: clause
    # 7.3's parsing error, GET DATA [All] '69 85', from the script's image and from the interpreter's.
    der = variant(base, [instance(rules=[store(RULE_M)])], pkcs15_dir=True)
    lines, builder, reason = script_of("arf", der)
    check("arf: the ARA-M's line as without the PKCS#15 record", lines is not None and want in lines and not any("arf=" in line for line in lines), reason)
    if lines is not None:
        made, why = image_of("arf", lines)
        check("arf: urdos-mkimage takes the script", made is not None, why)
        if made is not None:
            check("arf: GET DATA [All] '69 85' (EF DIR names a PKCS#15 directory the profile lacks)", all_rules(made) == "6985")
        card_image, why = interpreted("arf", der)
        check("arf: the card's interpreter installs the package", card_image is not None, why)
        if card_image is not None:
            check("arf: GET DATA [All] '69 85' from the interpreter's image", all_rules(card_image) == "6985", all_rules(card_image))

    # 4. An application that is no ARA: no ara line, named as left out as before.
    der = variant(base, [instance(bytes.fromhex("A0000001510A01"), package=bytes.fromhex("A0000001510A"))])
    lines, builder, reason = script_of("other", der)
    check("other: taken without an ara line, named as left out",
          lines is not None and not any(line.startswith("ara") for line in lines) and builder is not None and "application" in builder.skipped, reason)

    # 5. A rule the card refuses ('E2' around nothing it reads): urdos-mkimage refuses it by the card's own function.
    der = variant(base, [instance(rules=[store(bytes.fromhex("E20100"))])])
    lines, builder, reason = script_of("card-refuses", der)
    check("card-refuses: tools/upp2prov.py takes it", lines is not None, reason)
    if lines is not None:
        made, why = image_of("card-refuses", lines)
        check("card-refuses: urdos-mkimage refuses the rule", made is None and "ararule" in why, why)

    # The MNO-SD SELECTABLE, not PERSONALIZED (the tool takes such an MNO-SD): an ARA associated with it is refused
    # (clause 8.7.3, page 61).
    lines, builder, reason = script_of("not personalized", variant(base, [instance()], sd_lcs=b"\x07"))
    check("refused: an ARA associated with a domain not PERSONALIZED", lines is None and "not PERSONALIZED" in reason, reason or "taken")
    lines, builder, reason = script_of("selectable sd", variant(base, [instance(bytes.fromhex("A0000001510A01"), package=bytes.fromhex("A0000001510A"))],
                                                                sd_lcs=b"\x07"))
    check("the same package with an application that is no ARA is taken (the refusal above is the ARA's)", lines is not None, reason)

    # 6. The refusals of tools/upp2prov.py, each by the reason it names; the
    # card's interpreter refuses each as well (one card, two routes into it).
    for number, (name, instances, block, why) in enumerate(REFUSALS):
        der = variant(base, instances, load_block=block)
        lines, builder, reason = script_of(name, der)
        check(f"refused: {name}", lines is None and why in reason, reason or "taken")
        card_image, said = interpreted(f"refused-{number}", der)
        check(f"refused by the card's interpreter: {name}", card_image is None and "not installed" in said, said)

    print(f"access rule applications through the workstation path: {len(REFUSALS)} refusals; {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
