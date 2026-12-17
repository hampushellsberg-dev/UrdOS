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

"""UrdOS test: key sets of the ISD-R, an UrdOS extension beyond SGP.22 and
SGP.32, pySim's SCP03 as the host and tests/ota_reference.py's secured packets.

Usage: test_isdr_keys.py <urdos-mkimage> <urdos-host> <work directory> [<urdos-mkimage of before>]
(exit 77 when pySim or the SGP.26 certificates are absent)

Two eUICC images of the test identity with the ISD-A's key set and the profile of tests/test_domain_scp03.py: one with
the ISD-R key lines urdos-build writes (`key owner=isdr sd=0 ...`: an SCP03 key set '30', an SCP80 key set '01' with its
counter, an SCP81 PSK key record '40'), one without. What is checked:

  - an image without the lines is the image of before: the same octets as the given urdos-mkimage of
    before makes, when one is given; with or without, its ISD-R has no record (INITIALIZE UPDATE '6D 00');
  - urdos-mkimage holds every line to the builder's ranges and names its reason: a version of no protocol the ISD-R
    takes, an id beyond '03', a key that is no AES on SCP80 or SCP03, keyAccess on SCP80, keyUsageQualifier, a counter
    on SCP03, a mac of neither '04' nor '08', sd other than 0, an owner other than isdr, no platform (no --flash);
  - the ES10 functions are unchanged and take no secure channel: SELECT of the ISD-R, GetEID and GetEuiccInfo1 answer the
    same octets on both images, outside a session;
  - SCP03 with the ISD-R's own key set (GPCS Amendment D v1.1.2): key information '30 03 60', the diversification data
    the AID's last two octets and the EID's last eight; GET STATUS '40' the ISD-R once, '0F', privileges '80 80 00'
    (SGP.02 v4.3 Table 233), associated with itself; '80' '6A 86'; GET DATA 'E0' its key sets; PUT KEY of a key set '31'
    and a session with it; SET STATUS of itself '6A 88', P1 '80' '69 85'; INSTALL [for load] and LOAD '69 85' (no
    Authorized Management in Table 233's column); STORE DATA inside the session is the domain's, not GetEID's;
  - the ISD-R never appears twice: the ISD-A's GET STATUS does not list it, the ISD-A's SET STATUS and DELETE of its AID
    answer as on the image without the record, the MNO-SD's GET STATUS does not list it;
  - isolation of keys: the ISD-A's and the MNO-SD's keys open no session of the ISD-R, the ISD-R's none of the ISD-A;
    the ISD-A's GET DATA 'E0' names none of the ISD-R's key sets;
  - SCP80 to the ISD-R's TAR '00 00 01' (SGP.02 v4.2 Annex H) with its key set '01': a Proof of Receipt that
    ota_reference.py computes, its command run as the ISD-R's (GET DATA '66' answers as in the SCP03 session), the
    counter one lower refused ('02'); on the image without the record the TAR is unknown (no Proof of Receipt);
  - with no profile enabled (eUICCMemoryReset): the ISD-R's key set '31' still opens a session, PUT KEY writes on the
    platform's file system and the set is there after a power cycle.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
try:
    import ota_reference as ref  # noqa: E402
    import sgp33_lib  # noqa: E402
    import test_domain_scp03 as d  # noqa: E402
    import test_isd_a as a  # noqa: E402
    from pySim.global_platform import ADF_SD, GpCardKeyset, compute_kcv  # noqa: E402
    from pySim.global_platform.scp import SCP03  # noqa: E402
    from pySim.esim import rsp  # noqa: E402
except ImportError as missing:  # pySim not in this Python
    print(f"skipped: the ISD-R's key sets: {missing}")
    raise SystemExit(77)

ROOT = pathlib.Path(__file__).resolve().parent.parent
ISD_R = "A0000005591010FFFFFFFF8900000100"
ISD_R_TAR = bytes.fromhex("000001")
# The ISD-P of the image's one profile (tests/test_domain_isolation.py).
ISD_P = "A0000005591010FFFFFFFF8900001000"
# Test keys of the ISD-R (AES-128): its SCP03 key set '30' (ENC, MAC, DEK), its SCP80 key set '01' (KIc, KID, DEK), its
# SCP81 PSK and DEK of version '40'.
ISDR_SCP03 = [bytes((0x5A + 0x13 * k + j) & 0xFF for j in range(16)) for k in range(3)]
ISDR_SCP80 = [bytes((0x91 + 0x07 * k + 3 * j) & 0xFF for j in range(16)) for k in range(3)]
ISDR_PSK = bytes((0x2C + 5 * j) & 0xFF for j in range(16))
ISDR_PSK_DEK = bytes((0xE1 + 9 * j) & 0xFF for j in range(16))
SCP80_COUNTER = 5


def isdr_lines() -> list[str]:
    """The ISD-R's key lines as urdos-build writes them."""
    lines = [f"key owner=isdr sd=0 version=30 id={i:02X} type=88 mac=08 data={k.hex().upper()}" for i, k in enumerate(ISDR_SCP03, 1)]
    lines.append(f"key owner=isdr sd=0 version=01 id=01 type=88 mac=08 data={ISDR_SCP80[0].hex().upper()} counter={SCP80_COUNTER:010X}")
    lines += [f"key owner=isdr sd=0 version=01 id={i:02X} type=88 mac=08 data={k.hex().upper()}" for i, k in enumerate(ISDR_SCP80[1:], 2)]
    lines.append(f"key owner=isdr sd=0 version=40 id=01 type=85 data={ISDR_PSK.hex().upper()}")
    lines.append(f"key owner=isdr sd=0 version=40 id=02 type=88 data={ISDR_PSK_DEK.hex().upper()}")
    return lines


def script_with(extra: list[str]) -> str:
    """tests/test_domain_scp03.py's profile with `extra` before its seed and end."""
    lines = d.provisioning().splitlines()
    tail = [line for line in lines if line.startswith("seed ") or line == "end"]
    body = [line for line in lines if line not in tail]
    return "\n".join(body + extra + tail) + "\n"


def identity(work: pathlib.Path) -> pathlib.Path:
    if not sgp33_lib.VARIANT.exists():
        raise sgp33_lib.Unavailable(f"the SGP.26 certificates are not at {sgp33_lib.SGP26}")
    folder = work / "identity"
    v = sgp33_lib.VARIANT
    args = [sys.executable, str(ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
            "--eum-nist", str(v / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(v / "EUM/CERT_EUM_SIG_BRP.der"),
            "--ci", str(v / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(v / "CI/CERT_CI_SIG_BRP.der"), "--out", str(folder), "--root-ds", "rootsmds.example.test",
            "--isd-a-keys", b"".join(a.ISD_A_KEYS).hex()]
    # The packed identity is kept in the build folder between runs only while it was packed by this same tool
    # with these same arguments: otherwise a folder packed by a tools/identity_pack.py without --root-ds is
    # reused, and every refusal below fails for want of the Root SM-DS item instead of its own reason.
    stamp = work / "identity.stamp"
    made_by = "\n".join(args[1:]) + "\n" + (ROOT / "tools/identity_pack.py").read_text()
    if folder.exists() and stamp.exists() and stamp.read_text() == made_by:
        return folder
    if folder.exists():
        shutil.rmtree(folder)
    work.mkdir(parents=True, exist_ok=True)
    packed = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if packed.returncode != 0:
        raise RuntimeError(f"the identity is not packed: {packed.stdout}{packed.stderr}")
    stamp.write_text(made_by)
    return folder


def make(mkimage: str, work: pathlib.Path, name: str, text: str, *, flash: bool = True) -> subprocess.CompletedProcess:
    """urdos-mkimage on a script: the flash file at work/<name>.flash (or a plain image without --flash)."""
    script = work / f"{name}.prov"
    script.write_text(text, encoding="ascii")
    out = work / f"{name}.flash"
    out.unlink(missing_ok=True)
    if flash:
        args = [mkimage, "--flash", "256:4096:64", str(script), str(out), str(identity(work))]
    else:
        args = [mkimage, str(script), str(out)]
    return subprocess.run(args, capture_output=True, text=True, timeout=120)


def platform_items(mkimage: str, store: pathlib.Path) -> dict[str, bytes]:
    """The platform's items as urdos-mkimage --platform lists them: identifier to content (tests/test_urdos_build.py)."""
    done = subprocess.run([mkimage, "--platform", str(store)], capture_output=True, text=True, timeout=120)
    items = {}
    for line in done.stdout.splitlines():
        if line.startswith("file 3F00/") and " data=" in line:
            items[line.split()[1][5:]] = bytes.fromhex(line.rsplit(" data=", 1)[1])
    return items


def main() -> int:
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    before = sys.argv[4] if len(sys.argv) > 4 else None
    work.mkdir(parents=True, exist_ok=True)
    failures = checks = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print(f"FAILED: {what} {detail}")

    try:
        identity(work)
    except sgp33_lib.Unavailable as err:
        print(f"skipped: the ISD-R's key sets: {err}")
        return 77

    # ---- item 1: the image ----
    made = make(mkimage, work, "keyed", script_with(isdr_lines()))
    check("an image with the ISD-R's key lines", made.returncode == 0, made.stderr)
    check("urdos-mkimage reports the ISD-R's key lines stored", "isdr: 8 key lines stored in the ISD-R's record" in made.stderr, made.stderr)
    plain = make(mkimage, work, "plain", script_with([]))
    check("the same image without them", plain.returncode == 0, plain.stderr)
    check("without them nothing is said of the ISD-R", "isdr:" not in plain.stderr, plain.stderr)
    # The platform item FACTORY_ISDR '7055' (urdos/osupdate.h), what a factory reset puts back: format 1,
    # two key sets in the order of their versions, SCP80 '01' with its counter, then SCP03 '30'; the SCP81
    # PSK record is not a key set and is not kept. Without the key lines the image has no such item.
    kept = platform_items(mkimage, work / "keyed.flash").get("7055", b"")
    set_len = 1 + 5 + 3 * (5 + 32)
    check("the factory's ISD-R key sets are kept for a reset (item '7055': '01' with its counter, '30')",
          len(kept) == 2 + 2 * set_len and kept[:3] == bytes([1, 2, 0x01]) and int.from_bytes(kept[3:8], "big") == SCP80_COUNTER
          and kept[8] == 0x88 and kept[13:13 + 16] == ISDR_SCP80[0] and kept[2 + set_len] == 0x30
          and kept[2 + set_len + 6] == 0x88 and kept[2 + set_len + 6 + 5:2 + set_len + 6 + 5 + 16] == ISDR_SCP03[0], kept.hex())
    check("an image without ISD-R key lines has no item '7055'", "7055" not in platform_items(mkimage, work / "plain.flash"))
    if before is not None:
        again = work / "before"
        again.mkdir(exist_ok=True)
        (again / "identity").exists() or os.symlink(work / "identity", again / "identity")
        old = make(before, again, "plain", script_with([]))
        check("the urdos-mkimage of before makes the image", old.returncode == 0, old.stderr)
        check("an image without the ISD-R's key lines is the image of before, octet for octet",
              (work / "plain.flash").read_bytes() == (again / "plain.flash").read_bytes())
        new_card = make(mkimage, work, "card", script_with([]), flash=False)
        old_card = make(before, again, "card", script_with([]), flash=False)
        check("a card image without --flash: the image of before, octet for octet",
              new_card.returncode == 0 and old_card.returncode == 0 and (work / "card.flash").read_bytes() == (again / "card.flash").read_bytes(),
              new_card.stderr + old_card.stderr)
    # Refusals, each naming its reason (ports/host/provision.c isdr_line_refused, op_isdr_key).
    good = f"data={ISDR_SCP03[0].hex().upper()}"
    for line, reason in (
            (f"key owner=isdr sd=0 version=20 id=01 type=88 mac=08 {good}", "the version is none of SCP80"),
            (f"key owner=isdr sd=0 version=11 id=01 type=88 mac=08 {good}", "the version is none of SCP80"),
            (f"key owner=isdr sd=0 version=30 id=04 type=88 mac=08 {good}", "is '01', '02' or '03'"),
            (f"key owner=isdr sd=0 version=30 id=00 type=88 mac=08 {good}", "is '01', '02' or '03'"),
            (f"key owner=isdr sd=0 version=30 id=01 type=85 mac=08 {good}", "is AES, type '88'"),
            (f"key owner=isdr sd=0 version=01 id=01 type=88 mac=08 access=00 {good}", "keyAccess is an SCP03 key's alone"),
            (f"key owner=isdr sd=0 version=40 id=01 type=85 access=00 {good}", "keyAccess is an SCP03 key's alone"),
            (f"key owner=isdr sd=0 version=30 id=01 type=88 mac=08 usage=82 {good}", "carries no keyUsageQualifier"),
            (f"key owner=isdr sd=0 version=30 id=01 type=88 mac=08 counter=0000000001 {good}", "a counter is an SCP80 key set's alone"),
            (f"key owner=isdr sd=0 version=30 id=01 type=88 mac=02 {good}", "mac is '04' or '08'"),
            (f"key owner=isdr sd=0 version=40 id=01 type=85 mac=08 {good}", "an SCP81 key is a key record"),
            (f"key owner=isdr sd=1 version=30 id=01 type=88 mac=08 {good}", "the ISD-R is sd=0"),
            (f"key owner=isdx sd=0 version=30 id=01 type=88 mac=08 {good}", "the only owner of a key or store line is isda (or isdr for a key)")):
        refused = make(mkimage, work, "refused", script_with([line]))
        check(f"urdos-mkimage refuses '{line[:48]}...': {reason}", refused.returncode != 0 and reason in refused.stderr, refused.stderr[-300:])
    refused = make(mkimage, work, "noflash", script_with(isdr_lines()[:1]), flash=False)
    check("an ISD-R key line without --flash: refused (the ISD-R is the platform's)",
          refused.returncode != 0 and "made only with --flash" in refused.stderr, refused.stderr[-300:])

    eid = (work / "identity" / "eid").read_bytes()

    # ---- the ES10 side, the same on both images, no secure channel ----
    def es10(flash: pathlib.Path) -> list[tuple[bytes, bytes]]:
        card = a.Card(host, flash)
        name = bytes.fromhex(ISD_R)
        # TERMINAL CAPABILITY with the eUICC-related capabilities first, as an IPA does (tests/test_domain_isolation.py).
        card.send(bytes.fromhex("80AA000005A903830107"))
        out = [card.send(bytes([0x00, 0xA4, 0x04, 0x00, len(name)]) + name + b"\x00")]
        for request in ("BF3E035C015A", "BF2000"):
            body = bytes.fromhex(request)
            out.append(card.send(bytes([0x80, 0xE2, 0x91, 0x00, len(body)]) + body + b"\x00"))
        out.append(card.send(bytes.fromhex("8050300008" "0102030405060708")))
        card.close()
        return out

    keyed_es10 = es10(work / "keyed.flash")
    plain_es10 = es10(work / "plain.flash")
    check("SELECT of the ISD-R: the same FCI on both images", keyed_es10[0] == plain_es10[0] and keyed_es10[0][1] == b"\x90\x00",
          f"{keyed_es10[0]} {plain_es10[0]}")
    check("GetEID outside a session: the same answer on both images", keyed_es10[1] == plain_es10[1], f"{keyed_es10[1]} {plain_es10[1]}")
    check("GetEID answers the EID", keyed_es10[1][1] == b"\x90\x00" and eid in keyed_es10[1][0], f"{keyed_es10[1]}")
    check("GetEuiccInfo1 outside a session: the same answer on both images", keyed_es10[2] == plain_es10[2], f"{keyed_es10[2]} {plain_es10[2]}")
    check("the image without the lines: INITIALIZE UPDATE at the ISD-R '6D 00' (no record, SGP.32's keyless ISD-R)",
          plain_es10[3][1] == b"\x6D\x00", plain_es10[3][1].hex())

    # ---- item 2 and 3: SCP03 with the ISD-R's key sets ----
    card = a.Card(host, work / "keyed.flash")

    def select(aid: str, channel: int = 0) -> tuple[bytes, bytes]:
        name = bytes.fromhex(aid)
        return card.send(bytes([channel, 0xA4, 0x04, 0x00, len(name)]) + name + b"\x00")

    def session(kvn: int, keyset, level: int, *, aid: str = ISD_R, quiet: bool = False, channel: int = 0) -> SCP03 | None:
        scp = SCP03(card_keys=GpCardKeyset(kvn, *keyset))
        apdu = bytearray(scp.gen_init_update_apdu(os.urandom(8)))
        apdu[0] |= channel
        data, sw = card.send(bytes(apdu))
        if sw != b"\x90\x00":
            if not quiet:
                check(f"INITIALIZE UPDATE of key set {kvn:02X} at {aid}", False, sw.hex())
            return None
        try:
            scp.parse_init_update_resp(data)
        except Exception as error:  # pySim raises when the card cryptogram is not the one it computes
            if not quiet:
                check(f"the card cryptogram of key set {kvn:02X} at {aid}", False, repr(error))
            return None
        if not quiet:
            check(f"key information of key set {kvn:02X}: version, SCP03, i '60'", data[10:13] == bytes([kvn, 0x03, 0x60]), data[10:13].hex())
            if aid == ISD_R:
                check("diversification data: the ISD-R's AID's last two octets and the EID's last eight",
                      data[:10] == bytes.fromhex(ISD_R[-4:]) + eid[-8:], data[:10].hex())
        ext = bytearray(scp.gen_ext_auth_apdu(level))
        ext[0] |= channel
        _, sw = card.send(bytes(ext))
        if not quiet:
            check(f"EXTERNAL AUTHENTICATE at level {level:02X} with key set {kvn:02X} at {aid}", sw == b"\x90\x00", sw.hex())
        return scp if sw == b"\x90\x00" else None

    def exchange(scp: SCP03, plain_apdu: bytes) -> tuple[bytes, bytes]:
        data, sw = card.send(scp.wrap_cmd_apdu(plain_apdu))
        return d.unwrap(scp, sw, data), sw

    keys30 = tuple(ISDR_SCP03)
    for level in d.LEVELS:
        check("the ISD-R selected", select(ISD_R)[1] == b"\x90\x00")
        scp = session(0x30, keys30, level)
        if scp is None:
            continue
        info, sw = exchange(scp, bytes.fromhex("80CA00E000"))
        check(f"GET DATA 'E0' at level {level:02X}: the ISD-R's key sets '30' and '01'",
              sw == b"\x90\x00" and bytes([0xC0, 0x04, 0x01, 0x30, 0x88, 16]) in info and bytes([0xC0, 0x04, 0x01, 0x01, 0x88, 16]) in info,
              f"{sw.hex()} {info.hex()}")
    check("the ISD-R selected", select(ISD_R)[1] == b"\x90\x00")
    scp = session(0x30, keys30, 0x33)
    new = [bytes((0x3D + 0x11 * k + j) & 0xFF for j in range(16)) for k in range(3)]
    recognition = b""
    own_listing = b""
    if scp is not None:
        listing, sw = exchange(scp, bytes.fromhex("80F24002024F0000"))
        own_listing = listing
        found = a.entries(listing) if sw == b"\x90\x00" else []
        check("GET STATUS '40' of the ISD-R: one entry, the ISD-R", len(found) == 1 and found[0].get(0x4F) == bytes.fromhex(ISD_R),
              f"{sw.hex()} {listing.hex()}")
        if found:
            check("its life cycle PERSONALIZED and privileges '80 80 00' (SGP.02 v4.3 Table 233)",
                  found[0].get(0x9F70) == b"\x0F" and found[0].get(0xC5) == bytes.fromhex("808000"), str(found[0]))
        listed, sw = exchange(scp, bytes.fromhex("80F24002094F005C054F9F70C5CC00"))
        named = a.entries(listed) if sw == b"\x90\x00" else []
        check("GET STATUS with a tag list: the ISD-R associated with itself ('CC')",
              len(named) == 1 and named[0].get(0xCC) == bytes.fromhex(ISD_R), f"{sw.hex()} {listed.hex()}")
        for other in (a.ISD_A, d.MNO_SD, d.SSD_1):
            check(f"the ISD-R's GET STATUS does not list {other}", bytes.fromhex(other) not in listing, listing.hex())
        _, sw = exchange(scp, bytes.fromhex("80F28002024F0000"))
        check("GET STATUS '80' of the ISD-R: '6A 86' (no Global Registry)", sw == b"\x6A\x86", sw.hex())
        kdd, sw = exchange(scp, bytes.fromhex("80CA00CF00"))
        check("GET DATA 'CF': the diversification data", sw == b"\x90\x00" and kdd.endswith(bytes.fromhex(ISD_R[-4:]) + eid[-8:]),
              f"{sw.hex()} {kdd.hex()}")
        recognition, sw = exchange(scp, bytes.fromhex("80CA006600"))
        check("GET DATA '66' of the ISD-R", sw == b"\x90\x00" and recognition[:1] == b"\x66", f"{sw.hex()} {recognition.hex()}")
        _, sw = exchange(scp, bytes.fromhex("80F0400F10" + ISD_R))
        check("SET STATUS of the ISD-R to itself: '6A 88' (its record is no target)", sw == b"\x6A\x88", sw.hex())
        _, sw = exchange(scp, bytes.fromhex("80F0807F0100"))
        check("SET STATUS P1 '80' at the ISD-R: '69 85'", sw == b"\x69\x85", sw.hex())
        _, sw = exchange(scp, bytes.fromhex("80F0408008" + d.SSD_1))
        check("SET STATUS from the ISD-R to a profile's domain: '6A 88'", sw == b"\x6A\x88", sw.hex())
        for name, plain_apdu, want in (
                ("INSTALL [for load]", "80E602000B06A0000000FF010000000000", b"\x69\x85"),
                ("LOAD with no INSTALL [for load]", "80E8800003C40100", b"\x69\x85")):
            _, sw = exchange(scp, bytes.fromhex(plain_apdu))
            check(f"{name} at the ISD-R: '{want.hex().upper()}' (no Authorized Management, SGP.02 v4.3 Table 233)", sw == want, sw.hex())
        got, sw = exchange(scp, bytes.fromhex("80E2910006BF3E035C015A"))
        check("STORE DATA inside the session is the ISD-R's own, not ES10's GetEID", not got.startswith(b"\xBF\x3E") and eid not in got,
              f"{sw.hex()} {got.hex()}")
        body = ADF_SD.AddlShellCommands.build_put_key_data(0x31, [{"key_type": "aes", "clear_key": k, "kcv": compute_kcv("aes", k)} for k in new], scp)
        answer, sw = exchange(scp, bytes([0x80, 0xD8, 0x00, 0x81, len(body)]) + body + b"\x00")
        check("PUT KEY of a new key set '31' at the ISD-R: '90 00', its version and the check values",
              sw == b"\x90\x00" and answer == bytes([0x31]) + b"".join(compute_kcv("aes", k) for k in new), f"{sw.hex()} {answer.hex()}")
    check("the ISD-R selected", select(ISD_R)[1] == b"\x90\x00")
    check("a session of the ISD-R with the key set PUT KEY made", session(0x31, tuple(new), 0x01) is not None)
    # Keys of other domains open no session of the ISD-R, and its own none of the ISD-A's.
    check("the ISD-R selected", select(ISD_R)[1] == b"\x90\x00")
    check("the ISD-A's key set '30' opens no session of the ISD-R", session(0x30, tuple(a.ISD_A_KEYS), 0x01, quiet=True) is None)
    check("the ISD-R selected", select(ISD_R)[1] == b"\x90\x00")
    check("the MNO-SD's key set '30' opens no session of the ISD-R", session(0x30, d.keys(0x30), 0x01, quiet=True) is None)
    check("the ISD-A selected", select(a.ISD_A)[1] == b"\x90\x00")
    check("the ISD-R's key set '30' opens no session of the ISD-A", session(0x30, keys30, 0x01, aid=a.ISD_A, quiet=True) is None)
    # The ISD-A's side: the ISD-R appears nowhere.
    check("the ISD-A selected", select(a.ISD_A)[1] == b"\x90\x00")
    isda = session(0x30, tuple(a.ISD_A_KEYS), 0x33, aid=a.ISD_A)
    isda_answers: list[bytes] = []
    if isda is not None:
        listing, sw = exchange(isda, bytes.fromhex("80F24002024F0000"))
        check("the ISD-A's GET STATUS '40' does not list the ISD-R", sw == b"\x90\x00" and bytes.fromhex(ISD_R) not in listing, f"{sw.hex()} {listing.hex()}")
        info, sw = exchange(isda, bytes.fromhex("80CA00E000"))
        check("the ISD-A's GET DATA 'E0' names none of the ISD-R's key sets",
              sw == b"\x90\x00" and bytes([0xC0, 0x04, 0x01, 0x01]) not in info and bytes([0xC0, 0x04, 0x01, 0x40]) not in info,
              f"{sw.hex()} {info.hex()}")
        for plain_apdu in ("80F0400F10" + ISD_R, "80E40000124F10" + ISD_R):
            isda_answers.append(exchange(isda, bytes.fromhex(plain_apdu))[1])
    check("the MNO-SD selected", select(d.MNO_SD)[1] == b"\x90\x00")
    mno = session(0x30, d.keys(0x30), 0x01, aid=d.MNO_SD)
    if mno is not None:
        listing, sw = exchange(mno, bytes.fromhex("80F24002024F0000"))
        check("the MNO-SD's GET STATUS '40' does not list the ISD-R", sw == b"\x90\x00" and bytes.fromhex(ISD_R) not in listing, f"{sw.hex()} {listing.hex()}")

    # ---- SCP80 to the ISD-R's TAR ----
    ref.KEYS[1] = (ISDR_SCP80[0], ISDR_SCP80[1], 8)
    card.send(bytes.fromhex("8010000004FFFFFFFF"))
    proofs = 0

    def packet(counter: int, script: bytes) -> tuple[bytes, bytes]:
        """One secured packet to the ISD-R's TAR with key set '01'; the FETCHed SEND SHORT MESSAGE, or the ENVELOPE's status."""
        nonlocal proofs
        ud = bytes([0x02, 0x70, 0x00]) + ref.command_packet(0x16, 0x21, 0x12, 0x12, ISD_R_TAR, counter.to_bytes(5, "big"), script)
        data, sw = card.send(ref.envelope(ref.deliver_tpdu(ud)))
        if sw[0] != 0x91:
            return b"", sw
        proofs += 1
        fetched, fsw = card.send(bytes([0x80, 0x12, 0x00, 0x00, sw[1]]))
        card.send(bytes.fromhex(f"801400000C810301{proofs:02X}130082028281830100"))
        return fetched, fsw

    if recognition:
        # GET DATA 'CF': the diversification data are the ISD-R's (its AID's last two octets, the EID's last eight), so
        # the command ran as the ISD-R's and not as a profile's domain's. The Proof of Receipt is not ciphered (SPI2 '21').
        script = bytes.fromhex("80CA00CF00")
        fetched, fsw = packet(SCP80_COUNTER + 1, script)
        head = ref.response_packet(0x21, 0x12, 0x12, ISD_R_TAR, (SCP80_COUNTER + 1).to_bytes(5, "big"), 0x00, b"")
        check("SCP80 to the ISD-R's TAR with its key set '01': a Proof of Receipt, status '00', the ISD-R's 'CF'",
              fsw == b"\x90\x00" and bytes.fromhex(ISD_R[-4:]) + eid[-8:] in fetched and head[6:16] in fetched,
              f"{fsw.hex()} {fetched.hex()}")
        fetched, fsw = packet(SCP80_COUNTER + 1, script)
        response = ref.response_packet(0x21, 0x12, 0x12, ISD_R_TAR, (SCP80_COUNTER + 1).to_bytes(5, "big"), 0x02, b"")
        want = ref.send_short_message(proofs, response, address=ref.SC, oa=ref.OA, pid=0x7F, dcs=0xF6)
        check("the same counter again: 'counter low' ('02'), nothing run", fetched == want, f"{fsw.hex()} {fetched.hex()}")
    # ---- logical channels: the ISD-R's session on channel 1 beside the MNO-SD's on channel 0 ----
    check("the MNO-SD selected on channel 0", select(d.MNO_SD)[1] == b"\x90\x00")
    mno = session(0x30, d.keys(0x30), 0x01, aid=d.MNO_SD)
    data, sw = card.send(bytes.fromhex("0070000001"))
    check("MANAGE CHANNEL opens channel 1", sw == b"\x90\x00" and data == b"\x01", f"{sw.hex()} {data.hex()}")
    check("the ISD-R selected on channel 1", select(ISD_R, 1)[1] == b"\x90\x00")
    check("a session of the ISD-R on channel 1 beside the MNO-SD's", session(0x31, tuple(new), 0x01, channel=1) is not None)
    if mno is not None:
        _, sw = exchange(mno, bytes.fromhex("80F24002024F0000"))
        check("the MNO-SD's session on channel 0 goes on", sw == b"\x90\x00", sw.hex())
    # A profile switch while the ISD-R stays selected on channel 1: after a reset (as tests/test_domain_isolation.py does
    # it), TERMINAL CAPABILITY, the ISD-R on channel 1 with a session, DisableProfile from the ISD-R on channel 0. Its
    # selection on channel 1 keeps its record (core/src/card.c), INITIALIZE UPDATE there without a new SELECT.
    card.power("reset")
    card.send(bytes.fromhex("80AA000005A903830107"))
    data, sw = card.send(bytes.fromhex("0070000001"))
    check("after a reset: MANAGE CHANNEL opens channel 1", sw == b"\x90\x00" and data == b"\x01", f"{sw.hex()} {data.hex()}")
    check("the ISD-R selected on channel 1", select(ISD_R, 1)[1] == b"\x90\x00")
    check("before the switch: a session of the ISD-R on channel 1", session(0x31, tuple(new), 0x01, channel=1) is not None)
    check("the ISD-R selected on channel 0", select(ISD_R)[1] == b"\x90\x00")
    request = rsp.asn1.encode("DisableProfileRequest", {"profileIdentifier": ("isdpAid", bytes.fromhex(ISD_P)), "refreshFlag": False})
    data, sw = card.send(bytes([0x80, 0xE2, 0x91, 0x00, len(request)]) + request)
    check("DisableProfile: disableResult ok (0)", sw == b"\x90\x00" and data == bytes.fromhex("BF3203800100"), f"{sw.hex()} {data.hex()}")
    check("after the switch: the ISD-R's key set '31' opens a session on channel 1, not selected again",
          session(0x31, tuple(new), 0x01, channel=1) is not None)
    card.close()
    plain_card = a.Card(host, work / "plain.flash")
    plain_card.send(bytes.fromhex("8010000004FFFFFFFF"))
    ud = bytes([0x02, 0x70, 0x00]) + ref.command_packet(0x16, 0x21, 0x12, 0x12, ISD_R_TAR, (SCP80_COUNTER + 1).to_bytes(5, "big"),
                                                       bytes.fromhex("80CA006600"))
    _, sw = plain_card.send(ref.envelope(ref.deliver_tpdu(ud)))
    check("the image without the record: the ISD-R's TAR is unknown (no Proof of Receipt over SMS-PP)", sw == b"\x90\x00", sw.hex())
    # The ISD-A's SET STATUS and DELETE of the ISD-R's AID answer as on the image without the record.
    card = plain_card

    def plain_isda() -> list[bytes]:
        out: list[bytes] = []
        if select(a.ISD_A)[1] != b"\x90\x00":
            return out
        s = session(0x30, tuple(a.ISD_A_KEYS), 0x33, aid=a.ISD_A, quiet=True)
        if s is None:
            return out
        for plain_apdu in ("80F0400F10" + ISD_R, "80E40000124F10" + ISD_R):
            out.append(exchange(s, bytes.fromhex(plain_apdu))[1])
        return out

    plain_answers = plain_isda()
    check("the ISD-A's SET STATUS and DELETE of the ISD-R's AID: as on the image without the record",
          isda_answers == plain_answers and len(plain_answers) == 2, f"{isda_answers} {plain_answers}")
    plain_card.close()

    # ---- with no profile: eUICCMemoryReset (SGP.32 v1.3 clause 5.9.5), as tests/test_isd_a.py sends it ----
    ipad = sgp33_lib.Ipad(host, work / "keyed.flash")
    try:
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        check("the S_IPAd reaches the ISD-R", not problems, str(problems))
        data, sw = ipad.store_data(bytes.fromhex("BF6404820206C0"))
        check("eUICCMemoryReset: resetResult ok (0)", (sw == 0x9000 or sw >> 8 == 0x91) and data[:2] == b"\xbf\x64" and data[3:6] == bytes.fromhex("800100"),
              f"{sw:04X} {data.hex()}")
    finally:
        ipad.close()
    card = a.Card(host, work / "keyed.flash")
    _, sw = select(d.MNO_SD)
    check("the profile is gone", sw != b"\x90\x00", sw.hex())
    check("with no profile: the ISD-R selected", select(ISD_R)[1] == b"\x90\x00")
    scp = session(0x31, tuple(new), 0x03)
    check("with no profile: the ISD-R's key set '31' opens a session", scp is not None)
    if scp is not None:
        listing, sw = exchange(scp, bytes.fromhex("80F24002024F0000"))
        check("with no profile: GET STATUS '40' as before", sw == b"\x90\x00" and listing == own_listing, f"{sw.hex()} {listing.hex()}")
        third = [bytes((0x77 + 0x0D * k + j) & 0xFF for j in range(16)) for k in range(3)]
        body = ADF_SD.AddlShellCommands.build_put_key_data(0x32, [{"key_type": "aes", "clear_key": k, "kcv": compute_kcv("aes", k)} for k in third], scp)
        answer, sw = exchange(scp, bytes([0x80, 0xD8, 0x00, 0x81, len(body)]) + body + b"\x00")
        check("with no profile: PUT KEY of a key set '32' at the ISD-R", sw == b"\x90\x00" and answer[:1] == b"\x32", f"{sw.hex()} {answer.hex()}")
        card.power("off")
        card.power("on")
        check("after a power cycle: the ISD-R selected", select(ISD_R)[1] == b"\x90\x00")
        check("after a power cycle: the key set '32' PUT KEY wrote with no profile", session(0x32, tuple(third), 0x01) is not None)
    card.close()
    print(f"the ISD-R's key sets: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
