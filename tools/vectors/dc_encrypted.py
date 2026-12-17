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

"""UrdOS: the vectors of the encrypted Device Change data (tests/test_rsp_v3.c, tests/vectors/dc_encrypted.inc).

SGP.22 v3.1 clause 5.7.27 (ES10b.VerifyDeviceChange): EncryptedDeviceChangeData { controlRefTemplate [6] IMPLICIT
ControlRefTemplate, eacSmdpOtpk [APPLICATION 73], sequenceOf87 [1] SEQUENCE OF [7] OCTET STRING }, whose sequenceOf87
"contains protected TLV of DeviceChangeData. The concatenated TLVs are protected with session keys resulting from the key
agreement (S-ENC, S-CMAC) (section 2.6.4)"; clause 3.11.1 step 3a, the SM-DP+'s side: a one-time KA key pair on the
curve of CERT.DPauth.SIG, "the session keys (S-ENC and S-MAC) and the initial MAC chaining value using the CRT,
otPK.EUICC.KAeac and otSK.DP.KAeac", then "encrypted and MACed sequenceOf87 with the deviceChangeData TLVs"; clause
2.6.4.2 (the key derivation, SharedInfo the key type, the key length, HostID-LV and EID-LV) and 2.6.4.4 (C-ENC and
C-MAC of a Command TLV).

The SM-DP+'s side is made twice: by pySim's server code (pySim/esim/bsp.py: BspInstance.from_kdf and
encrypt_and_mac_one, the outside reference) and by tools/vectors/bsp.py's text model (TextBsp, written from the pages);
the script stops where the two differ. The text model also says which answer the card owes for each negative vector
(0, unsupportedCrtValues(6) or invalidData(7)). Every request is decoded by asn1tools with pySim's module of SGP.22 v3.1
(pySim/esim/asn1/rsp_v3/rsp.asn, with the modules pySim compiles beside it) when it is there.

The keys are test values made up here (no SGP.26 material); the EID is the tests'
card's (tests/support.h TEST_EID, an SGP.26 test EID range), the ICCIDs '8988...'.

Usage: dc_encrypted.py <tests/vectors/dc_encrypted.inc> [--pysim <directory that holds pySim/>] (else URDOS_PYSIM_CHECKOUT)
       dc_encrypted.py --check <tests/vectors/dc_encrypted.inc>   (the file in the tree is what the script writes)
"""
import os
import pathlib
import pwd
import sys

sys.dont_write_bytecode = True  # nothing written beside the scripts or pySim
HERE = pathlib.Path(__file__).resolve().parent
sys.path.append(str(HERE.parent))  # tools/license_header.py
sys.path.append(str(HERE))         # tools/vectors/bsp.py, the text model
from license_header import C_HEADER  # noqa: E402

import bsp as text  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

EID = bytes.fromhex('89049032858200000100000000000147')        # tests/support.h TEST_EID
EID_OTHER = bytes.fromhex('89049032858200000100000000000155')
HOST_8 = bytes.fromhex('1122334455667788')
HOST_16 = bytes.fromhex('0102030405060708090A0B0C0D0E0F10')
ICCID = bytes.fromhex('988802214365870931F1')                   # tests/support.h TEST_ICCID_SECOND, the disabled profile of slot 2
TXID = bytes.fromhex('A1A2A3A4A5A6A7A8A9AAABACADAEAFB0')
NOT_THE_TYPE = 0x6A80  # the status word of a request that is not VerifyDeviceChangeRequest
CURVES = {'P256': ec.SECP256R1(), 'BRAINPOOL_P256R1': ec.BrainpoolP256R1()}


def tlv(tag: bytes, value: bytes) -> bytes:
    return tag + text.der_length(len(value)) + value


def members(address=None, delete=True, more=b'', support=True) -> bytes:
    """DeviceChangeData's members: iccid, activationCodeForDc [0], deleteOldProfile [1], deleteNotificationForDcSupport
    [2] (unless `support` is false) and notificationAddress [3] when an address is given."""
    out = tlv(b'\x5A', ICCID) + tlv(b'\x80', b'1$smdp.example.test$DC-ENC')
    if delete:
        out += b'\x81\x00'
    if address is not None:
        out += (b'\x82\x00' if support else b'') + tlv(b'\x83', address)
    return out + more


def point(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class Case:
    def __init__(self, name, curve, code, answer, plain, request, session, asn1):
        self.name, self.curve, self.code, self.answer, self.plain, self.request, self.session = name, curve, code, answer, plain, request, session
        self.asn1 = asn1  # False: a size constraint that asn1tools does not check


def build(pysim_bsp):
    cases = []
    differences = []
    private = {}
    for curve in CURVES:
        euicc = ec.derive_private_key(int.from_bytes(text.stream('otSK.EUICC.KAeac ' + curve, 32), 'big') >> 2, CURVES[curve])
        dp = ec.derive_private_key(int.from_bytes(text.stream('otSK.DP.KAeac ' + curve, 32), 'big') >> 2, CURVES[curve])
        private[curve] = (euicc, dp)

    def make(name, plain, curve='P256', code=0, key_type=0x88, key_len=0x10, host=HOST_8, eid=EID, split=None, tags=None, mutate=None,
             otpk=None, session=False, padded=None, answer=None, asn1=True):
        euicc, dp = private[curve]
        shared = dp.exchange(ec.ECDH(), euicc.public_key())
        if shared != euicc.exchange(ec.ECDH(), dp.public_key()):
            raise SystemExit('the key agreement is not symmetric')
        # The SM-DP+ derives with the CRT it sends (clause 3.11.1 step 3a: "using the CRT").
        chain, enc, mac = text.kdf_text(shared, key_type, key_len, host, eid)
        model = text.TextBsp(enc, mac, chain)
        parts = [plain] if split is None else [plain[:split], plain[split:]]
        tags = tags or [0x87] * len(parts)
        segments = []
        for part, tag in zip(parts, tags):
            if padded is not None:
                segments.append(model.seal(tag, model.cipher(part, padded=padded)))
            else:
                segments.append(model.protect(tag, part))
        # pySim's server side on the same keys, for every segment it can make ('87' and '86' with a data field).
        if (key_type == 0x88 and key_len == 0x10 and padded is None and all(t in (0x86, 0x87) for t in tags) and all(parts)
                and all(len(p) <= text.PLAIN_MAX for p in parts)):
            server = pysim_bsp.BspInstance.from_kdf(shared, key_type, key_len, host, eid)
            theirs = [server.encrypt_and_mac_one(t, p) for p, t in zip(parts, tags)]
            if theirs != segments:
                differences.append(name)
        if mutate is not None:
            segments = mutate(segments)
        crt = tlv(b'\xA6', tlv(b'\x80', bytes([key_type])) + tlv(b'\x81', bytes([key_len])) + tlv(b'\x84', host))
        alternative = tlv(b'\xA1', crt + tlv(b'\x5F\x49', otpk if otpk is not None else point(dp)) + tlv(b'\xA1', b''.join(segments)))
        signed5 = tlv(b'\x30', tlv(b'\x80', TXID) + tlv(b'\xA1', alternative))
        request = tlv(b'\xBF\x4B', signed5 + tlv(b'\x5F\x37', bytes(64)))
        # What the card owes, by the text model on the card's side (the key the card holds, the EID it has).
        if code == 0:
            card_chain, card_enc, card_mac = text.kdf_text(euicc.exchange(ec.ECDH(), dp.public_key()), 0x88, 16, host, EID)
            mine = text.TextBsp(card_enc, card_mac, card_chain)
            got = b''
            for segment in segments:
                result, tag, field = mine.unprotect(segment)
                if result != 'OK' or tag != 0x87:
                    raise SystemExit('%s: the text model does not unprotect its own segment (%s)' % (name, result))
                got += field
            if got != plain:
                raise SystemExit('%s: the text model gives another plaintext' % name)
        cases.append(Case(name, curve, code, code if answer is None else answer, plain if code == 0 else b'', request, session, asn1))
        return request

    a0 = tlv(b'\xA0', members(address=b'smdp.example.test'))
    seq = tlv(b'\x30', members(address=b'smdp.example.test'))
    bare = members(address=b'smdp.example.test')
    make('deviceChangeData [0] whole, one segment', a0, session=True)
    make('DeviceChangeData as a SEQUENCE', seq, session=True)
    make('the members alone', bare, session=True)
    make('without deleteOldProfile', tlv(b'\xA0', members(delete=False)), session=True)
    make('notificationAddress without deleteNotificationForDcSupport', tlv(b'\xA0', members(address=b'smdp.example.test', support=False)), session=True)
    make('two segments, the chain across them', a0, split=20)
    make('brainpoolP256r1', a0, curve='BRAINPOOL_P256R1')
    make('a hostId of 16 octets', a0, host=HOST_16)
    make('a plaintext of 1007 octets, the most one segment holds', text.stream('long plaintext', 1007))
    # Unprotected, and then no DeviceChangeData: invalidData from VerifyDeviceChange ("On any failure during the processing of sequenceOf87").
    make('a plaintext that is no DeviceChangeData', text.stream('no DeviceChangeData', 40), answer=7, session=True)
    make("an 'A0' whose length runs past the plaintext", a0[:-1], answer=7, session=True)
    make('DeviceChangeData without its iccid', tlv(b'\xA0', members()[12:]), answer=7, session=True)
    make('keyType SM4 (89)', a0, code=6, key_type=0x89, session=True)
    make('keyLen 32', a0, code=6, key_len=0x20)
    make('a MAC changed', a0, code=7, mutate=lambda s: [s[0][:-1] + bytes([s[0][-1] ^ 1])], session=True)
    make('the two segments swapped', a0, code=7, split=20, mutate=lambda s: [s[1], s[0]])
    make('the second segment alone', a0, code=7, split=20, mutate=lambda s: [s[1]])
    # Not the type: sequenceOf87 is a SEQUENCE OF [7] OCTET STRING, so the request is '6A 80' (clause 5.7.2) before any
    # key is used. The test also hands the segment to urdos_rsp_dc_unprotect, whose own check answers invalidData.
    make("a segment of tag '86'", a0, code=NOT_THE_TYPE, tags=[0x86])
    make("a segment of tag '88', MACed only", a0, code=NOT_THE_TYPE, tags=[0x88])
    make('no segment', a0, code=7, mutate=lambda s: [])
    # OctetTo16 (clause 5.5.1): a hostId of 17 octets or of none is not the type; asn1tools does not check the size.
    make('a hostId of 17 octets', a0, code=NOT_THE_TYPE, host=HOST_16 + b'\x11', asn1=False)
    make('a hostId of no octets', a0, code=NOT_THE_TYPE, host=b'', asn1=False)
    make('otPK.DP.KAeac not a point of the curve', a0, code=7, otpk=b'\x04' + bytes(64))
    make('otPK.DP.KAeac on the other curve', a0, code=7, otpk=point(private['BRAINPOOL_P256R1'][1]))
    make('the keys derived for another EID', a0, code=7, eid=EID_OTHER)
    make('a padding without its 80', a0, code=7, padded=(a0 + bytes(-len(a0) % 16) if len(a0) % 16 else a0 + bytes(16)))
    make('a segment of more than 1020 octets', text.stream('cut', 1008), code=7)
    make('1013 octets of plaintext, more than the card has room for', text.stream('room', 1013), code=7, split=1000)
    return cases, differences


def check_asn1(cases, pysim_dir):
    """Every request decoded by asn1tools with pySim's module of v3.1; None when asn1tools or the module is not there."""
    module = pathlib.Path(pysim_dir) / 'pySim' / 'esim' / 'asn1' / 'rsp_v3' / 'rsp.asn'
    try:
        import asn1tools
    except ImportError:
        return None
    if not module.exists():
        return None
    # The files pySim's own v3 compilation takes (pySim/esim/rsp.py: rsp/PKIX1Explicit88.asn, rsp/PKIX1Implicit88.asn, saip, rsp_v3).
    base = module.parent.parent
    files = [base / 'rsp' / 'PKIX1Explicit88.asn', base / 'rsp' / 'PKIX1Implicit88.asn', *sorted((base / 'saip').glob('*.asn')), module]
    spec = asn1tools.compile_files([str(f) for f in files], codec='der')
    for case in cases:
        if not case.asn1:
            continue
        if case.code == NOT_THE_TYPE:
            try:
                spec.decode('VerifyDeviceChangeRequest', case.request)
            except asn1tools.DecodeError:
                continue
            raise SystemExit('%s: asn1tools reads what should not be the type' % case.name)
        decoded = spec.decode('VerifyDeviceChangeRequest', case.request)
        choice = decoded['smdpSigned5']['deviceChangeResponse']
        if choice[0] != 'encryptedDeviceChangeData':
            raise SystemExit('%s: asn1tools reads %s' % (case.name, choice[0]))
        if spec.encode('VerifyDeviceChangeRequest', decoded) != case.request:
            raise SystemExit('%s: asn1tools does not write the request again as it is' % case.name)
    return sum(1 for case in cases if case.asn1)


def emit(cases):
    out = [C_HEADER + '/*']
    out.append(' * Generated by tools/vectors/dc_encrypted.py from pySim (esim/bsp.py) and the text model of tools/vectors/bsp.py.')
    out.append(' * Not edited by hand. %d cases: VerifyDeviceChangeRequest with encryptedDeviceChangeData (SGP.22 v3.1 clause 5.7.27),' % len(cases))
    out.append(' * its smdpSignature5 64 zero octets (a session test signs it), the card\'s otSK.EUICC.KAeac, the answer owed.')
    out.append(' */')
    names = {}

    def octets(data: bytes) -> str:
        if not data:
            return 'NULL'
        if data not in names:
            names[data] = 'dc_o_%d' % len(names)
        return names[data]

    rows = []
    keys = {}
    for case in cases:
        rows.append((case, octets(case.request), octets(case.plain)))
    for curve in CURVES:
        euicc = ec.derive_private_key(int.from_bytes(text.stream('otSK.EUICC.KAeac ' + curve, 32), 'big') >> 2, CURVES[curve])
        keys[curve] = (octets(euicc.private_numbers().private_value.to_bytes(32, 'big')), octets(point(euicc)))
    for data, name in sorted(names.items(), key=lambda item: int(item[1][5:])):
        out.append('static const uint8_t %s[%d] = {' % (name, len(data)))
        for at in range(0, len(data), 20):
            out.append('    ' + ' '.join('0x%02X,' % x for x in data[at:at + 20]))
        out.append('};')
    out.append('')
    out.append('/* curve, otSK.EUICC.KAeac, otPK.EUICC.KAeac */')
    out.append('static const dc_vector_key dc_vector_keys[] = {')
    for curve in CURVES:
        out.append('    { URDOS_RSP_CURVE_%s, %s, %s },' % (curve, keys[curve][0], keys[curve][1]))
    out.append('};')
    out.append('')
    out.append('/* name, curve, the request, what urdos_rsp_dc_unprotect owes (0, 6 unsupportedCrtValues, 7 invalidData; 0x6A80: the request is not')
    out.append(' * the type), what VerifyDeviceChange answers, the plaintext, whether a session test runs it */')
    out.append('static const dc_vector dc_vectors[] = {')
    for case, request, plain in rows:
        out.append('    { "%s", URDOS_RSP_CURVE_%s, %s, %d, 0x%Xu, 0x%Xu, %s, %d, %s },' % (
            case.name.replace('"', '\\"'), case.curve, request, len(case.request), case.code, case.answer, plain, len(case.plain),
            'true' if case.session else 'false'))
    out.append('};')
    return '\n'.join(out) + '\n'


def main(argv):
    check = '--check' in argv
    args = [a for a in argv[1:] if a != '--check']
    pysim_dir = os.environ.get('URDOS_PYSIM_CHECKOUT') or os.path.join(pwd.getpwuid(os.getuid()).pw_dir, 'Documents', 'Tools', 'pysim')
    target = None
    while args:
        arg = args.pop(0)
        if arg == '--pysim':
            pysim_dir = args.pop(0)
        else:
            target = arg
    if target is None:
        raise SystemExit(__doc__)
    sys.path.insert(0, pysim_dir)
    try:
        import pySim
        from pySim.esim import bsp as pysim_bsp
    except ImportError:
        print('pySim is not at %s: skipped' % pysim_dir)
        raise SystemExit(77)
    if not os.path.realpath(pySim.__file__).startswith(os.path.realpath(pysim_dir) + os.sep):
        raise SystemExit('pySim came from %s, not from %s' % (pySim.__file__, pysim_dir))
    cases, differences = build(pysim_bsp)
    if differences:
        raise SystemExit('pySim and the text model differ: %s' % ', '.join(differences))
    decoded = check_asn1(cases, pysim_dir)
    content = emit(cases)
    print('%d cases (%d owed an answer of 0, %d run in a session); pySim and the text model agree; asn1tools: %s' % (
        len(cases), sum(1 for c in cases if c.code == 0), sum(1 for c in cases if c.session),
        'not there' if decoded is None else '%d requests read and written again' % decoded))
    if check:
        with open(target, encoding='utf-8') as handle:
            if handle.read() != content:
                raise SystemExit('%s is not what the script writes' % target)
        print('%s is what the script writes' % target)
    else:
        with open(target, 'w', encoding='utf-8') as handle:
            handle.write(content)


if __name__ == '__main__':
    main(sys.argv)
