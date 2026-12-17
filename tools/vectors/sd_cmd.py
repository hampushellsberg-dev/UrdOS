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

# UrdOS: vectors for PUT KEY and GET DATA of a profile's security domain (core/src/sd_cmd.c, tests/test_sd_cmd.c).
#
# The outside reference is pySim's GlobalPlatform code (pySim/global_platform, read only): its PUT KEY encoder
# (ADF_SD.AddlShellCommands.build_put_key_data and encode_key_data_basic, the Key Component Block of GPCS v2.4 Tables
# 11-70 and 11-71 through SCP03.encrypt_key, the Key-DEK cipher SCP03.dek_encrypt), its Key Check Value (compute_kcv,
# GPCS v2.4 Annex B.8) and its decoders of 'E0' (KeyInformation), '66' (CardData) and 'FF21'
# (ExtendedCardResourcesInfo). pySim has no encoder of the "key data value" of TS 102 226 v19 clause 8.2.1.5.1 (an
# SCP80 key set's format, UICC Configuration v2.0 page 25): those blocks are made here from the page (length of the
# key, the key ciphered with pySim's dek_encrypt after padding, the length of the MAC for key '02') and framed by
# pySim's encode_key_data_basic. Every response is decoded again by pySim and its members compared with what was put
# in before it is written out. Writes tests/vectors/sd_cmd.inc.
#
# Run with the pyscard interpreter, from the root of the tree:
#   PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm HOME=... YGGDRASIM_RUNTIME_ROOT=... python tools/vectors/sd_cmd.py
import os
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from pySim.global_platform import (ADF_SD, CardData, ExtendedCardResourcesInfo, GpCardKeyset, KeyInformation,
                                   KeyInformationData, compute_kcv)
from pySim.global_platform.scp import SCP03, Scp03SessionKeys

# The kept file, or the one path given (tools/vectors/check.py writes to a scratch folder and compares).
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), '..', '..', 'tests', 'vectors', 'sd_cmd.inc')

# The keys of the test image (tests/support.h).
SCP03_DEK = bytes.fromhex('606162636465666768696A6B6C6D6E6F')
SD_DEK = bytes.fromhex('C0C1C2C3C4C5C6C7C8C9CACBCCCDCECFD0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF')

build_put_key_data = ADF_SD.AddlShellCommands.build_put_key_data
encode_key_data_basic = ADF_SD.AddlShellCommands.encode_key_data_basic


def scp_with_dek(dek):
    """pySim's SCP03 with a Key-DEK: the session keys only give the block length its key encryption reads."""
    keys = GpCardKeyset(0x30, bytes(len(dek)), bytes(len(dek)), dek)
    scp = SCP03(card_keys=keys)
    scp.sk = Scp03SessionKeys(keys, bytes(8), bytes(8))
    return scp


def key(seed, length):
    return bytes((seed * 17 + i * 3) & 0xFF for i in range(length))


def kcv(k):
    value = compute_kcv('aes', k)
    assert value is not None and len(value) == 3
    return value


def check_parse(data, kvn, keys):
    """The data field read back as GPCS Table 11-68 has it: the version, then type, block, check value per key."""
    assert data[0] == kvn
    at = 1
    seen = []
    while at < len(data):
        assert data[at] == 0x88
        n = data[at + 1]
        assert n < 0x80
        block = data[at + 2:at + 2 + n]
        at += 2 + n
        m = data[at]
        seen.append((block, data[at + 1:at + 1 + m]))
        at += 1 + m
    assert at == len(data) and len(seen) == len(keys)
    return seen


def gp_put_key(kvn, keys, dek):
    """A PUT KEY data field for an SCP03 key set, by pySim's encoder (Table 11-71, or 11-70 for a 24-octet key)."""
    scp = scp_with_dek(dek)
    data = build_put_key_data(kvn, [{'key_type': 'aes', 'clear_key': k, 'kcv': kcv(k)} for k in keys], scp)
    for (block, value), k in zip(check_parse(data, kvn, keys), keys):
        assert value == kcv(k)
        assert scp.decrypt_key(block) == k, 'pySim reads its own block back'
    return data


def gp_put_key_with_length(kvn, keys, dek):
    """The same with Table 11-70 for every key (UICC Configuration v2.0 clause 5.10 asks for it under an AES DEK)."""
    scp = scp_with_dek(dek)
    data = bytes([kvn])
    for k in keys:
        block = bytes([len(k)]) + scp.dek_encrypt(scp.pad_to_blocksize(k))
        data += encode_key_data_basic('aes', block, kcv(k))
    check_parse(data, kvn, keys)
    return data


def etsi_put_key(kvn, first_id, keys, dek, mac_len=8, padding=0x00):
    """
    A PUT KEY data field for an SCP80 key set, TS 102 226 v19 clause 8.2.1.5.1: the "key data value" is the length of
    the key, the key ciphered (CBC, chaining value zero) after padding "with any value" to whole blocks, and for the key
    with identifier '02' the length of the MAC.
    """
    scp = scp_with_dek(dek)
    data = bytes([kvn])
    for i, k in enumerate(keys):
        padded = k + bytes([padding]) * ((-len(k)) % 16)
        block = bytes([len(k)]) + scp.dek_encrypt(padded)
        if first_id + i == 2:
            block += bytes([mac_len])
        data += encode_key_data_basic('aes', block, kcv(k))
    for (block, value), k in zip(check_parse(data, kvn, keys), keys):
        assert block[0] == len(k) and value == kcv(k)
        assert scp.dek_decrypt(block[1:1 + ((len(k) + 15) // 16) * 16])[:len(k)] == k
    return data


def psk_kcv(k, algorithm=0x10):
    """
    A PSK TLS key's Key Check Value, GP Amendment B v1.2 clause 3.9 ('10' SHA-1's three most
    significant octets; '11' the AES KCV of the 16 most significant octets of SHA-256), by hashlib
    and Python's cryptography: the second implementation beside core/src/scp81.c's urdos_scp81_kcv.
"""
    import hashlib
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if algorithm == 0x10:
        return hashlib.sha1(k).digest()[:3]
    tmp = hashlib.sha256(k).digest()[:16]
    e = Cipher(algorithms.AES(tmp), modes.ECB()).encryptor()
    return (e.update(bytes([1]) * 16) + e.finalize())[:3]


def psk_put_key(kvn, psk, dek_key, dek):
    """
    PUT KEY of an SCP81 key set, GP Amendment B v1.2 Table 3-13: type '85', the length of the PSK key data,
    the length of the key, the key padded (fixed octets here: "random bytes") and ciphered with the Key-DEK
    (AES-CBC, chaining value zero, by Python's cryptography), the check value; then, when given, the DEK at
    the next identifier as an AES key in Table 11-70's form. The ciphering is held to pySim's dek_encrypt.
"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    padded = psk + bytes([0x5A]) * ((-len(psk)) % 16)
    e = Cipher(algorithms.AES(dek), modes.CBC(bytes(16))).encryptor()
    ciphered = e.update(padded) + e.finalize()
    assert ciphered == scp_with_dek(dek).dek_encrypt(padded)
    block = bytes([len(psk)]) + ciphered
    data = bytes([kvn, 0x85, len(block)]) + block + bytes([3]) + psk_kcv(psk)
    if dek_key is not None:
        scp = scp_with_dek(dek)
        b = bytes([len(dek_key)]) + scp.dek_encrypt(scp.pad_to_blocksize(dek_key))
        data += encode_key_data_basic('aes', b, kcv(dek_key))
    return data


def response(kvn, keys):
    return bytes([kvn]) + b''.join(kcv(k) for k in keys)


def des_kcv(k):
    """GPCS v2.4 clause B.8 for a DES key by Python's cryptography, held to
    pySim's (pycryptodome's DES3, which refuses a bundle that is single DES)."""
    value = tdea_ecb(k, bytes(8))[:3]
    if k[:8] != k[8:16]:
        assert compute_kcv('des', k) == value
    return value


def tdea_ecb(k, data):
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        from cryptography.hazmat.primitives.ciphers import Cipher, modes
        e = Cipher(TripleDES(k), modes.ECB()).encryptor()
        return e.update(data) + e.finalize()


def des_response(kvn, keys):
    return bytes([kvn]) + b''.join(des_kcv(k) for k in keys)


def etsi_des_put_key(kvn, keys, dek):
    """
    Triple DES keys ('80') of an SCP80 key set under an AES Key-DEK, the "key data value" of TS 102 226 v12.0.0 clause
    8.2.1.5.1: the key's length (16 or 24 for triple DES), the key padded to whole AES blocks and ciphered (CBC,
    chaining value zero), no MAC length (it goes with an AES KID alone); the DES check value of GPCS v2.4 clause B.8.
"""
    scp = scp_with_dek(dek)
    data = bytes([kvn])
    for k in keys:
        block = bytes([len(k)]) + scp.dek_encrypt(k + bytes((-len(k)) % 16))
        data += bytes([0x80, len(block)]) + block + bytes([3]) + des_kcv(k)
    return data


def annex_c_des_put_key(kvn, keys, des_dek):
    """
    TS 103 481 v16.6 Annex C.1's "PUT KEY command with new 3DES 2 keys" and "3 keys": '82 10' or '82 18', the key
    ciphered whole under a triple DES Key-DEK in ECB (TS 102 226 v12.0.0 clause 8.2.1.5: "If a DES key is used to
    cipher a key value, the ciphering mode shall be ECB"; GPCS v2.4 Table 11-71, a multiple of 8 has no length).
"""
    from Crypto.Cipher import DES3
    data = bytes([kvn])
    for k in keys:
        block = DES3.new(des_dek, DES3.MODE_ECB).encrypt(k)
        assert block == tdea_ecb(des_dek, k)
        data += bytes([0x82, len(block)]) + block + bytes([3]) + des_kcv(k)
    return data


def key_information(entries):
    """'E0' written by pySim's KeyInformationData encoder, one 'C0' per key, read back by KeyInformation."""
    body = b''
    for kid, kvn, ktype, length in entries:
        ie = KeyInformationData(decoded={'key_identifier': kid, 'key_version_number': kvn,
                                         'key_types': [{'type': ktype, 'length': length}]})
        body += ie.to_tlv()
    whole = bytes([0xE0, len(body)]) + body
    ki = KeyInformation()
    ki.from_tlv(whole)
    got = [(c.decoded['key_identifier'], c.decoded['key_version_number'], c.decoded['key_types'][0]['type'],
            c.decoded['key_types'][0]['length']) for c in ki.children]
    assert got == list(entries), got
    return whole


def tlv(tag, value):
    assert len(value) < 0x80
    return bytes.fromhex(tag) + bytes([len(value)]) + value


GP = bytes.fromhex('2A864886FC6B')


def recognition(issuer, runtime=True):
    """Card Recognition Data, UICC Configuration v2.0 Table 3-3 (the issuer domain) or 3-4 (a supplementary one).

    runtime False: the issuer domain of a build without the applet runtime, which writes
    neither '65' nor '66' (GPCS v2.4 Table H-1, page 275: both optional, register page UD-24).
"""
    inner = tlv('06', GP + b'\x01') + tlv('60', tlv('06', GP + b'\x02\x02\x03')) + tlv('63', tlv('06', GP + b'\x03'))
    # A84: SCP80 for a supplementary domain too (Table 3-4's further '64'); for the issuer '66' Card/Chip
    # Details, the OID '2B 06 01 04 01 2A 02 6E 01 03' of the platform's 3.0.x row (Table 3-3, A82).
    inner += tlv('64', tlv('06', GP + b'\x04\x03\x60')) + tlv('64', tlv('06', GP + b'\x04\x80\x00'))
    if issuer and runtime:
        inner += tlv('65', tlv('06', GP + b'\x05\x04\x02\x00\x00'))
        inner += tlv('66', tlv('06', bytes.fromhex('2B0601040' '12A026E0103')))
    whole = tlv('66', tlv('73', inner))
    cd = CardData()
    cd.from_tlv(whole)
    d = cd.to_dict()
    text = repr(d)
    # pySim reads the template whole: the recognition OID, the management type and version, the identification
    # scheme and one SCP per '64'.
    assert 'card_recognition_data' in text and 'card_management_type_and_version' in text, text
    assert text.count('secure_channel_protocol_of_isd') == 2, text
    return whole


def resources_example(free):
    whole = tlv('FF21', tlv('81', b'\x00') + tlv('82', free.to_bytes(4, 'big')) + tlv('83', bytes(4)))
    ecr = ExtendedCardResourcesInfo()
    ecr.from_tlv(whole)
    text = repr(ecr.to_dict())
    assert 'number_o_f_installed_app' in text.lower() or 'installed' in text.lower(), text
    return whole


def main():
    k16 = [key(1, 16), key(2, 16), key(3, 16)]
    k24 = [key(4, 24), key(5, 24), key(6, 24)]
    k32 = [key(7, 32), key(8, 32), key(9, 32)]
    r16 = [key(10, 16), key(11, 16), key(12, 16)]
    vectors = [
        # SCP03 key sets in an SCP03 session (Key-DEK TEST_SCP03_DEK), pySim's encoder.
        ('PK_GP16', gp_put_key(0x31, k16, SCP03_DEK), response(0x31, k16)),
        ('PK_GP24', gp_put_key(0x32, k24, SCP03_DEK), response(0x32, k24)),
        ('PK_GP32', gp_put_key(0x33, k32, SCP03_DEK), response(0x33, k32)),
        ('PK_GP16_LENGTH', gp_put_key_with_length(0x34, k16, SCP03_DEK), response(0x34, k16)),
        ('PK_GP_REPLACE', gp_put_key(0x30, r16, SCP03_DEK), response(0x30, r16)),
        ('PK_GP_MOVE', gp_put_key(0x35, r16, SCP03_DEK), response(0x35, r16)),
        ('PK_GP_ONE', gp_put_key(0x36, k16[:1], SCP03_DEK), response(0x36, k16[:1])),
        # The key with identifier '02' added to that set (P1 '00', P2 '02'): GPCS v2.4 clause 11.8.1 "Add a single new key".
        ('PK_GP_ADD2', gp_put_key(0x36, k16[1:2], SCP03_DEK), response(0x36, k16[1:2])),
        # SCP80 key sets in a secured packet of key version '02' (Key-DEK TEST_SD_DEK): TS 103 481 v16.6 6.5.5.4 to 6.
        ('PK_ETSI16', etsi_put_key(0x03, 1, k16, SD_DEK), response(0x03, k16)),
        ('PK_ETSI24', etsi_put_key(0x04, 1, k24, SD_DEK, padding=0xA5), response(0x04, k24)),
        ('PK_ETSI32', etsi_put_key(0x05, 1, k32, SD_DEK, mac_len=4), response(0x05, k32)),
        ('PK_ETSI_KIC', etsi_put_key(0x02, 1, r16[:1], SD_DEK), response(0x02, r16[:1])),
        # Key set '02' moved whole to '06' (its key '03' stays 32 octets): the DEK of '02', the changed keys' version.
        ('PK_ETSI_MOVE', etsi_put_key(0x06, 1, [r16[0], r16[1], k32[2]], SD_DEK), response(0x06, [r16[0], r16[1], k32[2]])),
        # A set of its DEK alone, then its KIc added under that DEK ("adding key(s) within the same key set").
        ('PK_ETSI_DEK_ONLY', etsi_put_key(0x08, 3, k16[2:3], SD_DEK), response(0x08, k16[2:3])),
        ('PK_ETSI_ADD_KIC', etsi_put_key(0x08, 1, k16[0:1], k16[2]), response(0x08, k16[0:1])),
        # SCP80 key sets in an SCP03 session: the TS 102 226 form, the session's Key-DEK (UICC Configuration v2.0 page 25).
        ('PK_ETSI_IN_SESSION', etsi_put_key(0x09, 1, k16, SCP03_DEK), response(0x09, k16)),
        ('PK_ETSI_KIC_IN_SESSION', etsi_put_key(0x02, 1, r16[:1], SCP03_DEK), response(0x02, r16[:1])),
        # An SCP03 key set made in a secured packet: the format is the target's (UICC Configuration v2.0 page 25).
        ('PK_GP_IN_PACKET', gp_put_key(0x37, k16, SD_DEK), response(0x37, k16)),
    ]
    # SCP81 key sets (GP Amendment B v1.2 clauses 3.3.2 and 3.9) in an SCP03 session: a PSK of 32 octets with
    # its DEK at the next identifier (P2 '81'), a PSK of 20 alone (its padding), the KCVs of both algorithms.
    psk32 = key(13, 32)
    psk20 = key(14, 20)
    # TS 103 481 v16.6 6.5.5.1 and 6.5.5.2, triple DES key sets of two and three keys: '0A'
    # and '0B' under the AES Key-DEK of version '02'; '0C' and '0D' as Annex C.1 codes them
    # ('82'), under the triple DES Key-DEK of '0A' (16 octets) and of '0B' (24 octets).
    d16 = [key(15, 16), key(16, 16), key(17, 16)]
    d24 = [key(18, 24), key(19, 24), key(20, 24)]
    e16 = [key(21, 16), key(22, 16), key(23, 16)]
    e24 = [key(24, 24), key(25, 24), key(26, 24)]
    vectors += [
        ('PK_DES16', etsi_des_put_key(0x0A, d16, SD_DEK), des_response(0x0A, d16)),
        ('PK_DES24', etsi_des_put_key(0x0B, d24, SD_DEK), des_response(0x0B, d24)),
        ('PK_DES82_16', annex_c_des_put_key(0x0C, e16, d16[2]), des_response(0x0C, e16)),
        ('PK_DES82_24', annex_c_des_put_key(0x0D, e24, d24[2]), des_response(0x0D, e24)),
        # The same sets of 24 in two commands each, for a secured packet of one SM: the Key-DEK '03' first, then keys '01'
        # and '02' added under that set's own triple DES Key-DEK (TS 102 226 v12.0.0 clause 8.2.1.5, ECB).
        ('PK_DES24A', etsi_des_put_key(0x0B, d24[2:], SD_DEK), des_response(0x0B, d24[2:])),
        ('PK_DES24B', annex_c_des_put_key(0x0B, d24[:2], d24[2]), des_response(0x0B, d24[:2])),
        ('PK_DES82_24A', annex_c_des_put_key(0x0D, e24[2:], d24[2]), des_response(0x0D, e24[2:])),
        ('PK_DES82_24B', annex_c_des_put_key(0x0D, e24[:2], e24[2]), des_response(0x0D, e24[:2])),
        # A KIc whose two halves are one key, single DES (SP 800-67 Rev. 2 clause 3.1), with its true check value.
        ('PK_DES_SINGLE', etsi_des_put_key(0x0E, [d16[0][:8] * 2], SD_DEK), des_response(0x0E, [d16[0][:8] * 2])),
    ]
    vectors += [
        ('PK_PSK', psk_put_key(0x40, psk32, k16[2], SCP03_DEK), bytes([0x40]) + psk_kcv(psk32) + kcv(k16[2])),
        ('PK_PSK_ONE', psk_put_key(0x41, psk20, None, SCP03_DEK), bytes([0x41]) + psk_kcv(psk20)),
    ]
    keys = {'K16_%d' % i: k for i, k in enumerate(k16, 1)}
    keys['PSK32'] = psk32
    keys['PSK20'] = psk20
    keys['PSK32_KCV10'] = psk_kcv(psk32, 0x10)
    keys['PSK32_KCV11'] = psk_kcv(psk32, 0x11)
    keys.update({'K24_%d' % i: k for i, k in enumerate(k24, 1)})
    keys.update({'K32_%d' % i: k for i, k in enumerate(k32, 1)})
    keys.update({'R16_%d' % i: k for i, k in enumerate(r16, 1)})
    keys.update({'D16_%d' % i: k for i, k in enumerate(d16, 1)})
    keys.update({'D24_%d' % i: k for i, k in enumerate(d24, 1)})
    keys.update({'E16_%d' % i: k for i, k in enumerate(e16, 1)})
    keys.update({'E24_%d' % i: k for i, k in enumerate(e24, 1)})
    get_data = [
        # The MNO-SD of the image with TEST_IMAGE_SD_CMD: AES '01', '02' of 16 and '03' of 32 of
        # version 2, SCP03 '30' of three AES keys of 16 (no DES set '01': the card takes no DES key).
        ('GD_E0_MNO_SD', key_information([(1, 2, 'aes', 16), (2, 2, 'aes', 16),
                                          (3, 2, 'aes', 32), (1, 0x30, 'aes', 16), (2, 0x30, 'aes', 16),
                                          (3, 0x30, 'aes', 16)])),
        ('GD_E0_SSD1', key_information([(1, 0x30, 'aes', 16), (2, 0x30, 'aes', 16), (3, 0x30, 'aes', 16)])),
        ('GD_E0_AFTER_GP16', key_information([(1, 2, 'aes', 16), (2, 2, 'aes', 16),
                                              (3, 2, 'aes', 32), (1, 0x30, 'aes', 16), (2, 0x30, 'aes', 16),
                                              (3, 0x30, 'aes', 16), (1, 0x31, 'aes', 16), (2, 0x31, 'aes', 16),
                                              (3, 0x31, 'aes', 16)])),
        ('GD_66_ISSUER', recognition(True)),
        ('GD_66_SUPPLEMENTARY', recognition(False)),
        ('GD_66_ISSUER_NO_RUNTIME', recognition(True, runtime=False)),
        ('GD_FF21_EXAMPLE', resources_example(10850)),
    ]
    with open(OUT, 'w', encoding='utf-8') as f:
        f.write(C_HEADER + '/* Written by tools/vectors/sd_cmd.py from pySim\'s GlobalPlatform code: do not edit. */\n')
        for name, data, resp in vectors:
            f.write('#define %s_DATA "%s"\n' % (name, data.hex().upper()))
            f.write('#define %s_RESPONSE "%s"\n' % (name, resp.hex().upper()))
        for name, k in keys.items():
            f.write('#define SD_%s "%s"\n' % (name, k.hex().upper()))
        for name, whole in get_data:
            f.write('#define %s "%s"\n' % (name, whole.hex().upper()))
    print('wrote', os.path.normpath(OUT), len(vectors), 'PUT KEY vectors,', len(get_data), 'GET DATA vectors')
    return 0


if __name__ == '__main__':
    sys.exit(main())
