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

"""UrdOS: the reference vectors of the Bound Profile Package's protection (tests/test_bsp.c, tests/vectors/bsp.inc).

The outside reference is pySim's server side (pySim/esim/bsp.py: bsp_key_derivation, BspInstance; pySim/esim/es8p.py:
gen_replace_session_keys and the order in which BoundProfilePackage.encode protects a package). Every protected segment
of a positive case is made by pySim. Beside it stands a second computation written from the pages (the "text model"
below) on the primitives of the cryptography package:

  SGP.22 v2.7 clause 2.5.3 (segments of 1020 octets, the counter and the chaining value at a key replacement),
  clause 2.5.4 (tags '87', '88', '86'; the counter counts each of them), clause 5.5.4 (ReplaceSessionKeys) and Annex G
  (the key derivation); SGP.02 v4.2 clause 4.1.3.3 (SCP03t, Figure 46); GlobalPlatform Amendment D v1.1.2 clauses 6.2.4
  and 6.2.6 (C-MAC, the encryption counter, no encryption without a data field); GlobalPlatform Card Specification v2.4
  clause B.2.3 (the padding); BSI TR-03111 v2.1 clause 4.3.3 (the X9.63 key derivation function).

The two are compared on every vector, and the script stops where they differ, except for the differences it knows and
prints (pySim against the text). The text model also says which result the card has to give for each negative vector,
and pySim's own unprotect functions are run on every vector as the oracle of what the server side's code accepts.

Usage: bsp.py <tests/vectors/bsp.inc> [--pysim <directory that holds pySim/>] [--oracle <file>]
       bsp.py --check <tests/vectors/bsp.inc>      (the file in the tree is what the script writes)

Run it with PYTHONDONTWRITEBYTECODE=1 and PYSIM_ASN1_CACHE_DIR= (empty), so that nothing is written beside pySim.
All keys and secrets below are test values made up here.
"""
import hashlib
import os
import pwd
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives import cmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAC_LEN = 8
BLOCK = 16
SEGMENT_MAX = 1020  # SGP.22 v2.7 clause 2.5.3: with the tag, the length field and the MAC
PLAIN_MAX = 1007    # the NOTE of the same clause
EID = bytes.fromhex('89049032123451234512345678901235')
EID_OTHER = bytes.fromhex('89049032123451234512345678901243')
HOST_16 = bytes.fromhex('0102030405060708090A0B0C0D0E0F10')
HOST_1 = bytes.fromhex('A5')
HOST_8 = bytes.fromhex('1122334455667788')
PPK_ENC = bytes.fromhex('505152535455565758595A5B5C5D5E5F')
PPK_MAC = bytes.fromhex('606162636465666768696A6B6C6D6E6F')
PPK_CHAIN = bytes.fromhex('707172737475767778797A7B7C7D7E7F')


def stream(label: str, length: int) -> bytes:
    """Octets that depend on nothing but the label: the plaintexts of the vectors."""
    out = b''
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(label.encode() + counter.to_bytes(4, 'big')).digest()
        counter += 1
    return out[:length]


# ---- the text model -------------------------------------------------------------------------------------------------

def kdf_text(shs: bytes, key_type: int, key_len: int, host_id: bytes, eid: bytes):
    """Annex G with TR-03111 clause 4.3.3: KeyData = H(Z || counter || SharedInfo) for counter 1, 2, ..."""
    shared_info = bytes([key_type, key_len, len(host_id)]) + host_id + bytes([len(eid)]) + eid
    key_data = b''
    counter = 1
    while len(key_data) < 3 * key_len:
        key_data += hashlib.sha256(shs + counter.to_bytes(4, 'big') + shared_info).digest()
        counter += 1
    return key_data[:key_len], key_data[key_len:2 * key_len], key_data[2 * key_len:3 * key_len]


def aes_cmac(key: bytes, message: bytes) -> bytes:
    c = cmac.CMAC(algorithms.AES(key))
    c.update(message)
    return c.finalize()


def aes_cbc(key: bytes, iv: bytes, data: bytes, decrypt: bool) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    worker = cipher.decryptor() if decrypt else cipher.encryptor()
    return worker.update(data) + worker.finalize()


def der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    return bytes([0x82, length >> 8, length & 0xFF])


def der_head(data: bytes):
    """One value's identifier and length octets under DER: (first octet, tag number, header length, content length),
    or None for what is cut or not in the shortest form: the rules of the tree's walker, urdos_der_in_next (core/src/der_out.c)."""
    if len(data) < 2:
        return None
    first = data[0]
    p = 1
    number = first & 0x1F
    if number == 0x1F:
        number = 0
        groups = 0
        while True:
            if p >= len(data) or groups == 3:
                return None
            octet = data[p]
            p += 1
            if groups == 0 and octet == 0x80:
                return None
            number = (number << 7) | (octet & 0x7F)
            groups += 1
            if not octet & 0x80:
                break
        if number < 31:
            return None
    if p >= len(data):
        return None
    length = data[p]
    p += 1
    if length >= 0x80:
        octets = length & 0x7F
        if octets == 0 or octets > 4 or octets > len(data) - p or data[p] == 0:
            return None
        length = int.from_bytes(data[p:p + octets], 'big')
        p += octets
        if length < 0x80:
            return None
    if length > len(data) - p:
        return None
    return first, number, p, length


class TextBsp:
    """The protection as the pages give it: both directions, and the result the card owes for a segment."""

    def __init__(self, enc: bytes, mac: bytes, chain: bytes):
        self.enc = enc
        self.mac = mac
        self.chain = chain
        self.counter = 1
        self.open = True

    def copy(self):
        twin = TextBsp(self.enc, self.mac, self.chain)
        twin.counter = self.counter
        twin.open = self.open
        return twin

    def icv(self, counter: int) -> bytes:
        # Amendment D clause 6.2.6: the counter left padded with zeroes to a block, encrypted with S-ENC.
        return aes_cbc(self.enc, bytes(BLOCK), counter.to_bytes(BLOCK, 'big'), False)

    def seal(self, tag: int, field: bytes, length_octets=None) -> bytes:
        """A data field as it is under a C-MAC (clause 6.2.4, SGP.02 Figure 46); the chain and the counter move on."""
        head = bytes([tag]) + (der_length(len(field) + MAC_LEN) if length_octets is None else length_octets)
        full = aes_cmac(self.mac, self.chain + head + field)
        self.chain = full
        self.counter += 1
        return head + field + full[:MAC_LEN]

    def cipher(self, plain: bytes, counter=None, padded=None) -> bytes:
        if padded is None:
            padded = plain + b'\x80'
            padded += bytes(-len(padded) % BLOCK)
        return aes_cbc(self.enc, self.icv(self.counter if counter is None else counter), padded, False)

    def protect(self, tag: int, plain: bytes) -> bytes:
        if tag == 0x88 or len(plain) == 0:
            # '88' is MACed only (SGP.22 clause 2.5.4.3); no encryption without a data field (Amendment D clause 6.2.6).
            return self.seal(tag, plain)
        return self.seal(tag, self.cipher(plain))

    def replace(self, chain: bytes, enc: bytes, mac: bytes) -> str:
        if not self.open:
            return 'NOT_OPEN'
        if len(enc) != BLOCK or len(mac) != BLOCK:
            self.open = False
            return 'KEY_LENGTH'
        if len(chain) != BLOCK:
            self.open = False
            return 'CHAINING_LENGTH'
        # SGP.22 clause 2.5.3: the new chaining value, and the counter back at '00...01'.
        self.enc, self.mac, self.chain, self.counter = enc, mac, chain, 1
        return 'OK'

    def unprotect(self, segment: bytes):
        """(result, tag, plaintext): the checks in the order the card makes them."""
        result, tag, plain = self._unprotect(segment)
        if result != 'OK':
            self.open = False
        return result, tag, plain

    def _unprotect(self, segment: bytes):
        if not self.open:
            return 'NOT_OPEN', None, None
        if len(segment) > SEGMENT_MAX:
            return 'LENGTH', None, None
        head = der_head(segment)
        if head is None or head[2] + head[3] != len(segment):
            return 'ENCODING', None, None
        first, _number, at, length = head
        if first not in (0x86, 0x87, 0x88):
            return 'TAG', None, None
        if length < MAC_LEN:
            return 'NO_MAC', None, None
        field = segment[at:len(segment) - MAC_LEN]
        if first != 0x88 and len(field) % BLOCK != 0:
            return 'BLOCKS', None, None
        full = aes_cmac(self.mac, self.chain + segment[:len(segment) - MAC_LEN])
        if full[:MAC_LEN] != segment[len(segment) - MAC_LEN:]:
            return 'MAC', None, None
        self.chain = full
        counter = self.counter
        self.counter += 1
        if first == 0x88 or len(field) == 0:
            return 'OK', first, field
        padded = aes_cbc(self.enc, self.icv(counter), field, True)
        # Clause B.2.3: '80', then no more zero octets than fill the block.
        last = padded[-BLOCK:].rstrip(b'\x00')
        if not last or last[-1] != 0x80:
            return 'PADDING', None, None
        return 'OK', first, padded[:len(padded) - BLOCK] + last[:-1]


# ---- the vectors ----------------------------------------------------------------------------------------------------

class Session:
    def __init__(self, name, shs, host_id, eid):
        self.name, self.shs, self.host_id, self.eid = name, shs, host_id, eid
        self.chain, self.enc, self.mac = kdf_text(shs, 0x88, 16, host_id, eid)

    def text(self) -> TextBsp:
        return TextBsp(self.enc, self.mac, self.chain)


class Step:
    def __init__(self, kind, expect, tag, data_in, data_out, note):
        self.kind, self.expect, self.tag, self.data_in, self.data_out, self.note = kind, expect, tag, data_in, data_out, note

    def key(self):
        return (self.kind, self.expect, self.tag, self.data_in, self.data_out)


class Case:
    def __init__(self, name, session):
        self.name, self.session, self.steps = name, session, []
        self.counter = 1  # where the test sets the encryption counter after the derivation


class Builder:
    """A chain being made: pySim's instance and the text model side by side."""

    def __init__(self, pysim_bsp, book, name, session):
        self.pysim_bsp = pysim_bsp
        self.book = book
        self.case = Case(name, session)
        self.session = book.sessions[session]
        self.server = pysim_bsp.BspInstance.from_kdf(self.session.shs, 0x88, 16, self.session.host_id, self.session.eid)
        self.text = self.session.text()
        book.cases.append(self.case)

    def fork(self, name):
        """A new case that begins with the steps made so far."""
        twin = Builder.__new__(Builder)
        twin.pysim_bsp, twin.book, twin.session = self.pysim_bsp, self.book, self.session
        twin.case = Case(name, self.case.session)
        twin.case.steps = list(self.case.steps)
        twin.case.counter = self.case.counter
        twin.server = self.pysim_bsp.BspInstance(self.server.c_algo.s_enc, self.server.m_algo.s_mac, self.server.m_algo.mac_chain)
        twin.server.c_algo.block_nr = self.server.c_algo.block_nr
        twin.text = self.text.copy()
        self.book.cases.append(twin.case)
        return twin

    def start_at(self, counter):
        """A chain that is far on: both sides put at this counter before its first segment."""
        self.case.counter = self.text.counter = self.server.c_algo.block_nr = counter

    def good(self, tag, plain, text_form_empty=False):
        """A segment protected by pySim, held against the text model."""
        if tag == 0x88 or text_form_empty:
            made = self.server.mac_only_one(tag, plain)
        else:
            made = self.server.encrypt_and_mac_one(tag, plain)
        by_text = self.text.copy().protect(tag, plain)
        if made != by_text:
            if tag != 0x88 and len(plain) == 0 and not text_form_empty:
                self.book.differences.add('empty-data-encrypted')
            else:
                raise SystemExit('%s: pySim and the text model protect differently (tag %02X, %d octets)' % (self.case.name, tag, len(plain)))
        result, got_tag, got = self.text.unprotect(made)
        if (result, got_tag, got) != ('OK', tag, plain):
            raise SystemExit('%s: the text model does not unprotect what pySim made (%s)' % (self.case.name, result))
        if len(made) > SEGMENT_MAX:
            raise SystemExit('%s: a positive segment of %d octets' % (self.case.name, len(made)))
        self.case.steps.append(Step('SEGMENT', 'OK', tag, made, plain, ''))
        return made

    def replace(self, chain, enc, mac, request):
        """The keys of a ReplaceSessionKeysRequest take over (pySim: es8p.BoundProfilePackage.decode makes a new instance)."""
        expect = self.text.replace(chain, enc, mac)
        if expect == 'OK':
            self.server = self.pysim_bsp.BspInstance(enc, mac, chain)
        self.case.steps.append(Step('REPLACE', expect, 0, request, b'', ''))
        return expect

    def bad(self, segment, expect, note):
        """A segment the card has to refuse, with the result the text model gives; it ends the case."""
        result, _tag, _plain = self.text.unprotect(segment)
        if result != expect:
            raise SystemExit('%s: the text model says %s, the case expects %s' % (self.case.name, result, expect))
        self.case.steps.append(Step('SEGMENT', expect, 0, segment, b'', note))


class Book:
    def __init__(self):
        self.sessions = []
        self.cases = []
        self.differences = set()
        self.positive = 0  # set when the include file is written: the distinct steps
        self.negative = 0


def agreement(curve, private_mine: int, private_theirs: int):
    mine = ec.derive_private_key(private_mine, curve)
    theirs = ec.derive_private_key(private_theirs, curve)
    shared = mine.exchange(ec.ECDH(), theirs.public_key())
    if shared != theirs.exchange(ec.ECDH(), mine.public_key()):
        raise SystemExit('the key agreement is not symmetric')
    return {
        'private': private_mine.to_bytes(32, 'big'),
        'their_public': theirs.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint),
        'my_public': mine.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint),
        'shared': shared,
    }


def build(pysim_bsp, pysim_es8p, pysim_rsp):
    book = Book()
    p256 = agreement(ec.SECP256R1(), int.from_bytes(stream('otSK.EUICC.ECKA secp256r1', 32), 'big') >> 1,
                     int.from_bytes(stream('otSK.DP.ECKA secp256r1', 32), 'big') >> 1)
    brainpool = agreement(ec.BrainpoolP256R1(), int.from_bytes(stream('otSK.EUICC.ECKA brainpoolP256r1', 32), 'big') >> 2,
                          int.from_bytes(stream('otSK.DP.ECKA brainpoolP256r1', 32), 'big') >> 2)
    book.agreements = [('secp256r1', 1, p256), ('brainpoolP256r1', 0, brainpool)]
    book.sessions = [
        Session('secp256r1 agreement, hostId of 16', p256['shared'], HOST_16, EID),
        Session('a made-up secret, hostId of 1', stream('shared secret one', 32), HOST_1, EID),
        Session('brainpoolP256r1 agreement, hostId of 8', brainpool['shared'], HOST_8, EID),
        Session('another secret, the rest as session 0', stream('shared secret two', 32), HOST_16, EID),
        Session('session 0 with another EID', p256['shared'], HOST_16, EID_OTHER),
        Session('session 0 with one bit of the hostId changed', p256['shared'], HOST_16[:15] + bytes([HOST_16[15] ^ 0x01]), EID),
    ]
    for s in book.sessions:
        enc, mac, chain = pysim_bsp.bsp_key_derivation(s.shs, 0x88, 16, s.host_id, s.eid)
        if (chain, enc, mac) != (s.chain, s.enc, s.mac):
            raise SystemExit('%s: pySim and the text model derive different keys' % s.name)

    def chain(name, session=0):
        return Builder(pysim_bsp, book, name, session)

    # ---- positive: every tag at every length, one chain under the session keys
    b = chain('every tag at lengths 0, 1, 15, 16, 17 and the largest')
    for tag in (0x87, 0x88, 0x86):
        for n in (0, 1, 15, 16, 17, 1008 if tag == 0x88 else PLAIN_MAX):
            b.good(tag, stream('lengths %02X %d' % (tag, n), n))
    # The text's form of an empty data field (Amendment D clause 6.2.6): no encryption, the MAC alone.
    b.good(0x87, b'', text_form_empty=True)
    b.good(0x86, b'', text_form_empty=True)

    # ---- positive: a package as es8p.BoundProfilePackage.encode protects it, with the random keys
    request = pysim_es8p.gen_replace_session_keys(PPK_ENC, PPK_MAC, PPK_CHAIN)
    decoded = pysim_rsp.asn1.decode('ReplaceSessionKeysRequest', request)
    if dict(decoded) != {'initialMacChainingValue': PPK_CHAIN, 'ppkEnc': PPK_ENC, 'ppkCmac': PPK_MAC}:
        raise SystemExit('the ReplaceSessionKeysRequest lost or changed a member')
    configure = pysim_rsp.asn1.encode('ConfigureISDPRequest', {})
    metadata = pysim_es8p.ProfileMetadata(bytes.fromhex('98880021436587092143'), 'UrdOS test', 'BSP vectors').gen_store_metadata_request()
    b = chain('a package with ReplaceSessionKeys and 20 segments under the new keys')
    b.good(0x87, configure)
    b.good(0x88, metadata[:20])
    b.good(0x88, metadata[20:])
    b.good(0x87, request)
    at_request = b.fork('prefix: the request read')
    book.cases.remove(at_request.case)
    before_replace = at_request.fork('a segment under the random keys before they were given')
    if b.replace(PPK_CHAIN, PPK_ENC, PPK_MAC, request) != 'OK':
        raise SystemExit('the replacement is refused')
    replaced = b.fork('prefix: replaced')
    book.cases.remove(replaced.case)
    # The first four as an SM-DP+ cuts a package, at the largest size; the rest shorter, to keep the include file small.
    at = 0
    for n in [PLAIN_MAX] * 4 + [200] * 15 + [77]:
        b.good(0x86, stream('a profile package', 4 * PLAIN_MAX + 15 * 200 + 77)[at:at + n])
        at += n

    # ---- positive: no replacement, 20 segments under the session keys with the counter running on
    b = chain('a package without ReplaceSessionKeys, 20 segments of mixed lengths', 1)
    b.good(0x87, configure)
    b.good(0x88, metadata)
    for i, n in enumerate((PLAIN_MAX, 1, 0, 16, 15, 17, 31, 32, 33, 255, 256, 500, 1006, PLAIN_MAX, 2, 3, 47, 48, 49, 100)):
        b.good(0x86, stream('mixed %d' % i, n))

    b = chain('the three tags under the keys of the brainpoolP256r1 agreement', 2)
    b.good(0x87, configure)
    b.good(0x88, metadata)
    b.good(0x86, stream('brainpool', 200))

    # ---- positive: every octet of the counter is in the ICV (Amendment D clause 6.2.6: left padded to a block)
    b = chain("the counter at '01 02 03 04'")
    b.start_at(0x01020304)
    b.good(0x86, stream('late', 20))
    b.good(0x88, stream('late', 9))
    b.good(0x87, stream('late', 40))
    b = chain("the counter from '00 00 FF FF' over '00 01 00 00'", 1)
    b.start_at(0x0000FFFF)
    b.good(0x86, stream('carry', 5))
    b.good(0x86, stream('carry', 6))
    b.good(0x86, stream('carry', 7))

    # ---- negative: every single bit of a short segment
    def flips(base: Builder, tag, label):
        plain = stream('flip ' + label, 1)
        probe = base.fork('probe')
        book.cases.remove(probe.case)
        good = probe.good(tag, plain)
        head = der_head(good)
        for bit in range(len(good) * 8):
            octet, mask = bit // 8, 0x80 >> (bit % 8)
            flipped = good[:octet] + bytes([good[octet] ^ mask]) + good[octet + 1:]
            where = 'tag' if octet == 0 else 'length' if octet < head[2] else 'MAC' if octet >= len(good) - MAC_LEN else 'data'
            if where == 'tag':
                expect = 'MAC' if flipped[0] in (0x86, 0x87, 0x88) else 'TAG'
            elif where == 'length':
                expect = 'ENCODING'
            else:
                expect = 'MAC'
            case = base.fork('%s: bit %d flipped (%s, octet %d)' % (label, bit, where, octet))
            case.bad(flipped, expect, where)

    first = chain('prefix: nothing')
    book.cases.remove(first.case)
    flips(first, 0x87, "a first '87' of one octet")
    one = chain('prefix: one segment')
    book.cases.remove(one.case)
    one.good(0x87, configure)
    flips(one, 0x88, "a '88' of one octet after a '87'")
    flips(replaced, 0x86, "a '86' of one octet under the random keys")

    # ---- negative: the chain
    b = chain('a segment replayed')
    again = b.good(0x87, stream('replayed', 40))
    b.bad(again, 'MAC', 'replay')
    b = chain("a '88' replayed")
    b.good(0x87, configure)
    again = b.good(0x88, metadata)
    b.bad(again, 'MAC', 'replay')
    ahead = chain('prefix: two')
    book.cases.remove(ahead.case)
    ahead.good(0x86, stream('swap first', 30))
    second = ahead.good(0x86, stream('swap second', 30))
    b = chain('two segments swapped')
    b.bad(second, 'MAC', 'swap')
    b = chain('the third segment before the second')
    b.good(0x87, configure)
    probe = b.fork('probe')
    book.cases.remove(probe.case)
    probe.good(0x88, metadata[:20])
    third = probe.good(0x88, metadata[20:])
    b.bad(third, 'MAC', 'order')

    # ---- negative: the wrong key set
    other = chain('prefix: other', 3)
    book.cases.remove(other.case)
    foreign = other.good(0x87, configure)
    b = chain('a segment of another session')
    b.bad(foreign, 'MAC', 'keys')
    other_eid = chain('prefix: other EID', 4)
    book.cases.remove(other_eid.case)
    foreign = other_eid.good(0x87, configure)
    b = chain('a segment bound to another EID')
    b.bad(foreign, 'MAC', 'keys')
    random_keys = TextBsp(PPK_ENC, PPK_MAC, PPK_CHAIN)
    before_replace.bad(random_keys.protect(0x86, stream('early', 20)), 'MAC', 'keys')
    b = replaced.fork('a segment under the session keys after their replacement')
    old = one.fork('probe')
    book.cases.remove(old.case)
    old.good(0x88, metadata[:20])
    old.good(0x88, metadata[20:])
    old.good(0x87, request)
    session_keys_go_on = old.good(0x86, stream('late', 20))
    b.bad(session_keys_go_on, 'MAC', 'keys')
    # Only the MAC key and the chaining value right: the encryption key is the session's.
    b = replaced.fork('the random MAC key with the session encryption key')
    mixed = TextBsp(book.sessions[0].enc, PPK_MAC, PPK_CHAIN)
    b.bad(mixed.protect(0x86, stream('mixed keys', 20)), 'PADDING', 'keys')

    # ---- negative: the counter
    b = chain('a first segment ciphered with the counter at 2')
    t = b.text.copy()
    b.bad(t.seal(0x87, t.cipher(stream('counter two', 5), counter=2)), 'PADDING', 'counter')
    b = replaced.fork('the counter not reset by the key replacement')
    t = b.text.copy()
    b.bad(t.seal(0x86, t.cipher(stream('counter runs on', 5), counter=5)), 'PADDING', 'counter')
    b = chain("the counter not counted for a '88'")
    b.good(0x87, configure)
    b.good(0x88, metadata)
    t = b.text.copy()
    b.bad(t.seal(0x86, t.cipher(stream('counter skipped', 5), counter=2)), 'PADDING', 'counter')
    b = chain('the counter not counted for an empty data field')
    b.good(0x87, b'', text_form_empty=True)
    t = b.text.copy()
    b.bad(t.seal(0x86, t.cipher(stream('counter skipped', 5), counter=1)), 'PADDING', 'counter')

    # ---- negative: a padding that is wrong under a MAC that is right
    paddings = [
        ('no 80 at all', bytes([0xAA]) * 16),
        ('a block of zeroes', bytes(16)),
        ('81 for 80', stream('p', 15) + b'\x81'),
        ('80 then a stray octet', stream('p', 13) + b'\x80\x01\x00'),
        ('80 in the block before a block of zeroes', stream('p', 15) + b'\x80' + bytes(16)),
        ('80 at the start of the block before a block of zeroes', b'\x80' + bytes(31)),
        ('two blocks of zeroes', bytes(32)),
        ('FF at the end', stream('p', 31) + b'\xFF'),
    ]
    for tag, base in ((0x87, chain('prefix: nothing')), (0x86, replaced)):
        if base is not replaced:
            book.cases.remove(base.case)
        for label, padded in paddings:
            b = base.fork("a '%02X' with a wrong padding: %s" % (tag, label))
            t = b.text.copy()
            b.bad(t.seal(tag, t.cipher(b'', padded=padded)), 'PADDING', 'padding')

    # ---- negative: the structure, each under a MAC that is right for the octets as they are
    def structure(name, make, expect, base=None):
        b = (base or first).fork(name)
        b.bad(make(b.text.copy()), expect, 'structure')

    largest = pysim_bsp.BspInstance.from_kdf(book.sessions[0].shs, 0x88, 16, HOST_16, EID).encrypt_and_mac(0x86, stream('cut by pySim', 1008))
    if len(largest) != 1 or len(largest[0]) != 1036:
        book.differences.add('segment-size-as-the-text')
    else:
        book.differences.add('segment-size-1036')
        structure('a segment of 1036 octets, as pySim cuts 1008 octets of plaintext', lambda t: largest[0], 'LENGTH')
    structure("a '88' of 1021 octets", lambda t: t.seal(0x88, stream('long', 1009)), 'LENGTH')
    structure("a '86' of 1036 octets by the text model", lambda t: t.seal(0x86, t.cipher(stream('long', 1008))), 'LENGTH')
    structure('nothing', lambda t: b'', 'ENCODING')
    structure('one octet', lambda t: b'\x87', 'ENCODING')
    structure('a header cut in its length', lambda t: b'\x86\x82\x03', 'ENCODING')
    structure('a length that claims more than is there', lambda t: t.seal(0x87, t.cipher(stream('x', 5)))[:-1], 'ENCODING')
    structure('an octet behind the segment', lambda t: t.seal(0x87, t.cipher(stream('x', 5))) + b'\x00', 'ENCODING')
    structure('a length in two octets where one does', lambda t: t.seal(0x87, t.cipher(stream('x', 5)), length_octets=b'\x81\x18'), 'ENCODING')
    structure('a length in three octets where two do', lambda t: t.seal(0x88, stream('x', 192), length_octets=b'\x82\x00\xC8'), 'ENCODING')
    structure('an indefinite length', lambda t: t.seal(0x86, t.cipher(stream('x', 5)), length_octets=b'\x80'), 'ENCODING')
    structure("the tag '87' in the long form", lambda t: b'\x9F\x07' + t.seal(0x87, t.cipher(stream('x', 5)))[1:], 'ENCODING')
    structure("tag '85'", lambda t: t.seal(0x85, t.cipher(stream('x', 5))), 'TAG')
    structure("tag '89'", lambda t: t.seal(0x89, stream('x', 5)), 'TAG')
    structure("tag 'A7'", lambda t: t.seal(0xA7, t.cipher(stream('x', 5))), 'TAG')
    structure("tag '06'", lambda t: t.seal(0x06, t.cipher(stream('x', 5))), 'TAG')
    structure("tag 'C8'", lambda t: t.seal(0xC8, stream('x', 5)), 'TAG')
    structure("tag '9F 86 07', number 775", lambda t: b'\x9F\x86\x07' + t.seal(0x87, t.cipher(stream('x', 5)))[1:], 'TAG')
    structure("a '87' with no octets", lambda t: b'\x87\x00', 'NO_MAC')
    structure("a '88' of seven octets", lambda t: b'\x88\x07' + stream('x', 7), 'NO_MAC')
    structure("a '86' of four octets", lambda t: b'\x86\x04' + stream('x', 4), 'NO_MAC')
    structure("a '87' of 15 ciphered octets", lambda t: t.seal(0x87, stream('x', 15)), 'BLOCKS')
    structure("a '86' of 17 ciphered octets", lambda t: t.seal(0x86, stream('x', 17)), 'BLOCKS')
    structure("a '86' of one ciphered octet", lambda t: t.seal(0x86, stream('x', 1)), 'BLOCKS', replaced)

    # ---- negative: ReplaceSessionKeys with keys of another length (SGP.22 v2.7 clause 5.5.4)
    def replacement(name, chain_value, enc, mac, expect):
        b = at_request.fork(name)
        made = pysim_rsp.asn1.encode('ReplaceSessionKeysRequest', {'initialMacChainingValue': chain_value, 'ppkEnc': enc, 'ppkCmac': mac})
        back = pysim_rsp.asn1.decode('ReplaceSessionKeysRequest', made)
        if dict(back) != {'initialMacChainingValue': chain_value, 'ppkEnc': enc, 'ppkCmac': mac}:
            raise SystemExit('a ReplaceSessionKeysRequest lost or changed a member')
        if b.replace(chain_value, enc, mac, made) != expect:
            raise SystemExit('%s: the text model does not say %s' % (name, expect))

    replacement('PPK-ENC of 15 octets', PPK_CHAIN, PPK_ENC[:15], PPK_MAC, 'KEY_LENGTH')
    replacement('PPK-ENC of 17 octets', PPK_CHAIN, PPK_ENC + b'\x00', PPK_MAC, 'KEY_LENGTH')
    replacement('PPK-ENC of 32 octets', PPK_CHAIN, PPK_ENC + PPK_ENC, PPK_MAC, 'KEY_LENGTH')
    replacement('PPK-ENC of no octets', PPK_CHAIN, b'', PPK_MAC, 'KEY_LENGTH')
    replacement('PPK-MAC of 15 octets', PPK_CHAIN, PPK_ENC, PPK_MAC[:15], 'KEY_LENGTH')
    replacement('PPK-MAC of 24 octets', PPK_CHAIN, PPK_ENC, PPK_MAC + PPK_MAC[:8], 'KEY_LENGTH')
    replacement('both keys of 32 octets', PPK_CHAIN, PPK_ENC + PPK_ENC, PPK_MAC + PPK_MAC, 'KEY_LENGTH')
    replacement('a chaining value of 15 octets', PPK_CHAIN[:15], PPK_ENC, PPK_MAC, 'CHAINING_LENGTH')
    replacement('a chaining value of 17 octets', PPK_CHAIN + b'\x00', PPK_ENC, PPK_MAC, 'CHAINING_LENGTH')
    replacement('a chaining value of no octets', b'', PPK_ENC, PPK_MAC, 'CHAINING_LENGTH')
    return book


# ---- pySim's unprotect functions as the oracle ------------------------------------------------------------------------

def oracle(pysim_bsp, book):
    """What pySim's own demac functions say to every step; the lines for the report, and the steps where it parts from
    the text model."""
    lines = []
    parted = {}
    for case in book.cases:
        s = book.sessions[case.session]
        server = pysim_bsp.BspInstance.from_kdf(s.shs, 0x88, 16, s.host_id, s.eid)
        server.c_algo.block_nr = case.counter
        for number, step in enumerate(case.steps):
            if step.kind == 'REPLACE':
                if step.expect == 'OK':
                    server = pysim_bsp.BspInstance(PPK_ENC, PPK_MAC, PPK_CHAIN)
                continue
            mac_only = len(step.data_in) > 0 and step.data_in[0] == 0x88
            try:
                got = server.demac_only_one(step.data_in) if mac_only else server.demac_and_decrypt_one(step.data_in)
                verdict = 'accepts'
            except Exception as error:  # the oracle's own refusal, whatever its kind
                got = None
                verdict = 'refuses (%s)' % type(error).__name__
            if step.expect == 'OK':
                agrees = verdict == 'accepts' and got == step.data_out
            else:
                agrees = verdict != 'accepts'
            if not agrees:
                kind = '%s, the card %s' % (verdict, step.expect)
                parted.setdefault(kind, []).append('%s (step %d)' % (case.name, number))
            lines.append('%-8s %-28s %s [step %d]' % (step.expect, verdict, case.name, number))
            if step.expect != 'OK':
                break
    return lines, parted


# ---- the include file -------------------------------------------------------------------------------------------------

def emit(book) -> str:
    out = []
    names = {}

    def octets(data: bytes) -> str:
        if len(data) == 0:
            return 'NULL'
        if data not in names:
            names[data] = 'bsp_o_%d' % len(names)
        return names[data]

    def quoted(text: str) -> str:
        return '"' + text.replace('\\', '\\\\').replace('"', '\\"') + '"'

    sessions = ['    { %s, %s, %d, %s, %d, %s, %d, %s, %s, %s },' % (quoted(s.name), octets(s.shs), len(s.shs), octets(s.host_id), len(s.host_id),
                                                                    octets(s.eid), len(s.eid), octets(s.chain), octets(s.enc), octets(s.mac))
                for s in book.sessions]
    agreements = ['    { %s, %d, %s, %s, %d, %s, %s },' % (quoted(name), built, octets(a['private']), octets(a['their_public']), len(a['their_public']),
                                                          octets(a['my_public']), octets(a['shared']))
                  for name, built, a in book.agreements]
    steps = []
    index = {}
    case_steps = []
    cases = []
    for case in book.cases:
        first = len(case_steps)
        for step in case.steps:
            if step.key() not in index:
                index[step.key()] = len(steps)
                steps.append('    { BSP_VECTOR_%s, URDOS_BSP_%s, 0x%02Xu, %s, %du, %s, %du },' % (
                    step.kind, step.expect, step.tag, octets(step.data_in), len(step.data_in), octets(step.data_out), len(step.data_out)))
            case_steps.append(index[step.key()])
        cases.append('    { %s, %du, %du, %du, 0x%08Xu },' % (quoted(case.name), case.session, first, len(case.steps), case.counter))
    # Counted as the test counts them: each step once, however many cases begin with it.
    book.positive = sum(1 for key in index if key[0] == 'SEGMENT' and key[1] == 'OK')
    book.negative = sum(1 for key in index if key[1] != 'OK')

    out.append(C_HEADER + '/*')
    out.append(' * Generated by tools/vectors/bsp.py from pySim (esim/bsp.py, esim/es8p.py) and the script\'s own text model. Not edited by hand.')
    out.append(' * %d protected segments the card has to unprotect, %d steps it has to refuse, %d cases, %d sessions.' % (
        book.positive, book.negative, len(book.cases), len(book.sessions)))
    out.append(' */')
    out.append('#define BSP_VECTOR_POSITIVE %du' % book.positive)
    out.append('#define BSP_VECTOR_NEGATIVE %du' % book.negative)
    out.append('')
    for data, name in sorted(names.items(), key=lambda item: int(item[1][6:])):
        out.append('static const uint8_t %s[%d] = {' % (name, len(data)))
        for at in range(0, len(data), 20):
            out.append('    ' + ' '.join('0x%02X,' % x for x in data[at:at + 20]))
        out.append('};')
    out.append('')
    out.append('/* name, the shared secret, the hostId, the EID; then what Annex G derives: the chaining value, S-ENC, S-MAC */')
    out.append('static const bsp_vector_session bsp_vector_sessions[] = {')
    out.extend(sessions)
    out.append('};')
    out.append('')
    out.append('/* curve, whether the card computes it, my private key, their public key, my public key compressed, the shared secret */')
    out.append('static const bsp_vector_agreement bsp_vector_agreements[] = {')
    out.extend(agreements)
    out.append('};')
    out.append('')
    out.append('/* kind, the result owed, the tag, what comes in (a segment, or a ReplaceSessionKeysRequest), the plaintext */')
    out.append('static const bsp_vector_step bsp_vector_steps[] = {')
    out.extend(steps)
    out.append('};')
    out.append('')
    out.append('static const uint16_t bsp_vector_case_steps[] = {')
    for at in range(0, len(case_steps), 24):
        out.append('    ' + ' '.join('%d,' % x for x in case_steps[at:at + 24]))
    out.append('};')
    out.append('')
    out.append('/* name, session, the first of its steps in bsp_vector_case_steps, how many, the counter the chain begins at */')
    out.append('static const bsp_vector_case bsp_vector_cases[] = {')
    out.extend(cases)
    out.append('};')
    return '\n'.join(out) + '\n'


def main(argv):
    check = '--check' in argv
    args = [a for a in argv[1:] if a != '--check']
    pysim_dir = os.path.join(pwd.getpwuid(os.getuid()).pw_dir, 'Documents', 'Tools', 'pysim')
    oracle_file = None
    target = None
    while args:
        arg = args.pop(0)
        if arg == '--pysim':
            pysim_dir = args.pop(0)
        elif arg == '--oracle':
            oracle_file = args.pop(0)
        else:
            target = arg
    if target is None:
        raise SystemExit(__doc__)
    sys.path.insert(0, pysim_dir)
    import pySim
    from pySim.esim import bsp as pysim_bsp, es8p as pysim_es8p, rsp as pysim_rsp
    if not os.path.realpath(pySim.__file__).startswith(os.path.realpath(pysim_dir) + os.sep):
        raise SystemExit('pySim came from %s, not from %s' % (pySim.__file__, pysim_dir))

    book = build(pysim_bsp, pysim_es8p, pysim_rsp)
    lines, parted = oracle(pysim_bsp, book)
    text = emit(book)
    print('%d protected segments, %d refusals, %d cases, %d sessions' % (book.positive, book.negative, len(book.cases), len(book.sessions)))
    print('pySim against the text, in what it makes: %s' % (', '.join(sorted(book.differences)) or 'none'))
    print('pySim against the text model, in what it accepts:')
    for kind in sorted(parted):
        print('  %s: %d' % (kind, len(parted[kind])))
        for name in parted[kind]:
            print('    ' + name)
    if oracle_file is not None:
        with open(oracle_file, 'w', encoding='ascii') as handle:
            handle.write('\n'.join(lines) + '\n')
    if check:
        with open(target, encoding='utf-8') as handle:
            if handle.read() != text:
                raise SystemExit('%s is not what the script writes' % target)
        print('%s is what the script writes' % target)
    else:
        with open(target, 'w', encoding='utf-8') as handle:
            handle.write(text)


if __name__ == '__main__':
    main(sys.argv)
