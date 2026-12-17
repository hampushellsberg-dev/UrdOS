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

"""UrdOS tests: GET STATUS and SET STATUS vectors for tests/test_sd_status.c, written by pySim's GlobalPlatform code.

pySim (pySim/global_platform/__init__.py) is the outside reference: its own get_status() loop builds every GET STATUS
command, the tag list included, and goes on with P2 '03' after '63 10'; its set_status() builds every SET STATUS
command; GpRegistryRelatedData decodes every expected response. The expected 'E3' entries are encoded from a model of
the test image (tests/support.c, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS) with pySim's data objects, never from the card.

Where pySim departs from the pages the page wins and the octets are written here by hand:
  - Privileges 'C5': pySim strips trailing zero octets ('C5 01 80'); GPCS v2.4 Table 11-36 gives 3 octets.
  - SCP Registry Data 'EA' (TS 102 226 v19 Table 8.2) is no member pySim knows; it decodes it as an unknown object.
  - SetStatusScope "isd_and_assoc_apps" is 'C0' in pySim; GPCS v2.4 Table 11-86 has '60' (b8 0, b7 1, b6 1).
  - CLifeCycleState knows LOCKED as '83' alone; '8F' (locked from PERSONALIZED, Table 11-5) decodes as an integer.
    It has no state of the card's Table 11-6: P1 '80' with SECURED is built as "personalized", the same octet '0F'.

Run with the venv interpreter, -I, PCSCLITE_CSOCK_NAME=/nonexistent/pcscd.comm and a scratch HOME; writes
tests/vectors/sd_status.inc (path given as the first argument).
"""
from __future__ import annotations

import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from osmocom.tlv import bertlv_encode_len
from osmocom.utils import b2h, h2b
from pySim.exceptions import SwMatchError
from pySim.global_platform import (ADF_SD, OID_GP_CARD_MGMT_TYPE, ApplicationAID, AssociatedSecurityDomainAID,
                                   GpRegistryRelatedData, LifeCycleState, get_status_tag_list)

MNO = 'A000000151000000'
# index: (AID, privileges, life cycle state) as tests/support.c makes them.
REGISTRY = [
    (MNO, '82DC00', 0x0F),
    ('A000000151000001', '800000', 0x07),
    ('A000000151000002', '800000', 0x8F),
    ('A000000151000003', '800000', 0x03),
]
CARD_SECURED = 0x0F  # GPCS v2.4 Table 11-6: the life cycle state the ISD inherits from the card
GLOBAL_REGISTRY = 0x04  # Table 11-8, byte 2 b3

WANT_DEFAULT = ('4F', '9F70', 'C5', 'EA')  # clause 11.4.3.1 and TS 102 226 v19 clause 8.2.1.6.0
WANT_PYSIM_LIST = ('4F', '9F70', 'C5', 'CC')  # what the card holds of pySim's list 4F 9F70 C5 CF C4 CC


def child(tag: str, value: bytes) -> bytes:
    """One data object of an entry; 'C5' and 'EA' by hand (see the module docstring), the others by pySim."""
    if tag == '4F':
        return ApplicationAID(decoded=b2h(value)).to_tlv()
    if tag == '9F70':
        ie = LifeCycleState()
        ie.from_bytes(value)
        return ie.to_tlv()
    if tag == 'CC':
        return AssociatedSecurityDomainAID(decoded=value).to_tlv()
    if tag == 'C5':
        return h2b('C5') + bertlv_encode_len(len(value)) + value
    if tag == 'EA':
        return h2b('EA028000')
    raise ValueError(tag)


def entry(index: int, want: tuple[str, ...], isd: bool) -> bytes:
    aid, priv, lcs = REGISTRY[index]
    values = {'4F': h2b(aid), '9F70': bytes([CARD_SECURED if isd else lcs]), 'C5': h2b(priv), 'CC': h2b(MNO), 'EA': b''}
    body = b''.join(child(t, values[t]) for t in want)
    whole = h2b('E3') + bertlv_encode_len(len(body)) + body
    # Read back by pySim, member for member: a lost or changed member is a defect of this script.
    g = GpRegistryRelatedData()
    _, rest = g.from_tlv(whole)
    if rest:
        raise ValueError('trailing octets')
    got = [list(c.keys())[0] for c in g.to_dict()['gp_registry_related_data']]
    names = {'4F': 'application_aid', '9F70': 'life_cycle_state', 'C5': 'privileges', 'CC': 'associated_security_domain_aid',
             'EA': 'unknown_ber_tlv_ie_ea'}
    if got != [names[t] for t in want]:
        raise ValueError('members %r for %r' % (got, want))
    for c in g.to_dict()['gp_registry_related_data']:
        if 'application_aid' in c and b2h(c['application_aid']).upper() != aid:
            raise ValueError('AID')
        if 'privileges' in c and c['privileges']['security_domain'] is not True:
            raise ValueError('privileges')
        if 'unknown_ber_tlv_ie_ea' in c and c['unknown_ber_tlv_ie_ea']['raw'] != '8000':
            raise ValueError('EA')
    return whole


def in_scope(receiver: int, index: int) -> bool:
    """GPCS v2.4 clause 11.4.2.3 and CIC v2.1 clause 5.6.2.3, the registry under the MNO-SD."""
    priv = h2b(REGISTRY[receiver][1])
    return index != 0 and (receiver == 0 or (priv[1] & GLOBAL_REGISTRY) != 0)


class FakeScc:
    """The card for pySim's loop: the model answers, every APDU pySim sends is recorded."""

    def __init__(self, answer, card_data: str | None):
        self.answer = answer
        self.card_data = card_data
        self.log: list[tuple[str, str, str]] = []

    def get_data(self, cla: int, tag: int):
        if self.card_data is None:
            raise SwMatchError('6a88', '9000')
        return self.card_data, '9000'

    def send_apdu(self, apdu: str):
        data, sw = self.answer(h2b(apdu))
        self.log.append((apdu.upper(), data.upper(), sw.upper()))
        # pySim compares status words as lower-case hex.
        return data.lower(), sw.lower()

    def send_apdu_checksw(self, apdu: str):
        self.log.append((apdu.upper(), '', '9000'))
        return '', '9000'


class Lchan:
    def __init__(self, scc):
        self.scc = scc


class Cmd:
    def __init__(self, scc):
        self.lchan = Lchan(scc)


def shell(scc) -> ADF_SD.AddlShellCommands:
    s = ADF_SD.AddlShellCommands()
    s._CommandSet__cmd_internal = Cmd(scc)
    return s


# Card Recognition Data with Card Management Type and Version 2.3 (UICC Configuration v2.0 Table 3-3: OID
# '2A 8648 86FC6B 02' and the version): pySim sends its tag list to a card of 2.2 or later.
def card_data_v23() -> str:
    oid = OID_GP_CARD_MGMT_TYPE + bytes([2, 3])
    ctv = h2b('06') + bytes([len(oid)]) + oid
    crd_body = h2b('0607') + h2b('2A864886FC6B01') + h2b('60') + bytes([len(ctv)]) + ctv
    crd = h2b('73') + bytes([len(crd_body)]) + crd_body
    return b2h(h2b('66') + bytes([len(crd)]) + crd)


def model(receiver: int, room: int):
    """The pages' answer to the GET STATUS commands pySim sends in these cases (whole 'E3's to the room, '63 10')."""
    state = {'next': None}

    def answer(apdu: bytes):
        p1, p2, data = apdu[2], apdu[3], apdu[5:5 + apdu[4]]
        if p1 == 0x80 and receiver != 0 and not (h2b(REGISTRY[receiver][1])[1] & GLOBAL_REGISTRY):
            return '', '6A86'
        if p2 == 0x03 and state['next'] is None:
            return '', '6A86'
        assert data[0] == 0x4F
        aid = data[2:2 + data[1]]
        rest = data[2 + data[1]:]
        want = WANT_DEFAULT if not rest else WANT_PYSIM_LIST
        if p1 in (0x20, 0x10):
            return '', '6A88'
        if p1 == 0x80:
            return b2h(entry(0, want, True)), '9000'
        start = state['next'] if p2 == 0x03 else 0
        state['next'] = None
        out = b''
        any_entry = False
        for i in range(start, len(REGISTRY)):
            if not in_scope(receiver, i) or not h2b(REGISTRY[i][0]).startswith(aid):
                continue
            e = entry(i, want, False)
            if len(out) + len(e) > room:
                state['next'] = i
                return b2h(out), '6310'
            out += e
            any_entry = True
        return (b2h(out), '9000') if any_entry else ('', '6A88')

    return answer


def get_status_case(name: str, receiver: int, room: int, subset: str, aid: str, tag_list: bool):
    scc = FakeScc(model(receiver, room), card_data_v23() if tag_list else None)
    result = None
    try:
        result = shell(scc).get_status(subset, aid)
    except SwMatchError as e:
        result = e
    # What pySim's loop made of the pages: the entries the model expects, in order, whatever the room.
    expected = expected_entries(receiver, subset, aid)
    if expected is None:
        if not isinstance(result, SwMatchError):
            raise ValueError('%s: pySim returned %r where the card refuses' % (name, result))
    else:
        if not isinstance(result, list):
            raise ValueError('%s: pySim raised %r' % (name, result))
        got = [b2h(c['application_aid']).upper() for g in result for c in g.to_dict()['gp_registry_related_data']
               if 'application_aid' in c]
        if got != expected:
            raise ValueError('%s: pySim listed %r, the model %r' % (name, got, expected))
    return name, receiver, room, scc.log


def expected_entries(receiver: int, subset: str, aid: str):
    """The AIDs a listing ends with, [] for '6A88' (which pySim turns into an empty list), None for another refusal."""
    if subset == 'isd':
        if receiver != 0 and not (h2b(REGISTRY[receiver][1])[1] & GLOBAL_REGISTRY):
            return None
        return [MNO]
    if subset != 'applications':
        return []
    return [a for i, (a, _p, _l) in enumerate(REGISTRY) if in_scope(receiver, i) and a.startswith(aid.upper())]


def set_status_case(name: str, receiver: int, scope: str, status: str, aid: str):
    scc = FakeScc(None, None)
    shell(scc).set_status(scope, status, aid)
    return name, receiver, scc.log[0][0]


def main() -> None:
    gets = [
        get_status_case('isd, pySim tag list', 0, 256, 'isd', '', True),
        get_status_case('isd, no tag list', 0, 256, 'isd', '', False),
        get_status_case('applications, pySim tag list', 0, 256, 'applications', '', True),
        get_status_case('applications, no tag list', 0, 256, 'applications', '', False),
        get_status_case('applications, two to a response', 0, 64, 'applications', '', True),
        get_status_case('applications, one to a response', 0, 40, 'applications', '', False),
        get_status_case('applications, room for one exactly', 0, 25, 'applications', '', False),
        get_status_case('applications by full AID', 0, 256, 'applications', 'A000000151000002', True),
        get_status_case('applications by RID', 0, 256, 'applications', 'A000000151', False),
        get_status_case('applications by the ISD AID', 0, 256, 'applications', MNO, True),
        get_status_case('load files', 0, 256, 'files', '', True),
        get_status_case('load files and modules', 0, 256, 'files_and_modules', '', True),
        get_status_case('applications from a supplementary domain', 1, 256, 'applications', '', True),
        get_status_case('isd from a supplementary domain', 1, 256, 'isd', '', True),
    ]
    sets = [
        # (name, receiver, command, status word, index, state after), in this order on one card: the rules of GPCS v2.4
        # clause 11.10 and CIC v2.1 clause 5.13.
        set_status_case('lock a supplementary domain', 0, 'app_or_ssd', 'locked', 'A000000151000001') + ('9000', 1, 0x87),
        set_status_case('unlock it', 0, 'app_or_ssd', 'selectable', 'A000000151000001') + ('9000', 1, 0x07),
        set_status_case('unlock what is not locked', 0, 'app_or_ssd', 'selectable', 'A000000151000001') + ('6985', 1, 0x07),
        set_status_case('lock a locked one', 0, 'app_or_ssd', 'locked', 'A000000151000002') + ('6985', 2, 0x8F),
        set_status_case('unlock to PERSONALIZED', 0, 'app_or_ssd', 'installed', 'A000000151000002') + ('9000', 2, 0x0F),
        set_status_case('lock an INSTALLED one', 0, 'app_or_ssd', 'locked', 'A000000151000003') + ('9000', 3, 0x83),
        set_status_case('the MNO-SD is no target', 0, 'app_or_ssd', 'locked', MNO) + ('6A88', 0, 0x0F),
        set_status_case('the card SECURED again', 0, 'isd', 'personalized', '') + ('6985', 0, 0x0F),
        set_status_case('the card to a state of Table 11-5', 0, 'isd', 'locked', '') + ('6A86', 0, 0x0F),
        set_status_case('pySim scope C0', 0, 'isd_and_assoc_apps', 'locked', 'A000000151000001') + ('6A86', 1, 0x07),
        set_status_case('lock without privilege', 1, 'app_or_ssd', 'locked', 'A000000151000003') + ('6985', 3, 0x83),
        set_status_case('personalize without keys', 1, 'app_or_ssd', 'personalized', 'A000000151000001') + ('6985', 1, 0x07),
        set_status_case('lock itself', 1, 'app_or_ssd', 'locked', 'A000000151000001') + ('9000', 1, 0x87),
    ]
    lines = [C_HEADER + '/* Generated by tools/vectors/sd_status.py from pySim\'s GlobalPlatform code: do not edit. */', '',
             '/* X(first row of a case, case, receiving domain, response room, command, response, status word) */',
             '#define SD_STATUS_GET_VECTORS(X) \\']
    for name, receiver, room, log in gets:
        for n, (apdu, data, sw) in enumerate(log):
            lines.append('    X(%d, "%s", %du, %du, "%s", "%s", 0x%su) \\' % (1 if n == 0 else 0, name, receiver, room, apdu, data, sw))
    lines.append('    /* %d rows */' % sum(len(g[3]) for g in gets))
    lines.append('')
    lines.append('/* X(case, receiving domain, command, status word, index of the target, its state after): in order, on one card */')
    lines.append('#define SD_STATUS_SET_VECTORS(X) \\')
    for name, receiver, apdu, sw, index, after in sets:
        lines.append('    X("%s", %du, "%s", 0x%su, %du, 0x%02Xu) \\' % (name, receiver, apdu, sw, index, after))
    lines.append('    /* %d rows */' % len(sets))
    lines.append('')
    with open(sys.argv[1], 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    print('%d GET STATUS commands, %d SET STATUS commands' % (sum(len(g[3]) for g in gets), len(sets)))


if __name__ == '__main__':
    main()
