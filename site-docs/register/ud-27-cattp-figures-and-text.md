---
title: "UD-27: CAT_TP where the figures of TS 102 127 and its text disagree"
state: built
rows: [A175, A177]
---
<!--
SPDX-License-Identifier: GPL-3.0-or-later

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# UD-27: CAT_TP where the figures of TS 102 127 and its text disagree

**Kind**: deviation.
**Clauses**: ETSI TS 102 127 V15.0.0 clauses 5.3.1.0, 5.3.1.3.2, 5.3.1.3.5, 5.3.1.5, 5.4.0, 5.4.1.2 (Figure 12), 5.4.2.2
(Figures 25 and 26), 5.4.2.3 (Figure 29), 5.4.2.5 (Figure 34), 5.4.3.1 (Figure 36), 5.6.6, Figure 45 (pages 15, 17, 18,
21, 26, 36, 37, 40, 44, 46, 50, 59).

## What it is

The card's CAT_TP engine follows the figures of clause 5.4 state by state. In three places a figure and a clause of the
same document say different things, and the card takes one of them:

1. SYN-RCVD, an acceptable ACK that carries data or a NUL (Figure 34): the card takes the data, acknowledges them and is
   in OPEN. Figure 34 draws this branch ending in CLOSE.
2. The RSTs the card sends from OPEN on a Close request (Figure 12, reason '00'), on a SYN that carries ACK (Figure 26,
   reason '04') and when the retries are spent (Figure 36, reason '05') carry no ACK, as the figures draw them. Clause
   5.6.6 has the ACK bit always set once the connection is established. The card takes an RST from the peer with or
   without ACK in OPEN and SYN-RCVD (Figures 25 and 31); in SYN-SENT it takes an RST with ACK and discards one without,
   as Figure 30 draws.
3. Figure 36 deallocates the connection record and then enters CLOSE_WAIT. The card clears the record's variables, its
   queues, the SDU being reassembled and the peer's identification data, and keeps the two ports that name the
   connection until the CLOSE-WAIT timeout of Figure 37, so that a PDU of the peer is discarded there (Figure 35) and
   a PDU of any other port is answered as one for no connection (Figure 24). After a refused SYN in LISTEN (Figure 29,
   reason '01') the card deallocates what the SYN left and is in LISTEN with what the passive open made: its local
   port, the client port it named or none, and its initial sequence number.

## Why

Where a figure and the clause text disagree the text holds, and Figures 29 and 36 are followed. Figure 8 has "Receive
ACK" lead from SYN-RCVD to OPEN, clause 5.3.1.3.5 has the three way handshake end in OPEN ("The OPEN state exists when
a connection has been established"), and Figure 34's branch without data ends in OPEN (PDF page 44). Clause 5.3.1.5
has the entity in CLOSE-WAIT "discard PDUs received from the other side of the connection", and clause 5.3.1.0 has a
connection "uniquely identified with the two 16-bit source and destination port identifiers" (page 15): the ports
outlive the rest of the record for that. Clause 5.3.1.3.2: "The LISTEN state is entered after a passive Open request.
A connection record is created".

For item 2: clause 5.4.0 makes "the peer to peer behaviour between the protocols implemented in the CAT_TP entities"
the normative part, and that behaviour is what the figures draw; Figure 45 gives RST with ACK and RST alone as valid
combinations, and a peer that follows the figures receives an RST without ACK from OPEN.

## How it is built

`core/src/cattp.c`: `arrival_syn_rcvd` enters OPEN on both branches of Figure 34
<!-- core/src/cattp.c:1057 arrival_syn_rcvd -->; `send_reset` is called without ACK from
`urdos_cattp_close`, `reset_on_syn` and `retransmit` <!-- core/src/cattp.c:236 send_reset -->;
`deallocate_to_close_wait` and `deallocate_to_listen` carry out Figures 36 and 29
<!-- core/src/cattp.c:361 deallocate_to_close_wait --> <!-- core/src/cattp.c:379 deallocate_to_listen -->.

## How it is configured

Nothing.

## How it is operated

A remote entity that follows the clause text sees the same connection as one that follows the figures in item 1; in
item 2 it receives an RST without ACK and closes on it, as Figure 45 allows; in item 3 a retransmission it sends after
the card's RST is discarded until the CLOSE-WAIT timeout.

## What it changes on the card, and what it never touches

It decides the state the engine is in and the bits of the RSTs it sends. It never touches the BIP agent's channel, which
the agent closes once the link is CLOSED (TS 102 226 v19 clause 9.3), or the OTA layer above the link.

## Limits

The RSTs of item 2 carry no ACK: a remote entity that requires the ACK bit on every PDU of an established connection, as
clause 5.6.6 reads, does not take them.

## Tests

`tests/cattp_peer.py`, on the card's engine through `tests/cattp_drive.c` and on the peer's own entity: rows "SYN-RCVD:
ACK with data in sequence, ACK", "SYN-RCVD: NUL in sequence, ACK" and "SYN-RCVD: ACK with data out of sequence,
EACK/ACK" (item 1); "the RSTs of Figures 12, 26 and 36 without ACK, as drawn", "OPEN: RST with ACK, CLOSE-WAIT",
"SYN-RCVD: RST with ACK, connection reset" (item 2); "retries spent, RST reason 05, record deallocated, CLOSE-WAIT;
Figures 35, 37", "LISTEN: SYN with SYN_PDU_SIZE_MAX < MIN_PDU_LENGTH, RST/ACK reason 01, record deallocated, LISTEN" and
"LISTEN naming a client port: refused SYN, LISTEN for that client again" (item 3).
