/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS tests: the expected sequences of the toolkit conformance specifications with the card as the UICC
 * (design/coverage.tsv row A111).
 *
 * ETSI TS 102 384 V17.0.0 and 3GPP TS 31.124 V18.7.0 clause 27.22 test a terminal: in each expected
 * sequence the UICC of the test system issues proactive commands whose codings the document prints, and the
 * terminal answers with the TERMINAL RESPONSEs and ENVELOPEs it also prints. Here the card is that UICC and
 * the test is the terminal, as a polling terminal is one (tests/test_toolkit.c): a toolkit application of the
 * test issues each command of a sequence through the card's proactive session (core/src/proactive.c) at its
 * turn, and the test holds every answer of the card to the step after it in the sequence:
 *   - PROACTIVE COMMAND PENDING: '91 XX' with XX the length of the command printed, to the command before
 *     it in the sequence or, where the sequence has none (after PROACTIVE UICC SESSION ENDED), to a STATUS;
 *   - FETCH: the command, octet for octet as printed, but its command number, which is the card's (TS 102 223 v18.3
 *     clause 6.5.1: each command of a card session has its own; the documents number each command of a sequence 1);
 *   - TERMINAL RESPONSE: sent as printed with the card's command number (clause 6.8: the
 *     terminal answers with the command's), the card's '90 00' (PROACTIVE UICC SESSION
 *     ENDED) or '91 XX', and the result the application hears is the general result printed;
 *   - ENVELOPE: sent as printed, the status the sequence gives the UICC.
 * The steps between the terminal and its user or the network are the terminal's and are not played. The operations
 * are tests/data/<doc>_sequences.inc, written by tools/cat_conformance.py from the library's pages; the sequences
 * it cannot play, and why, are in tools/data/<doc>_sequences.tsv, and the verdicts in tests/conformance/<doc>.tsv.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"

typedef enum { CAT_OP_PROFILE = 1, CAT_OP_ARM, CAT_OP_STATUS, CAT_OP_FETCH, CAT_OP_RESPONSE, CAT_OP_ENVELOPE } cat_op_kind;

typedef struct {
    uint8_t op;
    uint16_t sw;
    const uint8_t *bytes;
    uint16_t len;
    int16_t general; /* the general result of a TERMINAL RESPONSE, -1 for none */
} cat_op;

typedef struct {
    const char *clause;
    const char *sequence;
    uint16_t first;
    uint16_t count;
} cat_sequence;

#include "data/ts102384_sequences.inc"
#include "data/ts31124_sequences.inc"

/* A sequence the card does not play whole, the operation it stops at and why (tests/conformance/<doc>_findings.tsv). */
typedef struct {
    const char *document; /* the prefix of the operations' names: "ts102384", "ts31124" */
    const char *clause;
    const char *sequence;
    unsigned op;
} cat_finding;

#include "data/cat_findings.inc"

#define PLAYER 0x30u

static struct {
    const uint8_t *command; /* to issue at the application's next turn */
    uint16_t len;
    bool issued;
    unsigned outcomes;
    uint8_t kind;
    bool has_result;
    uint8_t general;
} play;

static void on_outcome(urdos_card *c, const uint8_t *response, uint16_t len)
{
    (void)response;
    (void)len;
    play.outcomes++;
    play.kind = c->proactive.outcome.kind;
    play.has_result = c->proactive.outcome.has_result;
    play.general = c->proactive.outcome.general;
}

/* The command as printed: 'D0' LL, '81 03' number type qualifier, '82 02 81' destination, the other objects. */
static void run_player(urdos_card *c)
{
    const uint8_t *cmd = play.command;
    unsigned at;

    if (cmd == NULL) {
        return;
    }
    at = (cmd[1] == 0x81u) ? 3u : 2u;
    play.issued = urdos_proactive_issue(c, PLAYER, cmd[at + 3u], cmd[at + 4u], cmd[at + 8u], &cmd[at + 9u],
                                        (uint16_t)(play.len - (at + 9u)));
    play.command = NULL;
}

static const urdos_toolkit_application player = { PLAYER, NULL, 0u, 0u, NULL, on_outcome, NULL, NULL, run_player, NULL, NULL };
static const urdos_toolkit_application *const players[] = { &player, NULL };

static unsigned send(uint8_t ins, const uint8_t *data, uint16_t len, bool le)
{
    uint8_t apdu[5u + 256u];

    apdu[0] = 0x80u;
    apdu[1] = ins;
    apdu[2] = 0x00u;
    apdu[3] = 0x00u;
    apdu[4] = (uint8_t)len;
    if (!le) {
        memcpy(&apdu[5], data, len);
    }
    return run(apdu, le ? 5u : 5u + (size_t)len);
}

/* The first operation of the sequence the card does not answer as the document has it, or its count when none. */
static unsigned play_sequence(const cat_op *ops, unsigned count, char *why, size_t why_len)
{
    uint8_t response[256];
    unsigned i;

    fresh();
    memset(&play, 0, sizeof(play));
    urdos_toolkit_applications = players;
    for (i = 0; i < count; i++) {
        const cat_op *op = &ops[i];
        unsigned sw = 0u;
        unsigned at;

        switch (op->op) {
        case CAT_OP_PROFILE:
            /* The sequences begin after the terminal handled the OS's own event list (tests/support.h). */
            sw = run_profile(TEST_MAXIMAL_PROFILE);
            break;
        case CAT_OP_ARM:
            play.command = op->bytes;
            play.len = op->len;
            continue;
        case CAT_OP_STATUS:
            sw = run_hex("80 F2 00 0C 00");
            break;
        case CAT_OP_FETCH:
            sw = send(0x12u, NULL, op->len, true);
            at = (op->bytes[1] == 0x81u) ? 3u : 2u;
            if (sw != op->sw || out_len != op->len + 2u || memcmp(out, op->bytes, at + 2u) != 0
                || memcmp(&out[at + 3u], &op->bytes[at + 3u], op->len - (at + 3u)) != 0) {
                snprintf(why, why_len, "FETCH answered %04X with %u octets, not the command printed", sw, (unsigned)out_len);
                return i;
            }
            continue;
        case CAT_OP_RESPONSE:
            memcpy(response, op->bytes, op->len);
            if (op->len >= 3u && (response[0] & 0x7Fu) == 0x01u && response[1] == 0x03u) {
                response[2] = card.proactive.number;
            }
            play.outcomes = 0u;
            sw = send(0x14u, response, op->len, false);
            if (sw == op->sw && op->general >= 0
                && (play.outcomes != 1u || play.kind != URDOS_OUTCOME_ANSWERED || !play.has_result || play.general != (uint8_t)op->general)) {
                snprintf(why, why_len, "the application heard outcome %u, result %02X, not result %02X", play.kind, play.general,
                         (unsigned)op->general);
                return i;
            }
            break;
        case CAT_OP_ENVELOPE:
            sw = send(0xC2u, op->bytes, op->len, false);
            break;
        default:
            snprintf(why, why_len, "operation %u unknown", op->op);
            return i;
        }
        if (sw != op->sw) {
            snprintf(why, why_len, "answered %04X where the sequence has %04X", sw, op->sw);
            return i;
        }
        if (op->op != CAT_OP_ARM && play.command != NULL) {
            snprintf(why, why_len, "the command armed was not issued at the turn after this operation");
            return i;
        }
    }
    return count;
}

static const cat_finding *finding_of(const char *document, const cat_sequence *s)
{
    unsigned i;

    for (i = 0; i < sizeof(cat_findings) / sizeof(cat_findings[0]); i++) {
        if (cat_findings[i].clause != NULL && strcmp(cat_findings[i].document, document) == 0 && strcmp(cat_findings[i].clause, s->clause) == 0
            && strcmp(cat_findings[i].sequence, s->sequence) == 0) {
            return &cat_findings[i];
        }
    }
    return NULL;
}

static void play_document(const char *name, const char *document, const cat_sequence *seqs, unsigned seq_count, const cat_op *ops)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    unsigned i, held = 0u, found = 0u;
    char why[160];

    for (i = 0; i < seq_count; i++) {
        const cat_finding *f = finding_of(document, &seqs[i]);
        unsigned stop;

        why[0] = '\0';
        stop = play_sequence(&ops[seqs[i].first], seqs[i].count, why, sizeof(why));
        urdos_toolkit_applications = saved;
        if (f == NULL && stop != seqs[i].count) {
            URDOS_TEST_FAIL("FAILED %s %s, expected sequence %s: operation %u: %s\n", name, seqs[i].clause, seqs[i].sequence, stop, why);
        } else if (f != NULL && stop != f->op) {
            URDOS_TEST_FAIL("FAILED %s %s, expected sequence %s: the finding is at operation %u, the run stopped at %u (%s)\n", name,
                            seqs[i].clause, seqs[i].sequence, f->op, stop, why);
        }
        urdos_test_checks++;
        held += (f == NULL && stop == seqs[i].count);
        found += (f != NULL);
    }
    printf("toolkit conformance, %s: %u sequences played with the card as the UICC, %u held whole, %u recorded findings\n", name,
           seq_count, held, found);
}

/* The runner itself, on a sequence of its own: a command it arms and never fetches is caught, as is a wrong length. */
static void test_runner(void)
{
    static const uint8_t display[] = { 0xD0, 0x0D, 0x81, 0x03, 0x01, 0x21, 0x80, 0x82, 0x02, 0x81, 0x02, 0x8D, 0x02, 0x04, 0x41 };
    static const uint8_t answer[] = { 0x81, 0x03, 0x01, 0x21, 0x80, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00 };
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    cat_op ops[] = {
        { CAT_OP_PROFILE, 0x9000u, NULL, 0u, -1 },     { CAT_OP_ARM, 0u, display, sizeof(display), -1 },
        { CAT_OP_STATUS, 0x910Fu, NULL, 0u, -1 },      { CAT_OP_FETCH, 0x9000u, display, sizeof(display), -1 },
        { CAT_OP_RESPONSE, 0x9000u, answer, sizeof(answer), 0x00 },
    };
    char why[160];

    CHECK_EQ_U(play_sequence(ops, 5u, why, sizeof(why)), 5u);
    /* The command announced with another length than the card gives it. */
    ops[2].sw = 0x910Eu;
    CHECK_EQ_U(play_sequence(ops, 5u, why, sizeof(why)), 2u);
    ops[2].sw = 0x910Fu;
    /* A result the application did not hear. */
    ops[4].general = 0x01;
    CHECK_EQ_U(play_sequence(ops, 5u, why, sizeof(why)), 4u);
    ops[4].general = 0x00;
    /* A command printed otherwise than the card fetches it. */
    {
        uint8_t other[sizeof(display)];
        cat_op changed[5];

        memcpy(other, display, sizeof(display));
        memcpy(changed, ops, sizeof(ops));
        other[sizeof(other) - 1u] = 0x42u;
        changed[3].bytes = other;
        CHECK_EQ_U(play_sequence(changed, 5u, why, sizeof(why)), 3u);
    }
    urdos_toolkit_applications = saved;
}

void test_conf_cat(void);
void test_conf_cat(void)
{
    test_runner();
    play_document("ETSI TS 102 384 V17.0.0", "ts102384", ts102384_sequences, sizeof(ts102384_sequences) / sizeof(ts102384_sequences[0]),
                  ts102384_ops);
    play_document("3GPP TS 31.124 V18.7.0", "ts31124", ts31124_sequences, sizeof(ts31124_sequences) / sizeof(ts31124_sequences[0]), ts31124_ops);
}
