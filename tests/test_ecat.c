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
 * UrdOS tests: eCAT (TS 102 223 v18.3 classes "u" and "x") and the eCAT secure channel (TS 102 484 v11.2 clause 12), the
 * two sequences of Annex U (pages 244 to 246) played by an eCAT client of the test's own, its keys derived and its MACs
 * and ciphers made here from the primitives of urdos/crypto.h.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/ecat.h"
#include "urdos/sc484.h"

static const uint8_t ICCID[10] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
static const uint8_t TERMINAL_ID[8] = { 0x35, 0x00, 0x10, 0x10, 0x12, 0x34, 0x56, 0x78 };
static const uint8_t NAME[] = { 'T', 'r', 'u', 's', 't', 'e', 'd', 'U', 'I' };
static const uint8_t UICC_APPLI[] = { 'u', 'i', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e' };
static const uint8_t PSK[16] = { 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F };

static const urdos_toolkit_application *const with_ecat[] = { &urdos_ecat_application, NULL };

/* TERMINAL PROFILE: byte 5 b1 SET UP EVENT LIST; byte 31 b8 class "u"; byte 32 b6 class "x", b7 the CAT service list. */
static void profile(bool secured)
{
    uint8_t tp[5u + 32u];

    memset(tp, 0, sizeof(tp));
    tp[0] = 0x80u;
    tp[1] = 0x10u;
    tp[4] = 32u;
    tp[5u + 4u] = 0x01u;
    tp[5u + 30u] = 0x80u;
    tp[5u + 31u] = secured ? 0x60u : 0x00u;
    CHECK_EQ_U(run(tp, sizeof(tp)) & 0xFF00u, 0x9100);
}

static size_t tlv(uint8_t *dst, size_t at, uint8_t tag, const uint8_t *value, size_t len)
{
    dst[at++] = tag;
    if (len >= 0x80u) {
        dst[at++] = 0x81u;
    }
    dst[at++] = (uint8_t)len;
    if (len != 0u) {
        memcpy(&dst[at], value, len);
    }
    return at + len;
}

/* FETCH whatever '91 XX' announces; the proactive command into cmd. */
static size_t fetch(unsigned sw, uint8_t *cmd)
{
    unsigned f;

    if ((sw & 0xFF00u) != 0x9100u) {
        return 0u;
    }
    f = RUN(0x80, 0x12, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    CHECK_EQ_U(f, 0x9000);
    memcpy(cmd, out, out_len - 2u);
    return out_len - 2u;
}

/* The value of the first COMPREHENSION-TLV of tag (bits 1 to 7) in a proactive command's or a response's objects. */
static const uint8_t *find(const uint8_t *data, size_t len, uint8_t tag, size_t *value_len, size_t *at_out)
{
    size_t at = (len >= 2u && data[0] == 0xD0u) ? ((data[1] == 0x81u) ? 3u : 2u) : 0u;

    while (at + 2u <= len) {
        size_t l = data[at + 1u];
        size_t h = 2u;

        if (l == 0x81u) {
            l = data[at + 2u];
            h = 3u;
        }
        if ((data[at] & 0x7Fu) == tag) {
            *value_len = l;
            if (at_out != NULL) {
                *at_out = at;
            }
            return &data[at + h];
        }
        at += h + l;
    }
    return NULL;
}

/* TERMINAL RESPONSE to a command: its details, device identities from terminal to UICC, a result, more objects. */
static unsigned respond(const uint8_t *cmd, size_t cmd_len, uint8_t result, const uint8_t *more, size_t more_len)
{
    uint8_t tr[300];
    size_t at = 5u;
    size_t l = 0u;
    const uint8_t *details = find(cmd, cmd_len, 0x01u, &l, NULL);
    static const uint8_t devices[2] = { 0x82u, 0x81u };

    tr[0] = 0x80u;
    tr[1] = 0x14u;
    tr[2] = 0x00u;
    tr[3] = 0x00u;
    at = tlv(tr, at, 0x81u, details, l);
    at = tlv(tr, at, 0x82u, devices, 2u);
    at = tlv(tr, at, 0x83u, &result, 1u);
    if (more_len != 0u) {
        memcpy(&tr[at], more, more_len);
    }
    at += more_len;
    tr[4] = (uint8_t)(at - 5u);
    {
        unsigned sw = run(tr, at);

        if (getenv("ECAT_DEBUG") != NULL && (sw & 0xFF00u) != 0x9000u && (sw & 0xFF00u) != 0x9100u) {
            size_t i;

            printf("  TR %04X:", sw);
            for (i = 0u; i < at; i++) {
                printf("%02X", tr[i]);
            }
            printf("\n");
        }
        return sw;
    }
}

/* ENVELOPE of a BER-TLV of tag, its value given. */
static unsigned envelope(uint8_t tag, const uint8_t *value, size_t len)
{
    uint8_t e[300];
    size_t at = tlv(e, 5u, tag, value, len);
    unsigned sw;

    e[0] = 0x80u;
    e[1] = 0xC2u;
    e[2] = 0x00u;
    e[3] = 0x00u;
    e[4] = (uint8_t)(at - 5u);
    sw = run(e, at);
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

/* The SET UP EVENT LIST a profile brings, taken: the card then has the Profile Container events. */
static void event_list(unsigned sw, bool secured)
{
    uint8_t cmd[300];
    size_t n = fetch(sw, cmd);
    size_t l = 0u;
    const uint8_t *events = find(cmd, n, 0x19u, &l, NULL);

    CHECK(events != NULL && l == (secured ? 2u : 1u) && events[0] == 0x19u && (!secured || events[1] == 0x1Bu));
    CHECK_EQ_U(respond(cmd, n, 0x00u, NULL, 0u), 0x9000);
}

static void setup(bool secured, bool with_key)
{
    uint8_t limits[16];

    fresh_with(TEST_IMAGE_SC484);
    if (with_key) {
        urdos_sc484_key key;

        memset(&key, 0, sizeof(key));
        key.endpoint = URDOS_SC484_ENDPOINT_ECAT;
        key.key_len = sizeof(PSK);
        memcpy(key.key, PSK, sizeof(PSK));
        key.terminal_id_len = sizeof(TERMINAL_ID);
        memcpy(key.terminal_id, TERMINAL_ID, sizeof(TERMINAL_ID));
        key.terminal_appli_len = sizeof(NAME);
        memcpy(key.terminal_appli, NAME, sizeof(NAME));
        key.uicc_appli_len = sizeof(UICC_APPLI);
        memcpy(key.uicc_appli, UICC_APPLI, sizeof(UICC_APPLI));
        memset(limits, 0, sizeof(limits));
        limits[3] = 10u;
        limits[7] = 10u;
        limits[15] = 100u;
        memcpy(key.limits, limits, sizeof(limits));
        test_work_begins();
        CHECK_EQ_U(urdos_sc484_key_create(&ref_fs, 0u, &key), URDOS_FS_OK);
        test_work_ends();
    }
    urdos_card_reset(&card);
    urdos_toolkit_applications = with_ecat;
    profile(secured);
}

/* The Profile Container event (clause 7.5.20.2), from the terminal or from client `source`. */
static size_t registration(uint8_t event, uint8_t source, bool with_profile, uint8_t *body)
{
    uint8_t devices[2] = { source, 0x81u };
    uint8_t text[1u + sizeof(NAME)];
    uint8_t client_profile[32];
    size_t at = 0u;

    text[0] = 0x04u;
    memcpy(&text[1], NAME, sizeof(NAME));
    memset(client_profile, 0, sizeof(client_profile));
    client_profile[0] = 0x01u;
    client_profile[31] = 0x40u; /* byte 32 b7: the CAT service list, asked */
    at = tlv(body, at, 0x99u, &event, 1u);
    at = tlv(body, at, 0x82u, devices, 2u);
    at = tlv(body, at, 0x8Du, text, sizeof(text));
    if (with_profile) {
        at = tlv(body, at, 0x8Eu, client_profile, sizeof(client_profile));
    }
    return at;
}

static void test_ecat_tables(void)
{
    static const uint8_t tags[] = { 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x21, 0x22, 0x23, 0x60 };
    unsigned n = 0u;

    /* TS 101 220 v19 Table 7.23's eCAT rows (9), clause 8.6's ENCAPSULATED SESSION CONTROL (5), clause 8.98's indicator (4). */
#define ROW(tag, name) CHECK(n < sizeof(tags) && tags[n] == (tag)); n++;
    URDOS_ECAT_TAG_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, sizeof(tags));
    n = 0u;
#define ROW(value, name) CHECK((value) == n); n++;
    URDOS_ECAT_SESSION_CONTROL_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, 5);
    n = 0u;
#define ROW(value, name) CHECK((value) == n); n++;
    URDOS_ECAT_INDICATOR_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, 4);
}

/* Annex U's first sequence: registration, two encapsulated commands, an encapsulated event, the end by each side. */
static void test_ecat_plain(void)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    uint8_t body[200];
    uint8_t cmd[300];
    size_t n;
    size_t l = 0u;
    const uint8_t *v;
    const uint8_t *answer;
    uint8_t answer_len = 0u;
    unsigned sw;

    setup(false, false);
    event_list(0x9100u | card.proactive.len, false);
    /* Registration: "If the UICC wants to communicate with the eCAT client, it shall assign an eCAT client identity". */
    n = registration(0x19u, 0x82u, true, body);
    sw = envelope(0xD6u, body, n);
    CHECK_EQ_U(sw, 0x9000);
    CHECK(out_len == 2u + 3u + 3u && out[0] == 0x0Fu && out[1] == 1u && out[2] == 0x31u && out[3] == 0x12u && out[5] == 0x00u);
    /* An encapsulated DISPLAY TEXT (clause 6.6.42): the container to client '31', the display inside. */
    {
        static const uint8_t text[] = { 0x8D, 0x06, 0x04, 'H', 'e', 'l', 'l', 'o' };

        CHECK(urdos_ecat_command(&card, 0x31u, 0x21u, 0x80u, 0x02u, text, sizeof(text)));
        /* A second waits for the first. */
        CHECK(!urdos_ecat_command(&card, 0x31u, 0x21u, 0x80u, 0x02u, text, sizeof(text)));
        /* Nobody encapsulates a container, nor a client that has no session. */
        CHECK(!urdos_ecat_command(&card, 0x32u, 0x21u, 0x80u, 0x02u, text, sizeof(text)));
    }
    sw = run_hex("80F2000C");
    n = fetch(sw, cmd);
    v = find(cmd, n, 0x01u, &l, NULL);
    CHECK(v != NULL && l == 3u && v[1] == 0x72u && v[2] == 0x00u);
    v = find(cmd, n, 0x02u, &l, NULL);
    CHECK(v != NULL && l == 2u && v[0] == 0x81u && v[1] == 0x31u);
    /* TR (OK, OK): two results, the container's and the inner command's (Annex U note 2). */
    {
        uint8_t more[40];
        size_t at = 0u;
        static const uint8_t inner_details[3] = { 0x01, 0x21, 0x80 };
        static const uint8_t inner_devices[2] = { 0x31, 0x81 };
        static const uint8_t ok = 0x00u;

        at = tlv(more, at, 0x81u, inner_details, 3u);
        at = tlv(more, at, 0x82u, inner_devices, 2u);
        at = tlv(more, at, 0x83u, &ok, 1u);
        CHECK_EQ_U(respond(cmd, n, 0x00u, more, at), 0x9000);
        CHECK(urdos_ecat_answer(&card, 0x31u, &answer, &answer_len));
        CHECK(answer_len == at && memcmp(answer, more, at) == 0);
    }
    /* ENVELOPE CONTAINER of an event (clause 7.9.2): taken, its response empty. */
    {
        size_t at = 0u;
        static const uint8_t devices[2] = { 0x31, 0x81 };
        static const uint8_t type = 0xD6u;
        static const uint8_t activity = 0x04u;

        at = tlv(body, at, 0x82u, devices, 2u);
        at = tlv(body, at, 0x90u, &type, 1u);
        at = tlv(body, at, 0x82u, devices, 2u);
        at = tlv(body, at, 0x99u, &activity, 1u);
        CHECK_EQ_U(envelope(0xDEu, body, at), 0x9000);
        CHECK_EQ_U(out_len, 2);
        /* From a client that has no session, from the terminal, or a secured one in a plain session: not taken. */
        body[2] = 0x35u;
        CHECK_EQ_U(envelope(0xDEu, body, at), 0x6F00);
        body[2] = 0x82u;
        CHECK_EQ_U(envelope(0xDEu, body, at), 0x6F00);
        body[2] = 0x31u;
        {
            uint8_t mac[10] = { 0x60, 0x08 };

            memcpy(&body[at], mac, sizeof(mac));
            CHECK_EQ_U(envelope(0xDEu, body, at + sizeof(mac)), 0x6982);
        }
        /* A length that runs past the end: the whole object rejected (clause 6.10.6). */
        body[at - 2u] = 0x05u;
        CHECK_EQ_U(envelope(0xDEu, body, at), 0x6F00);
        body[at - 2u] = 0x01u;
        /* The end by the client: "an encapsulated envelope type of zero length". */
        at = 0u;
        at = tlv(body, at, 0x82u, devices, 2u);
        at = tlv(body, at, 0x90u, NULL, 0u);
        CHECK_EQ_U(envelope(0xDEu, body, at), 0x9000);
        CHECK(!urdos_ecat_answer(&card, 0x31u, &answer, &answer_len));
        CHECK_EQ_U(envelope(0xDEu, body, at), 0x6F00);
    }
    /* Registered again, then ended by the UICC: ENCAPSULATED SESSION CONTROL "end encapsulated command session". */
    n = registration(0x19u, 0x82u, true, body);
    CHECK_EQ_U(envelope(0xD6u, body, n), 0x9000);
    CHECK(urdos_ecat_end(&card, 0x31u));
    sw = run_hex("80F2000C");
    n = fetch(sw, cmd);
    v = find(cmd, n, 0x01u, &l, NULL);
    CHECK(v != NULL && v[1] == 0x73u && v[2] == 0x00u);
    CHECK(find(cmd, n, 0x23u, &l, NULL) == NULL);
    CHECK_EQ_U(respond(cmd, n, 0x00u, NULL, 0u), 0x9000);
    CHECK(!urdos_ecat_command(&card, 0x31u, 0x21u, 0x80u, 0x02u, NULL, 0u));
    /* More clients than the card keeps: the identity TLV empty. */
    n = registration(0x19u, 0x82u, true, body);
    CHECK_EQ_U(envelope(0xD6u, body, n), 0x9000);
    CHECK_EQ_U(envelope(0xD6u, body, n), 0x9000);
    CHECK(out_len == 2u + 6u && out[2] == 0x32u);
    CHECK_EQ_U(envelope(0xD6u, body, n), 0x9000);
    CHECK(out_len == 2u + 2u && out[0] == 0x0Fu && out[1] == 0x00u);
    urdos_toolkit_applications = saved;
}

/* The test's eCAT client: the steps of TS 102 484 v11.2 clauses 12.2 and 12.3 from its side. */
typedef struct {
    uint8_t ms[32];
    uint8_t msa_id[16];
    uint8_t tnonce[16];
    uint8_t k_mac[16];
    uint8_t kic[16];
    uint8_t kid[16];
    uint8_t uca;
    uint8_t uim;
    uint32_t commands;
    uint32_t envelopes;
} client_t;

static void client_sequence(uint8_t dst[3], uint8_t indicator, uint32_t counter)
{
    dst[0] = (uint8_t)(((uint32_t)indicator << 6) | ((counter >> 16) & 0x3Fu));
    dst[1] = (uint8_t)(counter >> 8);
    dst[2] = (uint8_t)counter;
}

static void cmac8(const client_t *c, const uint8_t *data, size_t len, uint8_t mac[8])
{
    CHECK(urdos_aes_cmac(c->kid, 16u, data, len, mac, 8u));
}

/* Clause 8.99 with '00' to the block (D7): the client's Encrypted TLV list of plain. */
static size_t encrypt_list(const client_t *c, const uint8_t *plain, size_t len, uint8_t *dst)
{
    uint8_t buf[256];
    size_t padded = (len + 15u) / 16u * 16u;

    memset(buf, 0, sizeof(buf));
    memcpy(buf, plain, len);
    CHECK(urdos_aes_cbc(c->kic, 16u, false, buf, padded, &dst[0]));
    return padded;
}

static size_t decrypt_list(const client_t *c, const uint8_t *data, size_t len, uint8_t *dst)
{
    size_t at = 0u;

    CHECK(urdos_aes_cbc(c->kic, 16u, true, data, len, dst));
    /* The objects end where a tag would be '00': the padding (D7). */
    while (at + 2u <= len && dst[at] != 0x00u) {
        at += 2u + dst[at + 1u];
    }
    return (at <= len) ? at : len;
}

/* One SA template object of the card's command. */
static const uint8_t *sa_value(const uint8_t *tpl, size_t len, uint8_t tag, size_t *value_len)
{
    size_t at = 0u;

    while (at + 2u <= len) {
        if (tpl[at] == tag) {
            *value_len = tpl[at + 1u];
            return &tpl[at + 2u];
        }
        at += 2u + tpl[at + 1u];
    }
    return NULL;
}

/* The secure channel set up as Annex U's second sequence has it; `tsca` 0 for integrity only, '04' for AES besides. */
static bool secure_setup(client_t *c, uint8_t tsca, bool wrong_sscmac)
{
    uint8_t body[200];
    uint8_t cmd[300];
    uint8_t sa[120];
    uint8_t more[140];
    uint8_t in[80];
    uint8_t material[64];
    uint8_t expected[32];
    size_t n;
    size_t l = 0u;
    size_t at;
    size_t k;
    const uint8_t *v;
    const uint8_t *tpl;
    unsigned sw;
    unsigned i;

    memset(c, 0, sizeof(*c));
    /* "Command parameters/data for an Encapsulated Profile to request an eCAT secure channel": no profile (Annex U note 5). */
    n = registration(0x1Bu, 0x82u, false, body);
    sw = envelope(0xD6u, body, n);
    CHECK(out_len >= 2u + 3u && out[0] == 0x0Fu && out[2] == 0x31u);
    /* request Master SA setup, the SA template with UICC_appli_ID (clause 12.2). */
    sw = run_hex("80F2000C");
    n = fetch(sw, cmd);
    v = find(cmd, n, 0x01u, &l, NULL);
    CHECK(v != NULL && v[1] == 0x73u && v[2] == 0x01u);
    tpl = find(cmd, n, 0x23u, &l, NULL);
    CHECK(tpl != NULL && l == 2u + sizeof(UICC_APPLI) && tpl[0] == 0x86u && memcmp(&tpl[2], UICC_APPLI, sizeof(UICC_APPLI)) == 0);
    if (tpl == NULL) {
        return false;
    }
    at = 0u;
    sa[at++] = 0x87u;
    sa[at++] = 1u;
    sa[at++] = 0x02u;
    sa[at++] = 0x83u;
    sa[at++] = sizeof(TERMINAL_ID);
    memcpy(&sa[at], TERMINAL_ID, sizeof(TERMINAL_ID));
    at += sizeof(TERMINAL_ID);
    sa[at++] = 0x84u;
    sa[at++] = sizeof(NAME);
    memcpy(&sa[at], NAME, sizeof(NAME));
    at += sizeof(NAME);
    sa[at++] = 0x85u;
    sa[at++] = sizeof(ICCID);
    memcpy(&sa[at], ICCID, sizeof(ICCID));
    at += sizeof(ICCID);
    sa[at++] = 0x86u;
    sa[at++] = sizeof(UICC_APPLI);
    memcpy(&sa[at], UICC_APPLI, sizeof(UICC_APPLI));
    at += sizeof(UICC_APPLI);
    k = tlv(more, 0u, 0xA3u, sa, at);
    sw = respond(cmd, n, 0x00u, more, k);
    /* request Connection SA setup: Key Agreement Mechanism and MSA_ID; MS = HMAC-SHA-256(PSK, MSA_ID) (clause 7.2). */
    n = fetch(sw, cmd);
    v = find(cmd, n, 0x01u, &l, NULL);
    CHECK(v != NULL && v[1] == 0x73u && v[2] == 0x02u);
    tpl = find(cmd, n, 0x23u, &l, NULL);
    CHECK(tpl != NULL);
    if (tpl == NULL) {
        return false;
    }
    v = sa_value(tpl, l, 0x88u, &k);
    CHECK(v != NULL && k == 16u);
    memcpy(c->msa_id, v, 16u);
    CHECK(urdos_hmac_sha256(PSK, sizeof(PSK), c->msa_id, 16u, c->ms));
    for (i = 0u; i < 16u; i++) {
        c->tnonce[i] = (uint8_t)(0xC0u + i);
    }
    at = 0u;
    sa[at++] = 0x89u;
    sa[at++] = 2u;
    sa[at++] = tsca;
    sa[at++] = 0x04u;
    sa[at++] = 0x88u;
    sa[at++] = 16u;
    memcpy(&sa[at], c->msa_id, 16u);
    at += 16u;
    sa[at++] = 0x8Au;
    sa[at++] = 16u;
    memcpy(&sa[at], c->tnonce, 16u);
    at += 16u;
    k = tlv(more, 0u, 0xA3u, sa, at);
    sw = respond(cmd, n, 0x00u, more, k);
    /* request Secure Channel Start: UCA UIM, CSA_ID, Unonce, CSAMAC; the client derives and checks (clause 7.3). */
    n = fetch(sw, cmd);
    v = find(cmd, n, 0x01u, &l, NULL);
    CHECK(v != NULL && v[1] == 0x73u && v[2] == 0x03u);
    tpl = find(cmd, n, 0x23u, &l, NULL);
    CHECK(tpl != NULL);
    if (tpl == NULL) {
        return false;
    }
    {
        const uint8_t *alg = sa_value(tpl, l, 0x89u, &k);
        const uint8_t *csa = sa_value(tpl, l, 0x8Bu, &k);
        const uint8_t *unonce = sa_value(tpl, l, 0x8Cu, &k);
        const uint8_t *csamac = sa_value(tpl, l, 0x8Fu, &k);
        uint8_t str[33];
        uint8_t t1[32];

        CHECK(alg != NULL && csa != NULL && unonce != NULL && csamac != NULL);
        if (alg == NULL || csa == NULL || unonce == NULL || csamac == NULL) {
            return false;
        }
        c->uca = alg[0];
        c->uim = alg[1];
        CHECK_EQ_U(c->uim, 0x04);
        CHECK_EQ_U(c->uca, tsca);
        /* KMaterial = Kexp(MS, Unonce || Tnonce), clause 11: T1, then T2 = HMAC(MS, T1 || str || 02). */
        memcpy(str, unonce, 16u);
        memcpy(&str[16], c->tnonce, 16u);
        str[32] = 0x01u;
        CHECK(urdos_hmac_sha256(c->ms, 32u, str, 33u, t1));
        memcpy(material, t1, 32u);
        memcpy(in, t1, 32u);
        memcpy(&in[32], str, 32u);
        in[64] = 0x02u;
        CHECK(urdos_hmac_sha256(c->ms, 32u, in, 65u, &material[32]));
        memcpy(c->k_mac, material, 16u);
        memcpy(c->kic, &material[16], 16u);
        memcpy(c->kid, &material[32], 16u);
        at = 0u;
        memcpy(&in[at], c->msa_id, 16u);
        at += 16u;
        memcpy(&in[at], c->tnonce, 16u);
        at += 16u;
        in[at++] = tsca;
        in[at++] = 0x04u;
        memcpy(&in[at], csa, 16u);
        at += 16u;
        memcpy(&in[at], unonce, 16u);
        at += 16u;
        in[at++] = c->uca;
        in[at++] = c->uim;
        CHECK(urdos_hmac_sha256(c->k_mac, 16u, in, at, expected));
        CHECK(memcmp(expected, csamac, 16u) == 0);
        at = 0u;
        memcpy(&in[at], csa, 16u);
        at += 16u;
        memcpy(&in[at], unonce, 16u);
        at += 16u;
        in[at++] = c->uca;
        in[at++] = c->uim;
        memcpy(&in[at], csamac, 16u);
        at += 16u;
        CHECK(urdos_hmac_sha256(c->k_mac, 16u, in, at, expected));
        if (wrong_sscmac) {
            expected[0] ^= 0x01u;
        }
        /* The response: Algorithm and integrity, CSA_ID, SSCMAC, and "Endpoint data container size shall be empty". */
        at = 0u;
        sa[at++] = 0x89u;
        sa[at++] = 2u;
        sa[at++] = c->uca;
        sa[at++] = c->uim;
        sa[at++] = 0x8Bu;
        sa[at++] = 16u;
        memcpy(&sa[at], csa, 16u);
        at += 16u;
        sa[at++] = 0x8Du;
        sa[at++] = 16u;
        memcpy(&sa[at], expected, 16u);
        at += 16u;
        sa[at++] = 0x8Eu;
        sa[at++] = 0u;
    }
    k = tlv(more, 0u, 0xA3u, sa, at);
    sw = respond(cmd, n, 0x00u, more, k);
    return sw == 0x9000u;
}

/* The secured Encapsulated Profile (clause 7.5.20.2), integrity only or encrypted; the card's response checked. */
static unsigned secured_profile(client_t *c, uint32_t counter, bool wrong_mac)
{
    uint8_t body[220];
    uint8_t list[160];
    uint8_t plain[160];
    uint8_t seq[3];
    uint8_t mac[8];
    uint8_t text[1u + sizeof(NAME)];
    uint8_t client_profile[32];
    static const uint8_t event = 0x1Bu;
    static const uint8_t devices[2] = { 0x31u, 0x81u };
    size_t at = 0u;
    size_t p = 0u;
    size_t l = 0u;
    size_t where = 0u;
    const uint8_t *v;
    unsigned sw;

    text[0] = 0x04u;
    memcpy(&text[1], NAME, sizeof(NAME));
    memset(client_profile, 0, sizeof(client_profile));
    client_profile[31] = 0x40u;
    client_sequence(seq, 0x02u, counter);
    at = tlv(body, at, 0x99u, &event, 1u);
    at = tlv(body, at, 0x82u, devices, 2u);
    p = tlv(plain, p, 0xA1u, seq, 3u);
    p = tlv(plain, p, 0x8Du, text, sizeof(text));
    p = tlv(plain, p, 0x8Eu, client_profile, sizeof(client_profile));
    if (c->uca == 0x04u) {
        size_t e = encrypt_list(c, plain, p, list);

        at = tlv(body, at, 0xA2u, list, e);
    } else {
        memcpy(&body[at], plain, p);
        at += p;
    }
    /* "the MAC calculated across the comprehension TLVs of the Encapsulated Profile, starting from the event list". */
    cmac8(c, body, at, mac);
    if (wrong_mac) {
        mac[7] ^= 0x01u;
    }
    at = tlv(body, at, 0x60u, mac, 8u);
    sw = envelope(0xD6u, body, at);
    if (sw != 0x9000u && (sw & 0xFF00u) != 0x9100u) {
        return sw;
    }
    /* The response: sequence number of type '11' and the same counter, identity, service list, MAC over the identity. */
    if (c->uca == 0x04u) {
        uint8_t inner[160];
        size_t il;

        v = find(out, out_len - 2u, 0x22u, &l, &where);
        CHECK(v != NULL);
        if (v == NULL) {
            return 0u;
        }
        cmac8(c, &out[where], 2u + l, mac);
        v = find(out, out_len - 2u, 0x60u, &l, NULL);
        CHECK(v != NULL && l == 8u && memcmp(v, mac, 8u) == 0);
        v = find(out, out_len - 2u, 0x22u, &l, &where);
        il = decrypt_list(c, v, l, inner);
        client_sequence(seq, 0x03u, counter);
        CHECK(il >= 5u + 3u + 3u && inner[0] == 0x21u && inner[1] == 3u && memcmp(&inner[2], seq, 3u) == 0);
        CHECK(find(inner, il, 0x0Fu, &l, NULL) != NULL && find(inner, il, 0x12u, &l, NULL) != NULL);
    } else {
        v = find(out, out_len - 2u, 0x21u, &l, NULL);
        client_sequence(seq, 0x03u, counter);
        CHECK(v != NULL && l == 3u && memcmp(v, seq, 3u) == 0);
        v = find(out, out_len - 2u, 0x0Fu, &l, &where);
        CHECK(v != NULL && l == 1u && v[0] == 0x31u);
        cmac8(c, &out[where], 3u, mac);
        v = find(out, out_len - 2u, 0x60u, &l, NULL);
        CHECK(v != NULL && l == 8u && memcmp(v, mac, 8u) == 0);
        CHECK(find(out, out_len - 2u, 0x12u, &l, NULL) != NULL);
    }
    c->envelopes = counter;
    return sw;
}

/* A secured ENVELOPE CONTAINER: an event, or the zero length type that terminates the secure channel. */
static unsigned secured_envelope(client_t *c, uint32_t counter, bool terminate, bool wrong_mac)
{
    uint8_t body[220];
    uint8_t list[160];
    uint8_t plain[160];
    uint8_t seq[3];
    uint8_t mac[8];
    static const uint8_t devices[2] = { 0x31u, 0x81u };
    static const uint8_t type = 0xD6u;
    static const uint8_t activity = 0x04u;
    size_t at = 0u;
    size_t p = 0u;
    size_t l = 0u;
    size_t where = 0u;
    const uint8_t *v;
    unsigned sw;

    client_sequence(seq, 0x02u, counter);
    at = tlv(body, at, 0x82u, devices, 2u);
    p = tlv(plain, p, 0xA1u, seq, 3u);
    if (terminate) {
        p = tlv(plain, p, 0x90u, NULL, 0u);
    } else {
        p = tlv(plain, p, 0x90u, &type, 1u);
        p = tlv(plain, p, 0x82u, devices, 2u);
        p = tlv(plain, p, 0x99u, &activity, 1u);
    }
    if (c->uca == 0x04u) {
        size_t e = encrypt_list(c, plain, p, list);
        size_t from = at;

        at = tlv(body, at, 0xA2u, list, e);
        cmac8(c, &body[from], at - from, mac);
    } else {
        memcpy(&body[at], plain, p);
        cmac8(c, &body[at], p, mac);
        at += p;
    }
    if (wrong_mac) {
        mac[0] ^= 0x80u;
    }
    at = tlv(body, at, 0x60u, mac, 8u);
    sw = envelope(0xDEu, body, at);
    if (sw != 0x9000u) {
        return sw;
    }
    /* "Response parameters/data in case of integrity protection only": the sequence number, the list (empty), the MAC. */
    if (c->uca == 0x04u) {
        v = find(out, out_len - 2u, 0x22u, &l, &where);
        CHECK(v != NULL);
        if (v != NULL) {
            uint8_t inner[160];
            size_t il = decrypt_list(c, v, l, inner);

            cmac8(c, &out[where], 2u + l, mac);
            client_sequence(seq, 0x03u, counter);
            CHECK(il == 5u && inner[0] == 0x21u && inner[1] == 3u && memcmp(&inner[2], seq, 3u) == 0);
        }
    } else {
        v = find(out, out_len - 2u, 0x21u, &l, &where);
        client_sequence(seq, 0x03u, counter);
        CHECK(v != NULL && l == 3u && memcmp(v, seq, 3u) == 0);
        cmac8(c, &out[where], 5u, mac);
    }
    v = find(out, out_len - 2u, 0x60u, &l, NULL);
    CHECK(v != NULL && l == 8u && memcmp(v, mac, 8u) == 0);
    c->envelopes = counter;
    return sw;
}

/* A secured COMMAND CONTAINER fetched, checked, and answered with a secured terminal response. */
static unsigned secured_command(client_t *c, unsigned sw, uint8_t expect_type, uint8_t expect_qualifier, bool wrong_counter)
{
    uint8_t cmd[300];
    uint8_t plain[160];
    uint8_t more[200];
    uint8_t list[160];
    uint8_t seq[3];
    uint8_t mac[8];
    size_t n = fetch(sw, cmd);
    size_t l = 0u;
    size_t where = 0u;
    size_t p = 0u;
    size_t at = 0u;
    size_t il;
    const uint8_t *v;
    const uint8_t *m;
    uint8_t inner[160];

    v = find(cmd, n, 0x01u, &l, NULL);
    CHECK(v != NULL && v[1] == 0x72u);
    m = find(cmd, n, 0x60u, &l, &where);
    CHECK(m != NULL && l == 8u);
    if (m == NULL) {
        return 0u;
    }
    if (c->uca == 0x04u) {
        size_t lw = 0u;

        v = find(cmd, n, 0x22u, &l, &lw);
        CHECK(v != NULL);
        if (v == NULL) {
            return 0u;
        }
        cmac8(c, &cmd[lw], 2u + l + ((cmd[lw + 1u] == 0x81u) ? 1u : 0u), mac);
        il = decrypt_list(c, v, l, inner);
    } else {
        size_t sw_at = 0u;

        v = find(cmd, n, 0x21u, &l, &sw_at);
        CHECK(v != NULL);
        if (v == NULL) {
            return 0u;
        }
        cmac8(c, &cmd[sw_at], where - sw_at, mac);
        il = where - sw_at;
        memcpy(inner, &cmd[sw_at], il);
    }
    CHECK(memcmp(mac, m, 8u) == 0);
    /* "The UICC shall increment the command counter before issuing a secured encapsulated command." */
    client_sequence(seq, 0x00u, c->commands + 1u);
    CHECK(il > 5u && (inner[0] & 0x7Fu) == 0x21u && inner[1] == 3u && memcmp(&inner[2], seq, 3u) == 0);
    c->commands++;
    v = find(&inner[5], il - 5u, 0x01u, &l, NULL);
    CHECK(v != NULL && l == 3u && v[1] == expect_type && v[2] == expect_qualifier);
    /* The terminal response, secured: sequence number of type '01' and the same counter, the inner results, MAC. */
    client_sequence(seq, 0x01u, wrong_counter ? c->commands + 1u : c->commands);
    p = tlv(plain, p, 0xA1u, seq, 3u);
    {
        uint8_t details[3];
        static const uint8_t devices[2] = { 0x31u, 0x81u };
        static const uint8_t ok = 0x00u;

        memcpy(details, v, 3u);
        p = tlv(plain, p, 0x81u, details, 3u);
        p = tlv(plain, p, 0x82u, devices, 2u);
        p = tlv(plain, p, 0x83u, &ok, 1u);
    }
    if (c->uca == 0x04u) {
        size_t e = encrypt_list(c, plain, p, list);

        at = tlv(more, at, 0xA2u, list, e);
        cmac8(c, more, at, mac);
    } else {
        memcpy(more, plain, p);
        at = p;
        cmac8(c, more, at, mac);
    }
    at = tlv(more, at, 0x60u, mac, 8u);
    return respond(cmd, n, 0x00u, more, at);
}

static void test_ecat_secured_mode(uint8_t tsca)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    client_t c;
    const uint8_t *answer;
    uint8_t answer_len = 0u;
    unsigned sw;
    static const uint8_t text[] = { 0x8D, 0x06, 0x04, 'H', 'e', 'l', 'l', 'o' };

    setup(true, true);
    event_list(0x9100u | card.proactive.len, true);
    CHECK(secure_setup(&c, tsca, false));
    CHECK_EQ_U(card.ecat->client[0].secure, URDOS_ECAT_PROFILE_AWAITED);
    /* The first secured message must be the Encapsulated Profile: a wrong MAC is refused, the channel stays. */
    CHECK_EQ_U(secured_profile(&c, 1u, true), 0x6982);
    CHECK_EQ_U(secured_profile(&c, 1u, false), 0x9000);
    CHECK_EQ_U(card.ecat->client[0].secure, URDOS_ECAT_ACTIVE);
    /* The same counter again, a replay; a lower one too. */
    CHECK_EQ_U(secured_profile(&c, 1u, false), 0x6982);
    /* A secured COMMAND CONTAINER (DISPLAY TEXT), and its secured terminal response. */
    CHECK(urdos_ecat_command(&card, 0x31u, 0x21u, 0x80u, 0x02u, text, sizeof(text)));
    sw = secured_command(&c, run_hex("80F2000C"), 0x21u, 0x80u, false);
    CHECK_EQ_U(sw, 0x9000);
    CHECK(urdos_ecat_answer(&card, 0x31u, &answer, &answer_len));
    CHECK(answer_len == 5u + 4u + 3u && (answer[0] & 0x7Fu) == 0x01u);
    /* A terminal response with another counter than its command's: not taken. */
    CHECK(urdos_ecat_command(&card, 0x31u, 0x21u, 0x80u, 0x02u, text, sizeof(text)));
    CHECK_EQ_U(secured_command(&c, run_hex("80F2000C"), 0x21u, 0x80u, true), 0x9000);
    CHECK(!urdos_ecat_answer(&card, 0x31u, &answer, &answer_len));
    /* Secured ENVELOPE CONTAINER: taken; a wrong MAC, a replayed counter, and one in clear are refused. */
    CHECK_EQ_U(secured_envelope(&c, 2u, false, false), 0x9000);
    CHECK_EQ_U(secured_envelope(&c, 3u, false, true), 0x6982);
    CHECK_EQ_U(secured_envelope(&c, 2u, false, false), 0x6982);
    /*
     * Row A154: a counter with bits in 22 to 17, which byte 3 carries in b6 to b1 under the command type
     * indicator in b8 b7 (TS 102 223 v18.3 clause 8.98, the figure "Coding of byte 3" on page 200 of the PDF). The
     * envelope's '10' with counter '2A BC DE' is 'AA BC DE', the response's '11' is 'EA BC DE': the octets of the figure,
     * held here against the client's coder before it is used, both ways. A lower counter whose low 16 bits are higher is
     * a replay: the six bits count.
     */
    {
        static const uint8_t envelope_seq[3] = { 0xAAu, 0xBCu, 0xDEu };
        static const uint8_t response_seq[3] = { 0xEAu, 0xBCu, 0xDEu };
        static const uint8_t command_seq[3] = { 0x2Au, 0xBCu, 0xDEu };
        static const uint8_t terminal_seq[3] = { 0x6Au, 0xBCu, 0xDEu };
        uint8_t seq[3];

        client_sequence(seq, 0x02u, 0x2ABCDEu);
        CHECK(memcmp(seq, envelope_seq, 3u) == 0);
        client_sequence(seq, 0x03u, 0x2ABCDEu);
        CHECK(memcmp(seq, response_seq, 3u) == 0);
        client_sequence(seq, 0x00u, 0x2ABCDEu);
        CHECK(memcmp(seq, command_seq, 3u) == 0);
        client_sequence(seq, 0x01u, 0x2ABCDEu);
        CHECK(memcmp(seq, terminal_seq, 3u) == 0);
        CHECK_EQ_U(secured_envelope(&c, 0x2ABCDEu, false, false), 0x9000);
        CHECK_EQ_U(c.envelopes, 0x2ABCDEu);
        CHECK_EQ_U(secured_envelope(&c, 0x29FFFFu, false, false), 0x6982);
        CHECK_EQ_U(secured_envelope(&c, 0x2ABCDEu, false, false), 0x6982);
        CHECK_EQ_U(secured_envelope(&c, 0x2B0000u, false, false), 0x9000);
        /* The card's command counter at '2A BC DD': its next command carries '2A BC DE', its terminal response '6A BC DE' is taken. */
        card.ecat->client[0].commands = 0x2ABCDDu;
        c.commands = 0x2ABCDDu;
        CHECK(urdos_ecat_command(&card, 0x31u, 0x21u, 0x80u, 0x02u, text, sizeof(text)));
        CHECK_EQ_U(secured_command(&c, run_hex("80F2000C"), 0x21u, 0x80u, false), 0x9000);
        CHECK_EQ_U(c.commands, 0x2ABCDEu);
        CHECK_EQ_U(card.ecat->client[0].commands, 0x2ABCDEu);
        CHECK(urdos_ecat_answer(&card, 0x31u, &answer, &answer_len));
    }
    {
        uint8_t body[20];
        size_t at = 0u;
        static const uint8_t devices[2] = { 0x31u, 0x81u };
        static const uint8_t type = 0xD6u;

        at = tlv(body, at, 0x82u, devices, 2u);
        at = tlv(body, at, 0x90u, &type, 1u);
        CHECK_EQ_U(envelope(0xDEu, body, at), 0x6982);
    }
    /* Termination by the UICC: ENCAPSULATED SESSION CONTROL "close Master and Connection SA" in a secured container (12.5). */
    CHECK(urdos_ecat_end(&card, 0x31u));
    CHECK_EQ_U(secured_command(&c, run_hex("80F2000C"), 0x73u, 0x04u, false) & 0xFF00u, 0x9100);
    CHECK_EQ_U(card.ecat->client[0].secure, URDOS_ECAT_PLAIN);
    /* Then the end of the session, outside the channel. */
    {
        uint8_t cmd[300];
        size_t n = fetch(0x9100u | card.proactive.len, cmd);
        size_t l = 0u;
        const uint8_t *v = find(cmd, n, 0x01u, &l, NULL);

        CHECK(v != NULL && v[1] == 0x73u && v[2] == 0x00u);
        CHECK_EQ_U(respond(cmd, n, 0x00u, NULL, 0u), 0x9000);
        CHECK_EQ_U(card.ecat->client[0].id, 0);
    }
    /* Again, terminated by the client this time: the session stays (Annex U), and a new channel can follow. */
    CHECK(secure_setup(&c, tsca, false));
    CHECK_EQ_U(secured_profile(&c, 1u, false), 0x9000);
    CHECK_EQ_U(secured_envelope(&c, 2u, true, false), 0x9000);
    CHECK_EQ_U(card.ecat->client[0].secure, URDOS_ECAT_PLAIN);
    CHECK_EQ_U(card.ecat->client[0].id, 0x31);
    /* An SSCMAC that fails: no channel. */
    {
        uint8_t body[200];
        size_t n = registration(0x19u, 0x31u, true, body);

        CHECK_EQ_U(envelope(0xD6u, body, n), 0x9000);
    }
    urdos_toolkit_applications = saved;
}

static void test_ecat_secured(void)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    client_t c;

    test_ecat_secured_mode(0x00u);
    test_ecat_secured_mode(0x04u);
    /* An SSCMAC that fails ends the setup (clause 7.3); a client whose name has no key gets no channel at all. */
    setup(true, true);
    event_list(0x9100u | card.proactive.len, true);
    CHECK(secure_setup(&c, 0x04u, true));
    CHECK_EQ_U(card.ecat->client[0].secure, URDOS_ECAT_PLAIN);
    setup(true, false);
    event_list(0x9100u | card.proactive.len, true);
    {
        uint8_t body[200];
        size_t n = registration(0x1Bu, 0x82u, false, body);

        CHECK_EQ_U(envelope(0xD6u, body, n), 0x9000);
        CHECK_EQ_U(card.ecat->client[0].secure, URDOS_ECAT_PLAIN);
        CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    }
    /* Without the eCAT application in the build, an Envelope Container is "not supported" as before. */
    urdos_toolkit_applications = saved;
    fresh();
    {
        static const uint8_t body[] = { 0x82, 0x02, 0x31, 0x81, 0x90, 0x00 };

        CHECK_EQ_U(envelope(0xDEu, body, sizeof(body)), 0x6A81);
    }
}

void test_ecat(void);
void test_ecat(void)
{
    test_ecat_tables();
    test_ecat_plain();
    test_ecat_secured();
}
