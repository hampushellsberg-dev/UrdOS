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
 * UrdOS tests: PUT KEY and GET DATA of a profile's security domain (core/src/sd_cmd.c), called directly with the
 * urdos_sd_call each transport fills in. The outside reference is pySim's GlobalPlatform code: it wrote the PUT KEY
 * data fields and the GET DATA responses in tests/vectors/sd_cmd.inc (tools/vectors/sd_cmd.py). The seven cases of
 * TS 103 481 v16.6 clause 6.5 that need no applet (6.5.5.1, 6.5.5.2, 6.5.5.4 to 6.5.5.6, 6.5.7.1, 6.5.7.2) are sent as
 * the commands their steps carry, the PUT KEY in the format TS 102 226 v19 clause 8.2.1.5.1 gives (the document's
 * Annex C.1 codings are a misprint). Every refusal is held to leave the
 * storage as it was, octet for octet: the card commits a command's transaction whatever its status word.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/applet_rt.h"
#include "urdos/crypto.h"
#include "urdos/platform.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"
#include "../core/src/sd_key.h"
#include "../core/src/sd_status_check.h"
#include "vectors/sd_cmd.inc"

#define IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD)
#define LEVEL_SESSION (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC)

/* What the transport's Key-DEK callback is asked, and how it answers (what each transport does). */
typedef struct {
    urdos_sd_transport transport;
    uint8_t domain;
    uint8_t key_domain;
    uint8_t key_version;
    unsigned calls;
    uint8_t last_version;
    bool refuse;
    /* SCP03: the session's Key-DEK, as INITIALIZE UPDATE found it (a PUT KEY may replace that set). */
    uint8_t session_dek[URDOS_SD_KEY_MAX];
    uint8_t session_dek_len;
} dek_ctx;

static dek_ctx dek;
static urdos_sd_call call;
static uint8_t answer[URDOS_RESPONSE_MAX];
static urdos_response resp;
static uint8_t before[TEST_STORAGE_SIZE];

/*
 * SCP03: the session's Key-DEK, the key '03' of the key set the session was initiated with as it was then, whatever the
 * version asked (UICC Configuration v2.0 page 25). SCP80: key '03' of the version asked, in the domain the packet's keys are of when
 * it is the packet's version, else in the domain addressed (TS 102 226 v19 clause 8.2.1.5.0).
 */
static bool test_decrypt(void *ctx, uint8_t version, uint8_t *data, size_t len)
{
    dek_ctx *c = ctx;
    urdos_sd_keyset set;
    bool ok;

    c->calls++;
    c->last_version = version;
    if (c->refuse) {
        return false;
    }
    memset(&set, 0, sizeof(set));
    if (c->transport == URDOS_SD_BY_SCP03) {
        urdos_scp03_keys keys;

        memset(&keys, 0, sizeof(keys));
        keys.len = c->session_dek_len;
        memcpy(keys.dek, c->session_dek, sizeof(keys.dek));
        ok = urdos_scp03_decrypt_sensitive(&keys, data, len);
        urdos_wipe(&keys, sizeof(keys));
    } else {
        uint8_t owner = (version == c->key_version) ? c->key_domain : c->domain;

        /* An AES Key-DEK in CBC, or a triple DES one in ECB (TS 102 226 v12.0.0 clause 8.2.1.5). */
        ok = urdos_sd_keyset_read(card.fs, owner, version, &set) &&
             ((set.keys[2].type == URDOS_SD_AES_TYPE && len % 16u == 0u && urdos_aes_cbc(set.keys[2].data, set.keys[2].len, true, data, len, data)) ||
              (set.keys[2].type == URDOS_SD_DES_TYPE && urdos_tdea_ecb(set.keys[2].data, set.keys[2].len, true, data, len, data)));
    }
    urdos_wipe(&set, sizeof(set));
    return ok;
}

static void set_call(urdos_sd_transport transport, uint8_t domain, uint8_t key_domain, uint8_t key_version)
{
    memset(&dek, 0, sizeof(dek));
    dek.transport = transport;
    dek.domain = domain;
    dek.key_domain = key_domain;
    dek.key_version = key_version;
    if (transport == URDOS_SD_BY_SCP03) {
        urdos_sd_keyset set;

        if (urdos_sd_keyset_read(card.fs, key_domain, key_version, &set)) {
            dek.session_dek_len = set.keys[2].len;
            memcpy(dek.session_dek, set.keys[2].data, sizeof(dek.session_dek));
        }
        urdos_wipe(&set, sizeof(set));
    }
    memset(&call, 0, sizeof(call));
    call.transport = transport;
    call.domain = domain;
    call.key_domain = key_domain;
    call.key_version = key_version;
    /* A secured packet whose checksum verified is AUTHENTICATED too, as core/src/rfm.c sets it (GPCS v2.4 Table 11-2). */
    call.level = (transport == URDOS_SD_BY_SCP03) ? LEVEL_SESSION : (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION);
    call.decrypt_sensitive = test_decrypt;
    call.ctx = &dek;
    call.response_room = URDOS_RESPONSE_MAX;
}

/* A card on the image of this assignment, its command's transaction begun, the call of an SCP03 session to the MNO-SD. */
static void fresh_sd(void)
{
    fresh_with(IMAGE);
    test_work_begins();
    set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x30u);
}

static unsigned put_key_raw(uint8_t cla, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    urdos_command cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = cla;
    cmd.ins = 0xD8u;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.data = (len > 0u) ? data : NULL;
    cmd.data_len = (uint16_t)len;
    memset(answer, 0xEEu, sizeof(answer));
    resp.buf = answer;
    resp.len = 0xFFFFu;
    return urdos_sd_put_key(&card, &call, &cmd, &resp);
}

static unsigned put_key(uint8_t p1, uint8_t p2, const char *hex)
{
    uint8_t data[255];
    size_t len = hex_bytes(hex, data, sizeof(data));

    return put_key_raw(0x80u, p1, p2, data, len);
}

static unsigned get_data_raw(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    urdos_command cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = cla;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.data = (len > 0u) ? data : NULL;
    cmd.data_len = (uint16_t)len;
    memset(answer, 0xEEu, sizeof(answer));
    resp.buf = answer;
    resp.len = 0xFFFFu;
    return urdos_sd_get_data(&card, &call, &cmd, &resp);
}

static unsigned get_data(uint8_t p1, uint8_t p2)
{
    return get_data_raw(0x80u, 0xCAu, p1, p2, NULL, 0u);
}

static bool answer_is(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t len = hex_bytes(hex, want, sizeof(want));

    return resp.len == len && memcmp(answer, want, len) == 0;
}

static bool key_is(uint8_t domain, uint8_t version, uint8_t id, uint8_t len, const char *hex)
{
    urdos_sd_keyset set;
    uint8_t want[URDOS_SD_KEY_MAX];
    bool ok = urdos_sd_keyset_read(card.fs, domain, version, &set) && hex_bytes(hex, want, sizeof(want)) == len
              && set.keys[id - 1u].type == URDOS_SD_AES_TYPE && set.keys[id - 1u].len == len
              && memcmp(set.keys[id - 1u].data, want, len) == 0;

    urdos_wipe(&set, sizeof(set));
    return ok;
}

static void snapshot(void)
{
    memcpy(before, test_store.bytes, sizeof(before));
}

static bool unchanged(void)
{
    return memcmp(before, test_store.bytes, sizeof(before)) == 0;
}

/* A refusal: its status, no response data, and the storage as it was. */
#define REFUSED(expr, sw)                \
    do {                                 \
        snapshot();                      \
        CHECK_EQ_U((expr), (sw));        \
        CHECK_EQ_U(resp.len, 0u);        \
        CHECK(unchanged());              \
    } while (0)

/* ---- the seven cases of TS 103 481 v16.6 clause 6.5 that need no applet ---- */

/*
 * 6.5.5.4 to 6.5.5.6 (pages 107, 108): PUT KEY of a new key set of three AES keys of 16, 24 (padding of any value) and 32
 * octets to the ISD, "The encrypting key to be used is the DEK of the same Key Version Number (KVN) as the KIc and KID
 * in the Command Packet", expected 'KVN KeyCheckValue1 KeyCheckValue2 KeyCheckValue3' with '90 00' (the '02' before it
 * counts the PUT KEY and its GET RESPONSE, the secured packet's). The packet's key version is '02', its DEK of 32 octets
 * (clause 4.5.2); the new versions '03', '04', '05' are "not already in use" (Annex C.1).
 */
static void put_key_aes(size_t first, size_t last)
{
    static const struct {
        const char *data;
        const char *expected;
        uint8_t kvn;
        uint8_t len;
        uint8_t mac;
        const char *keys[3];
    } rows[] = {
        { PK_ETSI16_DATA, PK_ETSI16_RESPONSE, 0x03u, 16u, 8u, { SD_K16_1, SD_K16_2, SD_K16_3 } },
        { PK_ETSI24_DATA, PK_ETSI24_RESPONSE, 0x04u, 24u, 8u, { SD_K24_1, SD_K24_2, SD_K24_3 } },
        { PK_ETSI32_DATA, PK_ETSI32_RESPONSE, 0x05u, 32u, 4u, { SD_K32_1, SD_K32_2, SD_K32_3 } },
    };
    size_t r;
    uint8_t id;

    for (r = first; r <= last && r < sizeof(rows) / sizeof(rows[0]); r++) {
        urdos_sd_keyset set;

        fresh_sd();
        set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
        CHECK(!urdos_sd_keyset_present(card.fs, 0u, rows[r].kvn));
        CHECK_EQ_U(put_key(0x00u, 0x81u, rows[r].data), 0x9000u);
        CHECK(answer_is(rows[r].expected));
        CHECK_EQ_U(dek.last_version, 0x02u);
        CHECK_EQ_U(dek.calls, 3u);
        for (id = 1u; id <= 3u; id++) {
            CHECK(key_is(0u, rows[r].kvn, id, rows[r].len, rows[r].keys[id - 1u]));
        }
        /* TS 102 226 v19 clause 8.2.1.5.1: the length of the MAC goes with key '02' alone. */
        CHECK(urdos_sd_keyset_read(card.fs, 0u, rows[r].kvn, &set));
        CHECK_EQ_U(set.keys[1].mac_len, rows[r].mac);
        CHECK_EQ_U(set.keys[0].mac_len, 0u);
        CHECK_EQ_U(set.keys[2].mac_len, 0u);
        CHECK(memcmp(set.counter, "\0\0\0\0\0", URDOS_SD_COUNTER) == 0);
        urdos_wipe(&set, sizeof(set));
        test_work_ends();
    }
}

/* One function per case, named after its clause (tests/test_ts103481_table.py): keys of 16, 24 and 32 octets. */
static void case_6_5_5_4(void)
{
    put_key_aes(0u, 0u);
}

static void case_6_5_5_5(void)
{
    put_key_aes(1u, 1u);
}

static void case_6_5_5_6(void)
{
    put_key_aes(2u, 2u);
}

/* A triple DES key ('80', whatever the PUT KEY coded) of this length and value at this place. */
static bool des_key_is(uint8_t version, uint8_t id, uint8_t len, const char *hex)
{
    urdos_sd_keyset set;
    uint8_t want[URDOS_SD_KEY_MAX];
    bool ok = urdos_sd_keyset_read(card.fs, 0u, version, &set) && hex_bytes(hex, want, sizeof(want)) == len &&
              set.keys[id - 1u].type == URDOS_SD_DES_TYPE && set.keys[id - 1u].len == len && set.keys[id - 1u].mac_len == 0u &&
              memcmp(set.keys[id - 1u].data, want, len) == 0;

    urdos_wipe(&set, sizeof(set));
    return ok;
}

/* A vector's data with one octet changed. */
static size_t changed(const char *hex, size_t at, uint8_t value, uint8_t *data, size_t room)
{
    size_t len = hex_bytes(hex, data, room);

    if (at < len) {
        data[at] = value;
    }
    return len;
}

/*
 * 6.5.5.1 and 6.5.5.2 (pages 106, 107): new triple DES keys of 16 and 24 octets ("The ISD DEK key
 * which is to be used is either a 3DES key ... or an AES key"). Register page UX-38: under the AES
 * Key-DEK of version '02' in the "key data value" of TS 102 226 v12.0.0 clause 8.2.1.5.1, and coded
 * '82' as Annex C.1 writes them, ciphered whole in ECB under the triple DES Key-DEK of the set just
 * made (clause 8.2.1.5). The answer is '02 90 00' with the version and three check values (GPCS
 * v2.4 clause B.8), of tools/vectors/sd_cmd.py. 6.5.5.1 (keys of 16) and 6.5.5.2 (keys of 24) each
 * its own function, as the verdict table names them; the refusals of both in case_6_5_5_des.
 */
static void des_keys(uint8_t key_len)
{
    static const struct {
        const char *data;
        const char *expected;
        uint8_t dek;
        uint8_t kvn;
        uint8_t len;
        const char *keys[3];
    } rows[] = {
        { PK_DES16_DATA, PK_DES16_RESPONSE, 0x02u, 0x0Au, 16u, { SD_D16_1, SD_D16_2, SD_D16_3 } },
        { PK_DES24_DATA, PK_DES24_RESPONSE, 0x02u, 0x0Bu, 24u, { SD_D24_1, SD_D24_2, SD_D24_3 } },
        { PK_DES82_16_DATA, PK_DES82_16_RESPONSE, 0x0Au, 0x0Cu, 16u, { SD_E16_1, SD_E16_2, SD_E16_3 } },
        { PK_DES82_24_DATA, PK_DES82_24_RESPONSE, 0x0Bu, 0x0Du, 24u, { SD_E24_1, SD_E24_2, SD_E24_3 } },
    };
    size_t r;
    uint8_t id;
    unsigned taken = 0u;

    fresh_sd();
    for (r = 0u; r < sizeof(rows) / sizeof(rows[0]); r++) {
        if (rows[r].len != key_len) {
            continue;
        }
        taken++;
        set_call(URDOS_SD_BY_SCP80, 0u, 0u, rows[r].dek);
        CHECK_EQ_U(put_key(0x00u, 0x81u, rows[r].data), 0x9000u);
        CHECK(answer_is(rows[r].expected));
        CHECK_EQ_U(dek.last_version, rows[r].dek);
        CHECK_EQ_U(dek.calls, 3u);
        for (id = 1u; id <= 3u; id++) {
            CHECK(des_key_is(rows[r].kvn, id, rows[r].len, rows[r].keys[id - 1u]));
        }
    }
    /* Two rows each: under the AES Key-DEK of '02', then under the triple DES Key-DEK of the set the first made. */
    CHECK_EQ_U(taken, 2u);
    if (key_len == 16u) {
        /* The triple DES Key-DEK of '0A' deciphers no AES key (6.5.5.4's keys), before anything is deciphered. */
        set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x0Au);
        REFUSED(put_key(0x00u, 0x81u, PK_ETSI16_DATA), 0x6A80u);
        CHECK_EQ_U(dek.calls, 0u);
    }
    test_work_ends();
}

/* 6.5.5.1 (page 106): PUT KEY, new triple DES keys of two keys (16 octets). */
static void case_6_5_5_1(void)
{
    des_keys(16u);
}

/* 6.5.5.2 (page 107): PUT KEY, new triple DES keys of three keys (24 octets). */
static void case_6_5_5_2(void)
{
    des_keys(24u);
}

/* The refusals of triple DES keys in PUT KEY, each on a fresh card: nothing written, no answer. */
static void case_6_5_5_des(void)
{
    uint8_t data[255];
    size_t len;

    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    /* Single DES (SP 800-67 Rev. 2 clause 3.1: K1 = K2), its check value true: refused once deciphered. */
    REFUSED(put_key(0x00u, 0x01u, PK_DES_SINGLE_DATA), 0x6A80u);
    CHECK_EQ_U(dek.calls, 1u);
    /* A check value that does not hold (its last octet changed). */
    len = changed(PK_DES16_DATA, 1u + 2u + 17u + 3u, 0x00u, data, sizeof(data));
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6982u);
    /* A DES key at an SCP03 version: refused before anything is deciphered. */
    dek.calls = 0u;
    len = changed(PK_DES16_DATA, 0u, 0x31u, data, sizeof(data));
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    CHECK_EQ_U(dek.calls, 0u);
    /* The DAP set '11' takes its key '02' alone as DES (TS 102 226 v12.0.0 clause 8.2.1.3.2.2.3), not its key '01'. */
    len = changed(PK_DES16_DATA, 0u, 0x11u, data, sizeof(data));
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    CHECK_EQ_U(dek.calls, 0u);
    /* A key length of 8 (single DES) in the key data value. */
    len = changed(PK_DES16_DATA, 3u, 0x08u, data, sizeof(data));
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    /* 24 octets ciphered whole cannot come from the AES Key-DEK of '02' (its CBC takes blocks of 16). */
    len = changed(PK_DES82_24_DATA, 0u, 0x0Du, data, sizeof(data));
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6985u);
    /* '82' outside a secured packet's key set is what GPCS v2.4 Table 11-16 says, reserved: an SCP03 version refuses it. */
    len = changed(PK_DES82_16_DATA, 0u, 0x32u, data, sizeof(data));
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    test_work_ends();
}

/* The answer of 'FF21' as TS 102 226 v19 clause 8.2.1.7.2 has it, with the room of the file system as '82'. */
static bool card_resources_is(const char *head, uint32_t free_octets)
{
    char text[64];
    static const char digits[] = "0123456789ABCDEF";
    size_t n = strlen(head);
    unsigned i;

    memcpy(text, head, n);
    memcpy(&text[n], "8101008204", 10u);
    n += 10u;
    for (i = 0u; i < 8u; i++) {
        text[n++] = digits[(free_octets >> (28u - 4u * i)) & 0x0Fu];
    }
    memcpy(&text[n], "830400000000", 13u);
    return answer_is(text);
}

/*
 * 6.5.7.1 (page 109): GET DATA '80 CA 00 66 00', '80 CA 00 E0 00' and '80 CA FF 21 00' to the ISD, each answer
 * starting '90 00' ('01' counts the command) and holding tag '66', tag 'E0', and 'FF 21' with '81', '82' and '83'.
 */
static void case_6_5_7_1(void)
{
    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    CHECK_EQ_U(get_data(0x00u, 0x66u), 0x9000u);
    /* A build without the applet runtime writes no '65' and no '66' in the issuer's '73' (register page UD-24). */
    CHECK(answer_is(urdos_applet_rt_built() ? GD_66_ISSUER : GD_66_ISSUER_NO_RUNTIME));
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x9000u);
    CHECK(answer_is(GD_E0_MNO_SD));
    CHECK_EQ_U(get_data(0xFFu, 0x21u), 0x9000u);
    CHECK(card_resources_is("FF210F", urdos_fs_room(card.fs)));
    test_work_ends();
}

/*
 * 6.5.7.2 (page 110): GET DATA '80 CA 00 E0 00' to an Application Provider SD reached by its own TAR: the first
 * supplementary domain of the image, with an SCP03 key set of its own, and the third, with none ('E0 00', CIC v2.1
 * clause 5.5.2.2).
 */
static void case_6_5_7_2(void)
{
    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 1u, 1u, 0x01u);
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x9000u);
    CHECK(answer_is(GD_E0_SSD1));
    set_call(URDOS_SD_BY_SCP80, 3u, 0u, 0x02u);
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x9000u);
    CHECK(answer_is("E000"));
    test_work_ends();
}

/* ---- PUT KEY against pySim's encoder ---- */

static void test_put_key_gp(void)
{
    static const struct {
        const char *data;
        const char *expected;
        uint8_t kvn;
        uint8_t len;
        const char *keys[3];
    } rows[] = {
        { PK_GP16_DATA, PK_GP16_RESPONSE, 0x31u, 16u, { SD_K16_1, SD_K16_2, SD_K16_3 } },
        { PK_GP24_DATA, PK_GP24_RESPONSE, 0x32u, 24u, { SD_K24_1, SD_K24_2, SD_K24_3 } },
        { PK_GP32_DATA, PK_GP32_RESPONSE, 0x33u, 32u, { SD_K32_1, SD_K32_2, SD_K32_3 } },
        { PK_GP16_LENGTH_DATA, PK_GP16_LENGTH_RESPONSE, 0x34u, 16u, { SD_K16_1, SD_K16_2, SD_K16_3 } },
    };
    size_t r;
    uint8_t id;

    for (r = 0u; r < sizeof(rows) / sizeof(rows[0]); r++) {
        fresh_sd();
        CHECK_EQ_U(put_key(0x00u, 0x81u, rows[r].data), 0x9000u);
        CHECK(answer_is(rows[r].expected));
        CHECK_EQ_U(dek.calls, 3u);
        CHECK_EQ_U(dek.last_version, 0x30u);
        for (id = 1u; id <= 3u; id++) {
            CHECK(key_is(0u, rows[r].kvn, id, rows[r].len, rows[r].keys[id - 1u]));
        }
        test_work_ends();
    }
    /* GPCS v2.4 clause 11.8.2.3.3: "the Key Information Data which may later be returned by the GET DATA command shall be updated". */
    fresh_sd();
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x9000u);
    CHECK(answer_is(GD_E0_AFTER_GP16));
    test_work_ends();
    /* An SCP03 key set made in a secured packet: the format of the target, under the packet's DEK (UICC-C page 25). */
    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP_IN_PACKET_DATA), 0x9000u);
    CHECK(answer_is(PK_GP_IN_PACKET_RESPONSE));
    CHECK_EQ_U(dek.last_version, 0x02u);
    CHECK(key_is(0u, 0x37u, 3u, 16u, SD_K16_3));
    test_work_ends();
}

/* A set replaced whole at its version, then moved to another, then single keys added (GPCS v2.4 clause 11.8.1). */
static void test_put_key_replace(void)
{
    static const uint8_t counter[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0x12u, 0x34u };
    urdos_sd_keyset set;
    uint8_t id;

    /* SCP03 '30': the Sequence Counter "shall be reset" (CIC v2.1 clause 5.11.2.1). */
    fresh_sd();
    CHECK(urdos_sd_counter_write(card.fs, 0u, 0x30u, counter));
    CHECK_EQ_U(put_key(0x30u, 0x81u, PK_GP_REPLACE_DATA), 0x9000u);
    CHECK(answer_is(PK_GP_REPLACE_RESPONSE));
    CHECK(key_is(0u, 0x30u, 1u, 16u, SD_R16_1) && key_is(0u, 0x30u, 2u, 16u, SD_R16_2) && key_is(0u, 0x30u, 3u, 16u, SD_R16_3));
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x30u, &set));
    CHECK(memcmp(set.counter, "\0\0\0\0\0", URDOS_SD_COUNTER) == 0);
    test_work_ends();

    /* Moved to '35' whole: '30' is no key set any more, and its keys are gone from the store. */
    fresh_sd();
    CHECK_EQ_U(put_key(0x30u, 0x81u, PK_GP_MOVE_DATA), 0x9000u);
    CHECK(answer_is(PK_GP_MOVE_RESPONSE));
    CHECK(key_is(0u, 0x35u, 1u, 16u, SD_R16_1) && key_is(0u, 0x35u, 3u, 16u, SD_R16_3));
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x30u));
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x30u, &set));
    for (id = 0u; id < URDOS_SD_KEYS; id++) {
        CHECK_EQ_U(set.keys[id].type, 0u);
        CHECK_EQ_U(set.keys[id].data[0] | set.keys[id].data[15], 0u);
    }
    /* The moved set is the domain's Default Key Set now ('D5'), and P1 '30' finds nothing. */
    CHECK_EQ_U(get_data(0x00u, 0xD5u), 0x9000u);
    CHECK(answer_is("D50135"));
    REFUSED(put_key(0x30u, 0x81u, PK_GP_REPLACE_DATA), 0x6A88u);
    /* A set made again at the version left empty takes the old object: no room asked for. */
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP_REPLACE_DATA), 0x9000u);
    CHECK(key_is(0u, 0x30u, 2u, 16u, SD_R16_2));
    test_work_ends();

    /*
     * CIC-01: the Default Key Set of CIC v2.1 clause 3.2.5.4: with '31' there, '30' (the
     * default, the first loaded) moved to '35' makes '35' the default ("The new Key Set (with
     * the new KVN) becomes the new Default Key Set"), and a set made at '30' again leaves it so.
     */
    fresh_sd();
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    CHECK_EQ_U(put_key(0x30u, 0x81u, PK_GP_MOVE_DATA), 0x9000u);
    CHECK_EQ_U(get_data(0x00u, 0xD5u), 0x9000u);
    CHECK(answer_is("D50135"));
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP_REPLACE_DATA), 0x9000u);
    CHECK_EQ_U(get_data(0x00u, 0xD5u), 0x9000u);
    CHECK(answer_is("D50135"));
    test_work_ends();

    /* A move of part of a set: CIC v2.1 clause 3.2.5.4 "a complete Key Set shall be loaded, otherwise ... '6985'". */
    fresh_sd();
    {
        uint8_t data[255];
        size_t len = hex_bytes(PK_GP_MOVE_DATA, data, sizeof(data));

        /* The first key alone: the version, then one key data field of 1 + 1 + 16 + 1 + 3 octets. */
        CHECK(len == 67u);
        REFUSED(put_key_raw(0x80u, 0x30u, 0x01u, data, 23u), 0x6985u);
    }
    test_work_ends();

    /* SCP80 '02': key '01' replaced under its own DEK ('02', the changed keys' version); the replay counter kept. */
    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    CHECK(urdos_sd_counter_write(card.fs, 0u, 0x02u, counter));
    CHECK_EQ_U(put_key(0x02u, 0x01u, PK_ETSI_KIC_DATA), 0x9000u);
    CHECK(answer_is(PK_ETSI_KIC_RESPONSE));
    CHECK_EQ_U(dek.last_version, 0x02u);
    CHECK(key_is(0u, 0x02u, 1u, 16u, SD_R16_1));
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x02u, &set));
    CHECK(memcmp(set.counter, counter, URDOS_SD_COUNTER) == 0);
    CHECK_EQ_U(set.keys[2].len, 32u);
    test_work_ends();

    /* A set of one key, then key '02' added to it; '02' again is a KVN/KID already present. */
    fresh_sd();
    CHECK_EQ_U(put_key(0x00u, 0x01u, PK_GP_ONE_DATA), 0x9000u);
    CHECK(answer_is(PK_GP_ONE_RESPONSE));
    CHECK(urdos_sd_counter_write(card.fs, 0u, 0x36u, counter));
    CHECK_EQ_U(put_key(0x00u, 0x02u, PK_GP_ADD2_DATA), 0x9000u);
    CHECK(answer_is(PK_GP_ADD2_RESPONSE));
    CHECK(key_is(0u, 0x36u, 1u, 16u, SD_K16_1) && key_is(0u, 0x36u, 2u, 16u, SD_K16_2));
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x36u, &set));
    CHECK(memcmp(set.counter, counter, URDOS_SD_COUNTER) == 0);
    REFUSED(put_key(0x00u, 0x02u, PK_GP_ADD2_DATA), 0x6A80u);
    /* P1 '36' replaces key '03', which the set does not hold: '6A88'. */
    {
        uint8_t data[255];
        size_t len = hex_bytes(PK_GP16_DATA, data, sizeof(data));

        CHECK(len == 67u);
        data[0] = 0x36u;
        /* The third key data field of PK_GP16 alone, as key '03'. */
        memmove(&data[1], &data[45], 22u);
        REFUSED(put_key_raw(0x80u, 0x36u, 0x03u, data, 23u), 0x6A88u);
    }
    urdos_wipe(&set, sizeof(set));
    test_work_ends();
}

/*
 * SCP80 key sets (TS 102 226 v19 clause 8.2.1.5.0): set '02' moved whole to '06' under the DEK of '02' ("when updating
 * the key version number of a key set ... the DEK of the same key version number as the changed key(s)"), its counter
 * zero at the new version; a set of a DEK alone made under the packet's DEK, then its KIc added under its own.
 */
static void test_put_key_scp80_sets(void)
{
    static const uint8_t counter[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0x00u, 0x09u };
    urdos_sd_keyset set;

    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    CHECK(urdos_sd_counter_write(card.fs, 0u, 0x02u, counter));
    CHECK_EQ_U(put_key(0x02u, 0x81u, PK_ETSI_MOVE_DATA), 0x9000u);
    CHECK(answer_is(PK_ETSI_MOVE_RESPONSE));
    CHECK_EQ_U(dek.last_version, 0x02u);
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x02u));
    CHECK(key_is(0u, 0x06u, 1u, 16u, SD_R16_1) && key_is(0u, 0x06u, 3u, 32u, SD_K32_3));
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x06u, &set));
    CHECK(memcmp(set.counter, "\0\0\0\0\0", URDOS_SD_COUNTER) == 0);
    CHECK_EQ_U(set.keys[1].mac_len, 8u);
    test_work_ends();

    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    CHECK_EQ_U(put_key(0x00u, 0x03u, PK_ETSI_DEK_ONLY_DATA), 0x9000u);
    CHECK(answer_is(PK_ETSI_DEK_ONLY_RESPONSE));
    CHECK_EQ_U(dek.last_version, 0x02u);
    CHECK_EQ_U(put_key(0x00u, 0x01u, PK_ETSI_ADD_KIC_DATA), 0x9000u);
    CHECK(answer_is(PK_ETSI_ADD_KIC_RESPONSE));
    CHECK_EQ_U(dek.last_version, 0x08u);
    CHECK(key_is(0u, 0x08u, 1u, 16u, SD_K16_1) && key_is(0u, 0x08u, 3u, 16u, SD_K16_3));
    /* Under SCP03 the version asked is the session's, whatever the target (UICC-C page 25). */
    set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x30u);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    CHECK_EQ_U(dek.last_version, 0x30u);
    urdos_wipe(&set, sizeof(set));
    test_work_ends();

    /*
     * SCP80 key sets in an SCP03 session: the format of TS 102 226 v19 (the target's), the session's Key-DEK "To create or
     * update SCP '80' base keys" (UICC-C page 25), for a new set and for a key of set '02' replaced.
     */
    fresh_sd();
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_ETSI_IN_SESSION_DATA), 0x9000u);
    CHECK(answer_is(PK_ETSI_IN_SESSION_RESPONSE));
    CHECK_EQ_U(dek.last_version, 0x30u);
    CHECK(key_is(0u, 0x09u, 2u, 16u, SD_K16_2));
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x09u, &set));
    CHECK_EQ_U(set.keys[1].mac_len, 8u);
    CHECK_EQ_U(put_key(0x02u, 0x01u, PK_ETSI_KIC_IN_SESSION_DATA), 0x9000u);
    CHECK(answer_is(PK_ETSI_KIC_IN_SESSION_RESPONSE));
    CHECK_EQ_U(dek.last_version, 0x30u);
    CHECK(key_is(0u, 0x02u, 1u, 16u, SD_R16_1));
    urdos_wipe(&set, sizeof(set));
    test_work_ends();
}

/* ---- the refusals: Table 11-78, the general error conditions of Table 11-10, and CIC v2.1 clause 5.11 ---- */

static void test_put_key_refusals(void)
{
    uint8_t data[255];
    size_t len;
    size_t cut;
    unsigned type;

    fresh_sd();
    /* Table 11-64: a GlobalPlatform class alone. */
    len = hex_bytes(PK_GP16_DATA, data, sizeof(data));
    REFUSED(put_key_raw(0x00u, 0x00u, 0x81u, data, len), 0x6E00u);
    /* CIC v2.1 clause 5.11.1: "only ... within a Secure Channel Session"; held to C-MAC. */
    call.level = URDOS_SCP03_AUTHENTICATED;
    REFUSED(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x6982u);
    call.level = 0u;
    REFUSED(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x6982u);
    call.level = LEVEL_SESSION;
    /*
     * A108: GPCS clause 11.1.5.1's chaining is taken: a first part '90 00' with nothing written, a
     * next one with another header '69 85' ("the same command header, except for Lc and the chaining
     * information in P1"). CIC clause 5.11.2.2: key identifier 0 '6A86'; above Table 4-1's '03'.
     */
    REFUSED(put_key(0x80u, 0x81u, PK_GP16_DATA), 0x9000u);
    REFUSED(put_key(0xB0u, 0x81u, PK_GP16_DATA), 0x6985u);
    REFUSED(put_key(0x00u, 0x80u, PK_GP16_DATA), 0x6A86u);
    REFUSED(put_key(0x00u, 0x00u, PK_GP16_DATA), 0x6A86u);
    REFUSED(put_key(0x00u, 0x84u, PK_GP16_DATA), 0x6A86u);
    REFUSED(put_key(0x00u, 0xFFu, PK_GP16_DATA), 0x6A86u);
    /* CIC clause 5.11.2.1: a version the domain has no set of '6A88'; every version but its own four of the 127. */
    for (type = 1u; type <= 0x7Fu; type++) {
        if (type == 0x01u || type == 0x02u || type == 0x30u) {
            continue;
        }
        REFUSED(put_key((uint8_t)type, 0x81u, PK_GP16_DATA), 0x6A88u);
    }
    /* The key set P1 names is looked for before the data field is read. */
    REFUSED(put_key_raw(0x80u, 0x0Eu, 0x81u, data, 0u), 0x6A88u);
    REFUSED(put_key_raw(0x80u, 0x0Eu, 0x81u, data, 3u), 0x6A88u);
    /* An SCP80 version's data for the SCP03 set '30': another protocol, '6A80' before the keys are deciphered. */
    REFUSED(put_key(0x30u, 0x81u, PK_ETSI16_DATA), 0x6A80u);
    CHECK_EQ_U(dek.calls, 0u);
    /* The new version: Table 4-1 rows the card keeps no sets for '6A80' ('00', '10' to '2F', '40' to '7F', and above). */
    for (type = 0u; type <= 0xFFu; type++) {
        /* Table 4-2's versions are the key records' (tests/test_sd_perso.c). */
        if (urdos_sd_keyset_version((uint8_t)type) || urdos_sd_record_version((uint8_t)type)) {
            continue;
        }
        data[0] = (uint8_t)type;
        REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    }
    data[0] = 0x31u;
    /* Replacing an SCP03 set by an SCP80 version: another protocol, '6A80'. */
    data[0] = 0x03u;
    REFUSED(put_key_raw(0x80u, 0x30u, 0x81u, data, len), 0x6A80u);
    data[0] = 0x31u;
    /* No data, and every proper prefix of a whole data field (a cut header, a cut block, a cut check value): '6A80'. */
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, 0u), 0x6A80u);
    for (cut = 1u; cut < len; cut++) {
        /* 1 + 2 x 22: two whole keys under "Multiple keys" are a data field of their own. */
        if (cut != 45u) {
            REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, cut), 0x6A80u);
        }
    }
    /* A fourth key data field after the three: more keys than Table 4-1's identifiers. */
    memcpy(&data[len], &data[1], 22u);
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len + 22u), 0x6A80u);
    /* P2 '02' with three keys: the third would be '04'. Single key (P2 b8 clear) with three: '6A80'. */
    REFUSED(put_key_raw(0x80u, 0x00u, 0x82u, data, len), 0x6A80u);
    REFUSED(put_key_raw(0x80u, 0x00u, 0x01u, data, len), 0x6A80u);
    /* Table 11-16 whole: AES alone; DES '80' too; 'FF' the Extended Format, out of scope (CIC 5.11.2.3). */
    for (type = 0u; type <= 0xFFu; type++) {
        if (type == URDOS_SD_AES_TYPE) {
            continue;
        }
        data[1] = (uint8_t)type;
        REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    }
    data[1] = URDOS_SD_AES_TYPE;
    /* The block's length over-claims, under-claims, or is no BER length ('81 10' is not the shortest form; '80' is 128). */
    data[2] = 0x7Fu;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[2] = 0x0Fu;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[2] = 0x80u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[2] = 0x10u;
    /* The check value: its length is three (Annex B.8) and it is there ("shall be present", clause 11.8.2.3.3). */
    data[19] = 0x00u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[19] = 0x04u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[19] = 0x03u;
    /* Table 11-78 '6982': a check value that does not hold, in each of the three keys; the keys are deciphered first. */
    for (cut = 0u; cut < 3u; cut++) {
        size_t at = 1u + 22u * cut + 19u + 1u;

        data[at] ^= 0x01u;
        REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6982u);
        data[at] ^= 0x01u;
    }
    /* The key enciphered under another DEK: its check value fails. */
    data[3] ^= 0x80u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6982u);
    data[3] ^= 0x80u;
    /* A Key-DEK the transport cannot use: '6985', nothing written. */
    dek.refuse = true;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6985u);
    dek.refuse = false;
    call.decrypt_sensitive = NULL;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6985u);
    call.decrypt_sensitive = test_decrypt;
    /* A version already present, adding its keys (clause 11.8.2.3.3), and a move onto one. */
    data[0] = 0x30u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    REFUSED(put_key_raw(0x80u, 0x31u, 0x81u, data, len), 0x6A80u);
    /* Replacing a key of 16 octets by one of 24 or 32: "the same Key Length and the same Key Type" (clause 11.8.2.3.3). */
    REFUSED(put_key(0x30u, 0x81u, PK_GP24_DATA), 0x6A80u);
    REFUSED(put_key(0x30u, 0x81u, PK_GP32_DATA), 0x6A80u);
    /* Replacing an SCP80 AES key by a DES one is a type that is refused before any of it. */
    /* No room for the three octets of each check value behind the version: '6400', before anything is written. */
    call.response_room = 9u;
    REFUSED(put_key(0x00u, 0x81u, PK_GP24_DATA), 0x6400u);
    call.response_room = 10u;
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP24_DATA), 0x9000u);
    call.response_room = URDOS_RESPONSE_MAX;
    /* A domain the call names and the profile does not have. */
    call.domain = 9u;
    REFUSED(put_key(0x00u, 0x81u, PK_GP32_DATA), 0x6F00u);
    test_work_ends();
}

/* The format of an SCP80 target: TS 102 226 v19 clause 8.2.1.5.1, every field of its "key data value". */
static void test_put_key_etsi_format(void)
{
    uint8_t data[255];
    size_t len;

    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    len = hex_bytes(PK_ETSI16_DATA, data, sizeof(data));
    CHECK_EQ_U(len, 1u + 3u * 23u + 1u);
    /* Key '01': type, length '11', key length '10', 16 ciphered, KCV length, KCV. Key '02' has '12' and the MAC length. */
    CHECK_EQ_U(data[2], 0x11u);
    CHECK_EQ_U(data[25], 0x12u);
    CHECK_EQ_U(data[26 + 17], 0x08u);
    /* The length of the key: 16, 24 or 32 alone. */
    data[3] = 0x14u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[3] = 0x18u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[3] = 0x10u;
    /* The length of the MAC: 4 or 8 alone. */
    data[26 + 17] = 0x05u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[26 + 17] = 0x00u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[26 + 17] = 0x08u;
    /* The GlobalPlatform form at an SCP80 target (no key length, no MAC length) is not its format. */
    REFUSED(put_key(0x00u, 0x01u, "03" "8810" "9C8FE500D1899F93A257370A08491FF8" "03" "8C5ACD"), 0x6A80u);
    /* A single key '01' with a MAC length is a block one octet too long. */
    REFUSED(put_key(0x00u, 0x01u, "03" "8812" "10" "5BD9A2FB28CF9AD609F5763C20A37BAA" "08" "03" "8C5ACD"), 0x6A80u);
    CHECK_EQ_U(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x9000u);
    test_work_ends();

    /* The GlobalPlatform format at an SCP03 target: Table 11-70 with a length that is no AES key's, or a cipher too short. */
    fresh_sd();
    len = hex_bytes(PK_GP16_LENGTH_DATA, data, sizeof(data));
    data[3] = 0x11u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[3] = 0x20u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[3] = 0x10u;
    /* Table 11-71 of a length that is no AES key's: 48 octets of whole blocks. */
    {
        static const char block48[] = "8830" "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F" "03" "000000";

        char text[256];

        memcpy(text, "31", 2u);
        memcpy(&text[2], block48, sizeof(block48));
        REFUSED(put_key(0x00u, 0x01u, text), 0x6A80u);
    }
    test_work_ends();
}

/*
 * The DAP key set '11' in the ETSI format: TS 102 226 v19 clause 8.2.1.5.1 gives the length of the MAC to "an AES
 * key with key identifier '02' and key version '01' to '0F' or '11'". Made by PUT KEY as a new set of three keys.
 */
static void test_put_key_dap_set(void)
{
    uint8_t data[255];
    urdos_sd_keyset set;
    size_t len;

    fresh_sd();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    len = hex_bytes(PK_ETSI16_DATA, data, sizeof(data));
    data[0] = 0x11u;
    CHECK_EQ_U(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x9000u);
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x11u, &set) && set.keys[1].mac_len == 8u && set.keys[0].len == 16u);
    test_work_ends();
}

/* CIC v2.1 clause 5.11.2.2: a domain without a key set takes P2 '81' alone, and its first set is then made. */
static void test_put_key_first_set(void)
{
    fresh_sd();
    set_call(URDOS_SD_BY_SCP03, 3u, 0u, 0x30u);
    REFUSED(put_key(0x00u, 0x01u, PK_GP_ONE_DATA), 0x6A86u);
    REFUSED(put_key(0x00u, 0x82u, PK_GP16_DATA), 0x6A86u);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    CHECK(key_is(3u, 0x31u, 2u, 16u, SD_K16_2));
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x31u));
    /* Now it has one: a single key goes. */
    CHECK_EQ_U(put_key(0x00u, 0x01u, PK_GP_ONE_DATA), 0x9000u);
    test_work_ends();
}

/* A storage whose owner promises nothing more (urdos_storage.room). */
static bool no_room(void *ctx, uint32_t octets)
{
    (void)ctx;
    (void)octets;
    return false;
}

/*
 * The ISD-A's PUT KEY counts the room of its own file system, the platform's, whatever the profile's has (a planted
 * fault that read PUT KEY's room on the profile's file system survived tests/test_isd_a.py, whose profile file
 * system always had room for a set). On a slice the profile's pages are the platform's, so the profile's file system
 * is left with no room as with no profile enabled: mounted on nothing (urdos_card_mount_current), the command in the
 * platform's own transaction as card.c runs the ISD-A's then. A new set '32' of the ISD-A is '90 00'.
 */
static void test_put_key_isd_a_room(void)
{
    static const uint8_t isd_a[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x49u, 0x53u, 0x44u, 0x41u };
    struct urdos_platform *p;
    uint8_t data[255];
    char response[sizeof(PK_GP16_RESPONSE)];
    size_t len;
    urdos_sd sd;

    /* The platform of three slots has room for the ISD-A's record and a key set (tests/support.c CARD_SHAPE_THREE). */
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    p = test_card_platform();
    CHECK(p != NULL);
    if (p == NULL) {
        return;
    }
    test_work_begins();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = sizeof(isd_a);
    memcpy(sd.aid, isd_a, sizeof(isd_a));
    sd.privileges[0] = 0x80u;
    sd.privileges[1] = 0xC0u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    CHECK_EQ_U(urdos_sd_create(&p->fs, URDOS_ISD_A_INDEX, &sd), URDOS_FS_OK);
    test_work_ends();
    /* The session DEK the test's callback deciphers with is the MNO-SD's '30', read while the profile is mounted. */
    set_call(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, 0u, 0x30u);
    call.platform = true;
    (void)urdos_fs_mount(card.fs, NULL);
    CHECK(!urdos_sd_keyset_room(card.fs));
    CHECK(urdos_sd_keyset_room(&p->fs));
    CHECK(urdos_tx_begin(&p->tx));
    len = hex_bytes(PK_GP16_DATA, data, sizeof(data));
    data[0] = 0x32u;
    memcpy(response, PK_GP16_RESPONSE, sizeof(response));
    response[0] = '3';
    response[1] = '2';
    CHECK_EQ_U(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x9000u);
    CHECK(answer_is(response));
    CHECK(urdos_tx_commit(&p->tx));
    CHECK(urdos_sd_keyset_present(&p->fs, URDOS_ISD_A_INDEX, 0x32u));
}

/* Table 11-78 '6A84': no object entry left, then no content, then on a slice no page from its owner. */
static void test_put_key_room(void)
{
    static const char *const sets[] = { PK_GP16_DATA, PK_GP24_DATA, PK_GP32_DATA, PK_GP16_LENGTH_DATA, PK_GP_ONE_DATA };
    static const uint8_t p2[] = { 0x81u, 0x81u, 0x81u, 0x81u, 0x01u };
    uint8_t data[255];
    size_t len;
    unsigned made = 0u;
    uint8_t v;

    fresh_sd();
    /*
     * The image leaves 12 entries (four of them for the objects of the domains' counters
     * of other tests); five vectors and seven more versions of the first fill them.
     */
    for (v = 0u; v < 5u; v++) {
        CHECK_EQ_U(put_key(0x00u, p2[v], sets[v]), 0x9000u);
        made++;
    }
    len = hex_bytes(PK_GP16_DATA, data, sizeof(data));
    for (v = 0x37u; v <= 0x3Du; v++) {
        data[0] = v;
        CHECK_EQ_U(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x9000u);
        made++;
    }
    CHECK_EQ_U(made, 12u);
    CHECK(!urdos_sd_keyset_room(card.fs));
    data[0] = 0x3Eu;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A84u);
    /* A replacement and a key added to a set take no new entry. */
    data[0] = 0x31u;
    CHECK_EQ_U(put_key_raw(0x80u, 0x31u, 0x81u, data, len), 0x9000u);
    CHECK_EQ_U(put_key(0x00u, 0x02u, PK_GP_ADD2_DATA), 0x9000u);
    test_work_ends();

    /* With every entry taken, a deletion that frees some (the ISIM's objects go with its ADF) makes room again. */
    fresh_sd();
    len = hex_bytes(PK_GP16_DATA, data, sizeof(data));
    for (v = 0x31u; v <= 0x3Cu; v++) {
        data[0] = v;
        CHECK_EQ_U(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x9000u);
    }
    CHECK_EQ_U(card.fs->object_count, card.fs->object_capacity);
    CHECK(!urdos_sd_keyset_room(card.fs));
    CHECK_EQ_U(urdos_fs_delete(card.fs, tree.isim), URDOS_FS_OK);
    CHECK(urdos_sd_keyset_room(card.fs));
    data[0] = 0x3Du;
    CHECK_EQ_U(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x9000u);
    test_work_ends();

    /* An entry left and no content: the file system's room taken by a body grown to leave fewer octets than a set. */
    fresh_sd();
    {
        urdos_file_info info;
        uint32_t room = urdos_fs_room(card.fs);

        CHECK(urdos_fs_info(card.fs, tree.big, &info));
        CHECK_EQ_U(urdos_fs_resize(card.fs, tree.big, info.size + room - (URDOS_SD_KEYSET_SIZE - 1u)), URDOS_FS_OK);
        CHECK_EQ_U(urdos_fs_room(card.fs), URDOS_SD_KEYSET_SIZE - 1u);
        CHECK(!urdos_sd_keyset_room(card.fs));
        REFUSED(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x6A84u);
        CHECK_EQ_U(urdos_fs_resize(card.fs, tree.big, info.size + room - URDOS_SD_KEYSET_SIZE), URDOS_FS_OK);
        CHECK(urdos_sd_keyset_room(card.fs));
        CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    }
    test_work_ends();

    /*
     * An entry and the content, and an owner of the storage that promises no more when the creation asks (the room a
     * slice's owner gives, urdos/fs.h): '6A84', nothing written.
     */
    fresh_sd();
    CHECK(card.fs->storage == &test_store.api);
    test_store.api.room = no_room;
    CHECK(urdos_sd_keyset_room(card.fs));
    REFUSED(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x6A84u);
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x31u));
    /* A replacement asks for no room. */
    CHECK_EQ_U(put_key(0x30u, 0x81u, PK_GP_REPLACE_DATA), 0x9000u);
    test_store.api.room = NULL;
    test_work_ends();

    /*
     * On a slice whose owner gives no more pages behind its promise: the write of a new set is refused by the storage,
     * Table 11-78 '6581', and the transaction does not hold (urdos_tx_doom): after it the card has no such set.
     */
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE);
    test_work_begins();
    set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x30u);
    test_slice_pages(0u);
    CHECK(urdos_sd_keyset_room(card.fs));
    {
        unsigned sw = put_key(0x00u, 0x81u, PK_GP16_DATA);

        /* One key set may fit a page the image's last body left: then the next ones until a page is wanted. */
        data[0] = 0x31u;
        while (sw == 0x9000u && data[0] < 0x3Fu) {
            data[0]++;
            sw = put_key_raw(0x80u, 0x00u, 0x81u, data, len);
        }
        CHECK_EQ_U(sw, 0x6581u);
        CHECK_EQ_U(resp.len, 0u);
    }
    test_slice_pages(TEST_SLICE_PAGES_ALL);
    CHECK(!urdos_tx_commit(urdos_card_tx(&card)));
    CHECK(power_cycle());
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x31u));
    CHECK(urdos_sd_keyset_present(card.fs, 0u, 0x30u));
}

/* ---- GET DATA ---- */

/* CIC v2.1 Table 5-1, UICC-C v2.0 Table 5-1, GPCS v2.4 clause 11.3.2.1, each row and what it gives here. */
typedef struct {
    unsigned tag;
    bool answered; /* at the MNO-SD of the image, with a GlobalPlatform class and no data field */
} object_row;

static const object_row OBJECTS[] = {
    { 0x0042u, false }, { 0x0045u, false }, { 0x5F50u, false }, { 0x00CFu, true },  { 0x00E0u, true },  { 0x00C1u, false },
    { 0x00C2u, false }, { 0x0066u, true },  { 0x0067u, true },  { 0x7F21u, false }, { 0xBF30u, false }, /* CIC Table 5-1: 11; '67' (A105) */
    { 0xFF1Fu, false }, { 0xFF20u, true }, { 0xFF21u, true },  /* UICC-C Table 5-1 beyond the CIC's: 3 of its 5; 'FF1F' takes a data field (A161) */
    { 0x00E1u, false }, { 0x00D5u, true },  { 0x00D3u, true },  { 0x2F00u, false }, { 0x00A0u, false }, /* GPCS 11.3.2.1 */
};

static bool object_answered(unsigned tag)
{
    size_t i;

    for (i = 0u; i < sizeof(OBJECTS) / sizeof(OBJECTS[0]); i++) {
        if (OBJECTS[i].tag == tag) {
            return OBJECTS[i].answered;
        }
    }
    return false;
}

/*
 * What a domain's personalisation stored, answered by GET DATA (GPCS v2.4 clause 11.11.2.3: "the GET DATA command
 * (indicating this tag in P1-P2) shall return the data object that was previously stored"): '42' under its tag, a stored
 * '66' in place of the card's own Card Data; TCA v3.4 test cases 8.2.6.4 and 8.2.6.18.
 */
static void test_get_data_stored(void)
{
    static const uint8_t objects[] = { 0x42, 0x02, 0x01, 0x02, 0x66, 0x04, 0x73, 0x02, 0x06, 0x00 };

    fresh_sd();
    CHECK_EQ_U(get_data(0x00u, 0x42u), 0x6A88u);
    CHECK_EQ_U(get_data(0x00u, 0x66u), 0x9000u);
    CHECK(!answer_is("66 04 73 02 06 00"));
    CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, 0u, objects, sizeof(objects)), URDOS_SD_STORE_OK);
    CHECK_EQ_U(get_data(0x00u, 0x42u), 0x9000u);
    CHECK(answer_is("42 02 01 02"));
    CHECK_EQ_U(get_data(0x00u, 0x66u), 0x9000u);
    CHECK(answer_is("66 04 73 02 06 00"));
    /* Another domain's store is not this one's. */
    CHECK_EQ_U(get_data(0x00u, 0x45u), 0x6A88u);
    test_work_ends();
}

static void test_get_data_objects(void)
{
    uint8_t gp[URDOS_RESPONSE_MAX];
    uint16_t gp_len;
    unsigned tag;
    unsigned answered = 0u;

    fresh_sd();
    snapshot();
    for (tag = 0u; tag <= 0xFFFFu; tag++) {
        unsigned sw = get_data((uint8_t)(tag >> 8), (uint8_t)tag);
        bool want = object_answered(tag);

        /* 'E1', '2F00' and (GP Amendment F v1.2 Table 6-3) 'BF21' take a data field: none is '6A80'. */
        /* GP5: and '0083' (Table 6-5); GP6: 'BF30', Forwarded CASD Data (GP Amendment A v1.2 clause 3.3.4). */
        /* Row A161: and 'FF1F', its '4F' (ETSI TS 123 048 v5.9.0 clause A.1.1.2.1). */
        if (tag == 0x00E1u || tag == 0x2F00u || tag == 0xBF21u || tag == 0x0083u || tag == 0xBF30u || tag == 0xFF1Fu) {
            CHECK_EQ_U(sw, 0x6A80u);
            continue;
        }
        /* Row A161: 'FF20' is its three octets in either class, no TLV around them (test_get_data_old_resources). */
        if (tag == 0xFF20u) {
            CHECK_EQ_U(sw, 0x9000u);
            CHECK_EQ_U(resp.len, 3u);
            continue;
        }
        if (sw != (want ? 0x9000u : 0x6A88u)) {
            CHECK_EQ_U(tag, 0x10000u);
            continue;
        }
        if (!want) {
            CHECK_EQ_U(resp.len, 0u);
            continue;
        }
        answered++;
        /* The TLV of the object with a GlobalPlatform class; its value alone with an ISO class (CIC clause 5.5.2.4). */
        CHECK(resp.len >= 2u);
        CHECK_EQ_U(answer[(tag > 0xFFu) ? 1u : 0u], (tag > 0xFFu) ? (tag & 0xFFu) : tag);
        memcpy(gp, answer, resp.len);
        gp_len = resp.len;
        CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, (uint8_t)(tag >> 8), (uint8_t)tag, NULL, 0u), 0x9000u);
        {
            size_t head = (tag > 0xFFu) ? 3u : 2u;

            CHECK_EQ_U(resp.len + head, gp_len);
            CHECK(memcmp(answer, &gp[head], resp.len) == 0);
        }
    }
    CHECK_EQ_U(answered, 7u);
    /* GET DATA writes nothing. */
    CHECK(unchanged());
    /* CIC clause 5.5.2.1: INS 'CB' '6D00', in either class; a data field where none belongs '6700'. */
    CHECK_EQ_U(get_data_raw(0x80u, 0xCBu, 0x00u, 0x66u, NULL, 0u), 0x6D00u);
    CHECK_EQ_U(get_data_raw(0x00u, 0xCBu, 0x00u, 0x66u, NULL, 0u), 0x6D00u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0x66u, (const uint8_t *)"\x5C\x00", 2u), 0x6700u);
    CHECK_EQ_U(resp.len, 0u);
    test_work_ends();
}

/*
 * Row A161: GET DATA 'FF20' and 'FF1F' as ETSI TS 123 048 v5.9.0 clauses A.1.1.2.2 and A.1.1.2.1 code them.
 * 'FF20': the free non-volatile memory in two octets, 'FF FF' past it, and the number of applets, none here;
 * the same three octets with an ISO class. 'FF1F': its '4F' of 5 to 16 octets, '6A88' for an AID of no applet
 * with menu entries (tests/test_sd_install.c test_applet_status has one), '6A80' for any other data field.
 */
static void test_get_data_old_resources(void)
{
    uint32_t room;
    uint16_t want;
    static const uint8_t aid5[] = { 0x4Fu, 0x05u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x09u };
    static const uint8_t aid16[] = { 0x4Fu, 0x10u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x09u, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
    static const uint8_t aid17[] = { 0x4Fu, 0x11u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x09u, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    static const uint8_t aid4[] = { 0x4Fu, 0x04u, 0xA0u, 0x00u, 0x00u, 0x00u };
    static const uint8_t longer[] = { 0x4Fu, 0x05u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x09u, 0x00u };
    static const uint8_t shorter[] = { 0x4Fu, 0x06u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x09u };
    static const uint8_t other_tag[] = { 0x4Eu, 0x05u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x09u };
    static const uint8_t tag_only[] = { 0x4Fu };

    fresh_sd();
    room = urdos_fs_room(card.fs);
    want = (room > 0xFFFFu) ? 0xFFFFu : (uint16_t)room;
    CHECK_EQ_U(get_data(0xFFu, 0x20u), 0x9000u);
    CHECK_EQ_U(resp.len, 3u);
    CHECK_EQ_U(((unsigned)answer[0] << 8) | answer[1], want);
    CHECK_EQ_U(answer[2], 0u);
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0xFFu, 0x20u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(resp.len, 3u);
    CHECK_EQ_U(((unsigned)answer[0] << 8) | answer[1], want);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x20u, (const uint8_t *)"\x4F\x00", 2u), 0x6700u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x1Fu, aid5, sizeof(aid5)), 0x6A88u);
    CHECK_EQ_U(resp.len, 0u);
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0xFFu, 0x1Fu, aid16, sizeof(aid16)), 0x6A88u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x1Fu, aid17, sizeof(aid17)), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x1Fu, aid4, sizeof(aid4)), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x1Fu, longer, sizeof(longer)), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x1Fu, shorter, sizeof(shorter)), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x1Fu, other_tag, sizeof(other_tag)), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0xFFu, 0x1Fu, tag_only, sizeof(tag_only)), 0x6A80u);
    CHECK_EQ_U(get_data(0xFFu, 0x1Fu), 0x6A80u);
    /* The test images hold 16 KB: the two octets past 'FF FF' are held to the function that codes them (UX-70). */
    CHECK_EQ_U(urdos_sd_free_two_octets(0xFFFFu), 0xFFFFu);
    CHECK_EQ_U(urdos_sd_free_two_octets(0x10000u), 0xFFFFu);
    CHECK_EQ_U(urdos_sd_free_two_octets(0x12345u), 0xFFFFu);
    CHECK_EQ_U(urdos_sd_free_two_octets(0x1234u), 0x1234u);
    test_work_ends();
}

/* 'E0' in both classes, at each domain, and the bound of the room. */
static void test_get_data_key_information(void)
{
    fresh_sd();
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0x00u, 0xE0u, NULL, 0u), 0x9000u);
    CHECK(answer_is(&GD_E0_MNO_SD[4]));
    /* No key: 'E0 00' with a GlobalPlatform class, an empty response with an ISO one (CIC clause 5.5.2.2). */
    call.domain = 2u;
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x9000u);
    CHECK(answer_is("E000"));
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0x00u, 0xE0u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(resp.len, 0u);
    /* More than the transport carries is no answer; exactly as much is. */
    call.domain = 0u;
    /* 'E0', its length and six entries of six octets: 38 (50 with the DES set '01' there was). */
    call.response_room = 37u;
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x6400u);
    CHECK_EQ_U(resp.len, 0u);
    call.response_room = 38u;
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x9000u);
    CHECK(answer_is(GD_E0_MNO_SD));
    call.response_room = 0u;
    CHECK_EQ_U(get_data(0x00u, 0x66u), 0x6400u);
    call.response_room = URDOS_RESPONSE_MAX;
    call.domain = 9u;
    CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x6F00u);
    test_work_ends();

    /*
     * Key version '01', the last 'E0' reads (no image has a set there, so a fault planted there, "sd_cmd: key set '01'
     * left out of 'E0'" would survive without this). Set '02' moved whole to '01' by PUT KEY, as
     * test_put_key_scp80_sets moves it to '06' (the same vector, its new version '01'): 'E0' lists '01' first.
     */
    {
        char move[sizeof(PK_ETSI_MOVE_DATA)];
        char moved[sizeof(PK_ETSI_MOVE_RESPONSE)];

        memcpy(move, PK_ETSI_MOVE_DATA, sizeof(move));
        memcpy(moved, PK_ETSI_MOVE_RESPONSE, sizeof(moved));
        move[0] = moved[0] = '0';
        move[1] = moved[1] = '1';
        fresh_sd();
        set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
        CHECK_EQ_U(put_key(0x02u, 0x81u, move), 0x9000u);
        CHECK(answer_is(moved));
        CHECK(urdos_sd_keyset_present(card.fs, 0u, 0x01u) && !urdos_sd_keyset_present(card.fs, 0u, 0x02u));
        set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x30u);
        CHECK_EQ_U(get_data(0x00u, 0xE0u), 0x9000u);
        CHECK(answer_is("E024C00401018810C00402018810C00403018820C00401308810C00402308810C00403308810"));
        test_work_ends();
    }
}

/*
 * 'CF' (CIC v2.1 clause 3.2.5.1) against the first ten octets INITIALIZE UPDATE gives, on a channel with the domain
 * selected (core/src/domain.c): the MNO-SD's, the first supplementary domain's (its own keys and AID), and the third's,
 * which has no keys and uses the MNO-SD's (CIC v2.1 clause 5.4.2).
 */
static void test_get_data_diversification(void)
{
    uint8_t initialized[10];

    fresh_with(IMAGE);
    /* A83: the FCI carries the recognition data '73' (CIC v2.1 Table 5-3). */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("8050000008" "0001020304050607"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    CHECK_EQ_U(out_len, 0x1Du + 2u);
    memcpy(initialized, out, sizeof(initialized));
    set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x30u);
    CHECK_EQ_U(get_data(0x00u, 0xCFu), 0x9000u);
    CHECK_EQ_U(resp.len, 12u);
    CHECK_EQ_U(answer[0], 0xCFu);
    CHECK_EQ_U(answer[1], 0x0Au);
    CHECK(memcmp(&answer[2], initialized, 10u) == 0);
    /* The last two octets of the MNO-SD's AID, then the last eight of EF.ICCID. */
    CHECK_EQ_U(initialized[0], 0x00u);
    CHECK_EQ_U(initialized[1], 0x00u);
    /* Domain 3, no keys: the MNO-SD's data, and its Default Key Set '30'. */
    call.domain = 3u;
    CHECK_EQ_U(get_data(0x00u, 0xCFu), 0x9000u);
    CHECK(memcmp(&answer[2], initialized, 10u) == 0);
    CHECK_EQ_U(get_data(0x00u, 0xD5u), 0x9000u);
    CHECK(answer_is("D50130"));

    CHECK_EQ_U(run_hex("00A4040008" "A000000151000001"), 0x614Fu);
    CHECK_EQ_U(run_hex("8050000008" "0001020304050607"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    memcpy(initialized, out, sizeof(initialized));
    CHECK_EQ_U(initialized[1], 0x01u);
    set_call(URDOS_SD_BY_SCP03, 1u, 1u, 0x30u);
    CHECK_EQ_U(get_data(0x00u, 0xCFu), 0x9000u);
    CHECK(memcmp(&answer[2], initialized, 10u) == 0);
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0x00u, 0xCFu, NULL, 0u), 0x9000u);
    CHECK_EQ_U(resp.len, 10u);
    CHECK(memcmp(answer, initialized, 10u) == 0);
}

/* 'E1' (Tables 11-27b and 11-29b), 'D5', 'D3', 'C2' and 'C1'. */
static void test_get_data_individual(void)
{
    static const uint8_t ask[] = { 0xD0u, 0x01u, 0x03u, 0xD2u, 0x01u, 0x02u };
    uint8_t bad[sizeof(ask) + 3u];
    urdos_sd sd;
    size_t cut;

    fresh_sd();
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, ask, sizeof(ask)), 0x9000u);
    CHECK(answer_is("E110" "B706" "820103" "830102" "B906" "800188" "810120"));
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0x00u, 0xE1u, ask, sizeof(ask)), 0x9000u);
    CHECK(answer_is("B706" "820103" "830102" "B906" "800188" "810120"));
    /* A key the domain does not hold "shall be rejected": key '03' of version '01', version '0E', identifiers 0 and 4. */
    memcpy(bad, ask, sizeof(ask));
    bad[5] = 0x01u;
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, bad, sizeof(ask)), 0x6A88u);
    bad[5] = 0x0Eu;
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, bad, sizeof(ask)), 0x6A88u);
    bad[5] = 0x02u;
    bad[2] = 0x00u;
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, bad, sizeof(ask)), 0x6A88u);
    bad[2] = 0x04u;
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, bad, sizeof(ask)), 0x6A88u);
    bad[2] = 0x03u;
    /* Nothing, every cut, the two swapped, a third object, a length of 2: '6A80'. */
    for (cut = 0u; cut < sizeof(ask); cut++) {
        CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, bad, cut), 0x6A80u);
    }
    memcpy(bad, &ask[3], 3u);
    memcpy(&bad[3], ask, 3u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, bad, sizeof(ask)), 0x6A80u);
    memcpy(bad, ask, sizeof(ask));
    memcpy(&bad[sizeof(ask)], "\xD0\x01\x01", 3u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, bad, sizeof(bad)), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, (const uint8_t *)"\xD0\x02\x00\x03\xD2\x01\x02", 7u), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, (const uint8_t *)"\xD0\x01\x03\xD2\x05\x02", 6u), 0x6A80u);
    CHECK_EQ_U(get_data_raw(0x80u, 0xCAu, 0x00u, 0xE1u, (const uint8_t *)"\xD0\x01\x03\xD2\x02\x00\x02", 7u), 0x6A80u);
    /* 'D3': the level the command came at. */
    CHECK_EQ_U(get_data(0x00u, 0xD3u), 0x9000u);
    CHECK(answer_is("D30181"));
    call.level = 0x33u;
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0x00u, 0xD3u, NULL, 0u), 0x9000u);
    CHECK(answer_is("33"));
    /* 'C1' with "i" '60' is not defined: '6A88' at every domain. */
    for (call.domain = 0u; call.domain <= 3u; call.domain++) {
        CHECK_EQ_U(get_data(0x00u, 0xC1u), 0x6A88u);
    }
    /* 'C2' with the Receipt Generation privilege (Table 11-9: byte 3 b8): the counter of a card that makes no receipt. */
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 8u;
    memcpy(sd.aid, "\xA0\x00\x00\x01\x51\x00\x00\x04", 8u);
    sd.privileges[0] = 0x80u;
    sd.privileges[2] = 0x80u;
    sd.life_cycle = 0x0Fu;
    CHECK_EQ_U(urdos_sd_create(card.fs, 4u, &sd), URDOS_FS_OK);
    call.domain = 4u;
    CHECK_EQ_U(get_data(0x00u, 0xC2u), 0x9000u);
    CHECK(answer_is("C2020000"));
    /* The SSD's Card Recognition Data: Table 3-4, its SCP03 alone. */
    CHECK_EQ_U(get_data(0x00u, 0x66u), 0x9000u);
    CHECK(answer_is(GD_66_SUPPLEMENTARY));
    test_work_ends();
}

/* A domain with an AID of fewer than two octets: zeroes where the last two would be, read inside what it has. */
static void test_get_data_short_aid(void)
{
    urdos_sd sd;
    uint8_t div[URDOS_SCP03_DIVERSIFICATION];
    uint8_t owner = 0xFFu;
    uint8_t version = 0u;

    fresh_sd();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 1u;
    sd.aid[0] = 0xA0u;
    sd.life_cycle = 0x07u;
    CHECK_EQ_U(urdos_sd_create(card.fs, 5u, &sd), URDOS_FS_OK);
    sd.aid_len = 0u;
    CHECK_EQ_U(urdos_sd_create(card.fs, 6u, &sd), URDOS_FS_OK);
    /* Without keys of its own the domain is the MNO-SD's; with a complete SCP03 set its own short AID makes the data. */
    CHECK(urdos_domain_default_key_set(&card, 5u, false, &owner, &version, div));
    CHECK_EQ_U(owner, 0u);
    CHECK_EQ_U(version, 0x30u);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    set_call(URDOS_SD_BY_SCP03, 5u, 0u, 0x30u);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    CHECK(urdos_domain_default_key_set(&card, 5u, false, &owner, &version, div));
    CHECK_EQ_U(owner, 5u);
    CHECK_EQ_U(version, 0x31u);
    CHECK_EQ_U(div[0] | div[1], 0u);
    CHECK(!urdos_domain_default_key_set(&card, 9u, false, &owner, &version, div));
    CHECK(memcmp(div, "\0\0\0\0\0\0\0\0\0\0", sizeof(div)) == 0);
    set_call(URDOS_SD_BY_SCP03, 6u, 0u, 0x30u);
    CHECK_EQ_U(get_data(0x00u, 0xCFu), 0x9000u);
    test_work_ends();
}

/* 'FF21' on a slice: the room the platform can still give bounds what the file system has. */
static void test_get_data_resources_on_slice(void)
{
    uint32_t room;
    uint32_t pages;

    fresh_on(TEST_ON_SLICE_PAGE, IMAGE);
    test_work_begins();
    set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
    CHECK(card.platform != NULL);
    room = urdos_fs_room(card.fs);
    pages = (uint32_t)urdos_platform_room_pages(card.platform) * card.platform->unit;
    CHECK_EQ_U(get_data(0xFFu, 0x21u), 0x9000u);
    CHECK(card_resources_is("FF210F", (pages < room) ? pages : room));
    CHECK_EQ_U(get_data_raw(0x00u, 0xCAu, 0xFFu, 0x21u, NULL, 0u), 0x9000u);
    CHECK(card_resources_is("", (pages < room) ? pages : room));
    test_work_ends();
}

/* sd.c's additions: the whole-set write, the clearing and the room, at their bounds. */
static void test_sd_keyset_whole(void)
{
    urdos_sd_keyset set;

    fresh_sd();
    memset(&set, 0, sizeof(set));
    set.keys[0].type = 0x80u;
    set.keys[0].len = 16u;
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, 0u, 0x3Fu, &set), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, 0u, 0x10u, &set), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, URDOS_SD_MAX, 0x01u, &set), URDOS_FS_ERR_PARAMETER);
    set.keys[0].len = 0u;
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, 0u, 0x0Fu, &set), URDOS_FS_ERR_PARAMETER);
    set.keys[0].len = URDOS_SD_KEY_MAX + 1u;
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, 0u, 0x0Fu, &set), URDOS_FS_ERR_PARAMETER);
    set.keys[0].len = 16u;
    /* A DES key whole only as triple DES (urdos_sd_des_key_allowed): sixteen '00' are single DES. */
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, 0u, 0x0Fu, &set), URDOS_FS_ERR_PARAMETER);
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x0Fu));
    set.keys[0].data[8] = 0x02u;
    CHECK_EQ_U(urdos_sd_keyset_write(card.fs, 0u, 0x0Fu, &set), URDOS_FS_OK);
    CHECK(urdos_sd_keyset_present(card.fs, 0u, 0x0Fu));
    CHECK(urdos_sd_keyset_clear(card.fs, 0u, 0x0Fu));
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x0Fu));
    CHECK(!urdos_sd_keyset_clear(card.fs, 0u, 0x0Eu));
    CHECK(!urdos_sd_keyset_clear(card.fs, 0u, 0x20u));
    CHECK(!urdos_sd_keyset_present(card.fs, 0u, 0x00u));
    test_work_ends();
}

/*
 * GP Amendment D v1.1.2 clause 6.1 (SCP03D-03), the issuer's policy (URDOS_PLATFORM_KEY_DEK_POLICY): on, a key
 * longer than the Key-DEK that deciphers it is '6A 80' before anything is deciphered, over SCP03 (the session's
 * DEK of 16 octets: keys of 24 and 32 refused, 16 taken) and over SCP80 (set '02''s DEK of 16 deciphers a key
 * of 32); off (0, or absent) the same commands are taken; the key of 16 under a DEK of 32 is taken either way.
 */
/*
 * A card on a platform of three slots (the platform item is the platform's, tests/support.c CARD_SHAPE_THREE), the
 * policy item 0x7050 put (or left absent), both transactions open, the SCP03 call to the MNO-SD.
 */
static void policy_sd(uint8_t value, bool present)
{
    fresh_on(TEST_ON_SLICE_PAGE, IMAGE | TEST_IMAGE_SECOND_PROFILE);
    test_work_begins();
    CHECK(card.platform != NULL);
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_begin(&card.platform->tx));
    }
    if (card.platform != NULL && present) {
        CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_KEY_DEK_POLICY, &value, 1u), URDOS_PLATFORM_OK);
    }
    set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x30u);
}

static void policy_ends(void)
{
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    test_work_ends();
}

static void test_put_key_dek_strength(void)
{
    static const uint8_t policies[3][2] = { { 1u, 1u }, { 0u, 1u }, { 1u, 0u } };
    uint8_t p;

    for (p = 0u; p < 3u; p++) {
        bool on = policies[p][0] == 1u && policies[p][1] == 1u;

        policy_sd(policies[p][0], policies[p][1] != 0u);
        CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP32_DATA), on ? 0x6A80u : 0x9000u);
        CHECK_EQ_U(dek.calls, on ? 0u : 3u);
        CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP24_DATA), on ? 0x6A80u : 0x9000u);
        CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
        policy_ends();
        policy_sd(policies[p][0], policies[p][1] != 0u);
        set_call(URDOS_SD_BY_SCP80, 0u, 0u, 0x02u);
        /* SCP80: set '02''s DEK is 32 octets (TEST_IMAGE_SD_CMD), so nothing in it is longer: taken whatever the policy. */
        CHECK_EQ_U(put_key(0x02u, 0x81u, PK_ETSI_MOVE_DATA), 0x9000u);
        CHECK_EQ_U(urdos_sd_keyset_present(card.fs, 0u, 0x02u), 0u);
        policy_ends();
    }
    /*
     * A key of 16 under a Key-DEK of 32: the session named set '33' (made by PK_GP32 first, its DEK 32 octets), the test's
     * cipher the vector's 16-octet DEK: the policy reads the set's DEK and lets the shorter key through.
     */
    policy_sd(0u, true);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP32_DATA), 0x9000u);
    {
        uint8_t on = 1u;

        CHECK(card.platform != NULL && urdos_platform_put(card.platform, URDOS_PLATFORM_KEY_DEK_POLICY, &on, 1u) == URDOS_PLATFORM_OK);
    }
    set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x33u);
    dek.session_dek_len = (uint8_t)hex_bytes(TEST_SCP03_DEK, dek.session_dek, sizeof(dek.session_dek));
    CHECK_EQ_U(put_key(0x00u, 0x01u, PK_GP_ONE_DATA), 0x9000u);
    CHECK_EQ_U(dek.calls, 1u);
    /* The same key under the session of set '30' (its DEK 16 octets): taken too, as long as its DEK. */
    set_call(URDOS_SD_BY_SCP03, 0u, 0u, 0x30u);
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
    policy_ends();
    printf("sd_cmd: the issuer's Key-DEK strength policy (Amendment D 6.1) refuses a key longer than its DEK, and only when on\n");
}

/*
 * CIC-02: CIC v2.1 clause 3.3.2, "If tag '84' was not provided during installation, then as soon as these minimum
 * requirements are met, the Security Domain is automatically transitioned to the PERSONALIZED state". SSD 1 (SELECTABLE)
 * given the install parameters of an INSTALL without '84': the PUT KEY of its first complete SCP03 set moves it to
 * PERSONALIZED; with '84' it stays SELECTABLE; a domain of the profile (no INSTALL, no parameters) stays too.
 */
static void test_put_key_auto_personalized(void)
{
    static const uint8_t forms[3] = { 0u, 1u, 2u }; /* without '84', with '84', no record */
    uint8_t f;

    for (f = 0u; f < 3u; f++) {
        urdos_sd_install_params p;
        urdos_sd sd;

        fresh_sd();
        CHECK(urdos_sd_read(card.fs, 1u, &sd) && sd.life_cycle == 0x07u);
        if (forms[f] != 2u) {
            memset(&p, 0, sizeof(p));
            p.kept = true;
            p.explicit_personalization = forms[f] == 1u;
            CHECK_EQ_U(urdos_sd_install_params_write(card.fs, 1u, &p), URDOS_FS_OK);
        }
        set_call(URDOS_SD_BY_SCP03, 1u, 0u, 0x30u);
        CHECK_EQ_U(put_key(0x00u, 0x81u, PK_GP16_DATA), 0x9000u);
        CHECK(urdos_sd_read(card.fs, 1u, &sd));
        CHECK_EQ_U(sd.life_cycle, forms[f] == 0u ? URDOS_SD_PERSONALIZED : 0x07u);
        test_work_ends();
    }
    printf("sd_cmd: a domain installed without '84' goes to PERSONALIZED with its first complete key set, one with '84' does not\n");
}

/*
 * SCP81 key sets by PUT KEY, GP Amendment B v1.2 Table 3-13 and clause 3.3.2 (vectors of tools/vectors/sd_cmd.py,
 * the KCV by hashlib, the ciphering by Python's cryptography and pySim): the PSK TLS key and its DEK at the next
 * identifier in one command, a PSK alone; each read back as SCP81's store will read it. A wrong check value
 * '6982'; a PSK at an SCP03 version or a record version not SCP81's '6A80'; an RSA key at SCP81's '6A80'.
 */
static void test_put_key_psk(void)
{
    uint8_t data[255];
    uint8_t want[64];
    uint8_t got[64];
    uint8_t type = 0u;
    uint8_t got_len = 0u;
    size_t len;

    fresh_sd();
    CHECK_EQ_U(put_key(0x00u, 0x81u, PK_PSK_DATA), 0x9000u);
    CHECK_EQ_U(resp.len, hex_bytes(PK_PSK_RESPONSE, data, sizeof(data)));
    CHECK(memcmp(answer, data, resp.len) == 0);
    CHECK_EQ_U(hex_bytes(SD_PSK32, want, sizeof(want)), 32u);
    CHECK(urdos_sd_scp81_key(&card, 0u, 0x40u, 0x01u, &type, got, sizeof(got), &got_len));
    CHECK(type == 0x85u && got_len == 32u && memcmp(got, want, 32u) == 0);
    CHECK_EQ_U(hex_bytes(SD_K16_3, want, sizeof(want)), 16u);
    CHECK(urdos_sd_scp81_key(&card, 0u, 0x40u, 0x02u, &type, got, sizeof(got), &got_len));
    CHECK(type == 0x88u && got_len == 16u && memcmp(got, want, 16u) == 0);
    /* Too little room for it, another version, an identifier with none. */
    CHECK(!urdos_sd_scp81_key(&card, 0u, 0x40u, 0x01u, &type, got, 31u, &got_len));
    CHECK(!urdos_sd_scp81_key(&card, 0u, 0x41u, 0x01u, &type, got, sizeof(got), &got_len));
    CHECK(!urdos_sd_scp81_key(&card, 0u, 0x40u, 0x03u, &type, got, sizeof(got), &got_len));
    CHECK_EQ_U(put_key(0x00u, 0x01u, PK_PSK_ONE_DATA), 0x9000u);
    CHECK_EQ_U(resp.len, hex_bytes(PK_PSK_ONE_RESPONSE, data, sizeof(data)));
    CHECK(memcmp(answer, data, resp.len) == 0);
    CHECK_EQ_U(hex_bytes(SD_PSK20, want, sizeof(want)), 20u);
    CHECK(urdos_sd_scp81_key(&card, 0u, 0x41u, 0x01u, &type, got, sizeof(got), &got_len));
    CHECK(type == 0x85u && got_len == 20u && memcmp(got, want, 20u) == 0);
    test_work_ends();
    /* The check value one bit off: '6982' (decipher's SHA-1 check, not the parsing). */
    fresh_sd();
    len = hex_bytes(PK_PSK_ONE_DATA, data, sizeof(data));
    data[len - 1u] ^= 0x01u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x01u, data, len), 0x6982u);
    data[len - 1u] ^= 0x01u;
    /* The same PSK at version '3F' (SCP03's: a key set takes AES alone) and at '70' (a record, not SCP81's): '6A80'. */
    data[0] = 0x3Fu;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x81u, data, len), 0x6A80u);
    data[0] = 0x70u;
    REFUSED(put_key_raw(0x80u, 0x00u, 0x01u, data, len), 0x6A80u);
    data[0] = 0x41u;
    CHECK_EQ_U(put_key_raw(0x80u, 0x00u, 0x01u, data, len), 0x9000u);
    test_work_ends();
    printf("sd_cmd: SCP81 key sets by PUT KEY, the PSK TLS key ('85', SHA-1 check value) and its DEK, at '40' to '4F' alone\n");
}

void test_sd_cmd(void)
{
    test_put_key_dek_strength();
    test_put_key_psk();
    test_put_key_auto_personalized();
    case_6_5_5_4();
    case_6_5_5_5();
    case_6_5_5_6();
    case_6_5_5_1();
    case_6_5_5_2();
    case_6_5_5_des();
    case_6_5_7_1();
    case_6_5_7_2();
    test_put_key_gp();
    test_put_key_replace();
    test_put_key_scp80_sets();
    test_put_key_refusals();
    test_put_key_etsi_format();
    test_put_key_dap_set();
    test_put_key_first_set();
    test_put_key_room();
    test_put_key_isd_a_room();
    test_get_data_objects();
    test_get_data_old_resources();
    test_get_data_stored();
    test_get_data_key_information();
    test_get_data_diversification();
    test_get_data_individual();
    test_get_data_short_aid();
    test_get_data_resources_on_slice();
    test_sd_keyset_whole();
}
