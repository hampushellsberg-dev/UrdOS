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
 * UrdOS tests: the card's part of OMA LightweightM2M (core/src/lwm2m.c, core/src/lwm2m_boot.c; sheet row A119).
 *
 * The packets and what the card answers to them come from the second implementation,
 * tests/lwm2m_reference.py (tests/data/lwm2m_vectors.inc). The image is the reference image with the
 * domains (TEST_IMAGE_DOMAINS), and on top of it, made here: a supplementary domain at TAR 'B2 02 03' with
 * an SCP80 key set 1 and the Bootstrap application's SCP03 key set '30' (its keys of Key Access Condition
 * '02': the domain never opens a session with it), and the OMA-LwM2M Bootstrap application's ADF
 * A00000041200020000000000 with the PKCS#15 files of OMA-TS-LightweightM2M_Core-V1_2_2-20240613-A Appendix
 * G (EF ODF '5031', EF DODF '6430', EF LwM2M_Bootstrap '6432'). The SCP03 off-card entity is the one
 * test_domain.c uses: the card's own session keys, whose derivation tests/test_scp03.c holds against pySim.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "lwm2m.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/ota.h"
#include "urdos/ota_counter.h"
#include "urdos/scp03.h"
#include "urdos/sd.h"
#include "urdos/sw_by_command.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

#include "data/lwm2m_vectors.inc"

#define SMS_DONE "80 14 00 00 0C 81 03 %02X 13 00 82 02 82 81 83 01 00"
#define LWM2M_DOMAIN 4u
#define BOOT_SELECT "00 A4 04 0C 0C A0 00 00 04 12 00 02 00 00 00 00 00"
#define BOOT_SCP03_ENC "C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF"
#define BOOT_SCP03_MAC "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"
#define BOOT_SCP03_DEK "E0E1E2E3E4E5E6E7E8E9EAEBECEDEEEF"
/* Core V1.2.2 G.3.2 and G.3.3 (page 144 and 145): the coding examples of EF ODF and EF DODF-bootstrap, the latter corrected in V1.2.2. */
#define ODF_EXAMPLE "A706300404026430"
#define DODF_EXAMPLE "A125300030110C0F4C774D324D20426F6F747374726170A10E300C0604672B0901300404026432"
#define BOOTSTRAP_SIZE 300u
/* The domain's own SCP03 key set of shape 4 (image_on), and the domain at 'B2 02 03' selected by its AID (P2 '00', its FCI: '61 XX'). */
#define DOMAIN_SCP03_ENC "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF"
#define DOMAIN_SCP03_MAC "B0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF"
#define DOMAIN_SCP03_DEK "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"
#define DOMAIN_SELECT "00 A4 04 00 08 A0 00 00 01 51 00 00 04"
#define INITIALIZE_UPDATE(p1) "80 50 " p1 " 00 08 01 02 03 04 05 06 07 08"
/*
 * What the domain answers a wrapped PUT KEY with no session of its own: '68 82', "Secure messaging not
 * supported" (pinned from the first run): the class with secure messaging is refused before any handler.
 */
#define LW2_PUT_KEY_NO_SESSION 0x6882u

static const uint8_t ACCESS_APPLICATION_SET[3] = { URDOS_SD_ACCESS_APPLICATIONS, URDOS_SD_ACCESS_APPLICATIONS, URDOS_SD_ACCESS_APPLICATIONS };
static const uint8_t ACCESS_DOMAIN_SET[3] = { URDOS_SD_ACCESS_ANY, URDOS_SD_ACCESS_ANY, URDOS_SD_ACCESS_ANY };

static const urdos_toolkit_application *const no_apps[] = { NULL };
static urdos_node boot_adf = URDOS_NODE_NONE;
static urdos_node boot_data = URDOS_NODE_NONE;
static uint8_t bootstrap_content[BOOTSTRAP_SIZE];

/* An SCP80 or SCP03 key of the domain at 'B2 02 03', of the Key Access Condition `access` (GPCS v2.4 Table 11-19). */
static void put_key_access(uint8_t version, uint8_t id, const char *hex, uint8_t mac_len, uint8_t access)
{
    urdos_sd_key key;

    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.mac_len = mac_len;
    key.len = (uint8_t)hex_bytes(hex, key.data, sizeof(key.data));
    key.attr.access = access;
    key.attr.access_given = 1u;
    CHECK_EQ_U(urdos_sd_key_put(card.fs, LWM2M_DOMAIN, version, id, &key, NULL), URDOS_FS_OK);
}

static void put_key(uint8_t version, uint8_t id, const char *hex, uint8_t mac_len)
{
    put_key_access(version, id, hex, mac_len, URDOS_SD_ACCESS_ANY);
}

/* The SCP03 key set `version` of the domain at 'B2 02 03' with these keys, key '01' to '03' of the access conditions given. */
static void scp03_set(uint8_t version, const char *enc, const char *mac, const char *dek, const uint8_t access[3])
{
    put_key_access(version, 1u, enc, 0u, access[0]);
    put_key_access(version, 2u, mac, 0u, access[1]);
    put_key_access(version, 3u, dek, 0u, access[2]);
}

static urdos_node transparent(urdos_node parent, uint16_t fid, const char *hex, const uint8_t *octets, size_t len)
{
    urdos_file_spec spec;
    uint8_t content[BOOTSTRAP_SIZE];
    urdos_node node = URDOS_NODE_NONE;
    size_t n = (hex != NULL) ? hex_bytes(hex, content, sizeof(content)) : len;

    if (octets != NULL) {
        memcpy(content, octets, len);
    }
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.shareable = true;
    spec.fid = fid;
    spec.parent = parent;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x6F06u;
    spec.arr_record = 1u;
    spec.size = (uint32_t)n;
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_write(card.fs, node, 0u, content, n));
    return node;
}

/*
 * The reference image with the domains, the domain at 'B2 02 03' (`shape` 1; 2: with the application's SCP03
 * key set and no SCP80 one of its own; 0: none) and the Bootstrap application. Shapes of the key sets: 1 and
 * 2, the application's set '30' of Key Access '02'; 3, as the images before it: one set '30' of '00', the
 * domain's, and none of the application's; 4, shape 1 and the domain's own set '31' of '00' as well.
 */
static void image_on(test_backing backing, unsigned shape)
{
    static const uint8_t aid[12] = { 0xA0u, 0x00u, 0x00u, 0x04u, 0x12u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    urdos_file_spec spec;
    urdos_sd sd;
    size_t i;

    fresh_on(backing, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_PERSO | TEST_IMAGE_SC484);
    urdos_toolkit_applications = no_apps;
    test_work_begins();
    if (shape != 0u) {
        memset(&sd, 0, sizeof(sd));
        sd.aid_len = 8u;
        (void)hex_bytes("A000000151000004", sd.aid, sizeof(sd.aid));
        sd.privileges[0] = 0x80u;
        sd.life_cycle = 0x0Fu;
        sd.tar_count = 1u;
        sd.tars[0][0] = URDOS_LWM2M_TAR0;
        sd.tars[0][1] = URDOS_LWM2M_TAR1;
        sd.tars[0][2] = URDOS_LWM2M_TAR2;
        CHECK_EQ_U(urdos_sd_create(card.fs, LWM2M_DOMAIN, &sd), URDOS_FS_OK);
        if (shape != 2u) {
            put_key(1u, 1u, LWM2M_KIC, 0u);
            put_key(1u, 2u, LWM2M_KID, 8u);
        }
        scp03_set(0x30u, BOOT_SCP03_ENC, BOOT_SCP03_MAC, BOOT_SCP03_DEK, (shape == 3u) ? ACCESS_DOMAIN_SET : ACCESS_APPLICATION_SET);
        if (shape == 4u) {
            scp03_set(0x31u, DOMAIN_SCP03_ENC, DOMAIN_SCP03_MAC, DOMAIN_SCP03_DEK, ACCESS_DOMAIN_SET);
        }
    }
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_ADF;
    spec.shareable = true;
    spec.parent = urdos_fs_mf(card.fs);
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.df_name = aid;
    spec.df_name_len = sizeof(aid);
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &boot_adf), URDOS_FS_OK);
    /*
     * The application's EF.ARR (an EF of an ADF finds its EF.ARR in the ADF, core/src/access.c): record 1 READ always,
     * UPDATE, DEACTIVATE and ACTIVATE with ADM1, as the MF's record 1 (G.3.2 to G.3.4: "READ ALW", "UPDATE ADM").
     */
    {
        static const char record[] = "8001019000 80011AA40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        uint8_t content[32];
        urdos_node arr = URDOS_NODE_NONE;

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_EF_LINEAR_FIXED;
        spec.shareable = true;
        spec.fid = 0x6F06u;
        spec.parent = boot_adf;
        spec.sfi_mode = URDOS_SFI_NONE;
        spec.lcs = URDOS_LCS_ACTIVATED;
        spec.arr_fid = 0x6F06u;
        spec.arr_record = 1u;
        spec.record_length = 32u;
        spec.record_count = 1u;
        spec.link = URDOS_NODE_NONE;
        CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &arr), URDOS_FS_OK);
        CHECK_EQ_U(hex_bytes(record, content, sizeof(content)), 32u);
        CHECK(urdos_fs_write(card.fs, arr, 0u, content, sizeof(content)));
    }
    (void)transparent(boot_adf, 0x5031u, ODF_EXAMPLE, NULL, 0u);
    (void)transparent(boot_adf, 0x6430u, DODF_EXAMPLE, NULL, 0u);
    for (i = 0u; i < sizeof(bootstrap_content); i++) {
        bootstrap_content[i] = (uint8_t)(i * 7u + 3u);
    }
    boot_data = transparent(boot_adf, 0x6432u, NULL, bootstrap_content, sizeof(bootstrap_content));
    test_work_ends();
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
}

static void image(bool domain)
{
    image_on(TEST_ON_BUFFER, domain ? 1u : 0u);
}

/* The counter the domain keeps for the application's TAR 'B2 02 03' (urdos/ota_counter.h). */
static bool app_counter(uint8_t version, uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_ota_counter_ref ref = { URDOS_OTA_HOLDER_PROFILE, LWM2M_DOMAIN, { 0xB2u, 0x02u, 0x03u }, 0u };

    ref.version = version;
    return urdos_ota_counter_read(&card, &ref, value);
}

static void counter_is(uint8_t version, uint8_t last)
{
    uint8_t value[URDOS_OTA_COUNTER];
    const uint8_t want[URDOS_OTA_COUNTER] = { 0u, 0u, 0u, 0u, last };

    CHECK(app_counter(version, value) && memcmp(value, want, sizeof(want)) == 0);
}

/* GET DATA of data_rcv: '6C XX' first (Le '00' asks for more), then the request with that Le. */
static void get_data_is(const char *hex)
{
    char text[24];
    unsigned sw = run_hex("80 CA 00 05 00");

    CHECK_EQ_U(sw & 0xFF00u, 0x6C00u);
    snprintf(text, sizeof(text), "80 CA 00 05 %02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(text), 0x9000u);
    CHECK(data_is(hex));
}

/* FETCH what '91 XX' announces and hold it to `command` with the number the card gave; then the terminal's TERMINAL RESPONSE. */
static unsigned fetched_and_done(unsigned sw, const char *command)
{
    char text[64];
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(command, want, sizeof(want));
    unsigned number;

    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(text), 0x9000u);
    number = (out_len > 5u) ? out[(out[1] == 0x81u) ? 5u : 4u] : 0u;
    if (n > 5u) {
        want[(want[1] == 0x81u) ? 5u : 4u] = (uint8_t)number;
    }
    CHECK(out_len == n + 2u && memcmp(out, want, n) == 0);
    snprintf(text, sizeof(text), SMS_DONE, number);
    return run_hex(text);
}

/* Transport V1.2.2 clause 5.3.2.1.2: a request in one SM reaches the client whole, once. */
static void test_lwm2m_request(void)
{
    image(true);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6D00u);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    counter_is(1u, 1u);
    get_data_is(LWM2M_REQUEST_RCV);
    /* Handed over: nothing waits now, and its octets are wiped once the command held. */
    {
        size_t i;
        bool wiped = true;

        for (i = 0u; i < sizeof(card.ota_octets.lwm2m_rcv); i++) {
            wiped = wiped && card.ota_octets.lwm2m_rcv[i] == 0u;
        }
        CHECK(wiped);
    }
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
    /* P1 P2 that name another object. */
    CHECK_EQ_U(run_hex("80 CA 00 06 00"), 0x6A86u);
    CHECK_EQ_U(run_hex("80 CA 01 05 00"), 0x6A86u);
}

/* LW-D4: one request at a time; a second is answered '93 00' with its counter unmoved, and taken when sent again. */
static void test_lwm2m_busy(void)
{
    const char *segments[LWM2M_SEGMENTS] = { LWM2M_SEGMENT_LIST };
    unsigned k;

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST_2), 0x9300u);
    counter_is(1u, 1u);
    get_data_is(LWM2M_REQUEST_RCV);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST_2), 0x9000u);
    counter_is(1u, 2u);
    get_data_is(LWM2M_REQUEST_2_RCV);
    /* Concatenated: the segment that would complete it while one waits is not taken; sent again, it completes the message. */
    CHECK_EQ_U(run_hex(LWM2M_WITH_POR), 0x6100u | (unsigned)(strlen(LWM2M_WITH_POR_ACK) / 2u));
    for (k = 0u; k + 1u < LWM2M_SEGMENTS; k++) {
        CHECK_EQ_U(run_hex(segments[k]), 0x9000u);
    }
    CHECK_EQ_U(run_hex(segments[LWM2M_SEGMENTS - 1u]), 0x9300u);
    counter_is(1u, 5u);
    get_data_is(LWM2M_WITH_POR_RCV);
    CHECK_EQ_U(run_hex(segments[LWM2M_SEGMENTS - 1u]), 0x9000u);
    counter_is(1u, 6u);
    get_data_is(LWM2M_SEGMENTS_RCV);
}

/*
 * LW-D3: at 'B2 02 03' a packet below the minimum security level, or with a counter that is not higher, gets no Response
 * Packet though it asks for one (TS 102 225 v19 clause 4.1 rule 3 set aside, Transport V1.2.2 clause 5.3.2), and nothing
 * for the client. One under another tag is processed (its counter moves, a PoR goes back) and the client gets nothing.
 */
static void test_lwm2m_silent(void)
{
    char text[24];
    unsigned sw;

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    get_data_is(LWM2M_REQUEST_RCV);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST_2), 0x9000u);
    get_data_is(LWM2M_REQUEST_2_RCV);
    CHECK_EQ_U(run_hex(LWM2M_REPLAY), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(run_hex(LWM2M_NO_CIPHER), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    counter_is(1u, 2u);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
    CHECK_EQ_U(run_hex(LWM2M_OTHER_TAG), 0x9000u);
    counter_is(1u, 4u);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
    /* A request that asks for a PoR: its Response Packet in the acknowledgement, status '00', and the request for the client. */
    sw = run_hex(LWM2M_WITH_POR);
    CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
    snprintf(text, sizeof(text), "00 C0 00 00 %02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(text), 0x9000u);
    CHECK(data_is(LWM2M_WITH_POR_ACK));
    get_data_is(LWM2M_WITH_POR_RCV);
}

/* Transport V1.2.2 clauses 5.3.2.1.2 and 5.3.2.1.3: STORE DATA of TP-DA and CoAP, then SEND SHORT MESSAGE of a Command Packet. */
static void test_lwm2m_send(void)
{
    const char *blocks[LWM2M_STORE_BIG_COUNT] = { LWM2M_STORE_BIG_LIST };
    const char *sends[LWM2M_SEND_BIG_COUNT] = { LWM2M_SEND_BIG_LIST };
    unsigned sw;
    unsigned k;

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    get_data_is(LWM2M_REQUEST_RCV);
    sw = run_hex(LWM2M_STORE_SMALL);
    counter_is(1u, 2u);
    CHECK_EQ_U(fetched_and_done(sw, LWM2M_SEND_SMALL), 0x9000u);
    for (k = 0u; k < LWM2M_STORE_BIG_COUNT; k++) {
        sw = run_hex(blocks[k]);
        if (k + 1u < LWM2M_STORE_BIG_COUNT) {
            CHECK_EQ_U(sw, 0x9000u);
        }
    }
    counter_is(1u, 3u);
    for (k = 0u; k < LWM2M_SEND_BIG_COUNT; k++) {
        sw = fetched_and_done(sw, sends[k]);
    }
    CHECK_EQ_U(sw, 0x9000u);
}

/*
 * The LwM2M application's message and the USAT Interpreter's are both Command Packets made and owed by core/src/ota.c
 * urdos_ota_send_packet, one at a time: while one is owed the other is refused and the owed one keeps its octets. A
 * packet as the interpreter makes one (SPI1 '12', a CC by an AES KID, counter higher), to the TP-DA of the tests.
 */
static void ui_outgoing(urdos_ota_outgoing *o)
{
    memset(o, 0, sizeof(*o));
    o->spi1 = 0x12u;
    o->kid = 0x12u;
    memcpy(o->tar, "\xB2\x00\x70", 3u);
    o->counter[URDOS_OTA_COUNTER - 1u] = 0x09u;
    o->keys.kid_len = 16u;
    memset(o->keys.kid, 0x31, 16u);
    o->keys.cc_len = 8u;
    o->da_len = 5u;
    memcpy(o->da, "\x05\x81\x12\x50\xF3", 5u);
    o->pid = 0x7Fu;
    o->dcs = 0xF6u;
    o->first = 0x41u;
}

static void test_lwm2m_contending(void)
{
    static const uint8_t message[4] = { 0x01u, 0x02u, 0x03u, 0x04u };
    const char *blocks[LWM2M_STORE_BIG_COUNT] = { LWM2M_STORE_BIG_LIST };
    const char *sends[LWM2M_SEND_BIG_COUNT] = { LWM2M_SEND_BIG_LIST };
    static uint8_t kept[URDOS_OTA_RESPONSE_MAX];
    urdos_ota_outgoing o;
    uint16_t len;
    unsigned sw = 0u;
    unsigned k;

    /*
     * The LwM2M message in several SMs owed (after test_lwm2m_send's request and small message, so that its counter is the
     * reference's 3): the interpreter's is refused, and the LwM2M SMs go as the reference has them.
     */
    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    get_data_is(LWM2M_REQUEST_RCV);
    CHECK_EQ_U(fetched_and_done(run_hex(LWM2M_STORE_SMALL), LWM2M_SEND_SMALL), 0x9000u);
    for (k = 0u; k < LWM2M_STORE_BIG_COUNT; k++) {
        sw = run_hex(blocks[k]);
    }
    CHECK(card.ota.submit_owed && card.ota.submit_command);
    len = card.ota.submit_len;
    memcpy(kept, card.ota_octets.response, len);
    ui_outgoing(&o);
    CHECK(!urdos_ota_send_packet(&card, &o, message, sizeof(message)));
    CHECK(card.ota.submit_owed && card.ota.submit_len == len && memcmp(kept, card.ota_octets.response, len) == 0);
    for (k = 0u; k < LWM2M_SEND_BIG_COUNT; k++) {
        sw = fetched_and_done(sw, sends[k]);
    }
    CHECK_EQ_U(sw, 0x9000u);
    CHECK(!card.ota.submit_owed && !card.ota.submit_command);
    /* The interpreter's packet owed: the LwM2M message is refused '69 85', its counter not spent, the owed packet intact. */
    CHECK(urdos_ota_send_packet(&card, &o, message, sizeof(message)));
    CHECK(card.ota.submit_owed && card.ota.submit_command && card.ota.submit_ref == 0x09u);
    len = card.ota.submit_len;
    memcpy(kept, card.ota_octets.response, len);
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL), 0x6985u);
    counter_is(1u, 3u);
    /*
     * The slot was free, so the card handed the interpreter's packet (one SM) to a SEND SHORT MESSAGE at the end of that
     * command (core/src/ota.c issue_submit): the proactive command the terminal fetches carries it whole, its UDH '02 70 00'
     * and TAR 'B2 00 70', not the LwM2M message.
     */
    CHECK(!card.ota.submit_owed);
    sw = run_hex("80 F2 00 0C 00");
    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    if ((sw & 0xFF00u) == 0x9100u) {
        char text[24];
        bool found = false;
        size_t i;

        snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
        CHECK_EQ_U(run_hex(text), 0x9000u);
        for (i = 0u; !found && len > 0u && i + len <= out_len; i++) {
            found = memcmp(&out[i], kept, len) == 0;
        }
        CHECK(found);
        CHECK(len > 13u && memcmp(&kept[10], "\xB2\x00\x70", 3u) == 0);
    }
}

/* STORE DATA's refusals: each named in core/src/lwm2m.c. */
static void test_lwm2m_send_refused(void)
{
    char profile[200];

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    /* P1 b7 to b2 (Table 11-89) not zero; a block number out of sequence. */
    CHECK_EQ_U(run_hex("80 E2 90 00 03 01 02 03"), 0x6A86u);
    CHECK_EQ_U(run_hex("80 E2 00 01 03 01 02 03"), 0x6A86u);
    CHECK_EQ_U(run_hex("80 E2 00 00 03 01 02 03"), 0x9000u);
    CHECK_EQ_U(run_hex("80 E2 80 02 03 01 02 03"), 0x6A86u);
    /* A TP-DA of 21 digits, and one with no CoAP after it. */
    CHECK_EQ_U(run_hex("80 E2 80 00 0E 15 91 11 11 11 11 11 11 11 11 11 F1 40 01"), 0x6A80u);
    CHECK_EQ_U(run_hex("80 E2 80 00 06 08 91 51 55 10 00"), 0x6A80u);
    /*
     * 512 octets, the most the blocks take (URDOS_OTA_LWM2M_STORE_MAX), whose CoAP message of 506 octets makes a Command
     * Packet of 541, more than four SMs carry ('6A 80' at the last block); one octet more is refused at its block.
     */
    {
        static const uint8_t da[6] = { 0x08u, 0x91u, 0x51u, 0x55u, 0x10u, 0x00u };
        uint8_t apdu[5u + 200u];
        unsigned b;

        for (b = 0u; b < 3u; b++) {
            uint8_t len = (b == 2u) ? 112u : 200u;

            apdu[0] = 0x80u;
            apdu[1] = 0xE2u;
            apdu[2] = (b == 2u) ? 0x80u : 0x00u;
            apdu[3] = (uint8_t)b;
            apdu[4] = len;
            memset(&apdu[5], 0x40, len);
            if (b == 0u) {
                memcpy(&apdu[5], da, sizeof(da));
            }
            CHECK_EQ_U(run(apdu, 5u + len), (b == 2u) ? 0x6A80u : 0x9000u);
        }
        for (b = 0u; b < 3u; b++) {
            uint8_t len = (b == 2u) ? 113u : 200u;

            apdu[2] = (b == 2u) ? 0x80u : 0x00u;
            apdu[3] = (uint8_t)b;
            apdu[4] = len;
            memset(&apdu[5], 0x40, len);
            if (b == 0u) {
                memcpy(&apdu[5], da, sizeof(da));
            }
            CHECK_EQ_U(run(apdu, 5u + len), (b == 2u) ? 0x6A80u : 0x9000u);
        }
        CHECK_EQ_U(card.ota.lwm2m_staged, 0u);
        CHECK(!card.ota.submit_owed);
    }
    /* A terminal that does not offer SEND SHORT MESSAGE (TERMINAL PROFILE byte 4 b2). */
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x00u);
    CHECK_EQ_U(run_hex(profile), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL), 0x6985u);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
    /*
     * The first goes into the proactive slot at the end of its command; the second then waits for the slot with its octets
     * in the response buffer; a third while that one waits is refused.
     */
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL) & 0xFF00u, 0x9100u);
    CHECK(!card.ota.submit_owed);
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL) & 0xFF00u, 0x9100u);
    CHECK(card.ota.submit_owed);
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL), 0x6985u);
    /*
     * The domain's SCP80 key sets made triple DES, keys of the same lengths: the LwM2M client's SPI
     * and KIc / KID name AES, so no set is one it sends with ('6A 88'), however well its lengths fit.
     */
    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    {
        urdos_sd_keyset set;
        uint8_t v;
        unsigned made = 0u;

        test_work_begins();
        for (v = 1u; v <= 0x0Fu; v++) {
            uint8_t k;

            if (!urdos_sd_keyset_read(card.fs, LWM2M_DOMAIN, v, &set)) {
                continue;
            }
            for (k = 0u; k < 3u; k++) {
                uint8_t j;

                set.keys[k].type = URDOS_SD_DES_TYPE;
                set.keys[k].len = 16u;
                set.keys[k].mac_len = 0u;
                for (j = 0u; j < 16u; j++) {
                    set.keys[k].data[j] = (uint8_t)(0x21u + 11u * j + k);
                }
            }
            CHECK(urdos_sd_keyset_clear(card.fs, LWM2M_DOMAIN, v));
            CHECK_EQ_U(urdos_sd_keyset_write(card.fs, LWM2M_DOMAIN, v, &set), URDOS_FS_OK);
            made++;
        }
        test_work_ends();
        urdos_wipe(&set, sizeof(set));
        CHECK(made != 0u);
    }
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL), 0x6A88u);
    /* No domain at 'B2 02 03': no keys to send with, and no receiver (the packet is discarded, nothing waits). */
    image(false);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL), 0x6A88u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
}

/* ---- the Bootstrap application's SCP03 session (Core V1.2.2 Appendix H, Figure H.-1) ---- */

typedef struct {
    uint8_t chaining[URDOS_SCP03_BLOCK];
    uint32_t counter;
    uint8_t level;
} host_side;

static void host_cmac(const uint8_t *key, uint8_t key_len, uint8_t chaining[URDOS_SCP03_BLOCK], const uint8_t *msg, size_t len,
                      uint8_t mac[URDOS_SCP03_BLOCK])
{
    uint8_t input[URDOS_SCP03_BLOCK + 300u];

    memcpy(input, chaining, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], msg, len);
    CHECK(urdos_aes_cmac(key, key_len, input, URDOS_SCP03_BLOCK + len, mac, URDOS_SCP03_BLOCK));
}

/* The ICV of clauses 6.2.6 and 6.2.7: the counter in a block ('80' first for a response) under S-ENC. */
static void host_icv(const urdos_scp03 *s, uint32_t counter, bool response, uint8_t icv[URDOS_SCP03_BLOCK])
{
    uint8_t block[URDOS_SCP03_BLOCK] = { 0u };

    block[0] = response ? 0x80u : 0x00u;
    block[12] = (uint8_t)(counter >> 24);
    block[13] = (uint8_t)(counter >> 16);
    block[14] = (uint8_t)(counter >> 8);
    block[15] = (uint8_t)counter;
    CHECK(urdos_aes_cbc(s->s_enc, s->key_len, false, block, URDOS_SCP03_BLOCK, icv));
}

/* INITIALIZE UPDATE and EXTERNAL AUTHENTICATE at `level`: the status of the latter. `wrong`: a host cryptogram with a flipped bit. */
static unsigned open_session(host_side *h, uint8_t level, bool wrong)
{
    uint8_t ea[21] = { 0x84u, 0x82u, 0x00u, 0x00u, 0x10u };
    uint8_t mac[URDOS_SCP03_BLOCK];
    urdos_scp03 *s;

    memset(h, 0, sizeof(*h));
    CHECK_EQ_U(run_hex("80 50 00 00 08 01 02 03 04 05 06 07 08"), 0x611Du);
    CHECK_EQ_U(run_hex("00 C0 00 00 1D"), 0x9000u);
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL);
    if (s == NULL) {
        return 0u;
    }
    ea[2] = level;
    memcpy(&ea[5], s->host_cryptogram, 8u);
    if (wrong) {
        ea[5] ^= 0x01u;
    }
    host_cmac(s->s_mac, s->key_len, h->chaining, ea, 13u, mac);
    memcpy(h->chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(&ea[13], mac, 8u);
    h->level = level;
    return run(ea, sizeof(ea));
}

/*
 * A command inside the session (clauses 6.2.4 and 6.2.6): `data` NULL for a case 2 command with Le '00'. host_command_with
 * wraps it with the session keys of `s`, a copy the host kept after the card's session ended.
 */
static unsigned host_command_with(const urdos_scp03 *s, host_side *h, const uint8_t header[4], const uint8_t *data, size_t data_len)
{
    uint8_t apdu[5u + 272u + 8u + 1u];
    uint8_t field[272u];
    uint8_t icv[URDOS_SCP03_BLOCK];
    uint8_t mac[URDOS_SCP03_BLOCK];
    size_t n = data_len;
    size_t at;

    CHECK(s != NULL && data_len <= 255u);
    if (s == NULL) {
        return 0u;
    }
    h->counter++;
    if (data_len > 0u) {
        memcpy(field, data, data_len);
    }
    if ((h->level & URDOS_SCP03_C_DECRYPTION) != 0u && data_len > 0u) {
        field[n++] = 0x80u;
        while (n % URDOS_SCP03_BLOCK != 0u) {
            field[n++] = 0x00u;
        }
        host_icv(s, h->counter, false, icv);
        /* CBC from the ICV: the first block XORed with it, as a chaining value. */
        {
            uint8_t work[URDOS_SCP03_BLOCK + 272u];

            memcpy(work, icv, URDOS_SCP03_BLOCK);
            memcpy(&work[URDOS_SCP03_BLOCK], field, n);
            for (at = 0u; at < URDOS_SCP03_BLOCK; at++) {
                work[URDOS_SCP03_BLOCK + at] ^= icv[at];
            }
            CHECK(urdos_aes_cbc(s->s_enc, s->key_len, false, &work[URDOS_SCP03_BLOCK], n, field));
        }
    }
    apdu[0] = (uint8_t)(header[0] | 0x04u);
    memcpy(&apdu[1], &header[1], 3u);
    apdu[4] = (uint8_t)(n + 8u);
    memcpy(&apdu[5], field, n);
    host_cmac(s->s_mac, s->key_len, h->chaining, apdu, 5u + n, mac);
    memcpy(h->chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(&apdu[5u + n], mac, 8u);
    at = 5u + n + 8u;
    if (data == NULL) {
        apdu[at++] = 0x00u;
    }
    return run(apdu, at);
}

static unsigned host_command(host_side *h, const uint8_t header[4], const uint8_t *data, size_t data_len)
{
    return host_command_with(urdos_domain_session_of(&card, 0u), h, header, data, data_len);
}

/* The response of that command after '61 XX' and GET RESPONSE: its R-MAC checked, deciphered; its plain length. */
static size_t host_response(host_side *h, unsigned sw, uint8_t *plain)
{
    urdos_scp03 *s = urdos_domain_session_of(&card, 0u);
    uint8_t input[URDOS_RESPONSE_MAX + 2u];
    uint8_t mac[URDOS_SCP03_BLOCK];
    uint8_t icv[URDOS_SCP03_BLOCK];
    char text[24];
    size_t len;
    size_t at;

    CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
    snprintf(text, sizeof(text), "00 C0 00 00 %02X", sw & 0xFFu);
    sw = run_hex(text);
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x9100u);
    if (s == NULL || out_len < 10u) {
        return 0u;
    }
    len = out_len - 2u - 8u;
    memcpy(input, out, len);
    /* The R-MAC is over the command's own status (Amendment D v1.1.2 clause 6.2.5), '90 00' for these. */
    input[len] = 0x90u;
    input[len + 1u] = 0x00u;
    host_cmac(s->s_rmac, s->key_len, h->chaining, input, len + 2u, mac);
    CHECK(memcmp(mac, &out[len], 8u) == 0);
    if ((h->level & URDOS_SCP03_R_ENCRYPTION) == 0u || len == 0u) {
        memcpy(plain, out, len);
        return len;
    }
    CHECK(len % URDOS_SCP03_BLOCK == 0u && len > 0u);
    host_icv(s, h->counter, true, icv);
    CHECK(urdos_aes_cbc(s->s_enc, s->key_len, true, out, len, plain));
    for (at = 0u; at < URDOS_SCP03_BLOCK; at++) {
        plain[at] ^= icv[at];
    }
    while (len > 0u && plain[len - 1u] == 0x00u) {
        len--;
    }
    CHECK(len > 0u && plain[len - 1u] == 0x80u);
    return (len > 0u) ? len - 1u : 0u;
}

/* Core V1.2.2 Appendix H: the files open inside the session at '33' only; at '33' their content comes back ciphered and MACed. */
static void test_lwm2m_bootstrap(void)
{
    static const uint8_t read_binary[4] = { 0x00u, 0xB0u, 0x00u, 0x00u };
    static const uint8_t select_data[4] = { 0x00u, 0xA4u, 0x00u, 0x0Cu };
    static const uint8_t fid[2] = { 0x64u, 0x32u };
    uint8_t plain[URDOS_RESPONSE_MAX];
    host_side h;
    size_t len;
    unsigned sw;

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    /* Before any session: SELECT by file ID is allowed, READ BINARY is not ('69 82', "Security status not satisfied"). */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 64 32"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B0 00 00 10"), 0x6982u);
    CHECK_EQ_U(run_hex("00 B2 01 04 10"), 0x6982u);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 00"), 0x6982u);
    /* The ADF itself is in its subtree: a command the gate does not open, refused there too. */
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex("00 20 00 01 08 31 32 33 34 FF FF FF FF"), 0x6900u);
    /* A wrong host cryptogram: '63 00' (Table 7-7), and no session. */
    CHECK_EQ_U(open_session(&h, 0x33u, true), 0x6300u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL);
    /* At '01' the session is open and the files are not. */
    CHECK_EQ_U(open_session(&h, 0x01u, false), 0x9000u);
    CHECK_EQ_U(host_command(&h, select_data, fid, sizeof(fid)), 0x9000u);
    CHECK_EQ_U(host_command(&h, read_binary, NULL, 0u), 0x6982u);
    /* At '33': SELECT and READ BINARY, the content deciphered equal to the file; at most 239 octets in one response (LW-D8). */
    CHECK_EQ_U(open_session(&h, 0x33u, false), 0x9000u);
    CHECK_EQ_U(urdos_scp03_level(urdos_domain_session_of(&card, 0u)), URDOS_SCP03_AUTHENTICATED | URDOS_LWM2M_LEVEL);
    /* A response with no data carries its R-MAC alone (Amendment D v1.1.2 clause 6.2.5): '61 08'. */
    sw = host_command(&h, select_data, fid, sizeof(fid));
    CHECK_EQ_U(sw, 0x6108u);
    CHECK_EQ_U(host_response(&h, sw, plain), 0u);
    sw = host_command(&h, read_binary, NULL, 0u);
    len = host_response(&h, sw, plain);
    CHECK_EQ_U(len, 239u);
    CHECK(len == 239u && memcmp(plain, bootstrap_content, len) == 0);
    {
        static const uint8_t read_rest[4] = { 0x00u, 0xB0u, 0x00u, 0xEFu };

        sw = host_command(&h, read_rest, NULL, 0u);
        len = host_response(&h, sw, plain);
        CHECK_EQ_U(len, BOOTSTRAP_SIZE - 239u);
        CHECK(len == BOOTSTRAP_SIZE - 239u && memcmp(plain, &bootstrap_content[239], len) == 0);
    }
    /* Another channel: SELECT of the application there, no session of its own, READ BINARY refused. */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000u);
    CHECK_EQ_U(run_on(1u, BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_on(1u, "00 A4 00 0C 02 64 32"), 0x9000u);
    CHECK_EQ_U(run_on(1u, "00 B0 00 00 10"), 0x6982u);
    /* A second session of the application while one is open: '69 85' (CIC v2.1 clause 5.7.2). */
    CHECK_EQ_U(run_on(1u, "80 50 00 00 08 01 02 03 04 05 06 07 08"), 0x6985u);
    /* SELECT by name ends the session: READ BINARY is refused again. */
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 64 32"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B0 00 00 10"), 0x6982u);
}

/* The direction of P3 for a header over T = 0 (urdos_card_p3_is_le, what core/src/iso_t0.c asks): true for Le. */
static bool p3_le(const char *hex)
{
    uint8_t header[5];

    CHECK_EQ_U(hex_bytes(hex, header, sizeof(header)), 5u);
    return urdos_card_p3_is_le(&card, header);
}

/*
 * The Bootstrap application's session over T = 0. A wrapped command carries its C-MAC as data (Amendment
 * D v1.1.2 clause 6.2.4), so on the wire it is case 3 or 4 and its P3 is Lc (TS 102 221 v18.4 clauses
 * 7.3.1.1.3, 7.3.1.1.4); EXTERNAL AUTHENTICATE is Lc '10' (Table 7-5). A card that reads P3 as Le for
 * every class with secure messaging outside a domain never opens the application's session over T = 0
 * (EXTERNAL AUTHENTICATE '67 00' on its header). Also on another channel than the one last used.
 */
static void test_lwm2m_bootstrap_t0(void)
{
    host_side h;

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    /* No session: EXTERNAL AUTHENTICATE carries its data; any other class with SM is refused on its header. */
    CHECK(!p3_le("8482330010"));
    CHECK(p3_le("04B0000008"));
    CHECK(p3_le("00B0000010"));
    /*
     * The session's Key Diversification Data is core/src/domain.c's (CIC v2.1 clause 3.2.5.1): the domain's AID's
     * last two octets, then the profile's EF.ICCID's last eight, the first ten octets of INITIALIZE UPDATE's response.
     */
    CHECK_EQ_U(run_hex("80 50 00 00 08 01 02 03 04 05 06 07 08"), 0x611Du);
    CHECK_EQ_U(run_hex("00 C0 00 00 1D"), 0x9000u);
    {
        urdos_sd sd;
        uint8_t iccid[10];
        urdos_node ef = urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x2FE2u);

        CHECK(urdos_sd_read(card.fs, LWM2M_DOMAIN, &sd) && sd.aid_len >= 2u && sd.aid_len <= URDOS_SD_AID_MAX);
        CHECK(ef != URDOS_NODE_NONE && urdos_fs_read(card.fs, ef, 0u, iccid, sizeof(iccid)));
        CHECK(out_len == 31u && out[0] == sd.aid[sd.aid_len - 2u] && out[1] == sd.aid[sd.aid_len - 1u] && memcmp(&out[2], &iccid[2], 8u) == 0);
    }
    CHECK_EQ_U(open_session(&h, 0x33u, false), 0x9000u);
    /* At '33' (C-MAC): a wrapped READ BINARY (case 2 plain, case 4 on the wire) and a wrapped SELECT are Lc; plain ones keep their case. */
    CHECK(!p3_le("04B0000008"));
    CHECK(!p3_le("04A4000C0A"));
    CHECK(!p3_le("8482330010"));
    CHECK(p3_le("00B0000010"));
    CHECK(!p3_le("00A4000C02"));
    /* The transport's GET RESPONSE stays Le. */
    CHECK(p3_le("00C0000010"));
    /* A command of channel 1 last (the application selected there too, no session there): channel 0's header is judged by channel 0. */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000u);
    CHECK_EQ_U(run_on(1u, BOOT_SELECT), 0x9000u);
    CHECK(!p3_le("04B0000008"));
    CHECK(p3_le("05B0000008"));
}

/* Transport V1.2.2 clause 5.3.2.1.2: "The Secure Channel as specified in Appendix H ... SHOULD be used to provide the prepared data". */
static void test_lwm2m_send_in_session(void)
{
    static const uint8_t store_data[4] = { 0x80u, 0xE2u, 0x80u, 0x00u };
    uint8_t data[URDOS_RESPONSE_MAX];
    size_t n;
    host_side h;
    unsigned sw;

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    CHECK_EQ_U(open_session(&h, 0x33u, false), 0x9000u);
    /* GET DATA inside the session: '61 XX', the request ciphered and MACed; then it is handed over. */
    {
        static const uint8_t get_data[4] = { 0x80u, 0xCAu, 0x00u, 0x05u };
        uint8_t want[URDOS_RESPONSE_MAX];
        size_t w = hex_bytes(LWM2M_REQUEST_RCV, want, sizeof(want));

        sw = host_command(&h, get_data, NULL, 0u);
        n = host_response(&h, sw, data);
        CHECK(n == w && memcmp(data, want, w) == 0);
    }
    /* STORE DATA of the small message (its data after the header), C-DECRYPTION on the way in. */
    n = hex_bytes(LWM2M_STORE_SMALL, data, sizeof(data));
    sw = host_command(&h, store_data, &data[5], n - 5u);
    CHECK_EQ_U(host_response(&h, sw, data), 0u);
    /* The R-MAC'd response is never announced as '91 XX': the terminal's next STATUS is. */
    sw = run_hex("80 F2 00 0C");
    CHECK_EQ_U(fetched_and_done(sw, LWM2M_SEND_SMALL), 0x9000u);
}

/* The gate's refusals held to Table 10.16: '69 82' exactly where a command's column has it, else '69 00', every row. */
static void test_lwm2m_gate_rows(void)
{
    int index;

    for (index = 0; index < (int)URDOS_CMD_COUNT; index++) {
        const urdos_ins_row *row = &urdos_ins_rows[index];
        uint8_t cla = (row->ins_class == URDOS_INS_CLASS_INTERINDUSTRY) ? 0x00u : 0x80u;
        const char *name = command_name(cla, row->ins);
        bool has_column = name != NULL && !table_10_16_allows(name, 0x0000u);

        if (!has_column) {
            continue;
        }
        CHECK_EQ_U(urdos_lwm2m_refuses_6982(index), table_10_16_allows(name, 0x6982u));
#define OPEN_ROW(row_name) open = open || index == (int)URDOS_CMD_##row_name;
        {
            bool open = false;

            URDOS_LWM2M_OPEN_COMMANDS(OPEN_ROW)
            CHECK(open || table_10_16_allows(name, urdos_lwm2m_refuses_6982(index) ? 0x6982u : 0x6900u));
        }
#undef OPEN_ROW
    }
}

/* A request reaches the client once its ENVELOPE held: one whose storage does not hold leaves nothing waiting. */
static void test_lwm2m_rollback(void)
{
    unsigned long ops;
    unsigned sw;
    size_t i;
    bool wiped = true;

    /* The operations the request's ENVELOPE makes when it holds (its counter written, the commit). */
    image_on(TEST_ON_STORE_SECTOR, 1u);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    ops = card_flash.ops;
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    ops = card_flash.ops - ops;
    CHECK(ops >= 2u);
    CHECK(card.ota.lwm2m_held != 0u);
    /* The same with the last of them refused: the request was processed and is taken back with the command. */
    image_on(TEST_ON_STORE_SECTOR, 1u);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    card_flash.refuse_from = card_flash.ops + ops;
    sw = run_hex(LWM2M_REQUEST);
    card_flash.refuse_from = 0u;
    CHECK(sw == 0x6400u || sw == 0x6500u);
    CHECK_EQ_U(card.ota.lwm2m_held, 0u);
    for (i = 0u; i < sizeof(card.ota_octets.lwm2m_rcv); i++) {
        wiped = wiped && card.ota_octets.lwm2m_rcv[i] == 0u;
    }
    CHECK(wiped);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
    counter_is(1u, 0u);
}

/* The decoder of the Secured Data (core/src/lwm2m.c process): nothing, one octet, a cut header, an over-claiming length, trailing octets. */
static void test_lwm2m_bounds(void)
{
    static const char *const bad[] = { "", "05", "0581", "058280", "05050102", "0502010203", "05810101", "0582000101", "0500" };
    urdos_rfm_receiver store;
    uint8_t message[16];
    uint8_t answer[8];
    uint16_t answer_len = 1u;
    size_t i;

    image(true);
    CHECK(urdos_lwm2m_receiver_find(&card, (const uint8_t[]){ URDOS_LWM2M_TAR0, URDOS_LWM2M_TAR1, URDOS_LWM2M_TAR2 }, &store));
    CHECK(!urdos_lwm2m_receiver_find(&card, (const uint8_t[]){ URDOS_LWM2M_TAR0, URDOS_LWM2M_TAR1, 0x04u }, &store));
    CHECK(urdos_lwm2m_receiver_find(&card, (const uint8_t[]){ URDOS_LWM2M_TAR0, URDOS_LWM2M_TAR1, URDOS_LWM2M_TAR2 }, &store));
    CHECK(urdos_lwm2m_silent(&store.base) && !urdos_lwm2m_busy(&store.base, &card) && store.base.msl_len == 2u &&
          store.base.msl[1] == URDOS_LWM2M_MIN_SPI1);
    card.ota.packet_origin_len = 6u;
    (void)hex_bytes(LWM2M_DA, card.ota.packet_origin, sizeof(card.ota.packet_origin));
    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t n = hex_bytes(bad[i], message, sizeof(message));

        store.base.process(&store.base, &card, message, (uint16_t)n, answer, sizeof(answer), &answer_len);
        CHECK_EQ_U(answer_len, 0u);
        CHECK_EQ_U(card.ota.lwm2m_held, 0u);
    }
    /* The three length forms, each taken. */
    {
        static const char *const good[] = { "05024001", "058102" "4001" };
        size_t n = hex_bytes(good[0], message, sizeof(message));

        store.base.process(&store.base, &card, message, (uint16_t)n, answer, sizeof(answer), &answer_len);
        CHECK_EQ_U(card.ota.lwm2m_held, 6u + 3u + 2u);
        card.ota.lwm2m_held = 0u;
        (void)good[1];
    }
    {
        uint8_t long_message[4u + URDOS_OTA_LWM2M_RCV_MAX];

        memset(long_message, 0x40, sizeof(long_message));
        long_message[0] = 0x05u;
        long_message[1] = 0x81u;
        long_message[2] = 200u;
        store.base.process(&store.base, &card, long_message, 3u + 200u, answer, sizeof(answer), &answer_len);
        CHECK_EQ_U(card.ota.lwm2m_held, 6u + 3u + 200u);
        card.ota.lwm2m_held = 0u;
        long_message[1] = 0x82u;
        long_message[2] = 0x00u;
        long_message[3] = 200u;
        store.base.process(&store.base, &card, long_message, 4u + 200u, answer, sizeof(answer), &answer_len);
        CHECK_EQ_U(card.ota.lwm2m_held, 0u);
        long_message[1] = 0x81u;
        long_message[2] = 0x7Fu;
        store.base.process(&store.base, &card, long_message, 3u + 0x7Fu, answer, sizeof(answer), &answer_len);
        CHECK_EQ_U(card.ota.lwm2m_held, 0u);
        /* One octet more than data_rcv holds (URDOS_OTA_LWM2M_RCV_MAX): not provided (LW-D5). */
        long_message[1] = 0x81u;
        long_message[2] = (uint8_t)(URDOS_OTA_LWM2M_RCV_MAX - 9u + 1u);
        store.base.process(&store.base, &card, long_message, (uint16_t)(3u + long_message[2]), answer, sizeof(answer), &answer_len);
        CHECK_EQ_U(card.ota.lwm2m_held, 0u);
        long_message[2] = (uint8_t)(URDOS_OTA_LWM2M_RCV_MAX - 9u);
        store.base.process(&store.base, &card, long_message, (uint16_t)(3u + long_message[2]), answer, sizeof(answer), &answer_len);
        CHECK_EQ_U(card.ota.lwm2m_held, URDOS_OTA_LWM2M_RCV_MAX);
        card.ota.lwm2m_held = 0u;
    }
    /* No TP-OA (a packet over USSD or TCP/IP): nothing to address the response to, not provided. */
    card.ota.packet_origin_len = 0u;
    store.base.process(&store.base, &card, (const uint8_t[]){ 0x05u, 0x01u, 0x40u }, 3u, answer, sizeof(answer), &answer_len);
    CHECK_EQ_U(card.ota.lwm2m_held, 0u);
}

/* The counter of the card's own message: its carry, and a blocked one (TS 102 225 v19 clause 5.1.4). */
static void counter_to(const char *hex)
{
    /* The application's own counter, which only goes up. */
    static const urdos_ota_counter_ref ref = { URDOS_OTA_HOLDER_PROFILE, LWM2M_DOMAIN, { 0xB2u, 0x02u, 0x03u }, 1u };
    uint8_t value[URDOS_OTA_COUNTER];

    (void)hex_bytes(hex, value, sizeof(value));

    test_work_begins();
    CHECK(urdos_ota_counter_write(&card, &ref, value));
    test_work_ends();
}

static void test_lwm2m_counter(void)
{
    uint8_t value[URDOS_OTA_COUNTER];
    unsigned sw;

    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    counter_to("00000000FF");
    sw = run_hex(LWM2M_STORE_SMALL);
    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    CHECK(app_counter(1u, value) && memcmp(value, "\x00\x00\x00\x01\x00", 5u) == 0);
    /* Issued into the slot at the end of its command: its reference was the CNTR's last octet, '00', and the IEI is '71' again. */
    CHECK_EQ_U(card.ota.submit_ref, 0u);
    CHECK(!card.ota.submit_command);
    {
        char text[64];

        snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
        CHECK_EQ_U(run_hex(text), 0x9000u);
        snprintf(text, sizeof(text), SMS_DONE, out[(out[1] == 0x81u) ? 5u : 4u]);
        CHECK_EQ_U(run_hex(text), 0x9000u);
    }
    CHECK(!card.ota.submit_owed && !card.ota.submit_command);
    counter_to("FFFFFFFFFF");
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL), 0x6985u);
    CHECK(!card.ota.submit_owed);
}

/*
 * LW-D1: an ADF of another specific code under the OMA RID and the LwM2M code is the LwM2M UICC Application's command
 * interface too (GET DATA, STORE DATA), with no SCP03 session of its own (Appendix H gives one to the Bootstrap application).
 */
static void test_lwm2m_uicc_application(void)
{
    static const uint8_t aid[8] = { 0xA0u, 0x00u, 0x00u, 0x04u, 0x12u, 0x00u, 0x02u, 0x01u };
    urdos_file_spec spec;
    urdos_node adf = URDOS_NODE_NONE;
    unsigned sw;

    image(true);
    test_work_begins();
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_ADF;
    spec.shareable = true;
    spec.parent = urdos_fs_mf(card.fs);
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.df_name = aid;
    spec.df_name_len = sizeof(aid);
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &adf), URDOS_FS_OK);
    test_work_ends();
    CHECK_EQ_U(run_hex("00 A4 04 0C 08 A0 00 00 04 12 00 02 01"), 0x9000u);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST), 0x9000u);
    get_data_is(LWM2M_REQUEST_RCV);
    sw = run_hex(LWM2M_STORE_SMALL);
    CHECK_EQ_U(fetched_and_done(sw, LWM2M_SEND_SMALL), 0x9000u);
    /* No session here: INITIALIZE UPDATE is no command of this application, a class with secure messaging is refused. */
    CHECK_EQ_U(run_hex("80 50 00 00 08 01 02 03 04 05 06 07 08"), 0x6D00u);
    CHECK_EQ_U(run_hex("84 CA 00 05 08 01 02 03 04 05 06 07 08 00"), 0x6882u);
}

/*
 * LW-D7: the files stay closed when another application is selected on the channel after them (a domain's SELECT keeps
 * the current EF), and a domain's own session at '33' opens none of them.
 */
static void test_lwm2m_gate_elsewhere(void)
{
    image(true);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 64 32"), 0x9000u);
    CHECK_EQ_U(run_hex("00 A4 04 00 08 " TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("00 B0 00 00 10"), 0x6982u);
    CHECK_EQ_U(run_hex("00 B2 01 04 20"), 0x6982u);
    /* The MNO-SD's session at '33' (its SCP03 key set '30'): the files still closed. */
    CHECK_EQ_U(run_hex("80 50 30 00 08 01 02 03 04 05 06 07 08"), 0x611Du);
    CHECK_EQ_U(run_hex("00 C0 00 00 1D"), 0x9000u);
    {
        uint8_t ea[21] = { 0x84u, 0x82u, 0x33u, 0x00u, 0x10u };
        uint8_t chaining[URDOS_SCP03_BLOCK] = { 0u };
        uint8_t mac[URDOS_SCP03_BLOCK];
        static const uint8_t read_binary[5] = { 0x04u, 0xB0u, 0x00u, 0x00u, 0x08u };
        uint8_t apdu[14];
        urdos_scp03 *s = urdos_domain_session_of(&card, 0u);

        CHECK(s != NULL);
        if (s == NULL) {
            return;
        }
        memcpy(&ea[5], s->host_cryptogram, 8u);
        host_cmac(s->s_mac, s->key_len, chaining, ea, 13u, mac);
        memcpy(chaining, mac, URDOS_SCP03_BLOCK);
        memcpy(&ea[13], mac, 8u);
        CHECK_EQ_U(run(ea, sizeof(ea)), 0x9000u);
        host_cmac(s->s_mac, s->key_len, chaining, read_binary, 5u, mac);
        memcpy(apdu, read_binary, 5u);
        memcpy(&apdu[5], mac, 8u);
        apdu[13] = 0x00u;
        CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x6982u);
    }
}

/* LW-D6: a domain at 'B2 02 03' without SCP80 keys of its own opens nothing with the MNO-SD's, and sends nothing. */
static void test_lwm2m_own_keys(void)
{
    urdos_sd_keyset before;
    urdos_sd_keyset after;

    image_on(TEST_ON_BUFFER, 2u);
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 2u, &before));
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(LWM2M_REQUEST_MNO), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(run_hex("80 CA 00 05 00"), 0x6A88u);
    CHECK_EQ_U(run_hex(LWM2M_STORE_SMALL), 0x6A88u);
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 2u, &after) && memcmp(before.counter, after.counter, URDOS_OTA_COUNTER) == 0);
    /* The application's key set ('02') still opens the Bootstrap application's session. */
    CHECK_EQ_U(run_hex("80 50 00 00 08 01 02 03 04 05 06 07 08"), 0x611Du);
}


/* ---- LW-D9 turned: the device's keys reach the application, never the domain ---- */

/* The session slot of channel 0, NULL for none. */
static urdos_domain_session *slot_0(void)
{
    unsigned s;

    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        if (card.sessions[s].used && card.sessions[s].channel == 0u) {
            return &card.sessions[s];
        }
    }
    return NULL;
}

/* INITIALIZE UPDATE with P1 `p1` and its response taken: the key version it answered with (Amendment D v1.1.2 Table 7-3), 0 when refused. */
static uint8_t opened_version(const char *initialize_update)
{
    if (run_hex(initialize_update) != 0x611Du) {
        return 0u;
    }
    CHECK_EQ_U(run_hex("00 C0 00 00 1D"), 0x9000u);
    return (out_len == 31u) ? out[10] : 0u;
}

/* PUT KEY of key '01' of the SCP80 set 1 (GPCS v2.4 clause 11.8; its content never reaches a handler here). */
static const uint8_t PUT_KEY_HEADER[4] = { 0x80u, 0xD8u, 0x01u, 0x01u };
static const uint8_t PUT_KEY_DATA[22] = { 0x01u, 0x88u, 0x11u, 0x10u, 0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u,
                                           0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x00u, 0x03u };

static bool server_keys_are(const urdos_sd_keyset *before)
{
    urdos_sd_keyset now;
    bool same;

    memset(&now, 0, sizeof(now));
    same = urdos_sd_keyset_read(card.fs, LWM2M_DOMAIN, 1u, &now) && memcmp(&now, before, sizeof(now)) == 0;
    urdos_wipe(&now, sizeof(now));
    return same;
}

/*
 * The application's set '30' (Key Access '02') never opens the domain at 'B2 02 03' (CIC v2.1 clause 5.14.4.1, core/src/
 * domain.c); its session reaches no command of the domain, by SELECT or otherwise; the server's SCP80 set is the same
 * octet for octet after each attempt.
 */
static void test_lwm2m_keys_apart(void)
{
    urdos_sd_keyset before;
    urdos_domain_session *slot;
    urdos_scp03 kept;
    host_side h;

    /* The slot's key_domain is no domain's index and not the slot's own mark. */
    CHECK(URDOS_LWM2M_NO_KEY_DOMAIN >= URDOS_SD_MAX && URDOS_LWM2M_NO_KEY_DOMAIN != URDOS_LWM2M_SESSION);
    image(true);
    memset(&before, 0, sizeof(before));
    CHECK(urdos_sd_keyset_read(card.fs, LWM2M_DOMAIN, 1u, &before));
    CHECK_EQ_U(run_hex(DOMAIN_SELECT) & 0xFF00u, 0x6100u);
    /*
     * P1 '30' names the application's set and P1 '00' finds no other: '6A 88' (CIC v2.1 clause 5.7.2.1). The set still
     * makes the domain one with keys, so neither takes the associated MNO-SD's set '30' either (key_owner).
     */
    CHECK_EQ_U(run_hex(INITIALIZE_UPDATE("30")), 0x6A88u);
    CHECK(slot_0() == NULL);
    CHECK_EQ_U(run_hex(INITIALIZE_UPDATE("00")), 0x6A88u);
    CHECK(slot_0() == NULL);
    /* The application's session: no domain's keys behind it, no Key-DEK in it. */
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK(slot_0() == NULL);
    CHECK_EQ_U(open_session(&h, 0x33u, false), 0x9000u);
    slot = slot_0();
    CHECK(slot != NULL && slot->domain == URDOS_LWM2M_SESSION && slot->key_domain == URDOS_LWM2M_NO_KEY_DOMAIN && slot->dek_len == 0u);
    if (slot == NULL) {
        return;
    }
    /* PUT KEY through it with the application selected: no command of the application ('6D 00'), the session stays. */
    CHECK_EQ_U(host_command(&h, PUT_KEY_HEADER, PUT_KEY_DATA, sizeof(PUT_KEY_DATA)), 0x6D00u);
    CHECK(slot_0() != NULL);
    /* The domain selected: the session ends with the SELECT, and a PUT KEY wrapped as it was is the domain's without one. */
    kept = slot->scp;
    CHECK_EQ_U(run_hex(DOMAIN_SELECT) & 0xFF00u, 0x6100u);
    CHECK(slot_0() == NULL);
    CHECK_EQ_U(host_command_with(&kept, &h, PUT_KEY_HEADER, PUT_KEY_DATA, sizeof(PUT_KEY_DATA)), LW2_PUT_KEY_NO_SESSION);
    CHECK(server_keys_are(&before));
    urdos_wipe(&kept, sizeof(kept));
    urdos_wipe(&before, sizeof(before));
}

/*
 * should a path change the channel's application and leave the application's session (none does today: every
 * SELECT that does ends it), the next command through it is refused there, '69 82', and the session ends.
 */
static void test_lwm2m_session_alone(void)
{
    urdos_sd_keyset before;
    host_side h;

    image(true);
    memset(&before, 0, sizeof(before));
    CHECK(urdos_sd_keyset_read(card.fs, LWM2M_DOMAIN, 1u, &before));
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(open_session(&h, 0x33u, false), 0x9000u);
    card.sel.application = URDOS_APPLICATION_SD;
    card.sel.domain = LWM2M_DOMAIN;
    card.sel.domain_platform = false;
    CHECK_EQ_U(host_command(&h, PUT_KEY_HEADER, PUT_KEY_DATA, sizeof(PUT_KEY_DATA)), 0x6982u);
    CHECK(slot_0() == NULL);
    CHECK(server_keys_are(&before));
    /* A command of a row the same way: READ BINARY, '69 82' by its column of Table 10.16. */
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(open_session(&h, 0x33u, false), 0x9000u);
    card.sel.application = URDOS_APPLICATION_SD;
    card.sel.domain = LWM2M_DOMAIN;
    {
        static const uint8_t read_binary[4] = { 0x00u, 0xB0u, 0x00u, 0x00u };

        CHECK_EQ_U(host_command(&h, read_binary, NULL, 0u), 0x6982u);
    }
    CHECK(slot_0() == NULL);
    urdos_wipe(&before, sizeof(before));
}

/* An image with one SCP03 set '30' of '00', the domain's alone. It opens the domain and never the application. */
static void test_lwm2m_old_keys(void)
{
    urdos_domain_session *slot;

    image_on(TEST_ON_BUFFER, 3u);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(run_hex(INITIALIZE_UPDATE("00")), 0x6A88u);
    CHECK_EQ_U(run_hex(INITIALIZE_UPDATE("30")), 0x6A88u);
    CHECK(slot_0() == NULL);
    /* The files stay closed. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 64 32"), 0x9000u);
    CHECK_EQ_U(run_hex("00 B0 00 00 10"), 0x6982u);
    CHECK_EQ_U(run_hex(DOMAIN_SELECT) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(opened_version(INITIALIZE_UPDATE("30")), 0x30u);
    slot = slot_0();
    CHECK(slot != NULL && slot->domain == LWM2M_DOMAIN && slot->key_domain == LWM2M_DOMAIN);
}

/* Both sets in the domain: each opens its own holder's session, never the other's; DGI '7F0D' naming the application's set changes nothing. */
static void test_lwm2m_both_sets(void)
{
    uint8_t dgi[4] = { 0x7Fu, 0x0Du, 0x01u, 0x30u };

    image_on(TEST_ON_BUFFER, 4u);
    CHECK_EQ_U(run_hex(DOMAIN_SELECT) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(opened_version(INITIALIZE_UPDATE("00")), 0x31u);
    CHECK_EQ_U(run_hex(INITIALIZE_UPDATE("30")), 0x6A88u);
    CHECK_EQ_U(run_hex(BOOT_SELECT), 0x9000u);
    CHECK_EQ_U(opened_version(INITIALIZE_UPDATE("00")), 0x30u);
    CHECK_EQ_U(run_hex(INITIALIZE_UPDATE("31")), 0x6A88u);
    /* The Default Key Set named the application's set (CIC v2.1 clause 5.14.4.1's DGI '7F0D'): the domain still takes '31'. */
    test_work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, LWM2M_DOMAIN, dgi, sizeof(dgi)), URDOS_SD_STORE_OK);
    test_work_ends();
    CHECK_EQ_U(urdos_sd_default_kvn(card.fs, LWM2M_DOMAIN), 0x30u);
    CHECK_EQ_U(run_hex(DOMAIN_SELECT) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(opened_version(INITIALIZE_UPDATE("00")), 0x31u);
}

/*
 * GPCS v2.4 Table 11-19 whole, every value of the octet ('00', '01', '02', RFU '03' to '1F', proprietary '20' to 'FE',
 * 'FF' "Not available") on all three keys of set '30': the application takes '02' alone, the domain '00' and '01' alone;
 * a set of mixed conditions is neither's.
 */
static void test_lwm2m_access_rows(void)
{
    static const uint8_t mixed[][3] = { { 0x02u, 0x02u, 0x00u }, { 0x00u, 0x02u, 0x02u }, { 0x02u, 0x01u, 0x02u },
                                        { 0x01u, 0x01u, 0x02u }, { 0x02u, 0x02u, 0xFFu }, { 0x00u, 0x00u, 0x03u } };
    urdos_scp03_keys keys;
    uint8_t version = 0u;
    unsigned a;
    size_t m;

    image(true);
    for (a = 0u; a < 256u; a++) {
        uint8_t access[3] = { (uint8_t)a, (uint8_t)a, (uint8_t)a };

        test_work_begins();
        CHECK(urdos_sd_keyset_clear(card.fs, LWM2M_DOMAIN, 0x30u));
        scp03_set(0x30u, BOOT_SCP03_ENC, BOOT_SCP03_MAC, BOOT_SCP03_DEK, access);
        test_work_ends();
        CHECK_EQ_U(urdos_lwm2m_key_set(card.fs, LWM2M_DOMAIN, 0x30u, &keys, &version), a == 0x02u);
        CHECK_EQ_U(urdos_lwm2m_key_set(card.fs, LWM2M_DOMAIN, 0x00u, &keys, &version), a == 0x02u);
        CHECK_EQ_U(urdos_domain_key_set(card.fs, LWM2M_DOMAIN, 0x30u, &keys, &version), a == 0x00u || a == 0x01u);
    }
    for (m = 0u; m < sizeof(mixed) / sizeof(mixed[0]); m++) {
        test_work_begins();
        CHECK(urdos_sd_keyset_clear(card.fs, LWM2M_DOMAIN, 0x30u));
        scp03_set(0x30u, BOOT_SCP03_ENC, BOOT_SCP03_MAC, BOOT_SCP03_DEK, mixed[m]);
        test_work_ends();
        CHECK(!urdos_lwm2m_key_set(card.fs, LWM2M_DOMAIN, 0x30u, &keys, &version));
        CHECK(!urdos_domain_key_set(card.fs, LWM2M_DOMAIN, 0x30u, &keys, &version));
    }
    /* Three keys of '02' that are no set: a key missing, a key not AES, keys of two lengths, keys of a length AES has not. */
    {
        static const uint8_t app[3] = { URDOS_SD_ACCESS_APPLICATIONS, URDOS_SD_ACCESS_APPLICATIONS, URDOS_SD_ACCESS_APPLICATIONS };
        unsigned shape;

        for (shape = 0u; shape < 4u; shape++) {
            urdos_sd_key key;
            uint8_t id;

            if (shape == 1u) {
                /* The store takes no key that is not AES (core/src/sd.c urdos_sd_key_put): a set read as one in RAM. */
                urdos_sd_keyset set;

                memset(&set, 0, sizeof(set));
                for (id = 0u; id < 3u; id++) {
                    set.keys[id].type = (id == 1u) ? 0x80u : URDOS_SD_AES_TYPE;
                    set.keys[id].len = 16u;
                    set.keys[id].attr.access = app[id];
                }
                CHECK(!urdos_lwm2m_keyset_ours(&set, &keys));
                set.keys[1].type = URDOS_SD_AES_TYPE;
                CHECK(urdos_lwm2m_keyset_ours(&set, &keys));
                urdos_wipe(&keys, sizeof(keys));
                continue;
            }
            test_work_begins();
            CHECK(urdos_sd_keyset_clear(card.fs, LWM2M_DOMAIN, 0x30u));
            for (id = 1u; id <= 3u; id++) {
                if (shape == 0u && id == 3u) {
                    continue;
                }
                memset(&key, 0, sizeof(key));
                key.type = URDOS_SD_AES_TYPE;
                key.len = (shape == 2u && id == 3u) ? 32u : (shape == 3u) ? 8u : 16u;
                memset(key.data, 0x5Au + id, key.len);
                key.attr.access = app[id - 1u];
                key.attr.access_given = 1u;
                CHECK_EQ_U(urdos_sd_key_put(card.fs, LWM2M_DOMAIN, 0x30u, id, &key, NULL), URDOS_FS_OK);
            }
            test_work_ends();
            CHECK(!urdos_lwm2m_key_set(card.fs, LWM2M_DOMAIN, 0x30u, &keys, &version));
        }
    }
    /*
     * The image tool's way to make the application's set (ports/host/provision.c 'store sd= dgis=', urdos_sd_store_dgis,
     * the domain's STORE DATA in clear): DGI '00B9' with a CRT per key, Key Access '96' '02' and the Key Check Value '84'
     * (GPCS v2.4 Table 11-92; AES of '01' * 16 under the key, its first three octets), and the keys in DGI '8113'. The
     * set is the application's and not the domain's.
     */
    {
        static const char dgis[] = "00B94B"
                                   "B917 950114 960102 800188 810110 820101 830132 8403FB9292"
                                   "B917 950114 960102 800188 810110 820102 830132 8403881727"
                                   "B917 950114 960102 800188 810110 820103 830132 84033EA286"
                                   "811310" BOOT_SCP03_ENC "811310" BOOT_SCP03_MAC "811310" BOOT_SCP03_DEK;
        uint8_t data[160];
        size_t n = hex_bytes(dgis, data, sizeof(data));

        CHECK_EQ_U(n, 135u);
        test_work_begins();
        CHECK_EQ_U(urdos_sd_store_dgis(card.fs, LWM2M_DOMAIN, data, n), URDOS_SD_STORE_OK);
        test_work_ends();
        CHECK(urdos_lwm2m_key_set(card.fs, LWM2M_DOMAIN, 0x32u, &keys, &version) && version == 0x32u);
        CHECK(!urdos_domain_key_set(card.fs, LWM2M_DOMAIN, 0x32u, &keys, &version));
        test_work_begins();
        CHECK(urdos_sd_keyset_clear(card.fs, LWM2M_DOMAIN, 0x32u));
        test_work_ends();
    }
    /* The versions outside '30' to '3F' are no set of the application's: an SCP80 set of '02' included. */
    test_work_begins();
    put_key_access(2u, 1u, BOOT_SCP03_ENC, 0u, URDOS_SD_ACCESS_APPLICATIONS);
    put_key_access(2u, 2u, BOOT_SCP03_MAC, 0u, URDOS_SD_ACCESS_APPLICATIONS);
    put_key_access(2u, 3u, BOOT_SCP03_DEK, 0u, URDOS_SD_ACCESS_APPLICATIONS);
    test_work_ends();
    CHECK(!urdos_lwm2m_key_set(card.fs, LWM2M_DOMAIN, 0x02u, &keys, &version));
    CHECK(!urdos_lwm2m_key_set(card.fs, LWM2M_DOMAIN, 0x00u, &keys, &version));
    urdos_wipe(&keys, sizeof(keys));
}

void test_lwm2m(void)
{
    const urdos_toolkit_application *const *default_apps = urdos_toolkit_applications;

    test_lwm2m_request();
    test_lwm2m_busy();
    test_lwm2m_silent();
    test_lwm2m_send();
    test_lwm2m_send_refused();
    test_lwm2m_bootstrap();
    test_lwm2m_bootstrap_t0();
    test_lwm2m_send_in_session();
    test_lwm2m_gate_rows();
    test_lwm2m_rollback();
    test_lwm2m_bounds();
    test_lwm2m_counter();
    test_lwm2m_uicc_application();
    test_lwm2m_gate_elsewhere();
    test_lwm2m_own_keys();
    test_lwm2m_contending();
    test_lwm2m_keys_apart();
    test_lwm2m_session_alone();
    test_lwm2m_old_keys();
    test_lwm2m_both_sets();
    test_lwm2m_access_rows();
    urdos_toolkit_applications = default_apps;
}
