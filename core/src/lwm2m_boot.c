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
 * UrdOS: the OMA-LwM2M Bootstrap application (core/src/lwm2m.h), OMA-TS-LightweightM2M_Core-V1_2_2-20240613-A Appendix H
 * (pages 147 and 148; V1.0.2 Appendix H, pages 134 and 135): an SCP03 session on the application, GlobalPlatform Card
 * Specification v2.3 Amendment D v1.1.2 (urdos/scp03.h), and its files reached only inside it at level '33'.
 *
 * "The File Structure where the LwM2M Bootstrap Data is located, MUST only be accessible if the Mutual Authentication of
 * the [GLOBALPLATFORM] process has been satisfied"; "When the Mutual Authentication is not satisfied, access to the file
 * structure will return an error code 6982"; the application "MUST support the following commands: ... INITIALIZE
 * UPDATE, EXTERNAL AUTHENTICATE with P1=0x33 (C-DECRYPTION, R-ENCRYPTION, C-MAC and R-MAC) ... SELECT with P1=0x00
 * (select by file ID), READ BINARY". EXTERNAL AUTHENTICATE and the unwrapping are the library's (core/src/card.c sends
 * the channel's commands through urdos_scp03_command as for a domain); INITIALIZE UPDATE and the gate are here.
 */
#include <string.h>

#include "lwm2m.h"
#include "urdos/fs.h"
#include "urdos/sd.h"
#include "urdos/wipe.h"

/* Amendment D v1.1.2 clause 7.1.1 and CIC v2.1 clause 5.7.2.1 (as core/src/domain.c): P1 the key version, '00' the default; P2 '00'. */
#define P1_KVN_LAST 0x6Fu
/* P1 '00': "the first available key version" (Amendment D v1.1.2 Table 7-1), here the lowest of the application's sets. */
#define P1_DEFAULT 0x00u
#define HOST_CHALLENGE 8u
/* "i" (Table 5-1): a random card challenge, R-MAC and R-ENCRYPTION offered, as the domains' (core/src/domain.c DOMAIN_I). */
#define BOOTSTRAP_I URDOS_SCP03_I_RMAC_RENC
/* A bound on the gate's walk up from a file to its ADF: more levels than an image of this card makes. */
#define WALK_MAX 8u

/*
 * The Key Diversification Data is core/src/domain.c's
 * (urdos_domain_diversification), one home with the domains'.
 *
 * LW-D9 turned: the key set is never one the domain itself opens a session with. Core V1.2.2 Appendix H (page
 * 147): "the Smartcard and the LwM2M device have to share the same static Keys KEY_ENC, KEY_MAC, KEY_DEK as
 * specified in [GLOBALPLATFORM]", drawn in the Security Domain (Figure H.-1, page 148); the device holds them.
 * GPCS v2.4 clause 11.1.10 (Table 11-19, page 168) gives the key of such a holder its own Key Access Condition,
 * '02': "The key may be used by any Application associated with the Security Domain but not by the Security Domain
 * itself", and CIC v2.1 clause 5.14.4.1 (page 79) refuses a session of the domain on it ("shall only be accepted
 * if an application associated to the SD holding the key set is the selected or the targeted application";
 * core/src/domain.c). So the application takes a set of the domain at 'B2 02 03' whose three keys are all '02',
 * and no other: a set of '00', which CIC would let an associated application use too, is the domain's own as well
 * and would give the device the domain's session, and with it PUT KEY over the LwM2M Server's SCP80 key sets.
 */
bool urdos_lwm2m_keyset_ours(const urdos_sd_keyset *set, urdos_scp03_keys *keys)
{
    uint8_t len = set->keys[0].len;
    uint8_t k;

    /* Three AES keys of one length (CIC v2.1 clause 5.7.2.1, "Key Identifiers 1, 2 and 3"), each of them '02'. */
    if (len != 16u && len != 24u && len != 32u) {
        return false;
    }
    for (k = 0u; k < URDOS_SD_KEYS; k++) {
        if (set->keys[k].type != URDOS_SD_AES_TYPE || set->keys[k].len != len || set->keys[k].attr.access != URDOS_SD_ACCESS_APPLICATIONS) {
            return false;
        }
    }
    /* Key-ENC and Key-MAC make the session keys; Key-DEK stays in the store, since no command of the application takes one. */
    memset(keys, 0, sizeof(*keys));
    keys->len = len;
    memcpy(keys->enc, set->keys[0].data, len);
    memcpy(keys->mac, set->keys[1].data, len);
    return true;
}

bool urdos_lwm2m_key_set(const urdos_fs *fs, uint8_t domain, uint8_t p1, urdos_scp03_keys *keys, uint8_t *version)
{
    urdos_sd_keyset set;
    uint8_t v;
    bool ok = false;

    memset(&set, 0, sizeof(set));
    for (v = URDOS_SD_SCP03_FIRST; v <= URDOS_SD_SCP03_LAST && !ok; v++) {
        if ((p1 == P1_DEFAULT || p1 == v) && urdos_sd_keyset_read(fs, domain, v, &set) && urdos_lwm2m_keyset_ours(&set, keys)) {
            *version = v;
            ok = true;
        }
    }
    urdos_wipe(&set, sizeof(set));
    return ok;
}

/*
 * INITIALIZE UPDATE (Amendment D v1.1.2 clause 7.1.1) to the Bootstrap application: the session there was on the channel
 * is terminated first (urdos_scp03_command did), and the new one takes a slot of card->sessions marked
 * URDOS_LWM2M_SESSION, one at a time on the card. Its keys are the application's key set of the domain at 'B2 02 03'
 * (urdos_lwm2m_key_set): a set the domain opens its own session with is no key set of the application, '6A 88'. The slot
 * names no domain as the owner of its keys (URDOS_LWM2M_NO_KEY_DOMAIN) and keeps no Key-DEK: no command of the
 * application deciphers sensitive data, and a domain's handler that asked for one would find none.
 */
urdos_sw urdos_lwm2m_initialize_update(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_domain_session *slot = NULL;
    urdos_rfm_receiver store;
    urdos_scp03_keys keys;
    urdos_sd sd;
    uint8_t div[URDOS_SCP03_DIVERSIFICATION];
    uint8_t challenge[URDOS_SCP03_CHALLENGE];
    uint8_t version = 0u;
    uint8_t s;
    size_t len = 0u;
    urdos_sw sw;

    urdos_domain_session_end(card, card->channel);
    /* Table 7-2: CLA '80' to '83' or 'C0' to 'CF'; a class with secure messaging is none of them. */
    if (urdos_cla_decode(cmd->cla).secure_messaging) {
        return URDOS_SW_SM_NOT_SUPPORTED;
    }
    if (cmd->p1 > P1_KVN_LAST || cmd->p2 != 0x00u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len != HOST_CHALLENGE) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Clause 7.1.1.3 (and CIC v2.1 clause 5.7.2.1): no such key set, '6A 88'. */
    if (!urdos_lwm2m_domain(card, &store) || !urdos_sd_read(card->fs, store.instance.sd, &sd) ||
        !urdos_lwm2m_key_set(card->fs, store.instance.sd, cmd->p1, &keys, &version)) {
        urdos_wipe(&keys, sizeof(keys));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* One session of the application at a time, and a free slot: else "not enough resources", '69 85' (CIC v2.1 clause 5.7.2). */
    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        if (card->sessions[s].used && card->sessions[s].domain == URDOS_LWM2M_SESSION) {
            urdos_wipe(&keys, sizeof(keys));
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (!card->sessions[s].used && slot == NULL) {
            slot = &card->sessions[s];
        }
    }
    if (slot == NULL) {
        urdos_wipe(&keys, sizeof(keys));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sw = urdos_card_random(card, challenge, sizeof(challenge));
    if (sw != URDOS_SW_OK) {
        urdos_wipe(&keys, sizeof(keys));
        return sw;
    }
    urdos_domain_diversification(card, store.instance.sd, div);
    sw = urdos_scp03_initialize_update(&slot->scp, &keys, BOOTSTRAP_I, version, div, cmd->data, cmd->data_len, challenge, NULL, resp->buf,
                                       URDOS_RESPONSE_MAX, &len);
    urdos_wipe(&keys, sizeof(keys));
    urdos_wipe(challenge, sizeof(challenge));
    if (sw != URDOS_SW_OK) {
        urdos_scp03_terminate(&slot->scp);
        urdos_wipe(slot, sizeof(*slot));
        return sw;
    }
    slot->used = true;
    slot->channel = card->channel;
    slot->domain = URDOS_LWM2M_SESSION;
    slot->platform = false;
    slot->key_domain = URDOS_LWM2M_NO_KEY_DOMAIN;
    slot->key_version = version;
    resp->len = (uint16_t)len;
    return URDOS_SW_OK;
}

/*
 * Whether the channel's current EF, else its current DF, lies in the Bootstrap application's ADF (the ADF itself included),
 * whatever application the channel has selected since: selecting a domain or the ISD-R by its AID leaves the current
 * files as they were (core/src/domain.c), and the files are reached the same way then.
 */
static bool in_bootstrap(const urdos_card *card)
{
    urdos_node node = (card->sel.ef != URDOS_NODE_NONE) ? card->sel.ef : card->sel.df;
    urdos_file_info info;
    unsigned steps;
    bool bootstrap = false;

    if (card->fs == NULL || !urdos_card_has_files(card)) {
        return false;
    }
    for (steps = 0u; steps < WALK_MAX && node != URDOS_NODE_NONE; steps++) {
        if (!urdos_fs_info(card->fs, node, &info) || info.kind == URDOS_FILE_MF) {
            return false;
        }
        if (info.kind == URDOS_FILE_ADF) {
            return urdos_lwm2m_adf(card, node, &bootstrap) && bootstrap;
        }
        node = info.parent;
    }
    return false;
}

/* Whether `scp` is the Bootstrap application's own session: a domain's session at '33' opens none of its files. */
static bool bootstrap_session(const urdos_card *card, const urdos_scp03 *scp)
{
    uint8_t s;

    for (s = 0u; scp != NULL && s < URDOS_DOMAIN_SESSIONS; s++) {
        if (card->sessions[s].used && &card->sessions[s].scp == scp) {
            return card->sessions[s].domain == URDOS_LWM2M_SESSION;
        }
    }
    return false;
}

static bool open_command(int index)
{
#define OPEN_ROW(name) if (index == (int)URDOS_CMD_##name) { return true; }
    URDOS_LWM2M_OPEN_COMMANDS(OPEN_ROW)
#undef OPEN_ROW
    return false;
}

/*
 * The rows of Table 10.5 (and TS 102 222 v17.1 Table 1) whose column of Table 10.16 (and TS 102 222 Tables 6, 9, 11, 13,
 * 15 and 19; urdos/sw_by_command.h) has '69 82': tests/test_lwm2m.c holds this list to the columns, every row.
 */
#define LWM2M_ROWS_6982(X) \
    X(UPDATE_BINARY)        \
    X(UPDATE_RECORD)        \
    X(READ_BINARY)          \
    X(READ_RECORD)          \
    X(SEARCH_RECORD)        \
    X(INCREASE)             \
    X(DEACTIVATE_FILE)      \
    X(ACTIVATE_FILE)        \
    X(AUTHENTICATE)         \
    X(AUTHENTICATE_ODD)     \
    X(ENVELOPE)             \
    X(RETRIEVE_DATA)        \
    X(SET_DATA)             \
    X(SUSPEND_UICC)         \
    X(GET_IDENTITY)         \
    X(CREATE_FILE)          \
    X(DELETE_FILE)          \
    X(RESIZE_FILE)          \
    X(TERMINATE_DF)         \
    X(TERMINATE_EF)         \
    X(TERMINATE_CARD_USAGE)

bool urdos_lwm2m_refuses_6982(int index)
{
#define ROW_6982(name) if (index == (int)URDOS_CMD_##name) { return true; }
    LWM2M_ROWS_6982(ROW_6982)
#undef ROW_6982
    return false;
}

urdos_sw urdos_lwm2m_gate(urdos_card *card, int index, urdos_command *cmd, const urdos_scp03 *scp)
{
    size_t room;
    unsigned wanted;

    /*
     * The application's session serves the application alone. A command that came through it while the
     * channel's application is another (a domain, the ISD-R, an applet) is refused and the session
     * ends, whatever the command: the domains' handlers take the level of whatever session the channel
     * has (core/src/domain.c urdos_cmd_domain), and every SELECT that changes the application ends it
     * before that today (core/src/cmd_select.c, domain.c); this holds should one not.
     */
    if (bootstrap_session(card, scp) && !urdos_lwm2m_secured(card, &card->sel)) {
        urdos_domain_session_end(card, card->channel);
        /* '69 82' for a command of no row of Table 10.5 (a domain's, an applet's), else as below (Table 10.16's column). */
        return (index == (int)URDOS_CMD_COUNT || urdos_lwm2m_refuses_6982(index)) ? URDOS_SW_SECURITY_NOT_SATISFIED
                                                                                  : URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    if (!in_bootstrap(card)) {
        return URDOS_SW_OK;
    }
    /*
     * The card's own commands, and those of no row of Table 10.5 (URDOS_CMD_COUNT): the application's GET DATA, a domain's
     * commands, an applet's process(); none of them reaches a file through the file system's handlers.
     */
    if (open_command(index) || index == (int)URDOS_CMD_COUNT) {
        return URDOS_SW_OK;
    }
    if (!bootstrap_session(card, scp) || (urdos_scp03_level(scp) & URDOS_LWM2M_LEVEL) != URDOS_LWM2M_LEVEL) {
        return urdos_lwm2m_refuses_6982(index) ? URDOS_SW_SECURITY_NOT_SATISFIED : URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    /*
     * READ BINARY inside the session: what it returns has to fit one response with its padding and R-MAC (Amendment D
     * v1.1.2 clauses 6.2.5 and 6.2.7, GPCS v2.4 clause 11.1.5), whatever Le asked for; over T=0 the wrapped command brings
     * none (TS 102 221 v18.4 clause 7.3.1.1.4). The client reads on from the next offset (LW-D8).
     */
    if (index == (int)URDOS_CMD_READ_BINARY) {
        room = urdos_scp03_response_room(scp, URDOS_RESPONSE_MAX);
        wanted = (!cmd->has_p3 || cmd->p3 == 0u) ? 256u : cmd->p3;
        if (room > 0u && wanted > room) {
            cmd->has_p3 = true;
            cmd->p3 = (uint8_t)room;
        }
    }
    return URDOS_SW_OK;
}
