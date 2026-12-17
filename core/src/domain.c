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
 * UrdOS: the security domains of the enabled profile as applications (core/include/urdos/domain.h): their selection
 * and File Control Information.
 */
#include <string.h>

#include "elf_upgrade_internal.h"
#include "internal.h"
#include "urdos/der_out.h"
#include "urdos/ecasd.h"
#include "urdos/rfm.h"
#include "sd_load.h"
#include "sd_metadata.h"
#include "urdos/wipe.h"
#include "urdos/domain.h"
#include "scp11c.h"
#include "sd_scp11.h"
#include "urdos/platform.h"
#include "ara_install.h"
#include "casd.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "token.h"
#include "urdos/privilege.h"
#include "urdos/sd_isdr.h"

/* GPCS v2.4 Table 11-5: b8 marks LOCKED; INSTALLED, SELECTABLE and PERSONALIZED are '03', '07' and '0F'. */
#define LCS_SELECTABLE 0x07u
#define LCS_PERSONALIZED 0x0Fu

/* The shortest partial AID a SELECT [by name] is held to, as the ISD-R's selection is (core/src/isdr.c). */
#define NAME_MIN 5u
#define P2_FIRST 0x00u
#define P2_NEXT 0x02u

bool urdos_domain_selectable(uint8_t life_cycle)
{
    return life_cycle == LCS_SELECTABLE || life_cycle == LCS_PERSONALIZED;
}

/* SGP.02 v4.2 Annex H: the RID, '10 10', 'FF FF', 'FF FF' and the industry code '89'; the code of three octets; '00'. */
static const uint8_t EUICC_PIX_HEAD[12] = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u };
#define EUICC_AID_LEN 16u
#define CODE_ISD_R 0x000001u
#define CODE_ECASD 0x000002u
#define CODE_ISD_P_LOAD_FILE 0x00000Du
#define CODE_ISD_P_LAST 0x00FFFFu

bool urdos_domain_associated(const urdos_fs *fs, uint8_t domain, uint8_t *associated)
{
    urdos_sd sd;

    if (fs == NULL || associated == NULL || !urdos_sd_read(fs, domain, &sd) || sd.associated == domain || sd.associated >= URDOS_SD_MAX) {
        return false;
    }
    *associated = sd.associated;
    return true;
}

bool urdos_domain_aid_reserved(const uint8_t *aid, uint8_t aid_len)
{
    uint32_t code;

    /*
     * A101: the CASD's AID (GP Amendment A v1.2 clause 3.1): one CASD on the card, the platform's, made
     * with the image ("The installation of a CASD instance shall fail if attempted when the card is in the
     * SECURED life cycle state"; urdos_casd_make), so no INSTALL, profile or STORE DATA '4F' takes it.
     */
    if (urdos_casd_aid(aid, aid_len)) {
        return true;
    }
    /*
     * The resident ARA's load file and module (GPD_SPE_013 v1.1.0.10 clause 2.1, page 18), the
     * module's AID the OS ARA-M's on every card: no domain, load file or applet takes them.
     * The module's AID names the profile's ARA-M instance alone (core/src/ara_install.c).
     */
    if (urdos_ara_is_load_file(aid, aid_len) || urdos_ara_is_module(aid, aid_len)) {
        return true;
    }
    if (aid == NULL || aid_len != EUICC_AID_LEN || memcmp(aid, EUICC_PIX_HEAD, sizeof(EUICC_PIX_HEAD)) != 0 || aid[15] != 0x00u) {
        return false;
    }
    code = ((uint32_t)aid[12] << 16) | ((uint32_t)aid[13] << 8) | aid[14];
    /* '00 00 0D' to '00 00 0F' and the ISD-Ps' range '00 00 10' to '00 FF FF' are one run. */
    return code == CODE_ISD_R || code == CODE_ECASD || (code >= CODE_ISD_P_LOAD_FILE && code <= CODE_ISD_P_LAST);
}

/*
 * Table 11-82: '6F' with the AID ('84') and the proprietary data ('A5') that
 * carries '9F65', the longest command data. CIC v2.1 Table 5-3 (page 72) puts
 * the domain's recognition data '73' in 'A5' before '9F65', "Mandatory" (A83).
 */
static uint16_t fci(const urdos_card *card, uint8_t index, bool platform, const urdos_sd *sd, uint8_t *out)
{
    static const uint8_t max_data[1] = { 0xFFu };
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    size_t whole;
    size_t mark;

    urdos_der_out_begin(&w, out, URDOS_RESPONSE_MAX);
    whole = urdos_der_out_mark(&w);
    mark = urdos_der_out_mark(&w);
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x65u), max_data, sizeof(max_data));
    (void)urdos_sd_write_recognition(&w, card, index, platform);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 5u), mark);
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u), sd->aid, sd->aid_len);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_APPLICATION_CONSTRUCTED, 15u), whole);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(out, data, len);
    return (uint16_t)len;
}

urdos_sw urdos_domain_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *domain)
{
    urdos_sd sd;
    uint8_t index;
    uint8_t from = 0u;
    uint8_t matched = 0u;
    bool found = false;
    bool platform = false;

    *domain = false;
    if (cmd->data_len < NAME_MIN || cmd->data_len > URDOS_SD_AID_MAX) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    /*
     * Clause 6.4.2.1.2: [next occurrence] searches from the entry after the application selected on this channel. The
     * registry's order: the profile's domains by index, then the ISD-A; after the ISD-A there is none.
     */
    if (cmd->p2 == P2_NEXT && card->sel.application == URDOS_APPLICATION_SD) {
        /*
         * The platform's ISD-A at URDOS_SD_MAX, its CASD after it, the domains
         * SEMS scripts made after the CASD, at URDOS_SD_MAX + 2 + their index.
         */
        from = !card->sel.domain_platform                    ? (uint8_t)(card->sel.domain + 1u)
               : (card->sel.domain == URDOS_ISD_A_INDEX)     ? (uint8_t)(URDOS_SD_MAX + 1u)
               : urdos_sd_platform_ssd(card, card->sel.domain) ? (uint8_t)(URDOS_SD_MAX + 3u + card->sel.domain)
                                                             : (uint8_t)(URDOS_SD_MAX + 2u);
    }
    /* A UICC's are its profile's too: the card that is a file system alone has its domains on that file system. */
    for (index = 0u; urdos_card_has_files(card) && index < URDOS_SD_MAX; index++) {
        if (!urdos_sd_read(card->fs, index, &sd) || sd.aid_len < cmd->data_len || memcmp(sd.aid, cmd->data, cmd->data_len) != 0) {
            continue;
        }
        /* A domain of this name: the command is the domains', whether one of them is selected or none is. */
        matched++;
        if (index >= from && urdos_domain_selectable(sd.life_cycle)) {
            found = true;
            break;
        }
    }
    /* The ISD-A: selectable whatever profile is enabled, and with none. */
    if (!found && urdos_domain_fs(card, true) != NULL && urdos_sd_read(urdos_domain_fs(card, true), URDOS_ISD_A_INDEX, &sd) &&
        sd.aid_len >= cmd->data_len && memcmp(sd.aid, cmd->data, cmd->data_len) == 0) {
        matched++;
        if (from <= URDOS_SD_MAX && urdos_domain_selectable(sd.life_cycle)) {
            found = true;
            platform = true;
            index = URDOS_ISD_A_INDEX;
        }
    }
    /* A101: the CASD (GP Amendment A v1.2 clause 3.1), the platform's other domain, after the ISD-A. */
    if (!found) {
        uint8_t casd = 0u;

        if (urdos_casd_find(card, &casd) && casd != URDOS_ISD_A_INDEX && urdos_sd_read(urdos_domain_fs(card, true), casd, &sd) &&
            sd.aid_len >= cmd->data_len && memcmp(sd.aid, cmd->data, cmd->data_len) == 0) {
            matched++;
            if (from <= URDOS_SD_MAX + 1u && urdos_domain_selectable(sd.life_cycle)) {
                found = true;
                platform = true;
                index = casd;
            }
        }
    }
    /*
     * A Supplementary Security Domain a SEMS script made under the ISD-A, "able to
     * receive commands (specifically personalization commands) from off-card entities"
     * from SELECTABLE on (GPCS v2.4 clause 5.3.2.2), after the CASD by its index.
     */
    for (uint8_t k = 0u; !found && k < URDOS_SD_MAX; k++) {
        if (!urdos_sd_platform_ssd(card, k) || !urdos_sd_read(urdos_domain_fs(card, true), k, &sd) || sd.aid_len < cmd->data_len ||
            memcmp(sd.aid, cmd->data, cmd->data_len) != 0) {
            continue;
        }
        matched++;
        if (from <= URDOS_SD_MAX + 2u + k && urdos_domain_selectable(sd.life_cycle)) {
            found = true;
            platform = true;
            index = k;
        }
    }
    if (matched == 0u) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    *domain = true;
    /* GP CIC v2.1 clause 5.12.2.2 (page 71): [next occurrence] with no [first or only occurrence] since the card reset. */
    if (cmd->p2 == P2_NEXT && !card->gp_first_selected) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!found) {
        /* Table 11-84: "Selected Application / file not found". The selection stays as it was. */
        return URDOS_SW_FILE_NOT_FOUND;
    }
    resp->len = fci(card, index, platform, &sd, resp->buf);
    if (resp->len == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (card->isdr.collecting && card->isdr.channel == card->channel) {
        urdos_isdr_clear(card);
    }
    /* GPCS v2.4 clause 10.2.3: a new selection on the channel, the same domain's included, ends the session there. */
    urdos_domain_session_end(card, card->channel);
    if (card->scp11_oce.channel == card->channel) {
        urdos_wipe(&card->scp11_oce, sizeof(card->scp11_oce));
    }
    if (card->sel.application == URDOS_APPLICATION_SD) {
        urdos_sd_status_forget(card, card->sel.domain, card->sel.domain_platform);
    }
    card->sel.application = (uint8_t)URDOS_APPLICATION_SD;
    card->sel.domain = index;
    card->sel.domain_platform = platform;
    return URDOS_SW_OK;
}

/* ---- the SCP03 sessions ---- */

/*
 * "i" of every domain (Amendment D v1.1.2 Table 5-1): '60', a random card challenge, R-MAC and R-ENCRYPTION
 * offered. CIC v2.1 clause 3.1.2 asks the card to support '00' and '10'; '60' is '00' with the response protection.
 */
#define DOMAIN_I URDOS_SCP03_I_RMAC_RENC
/* CIC v2.1 Table 3-4: the SCP identifier of SCP03 in '81'. */
#define SCP03_IDENTIFIER 0x03u
#define P1_DEFAULT_KEY_SET 0x00u
#define P1_KVN_LAST 0x6Fu
#define MNO_SD 0u

static urdos_domain_session *bound(urdos_card *card, uint8_t channel)
{
    uint8_t s;

    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        if (card->sessions[s].used && card->sessions[s].channel == channel) {
            return &card->sessions[s];
        }
    }
    return NULL;
}

urdos_domain_session *urdos_domain_slot_of(urdos_card *card, uint8_t channel)
{
    return bound(card, channel);
}

urdos_scp03 *urdos_domain_session_of(urdos_card *card, uint8_t channel)
{
    urdos_domain_session *s = bound(card, channel);

    return (s != NULL) ? &s->scp : NULL;
}

/* bound()'s walk on a const card; a slot is the channel's whatever its domain ('FE' too). */
const urdos_scp03 *urdos_domain_session_peek(const urdos_card *card, uint8_t channel)
{
    uint8_t s;

    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        if (card->sessions[s].used && card->sessions[s].channel == channel) {
            return &card->sessions[s].scp;
        }
    }
    return NULL;
}

void urdos_domain_session_end(urdos_card *card, uint8_t channel)
{
    urdos_domain_session *s = bound(card, channel);

    /* A load begun on the channel under SCP03 ends with the channel's session: its context is the session's. */
    urdos_sd_load_session_end(card, channel);
    /* So does a STORE DATA sequence or PUT KEY chain (GPCS v2.4 clause 11.11.1). */
    urdos_sd_perso_channel_end(card, channel);
    if (s != NULL) {
        /* GP Amendment F v1.2 Annex B.3, "The SCP11c Secure Channel is closed": its pending objects go. */
        bool pending = s->scp11c && !s->platform;
        uint8_t domain = s->domain;

        /* The domain's application session ends with its secure channel: so does its GET STATUS listing. */
        urdos_sd_status_forget(card, s->domain, s->platform);
        urdos_scp03_terminate(&s->scp);
        urdos_wipe(s, sizeof(*s));
        /* Deleted in a transaction of their own after this command (or before the next): core/src/card.c. */
        if (pending && domain < 32u) {
            card->scp11c_sweep_due |= (uint32_t)1u << domain;
        }
    }
}

void urdos_domain_session_end_all(urdos_card *card)
{
    uint8_t s;

    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        urdos_scp03_terminate(&card->sessions[s].scp);
    }
    urdos_wipe(card->sessions, sizeof(card->sessions));
    /* A102: PK.OCE.ECKA of a PERFORM SECURITY OPERATION goes with the card session. */
    urdos_wipe(&card->scp11_oce, sizeof(card->scp11_oce));
}

/* Keys '01' to '03' of one SCP03 key set: three AES keys of one length (CIC v2.1 clause 5.7.2.1, "Key Identifiers 1, 2 and 3"). */
static bool complete(const urdos_sd_keyset *set, urdos_scp03_keys *keys)
{
    uint8_t len = set->keys[0].len;
    uint8_t k;

    if (len != 16u && len != 24u && len != 32u) {
        return false;
    }
    for (k = 0u; k < URDOS_SD_KEYS; k++) {
        if (set->keys[k].type != URDOS_SD_AES_TYPE || set->keys[k].len != len) {
            return false;
        }
    }
    keys->len = len;
    memcpy(keys->enc, set->keys[0].data, len);
    memcpy(keys->mac, set->keys[1].data, len);
    memcpy(keys->dek, set->keys[2].data, len);
    return true;
}

/*
 * Whether the domain may set up its own session with a set, CIC v2.1 clause 5.14.4.1 (page 79): "a key set
 * having Key Access Conditions set to '02' shall only be accepted if an application associated to the SD
 * holding the key set is the selected or the targeted application" (GPCS v2.4 Table 11-19: "but not by the
 * Security Domain itself"); each key '00' or '01'. A set of '02' is an associated application's (the LwM2M
 * Bootstrap application's, core/src/lwm2m_boot.c), whose holder never opens the domain with it. It still
 * counts as the domain's complete set below: the domain does not fall back to its associated domain's keys.
 */
static bool domain_may_use(const urdos_sd_keyset *set)
{
    uint8_t k;

    for (k = 0u; k < URDOS_SD_KEYS; k++) {
        if (!urdos_sd_key_access_allows(set->keys[k].attr.access, true, false)) {
            return false;
        }
    }
    return true;
}

/*
 * The key set of (domain, P1): P1 '00' the domain's Default Key Set, which is its lowest complete SCP03 version (choice
 * 277); else that version. False for none; `*found_any` whether the domain has a complete set at all, which decides
 * whether a supplementary domain uses its associated domain's services (clause 5.7.2).
 */
/*
 * Who uses a key set, for its keys' Key Access (GPCS v2.4 Table 11-19, CIC v2.1 clause 5.14.4.1, page
 * 79: "'01' shall only be accepted if the SD holding the key set is the selected or the targeted
 * application ... '02' shall only be accepted if an application associated to the SD holding the key
 * set is the selected or the targeted application"). TCA v3.4.1 clause 8.6.3 keeps keyAccess for every
 * key but SCP80's and SCP81's: an SCP03 set is a key set of this check. KEY_USE_ANY: a caller that is
 * not a session of a domain (there is none: lwm2m_boot.c reads the LwM2M application's own set).
 */
typedef enum { KEY_USE_ANY = 0, KEY_USE_HOLDER, KEY_USE_ASSOCIATED } key_use;

static bool set_usable(const urdos_sd_keyset *set, key_use use)
{
    uint8_t k;

    for (k = 0u; use != KEY_USE_ANY && k < URDOS_SD_KEYS; k++) {
        if (!urdos_sd_key_access_allows(set->keys[k].attr.access, use == KEY_USE_HOLDER, use == KEY_USE_ASSOCIATED)) {
            return false;
        }
    }
    return true;
}

static bool key_set(const urdos_fs *fs, uint8_t domain, uint8_t p1, urdos_scp03_keys *keys, uint8_t *version, bool *found_any, key_use use)
{
    urdos_sd_keyset set;
    uint8_t v;
    bool ok = false;

    /* The Default Key Set DGI '7F0D' named (GPCS v2.4 clause 11.11.4.3), else the lowest. */
    uint8_t named = (p1 == P1_DEFAULT_KEY_SET) ? urdos_sd_default_kvn(fs, domain) : 0u;

    *found_any = false;
    /*
     * A Default Key Set the holder may not use ('7F0D' naming the LwM2M Bootstrap
     * application's set of '02') is passed over for the holder, which takes its lowest set of
     * its own use; a domain borrowing the set keeps the rule below (the named set or nothing).
     */
    if (named != 0u && urdos_sd_keyset_read(fs, domain, named, &set) && (use != KEY_USE_HOLDER || domain_may_use(&set)) &&
        complete(&set, keys)) {
        *found_any = true;
        *version = named;
        if (set_usable(&set, use)) {
            urdos_wipe(&set, sizeof(set));
            return true;
        }
        /* The Default Key Set's access refuses this user: no other set stands in for it under P1 '00'. */
        urdos_wipe(&set, sizeof(set));
        urdos_wipe(keys, sizeof(*keys));
        return false;
    }
    for (v = URDOS_SD_SCP03_FIRST; v <= URDOS_SD_SCP03_LAST; v++) {
        urdos_scp03_keys these;

        if (urdos_sd_keyset_read(fs, domain, v, &set) && complete(&set, &these)) {
            *found_any = true;
            /*
             * A set its access keeps from this user is still a set the domain has (found_any): it borrows none
             * then. The key's use decides; for the holder it is domain_may_use (a set of '02' never opens the
             * domain holding it), for a domain borrowing it the reading of Table 11-19 ('02' serves it).
             */
            if (!ok && (p1 == P1_DEFAULT_KEY_SET || p1 == v) && set_usable(&set, use)) {
                *keys = these;
                *version = v;
                ok = true;
            }
        }
        urdos_wipe(&these, sizeof(these));
    }
    urdos_wipe(&set, sizeof(set));
    return ok;
}

bool urdos_domain_key_set(const urdos_fs *fs, uint8_t domain, uint8_t p1, urdos_scp03_keys *keys, uint8_t *version)
{
    bool any = false;

    /* The domain's own use (tests/test_lwm2m.c test_lwm2m_access_rows): '00' and '01' alone.
     * Its one caller outside the tests, lwm2m_boot.c, reads the application's set itself. */
    return key_set(fs, domain, p1, keys, version, &any, KEY_USE_HOLDER);
}

/*
 * UICCC-04 and CIC-04 read together: the domain whose key set a session of `domain` takes. UICC Configuration
 * v2.0 chapter 4 (page 25): "Initially, a Supplementary Security Domain has no keys and the keys of its
 * associated Security Domain shall be used to set up a Secure Channel session"; CIC v2.1 clauses 3.3.2 and
 * 3.3.5.1 (pages 30 and 34): until it has "one complete Secure Channel Key Set" it "shall use the services of
 * its associated Security Domain", whose services are in turn its own key set or, keyless too, its associated
 * domain's. So the recorded association (urdos/sd.h) is followed up from the domain to the first one with a
 * complete SCP03 key set, never past a domain that has one (its key set of another version is not borrowed
 * around), nor past the root (associated with itself: the MNO-SD, the ISD-A); bounded by URDOS_SD_MAX.
 */
static bool key_owner(const urdos_fs *fs, uint8_t domain, uint8_t p1, urdos_scp03_keys *keys, uint8_t *version, uint8_t *owner_index,
                      urdos_sd *owner)
{
    uint8_t at = domain;
    bool any = false;
    unsigned n;

    for (n = 0u; n < URDOS_SD_MAX; n++) {
        if (!urdos_sd_read(fs, at, owner)) {
            return false;
        }
        /* The domain's own set is the holder's use; a set up the associations is used by a domain associated with it. */
        if (key_set(fs, at, p1, keys, version, &any, at == domain ? KEY_USE_HOLDER : KEY_USE_ASSOCIATED)) {
            *owner_index = at;
            return true;
        }
        if (any || owner->associated == at) {
            return false;
        }
        at = owner->associated;
    }
    return false;
}

/* EF.ICCID under the MF (TS 102 221 v18.4 clause 13.2): ten octets. */
#define FID_ICCID 0x2FE2u
#define ICCID_LEN 10u
/* The EID: 16 octets (SGP.22 v2.7 clause 5.7.20). */
#define EID_LEN 16u

/* The index of a domain by its AID, 0 when none matches (the domain diversification() is given is one of the file system's). */
static uint8_t index_of(const urdos_card *card, const urdos_sd *sd, bool platform)
{
    uint8_t index = 0u;
    urdos_fs *fs = urdos_domain_fs(card, platform);

    if (fs == NULL || !urdos_sd_by_aid(fs, sd->aid, sd->aid_len, &index)) {
        return 0u;
    }
    return index;
}

/*
 * Key Diversification Data (CIC v2.1 clause 3.2.5.1): "the last 2 bytes of the Issuer Security
 * Domain's AID followed by a unique data assigned by the chip manufacturer". The domain is the
 * profile's, so the unique part is the profile's too: the last eight octets of its EF.ICCID,
 * zeroes for a profile without one. A UICC and an eUICC with the same profile answer alike.
 */
static void diversification(const urdos_card *card, const urdos_sd *sd, bool platform, uint8_t out[URDOS_SCP03_DIVERSIFICATION])
{
    uint8_t iccid[ICCID_LEN];
    uint8_t eid[EID_LEN];
    size_t len = 0u;
    urdos_node ef = URDOS_NODE_NONE;

    memset(out, 0, URDOS_SCP03_DIVERSIFICATION);
    /* A domain's AID of fewer than two octets (urdos/sd.h allows any up to 16) gives zeroes there. */
    if (sd->aid_len >= 2u && sd->aid_len <= URDOS_SD_AID_MAX) {
        out[0] = sd->aid[sd->aid_len - 2u];
        out[1] = sd->aid[sd->aid_len - 1u];
    }
    /* The ISD-A is the chip's, not a profile's: its unique part is the EID's last eight octets. */
    if (platform) {
        if (card->platform != NULL && urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &len) && len == EID_LEN) {
            memcpy(&out[2], &eid[EID_LEN - 8u], 8u);
        }
        return;
    }
    /* The Key Diversification Data DGI '00CF' wrote (CIC v2.1 clause 5.14.3), when it did. */
    {
        size_t stored_len = 0u;
        uint8_t stored[URDOS_SCP03_DIVERSIFICATION];

        if (urdos_domain_fs(card, platform) != NULL &&
            urdos_sd_store_get(urdos_domain_fs(card, platform), index_of(card, sd, platform), 0x00CFu, stored, sizeof(stored), &stored_len) &&
            stored_len == URDOS_SCP03_DIVERSIFICATION) {
            memcpy(out, stored, sizeof(stored));
            return;
        }
    }
    if (urdos_card_has_files(card)) {
        ef = urdos_fs_child(card->fs, urdos_fs_mf(card->fs), FID_ICCID);
    }
    if (ef != URDOS_NODE_NONE && urdos_fs_read(card->fs, ef, 0u, iccid, sizeof(iccid))) {
        memcpy(&out[2], &iccid[2], 8u);
    }
}

void urdos_domain_diversification(const urdos_card *card, uint8_t domain, uint8_t out[URDOS_SCP03_DIVERSIFICATION])
{
    urdos_sd sd;

    memset(out, 0, URDOS_SCP03_DIVERSIFICATION);
    if (card->fs == NULL || !urdos_card_has_files(card) || !urdos_sd_read(card->fs, domain, &sd)) {
        return;
    }
    diversification(card, &sd, false, out);
}

/*
 * SCP03D-01: the "i" of a domain's SCP03 (Amendment D v1.1.2 Table 5-1), from the '81' of its install
 * parameters (CIC v2.1 Table 3-4: "SCP identifier and SCP implementation option") when they name SCP03,
 * else '60' (random challenge, R-MAC and R-ENCRYPTION). CIC v2.1 clause 3.1.2 (page 18) makes the
 * options '00' (random) and '10' (pseudo-random) mandatory to support; Table 5-1's b5 tells them apart.
 */
uint8_t urdos_domain_scp03_i(const urdos_fs *fs, bool platform, uint8_t domain)
{
    urdos_sd_install_params p;
    uint8_t n;

    if (fs != NULL && urdos_sd_install_params_read(fs, domain, !platform && domain == MNO_SD, &p)) {
        for (n = 0u; n < p.scp_count && n < URDOS_SD_INSTALL_SCP_MAX; n++) {
            if (p.scp[n][0] == SCP03_IDENTIFIER) {
                return p.scp[n][1];
            }
        }
    }
    return DOMAIN_I;
}

/* The key set's sequence counter (the first three octets of the set's counter) counted up and written (clause 6.2.2.1). */
static urdos_sw sequence_counted(urdos_fs *fs, uint8_t domain, uint8_t version, uint32_t *sequence, uint8_t octets[URDOS_SCP03_SEQUENCE])
{
    urdos_sd_keyset set;
    uint8_t counter[URDOS_SD_COUNTER];
    urdos_sw sw;

    if (!urdos_sd_keyset_read(fs, domain, version, &set)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memcpy(counter, set.counter, sizeof(counter));
    urdos_wipe(&set, sizeof(set));
    *sequence = ((uint32_t)counter[0] << 16) | ((uint32_t)counter[1] << 8) | counter[2];
    /* "When the maximum value is reached, the INITIALIZE UPDATE command shall be rejected" ('69 85'), nothing changed. */
    sw = urdos_scp03_sequence_next(sequence, octets);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    memcpy(counter, octets, URDOS_SCP03_SEQUENCE);
    return urdos_sd_counter_write(fs, domain, version, counter) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/*
 * INITIALIZE UPDATE (Amendment D v1.1.2 clause 7.1.1, CIC v2.1 clause 5.7.2) of the domain selected on the channel. The
 * session there was on this channel is terminated first, and so is the new one when the command is refused ("whatever
 * the reason").
 */
urdos_sw urdos_cmd_initialize_update(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_domain_session *slot = NULL;
    urdos_scp03_keys keys;
    urdos_sd sd;
    urdos_sd owner;
    uint8_t div[URDOS_SCP03_DIVERSIFICATION];
    uint8_t challenge[URDOS_SCP03_CHALLENGE_MAX];
    uint8_t domain;
    uint8_t version = 0u;
    uint8_t key_at = 0u;
    uint8_t i;
    uint32_t sequence = 0u;
    uint8_t sequence_octets[URDOS_SCP03_SEQUENCE] = { 0u, 0u, 0u };
    uint8_t s;
    size_t len = 0u;
    bool platform;
    urdos_fs *fs;
    urdos_sw sw;

    /* Or the ISD-R with its key sets, its record's (urdos/sd_isdr.h). */
    /* Row A322: or the ECASD with its EUM key set, its own set only (associated with itself, urdos/ecasd.h). */
    if (card->sel.application != URDOS_APPLICATION_SD && !urdos_sd_isdr_selected(&card->sel) && !urdos_ecasd_selected(&card->sel)) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    urdos_domain_session_end(card, card->channel);
    /* Row A322: a renewal sequence of the ECASD is one session's; a new session on its channel ends it. */
    if (card->ecasd.channel == card->channel) {
        card->ecasd.collecting = false;
    }
    domain = card->sel.domain;
    platform = card->sel.domain_platform;
    fs = urdos_domain_fs(card, platform);
    if (fs == NULL || !urdos_sd_read(fs, domain, &sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* GPCS v2.4 clause 5.3.2.4: a domain LOCKED while selected rejects every command. */
    if (!urdos_domain_selectable(sd.life_cycle)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* No secure channel to the CASD, whose keys would be its associated domain's. */
    if (urdos_casd_is(card, platform, domain)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 7-2: CLA '80' to '83' (and 'C0' to 'CF'): a class that asks for secure messaging is none of them. */
    if (urdos_cla_decode(cmd->cla).secure_messaging) {
        return URDOS_SW_SM_NOT_SUPPORTED;
    }
    /* Clause 5.7.2.1: above '6F' '6A 86'; Amendment D clause 7.1.1.4: P2 '00'. */
    if (cmd->p1 > P1_KVN_LAST || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Amendment D v1.2 Table 7-2 and clause 7.1.1.5: a host challenge of 8 octets in S8 mode, 16 in S16 mode (the domain's
     * "i", Table 5-1 b1); another length "Wrong length". */
    i = urdos_domain_scp03_i(fs, platform, domain);
    if (cmd->data_len != urdos_scp03_s_len(i)) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /*
     * A key version of another protocol, or no such key set: '6A 88' (clause 5.7.2.1). A
     * supplementary domain with no complete key set uses its associated domain's, up the
     * associations (key_owner). The ISD-A is its own root and borrows no profile's keys.
     */
    if (!key_owner(fs, domain, cmd->p1, &keys, &version, &key_at, &owner)) {
        urdos_wipe(&keys, sizeof(keys));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * One session per domain, and never one ended in favour of a session on another channel (UICC Configuration v2.0
     * clause 3.1.2, GPCS v2.4 clause 10.2.3); no slot free: "not enough resources", '69 85' (CIC v2.1 clause 5.7.2).
     */
    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        if (card->sessions[s].used && card->sessions[s].domain == domain && card->sessions[s].platform == platform) {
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
    if ((i & URDOS_SCP03_I_PSEUDO_RANDOM) != 0u) {
        /*
         * SCP03D-01: Amendment D v1.1.2 clause 6.2.2.1: "For each SCP03 key set, the Security Domain shall have
         * one sequence counter of 3 bytes length", counted up for each INITIALIZE UPDATE ('69 85' at its maximum,
         * nothing changed) and written in this command's transaction before the challenge is made from it
         * (Key-ENC, the new value, the domain's AID: "the AID of the application invoking the secure channel").
         */
        sw = sequence_counted(fs, key_at, version, &sequence, sequence_octets);
        if (sw == URDOS_SW_OK && !urdos_scp03_pseudo_challenge_s(&keys, urdos_scp03_s_len(i), sequence, sd.aid, sd.aid_len, challenge)) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        }
    } else {
        sw = urdos_card_random(card, challenge, urdos_scp03_s_len(i));
    }
    if (sw != URDOS_SW_OK) {
        urdos_wipe(&keys, sizeof(keys));
        return sw;
    }
    diversification(card, &owner, platform, div);
    sw = urdos_scp03_initialize_update(&slot->scp, &keys, i, version, div, cmd->data, cmd->data_len, challenge, sequence_octets, resp->buf,
                                       URDOS_RESPONSE_MAX, &len);
    slot->dek_len = keys.len;
    memcpy(slot->dek, keys.dek, keys.len);
    urdos_wipe(&keys, sizeof(keys));
    urdos_wipe(challenge, sizeof(challenge));
    if (sw != URDOS_SW_OK) {
        urdos_scp03_terminate(&slot->scp);
        urdos_wipe(slot, sizeof(*slot));
        return sw;
    }
    slot->used = true;
    slot->channel = card->channel;
    slot->domain = domain;
    slot->platform = platform;
    slot->key_domain = key_at;
    slot->key_version = version;
    resp->len = (uint16_t)len;
    return URDOS_SW_OK;
}

/* ---- the domain's commands ---- */

/*
 * The handler of each row of TS 102 226 v19 Table 8.1, NULL for '6D 00' (or, over SCP03, the
 * card's command of the same code: STATUS for 'F2', the ISD-R's STORE DATA for 'E2'). INSTALL [for
 * load] and LOAD are core/src/sd_load.c's, INSTALL's other roles core/src/sd_install.c's and
 * DELETE core/src/sd_delete.c's; the others have handlers of their own. GPCS v2.4 Table 11-1 (page
 * 156) asks DELETE and INSTALL of a domain with Authorized Management: the MNO-SD and the ISD-A.
 */
static urdos_sd_handler *const HANDLERS[URDOS_RAM_COUNT] = {
    urdos_sd_delete, /* DELETE */
    urdos_sd_set_status, /* SET STATUS */
    urdos_sd_install, /* INSTALL: every role of Table 11-41 ([for personalization] of the ISD-P too) */
    urdos_sd_load, /* LOAD */
    urdos_sd_put_key, /* PUT KEY */
    urdos_sd_get_status, /* GET STATUS; over SCP03 only for a P1 that is no STATUS's */
    urdos_sd_get_data, /* GET DATA as a case 2 command */
    urdos_sd_get_data, /* GET DATA as a case 4 command */
    urdos_sd_store_data, /* STORE DATA: ES6 UpdateMetadata (SGP.22 v2.7 clause 5.4.1) */
};

urdos_sd_handler *urdos_domain_handler(int row)
{
    /* MANAGE ELF UPGRADE (GP Amendment H v1.1 clause 4.1), the row past Table 8.1's that core/src/card.c gives 'EA'. */
    if (row == (int)URDOS_DOMAIN_ROW_ELF_UPGRADE) {
        return urdos_sd_manage_elf_upgrade;
    }
    return (row >= 0 && row < (int)URDOS_RAM_COUNT) ? HANDLERS[row] : NULL;
}

/*
 * "the same administration the ISD-A offers": these rows are the ISD-R's too, in a secure channel opened
 * with its own key sets (urdos/sd_isdr.h). Its privileges stay SGP.02 v4.3 Table 233's (Security Domain
 * and Trusted Path), so a row that asks for Authorized Management (INSTALL [for load] and [for install],
 * LOAD, DELETE) is refused by its handler's own check ('69 85'), as for any domain without it.
 *
 * The rows of Table 8.1 the ISD-A takes: its key sets, its registry entry and its data; INSTALL
 * [for load] and LOAD into its own package area (its INSTALL [for personalization] is '6A 86':
 * no personalisation of it after manufacture), INSTALL's other roles and DELETE of its own load
 * files, applets and keys; SET STATUS: the platform's domains and its own applets.
 */
static const bool ISD_A_ROWS[URDOS_RAM_COUNT] = {
    true,  /* DELETE */
    true,  /* SET STATUS: the platform's domains and the ISD-A's applets (core/src/sd_status.c) */
    true,  /* INSTALL: [for load] (B2) */
    true,  /* LOAD */
    true,  /* PUT KEY */
    true,  /* GET STATUS */
    true,  /* GET DATA, case 2 */
    true,  /* GET DATA, case 4 */
    true,  /* STORE DATA: the domain's own (core/src/sd_perso.c) */
};

urdos_fs *urdos_domain_fs(const urdos_card *card, bool platform)
{
    if (platform) {
        return (card->platform != NULL) ? &card->platform->fs : NULL;
    }
    return urdos_card_has_files(card) ? card->fs : NULL;
}

bool urdos_domain_usable(const urdos_card *card, uint8_t domain, bool platform)
{
    urdos_fs *fs = urdos_domain_fs(card, platform);
    urdos_sd sd;

    return fs != NULL && urdos_sd_read(fs, domain, &sd) && urdos_domain_selectable(sd.life_cycle);
}

/*
 * Key-DEK under SCP03: the session's, whatever key version the command names (UICC Configuration v2.0 chapter 4, page
 * 25: "the DEK key of the current SCP session shall be used"), as INITIALIZE UPDATE found it (urdos_domain_session.dek).
 */
static bool domain_dek(void *ctx, uint8_t key_version, uint8_t *data, size_t len)
{
    urdos_card *card = ctx;
    urdos_domain_session *slot = bound(card, card->channel);
    urdos_scp03_keys keys;
    bool ok;

    (void)key_version;
    if (slot == NULL || slot->dek_len == 0u) {
        return false;
    }
    memset(&keys, 0, sizeof(keys));
    keys.len = slot->dek_len;
    memcpy(keys.dek, slot->dek, slot->dek_len);
    ok = urdos_scp03_decrypt_sensitive(&keys, data, len);
    urdos_wipe(&keys, sizeof(keys));
    return ok;
}

#define SCP11C_INS_INSTALL 0xE6u

/*
 * A domain's command on a logical channel: what the SCP03 session on the channel says of it, or that none protects it
 * (no session, or one before EXTERNAL AUTHENTICATE), for the handler (urdos_sd_call, core/src/internal.h).
 */
urdos_sw urdos_cmd_domain(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sd_handler *handler = urdos_domain_handler(card->domain_row);
    urdos_domain_session *slot = bound(card, card->channel);
    urdos_sd_call call;

    /*
     * The ISD-R with its key sets takes the ISD-A's rows, in its own session alone (core/src/card.c
     * sets its row only for a command that came through one). Row A3: the
     * ECASD with its EUM key set takes GET DATA, in or outside its session, from its record (GPCS
     * v2.4 clause 11.3.2.1; CIC v2.1 clause 5.5.2); core/src/card.c sets no other row for it.
     */
    if (handler == NULL || (card->sel.application != URDOS_APPLICATION_SD && !urdos_sd_isdr_selected(&card->sel) && !urdos_ecasd_selected(&card->sel))) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    /* The ISD-A upgrades the load files of its own package area as it loads and deletes them (ISD_A_ROWS). */
    if (card->sel.domain_platform && card->domain_row != URDOS_DOMAIN_ROW_ELF_UPGRADE &&
        (card->domain_row >= (uint8_t)URDOS_RAM_COUNT || !ISD_A_ROWS[card->domain_row])) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    /* A domain that became LOCKED while selected "shall reject all received commands" (GPCS v2.4 clause 5.3.2.4). */
    if (!urdos_domain_usable(card, card->sel.domain, card->sel.domain_platform)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * A101: the CASD answers GET DATA alone; its keys and store are the image's ("procedures preserving the
     * confidentiality of such credentials with respect to the Card Issuer", GP Amendment A v1.2 clause 3.1).
     */
    if (urdos_casd_is(card, card->sel.domain_platform, card->sel.domain) && card->domain_row != (uint8_t)URDOS_RAM_GET_DATA_CASE_2 &&
        card->domain_row != (uint8_t)URDOS_RAM_GET_DATA_CASE_4) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* A next occurrence of GET STATUS follows GET STATUS only (GPCS v2.4 clause 11.4.2.2). */
    if (card->domain_row != (uint8_t)URDOS_RAM_GET_STATUS) {
        urdos_sd_status_forget(card, card->sel.domain, card->sel.domain_platform);
    }
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = card->sel.domain;
    call.platform = card->sel.domain_platform;
    call.key_domain = (slot != NULL) ? slot->key_domain : card->sel.domain;
    call.key_version = (slot != NULL) ? slot->key_version : 0u;
    call.level = (slot != NULL) ? urdos_scp03_level(&slot->scp) : 0u;
    call.decrypt_sensitive = domain_dek;
    call.ctx = card;
    call.response_room = (uint16_t)((slot != NULL) ? urdos_scp03_response_room(&slot->scp, URDOS_RESPONSE_MAX) : URDOS_RESPONSE_MAX);
    /*
     * A102: an SCP11c session lets a command through by GP Amendment F v1.2 clause 4.6 and Table B-3
     * (core/src/scp11c.c); one it does not is refused and "the SCP11c session shall be closed" (Annex
     * B.2). One it lets through at ANY_AUTHENTICATED reaches its handler as AUTHENTICATED (Annex B.1:
     * "commands shall be accepted depending on the authorizations defined in tag 'BF20'").
     */
    if (slot != NULL && slot->scp11c && slot->scp.state == URDOS_SCP03_OPEN) {
        if (!urdos_scp11c_allows((call.level & URDOS_SCP03_AUTHENTICATED) != 0u, slot->authorizations, slot->authorizations_len, cmd->cla,
                                 cmd->ins, cmd->p1, cmd->p2, cmd->data, cmd->data_len)) {
            urdos_domain_session_end(card, card->channel);
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
        call.level = (uint8_t)((call.level & (uint8_t)~URDOS_SCP03_ANY_AUTHENTICATED) | URDOS_SCP03_AUTHENTICATED);
        /* Annex B.3: an INSTALL in a transaction marks what it makes "pending completion" (core/src/scp11c_tx.c). */
        if (slot->transaction && cmd->ins == SCP11C_INS_INSTALL && !slot->platform) {
            urdos_sw sw = urdos_scp11c_install_room(card, slot->domain);
            uint8_t domain = slot->domain;

            if (sw == URDOS_SW_OK) {
                sw = handler(card, &call, cmd, resp);
            }
            if (sw == URDOS_SW_OK) {
                sw = urdos_scp11c_install_mark(card, domain, cmd);
            }
            return sw;
        }
    }
    return handler(card, &call, cmd, resp);
}

/* ---- what INITIALIZE UPDATE would take, for GET DATA ---- */

/*
 * The key set INITIALIZE UPDATE with P1 '00' takes for `domain` and the Key Diversification Data its response carries
 * (CIC v2.1 clause 3.2.5.1: "also retrievable using the GET DATA command"), by the same rules as
 * urdos_cmd_initialize_update: the domain's own lowest complete SCP03 key set, else for a supplementary domain with
 * none its associated domain's, the MNO-SD's, whose AID then makes the data. False when no key set would be taken;
 * the diversification data is the owner's all the same. A domain with an AID shorter than two octets has zeroes where
 * its last two octets would be.
 */
bool urdos_domain_default_key_set(const urdos_card *card, uint8_t domain, bool platform, uint8_t *key_domain, uint8_t *version,
                                  uint8_t div[URDOS_SCP03_DIVERSIFICATION])
{
    urdos_fs *fs = urdos_domain_fs(card, platform);
    urdos_scp03_keys keys;
    urdos_sd sd;
    uint8_t owner = domain;
    bool found;

    memset(div, 0, URDOS_SCP03_DIVERSIFICATION);
    if (fs == NULL || !urdos_sd_read(fs, domain, &sd)) {
        return false;
    }
    /* The same walk as INITIALIZE UPDATE (key_owner); none found: the domain's own data. */
    found = key_owner(fs, domain, P1_DEFAULT_KEY_SET, &keys, version, &owner, &sd);
    if (!found) {
        owner = domain;
        (void)urdos_sd_read(fs, domain, &sd);
    }
    urdos_wipe(&keys, sizeof(keys));
    *key_domain = owner;
    /* diversification() takes the AID's last two octets: one too short for them gives zeroes there. */
    if (sd.aid_len < 2u) {
        memset(sd.aid, 0, 2u);
        sd.aid_len = 2u;
    }
    diversification(card, &sd, platform, div);
    return found;
}

/* ---- the walk up the hierarchy ---- */

/*
 * GPCS v2.4 clause 7.2: every domain is associated with one domain, the root with itself. CIC v2.1 clauses 5.8.3.5 and
 * 5.9.2.4 name "the closest Security Domain having the ... privilege up in the hierarchy": `from` itself first, then each
 * domain it is associated with up to the root, bounded by the number of domains a file system holds.
 */
bool urdos_sd_closest_up(const urdos_fs *fs, uint8_t from, uint32_t mask, uint8_t *index)
{
    urdos_sd sd;
    uint8_t at = from;
    unsigned n;

    for (n = 0u; fs != NULL && n < URDOS_SD_MAX; n++) {
        if (!urdos_sd_read(fs, at, &sd)) {
            return false;
        }
        if (urdos_privilege_held(sd.privileges, mask)) {
            *index = at;
            return true;
        }
        if (sd.associated == at) {
            return false;
        }
        at = sd.associated;
    }
    return false;
}

/* ---- SCP03D-02: BEGIN and END R-MAC SESSION ---- */

urdos_sw urdos_cmd_rmac_session(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_scp03 *scp = urdos_domain_session_of(card, card->channel);

    resp->len = 0u;
    /* Amendment D v1.1.2 clauses 7.1.3.1 and 7.1.4: within a secure channel only; '69 85' outside one (clause 7.1.3.7). */
    if (scp == NULL || card->sel.application != URDOS_APPLICATION_SD) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (cmd->ins == URDOS_SCP03_INS_BEGIN_RMAC_SESSION) {
        return urdos_scp03_begin_rmac(scp, cmd->p1, cmd->p2, cmd->data, cmd->data_len);
    }
    return urdos_scp03_end_rmac(scp, cmd->p1, cmd->p2, cmd->data_len);
}
