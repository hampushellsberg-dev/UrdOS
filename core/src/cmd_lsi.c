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
 * UrdOS: the LSE base and MANAGE LSI (urdos/lsi.h). ETSI TS 102 221 v18.4 clauses 7.5 (page 58), 8.10 (page 69), 9.6
 * (page 78) and 11.1.25 (pages 138 to 140), Tables 7.4a, 11.34c and 11.34d.
 */
#include "urdos/lsi.h"

#include <string.h>

#include "urdos/mep.h"
#include "urdos/sw.h"
#include "urdos/wipe.h"

/* MANAGE LSI: CLA '80', INS '7C' (Table 10.5, page 81). */
#define MANAGE_LSI_CLA 0x80u
#define MANAGE_LSI_INS 0x7Cu
#define GET_RESPONSE_INS 0xC0u
/* The TLVs of configure LSIs (clause 11.1.25.2): '80' the highest LSI, '81' the options. */
#define TAG_HIGHEST 0x80u
#define TAG_OPTIONS 0x81u
#define TAG_ATR 0x80u
#define TAG_SWP 0x80u

bool urdos_lsi_init(urdos_lsi *lsi, struct urdos_card *const *lses, uint8_t count)
{
    uint8_t i;

    memset(lsi, 0, sizeof(*lsi));
    lsi->swp = URDOS_LSI_SWP_NONE;
    lsi->last = URDOS_LSI_SELECTED;
    if (lses == NULL || count == 0u || count > URDOS_LSI_MAX) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        if (lses[i] == NULL) {
            memset(lsi->lse, 0, sizeof(lsi->lse));
            return false;
        }
        lsi->lse[i] = lses[i];
        /*
         * MEP: each LSE is the eSIM Port of its LSI (SGP.22 v3.1 clause 2.12, "eSIM Port" for TS 102 221's
         * LSI), from here on and before its first start, which mounts what the port shows (urdos_card_mount_current).
         */
        lses[i]->lsi = lsi;
        lses[i]->mep_port = i;
        /* "If supported by the UICC, this shall be indicated in the ATR" (clause 7.5), and in each LSE's (clause 11.1.25.2). */
        lses[i]->interfaces = (uint8_t)(lses[i]->interfaces | URDOS_ATR_LSI);
    }
    lsi->count = count;
    return true;
}

static void forget(urdos_lsi *lsi)
{
    lsi->configured = false;
    lsi->highest = 0u;
    lsi->nad = false;
    /* "At the beginning of a card session, LSI 0 is selected" (clause 11.1.25.1). */
    lsi->selected = 0u;
    lsi->t1 = false;
    urdos_wipe(lsi->pending, sizeof(lsi->pending));
    lsi->pending_len = 0u;
    lsi->pending_off = 0u;
    lsi->last = URDOS_LSI_SELECTED;
}

void urdos_lsi_power(urdos_lsi *lsi, bool cold, bool used)
{
    uint8_t i;

    /*
     * No MEP mode agreed in the new card session; each LSE's eSIM Port is its LSI (SGP.22 v3.1
     * clause 2.12), set before the LSE starts, whose start mounts what its port shows (MEP).
     */
    for (i = 0u; i < lsi->count; i++) {
        lsi->lse[i]->mep_mode = (uint8_t)URDOS_MEP_SEP;
        lsi->lse[i]->mep_ports = 0u;
        lsi->lse[i]->mep_port = i;
    }
    for (i = 0u; i < lsi->count; i++) {
        if (cold) {
            urdos_card_power_on(lsi->lse[i]);
        } else {
            urdos_card_reset(lsi->lse[i]);
        }
    }
    forget(lsi);
    lsi->used = used;
    /* A pre-agreed configuration (clause 7.5: "sending MANAGE LSI (configure LSIs) may be skipped"): every LSE, no NAD. */
    if (lsi->preagreed) {
        lsi->configured = true;
        lsi->highest = (uint8_t)(lsi->count - 1u);
    }
    /* "The assigned LSE does not change with a reset of the UICC" (clause 8.10): swp is kept. */
}

void urdos_lsi_power_off(urdos_lsi *lsi)
{
    uint8_t i;

    for (i = 0u; i < lsi->count; i++) {
        urdos_card_power_off(lsi->lse[i]);
    }
    forget(lsi);
    lsi->used = false;
}

/*
 * Table 7.4a (page 45): the LSI numbers follow the pairs of terminal address (SAD towards the UICC) and UICC address
 * (DAD towards the UICC) in order, terminal first, each of 0 to 7, the pairs of equal addresses left out but 0 and 0
 * (NOTE 1: "The use of the same value for terminal and UICC addresses is RFU, except for SAD = DAD = '0'"). The table
 * prints '00' (0, 0), '01' (0, 1), '07' (0, 7), '08' (1, 0), RFU (1, 1), '09' (1, 2) and '1F' (4, 2); the rows between
 * follow from the rule, and tests/test_lsi.c holds the rule to the printed rows.
 */
static bool pair_of(uint8_t lsi_number, uint8_t *terminal, uint8_t *uicc)
{
    uint8_t n = 0u;
    uint8_t t;
    uint8_t u;

    for (t = 0u; t < 8u; t++) {
        for (u = 0u; u < 8u; u++) {
            if (t == u && t != 0u) {
                continue;
            }
            if (n == lsi_number) {
                *terminal = t;
                *uicc = u;
                return true;
            }
            n++;
            if (n >= URDOS_LSI_MAX) {
                return false;
            }
        }
    }
    return false;
}

uint8_t urdos_lsi_of_nad(uint8_t nad)
{
    /* Table 7.4: b8 and b4 unused, coded '0'; DAD in b7 to b5, SAD in b3 to b1. */
    uint8_t dad = (uint8_t)((nad >> 4) & 0x07u);
    uint8_t sad = (uint8_t)(nad & 0x07u);
    uint8_t n;

    if ((nad & 0x88u) != 0u) {
        return URDOS_LSI_SELECTED;
    }
    for (n = 0u; n < URDOS_LSI_MAX; n++) {
        uint8_t terminal = 0u;
        uint8_t uicc = 0u;

        if (pair_of(n, &terminal, &uicc) && terminal == sad && uicc == dad) {
            return n;
        }
    }
    return URDOS_LSI_SELECTED;
}

uint8_t urdos_lsi_nad_of(uint8_t lsi_number)
{
    uint8_t terminal = 0u;
    uint8_t uicc = 0u;

    /* NOTE 2: from the UICC the UICC address is the SAD and the terminal's the DAD. */
    if (!pair_of(lsi_number, &terminal, &uicc)) {
        return 0x00u;
    }
    return (uint8_t)((uint8_t)(terminal << 4) | uicc);
}

bool urdos_lsi_nad_valid(const urdos_lsi *lsi, uint8_t nad)
{
    uint8_t n;

    /* "If multiple LSI is not supported, only the default value SAD = DAD = 0 shall be supported" (clause 7.2.3.2.1.1). */
    if (lsi == NULL || !lsi->nad) {
        return nad == 0x00u;
    }
    /* "an NAD byte coding an LSI outside of the range agreed when setting up the LSI configuration" is invalid (clause 7.2.3.4.2). */
    n = urdos_lsi_of_nad(nad);
    return n != URDOS_LSI_SELECTED && n <= lsi->highest;
}

static size_t answer(uint8_t *out, uint16_t sw)
{
    out[0] = (uint8_t)(sw >> 8);
    out[1] = (uint8_t)(sw & 0xFFu);
    return 2u;
}

/*
 * The base's own response data under the rules the card's have (TS 102 221 v18.4 clause 7.3.1.1.5.1 for a case 2 header,
 * whose P3 is Le; clause 7.3.1.1.5.2 for case 4): Le bytes and the status, '6C Luicc' for a Le that is not the length,
 * Le bytes and '61 XX' for a shorter one, '61 XX' after the data of a case 4 command.
 */
static size_t deliver(urdos_lsi *lsi, uint8_t p3, uint8_t *out)
{
    uint16_t available = (uint16_t)(lsi->pending_len - lsi->pending_off);
    uint16_t le = (p3 == 0u) ? 256u : p3;

    if (le > available) {
        return answer(out, URDOS_SW_REPEAT_WITH_LE(available));
    }
    memcpy(out, &lsi->pending[lsi->pending_off], le);
    if (le == available) {
        uint16_t sw = lsi->pending_sw;

        lsi->pending_len = 0u;
        lsi->pending_off = 0u;
        out[le] = (uint8_t)(sw >> 8);
        out[le + 1u] = (uint8_t)(sw & 0xFFu);
        return (size_t)le + 2u;
    }
    lsi->pending_off = (uint8_t)(lsi->pending_off + le);
    out[le] = (uint8_t)(URDOS_SW_RESPONSE_LENGTH(available - le) >> 8);
    out[le + 1u] = (uint8_t)(URDOS_SW_RESPONSE_LENGTH(available - le) & 0xFFu);
    return (size_t)le + 2u;
}

static void hold(urdos_lsi *lsi, const uint8_t *data, uint8_t len)
{
    memcpy(lsi->pending, data, len);
    lsi->pending_len = len;
    lsi->pending_off = 0u;
    lsi->pending_sw = URDOS_SW_OK;
}

/*
 * Configure LSIs' command data (clause 11.1.25.2, page 139): '80' (M), one octet, the highest LSI the terminal proposes;
 * '81' (O), one octet, its options (Table 11.34d). Tags '90' and '91' are reserved for GSMA SGP.22 and "The UICC shall
 * ignore any additional TLV(s)": they are passed over. A TLV cut short, '80' or '81' twice or of another length, or no
 * '80': '6A 80'.
 */
static bool configure_data(const uint8_t *data, size_t len, uint8_t *highest, bool *options_present, uint8_t *options)
{
    size_t at = 0u;
    bool seen_highest = false;

    *options_present = false;
    *options = 0u;
    while (at < len) {
        uint8_t tag;
        uint8_t vlen;

        if (len - at < 2u) {
            return false;
        }
        tag = data[at];
        vlen = data[at + 1u];
        /* A length of one octet: '00' to '7F' (the long forms '81' and '82' have no place in a TLV of one octet). */
        if ((vlen & 0x80u) != 0u || (size_t)vlen > len - at - 2u) {
            return false;
        }
        if (tag == TAG_HIGHEST) {
            if (seen_highest || vlen != 1u) {
                return false;
            }
            seen_highest = true;
            *highest = data[at + 2u];
        } else if (tag == TAG_OPTIONS) {
            if (*options_present || vlen != 1u) {
                return false;
            }
            *options_present = true;
            *options = data[at + 2u];
        }
        at += 2u + vlen;
    }
    return seen_highest;
}

/*
 * The TLVs '90' and '91' of the command data (SGP.22 v3.1 clause 3.4.1.1, Table 6d), in the order they came, into
 * `out`; configure_data has read the data as TLVs already. False when they do not fit (more than Table 6d has).
 */
static bool gsma_tlvs(const uint8_t *data, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    size_t at = 0u;

    *out_len = 0u;
    while (at + 2u <= len) {
        size_t whole = 2u + (size_t)data[at + 1u];

        if (data[at] == URDOS_MEP_TAG_MODES || data[at] == URDOS_MEP_TAG_ENABLED) {
            if (whole > cap - *out_len) {
                return false;
            }
            memcpy(&out[*out_len], &data[at], whole);
            *out_len += whole;
        }
        at += whole;
    }
    return true;
}

/* MANAGE LSI, the base's. `nad_lsi`: the LSI a NAD byte named for this command, URDOS_LSI_SELECTED without. */
static size_t manage(urdos_lsi *lsi, uint8_t nad_lsi, const uint8_t *apdu, size_t len, uint8_t *out)
{
    uint8_t p1 = apdu[2];
    uint8_t p2 = apdu[3];
    uint8_t data[2u + URDOS_ATR_MAX];
    uint8_t n;
    size_t atr;

    /* The shape of Table 11.34c by P1: select without Lc and Le (P3 '00' over T = 0), the next three with Le alone, configure with both. */
    if (p1 == URDOS_LSI_SELECT) {
        if (len != 4u && (len != 5u || apdu[4] != 0u)) {
            return answer(out, URDOS_SW_WRONG_LENGTH);
        }
    } else if (p1 == URDOS_LSI_RESET || p1 == URDOS_LSI_ASSIGN_SWP || p1 == URDOS_LSI_RETRIEVE_SWP) {
        if (len != 5u) {
            return answer(out, URDOS_SW_WRONG_LENGTH);
        }
    } else if (p1 == URDOS_LSI_CONFIGURE) {
        /* Lc and the data, and Le (which T = 0 does not carry, clause 7.3.1.1.4). */
        if (len < 6u || apdu[4] == 0u || (len != 5u + apdu[4] && len != 6u + apdu[4])) {
            return answer(out, URDOS_SW_WRONG_LENGTH);
        }
    } else {
        /* NOTE 1 of Table 11.34c: "All other values are RFU". */
        return answer(out, URDOS_SW_INCORRECT_P1P2);
    }
    /* P2, "LSI number, range '00' to '1F'"; retrieve SWP and configure LSIs have it '00'. */
    if (p2 >= URDOS_LSI_MAX || ((p1 == URDOS_LSI_RETRIEVE_SWP || p1 == URDOS_LSI_CONFIGURE) && p2 != 0u)) {
        return answer(out, URDOS_SW_INCORRECT_P1P2);
    }
    /* LSIs not indicated for the card session (clause 7.5: "the terminal shall indicate in PPS2 if LSIs shall be used"). */
    if (!lsi->used) {
        return answer(out, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    if (p1 == URDOS_LSI_CONFIGURE) {
        uint8_t highest = 0u;
        bool options_present = false;
        uint8_t options = 0u;
        bool card_nad;
        static const uint8_t card_modes[] = URDOS_MEP_SUPPORTED;
        uint8_t gsma[16];
        uint8_t mep[8];
        size_t gsma_len = 0u;
        size_t mep_len = 0u;
        uint8_t mep_mode = (uint8_t)URDOS_MEP_SEP;
        uint8_t mep_ports = 0u;
        uint8_t i;

        /* "The terminal shall send the MANAGE LSI (configure LSIs) command not more than once in a card session." */
        if (lsi->configured) {
            return answer(out, URDOS_SW_CONDITIONS_NOT_SATISFIED);
        }
        if (!configure_data(&apdu[5], apdu[4], &highest, &options_present, &options)) {
            return answer(out, URDOS_SW_INCORRECT_DATA);
        }
        /*
         * Smallest wiring: an eUICC reads '90' and '91' (SGP.22 v3.1 clause 3.4.1.1) when they came: the MEP
         * mode and the eSIM Ports agreed (core/src/mep.c), Table 6e's TLVs behind TS 102 221's own. TLVs
         * that are not Table 6d's: '6A 80' as configure_data's own. The eSIM Ports for Enabled Profiles the
         * card offers are the build's (URDOS_MEP_ENABLED_MAX) and no more than the LSEs of the base (MEP).
         */
        if (!gsma_tlvs(&apdu[5], apdu[4], gsma, sizeof(gsma), &gsma_len)) {
            return answer(out, URDOS_SW_INCORRECT_DATA);
        }
        if (gsma_len > 0u &&
            urdos_mep_configure(gsma, gsma_len, card_modes, sizeof(card_modes), (lsi->count < URDOS_MEP_ENABLED_MAX) ? lsi->count : (uint8_t)URDOS_MEP_ENABLED_MAX,
                                &mep_mode, &mep_ports, mep, sizeof(mep),
                                &mep_len) != URDOS_MEP_FINE) {
            return answer(out, URDOS_SW_INCORRECT_DATA);
        }
        /* "any value ... greater than the maximum value for the LSI ... as the maximum value itself"; then the LSEs there are. */
        if (highest > URDOS_LSI_MAX - 1u) {
            highest = URDOS_LSI_MAX - 1u;
        }
        if (highest > lsi->count - 1u) {
            highest = (uint8_t)(lsi->count - 1u);
        }
        /*
         * The UICC's options: the NAD can name an LSI only under T = 1 (clause 7.2.3.2.1.1), and the card
         * says so unless the terminal said it does not have it (TS 102 230-2 v17.5 clauses 6.9.1.19.4 to
         * 6.9.1.19.11); "If both the terminal and the UICC support LSI indication via NAD byte, this option
         * shall be used", the absent TLV "interpreted as all bits being set to 0". A186, UD-30: held to TS
         * 102 230-2 v17.5 test procedures 8 and 9 (clauses 6.9.1.19.10 and 6.9.1.19.11, T = 1, no options
         * TLV sent: "data = '80 01 XX 81 01 01'"), not to the T = 1 options of procedures 1, 10, 11 and 12,
         * which expect the same command answered without the TLV. The NAD is in use only when the terminal
         * said it has it: without the TLV the terminal does not, and a NAD naming an LSI is refused.
         */
        card_nad = lsi->t1 && (!options_present || (options & URDOS_LSI_OPTION_NAD) != 0u);
        lsi->configured = true;
        lsi->highest = highest;
        lsi->nad = card_nad && options_present && (options & URDOS_LSI_OPTION_NAD) != 0u;
        lsi->selected = 0u;
        n = 0u;
        data[n++] = TAG_HIGHEST;
        data[n++] = 1u;
        data[n++] = highest;
        if (options_present || card_nad) {
            data[n++] = TAG_OPTIONS;
            data[n++] = 1u;
            data[n++] = card_nad ? URDOS_LSI_OPTION_NAD : 0u;
        }
        if (mep_len > 0u && mep_len <= sizeof(data) - n) {
            memcpy(&data[n], mep, mep_len);
            n = (uint8_t)(n + mep_len);
            for (i = 0u; i < lsi->count; i++) {
                lsi->lse[i]->mep_mode = mep_mode;
                lsi->lse[i]->mep_ports = mep_ports;
            }
        }
        hold(lsi, data, n);
        lsi->last = URDOS_LSI_SELECTED;
        /* Case 4 (clause 7.3.1.1.5.2): '61 XX', the data for GET RESPONSE. */
        return answer(out, URDOS_SW_RESPONSE_LENGTH(n));
    }
    /* "MANAGE LSI (configure LSIs) shall be used for LSI configuration before ... a different MANAGE LSI command." */
    if (!lsi->configured) {
        return answer(out, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    if (p1 != URDOS_LSI_RETRIEVE_SWP && p2 > lsi->highest) {
        return answer(out, URDOS_SW_INCORRECT_P1P2);
    }
    /* "If the NAD byte is used to select the LSI, this command shall not be used" (NOTE 2); reset and assign go on the LSI P2 names. */
    if (lsi->nad && (p1 == URDOS_LSI_SELECT || ((p1 == URDOS_LSI_RESET || p1 == URDOS_LSI_ASSIGN_SWP) && nad_lsi != p2))) {
        return answer(out, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    if (p1 == URDOS_LSI_SELECT) {
        lsi->selected = p2;
        lsi->last = URDOS_LSI_SELECTED;
        return answer(out, URDOS_SW_OK);
    }
    if (p1 == URDOS_LSI_RETRIEVE_SWP) {
        data[0] = TAG_SWP;
        data[1] = 1u;
        data[2] = lsi->swp;
        hold(lsi, data, 3u);
        lsi->last = URDOS_LSI_SELECTED;
        return deliver(lsi, apdu[4], out);
    }
    if (p1 == URDOS_LSI_ASSIGN_SWP) {
        /*
         * "The terminal shall not assign that interface to an LSE, if the UICC-CLF interface is not indicated as
         * supported in the ATR of that specific LSE": no LSE's ATR does (Table 6.7 b6; contactless is excluded, decision
         * 80), so the function is not there.
         */
        return answer(out, URDOS_SW_FUNCTION_NOT_SUPPORTED);
    }
    /* Reset LSE: selected and reset, "equivalent to a warm reset for a UICC not supporting LSEs"; its ATR in an '80' TLV. */
    lsi->selected = p2;
    urdos_card_reset(lsi->lse[p2]);
    data[0] = TAG_ATR;
    atr = urdos_card_atr(lsi->lse[p2], &data[2], URDOS_ATR_MAX);
    data[1] = (uint8_t)atr;
    hold(lsi, data, (uint8_t)(2u + atr));
    lsi->last = URDOS_LSI_SELECTED;
    return deliver(lsi, apdu[4], out);
}

static bool is_manage_lsi(const uint8_t *apdu, size_t len)
{
    return len >= 4u && apdu[0] == MANAGE_LSI_CLA && apdu[1] == MANAGE_LSI_INS;
}

size_t urdos_lsi_apdu(urdos_lsi *lsi, uint8_t lsi_number, const uint8_t *apdu, size_t apdu_len, uint8_t *out, size_t out_cap)
{
    uint8_t target;

    if (lsi->count == 0u || out_cap < URDOS_RESPONSE_MAX + 2u || apdu == NULL || !lsi->lse[0]->powered) {
        return 0u;
    }
    if (is_manage_lsi(apdu, apdu_len)) {
        return manage(lsi, lsi_number, apdu, apdu_len, out);
    }
    /* GET RESPONSE on the basic channel, MANAGE LSI's (CLA '80'), for the base's own data: clause 12.1.1.1's rule. */
    if (lsi->pending_len > lsi->pending_off && apdu_len == 5u && apdu[0] == 0x00u && apdu[1] == GET_RESPONSE_INS && apdu[2] == 0u &&
        apdu[3] == 0u) {
        return deliver(lsi, apdu[4], out);
    }
    lsi->pending_len = 0u;
    lsi->pending_off = 0u;
    /* Without LSIs in the card session every command is LSE 0's; with them, the NAD's LSI or the selected one. */
    target = !lsi->used ? 0u : (lsi_number != URDOS_LSI_SELECTED) ? lsi_number : lsi->selected;
    if (target >= lsi->count || (lsi->used && !lsi->configured && target != 0u)) {
        /* No LSE behind the LSI (the NAD layer refuses it first); "before sending a command on an LSI different from 0", configure. */
        return answer(out, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    lsi->last = target;
    return urdos_card_apdu(lsi->lse[target], apdu, apdu_len, out, out_cap);
}

bool urdos_lsi_p3_is_le(const urdos_lsi *lsi, const uint8_t header[5])
{
    uint8_t target;

    if (header[0] == MANAGE_LSI_CLA && header[1] == MANAGE_LSI_INS) {
        /* Configure LSIs brings data (P3 Lc); the others take Le alone, or nothing. */
        return header[2] != URDOS_LSI_CONFIGURE;
    }
    target = lsi->used ? lsi->selected : 0u;
    if (target >= lsi->count) {
        return true;
    }
    return urdos_card_p3_is_le(lsi->lse[target], header);
}

bool urdos_lsi_waiting(const urdos_lsi *lsi, uint8_t channel)
{
    const urdos_card *card;

    if (lsi->last == URDOS_LSI_SELECTED) {
        return channel == 0u && lsi->pending_len > lsi->pending_off;
    }
    if (lsi->last >= lsi->count) {
        return false;
    }
    card = lsi->lse[lsi->last];
    return card->pending_channel == channel &&
           (card->pending_len > card->pending_off || card->pending_more_len > 0u || card->pending_again != NULL);
}
