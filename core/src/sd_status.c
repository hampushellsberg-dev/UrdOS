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
 * UrdOS: GET STATUS and SET STATUS of a security domain of the profile. GlobalPlatform Card
 * Specification v2.4 clauses 11.4 and 11.10 as the Common Implementation Configuration v2.1
 * clauses 5.6 and 5.13 narrow them, which the UICC Configuration v2.0 clauses 5.5 and 5.12 take
 * for a UICC (it cites them as CIC 5.5 and 5.12, an earlier numbering of the same clauses).
 *
 * The registry these commands read is the profile's: its MNO-SD and its supplementary domains (urdos/sd.h). No
 * component outside the ISD-P sees another profile or the ISD-P itself (SGP.22 v2.7 clause 2.4.4), and an eUICC with
 * an enabled profile behaves as a UICC (clause 2.4.5): the MNO-SD stands as that UICC's Issuer Security Domain. It
 * answers P1 '80', it inherits the card's life cycle state (GPCS v2.4 clause 5.1), and it is associated with itself
 * (clause 7.2). Each supplementary domain is associated with the domain its extraditeSecurityDomainAID named, the
 * MNO-SD without one ("All Security Domains of a Profile SHALL be located in the hierarchy of the MNO-SD", SGP.22 v2.7
 * clause 2.4.5), or with itself (TCA v3.4 test case 8.2.6.8; urdos/sd.h).
 *
 * The Executable Load Files and their Executable Modules are the owner's registry of loaded
 * packages (the runtime's), in the owner's package area: the enabled profile's for its
 * domains, the ISD-A's for the ISD-A. P1 '20' and '10' list them by Table 11-37 (page 186);
 * the resident API packages are not listed (CIC v2.1 clause 5.6.2, page 46: GET STATUS "is
 * not intended as a mean to return information regarding available API packages").
 */
#include <string.h>

#include "ara_card.h"
#include "internal.h"
#include "sd_load.h"
#include "sd_status_check.h"
#include "urdos/ara.h"
#include "urdos/der_out.h"
#include "urdos/domain.h"
#include "urdos/applet_rt.h"
#include "urdos/platform.h"
#include "urdos/ecasd.h"
#include "urdos/sd_isdr.h"
#include "urdos/privilege.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

_Static_assert(URDOS_SD_STATUS_DOMAINS == URDOS_SD_MAX, "one GET STATUS listing per domain");

/* The MNO-SD is the profile's domain at index 0 (core/src/domain.c). */
#define MNO_SD 0u

/* GPCS v2.4 Table 11-38: "More data available". */
#define SW_MORE_DATA ((urdos_sw)0x6310u)

/* Table 11-33: one bit per subset; b2 and b1 are RFU, which "the card shall ignore" (clause 11.1). */
#define P1_ISD 0x80u
#define P1_APPLICATIONS 0x40u
#define P1_LOAD_FILES 0x20u
#define P1_LOAD_FILES_MODULES 0x10u
#define P1_DELETED_WITH_REFERENCES 0x08u
#define P1_OPEN 0x04u
#define P1_RFU 0x03u
/*
 * Table 11-34 as CIC v2.1 clause 5.6.2.2 has it: '02' first or all occurrences, '03' the next after '63 10'; row
 * A284: '00' and '01' the same in the deprecated format of GPCS v2.2.1 clause 11.4.2.2 (Table 11-33, page 156: b2
 * clear, "response data structure according to Table 11-35 and Table 11-37"), which CIC v2.1 clause 5.6.2.2
 * (page 46) names as a value the card takes. b8 to b3 are RFU: "If neither of the preceding conditions is met ... '6A86'".
 */
#define P2_NEXT_BIT 0x01u
#define P2_TLV 0x02u
#define P2_RFU 0xFCu
/*
 * A listing in the deprecated format keeps this bit beside its P1 in the cursor (an RFU bit of P1, which no request's P1
 * keeps), so that '01' goes on after '00' and '03' after '02' alone ("this value is '01' or '03' respectively").
 */
#define CURSOR_DEPRECATED 0x01u

/* Table 11-86, with CIC v2.1 clause 5.13.2.1: these three and no other. */
#define SET_ISD 0x80u
#define SET_APPLICATION 0x40u
#define SET_DOMAIN_AND_APPLICATIONS 0x60u

/* Table 11-5 (a domain) and Table 11-6 (the card). LOCKED of a domain is b8 with b2 and b1 set, b7 to b5 clear. */
#define LCS_INSTALLED 0x03u
#define LCS_SELECTABLE 0x07u
#define LCS_PERSONALIZED URDOS_SD_PERSONALIZED
#define LCS_LOCKED_BIT 0x80u
#define LCS_LOCKED_MASK 0xF3u
#define LCS_LOCKED_VALUE 0x83u
#define CARD_OP_READY 0x01u
#define CARD_INITIALIZED 0x07u
#define CARD_SECURED 0x0Fu
#define CARD_LOCKED 0x7Fu
#define CARD_TERMINATED 0xFFu

/* The privileges these commands look at (urdos/privilege.h, GPCS v2.4 Tables 11-7 to 11-9). */
#define HOLDS(sd, name) urdos_privilege_held((sd)->privileges, (uint32_t)URDOS_PRIV_##name)

/* Table 10-1: the Current Security Level that GPCS v2.4 Table 11-2 asks of both commands. */
#define LEVEL_AUTHENTICATED 0x80u

/* ISO/IEC 7816 application class tags of Table 11-35: '4F' (AID) and '5C' (tag list). */
#define DER_APPLICATION 0x40u
#define TAG_AID URDOS_DER_TAG(DER_APPLICATION, 15u)
#define TAG_TAG_LIST URDOS_DER_TAG(DER_APPLICATION, 28u)
#define TAG_REGISTRY_DATA URDOS_DER_TAG(0xE0u, 3u)
/* TS 102 226 v19 Tables 8.2 and 8.2a: the SCP Registry Data 'EA' and its Menu Parameters '80'. */
#define TAG_SCP_REGISTRY_DATA URDOS_DER_TAG(0xE0u, 10u)
#define TAG_MENU_PARAMETERS URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)
#define AID_MIN 5u

/* The subsets of Table 11-35b's columns this card answers, as bits of a row's applicability. */
#define COL_ISD 0x01u
#define COL_APPLICATIONS 0x02u
#define COL_LOAD_FILES 0x04u
#define COL_LOAD_FILES_MODULES 0x08u

/*
 * X(name, tag, columns): GPCS v2.4 Table 11-35b whole, 12 rows, the OPEN column empty in every row; and the SCP
 * Registry Data of TS 102 226 v19 clause 8.2.1.6.0, which that clause adds "for Issuer Security Domain, Security
 * Domains and Applications" (choice T4). The row's bit in a request is its place in the table.
 */
#define SD_STATUS_TAG_TABLE(X)                                                                                         \
    X(AID, TAG_AID, COL_ISD | COL_APPLICATIONS | COL_LOAD_FILES | COL_LOAD_FILES_MODULES)                               \
    X(LIFE_CYCLE, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x70u), COL_ISD | COL_APPLICATIONS | COL_LOAD_FILES | COL_LOAD_FILES_MODULES) \
    X(PRIVILEGES, URDOS_DER_TAG(URDOS_DER_PRIVATE, 5u), COL_ISD | COL_APPLICATIONS)                                     \
    X(IMPLICIT_SELECTION, URDOS_DER_TAG(URDOS_DER_PRIVATE, 15u), COL_ISD | COL_APPLICATIONS)                            \
    X(LOAD_FILE_AID, URDOS_DER_TAG(URDOS_DER_PRIVATE, 4u), COL_ISD | COL_APPLICATIONS)                                  \
    X(LOAD_FILE_VERSION, URDOS_DER_TAG(URDOS_DER_PRIVATE, 14u), COL_LOAD_FILES | COL_LOAD_FILES_MODULES)                \
    X(MODULE_AIDS, URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u), COL_LOAD_FILES_MODULES)                                        \
    X(ASSOCIATED_SD, URDOS_DER_TAG(URDOS_DER_PRIVATE, 12u), COL_ISD | COL_APPLICATIONS | COL_LOAD_FILES | COL_LOAD_FILES_MODULES) \
    X(GRANTED_NVM, URDOS_DER_TAG(URDOS_DER_CONTEXT, 15u), COL_ISD | COL_APPLICATIONS)                                   \
    X(GRANTED_VM, URDOS_DER_TAG(URDOS_DER_CONTEXT, 16u), COL_ISD | COL_APPLICATIONS)                                    \
    X(REMAINING_NVM, URDOS_DER_TAG(URDOS_DER_CONTEXT, 17u), COL_ISD | COL_APPLICATIONS)                                 \
    X(REMAINING_VM, URDOS_DER_TAG(URDOS_DER_CONTEXT, 18u), COL_ISD | COL_APPLICATIONS)                                  \
    X(SCP_REGISTRY, TAG_SCP_REGISTRY_DATA, COL_ISD | COL_APPLICATIONS)

typedef enum {
#define ROW(name, tag, columns) ROW_##name,
    SD_STATUS_TAG_TABLE(ROW)
#undef ROW
    ROW_COUNT
} tag_row;

#define WANT(row) (1u << (row))
/* A284: the deprecated format of GPCS v2.2.1 Tables 11-35 and 11-37 instead of the 'E3' of each entry. */
#define WANT_DEPRECATED 0x80000000u
_Static_assert((unsigned)ROW_COUNT < 31u, "the rows' bits below WANT_DEPRECATED");
/*
 * Clause 11.4.3.1: with no tag list 'E3' holds exactly '4F', '9F70' and 'C5' for a domain; TS 102 226 v19 clause
 * 8.2.1.6.0 adds 'EA' whenever P2 b2 is set, which it always is here.
 */
#define WANT_DEFAULT (WANT(ROW_AID) | WANT(ROW_LIFE_CYCLE) | WANT(ROW_PRIVILEGES) | WANT(ROW_SCP_REGISTRY))
/*
 * Page 187, for Executable Load Files: '4F', '9F70', and '84' "according to Note 2" (P1 '10' alone); 'EA' is not added,
 * since TS 102 226 v19 clause 8.2.1.6.0 adds it "for Issuer Security Domain, Security Domains and Applications".
 */
#define WANT_LOAD_FILES (WANT(ROW_AID) | WANT(ROW_LIFE_CYCLE))
#define WANT_LOAD_FILES_MODULES (WANT_LOAD_FILES | WANT(ROW_MODULE_AIDS))

/* The row of a tag, -1 for a tag the table does not have. */
static int tag_row_of(urdos_der_tag tag)
{
#define ROW(name, row_tag, columns) \
    if (tag == (row_tag)) {         \
        return (int)ROW_##name;     \
    }
    SD_STATUS_TAG_TABLE(ROW)
#undef ROW
    return -1;
}

static unsigned tag_columns(int row)
{
    static const uint8_t columns[ROW_COUNT] = {
#define ROW(name, tag, row_columns) (row_columns),
        SD_STATUS_TAG_TABLE(ROW)
#undef ROW
    };

    return columns[row];
}

/* What a GET STATUS asks for: its subset's column, the AID it searches for, the data objects of each entry. */
typedef struct {
    unsigned column;
    const uint8_t *aid;
    uint8_t aid_len;
    unsigned want;
    bool deprecated; /* P2 b2 clear (A284) */
} request;

/*
 * The data field of Table 11-35: '4F' first, 0 to 16 octets; other search criteria after it, ignored ("When not
 * supported by the card, additional search criteria shall be ignored"); one tag list '5C' of 1 to n octets. A tag of
 * Table 11-35b that is not applicable to the subset is refused ('6A80', which clause 11.4.2.3 allows); a tag the table
 * does not have is a data object no entry holds, so omitted (choice T5). Anything that is not well formed, '6A80'
 * (CIC v2.1 clause 5.6.2.3).
 */
static urdos_sw parse(const urdos_command *cmd, request *req)
{
    urdos_der_item item;
    size_t at = 0u;
    bool list = false;

    if (cmd->data == NULL || urdos_der_in_next(cmd->data, cmd->data_len, &at, &item) != URDOS_DER_IN_ITEM || item.tag != TAG_AID ||
        item.length > URDOS_SD_AID_MAX) {
        return URDOS_SW_INCORRECT_DATA;
    }
    req->aid = item.value;
    req->aid_len = (uint8_t)item.length;
    req->want = (req->column == COL_LOAD_FILES) ? WANT_LOAD_FILES : (req->column == COL_LOAD_FILES_MODULES) ? WANT_LOAD_FILES_MODULES : WANT_DEFAULT;
    if (req->deprecated) {
        req->want |= WANT_DEPRECATED;
    }
    for (;;) {
        urdos_der_in_status status = urdos_der_in_next(cmd->data, cmd->data_len, &at, &item);
        size_t t = 0u;

        if (status == URDOS_DER_IN_END) {
            return URDOS_SW_OK;
        }
        if (status != URDOS_DER_IN_ITEM) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (item.tag != TAG_TAG_LIST) {
            continue;
        }
        /* GPCS v2.2.1 clause 11.4.2.3 (page 157): "The tag list may only be present when ... P2 indicates a TLV-coded response". */
        if (list || item.length == 0u || req->deprecated) {
            return URDOS_SW_INCORRECT_DATA;
        }
        list = true;
        req->want = 0u;
        while (t < item.length) {
            urdos_der_tag tag;
            size_t n = urdos_der_in_head(&item.value[t], item.length - t, &tag, NULL);
            int row;

            if (n == 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            t += n;
            row = tag_row_of(tag);
            if (row < 0) {
                continue;
            }
            if ((tag_columns(row) & req->column) == 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            req->want |= WANT((unsigned)row);
        }
    }
}

/* Whether a domain may be addressed at all: LOCKED "shall reject all received commands" and INSTALLED receives none (clauses 5.3.2.1 to 5.3.2.4). */
static urdos_sw receiver(const urdos_card *card, const urdos_sd_call *call, urdos_sd *sd)
{
    const urdos_fs *fs = urdos_domain_fs(card, call->platform);

    if (call->domain >= URDOS_SD_MAX || fs == NULL || !urdos_sd_read(fs, call->domain, sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (!urdos_domain_selectable(sd->life_cycle)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 11-2: AUTHENTICATED; CIC v2.1 clauses 5.6.1 and 5.13.1: "only within a Secure Channel Session". */
    if ((call->level & LEVEL_AUTHENTICATED) == 0u) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

/*
 * Whether a domain is associated with another directly or indirectly: the receiver is on the way from it up its
 * associations, which ends at a domain associated with itself (the MNO-SD, or one extradited to itself).
 */
static bool associated_with(const urdos_fs *fs, uint8_t index, uint8_t receiver)
{
    urdos_sd sd;
    uint8_t at = index;

    for (uint8_t step = 0u; step < URDOS_SD_MAX; step++) {
        if (!urdos_sd_read(fs, at, &sd) || sd.associated == at) {
            return false;
        }
        at = sd.associated;
        if (at == receiver) {
            return true;
        }
    }
    return false;
}

/*
 * Whether the receiver sees a domain of the registry under P1 '40': with Global Registry every entry (SGP.02 v4.2 Annex
 * C: "only ... in the corresponding Profile", which is all this registry holds), else the entries associated with it
 * directly or indirectly (clause 11.4.2.3). The MNO-SD as the Issuer Security Domain is never one of them (CIC v2.1
 * clause 5.6.2.3: "always excludes the Issuer Security Domain").
 */
static bool in_scope(const urdos_fs *fs, uint8_t receiver_index, const urdos_sd *receiver_sd, uint8_t index)
{
    return index != MNO_SD && (HOLDS(receiver_sd, GLOBAL_REGISTRY) || associated_with(fs, index, receiver_index));
}

/*
 * A domain of the platform's registry under P1 '40' at `index`, as `call`'s receiver sees it. The
 * receiver itself (the ISD-A, associated with itself), and a Supplementary Security Domain a SEMS
 * script made (urdos_sd_platform_ssd) that is associated with the receiver directly or
 * indirectly, or any with Global Registry (clause 11.4.2.3, page 184); 'CC' its associated domain
 * (Table 11-36). The CASD and the records of the ISD-R and the ECASD are listed by no one here.
 */
static bool platform_listed(const urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint8_t index, urdos_sd *sd, urdos_sd *associated)
{
    const urdos_fs *fs = &card->platform->fs;

    if (index == call->domain) {
        *sd = *me;
        *associated = *me;
        return true;
    }
    return urdos_sd_platform_ssd(card, index) && (HOLDS(me, GLOBAL_REGISTRY) || associated_with(fs, index, call->domain)) &&
           urdos_sd_read(fs, index, sd) && urdos_sd_read(fs, sd->associated, associated);
}

/*
 * One 'E3' of Table 11-36 into `out` (room for `cap`), the data objects of `want` the registry holds: no Implicit
 * Selection Parameter, Executable Load File AID or memory quota is kept for a domain, so those are omitted ("simply
 * omitted for that on-card entity"). Its length, 0 when it does not fit.
 */
/*
 * TS 102 226 v19 reader, line 6: the Menu Parameters '80' of TS 102 226 v19 clause 8.2.1.6.1, Table 8.3
 * whole (page 34): per menu entry its position, identifier and state, "the ones provided in the Menu
 * Entries list defined in ETSI TS 102 241 ... regardless of the menu entry state as well as regardless
 * of the Application life cycle state". The states '00' disabled and '01' enabled; "other values: RFU",
 * which no registration gives (an entry of another state is no menu entry here, and is left out).
 */
size_t urdos_sd_menu_parameters(const urdos_sd_menu_entry *entries, size_t count, uint8_t *out, size_t cap)
{
    size_t n = 0u;
    size_t i;

    for (i = 0u; i < count; i++) {
        if (entries[i].state > URDOS_SD_MENU_ENABLED) {
            continue;
        }
        if (cap - n < 3u) {
            return 0u;
        }
        out[n++] = entries[i].position;
        out[n++] = entries[i].identifier;
        out[n++] = entries[i].state;
    }
    return n;
}

/*
 * A284: one entry of GPCS v2.2.1 Table 11-35 (page 157), "Issuer Security Domain, Application and
 * Executable Load File Information Data": the AID's length, the AID, the life cycle state and the first
 * octet of the privileges ("when the deprecated encoding is used ... the Privileges are received coded on
 * one byte", the Note); '00' for a load file, as Table 11-37 has it. Its length, 0 when it does not fit.
 */
static size_t flat_entry(const uint8_t *aid, uint8_t aid_len, uint8_t life_cycle, uint8_t privileges, uint8_t *out, size_t cap)
{
    size_t len = 3u + (size_t)aid_len;

    if (len > cap) {
        return 0u;
    }
    out[0] = aid_len;
    memcpy(&out[1], aid, aid_len);
    out[1u + aid_len] = life_cycle;
    out[2u + aid_len] = privileges;
    return len;
}

static size_t entry(urdos_card *card, const urdos_sd *sd, uint8_t life_cycle, const urdos_sd *associated, unsigned want, uint8_t *out,
                    size_t cap)
{
    urdos_sd_menu_entry menu[URDOS_SD_MENU_ENTRIES_MAX];
    uint8_t parameters[3u * URDOS_SD_MENU_ENTRIES_MAX];
    size_t menu_len;
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    size_t whole;

    if ((want & WANT_DEPRECATED) != 0u) {
        return flat_entry(sd->aid, sd->aid_len, life_cycle, sd->privileges[0], out, cap);
    }
    urdos_der_out_begin(&w, out, cap);
    whole = urdos_der_out_mark(&w);
    /* Written last to first: 'E3' { '4F', '9F70', 'C5', 'CC', 'EA' }, the order of Table 11-36 and then Table 8.2. */
    if ((want & WANT(ROW_SCP_REGISTRY)) != 0u) {
        size_t mark = urdos_der_out_mark(&w);

        /* Table 8.3: the instance's registered menu entries, none for a domain. */
        menu_len = urdos_sd_menu_parameters(menu, urdos_sd_menu_entries(card, sd->aid, sd->aid_len, menu, URDOS_SD_MENU_ENTRIES_MAX),
                                            parameters, sizeof(parameters));
        urdos_der_out_value(&w, TAG_MENU_PARAMETERS, parameters, menu_len);
        urdos_der_out_head(&w, TAG_SCP_REGISTRY_DATA, mark);
    }
    if ((want & WANT(ROW_ASSOCIATED_SD)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 12u), associated->aid, associated->aid_len);
    }
    if ((want & WANT(ROW_PRIVILEGES)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 5u), sd->privileges, sizeof(sd->privileges));
    }
    if ((want & WANT(ROW_LIFE_CYCLE)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x70u), &life_cycle, 1u);
    }
    if ((want & WANT(ROW_AID)) != 0u) {
        urdos_der_out_value(&w, TAG_AID, sd->aid, sd->aid_len);
    }
    urdos_der_out_head(&w, TAG_REGISTRY_DATA, whole);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(out, data, len);
    return len;
}

/* ---- The applet instances of the registry ---- */

/*
 * The Menu Entries list of an instance (TS 102 241 clause 6.7.1.1, ToolkitRegistry.initMenuEntry), from the Toolkit
 * Registry record of it (urdos/toolkit.h; its entry is the instance's place, urdos_tk_store.entry_for): every entry
 * initMenuEntry made, enabled or not ("regardless of the menu entry state", TS 102 226 v19 clause 8.2.1.6.1).
 */
static size_t instance_menus(urdos_card *card, uint16_t instance, urdos_sd_menu_entry *out, size_t max)
{
    const urdos_tk_store *store = card->toolkit.store;
    uint8_t tk = 0u;
    uint8_t used = 0u;
    size_t n = 0u;
    uint8_t i;

    if (store == NULL || store->entry_for == NULL || !store->entry_for(store->ctx, instance, &tk) ||
        !urdos_toolkit_record_read(card, tk, (uint16_t)offsetof(urdos_tk_record, used), &used, 1u) || used != URDOS_TK_RECORD_USED) {
        return 0u;
    }
    for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY && n < max; i++) {
        urdos_tk_menu m;

        if (!urdos_toolkit_record_read(card, tk, (uint16_t)(offsetof(urdos_tk_record, menu) + (size_t)i * sizeof(urdos_tk_menu)), (uint8_t *)&m,
                                       (uint16_t)sizeof(m)) ||
            (m.flags & URDOS_TK_MENU_INITIALIZED) == 0u) {
            continue;
        }
        out[n].position = m.position;
        out[n].identifier = m.id;
        out[n].state = (m.flags & URDOS_TK_MENU_ENABLED) != 0u ? URDOS_SD_MENU_ENABLED : URDOS_SD_MENU_DISABLED;
        n++;
    }
    return n;
}

/*
 * The Menu Entries list of the instance an AID names, in the enabled profile's registry or the ISD-A's; none for a
 * domain (no toolkit application) or an AID no instance has.
 */
size_t urdos_sd_menu_entries(urdos_card *card, const uint8_t *aid, uint8_t aid_len, urdos_sd_menu_entry *out, size_t max)
{
    unsigned side;

    for (side = 0u; side < 2u; side++) {
        uint16_t owner = 0u;
        uint8_t i;

        if (!urdos_sd_load_owner(card, side != 0u, &owner)) {
            continue;
        }
        for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
            urdos_applet_record e;

            if (urdos_applet_rt_applet_at(card, owner, i, &e) && e.aid_len == aid_len && memcmp(e.aid, aid, aid_len) == 0) {
                return instance_menus(card, e.instance, out, max);
            }
        }
    }
    return 0u;
}

/* The domain an applet's entry names by AID ('CC'), in the profile's registry; false when it is not there. */
static bool domain_of_aid(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len, uint8_t *index_out, urdos_sd *sd)
{
    uint8_t index;

    for (index = 0u; index < URDOS_SD_MAX; index++) {
        if (urdos_sd_read(fs, index, sd) && sd->aid_len == aid_len && memcmp(sd->aid, aid, aid_len) == 0) {
            *index_out = index;
            return true;
        }
    }
    return false;
}

/*
 * Whether the receiver sees an applet (clause 11.4.2.3, page 184, as for a domain): with Global Registry every instance
 * of its registry, else those associated with it directly or indirectly ('CC' names the domain, clause 7.2). The ISD-A's
 * registry is its own: its applets are associated with it.
 */
static bool applet_seen(const urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, const urdos_applet_record *e)
{
    urdos_sd sd;
    uint8_t index = 0u;

    if (HOLDS(me, GLOBAL_REGISTRY)) {
        return true;
    }
    if (call->platform) {
        return e->sd_aid_len == me->aid_len && memcmp(e->sd_aid, me->aid, me->aid_len) == 0;
    }
    return domain_of_aid(card->fs, e->sd_aid, e->sd_aid_len, &index, &sd) &&
           (index == call->domain || associated_with(card->fs, index, call->domain));
}

/*
 * One 'E3' of Table 11-36 (page 185) for an applet: '4F' its AID, '9F70' its life cycle (Table 11-4), 'C5' its
 * privileges, 'CF' its Implicit Selection Parameters (one per selection, Note 1), 'C4' its Executable Load File AID, 'CC'
 * its domain, and the 'EA' of TS 102 226 v19 clause 8.2.1.6.0 with its Menu Parameters (Table 8.3). Table 11-35b's '8F'
 * to '92' are a domain's cumulative memory (clause 9.8), none of an applet's: omitted ("simply omitted for that on-card
 * entity"). Its length, 0 when it does not fit.
 */
static size_t applet_entry(urdos_card *card, const urdos_applet_record *e, unsigned want, uint8_t *out, size_t cap)
{
    urdos_sd_menu_entry menu[URDOS_SD_MENU_ENTRIES_MAX];
    uint8_t parameters[3u * URDOS_SD_MENU_ENTRIES_MAX];
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    size_t whole;
    uint8_t k;

    if ((want & WANT_DEPRECATED) != 0u) {
        return flat_entry(e->aid, e->aid_len, e->life_cycle, e->privileges[0], out, cap);
    }
    urdos_der_out_begin(&w, out, cap);
    whole = urdos_der_out_mark(&w);
    /* Written last to first, the order of Table 11-36 and then Table 8.2. */
    if ((want & WANT(ROW_SCP_REGISTRY)) != 0u) {
        size_t mark = urdos_der_out_mark(&w);
        size_t menu_len = urdos_sd_menu_parameters(menu, instance_menus(card, e->instance, menu, URDOS_SD_MENU_ENTRIES_MAX), parameters,
                                                   sizeof(parameters));

        urdos_der_out_value(&w, TAG_MENU_PARAMETERS, parameters, menu_len);
        urdos_der_out_head(&w, TAG_SCP_REGISTRY_DATA, mark);
    }
    if ((want & WANT(ROW_ASSOCIATED_SD)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 12u), e->sd_aid, e->sd_aid_len);
    }
    if ((want & WANT(ROW_LOAD_FILE_AID)) != 0u && e->load_file_aid_len != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 4u), e->load_file_aid, e->load_file_aid_len);
    }
    if ((want & WANT(ROW_IMPLICIT_SELECTION)) != 0u) {
        for (k = e->implicit_count; k > 0u; k--) {
            urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 15u), &e->implicit[k - 1u], 1u);
        }
    }
    if ((want & WANT(ROW_PRIVILEGES)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 5u), e->privileges, sizeof(e->privileges));
    }
    if ((want & WANT(ROW_LIFE_CYCLE)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x70u), &e->life_cycle, 1u);
    }
    if ((want & WANT(ROW_AID)) != 0u) {
        urdos_der_out_value(&w, TAG_AID, e->aid, e->aid_len);
    }
    urdos_der_out_head(&w, TAG_REGISTRY_DATA, whole);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(out, data, len);
    return len;
}

/*
 * The applets of P1 '40' after the domains (Table 11-33: "Applications, including Security Domains"), their places
 * URDOS_SD_MAX + the instance's index in the cursor; as load_files_into, '63 10' when one does not fit after another.
 */
static urdos_sw applets_into(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint8_t p1, const request *req, uint8_t start,
                             uint8_t base, urdos_sd_status_cursor *cursor, urdos_response *resp, size_t room, size_t *used_io, bool *any_io)
{
    uint16_t owner = 0u;
    uint8_t i = start > URDOS_SD_MAX ? (uint8_t)(start - URDOS_SD_MAX) : 0u;

    if (!urdos_sd_load_owner(card, call->platform, &owner)) {
        return URDOS_SW_OK;
    }
    for (; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        urdos_applet_record e;
        size_t n;

        if (!urdos_applet_rt_applet_at(card, owner, i, &e) || e.aid_len < req->aid_len || memcmp(e.aid, req->aid, req->aid_len) != 0 ||
            !applet_seen(card, call, me, &e)) {
            continue;
        }
        n = applet_entry(card, &e, req->want, &resp->buf[*used_io], room - *used_io);
        if (n == 0u) {
            if (!*any_io) {
                return URDOS_SW_EXEC_MEMORY_UNCHANGED;
            }
            cursor->p1 = (uint8_t)(p1 & (uint8_t)~P1_RFU);
            cursor->next = (uint8_t)(base + URDOS_SD_MAX + i);
            return SW_MORE_DATA;
        }
        *used_io += n;
        *any_io = true;
    }
    return URDOS_SW_OK;
}

/*
 * ---- the instances of the resident ARA as Applications of the registry ----
 *
 * The ARA's Executable Load File 'A00000015141434C' and module 'A00000015141434C00' (GPD_SPE_013 v1.1.0.10
 * clause 2.1, page 18) are resident, and an instance of them is an Application of its owner's registry: the
 * enabled profile's ARA-M instance and ARA-Cs on the profile's file system, the ISD-A's ARA-Cs on the platform's
 * (urdos/ara.h). P1 '40' lists them after the applets (clause 11.4.2.3, page 184, by their associated domain;
 * Table 11-36, page 185), whether or not the owner has a package area: an ARA needs no applet runtime. Their
 * places in the cursor are ARA_FIRST + the instance's index, after the domains' and the applets'.
 */
#define ARA_FIRST (URDOS_SD_MAX + URDOS_APPLET_INSTANCES_MAX)

/* Whether the receiver sees an instance: Global Registry, or the instance's domain is the receiver or below it (clause 11.4.2.3). */
static bool ara_seen(const urdos_fs *fs, const urdos_sd_call *call, const urdos_sd *me, const urdos_ara *a)
{
    return HOLDS(me, GLOBAL_REGISTRY) || a->sd == call->domain || associated_with(fs, a->sd, call->domain);
}

/*
 * One 'E3' of Table 11-36 for an instance: '4F' its AID, '9F70' its life cycle (Table 11-4, LOCKED in b8
 * over the state before it), 'C5' its privileges, 'C4' the resident load file, 'CC' its domain, and the
 * 'EA' of TS 102 226 v19 clause 8.2.1.6.0 with no menu entry (an ARA registers none). No 'CF': an ARA takes
 * no implicit selection; the memory quotas '8F' to '92' are a domain's. Its length, 0 when it does not fit.
 */
static size_t ara_entry(const urdos_fs *fs, const urdos_ara *a, unsigned want, uint8_t *out, size_t cap)
{
    static const uint8_t ELF[URDOS_ARA_M_ELF_AID_LEN] = URDOS_ARA_M_ELF_AID;
    urdos_der_out w;
    urdos_sd sd;
    const uint8_t *data;
    size_t len = 0u;
    size_t whole;

    if ((want & WANT_DEPRECATED) != 0u) {
        return flat_entry(a->aid, a->aid_len, a->life_cycle, a->privileges[0], out, cap);
    }
    urdos_der_out_begin(&w, out, cap);
    whole = urdos_der_out_mark(&w);
    /* Written last to first, the order of Table 11-36 and then Table 8.2. */
    if ((want & WANT(ROW_SCP_REGISTRY)) != 0u) {
        size_t mark = urdos_der_out_mark(&w);

        urdos_der_out_value(&w, TAG_MENU_PARAMETERS, NULL, 0u);
        urdos_der_out_head(&w, TAG_SCP_REGISTRY_DATA, mark);
    }
    if ((want & WANT(ROW_ASSOCIATED_SD)) != 0u && urdos_sd_read(fs, a->sd, &sd)) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 12u), sd.aid, sd.aid_len);
    }
    if ((want & WANT(ROW_LOAD_FILE_AID)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 4u), ELF, sizeof(ELF));
    }
    if ((want & WANT(ROW_PRIVILEGES)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 5u), a->privileges, sizeof(a->privileges));
    }
    if ((want & WANT(ROW_LIFE_CYCLE)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x70u), &a->life_cycle, 1u);
    }
    if ((want & WANT(ROW_AID)) != 0u) {
        urdos_der_out_value(&w, TAG_AID, a->aid, a->aid_len);
    }
    urdos_der_out_head(&w, TAG_REGISTRY_DATA, whole);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(out, data, len);
    return len;
}

/* The instances of P1 '40' after the applets, as applets_into lists those: '63 10' when one does not fit after another. */
static urdos_sw aras_into(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint8_t p1, const request *req, uint8_t start,
                          uint8_t base, urdos_sd_status_cursor *cursor, urdos_response *resp, size_t room, size_t *used_io, bool *any_io)
{
    const urdos_fs *fs = urdos_domain_fs(card, call->platform);
    uint8_t i = (start >= ARA_FIRST) ? (uint8_t)(start - ARA_FIRST) : 0u;

    for (; fs != NULL && i < URDOS_ARA_APPS; i++) {
        urdos_ara a;
        size_t n;

        if (!urdos_ara_read(fs, i, &a) || a.aid_len < req->aid_len || memcmp(a.aid, req->aid, req->aid_len) != 0 || !ara_seen(fs, call, me, &a)) {
            continue;
        }
        n = ara_entry(fs, &a, req->want, &resp->buf[*used_io], room - *used_io);
        if (n == 0u) {
            if (!*any_io) {
                return URDOS_SW_EXEC_MEMORY_UNCHANGED;
            }
            cursor->p1 = (uint8_t)(p1 & (uint8_t)~P1_RFU);
            cursor->next = (uint8_t)(base + ARA_FIRST + i);
            return SW_MORE_DATA;
        }
        *used_io += n;
        *any_io = true;
    }
    return URDOS_SW_OK;
}

/* The applets, then the instances of the resident ARA: the Applications of P1 '40' that are no domain. */
static urdos_sw applications_into(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint8_t p1, const request *req, uint8_t start,
                                  uint8_t base, urdos_sd_status_cursor *cursor, urdos_response *resp, size_t room, size_t *used_io, bool *any_io)
{
    urdos_sw sw = applets_into(card, call, me, p1, req, start, base, cursor, resp, room, used_io, any_io);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    return aras_into(card, call, me, p1, req, start, base, cursor, resp, room, used_io, any_io);
}

/*
 * Whether the receiver sees a load file (clause 11.4.2.3, page 184): with Global Registry every one of its owner's
 * registry, else those associated with it directly or indirectly. The registry names the associated domain by its AID;
 * the profile's domain with that AID is the one ('CC' of Table 11-37), and a load file whose domain is not there is seen
 * with Global Registry alone. The ISD-A's registry is its own and holds no profile's domain.
 */
static bool load_file_seen(const urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, const urdos_load_file_record *e)
{
    urdos_sd sd;
    uint8_t index;

    if (HOLDS(me, GLOBAL_REGISTRY)) {
        return true;
    }
    if (call->platform) {
        return e->sd_aid_len == me->aid_len && memcmp(e->sd_aid, me->aid, me->aid_len) == 0;
    }
    for (index = 0u; index < URDOS_SD_MAX; index++) {
        if (urdos_sd_read(card->fs, index, &sd) && sd.aid_len == e->sd_aid_len && memcmp(sd.aid, e->sd_aid, sd.aid_len) == 0) {
            return index == call->domain || associated_with(card->fs, index, call->domain);
        }
    }
    return false;
}

/*
 * One 'E3' of Table 11-37 (page 186) into `out`: '4F' the load file's AID, '9F70' its life cycle (Table 11-3), 'CE' its
 * version, major then minor (two octets: the major and the minor version of the load file, in this
 * order, Note 1), '84' each Executable Module with P1 '10' (Note 2), 'CC' its domain. Its
 * length, 0 when it does not fit or a module does not read.
 */
/*
 * A284: a load file in the deprecated format of GPCS v2.2.1: Table 11-35 for P1 '20' (its privileges '00'), Table
 * 11-37 (page 158) for P1 '10', "Executable Load File and Executable Module Information Data": after them the number
 * of its modules and each module's AID with its length. Its length, 0 when it does not fit or a module does not read.
 */
static size_t flat_load_file(const urdos_area *area, const urdos_load_file_record *e, bool modules, uint8_t *out, size_t cap)
{
    size_t len = flat_entry(e->aid, e->aid_len, e->life_cycle, 0x00u, out, cap);
    uint8_t n;

    if (len == 0u || !modules) {
        return len;
    }
    if (len >= cap) {
        return 0u;
    }
    out[len++] = e->modules;
    for (n = 0u; n < e->modules; n++) {
        uint8_t aid[URDOS_APPLET_AID_MAX];
        uint8_t aid_len = 0u;

        if (!urdos_applet_rt_load_file_module(area, e, n, aid, &aid_len) || len + 1u + aid_len > cap) {
            return 0u;
        }
        out[len] = aid_len;
        memcpy(&out[len + 1u], aid, aid_len);
        len += 1u + (size_t)aid_len;
    }
    return len;
}

static size_t load_file_entry(const urdos_area *area, const urdos_load_file_record *e, unsigned want, uint8_t *out, size_t cap)
{
    urdos_der_out w;
    const uint8_t *data;
    uint8_t version[2];
    size_t len = 0u;
    size_t whole;

    if ((want & WANT_DEPRECATED) != 0u) {
        return flat_load_file(area, e, (want & WANT(ROW_MODULE_AIDS)) != 0u, out, cap);
    }
    urdos_der_out_begin(&w, out, cap);
    whole = urdos_der_out_mark(&w);
    /* Written last to first. */
    if ((want & WANT(ROW_ASSOCIATED_SD)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 12u), e->sd_aid, e->sd_aid_len);
    }
    if ((want & WANT(ROW_MODULE_AIDS)) != 0u) {
        uint8_t n;

        for (n = e->modules; n > 0u; n--) {
            uint8_t aid[URDOS_APPLET_AID_MAX];
            uint8_t aid_len = 0u;

            if (!urdos_applet_rt_load_file_module(area, e, (uint8_t)(n - 1u), aid, &aid_len)) {
                return 0u;
            }
            urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u), aid, aid_len);
        }
    }
    if ((want & WANT(ROW_LOAD_FILE_VERSION)) != 0u) {
        version[0] = e->major;
        version[1] = e->minor;
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_PRIVATE, 14u), version, sizeof(version));
    }
    if ((want & WANT(ROW_LIFE_CYCLE)) != 0u) {
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x70u), &e->life_cycle, 1u);
    }
    if ((want & WANT(ROW_AID)) != 0u) {
        urdos_der_out_value(&w, TAG_AID, e->aid, e->aid_len);
    }
    urdos_der_out_head(&w, TAG_REGISTRY_DATA, whole);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(out, data, len);
    return len;
}

/*
 * P1 '20' and '10' (clause 11.4.2.1, page 183; CIC v2.1 clause 5.6.2.3, pages 46 and 47): "a sequential search ...
 * for each Executable Load File that fully or partially matches the search criteria", '6A88' for none, its modules with
 * it for '10'. The registry is the owner's: the enabled profile's for its domains, the ISD-A's for the ISD-A. Its package
 * area is the one the card has open, else opened here on a table of URDOS_LOAD_FILE_AREA_ROOM units and closed again
 * before the answer; an owner without one has no load file, and a registry that does not read is '6F00'.
 */
/*
 * The load files of the owner's registry from `start` into resp->buf at *used, the cursor at
 * base + place when one does not fit after another; *any says whether an entry was written in this
 * response before. A53: the part of a GET STATUS of several subsets too (urdos_sd_get_status).
 */
static urdos_sw load_files_into(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint8_t p1, const request *req, uint8_t start,
                                uint8_t base, urdos_sd_status_cursor *cursor, urdos_response *resp, size_t room, size_t *used_io, bool *any_io);

static urdos_sw load_files(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint8_t p1, const request *req, uint8_t start,
                           urdos_sd_status_cursor *cursor, urdos_response *resp, size_t room)
{
    size_t used = 0u;
    bool any = false;
    urdos_sw sw = load_files_into(card, call, me, p1, req, start, 0u, cursor, resp, room, &used, &any);

    if (sw == URDOS_SW_OK && !any) {
        sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    resp->len = (sw == URDOS_SW_OK || sw == SW_MORE_DATA) ? (uint16_t)used : 0u;
    return sw;
}

static urdos_sw load_files_into(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, uint8_t p1, const request *req, uint8_t start,
                                uint8_t base, urdos_sd_status_cursor *cursor, urdos_response *resp, size_t room, size_t *used_io, bool *any_io)
{
    urdos_area look;
    uint16_t table[URDOS_LOAD_FILE_AREA_ROOM];
    urdos_area *area;
    urdos_load_file_record e;
    uint16_t owner = URDOS_AREA_ISDA;
    uint16_t area_room = 0u;
    uint32_t extent = 0u;
    bool enabled = false;
    bool opened = false;
    bool any = *any_io;
    size_t used = *used_io;
    uint8_t place;
    urdos_sw sw = URDOS_SW_OK;

    /*
     * No registry: no load file to list (an OK with none written, as the caller counts them). A
     * build without an applet runtime (meson option applet_runtime false) keeps no registry either.
     */
    if (card->platform == NULL || !urdos_applet_rt_built()) {
        return URDOS_SW_OK;
    }
    if (!call->platform && (!urdos_platform_current(card->platform, &owner, &enabled) || !enabled)) {
        return URDOS_SW_OK;
    }
    if (!urdos_platform_area_info(card->platform, owner, URDOS_AREA_PACKAGE, &area_room, &extent)) {
        return URDOS_SW_OK;
    }
    area = urdos_applet_rt_load_file_area(card->platform, owner, &look, table, URDOS_LOAD_FILE_AREA_ROOM, &opened);
    if (area == NULL || !urdos_applet_rt_load_files_sound(area)) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    for (place = start; sw == URDOS_SW_OK && place < URDOS_LOAD_FILES_MAX; place++) {
        size_t n;

        if (!urdos_applet_rt_load_file_at(area, place, &e) || e.aid_len < req->aid_len || memcmp(e.aid, req->aid, req->aid_len) != 0 ||
            !load_file_seen(card, call, me, &e)) {
            continue;
        }
        n = load_file_entry(area, &e, req->want, &resp->buf[used], room - used);
        if (n == 0u) {
            /* Clause 5.6.2.4 as for the domains: what fits, then '63 10'; an entry that fits no response at all, none. */
            if (!any) {
                sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
                break;
            }
            cursor->p1 = (uint8_t)(p1 & (uint8_t)~P1_RFU);
            cursor->next = (uint8_t)(base + place);
            sw = SW_MORE_DATA;
            break;
        }
        used += n;
        any = true;
    }
    if (opened) {
        urdos_platform_area_close(&look);
    }
    *used_io = used;
    *any_io = any;
    return sw;
}

void urdos_sd_status_forget(urdos_card *card, uint8_t domain, bool platform)
{
    if (platform) {
        card->sd_status_isd_a.p1 = 0u;
        card->sd_status_isd_a.next = 0u;
    } else if (domain < URDOS_SD_STATUS_DOMAINS) {
        card->sd_status[domain].p1 = 0u;
        card->sd_status[domain].next = 0u;
    }
}

void urdos_sd_status_forget_all(urdos_card *card)
{
    memset(card->sd_status, 0, sizeof(card->sd_status));
    memset(&card->sd_status_isd_a, 0, sizeof(card->sd_status_isd_a));
}

bool urdos_sd_status_is_get_status(uint8_t p1)
{
    /* TS 102 221 v18.4 Table 11.8: STATUS has P1 '00', '01' and '02'; none of them names a subset of GPCS Table 11-33. */
    return p1 > 0x02u;
}

/* The response room: the transport's, never more than the buffer or the 256 octets of GPCS v2.4 clause 11.1.5. */
static size_t room_of(const urdos_sd_call *call)
{
    return (call->response_room < URDOS_RESPONSE_MAX) ? call->response_room : URDOS_RESPONSE_MAX;
}

/*
 * A53, TS 103 481 v16.6 option O_P1_ADD_COM: a GET STATUS of several subsets. GPCS v2.4 clause 11.4.2.1 (page 183):
 * "Bit b4 ... and bit b3 ... cannot be combined with any other request type. Implementations may support
 * combinations of bits (other than b3 and b4) in P1. However, handling of GET STATUS commands where more than a
 * single bit of P1 is set to 1 is implementation dependent." This implementation: the subsets in the order of Table
 * 11-33 (the ISD, then the applications and domains, then the load files), each entry as its own subset gives it;
 * b6 with b5 is one subset (the load files and their modules, '10' including '20'); a tag of the tag list
 * applicable to one of them at least (a tag no subset has '6A80'), each entry with the tags of its own column; the
 * ISD's rule ("Only the ISD or an SD with the Global Registry privilege may accept this value") for b8 as for '80'
 * alone; '63 10' and the next occurrence across them, the cursor the subset's phase times 32 plus its place.
 */
#define P1_SINGLE_ONLY 0x0Cu
#define PHASE_ISD 0u
#define PHASE_APPLICATIONS 1u
#define PHASE_LOAD_FILES 2u
#define PHASE_SPAN 32u
/* A subset's places in one span: the domains, the applets, the instances of the resident ARA. */
_Static_assert(ARA_FIRST + URDOS_ARA_APPS <= PHASE_SPAN, "every place of P1 '40' within its phase");

static unsigned column_wants(unsigned column)
{
    unsigned want = 0u;
    int row;

    for (row = 0; row < (int)ROW_COUNT; row++) {
        if ((tag_columns(row) & column) != 0u) {
            want |= WANT((unsigned)row);
        }
    }
    return want;
}

static urdos_sw several(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, const urdos_command *cmd, uint8_t p1, bool deprecated,
                        const urdos_sd_status_cursor *previous, urdos_sd_status_cursor *cursor, urdos_response *resp, size_t room)
{
    request req;
    request files;
    urdos_sd mno;
    urdos_sd sd;
    uint8_t files_bits = (uint8_t)(p1 & (P1_LOAD_FILES | P1_LOAD_FILES_MODULES));
    unsigned phase = PHASE_ISD;
    unsigned at = 0u;
    size_t used = 0u;
    bool any = false;
    bool listed = false;
    bool tag_list = false;
    urdos_sw sw;

    if ((p1 & P1_ISD) != 0u && (call->platform || call->domain != MNO_SD) && !HOLDS(me, GLOBAL_REGISTRY)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if ((cmd->p2 & P2_NEXT_BIT) != 0u) {
        if (previous->p1 != (uint8_t)(p1 | (deprecated ? CURSOR_DEPRECATED : 0u))) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        phase = previous->next / PHASE_SPAN;
        at = previous->next % PHASE_SPAN;
    }
    memset(&req, 0, sizeof(req));
    req.deprecated = deprecated;
    req.column = (((p1 & P1_ISD) != 0u) ? COL_ISD : 0u) | (((p1 & P1_APPLICATIONS) != 0u) ? COL_APPLICATIONS : 0u) |
                 ((files_bits & P1_LOAD_FILES_MODULES) != 0u ? COL_LOAD_FILES_MODULES : (files_bits != 0u) ? COL_LOAD_FILES : 0u);
    sw = parse(cmd, &req);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* parse() gives the default of a domain's column when there is no tag list; one there narrows what each entry holds. */
    {
        urdos_der_item item;
        size_t walk = 0u;

        while (urdos_der_in_next(cmd->data, cmd->data_len, &walk, &item) == URDOS_DER_IN_ITEM) {
            tag_list = tag_list || item.tag == TAG_TAG_LIST;
        }
    }
    files = req;
    files.column = (files_bits & P1_LOAD_FILES_MODULES) != 0u ? COL_LOAD_FILES_MODULES : COL_LOAD_FILES;
    files.want = tag_list ? (req.want & column_wants(files.column))
                          : ((files.column == COL_LOAD_FILES_MODULES) ? WANT_LOAD_FILES_MODULES : WANT_LOAD_FILES);
    req.want = tag_list ? (req.want & column_wants(COL_ISD | COL_APPLICATIONS)) : WANT_DEFAULT;
    /* A284: each entry in the deprecated format of its own subset (a tag list is refused with it, parse()). */
    if (deprecated) {
        files.want |= WANT_DEPRECATED;
        req.want |= WANT_DEPRECATED;
    }
    if (phase <= PHASE_ISD && (p1 & P1_ISD) != 0u) {
        size_t n;

        if (!urdos_sd_read(card->fs, MNO_SD, &mno)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        n = entry(card, &mno, CARD_SECURED, &mno, req.want, &resp->buf[used], room - used);
        if (n == 0u) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        used += n;
        any = true;
        listed = true;
        at = 0u;
    }
    if (phase <= PHASE_APPLICATIONS && (p1 & P1_APPLICATIONS) != 0u) {
        unsigned index = (phase == PHASE_APPLICATIONS) ? at : 0u;

        for (; index < URDOS_SD_MAX; index++) {
            urdos_sd associated;
            size_t n;

            if (call->platform) {
                /* The ISD-A's registry: itself and the domains SEMS scripts made under it. */
                if (!platform_listed(card, call, me, (uint8_t)index, &sd, &associated) || sd.aid_len < req.aid_len ||
                    memcmp(sd.aid, req.aid, req.aid_len) != 0) {
                    continue;
                }
            } else if (!in_scope(card->fs, call->domain, me, (uint8_t)index) || !urdos_sd_read(card->fs, (uint8_t)index, &sd) ||
                       sd.aid_len < req.aid_len || memcmp(sd.aid, req.aid, req.aid_len) != 0 ||
                       !urdos_sd_read(card->fs, sd.associated, &associated)) {
                continue;
            }
            n = entry(card, &sd, sd.life_cycle, &associated, req.want, &resp->buf[used], room - used);
            if (n == 0u) {
                if (!any) {
                    return URDOS_SW_EXEC_MEMORY_UNCHANGED;
                }
                cursor->p1 = p1;
                cursor->next = (uint8_t)(PHASE_APPLICATIONS * PHASE_SPAN + index);
                resp->len = (uint16_t)used;
                return SW_MORE_DATA;
            }
            used += n;
            any = true;
            listed = true;
        }
        /* The applets after the domains, as P1 '40' alone has them: the ARA's instances after them. */
        {
            bool before = any;

            sw = applications_into(card, call, me, p1, &req, (uint8_t)((phase == PHASE_APPLICATIONS) ? at : 0u),
                                   (uint8_t)(PHASE_APPLICATIONS * PHASE_SPAN), cursor, resp, room, &used, &any);
            if (sw == SW_MORE_DATA) {
                cursor->p1 = p1;
                resp->len = (uint16_t)used;
                return sw;
            }
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            listed = listed || (any && !before);
        }
        at = 0u;
    }
    if (files_bits != 0u) {
        sw = load_files_into(card, call, me, files_bits, &files, (uint8_t)((phase == PHASE_LOAD_FILES) ? at : 0u),
                             (uint8_t)(PHASE_LOAD_FILES * PHASE_SPAN), cursor, resp, room, &used, &any);
        if (sw == SW_MORE_DATA) {
            /* The cursor names this request's P1, not the load files' part of it. */
            cursor->p1 = p1;
            resp->len = (uint16_t)used;
            return sw;
        }
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        listed = listed || any;
    }
    if (!listed && !any) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    resp->len = (uint16_t)used;
    return URDOS_SW_OK;
}

/*
 * P1 '08', the Executable Load Files marked as Logically Deleted with References. CIC v2.1 clause 5.6.2.1 (page 46): "If
 * the implementation supports Cumulative Delete, it shall support the value '08' for P1"; this card supports Cumulative
 * Delete (core/src/sd_delete.c, P2 '40'). GPCS v2.4 clause 11.4.2.3 (page 184): "Only a Security Domain having the Global
 * Registry Privilege or the Global Delete Privilege can retrieve the list", refused to any other as P1 '80' is ('6A86',
 * clause 11.4.2.1); the search criteria read as for P1 '20' ('6A80' when they do not read). The card never marks a load
 * file so: where clause 9.5.4 would, its Cumulative Delete refuses the hierarchy instead (register UD-41). The list is
 * always empty: "If no entries match the search criteria, a response of '6A88'" (CIC v2.1 clause 5.6.2.3). No listing of
 * '08' answers '63 10', so its next occurrence is '6A86' (clause 5.6.2.2).
 */
static urdos_sw deleted_with_references(const urdos_sd *me, const urdos_command *cmd, bool deprecated, urdos_response *resp)
{
    request req;
    urdos_sw sw;

    resp->len = 0u;
    if (!HOLDS(me, GLOBAL_REGISTRY) && !HOLDS(me, GLOBAL_DELETE)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if ((cmd->p2 & P2_NEXT_BIT) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    memset(&req, 0, sizeof(req));
    req.column = COL_LOAD_FILES;
    req.deprecated = deprecated;
    sw = parse(cmd, &req);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
}

static urdos_sw get_status(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp, bool deprecated)
{
    urdos_sd me;
    urdos_sd mno;
    urdos_sd sd;
    request req;
    urdos_sd_status_cursor *cursor;
    urdos_sd_status_cursor previous;
    uint8_t p1 = (uint8_t)(cmd->p1 & (uint8_t)~P1_RFU);
    uint8_t index;
    uint8_t start = 0u;
    size_t room = room_of(call);
    size_t used = 0u;
    bool any = false;
    urdos_sw sw;

    resp->len = 0u;
    sw = receiver(card, call, &me);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* Clause 5.6.2.2: '03' only right after '63 10', so whatever this command answers, the listing before it is over. */
    cursor = call->platform ? &card->sd_status_isd_a : &card->sd_status[call->domain];
    previous = *cursor;
    urdos_sd_status_forget(card, call->domain, call->platform);
    /* A284: P2 b8 to b3 are RFU, "If neither of the preceding conditions is met ... '6A86'" (clause 5.6.2.2). */
    if ((cmd->p2 & P2_RFU) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * CIC v2.1 clause 5.6.2.1: a type unknown to the implementation, '6A86'. OPEN registry data needs
     * an amendment that defines some; this card has none (GPCS v2.4 clause 11.4.2.1, Table 11-39: "if
     * P1='04' but the implementation does not support OPEN registry data"). More than one bit is
     * "implementation dependent": several subsets are taken (several(), above), b4 and b3 alone.
     */
    if (p1 == P1_DELETED_WITH_REFERENCES) {
        return deleted_with_references(&me, cmd, deprecated, resp);
    }
    if ((p1 & (uint8_t)(p1 - 1u)) != 0u && (p1 & P1_SINGLE_ONLY) == 0u) {
        return several(card, call, &me, cmd, p1, deprecated, &previous, cursor, resp, room);
    }
    if (p1 == P1_ISD) {
        req.column = COL_ISD;
    } else if (p1 == P1_APPLICATIONS) {
        req.column = COL_APPLICATIONS;
    } else if (p1 == P1_LOAD_FILES) {
        req.column = COL_LOAD_FILES;
    } else if (p1 == P1_LOAD_FILES_MODULES) {
        req.column = COL_LOAD_FILES_MODULES;
    } else {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* "Only the ISD or an SD with the Global Registry privilege may accept this value" (clause 11.4.2.1). */
    if (p1 == P1_ISD && (call->platform || call->domain != MNO_SD) && !HOLDS(&me, GLOBAL_REGISTRY)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * CIC v2.1 clause 5.6.2.2: '02', or '03' when the GET STATUS before it answered '63 10'; (A284)
     * '00' and '01' alike in the deprecated format (urdos_sd_get_status). "When retrieving the status
     * of the Issuer Security Domain only, the get next occurrence indicator shall be rejected" (GPCS
     * v2.2.1 clause 11.4.2.2): no listing of P1 '80' answers '63 10', so none goes on.
     */
    if ((cmd->p2 & P2_NEXT_BIT) != 0u) {
        if (previous.p1 != (uint8_t)(p1 | (deprecated ? CURSOR_DEPRECATED : 0u))) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        start = previous.next;
    }
    req.deprecated = deprecated;
    sw = parse(cmd, &req);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (p1 == P1_LOAD_FILES || p1 == P1_LOAD_FILES_MODULES) {
        return load_files(card, call, &me, p1, &req, start, cursor, resp, room);
    }
    /*
     * The ISD-A's registry is itself: it sees no profile's domains, and no
     * profile's sees it (after SGP.22 v2.7 clause 2.4.4). It is associated with
     * itself ('CC'), as a domain at the top of its own hierarchy is (clause 7.2).
     */
    if (call->platform) {
        /* And the domains SEMS scripts made under it, by index, as a profile's are. */
        for (index = start; index < URDOS_SD_MAX; index++) {
            urdos_sd associated;
            size_t n;

            if ((index != call->domain && p1 != P1_APPLICATIONS) || !platform_listed(card, call, &me, index, &sd, &associated) ||
                sd.aid_len < req.aid_len || memcmp(sd.aid, req.aid, req.aid_len) != 0) {
                continue;
            }
            n = entry(card, &sd, sd.life_cycle, &associated, req.want, &resp->buf[used], room - used);
            if (n == 0u) {
                /* Clause 5.6.2.4: what fits, then '63 10'. */
                if (!any) {
                    return URDOS_SW_EXEC_MEMORY_UNCHANGED;
                }
                cursor->p1 = p1;
                cursor->next = index;
                resp->len = (uint16_t)used;
                return SW_MORE_DATA;
            }
            used += n;
            any = true;
        }
        /* And the ISD-A's applets (F1's instances of its heap), associated with it: its ARA-Cs. */
        if (p1 == P1_APPLICATIONS) {
            sw = applications_into(card, call, &me, p1, &req, start, 0u, cursor, resp, room, &used, &any);
            if (sw != URDOS_SW_OK && sw != SW_MORE_DATA) {
                return sw;
            }
            if (sw == SW_MORE_DATA) {
                resp->len = (uint16_t)used;
                return sw;
            }
        }
        if (!any) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        resp->len = (uint16_t)used;
        return URDOS_SW_OK;
    }
    if (!urdos_sd_read(card->fs, MNO_SD, &mno)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (p1 == P1_ISD) {
        /* "any search criteria present in the data field shall be ignored"; the life cycle state is the card's (Table 11-6). */
        used = entry(card, &mno, CARD_SECURED, &mno, req.want, resp->buf, room);
        if (used == 0u) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        resp->len = (uint16_t)used;
        return URDOS_SW_OK;
    }
    for (index = start; index < URDOS_SD_MAX; index++) {
        size_t n;

        /* CIC v2.1 clause 5.6.2.3: every entry that "fully or partially matches"; '4F 00' matches all. */
        urdos_sd associated;

        if (!in_scope(card->fs, call->domain, &me, index) || !urdos_sd_read(card->fs, index, &sd) || sd.aid_len < req.aid_len ||
            memcmp(sd.aid, req.aid, req.aid_len) != 0 || !urdos_sd_read(card->fs, sd.associated, &associated)) {
            continue;
        }
        /* 'CC': the domain it is associated with (Table 11-36). */
        n = entry(card, &sd, sd.life_cycle, &associated, req.want, &resp->buf[used], room - used);
        if (n == 0u) {
            /* Clause 5.6.2.4: what fits, then '63 10'; an entry that fits no response at all is answered with none. */
            if (!any) {
                return URDOS_SW_EXEC_MEMORY_UNCHANGED;
            }
            cursor->p1 = p1;
            cursor->next = index;
            resp->len = (uint16_t)used;
            return SW_MORE_DATA;
        }
        used += n;
        any = true;
    }
    /*
     * The applets after the domains ("Applications, including Security Domains",
     * Table 11-33): the instances of the resident ARA after the applets.
     */
    sw = applications_into(card, call, &me, p1, &req, start, 0u, cursor, resp, room, &used, &any);
    if (sw == SW_MORE_DATA) {
        resp->len = (uint16_t)used;
        return sw;
    }
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!any) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    resp->len = (uint16_t)used;
    return URDOS_SW_OK;
}

/*
 * A284: P2 b2 the format, TLV or the deprecated one of GPCS v2.2.1 clause 11.4.3.1; a listing in the deprecated
 * format that answers '63 10' marks its cursor so, and only a next occurrence in the same format goes on with it.
 */
urdos_sw urdos_sd_get_status(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    bool deprecated = (cmd->p2 & P2_TLV) == 0u;
    urdos_sw sw;

    sw = get_status(card, call, cmd, resp, deprecated);
    if (sw == SW_MORE_DATA && deprecated) {
        urdos_sd_status_cursor *cursor = call->platform ? &card->sd_status_isd_a : &card->sd_status[call->domain];

        cursor->p1 = (uint8_t)(cursor->p1 | CURSOR_DEPRECATED);
    }
    return sw;
}

/* Keys '01' to '03' of one key version: a complete Secure Channel Key Set (CIC v2.1 clause 5.7.2.1). */
static bool has_complete_key_set(const urdos_fs *fs, uint8_t domain)
{
    urdos_sd_keyset set;
    unsigned v;
    bool complete = false;

    for (v = URDOS_SD_SCP80_FIRST; v <= URDOS_SD_SCP03_LAST && !complete; v++) {
        if (urdos_sd_keyset_version((uint8_t)v) && urdos_sd_keyset_read(fs, domain, (uint8_t)v, &set)) {
            complete = set.keys[0].type != 0u && set.keys[1].type != 0u && set.keys[2].type != 0u;
        }
    }
    urdos_wipe(&set, sizeof(set));
    return complete;
}

/*
 * Authorized Management before PERSONALIZED: CIC v2.1 clause 3.3.2 (page 30), "the Security Domain must have been
 * extradited to another Security Domain Hierarchy or to itself (becoming the root of a new Security Domain Hierarchy)",
 * and clause 3.3.3, "If a personalized SD has the Authorized Management privilege (AM), then none of its ancestor SDs
 * ... has the AM privilege". A domain left in the MNO-SD's hierarchy by default (no extraditeSecurityDomainAID, TCA
 * v3.4.1 clause 8.7.3) is associated with the MNO-SD, index 0: not extradited; one associated with itself is a root;
 * one associated with another supplementary domain was extradited there. Its ancestors are the domains up its
 * associations to the root.
 */
static bool authorized_management_holds(const urdos_fs *fs, uint8_t index, const urdos_sd *sd)
{
    urdos_sd above;
    uint8_t at = sd->associated;

    if (sd->associated == MNO_SD) {
        return false;
    }
    for (uint8_t step = 0u; step < URDOS_SD_MAX && at != index; step++) {
        if (!urdos_sd_read(fs, at, &above) || HOLDS(&above, AUTHORIZED_MANAGEMENT)) {
            return false;
        }
        if (above.associated == at) {
            return true;
        }
        at = above.associated;
    }
    return at == index;
}

/*
 * CIC v2.1 clause 3.3.2: before PERSONALIZED, "one complete Secure Channel Key Set", "all of the cryptographic keys
 * required by its privileges", and the extradition of Authorized Management (above). The keys of DAP Verification,
 * Mandated DAP Verification, Token Verification and Receipt Generation are key versions '73', '70' and '71' (CIC v2.1
 * Table 4-2, page 38).
 */
#define KEY_VERSION_TOKEN 0x70u
#define KEY_VERSION_RECEIPT 0x71u
#define KEY_VERSION_DAP 0x73u
#define KEY_ID_OTHER 0x01u
static bool key_held(const urdos_fs *fs, uint8_t index, uint8_t version)
{
    urdos_sd_record record;
    bool held = urdos_sd_record_read(fs, index, version, KEY_ID_OTHER, &record);

    urdos_wipe(&record, sizeof(record));
    return held;
}

static bool may_personalize(const urdos_fs *fs, uint8_t index, const urdos_sd *sd)
{
    /* Those keys are key records now (urdos/sd.h), with Key Identifier '01' as Table 4-2 has them. */
    if (((HOLDS(sd, DAP_VERIFICATION) || HOLDS(sd, MANDATED_DAP_VERIFICATION)) && !key_held(fs, index, KEY_VERSION_DAP)) ||
        (HOLDS(sd, TOKEN_VERIFICATION) && !key_held(fs, index, KEY_VERSION_TOKEN)) ||
        (HOLDS(sd, RECEIPT_GENERATION) && !key_held(fs, index, KEY_VERSION_RECEIPT))) {
        return false;
    }
    if (HOLDS(sd, AUTHORIZED_MANAGEMENT) && !authorized_management_holds(fs, index, sd)) {
        return false;
    }
    return has_complete_key_set(fs, index);
}

/* Whether a state is LOCKED of Table 11-5 (b8, b7 to b5 clear, b2 and b1 set; b4 and b3 the state before it). */
static bool locked(uint8_t life_cycle)
{
    return (life_cycle & LCS_LOCKED_MASK) == LCS_LOCKED_VALUE;
}

static urdos_sw write_state(urdos_card *card, urdos_fs *fs, uint8_t index, uint8_t life_cycle)
{
    if (!urdos_sd_life_cycle_write(fs, index, life_cycle)) {
        /* The transaction the caller began cannot keep half of a change (urdos/tx.h). */
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

/*
 * A domain setting its own state (clause 11.10.2.2): "the only possible transitions are to the PERSONALIZED
 * or LOCKED state", P2 coded by Table 11-5. Locking itself is allowed (clause 5.3.2.4, CIC v2.1 clause
 * 3.3.3); unlocking itself is not, and a LOCKED domain receives nothing anyway. INSTALLED to SELECTABLE is
 * irreversible. The same for DGI '9F70' of a supplementary domain (CIC v2.1 clause 5.14.3, Figure 5-3).
 */
urdos_sw urdos_sd_own_state_check(const urdos_fs *fs, uint8_t index, const urdos_sd *sd, uint8_t p2, uint8_t *out)
{
    if (locked(p2)) {
        *out = (uint8_t)(sd->life_cycle | LCS_LOCKED_BIT);
        return URDOS_SW_OK;
    }
    if (p2 != LCS_INSTALLED && p2 != LCS_SELECTABLE && p2 != LCS_PERSONALIZED) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* "A request to transition ... to its current Life Cycle State shall be rejected"; CIC v2.1 gives '69 85'. */
    if (p2 != LCS_PERSONALIZED || sd->life_cycle != LCS_SELECTABLE || !may_personalize(fs, index, sd)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    *out = LCS_PERSONALIZED;
    return URDOS_SW_OK;
}

static urdos_sw set_own(urdos_card *card, urdos_fs *fs, uint8_t index, const urdos_sd *sd, uint8_t p2)
{
    uint8_t state = 0u;
    urdos_sw sw = urdos_sd_own_state_check(fs, index, sd, p2, &state);

    return (sw == URDOS_SW_OK) ? write_state(card, fs, index, state) : sw;
}

/*
 * Another domain's state (clause 11.10.2.2): "only ... to the LOCKED state and subsequently back to the previous
 * state", b8 of P2 alone. Locking a LOCKED one or unlocking one that is not, '69 85' (CIC v2.1 clause 5.13.2.3).
 */
static urdos_sw set_other(urdos_card *card, urdos_fs *fs, uint8_t index, const urdos_sd *sd, uint8_t p2)
{
    bool lock = (p2 & LCS_LOCKED_BIT) != 0u;

    if (lock == locked(sd->life_cycle)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return write_state(card, fs, index, lock ? (uint8_t)(sd->life_cycle | LCS_LOCKED_BIT) : (uint8_t)(sd->life_cycle & (uint8_t)~LCS_LOCKED_BIT));
}

/*
 * P1 '80', the card's own life cycle (Table 11-6, clause 5.1). P2 outside the table '6A86'; anything else '69 85'
 * (CIC v2.1 clause 5.13.2.3): the card is SECURED and keeps no other state, OP_READY and INITIALIZED lie behind
 * it ("irreversible", clauses 5.1.1.2 and 5.1.1.3), and CARD_LOCKED and TERMINATED need the Card Lock and Card
 * Terminate privileges, which on an eUICC "SHALL NOT be assigned to any security domain" (SGP.02 v4.2 Annex C)
 * and which this card, keeping no card life cycle, grants no domain on a UICC either (choice T7). The same for
 * DGI '9F70' of the ISD (CIC v2.1 clause 5.14.3, Figure 5-1); the card life cycle beyond SECURED is row GPC1-02.
 */
urdos_sw urdos_sd_card_state_check(const urdos_card *card, const urdos_sd *sd, uint8_t p2)
{
    (void)card;
    (void)sd;
    if (p2 != CARD_OP_READY && p2 != CARD_INITIALIZED && p2 != CARD_SECURED && p2 != CARD_LOCKED && p2 != CARD_TERMINATED) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    return URDOS_SW_CONDITIONS_NOT_SATISFIED;
}

static urdos_sw set_card(uint8_t p2)
{
    return urdos_sd_card_state_check(NULL, NULL, p2);
}

/*
 * SET STATUS of an applet. Clause 11.10.2.2 (page 218): "For a Security Domain setting the Life Cycle
 * State of another Application ... the only possible transitions are to the LOCKED state and
 * subsequently back to the previous state", b8 alone; "A request to transition ... an Application to
 * its current Life Cycle State shall be rejected" ('69 85', CIC v2.1 5.13.2.3). Table 11-4's LOCKED
 * keeps the state before it in b7 to b1. Written through urdos_applet_rt_applet_write in the command's
 * transaction (a refusal of the storage dooms it); a LOCKED instance is not selectable (the runtime's).
 */
static urdos_sw applet_lock(urdos_card *card, urdos_applet_record *e, bool lock)
{
    if (lock == ((e->life_cycle & URDOS_APPLET_LOCKED) != 0u)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    e->life_cycle = lock ? (uint8_t)(e->life_cycle | URDOS_APPLET_LOCKED) : (uint8_t)(e->life_cycle & (uint8_t)~URDOS_APPLET_LOCKED);
    return urdos_applet_rt_applet_write(card, e) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/*
 * The applet a SET STATUS names (clause 11.10.2.3: "The on-card entity receiving the command shall be directly or
 * indirectly associated with this Target Application ... or shall have the relevant privilege", Global Lock): '6A88'
 * when no instance has the AID "fully", '69 85' when the receiver may not.
 */
static urdos_sw set_applet(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, const urdos_command *cmd)
{
    uint16_t owner = 0u;
    uint8_t i;

    if (!urdos_sd_load_owner(card, call->platform, &owner)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        urdos_applet_record e;
        urdos_sd sd;
        uint8_t index = 0u;

        if (!urdos_applet_rt_applet_at(card, owner, i, &e) || e.aid_len != cmd->data_len || memcmp(e.aid, cmd->data, cmd->data_len) != 0) {
            continue;
        }
        if (cmd->p1 != SET_APPLICATION) {
            return URDOS_SW_INCORRECT_P1P2; /* P1 '60' names a Security Domain (clause 11.10.2.3) */
        }
        if (!HOLDS(me, GLOBAL_LOCK) &&
            !(call->platform ? (e.sd_aid_len == me->aid_len && memcmp(e.sd_aid, me->aid, me->aid_len) == 0)
                             : (domain_of_aid(card->fs, e.sd_aid, e.sd_aid_len, &index, &sd) &&
                                (index == call->domain || associated_with(card->fs, index, call->domain))))) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        return applet_lock(card, &e, (cmd->p2 & LCS_LOCKED_BIT) != 0u);
    }
    return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
}

/*
 * An instance of the resident ARA locked or unlocked (CIC v2.1 clause 5.13.2.3, page 75: b8 set, the state
 * LOCKED; b8 clear, "its Life Cycle State prior to becoming LOCKED"; the state it is in already, '69 85').
 * GPD_SPE_013 v1.1.0.10 clause 2.2.1 (page 20): "If an ARA-C is locked as defined by GlobalPlatform Card
 * Specification ... then the ARA-M shall ignore all rules stored to that ARA-C": the OS ARA-M leaves a
 * LOCKED instance out of its set (core/src/ara_store.c, consolidated) and its refresh tag moves with the
 * set's digest. Written in the command's transaction, which a refusal of the storage dooms.
 */
static urdos_sw ara_lock(urdos_card *card, bool platform, uint8_t place, const urdos_ara *a, bool lock)
{
    urdos_ara_env env = urdos_ara_card_env(card);
    uint8_t state;
    urdos_sw sw;

    if (lock == ((a->life_cycle & URDOS_ARA_LOCKED_BIT) != 0u)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    state = lock ? (uint8_t)(a->life_cycle | URDOS_ARA_LOCKED_BIT) : (uint8_t)(a->life_cycle & (uint8_t)~URDOS_ARA_LOCKED_BIT);
    sw = urdos_ara_set_life_cycle(&env, platform ? (uint8_t)(URDOS_ARA_ON_PLATFORM | place) : place, state);
    if (sw == URDOS_SW_EXEC_MEMORY_PROBLEM) {
        urdos_tx_doom(urdos_card_tx(card));
    }
    return sw;
}

/*
 * The instance of the resident ARA a SET STATUS of P1 '40' names on the receiver's own file system (the profile's for its
 * domains, the platform's for the ISD-A: neither reaches the other's): false when none has the AID whole, else *sw. CIC
 * v2.1 clause 5.13.2.3 (page 75): '69 85' for a receiver "without the Global Lock privilege AND ... neither directly nor
 * indirectly associated with the Application", by the instance's domain.
 */
static bool set_ara(urdos_card *card, const urdos_sd_call *call, const urdos_sd *me, const urdos_command *cmd, urdos_sw *sw)
{
    const urdos_fs *fs = urdos_domain_fs(card, call->platform);
    urdos_ara a;
    uint8_t place = 0u;

    if (fs == NULL || !urdos_ara_find(fs, cmd->data, cmd->data_len, &place) || !urdos_ara_read(fs, place, &a)) {
        return false;
    }
    if (!HOLDS(me, GLOBAL_LOCK) && a.sd != call->domain && !associated_with(fs, a.sd, call->domain)) {
        *sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
        return true;
    }
    *sw = ara_lock(card, call->platform, place, &a, (cmd->p2 & LCS_LOCKED_BIT) != 0u);
    return true;
}

/* P1 '60': the instances of the resident ARA of the sub-hierarchy go with its domains as its applets do. */
static urdos_sw lock_aras_below(urdos_card *card, const urdos_fs *fs, bool platform, uint8_t index, bool lock)
{
    urdos_sw sw = URDOS_SW_OK;
    uint8_t i;

    for (i = 0u; i < URDOS_ARA_APPS && sw == URDOS_SW_OK; i++) {
        urdos_ara a;

        if (urdos_ara_read(fs, i, &a) && (a.sd == index || associated_with(fs, a.sd, index)) &&
            lock != ((a.life_cycle & URDOS_ARA_LOCKED_BIT) != 0u)) {
            sw = ara_lock(card, platform, i, &a, lock);
        }
    }
    return sw;
}

/*
 * P1 '60' (Table 11-86's note): the applets of the sub-hierarchy go with its domains, one already in the state asked
 * staying as it is ("remain already locked, and no error status is returned").
 */
static urdos_sw lock_applets_below(urdos_card *card, const urdos_fs *fs, bool platform, uint8_t index, bool lock)
{
    uint16_t owner = 0u;
    uint8_t i;
    urdos_sw sw = URDOS_SW_OK;

    if (!urdos_sd_load_owner(card, platform, &owner)) {
        return URDOS_SW_OK;
    }
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX && sw == URDOS_SW_OK; i++) {
        urdos_applet_record e;
        urdos_sd sd;
        uint8_t at = 0u;

        if (urdos_applet_rt_applet_at(card, owner, i, &e) && domain_of_aid(fs, e.sd_aid, e.sd_aid_len, &at, &sd) &&
            (at == index || associated_with(fs, at, index)) && lock != ((e.life_cycle & URDOS_APPLET_LOCKED) != 0u)) {
            sw = applet_lock(card, &e, lock);
        }
    }
    return sw;
}

urdos_sw urdos_sd_set_status(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sd me;
    urdos_sd target;
    uint8_t index;
    bool found = false;
    urdos_sw sw;
    /*
     * The ISD-A too (GPCS v2.4 Table 11-1, SET STATUS "Support required" for a domain with Authorized
     * Management): its domains are the platform's (the CASD), its applets its own load files'
     * (urdos_sd_load_owner); nothing of a profile is reached from it, nor the ISD-A's from a profile's domain.
     */
    urdos_fs *fs = urdos_domain_fs(card, call->platform);

    resp->len = 0u;
    sw = receiver(card, call, &me);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (cmd->p1 != SET_ISD && cmd->p1 != SET_APPLICATION && cmd->p1 != SET_DOMAIN_AND_APPLICATIONS) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Clause 11.10.2.3: with P1 '80' "the content of the command data field shall be ignored". */
    if (cmd->p1 == SET_ISD) {
        return set_card(cmd->p2);
    }
    if (cmd->data == NULL || cmd->data_len < AID_MIN || cmd->data_len > URDOS_SD_AID_MAX) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * CIC v2.1 clause 5.13.2.3: an entry that "fully" matches, else '6A88'. The MNO-SD stands as the Issuer Security
     * Domain, whose state is the card's and is set by P1 '80' alone, so it is no target here (choice T6).
     */
    /*
     * The ISD-R's record on the platform's file system is no domain here
     * (urdos/ sd_isdr.h: never a second domain under the ISD-R's AID);
     * SGP.22 v2.7 clause 2.4.3, "The ISD-R cannot be deleted or disabled".
     */
    for (index = 1u; index < URDOS_SD_MAX && !found; index++) {
        found = urdos_sd_read(fs, index, &target) && target.aid_len == cmd->data_len && memcmp(target.aid, cmd->data, cmd->data_len) == 0 &&
                !(call->platform && (urdos_sd_isdr_is(fs, index) || urdos_ecasd_is(fs, index)));
    }
    if (!found) {
        /*
         * An instance of the resident ARA, by P1 '40' alone; with P1 '60' "This search ... only
         * locates Security Domains" (CIC v2.1 clause 5.13.2.3, page 75), so its AID is no domain's.
         */
        if (cmd->p1 == SET_APPLICATION && set_ara(card, call, &me, cmd, &sw)) {
            return sw;
        }
        return set_applet(card, call, &me, cmd);
    }
    index--;
    if (index == call->domain && cmd->p1 == SET_APPLICATION) {
        return set_own(card, fs, index, &target, cmd->p2);
    }
    /*
     * CIC v2.1 clause 5.13.2.3: '69 85' for a receiver "without the Global Lock privilege AND ... neither directly nor
     * indirectly associated" with the target, by the associations of the registry; a domain may lock itself with its
     * hierarchy (CIC v2.1 clause 3.3.3), and "If a Security Domain is trying to unlock itself" '69 85'.
     */
    if (index == call->domain) {
        if ((cmd->p2 & LCS_LOCKED_BIT) == 0u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    } else if (!associated_with(fs, index, call->domain) && !HOLDS(&me, GLOBAL_LOCK)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sw = set_other(card, fs, index, &target, cmd->p2);
    /*
     * P1 '60': "the sub-hierarchy of the Security Domain indicated in the command data field", for
     * LOCKED and back only (GPCS v2.4 clause 11.10.2.1, Table 11-86 and its note, page 205): the domains
     * associated with it directly or indirectly, and their applets. One below it already in that state
     * stays as it is ("remain already locked, and no error status is returned"; the same for unlocking).
     */
    if (sw == URDOS_SW_OK && cmd->p1 == SET_DOMAIN_AND_APPLICATIONS) {
        for (uint8_t below = 1u; below < URDOS_SD_MAX && sw == URDOS_SW_OK; below++) {
            urdos_sd sd;

            if (below != index && associated_with(fs, below, index) && urdos_sd_read(fs, below, &sd)
                && locked(sd.life_cycle) != ((cmd->p2 & LCS_LOCKED_BIT) != 0u)) {
                sw = set_other(card, fs, below, &sd, cmd->p2);
            }
        }
        if (sw == URDOS_SW_OK) {
            sw = lock_applets_below(card, fs, call->platform, index, (cmd->p2 & LCS_LOCKED_BIT) != 0u);
        }
        if (sw == URDOS_SW_OK) {
            sw = lock_aras_below(card, fs, call->platform, index, (cmd->p2 & LCS_LOCKED_BIT) != 0u);
        }
    }
    return sw;
}
