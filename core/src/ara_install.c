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
 * UrdOS: instances of the resident access rule application and the processData that gives them their
 * rules (core/src/ara_install.h). What a PE-Application (core/src/pkg_app.c) and INSTALL [for
 * install] (core/src/sd_install.c) share, so that both refuse the same instance for the same reason.
 */
#include <string.h>

#include "ara_install.h"
#include "urdos/privilege.h"

static const uint8_t ARA_ELF[URDOS_ARA_M_ELF_AID_LEN] = URDOS_ARA_M_ELF_AID;
static const uint8_t ARA_MODULE[URDOS_ARA_M_AID_LEN] = URDOS_ARA_M_AID;

/* SEAC Table 5-1 (page 50): STORE DATA, its P1 bits; Table 5-2: Command-Store-REF-AR-DO; Table 6-6: REF-AR-DO. */
#define INS_STORE_DATA 0xE2u
#define P1_LAST 0x80u
#define P1_STRUCTURE 0x18u
#define P1_BER_TLV 0x10u
#define P1_CASE_4 0x01u
#define P1_OTHER 0x66u
#define TAG_STORE 0xF0u
#define TAG_REF_AR_DO 0xE2u

bool urdos_ara_is_load_file(const uint8_t *aid, size_t aid_len)
{
    return aid != NULL && aid_len == sizeof(ARA_ELF) && memcmp(aid, ARA_ELF, sizeof(ARA_ELF)) == 0;
}

bool urdos_ara_is_module(const uint8_t *aid, size_t aid_len)
{
    return aid != NULL && aid_len == sizeof(ARA_MODULE) && memcmp(aid, ARA_MODULE, sizeof(ARA_MODULE)) == 0;
}

urdos_sw urdos_ara_instance_make(const urdos_ara_env *env, const urdos_ara_instance_spec *spec, uint8_t *index)
{
    urdos_ara_spec s;
    urdos_sw sw;

    /* CIC v2.1 clause 5.8.4.2: "If this value does not identify an Executable Module ... '6A88'": the ARA's has one module. */
    if (!urdos_ara_is_module(spec->module, spec->module_len)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* CIC v2.1 clause 5.8.4.4: the Security Domain privilege for a load file other than the domains' '69 85'. */
    if (urdos_privilege_held(spec->privileges, (uint32_t)URDOS_PRIV_SECURITY_DOMAIN)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* GPCS v2.4 Tables 11-7 to 11-9 for an application; no Card Reset for an ARA. */
    if (urdos_privileges_check(URDOS_PRIV_KIND_APPLICATION, spec->privileges, NULL) != URDOS_PRIV_OK ||
        urdos_privilege_held(spec->privileges, (uint32_t)URDOS_PRIV_CARD_RESET)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (spec->aid_len < URDOS_ARA_AID_MIN || spec->aid_len > URDOS_ARA_AID_MAX) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&s, 0, sizeof(s));
    /* "The module's AID makes the profile's ARA-M; any other AID makes an ARA-C". */
    s.kind = urdos_ara_is_module(spec->aid, spec->aid_len) ? URDOS_ARA_KIND_M : URDOS_ARA_KIND_C;
    s.aid_len = (uint8_t)spec->aid_len;
    memcpy(s.aid, spec->aid, spec->aid_len);
    s.sd = spec->sd;
    s.life_cycle = spec->life_cycle;
    memcpy(s.privileges, spec->privileges, 3u);
    s.pages = (uint8_t)URDOS_ARA_PAGES_DEFAULT;
    s.platform = spec->platform;
    sw = urdos_ara_create(env, &s, index);
    /* An AID an application of the set has, or a second ARA-M instance (page 19): CIC v2.1 clause 5.8.4.3's '69 85'. */
    return (sw == URDOS_SW_FILE_ID_EXISTS) ? URDOS_SW_CONDITIONS_NOT_SATISFIED : sw;
}

urdos_sw urdos_ara_process_data(const urdos_ara_env *env, uint8_t index, const uint8_t *command, size_t len)
{
    const uint8_t *data;
    size_t lc;
    size_t at = 2u;
    size_t n;
    uint8_t p1;

    if (command == NULL || len < 5u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Table 5-1: "Only CLA '80' is applicable" (with the logical channel in b1 and b2 as a processData string may carry). */
    if ((command[0] & 0xFCu) != 0x80u) {
        return URDOS_SW_CLA_NOT_SUPPORTED;
    }
    if (command[1] != INS_STORE_DATA) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    lc = command[4];
    /* A short case 3 command, an Le octet after it tolerated as tools/upp2prov.py tolerates it. */
    if (lc == 0u || (len != lc + 5u && len != lc + 6u)) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* P1: BER-TLV, no response asked (b1), the last block (b8): one whole data object in one command. */
    p1 = command[2];
    if ((p1 & P1_STRUCTURE) != P1_BER_TLV || (p1 & P1_OTHER) != 0u || (p1 & P1_CASE_4) != 0u || (p1 & P1_LAST) == 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    data = &command[5];
    if (data[0] != TAG_STORE || lc < 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    n = data[1];
    if (n == 0x81u && lc > 2u) {
        n = data[2];
        at = 3u;
    } else if (n == 0x82u && lc > 3u) {
        n = ((size_t)data[2] << 8) | data[3];
        at = 4u;
    } else if (n >= 0x80u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 5-15 '6A 84': "Not enough memory space" for a rule the card does not keep. */
    if (n > URDOS_ARA_RULE_MAX) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (lc - at != n || n < 2u || data[at] != TAG_REF_AR_DO) {
        return URDOS_SW_INCORRECT_DATA;
    }
    return urdos_ara_store_rule(env, index, &data[at], n);
}
