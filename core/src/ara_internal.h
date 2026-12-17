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
 * UrdOS: what the files of Secure Element Access Control share among themselves (core/src/ara_do.c, ara_store.c,
 * ara_arf.c, ara.c; urdos/ara.h for the rest).
 */
#ifndef URDOS_ARA_INTERNAL_H
#define URDOS_ARA_INTERNAL_H

#include "urdos/ara.h"

/* A REF-DO's value at its longest: '4F' with 16 octets and 'C1' with 32 (SEAC Tables 6-3 and 6-4). */
#define URDOS_ARA_REF_MAX 54u

/* What a Command-Delete's value names (SEAC Table 5-4); -1 for a value that is none of them. */
#define URDOS_ARA_DELETE_ALL 0
#define URDOS_ARA_DELETE_AID 1
#define URDOS_ARA_DELETE_REF 2
#define URDOS_ARA_DELETE_PARTS 3
/*
 * The value of a Command-Delete: every rule (empty), the rules of an AID-REF-DO, the rule of a REF-DO, or the parts of
 * the rule of a REF-AR-DO whose APDU-AR-DO and NFC-AR-DO are empty (Table 5-5). `ref` (URDOS_ARA_REF_MAX octets) takes
 * the AID-REF-DO whole, or the REF-DO's value in its shortest form.
 */
int urdos_ara_delete_parse(const uint8_t *value, size_t len, uint8_t *ref, size_t *ref_len, bool *apdu, bool *nfc);
/* The value of a Command-Register-Client-AIDs-DO (Table 5-7): its i-th AID, false past the last; *valid false for a malformed one. */
bool urdos_ara_register_aid(const uint8_t *value, size_t len, unsigned i, const uint8_t **aid, size_t *aid_len, bool *valid);
/* One BER-TLV of `in` from *at: its tag (one octet or more), value and length; false when it does not parse. */
bool urdos_ara_tlv(const uint8_t *in, size_t len, size_t *at, uint32_t *tag, const uint8_t **value, size_t *value_len);
/* A REF-DO's value in its shortest form (URDOS_ARA_REF_MAX octets); false for one that is no REF-DO of Table 6-5. */
bool urdos_ara_ref_canonical(const uint8_t *value, size_t len, uint8_t *out, size_t *out_len);

#endif
