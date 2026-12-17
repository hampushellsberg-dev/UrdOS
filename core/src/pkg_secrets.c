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
 * UrdOS: the elements of a profile package that bring secrets (TCA eUICC Profile Package v3.4.1,
 * "the format"): PIN codes (clause 8.5.1), PUK codes (clause 8.5.2) and the parameters of an
 * application's authentication algorithm (clause 8.4.2).
 *
 * PIN codes go to the "PIN context": the first directory the last element with a directory
 * made (clauses 8.1.3 and 8.5.1). The format's status pin-code-missing (clause 8.11) has three
 * moments, and each is here: a directory that names a global PIN nobody gave yet, PIN codes
 * that leave their directory with a local PIN it names and cannot find, and the end of the
 * package with any directory still waiting.
 */
#include "pkg.h"

#include <string.h>

#include "urdos/aka.h"
#include "urdos/sqn.h"
#include "urdos/ssim.h"

_Static_assert(sizeof(((urdos_install_secrets *)0)->rules) == URDOS_AKA_RULES_LEN, "sqnOptions, sqnDelta and sqnAgeLimit as the card keeps them");
_Static_assert(sizeof(((urdos_install_secrets *)0)->numbers) == URDOS_SQN_ARRAY, "the array of sequence numbers as the card keeps it");

/* The members of the structures by their place in the module. */
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) PIN_##NAME = NUMBER,
    URDOS_SAIP_PIN_TABLE(X)
#undef X
    PIN_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) PUK_##NAME = NUMBER,
    URDOS_SAIP_PUK_TABLE(X)
#undef X
    PUK_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) AKA_##NAME = NUMBER,
    URDOS_SAIP_AKA_TABLE(X)
#undef X
    AKA_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) ALGO_##NAME = NUMBER,
    URDOS_SAIP_ALGO_TABLE(X)
#undef X
    ALGO_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) MAPPING_##NAME = NUMBER,
    URDOS_SAIP_MAPPING_TABLE(X)
#undef X
    MAPPING_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER) PIN_CODES_##NAME = NUMBER,
    URDOS_SAIP_PIN_CODES_TABLE(X)
#undef X
    PIN_CODES_ALTERNATIVES
};
enum {
#define X(NAME, FORM, NUMBER) CONFIGURATION_##NAME = NUMBER,
    URDOS_SAIP_ALGO_CONFIGURATION_TABLE(X)
#undef X
    CONFIGURATION_ALTERNATIVES
};
enum {
#define X(NAME, VALUE) ALGORITHM_##NAME = VALUE,
    URDOS_SAIP_ALGORITHM_TABLE(X)
#undef X
    ALGORITHM_END
};

/* Defaults of the module (clauses 8.5.1, 8.5.2 and 8.4.2). */
#define PIN_ATTRIBUTES_DEFAULT 7u
#define PIN_ATTEMPTS_DEFAULT 51u  /* '33': three attempts, three left */
#define PUK_ATTEMPTS_DEFAULT 170u /* 'AA': ten attempts, ten left */
static const uint8_t ROTATION_DEFAULT[5] = { 0x40u, 0x00u, 0x20u, 0x40u, 0x60u };
/* sqnOptions '02', sqnDelta and sqnAgeLimit '000010000000' */
static const uint8_t RULES_DEFAULT[URDOS_AKA_RULES_LEN] = { 0x02u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u };

/* A key reference with bit 8 set is a local one (ETSI TS 102 221 v18.4 Table 9.3; the module's "secondPINAppl" values). */
#define REFERENCE_LOCAL 0x80u

static urdos_install_secrets *secrets_of(urdos_install *install)
{
    return &install->secrets;
}

static bool pin_reference_named(uint32_t value)
{
    switch (value) {
#define X(NAME, VALUE) case VALUE:
        URDOS_SAIP_PIN_REFERENCE_TABLE(X)
#undef X
        return true;
    default:
        return false;
    }
}

static bool puk_reference_named(uint32_t value)
{
    switch (value) {
#define X(NAME, VALUE) case VALUE:
        URDOS_SAIP_PUK_REFERENCE_TABLE(X)
#undef X
        return true;
    default:
        return false;
    }
}

void urdos_pkg_secrets_begin(urdos_install *install)
{
    urdos_wipe(secrets_of(install), sizeof(install->secrets));
}

void urdos_pkg_secrets_element(urdos_install *install)
{
    urdos_install_secrets *secrets = secrets_of(install);

    secrets->any = false;
    secrets->seen = 0;
    secrets->made = 0;
    secrets->choice = 0;
    secrets->inner_any = false;
    secrets->inner_seen = 0;
    secrets->key_len = 0;
    secrets->opc_len = 0;
    secrets->source_len = 0;
    secrets->number_count = 0;
    secrets->keccak = 1;
    memcpy(secrets->rotation, ROTATION_DEFAULT, sizeof(secrets->rotation));
    /* The XOR constants of Milenage: c1 to c5 are 0, 1, 2, 4 and 8 in 128 bits (the module's default). */
    memset(secrets->xoring, 0, sizeof(secrets->xoring));
    secrets->xoring[31] = 0x01u;
    secrets->xoring[47] = 0x02u;
    secrets->xoring[63] = 0x04u;
    secrets->xoring[79] = 0x08u;
    memcpy(secrets->rules, RULES_DEFAULT, sizeof(secrets->rules));
    memset(secrets->numbers, 0, sizeof(secrets->numbers));
    secrets->ssim_given = false;
    secrets->ssim_member = 0u;
    secrets->name_given = false;
    secrets->name_len = 0u;
    /* keyDerivationFunctions "DEFAULT {'01'H}" (clause 8.4.2). */
    secrets->kdf_count = 1u;
    secrets->kdfs[0] = 0x01u;
    install->any_member = false;
}

/* ---- pin-code-missing ---- */

/* Whether every PIN a directory's PIN status template names can be found from it; global ones only, or all. */
static bool pins_found(urdos_install *install, urdos_node directory, bool local_too)
{
    uint8_t refs[URDOS_PIN_REFS_MAX];
    size_t count = urdos_fs_pin_refs(install->fs, directory, refs);

    for (size_t i = 0; i < count; i++) {
        if (((refs[i] & REFERENCE_LOCAL) == 0u || local_too) &&
            urdos_fs_pin_find(install->fs, URDOS_SECRET_PIN, refs[i], directory) == URDOS_PIN_NONE) {
            return false;
        }
    }
    return true;
}

bool urdos_pkg_directory_made(urdos_install *install, urdos_node directory)
{
    urdos_install_secrets *secrets = secrets_of(install);

    /*
     * "refers to a Global Key reference that has not been created, except for the PE that creates the MF". An IoT
     * Minimal Profile's PIN1 and ADM1 are made at its end when the package gives none (clause 8.5.1), so there a
     * directory waits for its global PINs as for its local ones, and the end element says what is missing.
     */
    if (!install->files.made_mf && !install->header.iot && !pins_found(install, directory, false)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_PIN_CODE_MISSING);
        return false;
    }
    if (!pins_found(install, directory, true) && secrets->waiting_count < sizeof(secrets->waiting) / sizeof(secrets->waiting[0])) {
        secrets->waiting[secrets->waiting_count].node = directory;
        secrets->waiting[secrets->waiting_count].identification = install->identification;
        secrets->waiting_count++;
    }
    return true;
}

bool urdos_pkg_pins_complete(urdos_install *install)
{
    urdos_install_secrets *secrets = secrets_of(install);
    urdos_file_info info;

    /*
     * "the field identification of the PE Status is set to the one of the PE in which the ADF/DF
     * refers to a Local Pin that has not been created": known for the directories that were noted
     * when they were made; every directory is looked at.
     */
    for (urdos_node node = 0; urdos_fs_info(install->fs, node, &info); node++) {
        if (urdos_fs_is_directory(info.kind) && !pins_found(install, node, true)) {
            for (uint8_t i = 0; i < secrets->waiting_count; i++) {
                if (secrets->waiting[i].node == node) {
                    install->identification = secrets->waiting[i].identification;
                    install->identified = true;
                }
            }
            (void)urdos_pkg_give_up(install, URDOS_PE_PIN_CODE_MISSING);
            return false;
        }
    }
    return true;
}

/*
 * An IoT Minimal Profile's codes the package did not give (clause 8.5.1, page 53): "if PIN Code PEs containing
 * pinAppl1(1) or secondPINAppl1(129) are not explicitly included in the Profile Package, default PINs shall be created
 * automatically by the eUICC with the following details: For Global PIN: pinAppl1(1) - pinValue '31313131FFFFFFFF'H,
 * pinAttributes 6, maxNumOfAttemps-retryNumLeft '33'H; For the ADF USIM: secondPINAppl1(129) - pinValue
 * '31313131FFFFFFFF'H, pinAttributes 7, maxNumOfAttemps-retryNumLeft '33'H"; "if ADM1 is not explicitly included in the
 * Profile Package, it shall be created automatically by the eUICC using a random value and set in blocked state".
 */
#define IOT_PIN1 0x01u
#define IOT_LOCAL_PIN1 0x81u
#define IOT_ADM1 0x0Au

static const uint8_t IOT_PIN_VALUE[URDOS_PIN_VALUE_SIZE] = { 0x31u, 0x31u, 0x31u, 0x31u, 0xFFu, 0xFFu, 0xFFu, 0xFFu };

static bool iot_code(urdos_install *install, uint8_t reference, urdos_node context, uint8_t attributes, bool blocked)
{
    urdos_pin_info pin;
    urdos_fs_error error;
    bool drawn = true;

    if (urdos_fs_pin_find(install->fs, URDOS_SECRET_PIN, reference, context) != URDOS_PIN_NONE) {
        return true;
    }
    memset(&pin, 0, sizeof(pin));
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = reference;
    pin.context = context;
    pin.flags = attributes;
    pin.tries_max = 3u;
    pin.tries_left = blocked ? 0u : 3u;
    if (blocked) {
        /*
         * At random, from the card's generator when the installation has it (a download); the image tool
         * has none, and the value stays 'FF' octets, which no VERIFY of a blocked PIN ever reaches.
         */
        memset(pin.value, 0xFF, sizeof(pin.value));
        drawn = install->random == NULL || install->random(install->random_ctx, pin.value, sizeof(pin.value));
    } else {
        memcpy(pin.value, IOT_PIN_VALUE, sizeof(pin.value));
    }
    error = drawn ? urdos_fs_pin_create(install->fs, &pin) : URDOS_FS_ERR_STORAGE;
    urdos_wipe(&pin, sizeof(pin));
    if (error != URDOS_FS_OK) {
        (void)urdos_pkg_give_up(install, (error == URDOS_FS_ERR_FULL) ? URDOS_PE_NOT_ENOUGH_MEMORY : URDOS_PE_MEMORY_FAILURE);
        return false;
    }
    return true;
}

bool urdos_pkg_iot_codes(urdos_install *install)
{
    urdos_node mf = urdos_fs_mf(install->fs);
    urdos_node usim = install->files.iot_usim;

    /* "The file system shall be defined using, at least, the PE-IoT" (clause 7.5). */
    if (mf == URDOS_NODE_NONE || usim == URDOS_NODE_NONE) {
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        return false;
    }
    return iot_code(install, IOT_PIN1, mf, 6u, false) && iot_code(install, IOT_LOCAL_PIN1, usim, 7u, false) &&
           iot_code(install, IOT_ADM1, mf, URDOS_PIN_ENABLED, true);
}

/* ---- PIN codes and PUK codes ---- */

/* maxNumOfAttemps-retryNumLeft: the high half is the number of attempts, the low half what is left of them. */
static bool attempts(uint8_t both, urdos_pin_info *pin)
{
    pin->tries_max = (uint8_t)(both >> 4);
    pin->tries_left = (uint8_t)(both & 0x0Fu);
    return pin->tries_max != 0u && pin->tries_left <= pin->tries_max;
}

/* One member of a PINConfiguration or PUKConfiguration; the two differ in what follows the value. */
static urdos_der_verdict code_member(urdos_install *install, const urdos_der_event *event, bool puk)
{
    urdos_install_secrets *secrets = secrets_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);
    uint32_t value = 0;
    uint32_t attempts_at = puk ? (uint32_t)PUK_MAX_NUM_OF_ATTEMPS_RETRY_NUM_LEFT : (uint32_t)PIN_MAX_NUM_OF_ATTEMPS_RETRY_NUM_LEFT;

    if (event->kind == URDOS_DER_ENTER || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT || number >= (puk ? (uint32_t)PUK_MEMBERS : (uint32_t)PIN_MEMBERS)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (secrets->any && number <= secrets->last) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    secrets->any = true;
    secrets->last = (uint8_t)number;
    secrets->seen = (uint8_t)(secrets->seen | (1u << number));
    if (event->kind != URDOS_DER_VALUE) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (number == PIN_PIN_VALUE) {
        if (event->size != URDOS_PIN_VALUE_SIZE) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(secrets->value, event->data, URDOS_PIN_VALUE_SIZE);
        return URDOS_DER_GO;
    }
    if (!urdos_der_unsigned(event->data, event->size, 0xFFu, &value)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (number == PIN_KEY_REFERENCE) {
        if (!(puk ? puk_reference_named(value) : pin_reference_named(value))) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        secrets->reference = (uint8_t)value;
    } else if (number == attempts_at) {
        secrets->attempts = (uint8_t)value;
    } else if (number == PIN_UNBLOCKING_PINREFERENCE) {
        if (!puk_reference_named(value)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        secrets->unblock = (uint8_t)value;
    } else {
        /* pinAttributes: three bits, the rest "RFU, bit = 0". */
        if ((value & ~(uint32_t)(URDOS_PIN_ENABLED | URDOS_PIN_CHANGE_ALLOWED | URDOS_PIN_STATE_CHANGE_ALLOWED)) != 0u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        secrets->attributes = (uint8_t)value;
    }
    return URDOS_DER_GO;
}

static void code_begins(urdos_install *install, bool puk)
{
    urdos_install_secrets *secrets = secrets_of(install);

    secrets->any = false;
    secrets->seen = 0;
    secrets->unblock = 0;
    secrets->attributes = PIN_ATTRIBUTES_DEFAULT;
    secrets->attempts = puk ? PUK_ATTEMPTS_DEFAULT : PIN_ATTEMPTS_DEFAULT;
}

static urdos_der_verdict code_ends(urdos_install *install, bool puk)
{
    urdos_install_secrets *secrets = secrets_of(install);
    urdos_node mf = urdos_fs_mf(install->fs);
    urdos_node context = puk ? mf : install->files.pin_context;
    urdos_pin_info pin;
    urdos_fs_error error;

    /* The reference and the value have no default. */
    if ((secrets->seen & 0x03u) != 0x03u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    memset(&pin, 0, sizeof(pin));
    pin.kind = puk ? URDOS_SECRET_PUK : URDOS_SECRET_PIN;
    pin.key_ref = secrets->reference;
    pin.context = context;
    memcpy(pin.value, secrets->value, sizeof(pin.value));
    if (!attempts(secrets->attempts, &pin)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (!puk) {
        /* "in the context of the MF only global PIN key references shall be used. For PINs in any ADF/DF only local PINs". */
        if (((secrets->reference & REFERENCE_LOCAL) == 0u) != (context == mf)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        pin.flags = secrets->attributes;
        if (((secrets->seen >> PIN_UNBLOCKING_PINREFERENCE) & 1u) != 0u) {
            /* "the related PUKKeyReferenceValue shall exist within the PE-PUKCodes list" */
            if (urdos_fs_pin_find(install->fs, URDOS_SECRET_PUK, secrets->unblock, mf) == URDOS_PIN_NONE) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            pin.unblock_ref = secrets->unblock;
        }
    }
    error = urdos_fs_pin_create(install->fs, &pin);
    /* The copy of the value, and the element's own: what the store holds is the one that counts now. */
    urdos_wipe(&pin, sizeof(pin));
    urdos_wipe(secrets->value, sizeof(secrets->value));
    if (error != URDOS_FS_OK) {
        return urdos_pkg_give_up(install, (error == URDOS_FS_ERR_FULL)      ? URDOS_PE_NOT_ENOUGH_MEMORY
                                          : ((error == URDOS_FS_ERR_STORAGE) ? URDOS_PE_MEMORY_FAILURE : URDOS_PE_BAD_VALUES));
    }
    secrets->made++;
    return URDOS_DER_GO;
}

/*
 * pinCodes filePath (TCA v3.4.1 clause 8.5.1): "PIN can be either defined in the current context or shared with another
 * DF/ADF"; the path is "coding according to section 8.3.5", an ADF by its temporary identifier. The PIN context uses the
 * local PINs of that directory from now on (urdos_fs_share_pins): one home for each PIN, so a PIN verified, changed or
 * blocked through either directory is so through the other. Only a DF or an ADF shares, and only one's that has its own:
 * the MF's PINs are every directory's already, and a link has none of its own. "The use of this PE shall be unique for
 * one PIN Context" holds as for codes of its own.
 */
static urdos_der_verdict shared_codes(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_secrets *secrets = secrets_of(install);
    urdos_file_info info;
    urdos_node source;
    urdos_fs_error error;

    if (event->kind != URDOS_DER_VALUE || event->size > URDOS_INSTALL_PATH_MAX) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    source = urdos_pkg_resolve(install, event->data, (uint8_t)event->size);
    if (source == URDOS_NODE_NONE || !urdos_fs_info(install->fs, source, &info) || (info.kind != URDOS_FILE_DF && info.kind != URDOS_FILE_ADF)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    error = urdos_fs_share_pins(install->fs, install->files.pin_context, source);
    switch (error) {
    case URDOS_FS_OK:
        secrets->choice = 2u;
        return URDOS_DER_GO;
    case URDOS_FS_ERR_STORAGE:
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    case URDOS_FS_ERR_DUPLICATE_FID:
        /* The context has codes of its own already. */
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    default:
        /* The MF as the context, a link on either side, the directory itself. */
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
}

urdos_der_verdict urdos_pkg_pin_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_secrets *secrets = secrets_of(install);

    if (event->depth == 5u) {
        return code_member(install, event, false);
    }
    if (event->depth == 4u) {
        /* One PINConfiguration. */
        if (event->kind == URDOS_DER_LEAVE) {
            return code_ends(install, false);
        }
        if (event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        code_begins(install, false);
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_LEAVE) {
        return URDOS_DER_GO;
    }
    if (event->depth == 2u) {
        /* pinCodes: a choice, so under a tag of its own; the one member behind the header. */
        if (event->tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u) || install->any_member) {
            return urdos_pkg_give_up(install, (event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)) ? URDOS_PE_INVALID_REQUEST_FORMAT
                                                                                                               : URDOS_PE_INVALID_PARAMETER);
        }
        install->any_member = true;
        /* An IoT Minimal Profile's global PINs may come "right after the Profile header" (clause 8.5.1): its MF is made for them. */
        if (install->header.iot && urdos_fs_mf(install->fs) == URDOS_NODE_NONE && !urdos_pkg_iot_mf(install)) {
            return URDOS_DER_STOP;
        }
        /* The directory the codes are for has to be there, and has its codes once. */
        if (install->files.pin_context == URDOS_NODE_NONE || secrets->codes_for_context) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        return URDOS_DER_GO;
    }
    /* Depth 3: the list of codes, or a path to a directory whose codes this one shares. */
    if (secrets->choice != 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    secrets->choice = 1;
    if (event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, PIN_CODES_PINCONFIG)) {
        return URDOS_DER_GO;
    }
    if (event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, PIN_CODES_FILE_PATH)) {
        return shared_codes(install, event);
    }
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
}

urdos_der_verdict urdos_pkg_pin_ends(urdos_install *install)
{
    urdos_install_secrets *secrets = secrets_of(install);

    /* "SIZE (1..26)": an element that brings no code is none, unless it shares another directory's. */
    if (secrets->made == 0u && secrets->choice != 2u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    secrets->codes_for_context = true;
    /* The codes "should create all local Pins that could not be inherited" of the directory they are for. */
    if (!pins_found(install, install->files.pin_context, true)) {
        return urdos_pkg_give_up(install, URDOS_PE_PIN_CODE_MISSING);
    }
    return URDOS_DER_GO;
}

urdos_der_verdict urdos_pkg_puk_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_secrets *secrets = secrets_of(install);

    if (event->depth == 4u) {
        return code_member(install, event, true);
    }
    if (event->depth == 3u) {
        if (event->kind == URDOS_DER_LEAVE) {
            return code_ends(install, true);
        }
        if (event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        code_begins(install, true);
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_LEAVE) {
        return URDOS_DER_GO;
    }
    /* pukCodes, the one member behind the header; the codes are the profile's and come once, when there is an MF to keep them at. */
    if (event->tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u) || install->any_member) {
        return urdos_pkg_give_up(install, (event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)) ? URDOS_PE_INVALID_REQUEST_FORMAT
                                                                                                           : URDOS_PE_INVALID_PARAMETER);
    }
    install->any_member = true;
    /* "In case of an IoT Minimal Profile Package, if used, it shall be placed right after the Profile header" (clause 8.5.2). */
    if (install->header.iot && urdos_fs_mf(install->fs) == URDOS_NODE_NONE && !urdos_pkg_iot_mf(install)) {
        return URDOS_DER_STOP;
    }
    if (secrets->puk_codes || urdos_fs_mf(install->fs) == URDOS_NODE_NONE) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    return URDOS_DER_GO;
}

urdos_der_verdict urdos_pkg_puk_ends(urdos_install *install)
{
    urdos_install_secrets *secrets = secrets_of(install);

    if (secrets->made == 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    secrets->puk_codes = true;
    return URDOS_DER_GO;
}

/* ---- the parameters of an authentication algorithm ---- */

/* A member of fixed size into its place. */
static urdos_der_verdict take(urdos_install *install, const urdos_der_event *event, uint8_t *into, uint32_t size)
{
    if (event->kind != URDOS_DER_VALUE || event->size != size) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    memcpy(into, event->data, size);
    return URDOS_DER_GO;
}

static urdos_der_verdict aka_inner(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_secrets *secrets = secrets_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);
    bool mapping = secrets->choice == CONFIGURATION_MAPPING_PARAMETER + 1u;
    uint32_t value = 0;

    if (event->kind == URDOS_DER_ENTER || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT ||
        number >= (mapping ? (uint32_t)MAPPING_MEMBERS : (uint32_t)ALGO_MEMBERS)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (secrets->inner_any && number <= secrets->inner_last) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    secrets->inner_any = true;
    secrets->inner_last = (uint8_t)number;
    secrets->inner_seen = (uint8_t)(secrets->inner_seen | (1u << number));
    if (event->kind != URDOS_DER_VALUE) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (mapping) {
        if (number == MAPPING_MAPPING_OPTIONS) {
            return take(install, event, &secrets->options, 1);
        }
        if (event->size < 5u || event->size > URDOS_DF_NAME_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(secrets->source, event->data, event->size);
        secrets->source_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    }
    switch (number) {
    case ALGO_ALGORITHM_ID:
        if (!urdos_der_unsigned(event->data, event->size, 0xFFu, &value)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        secrets->algorithm = (uint8_t)value;
        return URDOS_DER_GO;
    case ALGO_ALGORITHM_OPTIONS:
        return take(install, event, &secrets->options, 1);
    case ALGO_KEY:
        if (event->size == 0u || event->size > sizeof(secrets->key)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(secrets->key, event->data, event->size);
        secrets->key_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    case ALGO_OPC:
        /* "ignored in case of usim-test-algorithm": of any size there, checked where the algorithm is known. */
        if (event->size <= sizeof(secrets->opc)) {
            memcpy(secrets->opc, event->data, event->size);
            secrets->opc_len = (uint8_t)event->size;
        } else {
            secrets->opc_len = 0xFFu;
        }
        return URDOS_DER_GO;
    case ALGO_ROTATION_CONSTANTS:
        return take(install, event, secrets->rotation, sizeof(secrets->rotation));
    case ALGO_XORING_CONSTANTS:
        return take(install, event, secrets->xoring, sizeof(secrets->xoring));
    case ALGO_AUTH_COUNTER_MAX:
        return take(install, event, secrets->auth_max, sizeof(secrets->auth_max));
    default:
        /* numberOfKeccak */
        if (!urdos_der_unsigned(event->data, event->size, 0xFFu, &value)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        secrets->keccak = (uint8_t)value;
        return URDOS_DER_GO;
    }
}

/*
 * ssimParameters (clause 8.4.2, page 48): networkName UTF8String OPTIONAL [0], keyDerivationFunctions SEQUENCE OF
 * OCTET STRING (SIZE(1)) DEFAULT {'01'H} [1], each an AT_KDF value. "shall be provided only in the context of SSIM".
 */
#define SSIM_NAME 1u
#define SSIM_KDFS 2u

static urdos_der_verdict ssim_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_secrets *secrets = secrets_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (event->kind == URDOS_DER_LEAVE) {
        return URDOS_DER_GO;
    }
    if (event->depth == 4u) {
        /* One AT_KDF value of the list. */
        if (secrets->ssim_member != SSIM_KDFS || event->kind != URDOS_DER_VALUE || event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OCTET_STRING) ||
            event->size != 1u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (secrets->kdf_count == URDOS_INSTALL_KDFS_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        secrets->kdfs[secrets->kdf_count++] = event->data[0];
        return URDOS_DER_GO;
    }
    if (URDOS_DER_FORM(event->tag) == URDOS_DER_CONTEXT && number == 0u && secrets->ssim_member < SSIM_NAME) {
        if (event->kind != URDOS_DER_VALUE || event->size > URDOS_INSTALL_NETWORK_NAME_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        secrets->ssim_member = SSIM_NAME;
        memcpy(secrets->name, event->data, event->size);
        secrets->name_len = (uint8_t)event->size;
        secrets->name_given = true;
        return URDOS_DER_GO;
    }
    if (URDOS_DER_FORM(event->tag) == URDOS_DER_CONTEXT_CONSTRUCTED && number == 1u && secrets->ssim_member < SSIM_KDFS) {
        secrets->ssim_member = SSIM_KDFS;
        /* The list replaces the default. */
        secrets->kdf_count = 0u;
        return URDOS_DER_GO;
    }
    if ((URDOS_DER_FORM(event->tag) & 0xC0u) == URDOS_DER_CONTEXT && number > 1u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
}

urdos_der_verdict urdos_pkg_aka_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_secrets *secrets = secrets_of(install);
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (event->depth >= 3u && install->any_member && install->last_member == AKA_SSIM_PARAMETERS) {
        return ssim_event(install, event);
    }
    if (event->depth == 4u) {
        return aka_inner(install, event);
    }
    if (event->kind == URDOS_DER_LEAVE) {
        return URDOS_DER_GO;
    }
    if (event->depth == 3u) {
        if (install->last_member == AKA_SQN_INIT) {
            /* One number of the array: six octets. */
            if (event->kind != URDOS_DER_VALUE || event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u) || event->size != 6u ||
                secrets->number_count == URDOS_SQN_ARRAY / 6u) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            memcpy(&secrets->numbers[6u * secrets->number_count], event->data, 6u);
            secrets->number_count++;
            return URDOS_DER_GO;
        }
        /* algoConfiguration: one of its two alternatives. */
        if (event->kind != URDOS_DER_ENTER || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT_CONSTRUCTED || number >= CONFIGURATION_ALTERNATIVES ||
            secrets->choice != 0u) {
            return urdos_pkg_give_up(install, (secrets->choice != 0u) ? URDOS_PE_INVALID_REQUEST_FORMAT : URDOS_PE_INVALID_PARAMETER);
        }
        secrets->choice = (uint8_t)(number + 1u);
        return URDOS_DER_GO;
    }
    /* Depth 2: the members of the element behind its header. */
    if ((URDOS_DER_FORM(event->tag) & 0xC0u) != URDOS_DER_CONTEXT || number >= AKA_MEMBERS || number == AKA_AKA_HEADER) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (event->kind == URDOS_DER_PIECE) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (install->any_member && number <= install->last_member) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    install->any_member = true;
    install->last_member = (uint8_t)number;
    switch (number) {
    case AKA_ALGO_CONFIGURATION:
    case AKA_SQN_INIT:
        if (event->kind != URDOS_DER_ENTER) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (number == AKA_SQN_INIT) {
            secrets->number_count = 0;
            secrets->seen = (uint8_t)(secrets->seen | 0x80u);
        }
        return URDOS_DER_GO;
    case AKA_SQN_OPTIONS:
        return take(install, event, &secrets->rules[0], 1);
    case AKA_SQN_DELTA:
        return take(install, event, &secrets->rules[1], 6);
    case AKA_SQN_AGE_LIMIT:
        return take(install, event, &secrets->rules[7], 6);
    default:
        /* ssimParameters: "shall be provided only in the context of SSIM" (page 49), an SSIM the elements before made. */
        if (event->kind != URDOS_DER_ENTER || install->files.application_element != URDOS_SAIP_ELEMENT_SSIM) {
            return urdos_pkg_give_up(install, (event->kind != URDOS_DER_ENTER) ? URDOS_PE_INVALID_REQUEST_FORMAT : URDOS_PE_INVALID_PARAMETER);
        }
        secrets->ssim_given = true;
        secrets->ssim_member = 0u;
        return URDOS_DER_GO;
    }
}

/* The application of this profile with a name, or URDOS_NODE_NONE. */
static urdos_node application_named(urdos_install *install, const uint8_t *name, uint8_t len)
{
    for (uint8_t i = 0; i < install->files.application_count; i++) {
        uint8_t have[URDOS_DF_NAME_MAX];
        urdos_node node = install->files.applications[i].node;

        if (urdos_fs_df_name(install->fs, node, have) == len && memcmp(have, name, len) == 0) {
            return node;
        }
    }
    return URDOS_NODE_NONE;
}

static bool has_parameters(const urdos_install_secrets *secrets, urdos_node application)
{
    for (uint8_t i = 0; i < secrets->with_parameters_count; i++) {
        if (secrets->with_parameters[i] == application) {
            return true;
        }
    }
    return false;
}

urdos_der_verdict urdos_pkg_aka_ends(urdos_install *install)
{
    urdos_install_secrets *secrets = secrets_of(install);
    urdos_node application = install->files.application;
    urdos_fs_error error;
    bool numbers_given = (secrets->seen & 0x80u) != 0u;

    /* The parameters are for the application whose files came before them, and for one that has none yet. */
    if (secrets->choice == 0u || application == URDOS_NODE_NONE || has_parameters(secrets, application) ||
        secrets->with_parameters_count == URDOS_INSTALL_APPLICATIONS) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* sqnInit is 32 numbers or none. */
    if (numbers_given && secrets->number_count != URDOS_SQN_ARRAY / 6u) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (secrets->choice == CONFIGURATION_MAPPING_PARAMETER + 1u) {
        urdos_node source;
        uint8_t shared;

        if (secrets->inner_seen != 0x03u) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        source = application_named(install, secrets->source, secrets->source_len);
        /* "The source of the mapping shall be provided before it can be referenced." Bit 1, RFU since v2, is read over (UX-97). */
        if ((secrets->options & URDOS_AKA_MAP_RFU & 0xFEu) != 0u || source == URDOS_NODE_NONE || source == application || !has_parameters(secrets, source)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        /* What the options share with the source "shall be ignored" when it is in the element. */
        shared = (uint8_t)(secrets->options & URDOS_AKA_MAP_SHARE);
        if (shared != URDOS_AKA_MAP_OWN) {
            memcpy(secrets->rules, RULES_DEFAULT, sizeof(secrets->rules));
        }
        if (shared != URDOS_AKA_MAP_OWN && shared != URDOS_AKA_MAP_RULES) {
            memset(secrets->numbers, 0, sizeof(secrets->numbers));
        }
        error = urdos_aka_create_mapping(install->fs, application, secrets->options & 0xFEu, source, secrets->rules, secrets->numbers);
    } else {
        /* algorithmID, algorithmOptions, key and opc have no default. */
        if ((secrets->inner_seen & 0x0Fu) != 0x0Fu) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (secrets->algorithm == ALGORITHM_MILENAGE) {
            uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];

            if (secrets->key_len != URDOS_AKA_KEY_LEN || secrets->opc_len != 16u) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            memcpy(&parameters[0], secrets->key, 16);
            memcpy(&parameters[16], secrets->opc, 16);
            memcpy(&parameters[32], secrets->rotation, sizeof(secrets->rotation));
            memcpy(&parameters[37], secrets->xoring, sizeof(secrets->xoring));
            memcpy(&parameters[URDOS_AKA_MILENAGE_AT_SQN_OPTIONS], secrets->rules, sizeof(secrets->rules));
            error = urdos_aka_create_milenage(install->fs, application, secrets->options, parameters, secrets->numbers);
            urdos_wipe(parameters, sizeof(parameters));
        } else if (secrets->algorithm == ALGORITHM_TUAK) {
            uint8_t parameters[URDOS_AKA_TUAK_SIZE];

            /* "rotationConstants only apply for Milenage; ignored in case of TUAK", and so the XOR constants. */
            if ((secrets->key_len != 16u && secrets->key_len != 32u) || secrets->opc_len != 32u) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            memset(parameters, 0, sizeof(parameters));
            memcpy(&parameters[URDOS_AKA_TUAK_AT_K], secrets->key, secrets->key_len);
            memcpy(&parameters[URDOS_AKA_TUAK_AT_TOPC], secrets->opc, 32);
            parameters[URDOS_AKA_TUAK_AT_KEY_LEN] = secrets->key_len;
            parameters[URDOS_AKA_TUAK_AT_ITERATIONS] = secrets->keccak;
            memcpy(&parameters[URDOS_AKA_TUAK_AT_SQN_OPTIONS], secrets->rules, sizeof(secrets->rules));
            error = urdos_aka_create_tuak(install->fs, application, secrets->options, parameters, secrets->numbers);
            urdos_wipe(parameters, sizeof(parameters));
        } else if (secrets->algorithm == ALGORITHM_USIM_TEST_ALGORITHM) {
            /* Everything but the key and the size of RES is "ignored in case of usim-test-algorithm". */
            error = urdos_aka_create(install->fs, application, secrets->algorithm, secrets->options, secrets->key, secrets->key_len);
        } else {
            /* An algorithm the format does not name. */
            return urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        }
        if (error == URDOS_FS_OK && ((secrets->inner_seen >> ALGO_AUTH_COUNTER_MAX) & 1u) != 0u &&
            secrets->algorithm != ALGORITHM_USIM_TEST_ALGORITHM) {
            /* The profile's limit on authentications, with the count beside it; a profile has one. */
            urdos_object_info info = { URDOS_OBJECT_AUTH_COUNT, 0u, 0u, urdos_fs_mf(install->fs), 6u };
            uint8_t raw[6] = { 0 };

            if (secrets->auth_max_given) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            memcpy(raw, secrets->auth_max, sizeof(secrets->auth_max));
            error = urdos_fs_object_create(install->fs, &info, raw);
            secrets->auth_max_given = true;
        }
    }
    /*
     * An SSIM keeps its EAP-AKA' parameters beside its AKA object, the defaults of ssimParameters when the element has
     * none (no networkName, the KDF '01'), for its AUTHENTICATE (urdos/ssim.h).
     */
    if (error == URDOS_FS_OK && install->files.application_element == URDOS_SAIP_ELEMENT_SSIM) {
        uint8_t raw[URDOS_SSIM_EAP_OBJECT_MAX];
        size_t raw_len = urdos_ssim_eap_encode(secrets->name_given, secrets->name, secrets->name_len, secrets->kdfs, secrets->kdf_count, raw);
        urdos_object_info info = { URDOS_OBJECT_SSIM_EAP, 0u, 0u, application, (uint16_t)raw_len };

        /* An empty list of KDFs leaves the SSIM nothing it can answer a challenge with. */
        if (raw_len == 0u || secrets->kdf_count == 0u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        error = urdos_fs_object_create(install->fs, &info, raw);
    }
    /* The element's copies of K and OPc (or TOPc): the store holds them now. */
    urdos_wipe(secrets->key, sizeof(secrets->key));
    urdos_wipe(secrets->opc, sizeof(secrets->opc));
    if (error != URDOS_FS_OK) {
        return urdos_pkg_give_up(install, (error == URDOS_FS_ERR_FULL)      ? URDOS_PE_NOT_ENOUGH_MEMORY
                                          : ((error == URDOS_FS_ERR_STORAGE) ? URDOS_PE_MEMORY_FAILURE : URDOS_PE_BAD_VALUES));
    }
    secrets->with_parameters[secrets->with_parameters_count++] = application;
    return URDOS_DER_GO;
}
