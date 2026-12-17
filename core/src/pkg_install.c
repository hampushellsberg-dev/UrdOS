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
 * UrdOS: the installation of a profile package, on the DER reader (urdos/package.h). This file
 * has the frame every package has: the profile header with its checks (TCA eUICC Profile
 * Package v3.4.1 clause 8.2.1), the header of each element (clause 8.1.3), the end element
 * (clause 8.10), the status list (clause 8.11) and the one transaction round it all.
 *
 * Nothing is undone piecemeal: the file system has one transaction and no way back inside it.
 * So whether an element is passed over is settled before the first thing of it is written,
 * and a fault found later ends the installation.
 */
#include "pkg.h"
#include "urdos/bertlv.h"
#include "urdos/ctlv.h"
#include "urdos/applet_rt.h"
#include "urdos/connectivity.h"
#include "urdos/wipe.h"

#include <string.h>

enum { PHASE_HEADER = 0, PHASE_ELEMENTS, PHASE_ENDED, PHASE_OVER };
/* Where in an element: before its header, in it, behind it. */
enum { PART_START = 0, PART_PE_HEADER, PART_BODY };
/* The profile header: outside a list, or in the list under this tag number. */
#define LIST_NONE 0xFFu

/* ProfileHeader and PEHeader by name. */
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) HEADER_##NAME = NUMBER,
    URDOS_SAIP_HEADER_TABLE(X)
#undef X
    HEADER_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) PE_HEADER_##NAME = NUMBER,
    URDOS_SAIP_PE_HEADER_TABLE(X)
#undef X
    PE_HEADER_MEMBERS
};

/* The services of the header's list by name. */
enum {
#define X(NAME, NUMBER) SERVICE_##NAME = NUMBER,
    URDOS_SAIP_SERVICE_TABLE(X)
#undef X
    SERVICE_NUMBERS
};

/* Sizes the module gives (clause 8.2.1) and the bounds of its integer types (clause 8.1.1). */
#define PROFILE_TYPE_MAX 100u
#define ICCID_SIZE 10u
#define UINT8_MAX_VALUE 255u
#define UINT15_MAX_VALUE 32767u

/* The identifiers of the templates: 2.23.143.1.2.<arc>[.<version>] (Annex B), as the contents octets of an OBJECT IDENTIFIER. */
static const uint8_t TEMPLATE_ARCS[] = { 0x67u, 0x81u, 0x0Fu, 0x01u, 0x02u };

/* Whether this build has an element, and the status it answers one it lacks with (pkg_build.c has the table the status is looked up in). */
typedef struct {
    bool built;
    uint16_t lacking;
} element_fact;

#define ELEMENT_HEADER { true, 0 }
#define ELEMENT_END { true, 0 }
/* The elements that make files (pkg_files.c): every element a template carries, and generic file management. */
#define ELEMENT_GENERIC_FILE_MANAGEMENT { true, 0 }
#define ELEMENT_MF { true, 0 }
#define ELEMENT_CD { true, 0 }
#define ELEMENT_TELECOM { true, 0 }
#define ELEMENT_USIM { true, 0 }
#define ELEMENT_OPT_USIM { true, 0 }
#define ELEMENT_ISIM { true, 0 }
#define ELEMENT_OPT_ISIM { true, 0 }
#define ELEMENT_PHONEBOOK { true, 0 }
#define ELEMENT_GSM_ACCESS { true, 0 }
#define ELEMENT_DF_5GS { true, 0 }
#define ELEMENT_DF_SAIP { true, 0 }
#define ELEMENT_DF_SNPN { true, 0 }
#define ELEMENT_DF_5GPROSE { true, 0 }
/* PIN codes, PUK codes and the parameters of an authentication algorithm (pkg_secrets.c). */
#define ELEMENT_PIN_CODES { true, 0 }
#define ELEMENT_PUK_CODES { true, 0 }
#define ELEMENT_AKA_PARAMETER { true, 0 }
/* The security domains with their key sets, and the RFM instances (pkg_sd.c). */
#define ELEMENT_SECURITY_DOMAIN { true, 0 }
#define ELEMENT_RFM { true, 0 }
/*
 * PE-Application (pkg_app.c), through the card's loader; runtime-not-supported
 * for an installation the card gave no applet runtime to (urdos_pkg_app_element).
 */
#define ELEMENT_APPLICATION { true, 0 }
/*
 * C17: the templates of DF EAP, of the IoT Minimal Profile and of the SSIM (pkg_files.c),
 * and content that is not standardised, read whole and answered by its issuer (clause 8.9).
 */
#define ELEMENT_EAP { true, 0 }
#define ELEMENT_SSIM { true, 0 }
#define ELEMENT_IOT { true, 0 }
#define ELEMENT_OPT_IOT { true, 0 }
#define ELEMENT_NON_STANDARD { true, 0 }
/*
 * What this card is not: no CSIM (UrdOS leaves CDMA out); no EAP-TLS, whose credentials are all that
 * PE-SSIM-EAPTLSParameters carries (clause 8.4.4, page 51: "An eUICC supporting EAP-TLS authentication for SSIM shall
 * support the cipher suites and algorithms defined in section 9.1 of TLS 1.3"), and that this card has no TLS 1.3 for.
 */
#define ELEMENT_CSIM { false, URDOS_PE_PE_NOT_SUPPORTED }
#define ELEMENT_OPT_CSIM { false, URDOS_PE_PE_NOT_SUPPORTED }
#define ELEMENT_CDMA_PARAMETER { false, URDOS_PE_PE_NOT_SUPPORTED }
#define ELEMENT_SSIM_EAP_TLSPARAMETERS { false, URDOS_PE_PE_NOT_SUPPORTED }
/* Reserved alternatives: no element of this version. */
#define ELEMENT_RFU2 { false, URDOS_PE_PE_NOT_SUPPORTED }
#define ELEMENT_RFU3 { false, URDOS_PE_PE_NOT_SUPPORTED }
#define ELEMENT_RFU4 { false, URDOS_PE_PE_NOT_SUPPORTED }
#define ELEMENT_RFU5 { false, URDOS_PE_PE_NOT_SUPPORTED }

static element_fact fact_of(uint8_t element)
{
    static const element_fact unknown = { false, URDOS_PE_PE_NOT_SUPPORTED };

    switch (element) {
#define X(NAME, NUMBER)                             \
    case NUMBER: {                                  \
        static const element_fact fact = ELEMENT_##NAME; \
        return fact;                                \
    }
        URDOS_SAIP_ELEMENT_TABLE(X)
#undef X
    default:
        return unknown;
    }
}

static void note(urdos_install *install, uint16_t status, bool with_place)
{
    urdos_install_report *report = &install->report;
    urdos_pe_status *entry = &report->status[report->count];

    memset(entry, 0, sizeof(*entry));
    entry->status = status;
    if (with_place) {
        entry->identified = install->identified;
        entry->identification = install->identification;
        entry->with_offset = true;
        entry->offset = install->place;
    }
    report->count++;
}

/*
 * The installation is over: what the readers held of a PIN, a key or an OPc goes,
 * wherever in an element it stopped. The report and the store are not touched.
 */
static void forget_secrets(urdos_install *install)
{
    urdos_wipe(&install->secrets, sizeof(install->secrets));
    urdos_wipe(&install->sd, sizeof(install->sd));
}

/* The installation ends here with this status. */
urdos_der_verdict urdos_pkg_give_up(urdos_install *install, uint16_t status)
{
    if (install->phase != PHASE_OVER) {
        note(install, status, true);
        install->report.aborted = true;
        install->phase = PHASE_OVER;
        if (!install->in_place) {
            urdos_tx_abort(install->tx);
        }
        forget_secrets(install);
    }
    return URDOS_DER_STOP;
}

void urdos_pkg_warn(urdos_install *install, uint16_t status)
{
    urdos_install_report *report = &install->report;
    const urdos_pe_status *last = (report->count != 0u) ? &report->status[report->count - 1u] : NULL;

    /* A PE that gives the same status again (a second BER-TLV file it has) is reported by the status it gave first. */
    if (last != NULL && last->status == status && last->identified == install->identified &&
        (!install->identified || last->identification == install->identification)) {
        return;
    }
    if (report->count < URDOS_INSTALL_WARNINGS) {
        note(install, status, true);
    } else if (report->warnings_dropped < 0xFFFFu) {
        report->warnings_dropped++;
    }
}

/*
 * The service tables settled at PE-End (TCA v3.4.1 clause 8.3.5, page 45: "the related files may or may not be
 * created as required by the Profile Package (e.g. EF_UST, EF_IST ...). In these cases, feature-not-supported shall
 * be returned by the eUICC"). One status per table that lost a bit the profile set, naming the element that made or
 * last wrote it and the place in it, a warning: the installation goes on and the bit is cleared ("the feature shall
 * be ignored by the eUICC", clause 8.11). It is an error only when the feature "is indicated as mandatory in the
 * eUICC-Mandatory-services", and such a header was refused before any file was made (the services of the header's
 * list, urdos_saip_service_built); the element being mandated does not decide it (this card's reading of page
 * 45). No additional-information: the clause gives values for the GBA and MBMS files only. A table no writer was
 * kept for (more tables than the list holds) is a warning without a place. False when the installation ended here.
 */
static bool services_settle(urdos_install *install)
{
    urdos_node cleared[URDOS_SERVICE_WRITERS];
    size_t count = 0u;

    if (!urdos_services_settle_tables(install->fs, install->features, cleared, URDOS_SERVICE_WRITERS, &count)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
        return false;
    }
    /*
     * The feature-not-supported warning of each cleared table (TCA v3.4.1 clause
     * 8.3.5) follows URDOS_INSTALL_SERVICE_WARNINGS (urdos/features.h), 0 by default:
     * the recorded download's card (tests/data/download/load.log) cleared the bits
     * without a word, and its ProfileInstallationResult's simaResponse carries no
     * such PEStatus. The bits are cleared either way; only the warning is held.
     */
    if (!URDOS_INSTALL_SERVICE_WARNINGS) {
        return true;
    }
    for (size_t i = 0u; i < count; i++) {
        const urdos_service_writer *w = (i < URDOS_SERVICE_WRITERS) ? urdos_services_writer_of(&install->service_writers, cleared[i]) : NULL;
        uint16_t identification = install->identification;
        bool identified = install->identified;
        uint32_t place = install->place;

        if (w == NULL) {
            if (install->report.count < URDOS_INSTALL_WARNINGS) {
                note(install, URDOS_PE_FEATURE_NOT_SUPPORTED, false);
            } else if (install->report.warnings_dropped < 0xFFFFu) {
                /* T's C30 counter is 16 bits. */
                install->report.warnings_dropped++;
            }
            continue;
        }
        /* The status names the writer, not PE-End: its identification and the place of the part that wrote. */
        install->identification = w->identification;
        install->identified = w->identified;
        install->place = w->place;
        urdos_pkg_warn(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        install->identification = identification;
        install->identified = identified;
        install->place = place;
    }
    return true;
}

/*
 * A status for the element at hand, by the table of clause 8.11. True when the installation
 * goes on, which then passes over the rest of the element. A status the table does not have
 * for the element ends the installation, as does one where it leaves the choice to the card
 * ("should be aborted", "may abort").
 */
bool urdos_pkg_answer(urdos_install *install, uint16_t status)
{
    char cell = urdos_saip_verdict(install->element, status);

    if ((cell == 'C' || cell == 'c') && !install->mandated) {
        urdos_pkg_warn(install, status);
        install->passing = true;
        return true;
    }
    (void)urdos_pkg_give_up(install, status);
    return false;
}

bool urdos_pkg_answer_part(urdos_install *install, uint16_t status, uint8_t additional)
{
    char cell = urdos_saip_verdict(install->element, status);
    uint8_t before = install->report.count;
    bool goes_on = (cell == 'C' || cell == 'c') && !install->mandated;

    if (goes_on) {
        urdos_pkg_warn(install, status);
    } else {
        (void)urdos_pkg_give_up(install, status);
    }
    /* A warning past the ones the report keeps is counted only. */
    if (install->report.count > before) {
        install->report.status[install->report.count - 1u].with_additional = true;
        install->report.status[install->report.count - 1u].additional = additional;
    }
    return goes_on;
}

/* ---- the profile header (clause 8.2.1) ---- */

static bool header_member_form(uint8_t number, uint8_t form)
{
    switch (number) {
#define X(NAME, FORM, NUMBER, OPTIONAL) \
    case NUMBER:                        \
        return form == FORM;
        URDOS_SAIP_HEADER_TABLE(X)
#undef X
    default:
        return false;
    }
}

static urdos_der_verdict header_template(urdos_install *install, const urdos_der_event *event)
{
    uint32_t version = 1;

    /* An identifier that is not one of Annex B names no template this card has. */
    if ((event->size != sizeof(TEMPLATE_ARCS) + 1u && event->size != sizeof(TEMPLATE_ARCS) + 2u) ||
        memcmp(event->data, TEMPLATE_ARCS, sizeof(TEMPLATE_ARCS)) != 0 || (event->data[event->size - 1u] & 0x80u) != 0u ||
        (event->data[sizeof(TEMPLATE_ARCS)] & 0x80u) != 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    }
    if (event->size == sizeof(TEMPLATE_ARCS) + 2u) {
        version = event->data[sizeof(TEMPLATE_ARCS) + 1u];
    }
    if (!urdos_saip_template_built(event->data[sizeof(TEMPLATE_ARCS)], version)) {
        return urdos_pkg_give_up(install, URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    }
    return URDOS_DER_GO;
}

/* ApplicationIdentifier ::= OCTET STRING (SIZE(5..16)) (page 15); the entry's members, AUTOMATIC TAGS: aid [0], version [1]. */
#define LIBRARY_AID_MIN 5u
#define LIBRARY_AID_MAX 16u
#define LIBRARY_AID 0u
#define LIBRARY_VERSION 1u
#define LIBRARY_VERSION_SIZE 2u

/*
 * An entry of eUICC-Mandatory-AIDs (clause 8.2.1, page 23): "When an AID is present in the Profile
 * header and not known by the eUICC, the installation of the Profile Package shall be aborted with the
 * status code "lib-not-supported". When the version is not compatible with the versions supported by
 * the eUICC" the same. The libraries this card knows are the resident libraries (the runtime's table,
 * urdos_applet_rt_library_version: among them uicc.toolkit 1.9, uicc.access 1.2), as a profile's own
 * load files link to them: compatible when the major version numbers are equal, and the minor version
 * the load file imports is less than or equal to the minor version of the resident library; a
 * profile's load files come after its header, and another owner's are no library of its set. The
 * version is the major then the minor octet. An installation given no applet runtime knows none.
 */
static urdos_der_verdict header_library(urdos_install *install, const urdos_der_event *event)
{
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (event->depth == 3u) {
        if (event->kind != URDOS_DER_ENTER || event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        install->library_part = LIBRARY_AID;
        install->library_known = false;
        return URDOS_DER_GO;
    }
    if (URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT || event->kind == URDOS_DER_ENTER) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* A member past the two the module has: "invalid-parameter" (clause 7.3); one out of order or missing: the format's. */
    if (number > LIBRARY_VERSION) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (number != install->library_part) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (event->kind != URDOS_DER_VALUE) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (number == LIBRARY_AID) {
        if (event->size < LIBRARY_AID_MIN || event->size > LIBRARY_AID_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        install->library_known = install->apps.rt != NULL &&
                                 urdos_applet_rt_library_version(event->data, (uint8_t)event->size, &install->library_major, &install->library_minor);
        install->library_part = LIBRARY_VERSION;
        return URDOS_DER_GO;
    }
    if (event->size != LIBRARY_VERSION_SIZE) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (!install->library_known || event->data[0] != install->library_major || event->data[1] > install->library_minor) {
        return urdos_pkg_give_up(install, URDOS_PE_LIB_NOT_SUPPORTED);
    }
    install->library_part = LIBRARY_VERSION + 1u;
    return URDOS_DER_GO;
}

/* Inside one of the three lists of the header. */
static urdos_der_verdict header_list(urdos_install *install, const urdos_der_event *event)
{
    if (event->kind == URDOS_DER_LEAVE) {
        if (event->depth == 2u) {
            install->list = LIST_NONE;
        }
        /* An entry of eUICC-Mandatory-AIDs without its version (both members are not OPTIONAL). */
        if (event->depth == 3u && install->list == HEADER_E_UICC_MANDATORY_AIDS && install->library_part != LIBRARY_VERSION + 1u) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        return URDOS_DER_GO;
    }
    if (install->list == HEADER_E_UICC_MANDATORY_SERVICES) {
        uint32_t number = URDOS_DER_NUMBER(event->tag);

        /* Each service is a NULL under its own context tag, in the order of the module. */
        if (event->kind != URDOS_DER_VALUE || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT || event->length != 0u ||
            (install->any_entry && number <= install->last_entry)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        install->any_entry = true;
        install->last_entry = (number < 0xFFu) ? (uint8_t)number : 0xFFu;
        /*
         * "not supported or not known by the eUICC": the installation is aborted, feature-not-supported or for a runtime
         * environment runtime-not-supported (clause 8.11). UX-97: javacard is asked of by packages without an application
         * too; it is read over here, and the first PE-Application ends the installation (core/src/pkg_app.c).
         */
        if (!urdos_saip_service_built(number) && number != SERVICE_APPLET_RT) {
            return urdos_pkg_give_up(install, (number == SERVICE_MULTOS) ? URDOS_PE_RUNTIME_NOT_SUPPORTED
                                                                         : URDOS_PE_FEATURE_NOT_SUPPORTED);
        }
        return URDOS_DER_GO;
    }
    if (install->list == HEADER_IOT_OPTIONS) {
        /* "pix OCTET STRING (SIZE (7..11))", the one member of IotOptions, under the first automatic tag. */
        if (event->depth != 3u || event->kind != URDOS_DER_VALUE || event->tag != URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u) || install->any_entry) {
            return urdos_pkg_give_up(install, (event->depth == 3u && URDOS_DER_FORM(event->tag) == URDOS_DER_CONTEXT &&
                                               URDOS_DER_NUMBER(event->tag) != 0u) ? URDOS_PE_INVALID_PARAMETER : URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (event->size < URDOS_INSTALL_PIX_MIN || event->size > URDOS_INSTALL_PIX_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        install->any_entry = true;
        memcpy(install->header.pix, event->data, event->size);
        install->header.pix_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    }
    if (install->list == HEADER_E_UICC_MANDATORY_GFSTELIST) {
        if (event->kind == URDOS_DER_ENTER || event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OBJECT_IDENTIFIER)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        /* An identifier too long to come whole is none of Annex B. */
        if (event->kind != URDOS_DER_VALUE) {
            return urdos_pkg_give_up(install, URDOS_PE_TEMPLATE_NOT_SUPPORTED);
        }
        return header_template(install, event);
    }
    /* The libraries a profile needs, an entry a SEQUENCE of the aid and its version. */
    return header_library(install, event);
}

/* The bits of UICCCapability by name (clause 8.2.2). */
enum {
#define X(NAME, BIT) CAPABILITY_##NAME = BIT,
    URDOS_SAIP_CAPABILITY_TABLE(X)
#undef X
    CAPABILITY_BITS
};

/*
 * connectivityParameters: SGP.02 v4.2 Table 93 (TCA v3.4.1 clause 8.2.1), one TLV or several: 'A0' SMS and 'A2' CAT_TP passed
 * over, 'A1' of SGP.32 v1.3 clause 2.4.4 (Table 2, page 18) read: "The Comprehension Required (CR) bit of the tags SHALL be
 * set to zero". Kept whole (urdos_install_connectivity); one that does not read is bad-values, which ends a header (8.11).
 */
static bool connectivity_reads(const uint8_t *data, size_t len)
{
    size_t at = 0u;
    urdos_der_item outer;

    if (len == 0u) {
        return false;
    }
    while (at < len) {
        uint16_t object_at = 0u;
        urdos_ctlv object;
        urdos_ctlv_status read = URDOS_CTLV_OK;

        if (urdos_der_in_next(data, len, &at, &outer) != URDOS_DER_IN_ITEM) {
            return false;
        }
        if (outer.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u) || outer.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 2u)) {
            continue;
        }
        if (outer.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)) {
            return false;
        }
        /* The COMPREHENSION-TLVs through the card's one reader of them (urdos/ctlv.h, TS 101 220 v19 clause 7.1). */
        while (read == URDOS_CTLV_OK) {
            read = urdos_ctlv_next(outer.value, (uint16_t)outer.length, &object_at, &object);
            if (read == URDOS_CTLV_OK && object.cr) {
                return false;
            }
        }
        if (read != URDOS_CTLV_END) {
            return false;
        }
    }
    return true;
}

static urdos_der_verdict header_connectivity(urdos_install *install, const urdos_der_event *event)
{
    if (event->kind != URDOS_DER_VALUE || event->size > URDOS_INSTALL_CONNECTIVITY_MAX || !connectivity_reads(event->data, event->size)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    memcpy(install->header.connectivity, event->data, event->size);
    install->header.connectivity_len = (uint16_t)event->size;
    /*
     * SGP.32 v1.3 clause 2.4.4: the value, gathered whole above, kept for the
     * slot being installed (urdos/connectivity.h), checked as Tables 2 and 3
     * have them; what it refuses is a bad value, no room a memory failure.
     */
    if (install->apps.platform != NULL) {
        urdos_platform_error kept = urdos_connectivity_from_header(install->apps.platform, install->apps.slot, event->data, event->size);

        if (kept == URDOS_PLATFORM_ERR_PARAMETER) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (kept != URDOS_PLATFORM_OK) {
            return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
        }
    }
    return URDOS_DER_GO;
}

static urdos_der_verdict header_event(urdos_install *install, const urdos_der_event *event)
{
    uint32_t number = URDOS_DER_NUMBER(event->tag);
    uint32_t value = 0;

    if (event->depth > 2u || event->kind == URDOS_DER_LEAVE) {
        return header_list(install, event);
    }
    /* A long value comes in pieces; its member was looked at with the first. */
    if (event->kind == URDOS_DER_PIECE && event->at != 0u) {
        return URDOS_DER_GO;
    }
    /* "unknown tags following those tags defined": the code is invalid-parameter (clause 7.3), which ends a header (clause 8.11). */
    if ((URDOS_DER_FORM(event->tag) & 0xC0u) != URDOS_DER_CONTEXT || number >= HEADER_MEMBERS) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    /* The members of a SEQUENCE come in the order of its definition, each once. */
    if (!header_member_form((uint8_t)number, URDOS_DER_FORM(event->tag)) || (install->any_member && number <= install->last_member)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    install->any_member = true;
    install->last_member = (uint8_t)number;
    install->members_seen = (uint16_t)(install->members_seen | (1u << number));
    switch (number) {
    case HEADER_MAJOR_VERSION:
        /* A value that comes in pieces is longer than any number of the module. */
        if (event->kind != URDOS_DER_VALUE || !urdos_der_unsigned(event->data, event->size, UINT8_MAX_VALUE, &value)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        if (!urdos_saip_major_taken(value)) {
            return urdos_pkg_give_up(install, URDOS_PE_UNSUPPORTED_PROFILE_VERSION);
        }
        return URDOS_DER_GO;
    case HEADER_MINOR_VERSION:
        /* "only informative": what a newer minor version adds is met where it stands. */
        if (event->kind != URDOS_DER_VALUE || !urdos_der_unsigned(event->data, event->size, UINT8_MAX_VALUE, &value)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        install->minor = (uint8_t)value;
        return URDOS_DER_GO;
    case HEADER_PROFILE_TYPE:
        if (event->length == 0u || event->length > PROFILE_TYPE_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        return URDOS_DER_GO;
    case HEADER_ICCID:
        /*
         * "not used by the eUICC" in a full profile; "For IoT Minimal Profiles, the eUICC shall use this value as the
         * default content for EF ICCID" (page 20), so it is kept. Its size is the module's.
         */
        if (event->length != ICCID_SIZE || event->kind != URDOS_DER_VALUE) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(install->header.iccid, event->data, ICCID_SIZE);
        return URDOS_DER_GO;
    case HEADER_POL:
        /* For the cards of the M2M architecture; any other "should ignore its value". */
        return URDOS_DER_GO;
    case HEADER_CONNECTIVITY_PARAMETERS:
        return header_connectivity(install, event);
    case HEADER_E_UICC_MANDATORY_SERVICES:
    case HEADER_E_UICC_MANDATORY_GFSTELIST:
    case HEADER_E_UICC_MANDATORY_AIDS:
        install->list = (uint8_t)number;
        install->any_entry = false;
        return URDOS_DER_GO;
    default:
        /*
         * iotOptions: "If this data element is present and the eUICC does not support the IoT Minimal Profile, the
         * installation of the Profile Package shall be aborted with the status code set to "feature-not-supported""
         * (page 23). Its one member, pix, follows.
         */
        if (!urdos_saip_capability_built(CAPABILITY_IOTMINIMAL) || event->kind != URDOS_DER_ENTER) {
            return urdos_pkg_give_up(install, (event->kind != URDOS_DER_ENTER) ? URDOS_PE_INVALID_REQUEST_FORMAT : URDOS_PE_FEATURE_NOT_SUPPORTED);
        }
        install->list = (uint8_t)number;
        install->any_entry = false;
        return URDOS_DER_GO;
    }
}

static urdos_der_verdict header_ends(urdos_install *install)
{
    uint16_t needed = 0;

    /* IotOptions has pix and nothing else, of 7 to 11 octets: the profile is an IoT Minimal Profile (clause 7.5). */
    if ((install->members_seen & (1u << HEADER_IOT_OPTIONS)) != 0u) {
        if (install->header.pix_len == 0u) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        install->header.iot = true;
    }

#define X(NAME, FORM, NUMBER, OPTIONAL) \
    if (!(OPTIONAL)) {                  \
        needed = (uint16_t)(needed | (1u << NUMBER)); \
    }
    URDOS_SAIP_HEADER_TABLE(X)
#undef X
    if ((install->members_seen & needed) != needed) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    install->phase = PHASE_ELEMENTS;
    return URDOS_DER_GO;
}

/* ---- every other element ---- */

static urdos_der_verdict pe_header_event(urdos_install *install, const urdos_der_event *event)
{
    uint32_t number = URDOS_DER_NUMBER(event->tag);
    uint32_t value = 0;

    if (event->kind == URDOS_DER_LEAVE) {
        element_fact fact = fact_of(install->element);

        if (!install->identified) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        install->part = PART_BODY;
        install->header_place = install->place;
        /*
         * "For Full Profiles, the Profile header shall not include the iotOptions. PE-IoT and PE-OPT-IoT are not
         * allowed"; in an IoT Minimal Profile "PE-MF is not allowed" (clauses 7.4 and 7.5, page 14): an order of PEs the
         * format does not have (invalid-request-format, which the table lets the card abort with).
         */
        if ((install->element == URDOS_SAIP_ELEMENT_MF && install->header.iot) ||
            ((install->element == URDOS_SAIP_ELEMENT_IOT || install->element == URDOS_SAIP_ELEMENT_OPT_IOT) && !install->header.iot)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (install->element == URDOS_SAIP_ELEMENT_UNKNOWN) {
            /*
             * A tag ProfileElement does not have: "EXTENSIBILITY IMPLIED ... When an eUICC encounters one
             * of these unknown values, it shall report either an error or a warning using the code
             * "invalid-parameter"" (clause 7.3, page 14; "This status code shall be used when the eUICC
             * encounters an unknown tag inside a PE", clause 8.11). An error when the element is
             * mandated; else a warning, and the element is passed over, as a PE of a newer version of the
             * format. A reserved alternative the module has stays pe-not-supported (ELEMENT_RFU2 to 5).
             */
            if (install->mandated) {
                return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
            }
            urdos_pkg_warn(install, URDOS_PE_INVALID_PARAMETER);
            install->passing = true;
        } else if (!fact.built && !urdos_pkg_answer(install, fact.lacking)) {
            return URDOS_DER_STOP;
        }
        urdos_pkg_files_element(install);
        urdos_pkg_secrets_element(install);
        urdos_pkg_sd_element(install);
        if (!urdos_pkg_app_element(install)) {
            return URDOS_DER_STOP;
        }
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_ENTER || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT || number >= PE_HEADER_MEMBERS) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (install->any_member && number <= install->last_member) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    install->any_member = true;
    install->last_member = (uint8_t)number;
    if (number == PE_HEADER_MANDATED) {
        if (event->length != 0u) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        install->mandated = true;
        return URDOS_DER_GO;
    }
    /* A value that comes in pieces is longer than any number of the module. */
    if (event->kind != URDOS_DER_VALUE || !urdos_der_unsigned(event->data, event->size, UINT15_MAX_VALUE, &value)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    install->identification = (uint16_t)value;
    install->identified = true;
    return URDOS_DER_GO;
}

/*
 * PE-NonStandard (clause 8.9, pages 64 and 65): "content that can only be processed by specific eUICCs ... either a
 * proprietary element or content standardised in a specification after eUICC creation", told apart by issuerID. This
 * card is issued by no one whose content it knows: the table's "PE-not-supported" (C), so a mandated one aborts and
 * any other is a warning and passed over (clause 8.11, page 68). Its members are read in their order first: an issuerID
 * that is no OBJECT IDENTIFIER is a structure "badly formatted".
 */
enum { NON_STANDARD_ISSUER = 1u, NON_STANDARD_CONTENT = 2u };

static urdos_der_verdict non_standard_event(urdos_install *install, const urdos_der_event *event)
{
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    if (event->depth != 2u || event->kind == URDOS_DER_LEAVE) {
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_PIECE && event->at != 0u) {
        return URDOS_DER_GO;
    }
    if (event->kind == URDOS_DER_ENTER || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT ||
        (number != NON_STANDARD_ISSUER && number != NON_STANDARD_CONTENT)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if ((install->any_member && number <= install->last_member) || (!install->any_member && number != NON_STANDARD_ISSUER)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    install->any_member = true;
    install->last_member = (uint8_t)number;
    if (number == NON_STANDARD_CONTENT) {
        return URDOS_DER_GO;
    }
    /* An OBJECT IDENTIFIER's last subidentifier ends with an octet whose b8 is 0 (ITU-T X.690 (02/2021) clause 8.19.2). */
    if (event->kind != URDOS_DER_VALUE || event->size == 0u || (event->data[event->size - 1u] & 0x80u) != 0u) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* The issuer is none this card knows. The answer passes over the content when the installation goes on. */
    return urdos_pkg_answer(install, URDOS_PE_PE_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
}

static urdos_der_verdict element_begins(urdos_install *install, const urdos_der_event *event)
{
    uint32_t number = URDOS_DER_NUMBER(event->tag);

    install->element = URDOS_SAIP_ELEMENT_UNKNOWN;
    install->part = PART_START;
    install->list = LIST_NONE;
    install->any_member = false;
    install->mandated = false;
    install->identified = false;
    install->passing = false;
    /* Nothing follows the end element. */
    if (install->phase == PHASE_ENDED || event->kind != URDOS_DER_ENTER) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (URDOS_DER_FORM(event->tag) == URDOS_DER_CONTEXT_CONSTRUCTED) {
        switch (number) {
#define X(NAME, NUMBER)                    \
    case NUMBER:                           \
        install->element = (uint8_t)NUMBER; \
        break;
            URDOS_SAIP_ELEMENT_TABLE(X)
#undef X
        default:
            break;
        }
    }
    /* The profile header is the first element and comes once. */
    if ((install->phase == PHASE_HEADER) != (install->element == URDOS_SAIP_ELEMENT_HEADER)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    return URDOS_DER_GO;
}

static urdos_der_verdict element_ends(urdos_install *install)
{
    if (install->element == URDOS_SAIP_ELEMENT_HEADER) {
        return header_ends(install);
    }
    /* An element without its header: there is nothing to tell whether it is mandated. */
    if (install->part != PART_BODY) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (install->passing) {
        return URDOS_DER_GO;
    }
    switch (install->element) {
    case URDOS_SAIP_ELEMENT_END:
        /*
         * An IoT Minimal Profile's codes the package did not give: the default PIN1 of the MF and of the ADF USIM, and
         * ADM1 at random and blocked (clause 8.5.1, page 53), made before the PINs every directory names are looked for.
         */
        if (install->header.iot && !urdos_pkg_iot_codes(install)) {
            return URDOS_DER_STOP;
        }
        /* A directory still waiting for a PIN it names: the end element is where that is said (clause 8.11). */
        if (!urdos_pkg_pins_complete(install)) {
            return URDOS_DER_STOP;
        }
        /*
         * The BER-TLV EFs hold objects one after the other and nothing else ("The eUICC should
         * reject the content if the parameters are not following the constraints ... on the SET
         * DATA command", clause 8.3.5, the File type), whichever element wrote them.
         */
        if (urdos_bertlv_files_check(install->fs) != URDOS_BERTLV_OK) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        /* EF UMPC: all of it but the operator's time-out is the card's to say (clause 8.3.5, and Annex A for the MF template). */
        if (!urdos_umpc_settle(install->fs, install->features)) {
            return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
        }
        /*
         * EF UST and EF IST: a service this build lacks is cleared, whichever element made or
         * last wrote the table ("not supported (and not indicated as required)"; a required one
         * was refused at the header), and that is a feature-not-supported of the element that
         * made or last wrote it (clause 8.3.5, page 45; clause 8.11).
         */
        if (!services_settle(install)) {
            return URDOS_DER_STOP;
        }
        install->phase = PHASE_ENDED;
        return URDOS_DER_GO;
    case URDOS_SAIP_ELEMENT_GENERIC_FILE_MANAGEMENT:
        return urdos_pkg_generic_ends(install);
    case URDOS_SAIP_ELEMENT_PIN_CODES:
        return urdos_pkg_pin_ends(install);
    case URDOS_SAIP_ELEMENT_PUK_CODES:
        return urdos_pkg_puk_ends(install);
    case URDOS_SAIP_ELEMENT_AKA_PARAMETER:
        return urdos_pkg_aka_ends(install);
    case URDOS_SAIP_ELEMENT_SECURITY_DOMAIN:
        return urdos_pkg_sd_ends(install);
    case URDOS_SAIP_ELEMENT_RFM:
        return urdos_pkg_rfm_ends(install);
    case URDOS_SAIP_ELEMENT_APPLICATION:
        return urdos_pkg_app_ends(install);
    case URDOS_SAIP_ELEMENT_NON_STANDARD:
        /* One that names no issuer at all is one this card cannot process either (an issuer it read was answered). */
        if (!install->any_member) {
            install->place = install->header_place;
            return urdos_pkg_answer(install, URDOS_PE_PE_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
        }
        return URDOS_DER_GO;
    default:
        break;
    }
    return urdos_pkg_template_element(install->element) ? urdos_pkg_template_ends(install) : URDOS_DER_GO;
}

static urdos_der_verdict on_event(void *context, const urdos_der_event *event)
{
    urdos_install *install = context;

    if (install->phase == PHASE_OVER) {
        return URDOS_DER_STOP;
    }
    install->place = event->offset;
    if (event->depth == 1u) {
        return (event->kind == URDOS_DER_LEAVE) ? element_ends(install) : element_begins(install, event);
    }
    if (install->element == URDOS_SAIP_ELEMENT_HEADER) {
        return header_event(install, event);
    }
    if (install->part == PART_START) {
        /* Every element begins with its header under the first tag of its SEQUENCE (clause 8.1.3). */
        if (event->tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        install->part = PART_PE_HEADER;
        return URDOS_DER_GO;
    }
    if (install->part == PART_PE_HEADER) {
        return pe_header_event(install, event);
    }
    if (install->passing) {
        return (event->kind == URDOS_DER_ENTER) ? URDOS_DER_SKIP : URDOS_DER_GO;
    }
    switch (install->element) {
    case URDOS_SAIP_ELEMENT_GENERIC_FILE_MANAGEMENT:
        return urdos_pkg_generic_event(install, event);
    case URDOS_SAIP_ELEMENT_PIN_CODES:
        return urdos_pkg_pin_event(install, event);
    case URDOS_SAIP_ELEMENT_PUK_CODES:
        return urdos_pkg_puk_event(install, event);
    case URDOS_SAIP_ELEMENT_AKA_PARAMETER:
        return urdos_pkg_aka_event(install, event);
    case URDOS_SAIP_ELEMENT_SECURITY_DOMAIN:
        return urdos_pkg_sd_event(install, event);
    case URDOS_SAIP_ELEMENT_RFM:
        return urdos_pkg_rfm_event(install, event);
    case URDOS_SAIP_ELEMENT_APPLICATION:
        return urdos_pkg_app_event(install, event);
    case URDOS_SAIP_ELEMENT_NON_STANDARD:
        return non_standard_event(install, event);
    default:
        break;
    }
    if (urdos_pkg_template_element(install->element)) {
        return urdos_pkg_template_event(install, event);
    }
    /* The end element has its header and nothing else (clause 8.10). */
    return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
}

/* ---- the installation as a whole ---- */

static void begin(urdos_install *install, urdos_fs *fs, bool in_place)
{
    memset(install, 0, sizeof(*install));
    install->in_place = in_place;
    urdos_der_begin(&install->der);
    install->fs = fs;
    install->features = &urdos_build_features;
    install->phase = PHASE_HEADER;
    install->element = URDOS_SAIP_ELEMENT_UNKNOWN;
    install->list = LIST_NONE;
    urdos_pkg_files_begin(install);
    urdos_pkg_secrets_begin(install);
    urdos_pkg_sd_begin(install);
    urdos_pkg_app_begin(install);
    install->tx = urdos_tx_of(&install->own_tx, fs);
    /* An installation is one transaction of the storage its file system is on, unless the transactions are the caller's. */
    if (!in_place && !urdos_tx_begin(install->tx)) {
        /* "In case the eUICC aborts the Profile installation, it shall return an "offset"" (clause 8.11, page 67): 0, as no PE was read. */
        install->place = 0u;
        note(install, URDOS_PE_MEMORY_FAILURE, true);
        install->report.aborted = true;
        install->phase = PHASE_OVER;
    }
}

void urdos_install_begin(urdos_install *install, urdos_fs *fs)
{
    begin(install, fs, false);
}

void urdos_install_begin_in_place(urdos_install *install, urdos_fs *fs)
{
    begin(install, fs, true);
}

bool urdos_install_feed(urdos_install *install, const uint8_t *data, size_t len)
{
    bool fed;

    if (install->phase == PHASE_OVER) {
        return false;
    }
    fed = urdos_der_feed(&install->der, data, len, on_event, install);
    if (!fed) {
        /* What is not DER is a structure "badly formatted"; the place is where the reading stopped. */
        install->place = install->der.element_at;
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* Ended inside the reader: the value it was putting together, a key's perhaps, goes too. */
    if (install->phase == PHASE_OVER) {
        urdos_wipe(install->der.whole, sizeof(install->der.whole));
    }
    return fed;
}

bool urdos_install_finish(urdos_install *install)
{
    if (install->phase == PHASE_OVER) {
        return install->report.installed;
    }
    /* A package that stops short of its end element, or inside an element, is not a package. */
    if (install->phase != PHASE_ENDED || !urdos_der_between(&install->der)) {
        install->place = install->der.element_at;
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        urdos_wipe(install->der.whole, sizeof(install->der.whole));
        return false;
    }
    install->phase = PHASE_OVER;
    forget_secrets(install);
    urdos_wipe(install->der.whole, sizeof(install->der.whole));
    if (!install->in_place && !urdos_tx_commit(install->tx)) {
        /* The offset of an abort (clause 8.11, page 67): PE-End's own beginning, the element whose processing failed. */
        install->place = 0u;
        note(install, URDOS_PE_MEMORY_FAILURE, true);
        install->report.aborted = true;
        return false;
    }
    /* "the eUICC shall not indicate any identification of a PE" with ok. */
    note(install, URDOS_PE_OK, false);
    install->report.installed = true;
    return true;
}

const urdos_install_report *urdos_install_result(const urdos_install *install)
{
    return &install->report;
}

/* ---- the answer in DER (clause 8.11) ---- */

/* PEStatus and EUICCResponse by name. */
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) STATUS_##NAME = NUMBER,
    URDOS_SAIP_PE_STATUS_TABLE(X)
#undef X
    STATUS_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) RESPONSE_##NAME = NUMBER,
    URDOS_SAIP_RESPONSE_TABLE(X)
#undef X
    RESPONSE_MEMBERS
};

/* A non-negative INTEGER in the fewest octets, under a context tag. Returns the octets written. */
static size_t put_unsigned(uint8_t *out, uint8_t number, uint32_t value)
{
    uint8_t octets[5] = { 0x00u, (uint8_t)(value >> 24), (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value };
    size_t first = 0;

    while (first < 4u && octets[first] == 0x00u && (octets[first + 1u] & 0x80u) == 0u) {
        first++;
    }
    out[0] = (uint8_t)(URDOS_DER_CONTEXT | number);
    out[1] = (uint8_t)(5u - first);
    memcpy(&out[2], &octets[first], 5u - first);
    return 2u + (5u - first);
}

/* A length of DER: one octet below 128, '81' and one up to 255 (every length here is below 256). */
static size_t put_length(uint8_t *out, size_t length)
{
    if (length < 0x80u) {
        out[0] = (uint8_t)length;
        return 1u;
    }
    out[0] = 0x81u;
    out[1] = (uint8_t)length;
    return 2u;
}

/* One PEStatus (clause 8.11), its members in the order of the module. */
static size_t put_status(uint8_t *out, const urdos_pe_status *entry)
{
    size_t size = 2u;

    size += put_unsigned(&out[size], STATUS_STATUS, entry->status);
    if (entry->identified) {
        size += put_unsigned(&out[size], STATUS_IDENTIFICATION, entry->identification);
    }
    if (entry->with_additional) {
        size += put_unsigned(&out[size], STATUS_ADDITIONAL_INFORMATION, entry->additional);
    }
    if (entry->with_offset) {
        size += put_unsigned(&out[size], STATUS_OFFSET, entry->offset);
    }
    out[0] = (uint8_t)(URDOS_DER_UNIVERSAL_CONSTRUCTED | URDOS_DER_SEQUENCE);
    out[1] = (uint8_t)(size - 2u);
    return size;
}

/* "<n> further warnings not listed": the statusMessage of the last EUICCResponse when warnings were counted only. */
static size_t put_message(uint8_t *out, uint16_t dropped)
{
    static const char TAIL[] = " further warnings not listed";
    uint8_t digits[5];
    size_t count = 0;
    size_t at = 2u;

    do {
        digits[count++] = (uint8_t)('0' + (dropped % 10u));
        dropped = (uint16_t)(dropped / 10u);
    } while (dropped != 0u && count < sizeof(digits));
    while (count != 0u) {
        out[at++] = digits[--count];
    }
    memcpy(&out[at], TAIL, sizeof(TAIL) - 1u);
    at += sizeof(TAIL) - 1u;
    out[0] = (uint8_t)(URDOS_DER_CONTEXT | RESPONSE_STATUS_MESSAGE);
    out[1] = (uint8_t)(at - 2u);
    return at;
}

size_t urdos_install_response(const urdos_install *install, uint8_t *out, size_t max)
{
    const urdos_install_report *report = &install->report;
    uint8_t list[URDOS_INSTALL_PER_RESPONSE * URDOS_INSTALL_STATUS_MAX];
    uint8_t message[2u + URDOS_INSTALL_MESSAGE_MAX];
    size_t at = 0;
    uint8_t first = 0;

    do {
        uint8_t last = (uint8_t)(((unsigned)report->count - first > URDOS_INSTALL_PER_RESPONSE) ? first + URDOS_INSTALL_PER_RESPONSE : report->count);
        bool closing = last == report->count;
        size_t used = 0;
        size_t extra = 0;
        size_t total;
        uint8_t head[3];
        size_t head_len;

        for (uint8_t i = first; i < last; i++) {
            used += put_status(&list[used], &report->status[i]);
        }
        /* The flag "shall be present in the last EUICCResponse sent by the eUICC"; so is what was only counted. */
        if (closing && report->warnings_dropped != 0u) {
            extra = put_message(message, report->warnings_dropped);
        }
        total = 1u + ((used < 0x80u) ? 1u : 2u) + used + ((closing && report->aborted) ? 2u : 0u) + extra;
        head[0] = (uint8_t)(URDOS_DER_UNIVERSAL_CONSTRUCTED | URDOS_DER_SEQUENCE);
        head_len = 1u + put_length(&head[1], total);
        if (max - at < head_len + total) {
            return 0;
        }
        memcpy(&out[at], head, head_len);
        at += head_len;
        out[at++] = (uint8_t)(URDOS_DER_CONTEXT_CONSTRUCTED | RESPONSE_PE_STATUS);
        at += put_length(&out[at], used);
        memcpy(&out[at], list, used);
        at += used;
        if (closing && report->aborted) {
            out[at++] = (uint8_t)(URDOS_DER_CONTEXT | RESPONSE_PROFILE_INSTALLATION_ABORTED);
            out[at++] = 0x00u;
        }
        memcpy(&out[at], message, extra);
        at += extra;
        first = last;
    } while (first < report->count);
    return at;
}

bool urdos_install_connectivity(const urdos_install *install, const uint8_t **data, size_t *len)
{
    if (install->header.connectivity_len == 0u) {
        return false;
    }
    *data = install->header.connectivity;
    *len = install->header.connectivity_len;
    return true;
}
