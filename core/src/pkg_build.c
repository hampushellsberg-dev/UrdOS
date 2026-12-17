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
 * UrdOS: what this build has of the profile package format (TCA eUICC Profile Package v3.4.1).
 * The lists are whole against the generated tables of urdos/saip_schema.h: a row that is
 * missing here does not compile. A line with 0 says why.
 */
#include "urdos/package.h"

/* ---- the services of a header's list (clause 8.2.1) ---- */
#define SERVICE_CONTACTLESS 0                    /* no SWP, no HCI */
#define SERVICE_USIM 1
#define SERVICE_ISIM 1
#define SERVICE_CSIM 0                           /* no CSIM application */
#define SERVICE_MILENAGE 1
#define SERVICE_TUAK128 1
#define SERVICE_CAVE 0                           /* the algorithm of the CSIM */
/* The services a profile's service tables depend on too take their switch from the feature table (urdos/features.h). */
#define SERVICE_GBA_USIM URDOS_HAS_AKA_GBA
#define SERVICE_GBA_ISIM URDOS_HAS_AKA_GBA
#define SERVICE_MBMS URDOS_HAS_AKA_MBMS
#define SERVICE_EAP 1                            /* The UICC EAP client of TS 102 310 v9.1, EAP-AKA and EAP-AKA' (core/src/eap.c) */
#define SERVICE_APPLET_RT 0                      /* no runtime yet */
#define SERVICE_MULTOS 0
#define SERVICE_MULTIPLE_USIM 0                  /* never run with two USIMs: not claimed */
#define SERVICE_MULTIPLE_ISIM 0
#define SERVICE_MULTIPLE_CSIM 0
#define SERVICE_TUAK256 1
#define SERVICE_USIM_TEST_ALGORITHM 1
#define SERVICE_BER_TLV URDOS_HAS_BER_TLV
#define SERVICE_DF_LINK 1                        /* DF links and shared PINs (core/src/pkg_files.c generic_df_link, pkg_secrets.c shared_codes) */
#define SERVICE_CAT_TP 0
#define SERVICE_GET_IDENTITY 1
#define SERVICE_PROFILE_A_X25519 1
#define SERVICE_PROFILE_B_P256 1
#define SERVICE_SUCI_CALCULATOR_API 0            /* an API of the runtime */
#define SERVICE_DNS_RESOLUTION 0
#define SERVICE_SCP11AC 0
#define SERVICE_SCP11C_AUTHORIZATION_MECHANISM 0
#define SERVICE_S16MODE 0
#define SERVICE_EAKA URDOS_HAS_EAKA             /* EF eAKA's enhanced SQN calculation, f5** */
#define SERVICE_SUCI_NSWO URDOS_HAS_SUCI_NSWO     /* the NSWO context is left out */
#define SERVICE_NETWORK_ID URDOS_HAS_NETWORK_ID   /* the NID in a SUCI NAI */
#define SERVICE_COAP 0
#define SERVICE_GBAU_API 0
#define SERVICE_UIR5_GPRO_SE URDOS_HAS_PROSE_UIR /* the UICC's 5G ProSe usage information reporting (K's) */
#define SERVICE_SSIM_EAP_TLS 0                   /* no TLS 1.3 on the card for EAP-TLS (core/src/pkg_install.c, PE-SSIM-EAPTLSParameters) */
#define SERVICE_SSIM_EAP_AKA_PRIME 1             /* The SSIM with EAP-AKA' (core/src/ssim.c) */
#define SERVICE_USAT_APP_PAIRING URDOS_HAS_USAT_PAIRING

/*
 * ---- UICCCapability (clause 8.2.2) ---- Each bit is the service of the same name; the
 * two the list of services has no member for are said here: bit 9 is reserved, and the
 * IoT Minimal Profile of clause 7.5, which this build installs (PE-IoT and PE-OPT-IoT).
 */
#define CAPABILITY_CONTACTLESS_SUPPORT SERVICE_CONTACTLESS
#define CAPABILITY_USIM_SUPPORT SERVICE_USIM
#define CAPABILITY_ISIM_SUPPORT SERVICE_ISIM
#define CAPABILITY_CSIM_SUPPORT SERVICE_CSIM
#define CAPABILITY_AKA_MILENAGE SERVICE_MILENAGE
#define CAPABILITY_AKA_CAVE SERVICE_CAVE
#define CAPABILITY_AKA_TUAK128 SERVICE_TUAK128
#define CAPABILITY_AKA_TUAK256 SERVICE_TUAK256
#define CAPABILITY_USIM_TEST_ALGORITHM SERVICE_USIM_TEST_ALGORITHM
#define CAPABILITY_RFU2 0
#define CAPABILITY_GBA_AUTHEN_USIM SERVICE_GBA_USIM
#define CAPABILITY_GBA_AUTHEN_ISIM SERVICE_GBA_ISIM
#define CAPABILITY_MBMS_AUTHEN_USIM SERVICE_MBMS
#define CAPABILITY_EAP_CLIENT SERVICE_EAP
#define CAPABILITY_APPLET_RT SERVICE_APPLET_RT
#define CAPABILITY_MULTOS SERVICE_MULTOS
#define CAPABILITY_MULTIPLE_USIM_SUPPORT SERVICE_MULTIPLE_USIM
#define CAPABILITY_MULTIPLE_ISIM_SUPPORT SERVICE_MULTIPLE_ISIM
#define CAPABILITY_MULTIPLE_CSIM_SUPPORT SERVICE_MULTIPLE_CSIM
#define CAPABILITY_BER_TLV_FILE_SUPPORT SERVICE_BER_TLV
#define CAPABILITY_DF_LINK_SUPPORT SERVICE_DF_LINK
#define CAPABILITY_CAT_TP SERVICE_CAT_TP
#define CAPABILITY_GET_IDENTITY SERVICE_GET_IDENTITY
#define CAPABILITY_PROFILE_A_X25519 SERVICE_PROFILE_A_X25519
#define CAPABILITY_PROFILE_B_P256 SERVICE_PROFILE_B_P256
#define CAPABILITY_SUCI_CALCULATOR_API SERVICE_SUCI_CALCULATOR_API
#define CAPABILITY_DNS_RESOLUTION SERVICE_DNS_RESOLUTION
#define CAPABILITY_SCP11AC SERVICE_SCP11AC
#define CAPABILITY_SCP11C_AUTHORIZATION_MECHANISM SERVICE_SCP11C_AUTHORIZATION_MECHANISM
#define CAPABILITY_S16MODE SERVICE_S16MODE
#define CAPABILITY_EAKA SERVICE_EAKA
#define CAPABILITY_IOTMINIMAL 1
#define CAPABILITY_SUCI_NSWO SERVICE_SUCI_NSWO
#define CAPABILITY_NETWORK_ID SERVICE_NETWORK_ID
#define CAPABILITY_COAP SERVICE_COAP
#define CAPABILITY_GBAU_API SERVICE_GBAU_API
#define CAPABILITY_UIR5_GPRO_SE SERVICE_UIR5_GPRO_SE
#define CAPABILITY_SSIM_EAP_TLS SERVICE_SSIM_EAP_TLS
#define CAPABILITY_SSIM_EAP_AKA_PRIME SERVICE_SSIM_EAP_AKA_PRIME
#define CAPABILITY_USAT_APP_PAIRING SERVICE_USAT_APP_PAIRING

bool urdos_saip_capability_built(uint32_t bit)
{
    switch (bit) {
#define X(NAME, BIT) \
    case BIT:        \
        return CAPABILITY_##NAME != 0;
        URDOS_SAIP_CAPABILITY_TABLE(X)
#undef X
    default:
        return false;
    }
}

bool urdos_saip_service_built(uint32_t number)
{
    switch (number) {
#define X(NAME, NUMBER) \
    case NUMBER:        \
        return SERVICE_##NAME != 0;
        URDOS_SAIP_SERVICE_TABLE(X)
#undef X
    default:
        return false;
    }
}

/*
 * ---- the major versions taken ---- 3 is the version of the text this
 * interpreter is written from. 2 is taken with it: the format lets a card support
 * several major versions (Annex F, clause 14.4), the tags of version 2 packages
 * are those of the version 3 module, and its templates are the identifiers
 * without a version arc. The text of version 2.3.1 is in the library; its
 * templates were read from it (tools/data/saip_templates_2.3.1.tsv).
 */
bool urdos_saip_major_taken(uint32_t major)
{
    return major == 2u || major == 3u;
}

/*
 * ---- the templates of Annex A, by the identifiers of Annex B ----
 * Which of them the build has is decided where its tables are made (tools/saip_templates.py),
 * and the reason for one it lacks stands beside it in the generated list.
 */
bool urdos_saip_template_built(uint32_t arc, uint32_t version)
{
#define X(NAME, ARC, VERSION, BUILT)        \
    if (arc == ARC && version == VERSION) { \
        return BUILT;                       \
    }
    URDOS_SAIP_TEMPLATE_TABLE(X)
#undef X
    return false;
}

/* ---- the status table of clause 8.11 ---- */

/* The elements the table has no row for, and the row each is answered by. */
#define VERDICT_ROW_SSIM "*cA2AO2--CCA-"                   /* as the ISIM: an application of its own */
#define VERDICT_ROW_SSIM_EAP_TLSPARAMETERS "*cA2-AA---A--" /* as the AKA parameters: what an application authenticates with */

char urdos_saip_verdict(uint32_t element, uint32_t status)
{
    const char *row = NULL;
    uint32_t column = 0;
    bool known = false;

#define X(NAME, VALUE)                 \
    if (!known && status != VALUE) {   \
        column++;                      \
    } else {                           \
        known = true;                  \
    }
    URDOS_SAIP_STATUS_TABLE(X)
#undef X
    if (!known) {
        return '-';
    }
    switch (element) {
#define X(NAME, CELLS)                 \
    case URDOS_SAIP_ELEMENT_##NAME:    \
        row = CELLS;                   \
        break;
        URDOS_SAIP_VERDICT_TABLE(X)
#undef X
    case URDOS_SAIP_ELEMENT_SSIM:
        row = VERDICT_ROW_SSIM;
        break;
    case URDOS_SAIP_ELEMENT_SSIM_EAP_TLSPARAMETERS:
        row = VERDICT_ROW_SSIM_EAP_TLSPARAMETERS;
        break;
    default:
        /* A reserved alternative and a tag the module does not have: the row of content that is not standardised. */
        return urdos_saip_verdict(URDOS_SAIP_ELEMENT_NON_STANDARD, status);
    }
    return row[column];
}
