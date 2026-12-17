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
 * UrdOS: the interpreter of a profile package. The format is the TCA eUICC Profile Package
 * specification v3.4.1 ("the format" below): a package is a run of profile elements in DER
 * (clause 7.1). It arrives in pieces of any size, a piece ends anywhere, and it is read as it
 * comes: nothing of it is kept but what the element at hand needs.
 *
 * Two layers. The reader below knows DER and nothing of the format. The installation on it
 * knows the elements, writes the file system inside one transaction and keeps the status list
 * the format has as its answer (clause 8.11).
 */
#ifndef URDOS_PACKAGE_H
#define URDOS_PACKAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/features.h"
#include "urdos/fs.h"
#include "urdos/tx.h"
#include "urdos/sd.h"
#include "urdos/saip_schema.h"
#include "urdos/services.h"
#include "urdos/applet_rt.h"

/* ---- the DER reader ---- */

/* A tag: the class and form bits of the first identifier octet in the top byte, the tag number below. */
typedef uint32_t urdos_der_tag;
#define URDOS_DER_TAG(form, number) ((((uint32_t)(form)) << 24) | (uint32_t)(number))
#define URDOS_DER_FORM(tag) ((uint8_t)((tag) >> 24))
#define URDOS_DER_NUMBER(tag) ((tag) & 0x00FFFFFFu)
#define URDOS_DER_IS_CONSTRUCTED(tag) ((URDOS_DER_FORM(tag) & 0x20u) != 0u)

#define URDOS_DER_UNIVERSAL 0x00u
#define URDOS_DER_UNIVERSAL_CONSTRUCTED 0x20u
#define URDOS_DER_APPLICATION_CONSTRUCTED 0x60u
#define URDOS_DER_CONTEXT 0x80u
#define URDOS_DER_CONTEXT_CONSTRUCTED 0xA0u
#define URDOS_DER_PRIVATE 0xC0u

/* Universal tag numbers that the format's module leaves untagged somewhere (ITU-T X.680 (02/2021) clause 8.4, Table 1). */
#define URDOS_DER_INTEGER 2u
#define URDOS_DER_OBJECT_IDENTIFIER 6u
#define URDOS_DER_OCTET_STRING 4u
#define URDOS_DER_SEQUENCE 16u

/* How deep the reader follows constructed values. The format's own nesting ends at 6; what is deeper is not entered. */
#define URDOS_DER_DEPTH 8u
/* A primitive value up to this size is handed over whole, a longer one in the pieces it arrives in. */
#define URDOS_DER_WHOLE 255u

typedef enum {
    URDOS_DER_ENTER = 1, /* a constructed value begins; the answer says whether to go into it */
    URDOS_DER_LEAVE,     /* a constructed value that was gone into has ended */
    URDOS_DER_VALUE,     /* a primitive value, whole */
    URDOS_DER_PIECE      /* a part of a primitive value longer than URDOS_DER_WHOLE */
} urdos_der_kind;

typedef struct urdos_der_event {
    uint8_t kind;  /* urdos_der_kind */
    uint8_t depth; /* 1 for a value that stands by itself in the stream */
    urdos_der_tag tag;
    uint32_t length; /* of the whole value */
    const uint8_t *data;
    uint32_t size; /* bytes at data: the whole value, or this piece */
    uint32_t at;   /* a piece: where in the value it begins */
    bool last;     /* a piece: the value ends with it */
    /*
     * Where the value begins, tag included, counted from the first octet of the value at depth 1
     * that it is in. The same however the stream is cut into pieces.
     */
    uint32_t offset;
} urdos_der_event;

typedef enum {
    URDOS_DER_GO = 0, /* go on; for a constructed value: into it */
    URDOS_DER_SKIP,   /* a constructed value: pass over it, no event of it follows */
    URDOS_DER_STOP    /* give up; the reader takes nothing more */
} urdos_der_verdict;

typedef enum {
    URDOS_DER_FINE = 0,
    URDOS_DER_BAD_TAG,    /* a tag number not in its shortest form (ITU-T X.690 (02/2021) clause 8.1.2.4), or beyond 21 bits */
    URDOS_DER_BAD_LENGTH, /* the indefinite form, a length not in its shortest form, or beyond 32 bits (ITU-T X.690 (02/2021) clause 10.1) */
    URDOS_DER_OVERRUN,    /* a value that ends after the value it is in */
    URDOS_DER_TOO_DEEP,
    URDOS_DER_STOPPED     /* the sink said stop */
} urdos_der_error;

typedef urdos_der_verdict urdos_der_sink(void *context, const urdos_der_event *event);

typedef struct urdos_der {
    struct {
        urdos_der_tag tag;
        uint32_t left; /* content not read yet */
        uint32_t at;   /* where it began */
    } open[URDOS_DER_DEPTH];
    uint8_t depth;
    uint8_t state;
    uint8_t error; /* urdos_der_error */
    uint8_t form;
    uint8_t octets; /* of a long tag number read so far, or of a long length still to come */
    bool first;     /* the next octet is the first of a long length */
    urdos_der_tag tag;
    uint32_t number;
    uint32_t length;
    uint32_t done;
    uint32_t element_at; /* bytes read since the first octet of the value at depth 1 */
    uint32_t value_at;   /* of them, before the value being read began */
    uint8_t whole[URDOS_DER_WHOLE];
} urdos_der;

void urdos_der_begin(urdos_der *der);
/* Read on. False once the reader has given up (urdos_der_error says why); it then takes nothing more. */
bool urdos_der_feed(urdos_der *der, const uint8_t *data, size_t len, urdos_der_sink *sink, void *context);
/* Whether the stream stands between two values of depth 1: the only place where it may end. */
bool urdos_der_between(const urdos_der *der);
/* An INTEGER that the module bounds by 0 and max, in its shortest form (X.690 clause 8.3.2). */
bool urdos_der_unsigned(const uint8_t *value, uint32_t size, uint32_t max, uint32_t *out);

/* ---- the installation ---- */

/* PEStatus.status (clause 8.11): the named values, whole. */
typedef enum {
#define X(NAME, VALUE) URDOS_PE_##NAME = VALUE,
    URDOS_SAIP_STATUS_TABLE(X)
#undef X
} urdos_pe_status_code;

typedef struct urdos_pe_status {
    uint16_t status;
    uint16_t identification; /* of the element, when it had been read */
    bool identified;
    bool with_offset;
    bool with_additional; /* additional-information (clause 8.11): e.g. which of GBA and MBMS the card lacks */
    uint8_t additional;
    uint32_t offset; /* bytes from the beginning of the element to the beginning of what the status is about */
} urdos_pe_status;

/*
 * C30: every warning is reported. "The eUICC response may contain several "PEStatus" ... The eUICC may also
 * send several "EUICCResponse" when there is something to report on a specific PE even if the installation
 * process is not aborted" (TCA v3.4.1 clause 8.11, pages 65 and 66), and SGP.22 v2.7's simaResponse
 * "contains (multiple) 'EUICCResponse'". The statuses go into EUICCResponses of URDOS_INSTALL_PER_RESPONSE
 * each, a further one when one is full; the last ends with the status the installation ends with. A warning
 * a PE gave already (the same status and identification) is that PE's report and is not repeated. What the
 * room of a ProfileInstallationResult cannot carry (URDOS_INSTALL_RESPONSE_MAX) is counted and said in the
 * last EUICCResponse's statusMessage ("can be used in order to give additional information").
 */
#define URDOS_INSTALL_PER_RESPONSE 8u
#define URDOS_INSTALL_RESPONSES 2u
#define URDOS_INSTALL_WARNINGS (URDOS_INSTALL_PER_RESPONSE * URDOS_INSTALL_RESPONSES - 1u)
/* statusMessage: UTF8String (SIZE (2..64)) (clause 8.11). */
#define URDOS_INSTALL_MESSAGE_MAX 64u

typedef struct urdos_install_report {
    urdos_pe_status status[URDOS_INSTALL_WARNINGS + 1u];
    uint8_t count;
    uint16_t warnings_dropped; /* warnings past the ones kept: counted, and said in the statusMessage */
    bool aborted;   /* profileInstallationAborted */
    bool installed; /* the last status is ok and the profile is committed */
} urdos_install_report;

/*
 * One PEStatus at its largest: its header (2), then each member an INTEGER under its tag with the leading zero DER asks
 * for where its top bit is set: status up to 40959 (5), identification a UInt15 (4), additional-information a UInt8 (4),
 * offset a UInt31 (6) (clause 8.11).
 */
#define URDOS_INSTALL_STATUS_MAX 21u
/* One EUICCResponse: '30' and 'A0' with lengths of up to two octets, and its statuses. */
#define URDOS_INSTALL_ONE_RESPONSE_MAX (3u + 3u + URDOS_INSTALL_PER_RESPONSE * URDOS_INSTALL_STATUS_MAX)
/*
 * The EUICCResponses one after the other, and in the last one profileInstallationAborted ('81 00') and the
 * statusMessage ('82', a length and its text).
 */
#define URDOS_INSTALL_RESPONSE_MAX (URDOS_INSTALL_RESPONSES * URDOS_INSTALL_ONE_RESPONSE_MAX + 2u + 2u + URDOS_INSTALL_MESSAGE_MAX)

/*
 * What this build has of the format. Each table is whole: a row the build lacks is in it as
 * lacking, and the installation answers it with the status the format has for that.
 */
bool urdos_saip_major_taken(uint32_t major);
/* A service of the header's list, by its tag number there; false also for a number the module does not have. */
bool urdos_saip_service_built(uint32_t number);
/*
 * A bit of UICCCapability (clause 8.2.2), which names what the eUICC supports in the words the header's list of
 * services has for what a profile needs: the same switches. False also for a bit the type does not have.
 */
bool urdos_saip_capability_built(uint32_t bit);
/* A template, by the last arcs of its identifier: 2.23.143.1.2.<arc>[.<version>], version 1 for none. */
bool urdos_saip_template_built(uint32_t arc, uint32_t version);

/*
 * X(element, cells): the table of clause 8.11, whole: which status an element may answer with
 * and what follows. One letter per status, in the order of the table's columns, which is the
 * order of URDOS_SAIP_STATUS_TABLE:
 *   '-'  not in the table for this element
 *   '*'  allowed; the installation goes on
 *   'A'  the installation is aborted
 *   'C'  aborted when the element is mandated; otherwise a warning, and the element is skipped
 *   'c'  as 'C', and only on a card without the feature the element is for (note 1 of the table)
 *   '2'  aborted when the element is mandated; otherwise it "should" be aborted
 *   'O'  the card may abort
 * The columns are read from the page as printed (its text in the library has lost them);
 * tests/saip_status_table.py holds each row to the cells the library's text has for it.
 */
#define URDOS_SAIP_VERDICT_TABLE(X)             \
    X(HEADER, "*-AAAAAAAAA-A")                  \
    X(MF, "*-A2AO2--A---")                      \
    X(CD, "*-A2AO2--ACA-")                      \
    X(TELECOM, "*-A2AO2--ACA-")                 \
    X(USIM, "*cA2AO2--CCA-")                    \
    X(OPT_USIM, "*cA2AO2--CC--")                \
    X(GSM_ACCESS, "*cA2AO2--CCA-")              \
    X(PHONEBOOK, "*cA2AO2--CCA-")               \
    X(DF_5GS, "*cA2AO2--CCA-")                  \
    X(DF_SAIP, "*cA2AO2--CCA-")                 \
    X(DF_SNPN, "*cA2AO2--CCA-")                 \
    X(DF_5GPROSE, "*cA2AO2--CCA-")              \
    X(IOT, "*AA2AO2--ACA-")                     \
    X(OPT_IOT, "*AA2AO2--CCA-")                 \
    X(ISIM, "*cA2AO2--CCA-")                    \
    X(OPT_ISIM, "*cA2AO2--CC--")                \
    X(CSIM, "*cA2AO2--CCA-")                    \
    X(OPT_CSIM, "*cA2AO2--CC--")                \
    X(EAP, "*cA2AO2--CCA-")                     \
    X(GENERIC_FILE_MANAGEMENT, "*-A2AO2---CA-") \
    X(AKA_PARAMETER, "*cA2-AA---A--")           \
    X(CDMA_PARAMETER, "*cA2-AA---A--")          \
    X(PIN_CODES, "*-A2-AA----A-")               \
    X(PUK_CODES, "*-A2-AA------")               \
    X(SECURITY_DOMAIN, "*-A2AAA---C--")         \
    X(APPLICATION, "*-A2AO222-C--")             \
    X(RFM, "*-A2-AA---C--")                     \
    X(NON_STANDARD, "*CA2AO222-CA-")            \
    X(END, "*-A-A------A-")

/* The cell of that table for an element (by its tag number in ProfileElement) and a status; '-' also for what is in neither. */
char urdos_saip_verdict(uint32_t element, uint32_t status);

/* ---- what an installation keeps while it reads the elements that make files ---- */

/* The longest filling or repeat pattern a profile can give (ProprietaryInfo, clause 8.3.2). */
#define URDOS_INSTALL_PATTERN_MAX 200u
/* Directories one template has (the telecom template has eight), and applications one profile has. */
#define URDOS_INSTALL_DIRECTORIES 8u
#define URDOS_INSTALL_APPLICATIONS 8u
/* The longest path the module has (filePath and linkPath, clause 8.3.2): four file identifiers. */
#define URDOS_INSTALL_PATH_MAX 8u

/* The file control parameters a profile gives for one file (Fcp, clause 8.3.2), as they stood in the package. */
typedef struct urdos_install_fcp {
    uint16_t seen; /* its members, by their place in the module */
    uint8_t last;
    bool any;
    uint8_t descriptor[4];
    uint8_t descriptor_len;
    uint16_t fid;
    uint8_t name[URDOS_DF_NAME_MAX];
    uint8_t name_len;
    uint8_t lcs;
    uint8_t arr[3];
    uint8_t arr_len;
    uint32_t size;
    uint8_t pins[URDOS_PIN_REFS_MAX];
    uint8_t pin_count;
    uint8_t sfi_len; /* shortEFID: no octet says the file has no SFI */
    uint8_t sfi;
    uint8_t proprietary_seen; /* the members of proprietaryEFInfo */
    uint8_t proprietary_last;
    bool proprietary_any;
    uint8_t special;
    uint8_t pattern_len;
    uint8_t pattern[URDOS_INSTALL_PATTERN_MAX];
    uint32_t max_size;    /* maximumFileSize of a BER-TLV file, when proprietary_seen has it */
    uint8_t file_details; /* fileDetails of a BER-TLV file, when proprietary_seen has it */
    uint8_t link[URDOS_INSTALL_PATH_MAX];
    uint8_t link_len;
} urdos_install_fcp;

typedef struct urdos_install_files {
    urdos_node application;      /* the application the last usim or isim element made, and which of the two */
    uint8_t application_element;
    urdos_node pin_context;      /* the first directory the last element with one made: where the next PIN codes go (clause 8.5.1) */
    urdos_node first_directory;  /* of the element being read */
    bool made_mf;                /* the element being read made the MF: its PIN codes come after it */
    /* The applications by the identifier a profile gives each for the length of the installation (Fcp.fileID of an ADF). */
    struct {
        uint16_t fid;
        urdos_node node;
    } applications[URDOS_INSTALL_APPLICATIONS];
    uint8_t application_count;
    /* A template element: the template, the file at hand, and the directories of the template made so far. */
    uint8_t template_index;
    bool template_known;
    bool os_files_answered; /* the files of GBA or MBMS this card does not make: answered once per element */
    uint16_t row;      /* the file of the member being read */
    uint16_t next_row; /* the first file not dealt with yet */
    struct {
        uint16_t row;
        urdos_node node; /* URDOS_NODE_NONE: named and not made (a link the card does not make) */
    } directories[URDOS_INSTALL_DIRECTORIES];
    uint8_t directory_count;
    /* One "File" (Figure 2 of clause 8.3.2), and one run of generic file management (clause 8.3.5). */
    uint8_t stage;
    bool in_fcp;
    bool in_proprietary;
    bool lost;           /* the file at hand was not made: what is meant for it goes nowhere */
    uint16_t next_fid;
    urdos_node directory; /* generic file management: the current directory; URDOS_NODE_NONE inside one that was not made */
    urdos_node file;      /* the last file made */
    uint32_t file_size;
    uint32_t pointer;     /* where the next content goes in it */
    urdos_install_fcp fcp;
    /*
     * An IoT Minimal Profile's ADF USIM, made by PE-IoT (the PIN context after it,
     * and what PE-OPT-IoT is for), and its MF when PUK or PIN codes made it before
     * PE-IoT (TCA v3.4.1 clauses 8.5.1 and 8.5.2: "right after the Profile header").
     */
    urdos_node iot_usim;
    bool mf_early;
} urdos_install_files;

/* The SSIM's EAP-AKA' parameters a profile can give and the card keeps (urdos/ssim.h has the object). */
#define URDOS_INSTALL_NETWORK_NAME_MAX 200u
#define URDOS_INSTALL_KDFS_MAX 8u

/* What an installation keeps while it reads PIN codes, PUK codes and the parameters of an authentication algorithm. */
typedef struct urdos_install_secrets {
    /* One PINConfiguration or PUKConfiguration (clauses 8.5.1 and 8.5.2) as it stands in the package. */
    uint8_t seen;
    uint8_t last;
    bool any;
    uint8_t reference;
    uint8_t unblock;
    uint8_t attributes;
    uint8_t attempts;
    uint8_t value[URDOS_PIN_VALUE_SIZE];
    uint8_t made;           /* PINs or PUKs the element at hand has made */
    bool codes_for_context; /* the directory that is the PIN context now has had its PIN codes */
    bool puk_codes;         /* the profile's PUK codes have come */
    /* Directories whose PIN status template named a PIN that was not there when they were made, by the element that made each. */
    struct {
        urdos_node node;
        uint16_t identification;
    } waiting[16];
    uint8_t waiting_count;
    /* PE-AKAParameter (clause 8.4.2) as it stands in the package. */
    uint8_t choice; /* 0: none yet; else the alternative of algoConfiguration, counted from 1 */
    uint8_t inner_seen;
    uint8_t inner_last;
    bool inner_any;
    uint8_t algorithm;
    uint8_t options;
    uint8_t key[32];
    uint8_t key_len;
    uint8_t opc[32];
    uint8_t opc_len;
    uint8_t rotation[5];
    uint8_t xoring[80];
    uint8_t auth_max[3];
    uint8_t keccak;
    uint8_t rules[13];    /* sqnOptions, sqnDelta, sqnAgeLimit */
    uint8_t numbers[192]; /* sqnInit: 32 numbers of 6 octets */
    uint8_t number_count;
    uint8_t source[URDOS_DF_NAME_MAX];
    uint8_t source_len;
    bool auth_max_given; /* a profile has one authCounterMax */
    urdos_node with_parameters[URDOS_INSTALL_APPLICATIONS];
    uint8_t with_parameters_count;
    /*
     * ssimParameters of PE-AKAParameter (clause 8.4.2, page 48): networkName, "Used for comparison with
     * AT_KDF_INPUT", and keyDerivationFunctions, "AT_KDF values as defined in RFC 9048" (default {'01'}).
     */
    bool ssim_given;
    uint8_t ssim_member; /* the member of ssimParameters last read, by position */
    uint8_t name_len;
    bool name_given;
    uint8_t name[URDOS_INSTALL_NETWORK_NAME_MAX];
    uint8_t kdf_count;
    uint8_t kdfs[URDOS_INSTALL_KDFS_MAX];
} urdos_install_secrets;

/* PE-SecurityDomain and PE-RFM (TCA v3.4.1 clauses 8.6 and 8.8) as they stand in the package (core/src/pkg_sd.c). */
typedef struct urdos_install_order {
    /* The members of one SEQUENCE so far: the position of the last one, and the positions seen. */
    bool any;
    uint8_t last;
    uint16_t seen;
} urdos_install_order;

#define URDOS_INSTALL_SD_VALUE_MAX 261u
#define URDOS_INSTALL_SD_PENDING_MAX 300u

typedef struct urdos_install_sd {
    uint8_t sd_count; /* security domains made so far: the first is the MNO-SD */
    uint8_t rfm_count;
    /* The element's members, those of the instance, key object or ADF access, those of a key component. */
    urdos_install_order order[3];
    uint8_t member;  /* the element's member the reader is inside, by its position; 0xFF for none */
    uint8_t entries; /* entries of the SEQUENCE OF the reader is inside: key objects, key components, TARs */
    uint8_t keys;
    /* The instance of a security domain. */
    uint8_t aid[URDOS_SD_AID_MAX];
    uint8_t aid_len;
    uint8_t privileges[3];
    uint8_t life_cycle;
    bool instance_done;
    /* One KeyObject. */
    uint8_t key_id;
    uint8_t key_version;
    uint8_t counter[URDOS_SD_COUNTER];
    uint8_t components;
    urdos_sd_key key;
    /*
     * Wiring: a KeyObject of RSA or ECC components (TCA v3.4.1 clause 8.6.3, "keyCompontents"),
     * gathered whole into a key record of urdos/sd.h (a component of 256 octets comes in pieces), with
     * its keyUsageQualifier and keyAccess; `gathering` while a component's keyData goes on in pieces.
     */
    urdos_sd_record record;
    urdos_sd_key_attributes attr;
    bool gathering;
    uint64_t counters_given; /* the key versions of the element whose counter a key gave, by bit ('01' to '3F') */
    /*
     * A value of sdPersoData or of processData gathered from its pieces (a STORE DATA command: 5 octets of header, 255 of
     * data, Le), and the processData of the instance, kept until the domain is made at the instance's end: each command
     * its two octets of length and its octets.
     */
    uint8_t value[URDOS_INSTALL_SD_VALUE_MAX];
    uint16_t value_len;
    uint8_t pending[URDOS_INSTALL_SD_PENDING_MAX];
    uint16_t pending_len;
    /* The instance's member the reader is inside (its processData or applicationParameters), its extradite AID, and
     * what its UICC Toolkit Application specific parameters give the domain as a receiving application. */
    uint8_t inner;
    uint8_t extradite[URDOS_SD_AID_MAX];
    uint8_t extradite_len;
    uint8_t msl_len;
    uint8_t msl[URDOS_SD_MSL_MAX];
    uint8_t tar_count;
    uint8_t tars[URDOS_SD_TARS][3];
    /* One PE-RFM. */
    urdos_rfm rfm;
    uint8_t rfm_sd_aid[URDOS_SD_AID_MAX];
    uint8_t rfm_sd_len;
} urdos_install_sd;

/*
 * PE-Application (TCA v3.4.1 clause 8.7) as it stands in the package (core/src/pkg_app.c): the members of
 * its ApplicationLoadPackage (clause 8.7.2) so far, and where its loadBlockObject is kept while it comes.
 */
typedef struct urdos_install_app {
    uint8_t last;       /* the position of the last member of the element (1 loadBlock, 2 instanceList), 0 for none */
    uint8_t member;     /* loadBlock's member the reader is inside, by position; 0xFF for none */
    uint8_t seen;       /* loadBlock's members, by bit of their positions */
    uint8_t aid_len;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t sd_aid_len;
    uint8_t sd_aid[URDOS_APPLET_AID_MAX];
    bool hash_given;
    uint8_t hash_len;   /* 32 for SHA-256, 20 for SHA-1 */
    uint8_t hash[32];
    uint32_t size;      /* loadBlockObject's octets */
    uint32_t staged;
    uint32_t at;        /* where they are kept in the profile's package area */
    /*
     * A315, clause 8.7.3: the ApplicationInstance of instanceList being read. Its members come over
     * several commands; what INSTALL needs is kept until the first processData string or the
     * instance's end, where the instance is made (urdos_applet_rt_install, in the runtime's third
     * space); after that the room of the install parameters holds one processData string at a time.
     */
    bool passing; /* the rest of the element is passed over (a warning the installation goes on after) */
    /*
     * The installation has no applet runtime (the image tool, a card without one).
     * The element is answered runtime-not-supported at the first thing in it that
     * is not an instance of the resident ARA (a load block, an applet instance),
     * or at its end when it made none: such an instance needs no runtime.
     */
    bool no_runtime;
    bool ara_now; /* the ApplicationInstance being read names the resident ARA's load file */
    bool ara_any; /* the element made an instance of the resident ARA */
    struct {
        uint8_t member;      /* the position (URDOS_SAIP_INSTANCE_TABLE) of the last member read; 0xFF for none */
        uint8_t inner;       /* the constructed member the reader is inside, by position; 0xFF for none */
        uint8_t inner_member;/* the position of the last member read inside it; 0xFF for none */
        uint16_t seen;       /* the members read, by bit of their positions */
        bool made;           /* the instance is installed */
        bool personalised;   /* a processData string reached its processData */
        bool ara;            /* An instance of the resident ARA (core/src/ara_install.c), made */
        uint8_t ara_index;   /* its index (urdos/ara.h) on the profile's file system */
        uint16_t instance;   /* its id once made */
        uint8_t elf_len;
        uint8_t elf[URDOS_APPLET_AID_MAX];
        uint8_t module_len;
        uint8_t module[URDOS_APPLET_AID_MAX];
        uint8_t aid_len;
        uint8_t aid[URDOS_APPLET_AID_MAX];
        uint8_t sd_len;
        uint8_t sd[URDOS_APPLET_AID_MAX];
        uint8_t privileges[3];
        uint8_t life_cycle;
        bool quota_given;
        bool volatile_given;
        uint32_t quota;
        uint32_t volatile_quota;
        uint8_t implicit_count;
        uint8_t implicit[4];
        uint8_t provider_len;
        uint8_t provider[16];
        uint16_t data_len;   /* the processData string gathered so far */
        union {
            struct {
                uint8_t c9_len;
                uint8_t c9[127];
                uint16_t ea_len; /* the 'EA' value INSTALL takes: '80', '81', '82' each with one octet of length */
                uint8_t ea[240];
            } p;
            uint8_t data[261]; /* a processData string: a STORE DATA command whole, at most a short APDU's octets */
        } u;
    } instance;
} urdos_install_app;

/*
 * What an installation needs to load the application of a PE-Application, given by the card for a download
 * (urdos_sd_load_install_apps, core/src/sd_load.c): the platform, the profile's slot, the applet runtime (urdos/applet_rt.h).
 * No platform or no runtime: the element is answered runtime-not-supported.
 */
struct urdos_platform;
struct urdos_card;
typedef struct urdos_install_apps {
    /* The card, whose runtime makes an ApplicationInstance in a third space. */
    struct urdos_card *card;
    struct urdos_platform *platform;
    uint16_t slot;
    urdos_applet_rt *rt;
} urdos_install_apps;

/*
 * What the profile header gives the elements after it (TCA v3.4.1 clause 8.2.1, pages 19 to 23). The
 * connectivityParameters "as defined in GSMA in [GS RPT], in table 93, not including '3A07' DGI", the
 * content of SGP.32 v1.3 clause 2.4.4's DGI '3A07' (Table 2, page 18: the 'A1' TLV of comprehension
 * TLVs), are read here and kept for the card to keep with the profile (urdos_install_connectivity).
 */
#define URDOS_INSTALL_PIX_MIN 7u
#define URDOS_INSTALL_PIX_MAX 11u
#define URDOS_INSTALL_ICCID_SIZE 10u
#define URDOS_INSTALL_CONNECTIVITY_MAX 255u

typedef struct urdos_install_header {
    bool iot; /* an IoT Minimal Profile: the header has iotOptions (clause 7.5) */
    uint8_t pix_len;
    uint8_t pix[URDOS_INSTALL_PIX_MAX];
    uint8_t iccid[URDOS_INSTALL_ICCID_SIZE];
    uint16_t connectivity_len; /* 0: none given */
    uint8_t connectivity[URDOS_INSTALL_CONNECTIVITY_MAX];
} urdos_install_header;

/*
 * Random octets for what the format has the card make at random (ADM1 of an IoT Minimal Profile, clause 8.5.1, page
 * 53), given by the card for a download (urdos_card_random inside the command). NULL: the image tool, which has none.
 */
typedef bool urdos_install_random(void *ctx, uint8_t *out, size_t len);

typedef struct urdos_install {
    urdos_der der;
    urdos_fs *fs;
    /*
     * The platform's file system when the card has one (set after the begin, NULL otherwise): a security domain whose
     * AID is a domain's there, the ISD-A's, is refused (no component of a profile is the ISD-A).
     */
    const urdos_fs *platform_fs;
    /* The transaction the installation is: the storage's owner's, or its own for a storage that holds this one file system. */
    urdos_tx *tx;
    urdos_tx own_tx;
    bool in_place; /* the transactions are the caller's (urdos_install_begin_in_place) */
    /* What the card says of itself where a profile leaves that to it (EF UMPC); urdos_build_features unless the port sets other ones after urdos_install_begin. */
    const urdos_features *features;
    urdos_install_report report;
    uint8_t phase;
    uint8_t element; /* the tag number of the element being read; URDOS_SAIP_ELEMENT_UNKNOWN for one the module does not have */
    uint8_t part;    /* where in the element the reader stands */
    uint8_t list;    /* the member of the profile header the reader is inside */
    uint8_t last_member;
    uint8_t last_entry;
    bool any_member;
    bool any_entry;
    /* An entry of eUICC-Mandatory-AIDs: its members so far, and the resident version of its aid, if any. */
    uint8_t library_part;
    bool library_known;
    uint8_t library_major;
    uint8_t library_minor;
    bool mandated;
    bool identified;
    bool passing; /* the rest of the element is passed over */
    uint16_t identification;
    uint16_t members_seen; /* of the profile header, by tag number */
    uint8_t minor;
    uint32_t place; /* where in the element the part being looked at begins */
    urdos_install_files files;
    urdos_install_secrets secrets;
    urdos_install_sd sd;
    urdos_install_app app;
    urdos_install_apps apps;
    urdos_install_header header;
    uint32_t header_place; /* where the PE header of the element being read began: the place of an answer it alone gets */
    urdos_install_random *random;
    void *random_ctx;
    /*
     * URDOS_ARA_SCRATCH octets (urdos/ara.h) for the rules an instance of the resident ARA stores
     * from its processData; the card's (its ARA scratch) for a download, the image tool's own.
     * NULL: such an instance is refused memory-failure. Set after the begin, as platform_fs is.
     */
    uint8_t *ara_scratch;
    /* The element that made or last wrote each service table, for the feature-not-supported of PE-End (clause 8.3.5). */
    urdos_service_writers service_writers;
} urdos_install;

/* Tag numbers of ProfileElement by name, and a value for a tag the module does not have. */
enum {
#define X(NAME, NUMBER) URDOS_SAIP_ELEMENT_##NAME = NUMBER,
    URDOS_SAIP_ELEMENT_TABLE(X)
#undef X
    URDOS_SAIP_ELEMENT_UNKNOWN = 0xFF
};

/*
 * One installation: begin, the package in pieces, finish. Everything between begin and finish
 * is one transaction of the file system: a package that is given up for any reason, and one
 * whose last piece never comes, leaves nothing behind.
 */
void urdos_install_begin(urdos_install *install, urdos_fs *fs);
/*
 * The same into a place: a profile's file system on its slice (urdos/platform.h), in as many transactions as the caller
 * makes, because a download is many commands. The installation begins, commits and aborts nothing; every piece is fed
 * inside a transaction of the caller's. What makes the profile whole or absent is its record: it says "installing"
 * until the caller, on a finish that succeeded, changes it in the transaction of the last piece; a profile found
 * "installing" at power-on is dropped (urdos_platform_recover), and on a failure the caller drops it at once.
 */
void urdos_install_begin_in_place(urdos_install *install, urdos_fs *fs);
/* False once the installation has been given up; what is left of the package need not be handed over. */
bool urdos_install_feed(urdos_install *install, const uint8_t *data, size_t len);
/*
 * The package has ended. A package that ended with its end element and nothing after it is
 * committed and the answer ends with the status ok; any other is given up. True for installed.
 */
bool urdos_install_finish(urdos_install *install);
const urdos_install_report *urdos_install_result(const urdos_install *install);
/*
 * The answer as the format's EUICCResponses in DER (clause 8.11), one after the other as simaResponse "contains
 * (multiple) 'EUICCResponse'" (SGP.22 v2.7 clause 2.5.6). Its length, or 0 when max is too small.
 */
size_t urdos_install_response(const urdos_install *install, uint8_t *out, size_t max);
/*
 * The profile header's connectivityParameters, as they stood in it (the content of DGI '3A07', checked as SGP.32 v1.3
 * Table 2 has it), for the card to keep with the profile it installs. False when the header had none.
 */
bool urdos_install_connectivity(const urdos_install *install, const uint8_t **data, size_t *len);

#endif
