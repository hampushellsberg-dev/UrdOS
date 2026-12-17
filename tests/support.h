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

/* UrdOS tests: a card on a reference image, and a run() that holds every answer against Table 10.16. */
#ifndef URDOS_TEST_SUPPORT_H
#define URDOS_TEST_SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "flash_model.h"
#include "internal.h"
#include "urdos/card.h"
#include "urdos/fs.h"
#include "urdos/store.h"

#define TEST_STORAGE_SIZE 16384u

typedef struct {
    uint8_t bytes[TEST_STORAGE_SIZE];
    urdos_storage api;
    bool refuse_writes;
    unsigned long writes;
} test_storage;

/* The files of the reference image, by name. */
typedef struct {
    urdos_node mf, iccid, dir, arr, pl, umpc;
    urdos_node usim, usim_arr, imsi, lf, cyclic, fdn, no_sfi, deactivated, deactivated_readable, big, sfi_file, ust, counter, one_way;
    urdos_node ad, df_5gs, routing, supi_nai, df_saip, suci_info; /* with TEST_IMAGE_SUCI */
    urdos_node gsm_access, kc, df_other, other_ef, never;
    urdos_node alone, df_alone, alone_ef, telecom_alone_link; /* not shareable: one channel at a time (clause 8.8) */
    urdos_node protected_lf; /* EF_LINEARFIXED of TS 102 230-2 v17.5 clauses 6.9.1.14 and 6.9.1.15 */
    urdos_node key_lf;       /* EF_LINEARFIXED of TS 102 230-2 v17.5 clause 6.7.6 */
    /* EF_TRANSPARENT of clauses 6.9.1.3 and 6.9.1.4, EF_LINEARFIXED and EF_CYCLIC of clauses 6.9.1.5 and 6.9.1.6 */
    urdos_node ef_trans_1, ef_linearfixed, ef_cyclic;
    urdos_node isim, isim_ef;
    urdos_node telecom, telecom_arr, phonebook, pbr, telecom_fdn_link;
    urdos_node ici;                    /* the cyclic EF of TS 102 230-2 v17.5 clause 6.6.3.2.4 */
    urdos_node isim_arr, domain, impu; /* the ISIM's files for clauses 6.6.3.2.2 and 6.6.3.2.3 */
    urdos_node ber_tlv, ber_tlv_info;  /* with TEST_IMAGE_BERTLV: EF_BER-TLV_1 and EF_BER-TLV_2 of TS 102 230-2 v17.5 clause 6.9.2 */
    urdos_node ber_tlv_admin;          /* with TEST_IMAGE_BERTLV: '6FF3', which ACTIVATE and DEACTIVATE FILE reach */
} test_tree;

extern test_storage test_store;
extern urdos_fs ref_fs;
extern test_tree tree;
extern urdos_card card;
/* The optional applications' RAM given to `c` as the build's options say (tests/support.c). */
void test_card_attach_applications(urdos_card *c);
extern uint8_t out[URDOS_RESPONSE_MAX + 2u];
extern size_t out_len;

void test_storage_reset(test_storage *storage, uint32_t size);
/* Build the reference image into test_store and mount it as ref_fs. */
void test_image_build(void);
/* A new reference image and a card on it, powered. */
void fresh(void);
/*
 * The same with a difference: no authentication parameters in either application, or the second
 * application under a name that is no 3GPP application.
 */
#define TEST_IMAGE_NO_KEYS 0x01u
#define TEST_IMAGE_FOREIGN_APPLICATION 0x02u
/* The MF and the USIM not shareable: the image of TS 102 230-2 v17.5 clause 6.6.8.5. */
#define TEST_IMAGE_MF_AND_USIM_ALONE 0x04u
/* EF.ARR under the MF, DF.TELECOM and the USIM not shareable: the image of clause 6.6.8.6, procedure 1. */
#define TEST_IMAGE_SOME_ALONE 0x08u
/*
 * The USIM with Milenage in the place of the test algorithm: K and OPc of test set 1 of 3GPP
 * TS 35.208 v19 clause 4.3, the constants of TS 35.206, the profile's default rules for sequence
 * numbers and an array of zeros. The ISIM keeps the test algorithm.
 */
#define TEST_IMAGE_MILENAGE 0x10u
#define TEST_MILENAGE_K "465b5ce8b199b49faa5f0a2ee238a6bc"
#define TEST_MILENAGE_OPC "cd63cb71954a9f4e48a5994e37a02baf"
/*
 * The USIM with Tuak: what test_image_tuak holds when the image is built, with the profile's
 * default rules for sequence numbers and an array of zeros. Unless a test sets another shape it
 * is K and TOPc of test set 1 of 3GPP TS 35.233 v19 clause 6.3: a key of 128 bits, a RES of 32
 * bits, one application of the permutation.
 */
#define TEST_IMAGE_TUAK 0x20u
#define TEST_TUAK_K "abababababababababababababababab"
#define TEST_TUAK_TOPC "bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff"
typedef struct {
    const char *key;    /* 16 or 32 bytes in hex */
    const char *topc;   /* 32 bytes in hex */
    uint8_t options;    /* algorithmOptions */
    uint8_t iterations; /* numberOfKeccak */
} test_tuak_shape;
extern test_tuak_shape test_image_tuak;
/*
 * Who holds which authentication parameters, for the tests of parameters mapped from another
 * application: with TEST_IMAGE_AKA_LAYOUT the image is built as test_image_aka says, in the
 * place of what the two flags above say. An ISIM with Milenage of its own has its own key.
 */
#define TEST_IMAGE_AKA_LAYOUT 0x40u
#define TEST_ISIM_MILENAGE_K "fec86ba6eb707ed08905757b1bb44b8f"
#define TEST_ISIM_MILENAGE_OPC "1006020f0a478bf6b699f15c062e42b3"
enum { TEST_AKA_TEST = 0, TEST_AKA_MILENAGE, TEST_AKA_TUAK, TEST_AKA_MAPPED };
typedef struct {
    uint8_t usim;                 /* one of the four; TEST_AKA_MAPPED: from the ISIM */
    uint8_t isim;                 /* TEST_AKA_MAPPED: from the USIM */
    uint8_t mapping_options;      /* mappingOptions of the mapped application */
    const uint8_t *mapping_rules; /* its own sqnOptions, sqnDelta, sqnAgeLimit (13 bytes), or NULL */
    const uint8_t *mapping_array; /* its own start values (192 bytes), or NULL */
    const uint8_t *source_array;  /* the start values of the application with the key, or NULL for zeros */
    const char *source_rules;     /* that application's rules, 13 bytes in hex, or NULL for the profile's defaults */
} test_aka_layout;
extern test_aka_layout test_image_aka;
/*
 * The card's seed for its random numbers: the image holds test_image_seed (32 bytes in hex)
 * unless TEST_IMAGE_NO_SEED says it holds none. The standard one is the seed of the first
 * sequence of tests/data/hmac_drbg_custom.inc, so that what a card without a source of noise
 * answers is known from the second implementation.
 */
#define TEST_IMAGE_NO_SEED 0x80u
#define TEST_SEED "98108a397e350a261fa303eb9ecf14c129acd2564b9da486d678cc0b39f2798f"
extern const char *test_image_seed;
/* The seed as the card's storage has it now: the platform's on a slice backing, else the one under the MF. False: none. */
bool test_stored_seed(uint8_t seed[32]);
/*
 * A power cut inside the card's start: the next power_cycle() arms the flash with it once the store and the platform
 * are mounted and before the card starts (urdos_card_set_platform, urdos_card_power_on), and clears it. The operations
 * of every start are counted from that point into test_start_ops.
 */
extern unsigned long test_start_cut;
extern cut_style test_start_style;
extern unsigned long test_start_ops;
/*
 * A USIM that computes its concealed identity: EF.UST of 19 bytes with services 27, 38, 124 and
 * 125, EF.AD with an MNC of two digits, DF.5GS '5FC0' with EF.Routing_Indicator '4F0A', and
 * DF.SAIP '5FD0' with EF.SUCI_Calc_Info_USIM '4F01' of 320 bytes, and EF.SUPI_NAI '4F09' of 260
 * bytes in DF.5GS. The files hold what test_image_routing, test_image_suci_info and
 * test_image_supi_nai say (hex; the null scheme, the digit 0 and nothing written unless a test
 * sets others). test_image_suci_shape leaves out or misshapes one of the files.
 */
#define TEST_IMAGE_SUCI 0x100u
/*
 * The generic BER-TLV EFs of TS 102 230-2 v17.5 clause 6.9.2 in the USIM, both shareable, READ and
 * UPDATE under PIN 01 (EF.ARR record 2): EF_BER-TLV_1 '6FF1', SFI '1C', a reserved file size of
 * 2048 octets and the objects of the initial conditions of clauses 6.9.2.1.2, 6.9.2.3.3 and
 * 6.9.2.4.3 ('81 02 01 02', 'A2 82 05 A0' with 1440 octets, '83 00'; 1450 octets in all), and
 * EF_BER-TLV_2 '6FF2', the EF_BER-TLV_INFO of clauses 6.9.2.1 and 6.9.2.2, 64 octets, empty. And
 * '6FF3', which no procedure has: 64 octets, empty, READ and UPDATE under PIN 2, DEACTIVATE and
 * ACTIVATE under ADM1 (record 8), so that a life cycle command can make it the current EF again.
 */
#define TEST_IMAGE_BERTLV 0x200u
/*
 * The profile's MNO-SD with an AES key set of key version 2 (key '01' TEST_RFM_KIC, '02' TEST_RFM_KID, tests/ota_reference.py's
 * KEYS[2]; checksums of 8 octets,
 * counter 0) and a DES one of key version 1, an RFM instance of the MF at TAR 'B0 01 20' and one of the USIM at
 * 'B0 01 40', both with full access and the minimum security level '02' (urdos/rfm.h): the store's receivers.
 */
#define TEST_IMAGE_RFM 0x400u
/*
 * On a slice backing: a platform of three slots, the image's profile in slot 0, the default file system in slot 1, and
 * in slot 2 a second profile, disabled, with an MF and its EF.ICCID alone (TEST_ICCID_SECOND). Both operational, no rule.
 */
#define TEST_IMAGE_SECOND_PROFILE 0x800u
/*
 * With TEST_IMAGE_RFM: the MNO-SD gets an SCP03 key set of key version '30' (TEST_SCP03_ENC, _MAC, _DEK, counter 0), and
 * the profile three supplementary domains 'A0 00 00 01 51 00 00 01' to '03': SELECTABLE, LOCKED ('8F') and INSTALLED.
 */
#define TEST_IMAGE_DOMAINS 0x1000u
#define TEST_MNO_SD "A000000151000000"
/*
 * What SELECT of the MNO-SD answers: '61 6C', its FCI's length; '61 4F' in a build without the applet runtime, whose
 * Card Recognition Data has no '65' and no '66' (register page UD-24). TEST_MNO_SD_FCI_LE is that length for GET RESPONSE.
 */
#if URDOS_APPLET_RUNTIME
#define TEST_MNO_SD_FCI_SW 0x616Cu
#define TEST_MNO_SD_FCI_LE "6C"
#else
#define TEST_MNO_SD_FCI_SW 0x614Fu
#define TEST_MNO_SD_FCI_LE "4F"
#endif
/*
 * GET DATA '66' of the MNO-SD: its data, 92 octets ('66 5A'), 63 without the applet runtime ('66 3D', UD-24); and how many
 * of its R-APDUs, '23' L data '90 00', fit whole in a response string of URDOS_SCP81_RESPONSE_MAX (1,024) octets before
 * the next is cut with '62 F1' (TS 102 226 v19 clause 5.2.1.1): ten of 96 octets, or fifteen of 67.
 */
#if URDOS_APPLET_RUNTIME
#define TEST_MNO_SD_GD66_LEN 92u
#define TEST_MNO_SD_GD66_WHOLE 10u
#else
#define TEST_MNO_SD_GD66_LEN 63u
#define TEST_MNO_SD_GD66_WHOLE 15u
#endif
#define TEST_SCP03_ENC "404142434445464748494A4B4C4D4E4F"
#define TEST_SCP03_MAC "505152535455565758595A5B5C5D5E5F"
#define TEST_SCP03_DEK "606162636465666768696A6B6C6D6E6F"
/*
 * With TEST_IMAGE_RFM and TEST_IMAGE_DOMAINS: the MNO-SD's SCP80 key set '02' gets a Key-DEK, key
 * '03', of 32 octets (TS 103 481 v16.6 clause 4.5.2: "a key set with a 32-byte AES DEK key"), and
 * the first supplementary domain an SCP03 key set '30' of its own (TEST_SSD_SCP03_ENC, _MAC, _DEK).
 */
#define TEST_IMAGE_SD_CMD 0x2000u
/*
 * A multi-verification capable UICC (TS 102 221 v18.4 clause 9.1). The universal PIN '11' in the MF
 * (TEST_UNIVERSAL_PIN, three attempts, its UNBLOCK PIN '02' TEST_UNIVERSAL_PUK of ten), enabled, listed
 * after '01' in the PS template of the MF and of every directory of both applications; PIN 1 enabled. The
 * USIM's EF.ARR has 16 records: 9 to 16 are 1 to 8 with key reference '01' replaced by '11', and every file
 * of the USIM references by SE (Table 9.0c): SE 01 its record r, SE 00 record r + 8 (TS 31.122 v18.6 clause
 * 8.3.2 CR2). Not with TEST_IMAGE_RFM, whose records 9 and 10 these would take, nor TEST_IMAGE_BERTLV.
 */
#define TEST_IMAGE_UNIVERSAL 0x4000u
#define TEST_UNIVERSAL_PIN "32323232FFFFFFFF"
#define TEST_UNIVERSAL_PUK "3434343434343434"
/* Sixteen object entries more, for the Data Store's parts and the key records STORE DATA and PUT KEY make. */
#define TEST_IMAGE_SD_PERSO 0x8000u /* 0x4000 is TEST_IMAGE_UNIVERSAL's */
/*
 * Room for the keys of TS 102 484 v11.2 and a USIM-RN beside the USIM
 * (tests/test_sc484.c makes them): 0x10000 (TEST_IMAGE_UNIVERSAL has 0x4000).
 */
#define TEST_IMAGE_SC484 0x10000u
/* Room for the objects of access rule applications, the ARA-M and ARA-Cs tests/test_ara.c makes (urdos/ara.h). */
#define TEST_IMAGE_ARA 0x20000u
/* Services 68 and 69 in the USIM's EF UST with EF GBABP, EF GBANL, EF MSK and EF MUK, and room for the
 * GBA object and the MUKs and MSKs of the MBMS security context (tests/test_mbms.c, its power cuts). */
#define TEST_IMAGE_MBMS 0x40000u
/*
 * A slice backing's platform made without the default file system, so that a card whose profile is
 * disabled starts with no file system mounted at all (core/src/card.c urdos_card_mount_current).
 */
#define TEST_IMAGE_NO_DEFAULT_FS 0x80000u
#define TEST_SD_DEK "C0C1C2C3C4C5C6C7C8C9CACBCCCDCECFD0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"
#define TEST_SSD_SCP03_ENC "707172737475767778797A7B7C7D7E7F"
#define TEST_SSD_SCP03_MAC "808182838485868788898A8B8C8D8E8F"
#define TEST_SSD_SCP03_DEK "909192939495969798999A9B9C9D9E9F"
#define TEST_ICCID_SECOND "98880221436587093 1F1"
#define TEST_SLOT_SECOND 2u
#define TEST_RFM_KIC "000102030405060708090A0B0C0D0E0F"
#define TEST_RFM_KID "101112131415161718191A1B1C1D1E1F"
#define TEST_BERTLV_RESERVED 2048u
#define TEST_BERTLV_INITIAL 1450u
/* The initial objects of EF_BER-TLV_1, into out (TEST_BERTLV_INITIAL octets). */
void test_bertlv_initial(uint8_t *objects);
typedef enum {
    TEST_SUCI_WHOLE = 0,
    TEST_SUCI_NO_5GS,          /* no DF.5GS */
    TEST_SUCI_NO_ROUTING,      /* DF.5GS without EF.Routing_Indicator */
    TEST_SUCI_ROUTING_RECORDS, /* '4F0A' is a linear fixed EF */
    TEST_SUCI_ROUTING_SHORT,   /* '4F0A' of one byte */
    TEST_SUCI_NO_SAIP,         /* no DF.SAIP */
    TEST_SUCI_NO_INFO,         /* DF.SAIP without EF.SUCI_Calc_Info_USIM */
    TEST_SUCI_INFO_RECORDS,    /* '4F01' is a linear fixed EF */
    TEST_SUCI_NO_AD,           /* no EF.AD */
    TEST_SUCI_AD_SHORT,        /* EF.AD of three bytes */
    TEST_SUCI_AD_RECORDS,      /* '6FAD' is a linear fixed EF */
    TEST_SUCI_IMSI_SHORT,      /* EF.IMSI of eight bytes */
    TEST_SUCI_SHAPES,
    /* Not a misshapen USIM: the other application has every file of the calculation as well, under the same identifiers. */
    TEST_SUCI_TWIN_IN_ISIM,
    /*
     * Nor this: the USIM of a subscriber whose SUPI is a NAI, as TS 31.102 v19.5 has it with service
     * 130: no EF.IMSI (clause 4.2.2, "this file shall not be available") and the length of the MNC 0
     * in EF.AD (clause 4.2.18). The other shapes keep both files.
     */
    TEST_SUCI_NAI_USIM
} test_suci_shape;
extern const char *test_image_routing;
extern const char *test_image_suci_info;
extern const char *test_image_supi_nai;
extern test_suci_shape test_image_suci_shape;
void fresh_with(unsigned options);

/*
 * The same image and card on another storage: the plain buffer, or the store on a flash model
 * whose erase unit is one page (as on the SAM3S4B) or sixteen (as on the Pico 2), or a slice of
 * that store (urdos/slice.h): the store's transaction is then an owner's, the file system's
 * storage is the slice, and the slice's table is kept in the store's first unit.
 */
typedef enum {
    TEST_ON_BUFFER = 0,
    TEST_ON_STORE_PAGE,
    TEST_ON_STORE_SECTOR,
    TEST_ON_SLICE_PAGE,
    TEST_ON_SLICE_SECTOR
} test_backing;
/* The storages with transactions, and those of them where the file system is on a slice. */
#define TEST_BACKINGS_STORED { TEST_ON_STORE_PAGE, TEST_ON_STORE_SECTOR, TEST_ON_SLICE_PAGE, TEST_ON_SLICE_SECTOR }
#define TEST_BACKINGS_STORED_COUNT 4u
const char *test_backing_name(test_backing backing);
/* The b-th of the storages with transactions, 0 to TEST_BACKINGS_STORED_COUNT - 1, and its name before the word "store". */
test_backing test_stored_backing(unsigned b);
const char *test_stored_name(unsigned b);
/* With a slice backing: the pages the owner still has to give, and none after them (TEST_SLICE_PAGES_ALL: no limit). */
#define TEST_SLICE_PAGES_ALL 0xFFFFFFFFu
extern unsigned test_slice_pages_left;
/* Set it: the limit is put in front of the platform's own giving of pages. */
void test_slice_pages(unsigned left);
/* The platform the card is a profile of with a slice backing, for a test that tells the card again after a power cycle; NULL otherwise. */
struct urdos_platform *test_card_platform(void);
/*
 * 0 (the default), or the objects the platform's file system of the next image made with a slice backing is
 * formatted with, for a test whose platform keeps more records than the shapes give (the SEMS Application's owners).
 */
extern unsigned test_platform_objects;
/*
 * MAIN-L2: 0 (the default: 106), or the logical pages of the store of the next image made with a slice backing, from
 * 106 to TEST_SLICE_LOGICAL_PAGES_MAX, its flash grown to hold them (tests/support.c slice_flash_size), for a bench
 * whose fresh cards need more room than these tests' cards: TEST_SLICE_LOGICAL_PAGES_BENCH. Read when the image is
 * made; the card keeps its pages through its power cycles. Its flash fits FLASH_MODEL_BYTES (tests/flash_model.h).
 */
#define TEST_SLICE_LOGICAL_PAGES_MAX 256u
#define TEST_SLICE_LOGICAL_PAGES_BENCH 256u
extern unsigned test_slice_logical_pages;
/*
 * The card's one profile disabled and the card started again: an eUICC with no enabled profile, on its default file
 * system (SGP.22 v2.7 clause 3.4.3). With a slice backing only; false otherwise.
 */
bool test_disable_profile(void);
/*
 * The identity the tests' eUICC is made with (a slice backing): the EID of the tests' range with sound check digits,
 * two CI keys (one a curve) by made-up key identifiers, and for each curve a stand-in for CERT.EUM and CERT.EUICC: one
 * DER SEQUENCE of octets that say which it is, since no test of the card's transport reads a certificate.
 */
#define TEST_EID "89049032858200000100000000000147"
/* The image's EF.ICCID, as its octets. */
#define TEST_ICCID "98880221436587092 1F3"
#define TEST_CI_ID_NIST "C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1C1"
#define TEST_CI_ID_BRP "C2C2C2C2C2C2C2C2C2C2C2C2C2C2C2C2C2C2C2C2"
#define TEST_CERT_EUM_LEN 304u
#define TEST_CERT_EUICC_LEN 284u
/* The octet a stand-in certificate is filled with: 'E1' the EUM's and 'E2' the eUICC's on NIST P-256, 'E3' and 'E4' on brainpoolP256r1. */
#define TEST_CERT_FILL(eum, curve) ((uint8_t)(0xE0u + 2u * ((curve) - 1u) + ((eum) ? 1u : 2u)))

extern flash_model card_flash;
/* The cipher the store of the next image is kept under: NULL (the default) for none. */
extern const urdos_store_cipher *test_store_cipher;
extern urdos_store card_store;
void fresh_on(test_backing backing, unsigned options);
/*
 * What a command does around its handler, for a test that hands work to the card's code without a command (a script
 * given to a receiving application directly): the transaction of the card's files begun, and committed afterwards.
 * Nothing is written outside a transaction, and a commit that nothing began is refused (urdos/tx.h).
 */
void test_work_begins(void);
void test_work_ends(void);
/* The card loses power and gets it back; on a store, the store and the file system start again. False when they do not. */
bool power_cycle(void);
/* The build's features with TS 102 484's secure channel claimed (A4): a TEST_IMAGE_SC484 card starts with them. */
const urdos_features *test_features_secure_channel(void);

/* The authentication keys of the reference image and the RES length each application has. */
#define TEST_USIM_KEY "101112131415161718191A1B1C1D1E1F"
#define TEST_ISIM_KEY "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"

/* The TERMINAL PROFILE of YggdraSIM's terminals: every facility of TS 102 223 v18.3 clause 5.2. */
#define TEST_MAXIMAL_PROFILE "80 10 00 00 27 FFFFFFFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001"

/* Send a command; the status word, 0 when the card gave no answer. The answer is in out / out_len. */
unsigned run(const uint8_t *apdu, size_t len);
/* The same command on a logical channel: the class byte takes the channel number (Tables 10.3 and 10.4a). */
unsigned run_on(uint8_t channel, const char *hex);
#define RUN(...) run((const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }))
/* Send a command given as hex text, spaces allowed. */
unsigned run_hex(const char *hex);
/*
 * After TERMINAL PROFILE the OS asks its own session events, Data available and Channel status, in a SET
 * UP EVENT LIST of its own whenever the build has a toolkit application (core/src/toolkit.c events_asked).
 * test_os_events_handled takes the status word of a TERMINAL PROFILE: when the command waiting is the
 * runtime's SET UP EVENT LIST (the OS's events with those of the active applications), it plays the
 * terminal, fetching it and answering it performed, and gives the status word of that TERMINAL RESPONSE;
 * otherwise the status word as it came, the command left waiting. Tests that hold the list's octets fetch
 * it themselves (test_ipae.c test_default_build). run_profile is run_hex of a TERMINAL PROFILE through it.
 */
unsigned test_os_events_handled(unsigned sw);
unsigned run_profile(const char *hex);
/* TS 31.103 v19 clause 7.1.3.2's AUTHENTICATE column, the words run() holds an ISIM's answer to. */
extern const char AUTHENTICATE_ISIM[];
/* True when the response data of the last command, without its status word, is this hex text. */
bool data_is(const char *hex);
/* TEST_MAXIMAL_PROFILE as a command (its header is 15 characters of text) with the bits of mask in one byte set to value. */
void test_profile_with(char *text, size_t cap, unsigned byte, unsigned mask, unsigned value);
size_t hex_bytes(const char *hex, uint8_t *bytes, size_t cap);

/* Does TS 102 221 v18.4 Table 10.16 let this command return this status word? */
bool table_10_16_allows(const char *command, unsigned sw);
const char *command_name(uint8_t cla, uint8_t ins);

#endif
