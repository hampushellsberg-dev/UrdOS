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
 * UrdOS: the store. A range of bytes that survives a power cut at any moment, on NOR flash.
 *
 * The port gives a flash: what it programs at once, what it erases at
 * once, and the three operations. The store gives back a plain storage
 * for the file system, with transactions: what was written since the
 * last commit either all exists after a power cut or none of it.
 */
#ifndef URDOS_STORE_H
#define URDOS_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"

/*
 * How the store keeps the content of its pages. `apply` ciphers or deciphers the content of one page in
 * place, the same call both ways (a stream cipher): the page programmed as number `seq` of the store at
 * physical page `ppn`, for logical page `lpn`; false when it cannot, and the page counts as unreadable
 * then. The header of a page stays clear, and its checksum covers what is on the flash. No two pages of
 * one format have the same `seq` and `ppn`: a physical page is programmed once between erases, and the
 * writer erases a unit only after a lap round the ring, whose pages take running numbers above any the
 * unit held. A running number alone is not enough: a program that fails or that a power cut stops
 * leaves a page whose number the next page may take again. A new format starts the running numbers
 * again, so a cipher whose key outlives a format has to take a value of the format into its stream as
 * well; the board's cipher comes with sealing, its key in the chip's one-time memory.
 *
 * A cipher hides and does not prove (CTR is malleable; the checksum is over what is on the flash): `tag`
 * proves the page (design row C25). It writes the page's tag, URDOS_STORE_TAG octets, for a page as it goes to
 * the flash at physical page `ppn`: `header`, the URDOS_STORE_H_TAG octets of its header before the tag, and
 * its `len` octets of `content` as on the flash (ciphered). False when it cannot: the page is then unreadable,
 * as for `apply`. With a `tag`, every page whose checksum holds has to carry its tag, and one that does not is
 * a page the store did not write: it is never read as data, and the store counts it (urdos_store_alarm). NULL:
 * the pages are not proven (the tests' doubles, and their layout); the key of a port that has one gives both.
 */
typedef struct urdos_store_cipher {
    void *ctx;
    bool (*apply)(void *ctx, uint32_t seq, uint16_t ppn, uint16_t lpn, uint8_t *content, uint16_t len);
    bool (*tag)(void *ctx, uint16_t ppn, const uint8_t *header, const uint8_t *content, uint16_t len, uint8_t *out);
} urdos_store_cipher;

/*
 * The cipher the ports build on (core/src/store_cipher.c): AES in CTR mode under `key`, its counter block from
 * `format` (a value that changes at each format of the store; 0 for a key that is used once), `seq`, `ppn` and `lpn`.
 * `key` is the cipher's key of urdos_store_key, never the key the chip holds.
 */
bool urdos_store_aes_ctr(const uint8_t *key, size_t key_len, uint32_t format, uint32_t seq, uint16_t ppn, uint16_t lpn,
                         uint8_t *content, uint16_t len);

/*
 * The tag the ports build on (core/src/store_cipher.c, design row C25): CMAC (NIST SP 800-38B clause 6.2) under `key`,
 * the tag's key of urdos_store_key, truncated to URDOS_STORE_TAG octets (Tlen = 64, Appendix A.2: "at least 64"), over
 * `format` (four octets, big-endian), `ppn` (two), the URDOS_STORE_H_TAG octets of `header` and the `len` octets of
 * `content` as on the flash. The physical page is in it so that a page copied whole to another place does not hold
 * there, the format value so that a page of an earlier format under the same key does not.
 */
bool urdos_store_aes_cmac(const uint8_t *key, size_t key_len, uint32_t format, uint16_t ppn, const uint8_t *header,
                          const uint8_t *content, uint16_t len, uint8_t *out);

/*
 * The store's two keys from the one key the chip holds ("the store sealed under a key only the chip holds, every
 * page encrypted and authenticated with the library's AES"): NIST SP 800-108r1-upd1 clause 4.1, the KDF in
 * counter mode with CMAC as the PRF (h = 128, r = 32, L = 256), K(i) = CMAC(key, [i]_32 || "UrdOS store" ||
 * 0x00 || [256]_32), the Context empty. K(1), the first 128 bits, is the tag's key and K(2) the cipher's, the order of
 * the document's own example (page 4). The key the chip holds is a key-derivation key and is used for nothing
 * else (clause 5, page 13: "those key-derivation keys shall not be used for any purpose other than key
 * derivation"). `key_len` is 16, 24 or 32; `out` takes URDOS_STORE_KEY_LEN octets, wiped by its caller after use.
 */
#define URDOS_STORE_KEY_LEN 16u
#define URDOS_STORE_KEY_TAG 1u
#define URDOS_STORE_KEY_CIPHER 2u
bool urdos_store_key(const uint8_t *key, size_t key_len, uint8_t which, uint8_t *out);

typedef struct urdos_flash {
    void *ctx;
    uint32_t size;         /* bytes; a whole number of erase units */
    uint16_t program_unit; /* bytes programmed at once: one page of the store */
    uint32_t erase_unit;   /* bytes erased at once; a whole number of program units */
    bool (*read)(void *ctx, uint32_t at, uint8_t *out, size_t len);
    /* One program unit. A program only clears bits; the store programs a page once between erases. */
    bool (*program)(void *ctx, uint32_t at, const uint8_t *data, size_t len);
    /* One erase unit: every bit to 1. */
    bool (*erase)(void *ctx, uint32_t at);
    /* May be NULL. Called before an operation that takes long, so that the transport can ask the terminal for time. */
    void (*working)(void *ctx);
    /* May be NULL: the content of the pages is kept as it is written. */
    const urdos_store_cipher *cipher;
} urdos_flash;

/*
 * A page: its header, then its content. The header: the kind (1 octet), the store's identity (1), the logical
 * page (2), the transaction (4), the running number (4), then on a store whose cipher has a tag the tag
 * (URDOS_STORE_TAG octets, design row C25), and the checksum over the header before it, the tag included, and
 * the content. Three versions of the format: version 1 without a tag and version 2 with one, each with a
 * checksum of four octets (CRC-32, urdos_crc32; URDOS_STORE_HEADER and URDOS_STORE_HEADER_TAGGED); version 3
 * (design row A403), with or without a tag, with a checksum of eight octets (CRC-64, urdos_crc64;
 * URDOS_STORE_HEADER_V3 and URDOS_STORE_HEADER_V3_TAGGED), four octets more a page: a page a power cut
 * stopped in its program holds its checksum by chance once in 2^64 such cuts, not once in 2^32, and with a
 * tag such a page is what is counted as a forgery. A store is made in version 3 (urdos_store_format); a flash
 * that holds no page of version 3 is mounted in the version before it (1 in clear, 2 with a tag) and stays in
 * it, written in it, until it is formatted again: its pages' content is the logical page the file systems
 * above it are cut in, which a page of version 3 is four octets shorter than.
 */
#define URDOS_STORE_H_TAG 12u
#define URDOS_STORE_TAG 8u
#define URDOS_STORE_HEADER 16u
#define URDOS_STORE_HEADER_TAGGED (URDOS_STORE_HEADER + URDOS_STORE_TAG)
#define URDOS_STORE_SUM 8u
#define URDOS_STORE_HEADER_V3 (URDOS_STORE_H_TAG + URDOS_STORE_SUM)
#define URDOS_STORE_HEADER_V3_TAGGED (URDOS_STORE_H_TAG + URDOS_STORE_TAG + URDOS_STORE_SUM)
/* The versions of the format (urdos_store.version). */
#define URDOS_STORE_VERSION_CLEAR 1u
#define URDOS_STORE_VERSION_TAGGED 2u
#define URDOS_STORE_VERSION_3 3u
#define URDOS_STORE_PAGE_MIN 32u
#define URDOS_STORE_PAGE_MAX 256u
/* Pages written in the open transaction that are held in RAM until the commit or until their place is needed. */
#define URDOS_STORE_CACHE_SLOTS 4u
#define URDOS_STORE_NO_PAGE 0xFFFFu
/* Pages held back for what power cuts cost, at least; an erase unit's worth when that is more. */
#define URDOS_STORE_SLACK_MIN 8u

typedef enum {
    URDOS_STORE_OK = 0,
    URDOS_STORE_ERR_FLASH,     /* the flash refused an operation, or a page does not read back as written */
    URDOS_STORE_ERR_FORMAT,    /* no store, or one made with other parameters */
    URDOS_STORE_ERR_PARAMETER, /* a geometry or a size this store does not take */
    URDOS_STORE_ERR_FULL       /* no room; cannot happen within the logical range it was made for */
} urdos_store_error;

typedef struct {
    uint16_t lpn;
    bool used;
    bool dirty;
    uint32_t age;
    uint8_t data[URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER];
} urdos_store_slot;

typedef struct urdos_store {
    const urdos_flash *flash;
    /* From the port, 2 x logical_pages entries: where each logical page is, and where the open transaction put it. */
    uint16_t *map;
    uint16_t logical_pages;
    uint16_t pages;    /* physical pages */
    uint16_t per_unit; /* pages in one erase unit */
    uint16_t units;
    uint16_t header;   /* bytes of a page's header: URDOS_STORE_HEADER_V3 (_TAGGED), or the version before's */
    uint16_t content;  /* bytes of content in a page */
    uint8_t version;   /* of the format: URDOS_STORE_VERSION_3, or URDOS_STORE_VERSION_CLEAR or _TAGGED as mounted */
    uint8_t sum;       /* octets of a page's checksum: URDOS_STORE_SUM in version 3, 4 before it */
    /* The writer: the unit it stands in, the next page there, and how many units ahead hold nothing current. */
    uint16_t head_unit;
    uint16_t head_page;
    uint16_t cleaned;
    bool head_blank; /* the writer erased its unit itself: what is left of it is blank */
    uint32_t seq_next;
    uint32_t txn_next;
    uint32_t txn;
    uint32_t txn_pages; /* pages programmed for the open transaction */
    uint32_t clock;
    bool mounted;
    bool open;
    /*
     * A write of an open transaction failed and the transaction is gone. Until its owner has
     * ended it (commit, which fails, or abort) no write is taken: the next one would become a
     * transaction of its own, and a part of what the owner meant to write whole.
     */
    bool lost;
    /*
     * Design row C25: pages whose checksum holds and whose tag does not, found since the mount (saturating), and whether
     * one was found that urdos_store_alarm has not reported yet. RAM, like the rest: a start finds them again.
     */
    uint16_t forged;
    bool alarm;
    /*
     * TS 102 241 v18.1 clause 6.2, EVENT_MEMORY_FAILURE: an irrecoverable memory failure found since urdos_store_failure
     * last answered: a program or erase the flash refused, or a page of the map that no longer reads as written. What
     * the store absorbs (a page that did not take its program, a power cut the mount recovers) is none.
     */
    bool failed;
    urdos_store_slot cache[URDOS_STORE_CACHE_SLOTS];
    urdos_storage storage;
} urdos_store;

/* The most logical pages a flash of this geometry holds ("Room"); 0 for a geometry that is not taken. */
uint16_t urdos_store_max_logical_pages(const urdos_flash *flash);
/* Erase the flash and write an empty store, of version 3. Not safe against a power cut: it is run again if it did not finish. */
urdos_store_error urdos_store_format(urdos_store *store, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages);
/*
 * The same in a version of the format: URDOS_STORE_VERSION_3, or the version before it of this flash (1 in clear,
 * 2 with a tag), which no port makes: the workstation's image tool makes one for a card that has to be the card of
 * a recording made before version 3 (tests/test_download_replay.py). Any other version: URDOS_STORE_ERR_PARAMETER.
 */
urdos_store_error urdos_store_format_version(urdos_store *store, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages,
                                             uint8_t version);
/*
 * Take a flash that holds a store. Writes nothing. A store of version 3; where no page of version 3 holds its checksum,
 * a store of the version before (1 in clear, 2 with a tag), which is then read and written in its own version.
 */
urdos_store_error urdos_store_mount(urdos_store *store, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages);

/* Bytes the store offers: logical_pages x content. */
uint32_t urdos_store_size(const urdos_store *store);
bool urdos_store_read(urdos_store *store, uint32_t at, uint8_t *out, size_t len);
/* Outside a transaction a write is a transaction of its own. */
bool urdos_store_write(urdos_store *store, uint32_t at, const uint8_t *data, size_t len);
bool urdos_store_begin(urdos_store *store);
/* After this returns true the transaction survives a power cut. On false it is undone. */
bool urdos_store_commit(urdos_store *store);
void urdos_store_abort(urdos_store *store);
/* The store as the plain storage the file system takes. */
const urdos_storage *urdos_store_storage(urdos_store *store);
/* The store whose view `storage` is (urdos_store_storage); NULL for any other storage, and for NULL. */
urdos_store *urdos_store_of(const urdos_storage *storage);
/*
 * Design row C25: true once for each detection of a page whose checksum holds and whose tag
 * does not (at the mount, or at a read since), then false until the next. A detection is what
 * no input can cause, only a writer of the flash that has not the key (or a cut page whose
 * checksum holds by chance: one in 2^64 in version 3, one in 2^32 on a store of version 2 not
 * formatted since): the owner answers it as a countermeasure's fault
 *. The page itself was never read as data. NULL: false.
 */
bool urdos_store_alarm(urdos_store *store);
/*
 * True once for each irrecoverable memory failure the store found (a refused program or erase, a page of the map lost),
 * then false until the next; the card raises EVENT_MEMORY_FAILURE on it (TS 102 241 v18.1 clause 6.2). NULL: false.
 */
bool urdos_store_failure(urdos_store *store);

/* CRC-32 with the reflected polynomial 0xEDB88320, start value and final XOR all ones. */
uint32_t urdos_crc32(uint32_t crc, const uint8_t *data, size_t len);
/*
 * CRC-64 of a page of version 3: the polynomial of ECMA-182, 0x42F0E1EBA9EA3693, reflected (0xC96C5795D7870F42), start
 * value and final XOR all ones: the CRC-64 of the .xz format, check value 0x995DC9BBDF1939FA over "123456789".
 */
uint64_t urdos_crc64(uint64_t crc, const uint8_t *data, size_t len);

/*
 * The version urdos_store_format makes. Version 3 is the store's first public format: its byte images on the
 * three geometries of the power-cut suite are kept in tests/data/store-v3, and every build mounts and reads
 * them (tests/test_store_v3.c), so a firmware update keeps the profiles. A build that makes another version
 * reads version 3 as it is, or declares its migration from it by defining URDOS_STORE_MIGRATES_FROM_3 beside
 * this line and keeps the images; tests/test_store_v3.c does not pass a build that does neither.
 */
#define URDOS_STORE_VERSION URDOS_STORE_VERSION_3

#endif
