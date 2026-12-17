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
 * UrdOS: the data objects of a BER-TLV structure EF. TS 102 221 v18.4 clauses 8.2.2.4 and 11.3.
 *
 * The body holds the objects one after the other in DER, then the octet 'FF' unless they fill
 * it. An object a SET DATA transfer is still writing sits among them with its first tag octet
 * replaced by the number of its channel ('00' to '13' for a tag of one octet, '20' to '33' for a
 * longer one), so that every reader steps over it by its length and none sees it; the last block
 * writes the first octet. No tag of clause 11.3.0 begins with one of those octets or with 'FF'.
 * An entry whose channel no longer writes it, after a power cut or a SELECT, is free space,
 * taken out by the next SET DATA on the file.
 */
#ifndef URDOS_BERTLV_H
#define URDOS_BERTLV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"

/* Clause 11.3.0: a tag of one to three octets, a length of one to four. */
#define URDOS_BERTLV_TAG_MAX 3u
#define URDOS_BERTLV_LENGTH_MAX 4u
#define URDOS_BERTLV_HEAD_MAX (URDOS_BERTLV_TAG_MAX + URDOS_BERTLV_LENGTH_MAX)
/* The largest value a length of four octets ('83 FF FF FF') codes. */
#define URDOS_BERTLV_VALUE_MAX 0xFFFFFFu
/* ISO/IEC 7816-4 '5C': the list of the tags allocated in the file, "not ... an allocated tag". */
#define URDOS_BERTLV_TAG_LIST 0x5Cu
/* The owner of an object no transfer is writing. */
#define URDOS_BERTLV_VISIBLE 0xFFu

/*
 * A tag of clause 11.3.0 at `data`: primitive '80' to '9E', '9F 1F' to '9F 7F', '9F 81 XX' to
 * '9F FF XX'; constructed 'A0' to 'BE', 'BF 1F' to 'BF 7F', 'BF 81 XX' to 'BF FF XX'; XX '00' to
 * '7F'. Its octets as one number big-endian in *tag ('9F 1F' is 0x9F1F); the count of its octets,
 * 0 when the octets are no such tag.
 */
size_t urdos_bertlv_tag_parse(const uint8_t *data, size_t len, uint32_t *tag);
/* The octets of a tag as urdos_bertlv_tag_parse gives it, and the tag written out. */
size_t urdos_bertlv_tag_octets(uint32_t tag);
size_t urdos_bertlv_tag_put(uint32_t tag, uint8_t *out);
/*
 * A length in DER at `data`, as clause 11.3.0 has it: '00' to '7F', '81' with '80' to 'FF', '82'
 * with '01 00' to 'FF FF', '83' with '01 00 00' to 'FF FF FF'. Its octets, 0 when it is none
 * (another form, a longer form than the value needs, or fewer octets than it has).
 */
size_t urdos_bertlv_length_parse(const uint8_t *data, size_t len, uint32_t *value);
size_t urdos_bertlv_length_octets(uint32_t value);
size_t urdos_bertlv_length_put(uint32_t value, uint8_t *out);

/* One entry of the body. */
typedef struct {
    uint32_t at;    /* where it begins in the body */
    uint32_t tag;   /* its tag; 0 for an entry being written, whose first octet is not on the storage */
    uint8_t head;   /* octets of its tag and length */
    uint8_t owner;  /* URDOS_BERTLV_VISIBLE, or the channel of the transfer that writes it */
    uint32_t value; /* octets of its value */
} urdos_bertlv_entry;

typedef enum {
    URDOS_BERTLV_OK = 0,
    URDOS_BERTLV_NONE,    /* no such object */
    URDOS_BERTLV_FULL,    /* not the room */
    URDOS_BERTLV_BROKEN   /* the storage refused, or the body is not one this module wrote */
} urdos_bertlv_status;

/*
 * The body of `ef` (its content owner) walked once: the octets of the objects and of the entries
 * whose channel is in `live` (bit n for channel n), and where the last entry ends. Entries of
 * other channels count as free.
 */
urdos_bertlv_status urdos_bertlv_usage(const urdos_fs *fs, urdos_node ef, uint32_t live, uint32_t *used, uint32_t *end);
/* The object with `tag` that no transfer is writing. */
urdos_bertlv_status urdos_bertlv_find(const urdos_fs *fs, urdos_node ef, uint32_t tag, urdos_bertlv_entry *entry);
/* The entry channel `owner` is writing. */
urdos_bertlv_status urdos_bertlv_find_pending(const urdos_fs *fs, urdos_node ef, uint8_t owner, urdos_bertlv_entry *entry);
/*
 * The tags of the objects no transfer is writing, written out one after the other: of those
 * octets, the ones from `skip` on, `cap` at most, into `out` (*got of them), and all of them in
 * *total. `out` may be NULL when `cap` is 0.
 */
urdos_bertlv_status urdos_bertlv_tags(const urdos_fs *fs, urdos_node ef, uint32_t skip, uint8_t *out, size_t cap, size_t *got, size_t *total);
/* Takes out every entry whose channel is not in `live`, and then the object with `tag` unless it is 0. */
urdos_bertlv_status urdos_bertlv_sweep(urdos_fs *fs, urdos_node ef, uint32_t live, uint32_t tag);
/* Every object and entry of `ef` deleted: its body all 'FF', the file itself kept (TS 102 222 v17.1 clause 6.10.2.1, mode 0). */
bool urdos_bertlv_clear(urdos_fs *fs, urdos_node ef);
/*
 * A new entry at the end for channel `owner`: `tag`, a value of `value` octets of which the
 * first `part_len` are `part`. The room is the caller's to have checked with urdos_bertlv_usage
 * after a sweep. When the part is the whole value the object is there at once.
 */
urdos_bertlv_status urdos_bertlv_append(urdos_fs *fs, urdos_node ef, uint8_t owner, uint32_t tag, uint32_t value, const uint8_t *part,
                                        uint32_t part_len);
/* Octets of an entry's value, from `offset` in the value. */
urdos_bertlv_status urdos_bertlv_write_value(urdos_fs *fs, urdos_node ef, const urdos_bertlv_entry *entry, uint32_t offset, const uint8_t *data,
                                             uint32_t len);
/* The pending entry of a transfer becomes the object with `tag`: its first octet is written. */
urdos_bertlv_status urdos_bertlv_reveal(urdos_fs *fs, urdos_node ef, const urdos_bertlv_entry *entry, uint32_t tag);
/* Octets of an entry as a TLV, from `offset` in it (0 is the first octet of the tag). */
urdos_bertlv_status urdos_bertlv_read(const urdos_fs *fs, urdos_node ef, const urdos_bertlv_entry *entry, uint32_t offset, uint8_t *out,
                                      uint32_t len);
/*
 * The body of an EF an installation wrote, as the profile format asks (TCA v3.4.1 clause 8.3.2,
 * the File type): objects of clause 11.3.0 one after the other with nothing between them, each
 * tag once, no entry of a transfer, and 'FF' from their end to the end of the body, as the file
 * was made, so that no octet was written past them.
 */
urdos_bertlv_status urdos_bertlv_body_check(const urdos_fs *fs, urdos_node ef);
/* Every BER-TLV EF of the file system that holds its own content, through urdos_bertlv_body_check: the check of both ways of installing. */
urdos_bertlv_status urdos_bertlv_files_check(const urdos_fs *fs);

#endif
