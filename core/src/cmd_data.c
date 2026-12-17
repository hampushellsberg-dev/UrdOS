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
 * UrdOS: RETRIEVE DATA and SET DATA on a BER-TLV structure EF. TS 102 221 v18.4 clauses 11.3.0
 * to 11.3.2.
 *
 * A transfer lives in the tag pointer of its channel (urdos_tag_pointer), counted from its
 * object; the object waits in the body as the entry of that channel until its last octet is
 * there (urdos/bertlv.h). Every check comes before the first write: an answer that is an error
 * leaves the tag pointer, its context and the file as they were (clause 11.3.0), and a command
 * is one transaction of the storage whatever its status (card.c).
 */
#include <string.h>

#include "internal.h"
#include "urdos/bertlv.h"

/* Table 11.35: b8 b7 of P2 say which block, b5 to b1 an SFI or the current EF; b6 is not coded. */
#define P2_BLOCK 0xC0u
#define P2_FIRST 0x80u
#define P2_NEXT 0x00u
#define P2_AGAIN 0x40u
#define P2_SFI 0x1Fu
/* One response: 256 octets (clause 10.1.6). */
#define BLOCK_MAX URDOS_RESPONSE_MAX
/* '5C' and the length of its value in one octet or '81' and one: the head of a tag list. */
#define LIST_HEAD_MAX 3u

void urdos_tag_pointer_clear(urdos_selection *sel)
{
    memset(&sel->tag, 0, sizeof(sel->tag));
}

void urdos_tag_pointer_end(urdos_card *card, urdos_selection *sel)
{
    if (sel->tag.mode == URDOS_TAG_SET && sel->tag.done < sel->tag.total) {
        urdos_file_event_abort(card, sel);
    }
    urdos_tag_pointer_clear(sel);
}

/* The selection of channel n as it stands: the channel of this command keeps it in card->sel. */
static const urdos_selection *selection_of(const urdos_card *card, uint8_t n)
{
    return (n == card->channel) ? &card->sel : &card->channels[n];
}

static bool other_channel(const urdos_card *card, uint8_t n)
{
    return n != card->channel && urdos_channel_is_open(card, n);
}

/* Another channel's tag pointer is on `tag` of the file that holds `owner`'s content; `set_only`: one set by SET DATA. */
static bool held_elsewhere(const urdos_card *card, urdos_node owner, uint32_t tag, bool set_only)
{
    uint8_t n;

    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        const urdos_selection *s = selection_of(card, n);

        if (!other_channel(card, n) || s->tag.mode == URDOS_TAG_NONE || s->tag.tag != tag || s->ef == URDOS_NODE_NONE ||
            (set_only && s->tag.mode != URDOS_TAG_SET)) {
            continue;
        }
        if (urdos_fs_content_owner(card->fs, s->ef) == owner) {
            return true;
        }
    }
    return false;
}

uint32_t urdos_bertlv_writers(const urdos_card *card, urdos_node ef, bool with_this_channel)
{
    urdos_node owner = urdos_fs_content_owner(card->fs, ef);
    uint32_t live = 0u;
    uint8_t n;

    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        const urdos_selection *s = selection_of(card, n);

        if ((n == card->channel) ? !with_this_channel : !urdos_channel_is_open(card, n)) {
            continue;
        }
        if (s->tag.mode == URDOS_TAG_SET && s->tag.done < s->tag.total && s->ef != URDOS_NODE_NONE &&
            urdos_fs_content_owner(card->fs, s->ef) == owner) {
            live |= 1u << n;
        }
    }
    return live;
}

static urdos_sw broken(urdos_bertlv_status st)
{
    return (st == URDOS_BERTLV_BROKEN) ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_EXEC_MEMORY_UNCHANGED;
}

/* P1, P2 and the EF of a data oriented command, its structure, access condition and life cycle. */
static urdos_sw target(urdos_card *card, const urdos_command *cmd, uint8_t mode, urdos_node *ef, urdos_file_info *info)
{
    uint8_t block = cmd->p2 & P2_BLOCK;
    uint8_t sfi = cmd->p2 & P2_SFI;
    urdos_sw sw;

    if (cmd->p1 != 0x00u || block == P2_BLOCK || (block != P2_FIRST && sfi != 0u) || sfi > URDOS_SFI_MAX) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = urdos_target_ef(card, sfi, ef, info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (info->kind != URDOS_FILE_EF_BER_TLV) {
        return URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE;
    }
    sw = urdos_access_check(card, *ef, mode);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    return urdos_lifecycle_for_read(info);
}

/* ---- the tag list '5C' (clause 11.3.0), with the tags other channels are still writing (clause 11.3.1.1) ---- */

typedef struct {
    uint8_t head[LIST_HEAD_MAX];
    size_t head_len;
    size_t visible;                                       /* octets of the tags in the body */
    uint8_t pending[URDOS_CHANNELS_MAX * URDOS_BERTLV_TAG_MAX];
    size_t pending_len;
} tag_list;

static urdos_bertlv_status list_of(const urdos_card *card, urdos_node ef, tag_list *list)
{
    urdos_node owner = urdos_fs_content_owner(card->fs, ef);
    size_t got = 0u;
    uint32_t total;
    uint8_t n;
    urdos_bertlv_status st = urdos_bertlv_tags(card->fs, ef, 0u, NULL, 0u, &got, &list->visible);

    if (st != URDOS_BERTLV_OK) {
        return st;
    }
    list->pending_len = 0u;
    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        const urdos_selection *s = selection_of(card, n);

        if (other_channel(card, n) && s->tag.mode == URDOS_TAG_SET && s->tag.done < s->tag.total && s->ef != URDOS_NODE_NONE &&
            urdos_fs_content_owner(card->fs, s->ef) == owner) {
            list->pending_len += urdos_bertlv_tag_put(s->tag.tag, &list->pending[list->pending_len]);
        }
    }
    total = (uint32_t)(list->visible + list->pending_len);
    list->head[0] = URDOS_BERTLV_TAG_LIST;
    list->head_len = 1u + urdos_bertlv_length_put(total, &list->head[1]);
    return URDOS_BERTLV_OK;
}

/* Octets of the list's TLV from `offset` on. */
static urdos_bertlv_status list_read(const urdos_card *card, urdos_node ef, const tag_list *list, uint32_t offset, uint8_t *out, uint32_t len)
{
    uint32_t at = offset;
    uint32_t written = 0u;

    while (written < len) {
        uint32_t n;

        if (at < list->head_len) {
            n = (uint32_t)list->head_len - at;
            if (n > len - written) {
                n = len - written;
            }
            memcpy(&out[written], &list->head[at], n);
        } else if (at < list->head_len + list->visible) {
            size_t got = 0u;
            size_t all = 0u;
            urdos_bertlv_status st;

            n = (uint32_t)(list->head_len + list->visible) - at;
            if (n > len - written) {
                n = len - written;
            }
            st = urdos_bertlv_tags(card->fs, ef, at - (uint32_t)list->head_len, &out[written], n, &got, &all);
            if (st != URDOS_BERTLV_OK || got != n) {
                return URDOS_BERTLV_BROKEN;
            }
        } else {
            uint32_t from = at - (uint32_t)(list->head_len + list->visible);

            if (from >= list->pending_len) {
                return URDOS_BERTLV_BROKEN;
            }
            n = (uint32_t)list->pending_len - from;
            if (n > len - written) {
                n = len - written;
            }
            memcpy(&out[written], &list->pending[from], n);
        }
        written += n;
        at += n;
    }
    return URDOS_BERTLV_OK;
}

/* Octets of the object the tag pointer is on, from `offset` in its TLV. */
static urdos_sw object_read(const urdos_card *card, urdos_node ef, const urdos_tag_pointer *tp, uint32_t offset, uint8_t *out, uint32_t len)
{
    urdos_bertlv_status st;

    if (tp->tag == URDOS_BERTLV_TAG_LIST) {
        tag_list list;

        st = list_of(card, ef, &list);
        if (st == URDOS_BERTLV_OK) {
            st = list_read(card, ef, &list, offset, out, len);
        }
    } else {
        urdos_bertlv_entry entry;

        st = urdos_bertlv_find(card->fs, ef, tp->tag, &entry);
        if (st == URDOS_BERTLV_OK) {
            st = urdos_bertlv_read(card->fs, ef, &entry, offset, out, len);
        }
    }
    return (st == URDOS_BERTLV_OK) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* ---- RETRIEVE DATA ---- */

static urdos_sw retrieve_first(urdos_card *card, const urdos_command *cmd, urdos_node ef, uint8_t *out, uint32_t cap, uint32_t *len)
{
    urdos_node owner = urdos_fs_content_owner(card->fs, ef);
    urdos_tag_pointer tp;
    uint32_t tag;
    uint32_t total;
    uint32_t n;
    urdos_sw sw;

    if (cmd->data_len == 1u && cmd->data[0] == URDOS_BERTLV_TAG_LIST) {
        tag_list list;
        urdos_bertlv_status st = list_of(card, ef, &list);

        if (st != URDOS_BERTLV_OK) {
            return broken(st);
        }
        tag = URDOS_BERTLV_TAG_LIST;
        total = (uint32_t)(list.head_len + list.visible + list.pending_len);
    } else {
        urdos_bertlv_entry entry;
        urdos_bertlv_status st;

        /* "If the tag of the object is not in the range specified ... 'incorrect parameters in the data field'." */
        if (urdos_bertlv_tag_parse(cmd->data, cmd->data_len, &tag) != cmd->data_len || cmd->data_len == 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* Clause 11.3.1.1: an object another channel's SET DATA points at is not to be read. */
        if (held_elsewhere(card, owner, tag, true)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        st = urdos_bertlv_find(card->fs, ef, tag, &entry);
        if (st == URDOS_BERTLV_NONE) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (st != URDOS_BERTLV_OK) {
            return broken(st);
        }
        total = entry.head + entry.value;
    }
    memset(&tp, 0, sizeof(tp));
    tp.tag = tag;
    tp.total = total;
    tp.mode = URDOS_TAG_RETRIEVE;
    tp.flags = URDOS_TAG_PREVIOUS_OK | URDOS_TAG_PREVIOUS_HEAD;
    n = (total < cap) ? total : cap;
    sw = object_read(card, ef, &tp, 0u, out, n);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /*
     * The first block sets the pointer and ends any transfer of this channel before it (clause
     * 11.3.0). Its part waits for GET RESPONSE (a case 4 command over T = 0), and the pointer
     * moves by what that delivers.
     */
    /* Row A169: a SET DATA transfer of this channel that was not complete is aborted by this first block (clause 11.3.0). */
    urdos_tag_pointer_end(card, &card->sel);
    card->sel.tag = tp;
    card->pending_retrieve = true;
    *len = n;
    return (n == total) ? URDOS_SW_OK : URDOS_SW_WARN_MORE_DATA;
}

static urdos_sw retrieve_next(urdos_card *card, const urdos_command *cmd, urdos_node ef, urdos_response *resp)
{
    urdos_tag_pointer *tp = &card->sel.tag;
    uint32_t wanted = (cmd->p3 == 0u) ? 256u : cmd->p3;
    uint32_t remaining;
    urdos_sw sw;

    /* "Once a data object was fully retrieved, any subsequent RETRIEVE DATA ... 'Next Block' shall be rejected with '6A86'." */
    if (tp->mode != URDOS_TAG_RETRIEVE || tp->done >= tp->total) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    remaining = tp->total - tp->done;
    /*
     * Clause 7.3.1.1.5.1 rule 1: Le above what is left is answered '6C xx', and the terminal
     * sends the command again with that Le. The pointer stays, so the second one finds the data.
     */
    if (wanted > remaining) {
        return URDOS_SW_REPEAT_WITH_LE(remaining);
    }
    sw = object_read(card, ef, tp, tp->done, resp->buf, wanted);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    tp->previous = tp->done;
    tp->previous_len = (uint16_t)wanted;
    tp->done += wanted;
    tp->flags = URDOS_TAG_PREVIOUS_OK;
    resp->len = (uint16_t)wanted;
    return (tp->done == tp->total) ? URDOS_SW_OK : URDOS_SW_WARN_MORE_DATA;
}

static urdos_sw retrieve_again(urdos_card *card, urdos_node ef, urdos_response *resp)
{
    const urdos_tag_pointer *tp = &card->sel.tag;
    urdos_sw sw;

    /* "only allowed if the previous command did not result in an error status word" */
    if (tp->mode != URDOS_TAG_RETRIEVE || (tp->flags & URDOS_TAG_PREVIOUS_OK) == 0u || tp->previous_len == 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sw = object_read(card, ef, tp, tp->previous, resp->buf, tp->previous_len);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    resp->len = tp->previous_len;
    return (tp->done == tp->total) ? URDOS_SW_OK : URDOS_SW_WARN_MORE_DATA;
}

/* ---- SET DATA ---- */

static urdos_sw set_first(urdos_card *card, const urdos_command *cmd, urdos_node ef, const urdos_file_info *info)
{
    urdos_node owner = urdos_fs_content_owner(card->fs, ef);
    uint32_t live = urdos_bertlv_writers(card, ef, false);
    urdos_bertlv_entry old;
    urdos_tag_pointer *tp = &card->sel.tag;
    uint32_t tag;
    uint32_t length = 0u;
    uint32_t part = 0u;
    size_t t = urdos_bertlv_tag_parse(cmd->data, cmd->data_len, &tag);
    size_t l = 0u;
    bool erase;
    bool replaces;
    urdos_bertlv_status st;

    if (t == 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "If ... the data field only contains a tag field ... the data object specified by the tag shall be deleted." */
    erase = (t == cmd->data_len);
    if (!erase) {
        l = urdos_bertlv_length_parse(&cmd->data[t], cmd->data_len - t, &length);
        if (l == 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        part = (uint32_t)(cmd->data_len - t - l);
        /* "If the data sent with this command is greater than the length of the value field ... '6700'." */
        if (part > length) {
            return URDOS_SW_WRONG_LENGTH;
        }
    }
    /* Clause 11.3.2.1: another channel's tag pointer, of either command, on the object. */
    if (held_elsewhere(card, owner, tag, false)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    st = urdos_bertlv_find(card->fs, ef, tag, &old);
    if (st != URDOS_BERTLV_OK && st != URDOS_BERTLV_NONE) {
        return broken(st);
    }
    replaces = (st == URDOS_BERTLV_OK);
    if (!erase) {
        uint32_t used;
        uint32_t room;
        uint32_t need = (uint32_t)(t + l) + length;

        /* Freed: this channel's own unfinished entry and the object replaced ("Space that is freed ... shall be available"). */
        st = urdos_bertlv_usage(card->fs, ef, live, &used, NULL);
        if (st != URDOS_BERTLV_OK) {
            return broken(st);
        }
        room = info->size - used + (replaces ? (uint32_t)old.head + old.value : 0u);
        if (length > URDOS_BERTLV_VALUE_MAX || need < length || need > room) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    /*
     * TS 102 241 v18.1 clause 6.2 NOTE 2 (3): the transfer this channel had unfinished is aborted, and its object
     * deleted, "except if the abortion is due to the start of the data transfer of an object with the same tag".
     */
    if (tp->mode == URDOS_TAG_SET && tp->done < tp->total && tp->tag != tag) {
        urdos_file_event_object(card, ef, tp->tag, 0u, true);
    }
    /* From here the command succeeds. The transfer before it on this channel is over. */
    urdos_tag_pointer_clear(&card->sel);
    st = urdos_bertlv_sweep(card->fs, ef, live, replaces ? tag : 0u);
    if (st != URDOS_BERTLV_OK) {
        return broken(st);
    }
    if (erase) {
        /* "Deleting a non-existent object shall not be considered as an error." One that was there is reported. */
        if (replaces) {
            urdos_file_event_object(card, ef, tag, 0u, true);
        }
        return URDOS_SW_OK;
    }
    st = urdos_bertlv_append(card->fs, ef, card->channel, tag, length, &cmd->data[t + l], part);
    if (st != URDOS_BERTLV_OK) {
        return broken(st);
    }
    tp->tag = tag;
    tp->total = length;
    tp->done = part;
    tp->previous = 0u;
    tp->previous_len = (uint16_t)part;
    tp->mode = URDOS_TAG_SET;
    tp->flags = URDOS_TAG_PREVIOUS_OK | URDOS_TAG_PREVIOUS_HEAD;
    /* "only ... once the related data object transfer is successfully completed" (clause 6.2): tag and length. */
    if (part == length) {
        urdos_file_event_object(card, ef, tag, length, false);
    }
    return (part == length) ? URDOS_SW_OK : URDOS_SW_WARN_MORE_EXPECTED;
}

/* The entry the pointer's object is in: the channel's own while it is unfinished, the object after. */
static urdos_bertlv_status pointed(const urdos_card *card, urdos_node ef, const urdos_tag_pointer *tp, urdos_bertlv_entry *entry)
{
    if (tp->done < tp->total) {
        return urdos_bertlv_find_pending(card->fs, ef, card->channel, entry);
    }
    return urdos_bertlv_find(card->fs, ef, tp->tag, entry);
}

static urdos_sw set_next(urdos_card *card, const urdos_command *cmd, urdos_node ef)
{
    urdos_tag_pointer *tp = &card->sel.tag;
    urdos_bertlv_entry entry;
    urdos_bertlv_status st;

    /* "After that, any subsequent SET DATA command on this data object with ... 'Next block' shall be rejected with ... '6A86'." */
    if (tp->mode != URDOS_TAG_SET || tp->done >= tp->total) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len > tp->total - tp->done) {
        return URDOS_SW_WRONG_LENGTH;
    }
    st = pointed(card, ef, tp, &entry);
    if (st != URDOS_BERTLV_OK) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    st = urdos_bertlv_write_value(card->fs, ef, &entry, tp->done, cmd->data, cmd->data_len);
    if (st == URDOS_BERTLV_OK && tp->done + cmd->data_len == tp->total) {
        st = urdos_bertlv_reveal(card->fs, ef, &entry, tp->tag);
    }
    if (st != URDOS_BERTLV_OK) {
        return broken(st);
    }
    tp->previous = tp->done;
    tp->previous_len = cmd->data_len;
    tp->done += cmd->data_len;
    tp->flags = URDOS_TAG_PREVIOUS_OK;
    if (tp->done == tp->total) {
        urdos_file_event_object(card, ef, tp->tag, tp->total, false);
    }
    return (tp->done == tp->total) ? URDOS_SW_OK : URDOS_SW_WARN_MORE_EXPECTED;
}

static urdos_sw set_again(urdos_card *card, const urdos_command *cmd, urdos_node ef)
{
    const urdos_tag_pointer *tp = &card->sel.tag;
    const uint8_t *data = cmd->data;
    uint32_t len = cmd->data_len;
    urdos_bertlv_entry entry;
    urdos_bertlv_status st;

    if (tp->mode != URDOS_TAG_SET || (tp->flags & URDOS_TAG_PREVIOUS_OK) == 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if ((tp->flags & URDOS_TAG_PREVIOUS_HEAD) != 0u) {
        /* The first block again: the same tag and length before the octets that replace its part. */
        uint32_t tag = 0u;
        uint32_t length = 0u;
        size_t t = urdos_bertlv_tag_parse(data, len, &tag);
        size_t l = (t == 0u) ? 0u : urdos_bertlv_length_parse(&data[t], len - t, &length);

        if (t == 0u || l == 0u || tag != tp->tag || length != tp->total) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        data += t + l;
        len -= (uint32_t)(t + l);
    }
    /* "If the block size of the new set of data is not the same ... 'conditions of use not satisfied'." */
    if (len != tp->previous_len) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    st = pointed(card, ef, tp, &entry);
    if (st == URDOS_BERTLV_OK) {
        st = urdos_bertlv_write_value(card->fs, ef, &entry, tp->previous, data, len);
    }
    if (st != URDOS_BERTLV_OK) {
        return broken(st);
    }
    return (tp->done == tp->total) ? URDOS_SW_OK : URDOS_SW_WARN_MORE_EXPECTED;
}

/* An error ends the right to send the block again; a warning, '6C xx' and the normal end do not. */
static void after(urdos_card *card, urdos_sw sw)
{
    uint8_t sw1 = (uint8_t)(sw >> 8);

    if (sw1 != 0x90u && sw1 != 0x91u && sw1 != 0x62u && sw1 != 0x63u && sw1 != 0x6Cu) {
        card->sel.tag.flags = (uint8_t)(card->sel.tag.flags & ~URDOS_TAG_PREVIOUS_OK);
    }
}

urdos_sw urdos_cmd_retrieve_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw = target(card, cmd, URDOS_ACCESS_READ, &ef, &info);

    if (sw == URDOS_SW_OK) {
        switch (cmd->p2 & P2_BLOCK) {
        case P2_FIRST: {
            uint32_t n = 0u;

            sw = retrieve_first(card, cmd, ef, resp->buf, BLOCK_MAX, &n);
            if (sw == URDOS_SW_OK || sw == URDOS_SW_WARN_MORE_DATA) {
                resp->len = (uint16_t)n;
            }
            break;
        }
        case P2_NEXT:
            sw = retrieve_next(card, cmd, ef, resp);
            break;
        default:
            sw = retrieve_again(card, ef, resp);
            break;
        }
    }
    after(card, sw);
    return sw;
}

/*
 * A158: RETRIEVE DATA in a command session of remote management whose P3/Le is '00', the first block or the next:
 * "all data until the end of the data object from the current BER-TLV structure EF" (TS 102 226 v19 clause 7.1,
 * page 21), "The limitation of 256 bytes does not apply" (clauses 5.1.1, 5.2.1.1, pages 12 and 13), as far as
 * `cap`; what `cap` cuts is '62 F1' as the caller's room cuts it. The checks are the handler's (P1, P2, the EF, its
 * access and life cycle, the pointer of a next block). The tag pointer is left at the end of what was read: a next
 * block of a later command, or of the next script of a chain, goes on from there; a block longer than one response
 * is not sent again ('69 85', as after an error: the retransmission of clause 11.3.1 sends at most 256 octets).
 */
urdos_sw urdos_retrieve_data_all(urdos_card *card, const urdos_command *cmd, uint8_t *out, size_t cap, size_t *len)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_tag_pointer *tp = &card->sel.tag;
    uint32_t from = 0u;
    uint32_t n = 0u;
    urdos_sw sw = target(card, cmd, URDOS_ACCESS_READ, &ef, &info);

    *len = 0u;
    if (sw == URDOS_SW_OK && (cmd->p2 & P2_BLOCK) == P2_FIRST) {
        sw = retrieve_first(card, cmd, ef, out, (uint32_t)cap, &n);
        /* The pointer is moved here, not again by what a later delivery of the terminal's sends (urdos_card.pending_retrieve). */
        card->pending_retrieve = false;
    } else if (sw == URDOS_SW_OK && (cmd->p2 & P2_BLOCK) == P2_NEXT) {
        /* "Once a data object was fully retrieved, any subsequent RETRIEVE DATA ... 'Next Block' shall be rejected with '6A86'." */
        if (tp->mode != URDOS_TAG_RETRIEVE || tp->done >= tp->total) {
            sw = URDOS_SW_INCORRECT_P1P2;
        } else {
            from = tp->done;
            n = tp->total - from;
            if (n > cap) {
                n = (uint32_t)cap;
            }
            sw = object_read(card, ef, tp, from, out, n);
            if (sw == URDOS_SW_OK && from + n < tp->total) {
                sw = URDOS_SW_WARN_MORE_DATA;
            }
        }
    } else if (sw == URDOS_SW_OK) {
        /* A block sent again is the handler's (urdos_cmd_retrieve_data): at most one response. */
        sw = URDOS_SW_INCORRECT_P1P2;
    }
    if (sw == URDOS_SW_OK || sw == URDOS_SW_WARN_MORE_DATA) {
        tp->previous = from;
        tp->done = from + n;
        if (n <= BLOCK_MAX) {
            tp->previous_len = (uint16_t)n;
            tp->flags = URDOS_TAG_PREVIOUS_OK;
        } else {
            tp->previous_len = 0u;
            tp->flags = 0u;
        }
        *len = n;
    }
    after(card, sw);
    return sw;
}

urdos_sw urdos_cmd_set_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw;

    (void)resp;
    /* Clause 11.3.2.2: Lc is the length of the data, which every block has. */
    if (cmd->data_len == 0u) {
        sw = URDOS_SW_WRONG_LENGTH;
    } else {
        sw = target(card, cmd, URDOS_ACCESS_UPDATE, &ef, &info);
    }
    if (sw == URDOS_SW_OK) {
        switch (cmd->p2 & P2_BLOCK) {
        case P2_FIRST:
            sw = set_first(card, cmd, ef, &info);
            break;
        case P2_NEXT:
            sw = set_next(card, cmd, ef);
            break;
        default:
            sw = set_again(card, cmd, ef);
            break;
        }
    }
    after(card, sw);
    return sw;
}
