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

/* UrdOS: the store. A ring of pages on NOR flash with transactions. */
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/store.h"
#include "urdos/wipe.h"

/* Kinds of a page. A blank page reads 'FF' throughout. */
#define KIND_DATA 0xD1u   /* a page of a transaction: counts once its commit page exists */
#define KIND_COMMIT 0xC0u /* makes the transaction of its number exist */
#define KIND_COPY 0xA7u   /* a current page written again by cleaning: counts by itself */

/* Header of a page. */
#define H_KIND 0u
#define H_ID 1u   /* tells stores of other parameters apart */
#define H_LPN 2u
#define H_TXN 4u
#define H_SEQ 8u
#define H_TAG URDOS_STORE_H_TAG /* with a tag; the checksum follows it */

/*
 * Version 1 without a tag; version 2 with one (design row C25): a page of the one is a page of another
 * store in the other. Version 3 (A403), with or without a tag: the checksum of 64 bits. Its id byte
 * differs from the versions before in the version and, between its two layouts, in the content's length.
 */
#define FORMAT_VERSION URDOS_STORE_VERSION_CLEAR
#define FORMAT_VERSION_TAGGED URDOS_STORE_VERSION_TAGGED
#define FORMAT_VERSION_3 URDOS_STORE_VERSION_3

/*
 * Pages held back beyond what cleaning needs: a power cut costs the page that was being
 * programmed, and that page comes back only when cleaning has gone round to its unit.
 */
static uint32_t slack(uint32_t per_unit)
{
    return (per_unit > URDOS_STORE_SLACK_MIN) ? per_unit : URDOS_STORE_SLACK_MIN;
}

/*
 * The table of the 16 values a nibble can leave (the polynomial '04C11DB7' reflected, 'EDB88320', four shifts of it
 * each): a quarter of the shifts of the bit-by-bit form for 64 octets. Every page that is read is checked, and a mount
 * reads every page, so this is where a power-on spends its time.
 */
static const uint32_t CRC_NIBBLE[16] = {
    0x00000000u, 0x1DB71064u, 0x3B6E20C8u, 0x26D930ACu,
    0x76DC4190u, 0x6B6B51F4u, 0x4DB26158u, 0x5005713Cu,
    0xEDB88320u, 0xF00F9344u, 0xD6D6A3E8u, 0xCB61B38Cu,
    0x9B64C2B0u, 0x86D3D2D4u, 0xA00AE278u, 0xBDBDF21Cu
};

uint32_t urdos_crc32(uint32_t crc, const uint8_t *data, size_t len)
{
    size_t i;

    crc = ~crc;
    for (i = 0u; i < len; i++) {
        crc ^= data[i];
        crc = (crc >> 4) ^ CRC_NIBBLE[crc & 0x0Fu];
        crc = (crc >> 4) ^ CRC_NIBBLE[crc & 0x0Fu];
    }
    return ~crc;
}

/*
 * The CRC-64 of version 3 (the polynomial 'C96C5795D7870F42', ECMA-182's, reflected; the check value of
 * "123456789" is '995DC9BBDF1939FA') by a table of the 256 values an octet can leave, one look-up an octet where
 * the nibble table of the CRC-32 above takes two. A mount reads every page of the store twice and checks each
 * that is not blank, so a power-on of the Pico 2 spends most of its mount here, and on the terminal's supply
 * that mount runs inside the work waiting time of the first command (ports/pico2/start.h). The same sums as the
 * nibble table gave, 2 KB of constants; tests/test_store.c holds it to a bit-by-bit form and to the check value.
 */
static const uint64_t CRC64_TABLE[256] = {
    0x0000000000000000ULL, 0xB32E4CBE03A75F6FULL,
    0xF4843657A840A05BULL, 0x47AA7AE9ABE7FF34ULL,
    0x7BD0C384FF8F5E33ULL, 0xC8FE8F3AFC28015CULL,
    0x8F54F5D357CFFE68ULL, 0x3C7AB96D5468A107ULL,
    0xF7A18709FF1EBC66ULL, 0x448FCBB7FCB9E309ULL,
    0x0325B15E575E1C3DULL, 0xB00BFDE054F94352ULL,
    0x8C71448D0091E255ULL, 0x3F5F08330336BD3AULL,
    0x78F572DAA8D1420EULL, 0xCBDB3E64AB761D61ULL,
    0x7D9BA13851336649ULL, 0xCEB5ED8652943926ULL,
    0x891F976FF973C612ULL, 0x3A31DBD1FAD4997DULL,
    0x064B62BCAEBC387AULL, 0xB5652E02AD1B6715ULL,
    0xF2CF54EB06FC9821ULL, 0x41E11855055BC74EULL,
    0x8A3A2631AE2DDA2FULL, 0x39146A8FAD8A8540ULL,
    0x7EBE1066066D7A74ULL, 0xCD905CD805CA251BULL,
    0xF1EAE5B551A2841CULL, 0x42C4A90B5205DB73ULL,
    0x056ED3E2F9E22447ULL, 0xB6409F5CFA457B28ULL,
    0xFB374270A266CC92ULL, 0x48190ECEA1C193FDULL,
    0x0FB374270A266CC9ULL, 0xBC9D3899098133A6ULL,
    0x80E781F45DE992A1ULL, 0x33C9CD4A5E4ECDCEULL,
    0x7463B7A3F5A932FAULL, 0xC74DFB1DF60E6D95ULL,
    0x0C96C5795D7870F4ULL, 0xBFB889C75EDF2F9BULL,
    0xF812F32EF538D0AFULL, 0x4B3CBF90F69F8FC0ULL,
    0x774606FDA2F72EC7ULL, 0xC4684A43A15071A8ULL,
    0x83C230AA0AB78E9CULL, 0x30EC7C140910D1F3ULL,
    0x86ACE348F355AADBULL, 0x3582AFF6F0F2F5B4ULL,
    0x7228D51F5B150A80ULL, 0xC10699A158B255EFULL,
    0xFD7C20CC0CDAF4E8ULL, 0x4E526C720F7DAB87ULL,
    0x09F8169BA49A54B3ULL, 0xBAD65A25A73D0BDCULL,
    0x710D64410C4B16BDULL, 0xC22328FF0FEC49D2ULL,
    0x85895216A40BB6E6ULL, 0x36A71EA8A7ACE989ULL,
    0x0ADDA7C5F3C4488EULL, 0xB9F3EB7BF06317E1ULL,
    0xFE5991925B84E8D5ULL, 0x4D77DD2C5823B7BAULL,
    0x64B62BCAEBC387A1ULL, 0xD7986774E864D8CEULL,
    0x90321D9D438327FAULL, 0x231C512340247895ULL,
    0x1F66E84E144CD992ULL, 0xAC48A4F017EB86FDULL,
    0xEBE2DE19BC0C79C9ULL, 0x58CC92A7BFAB26A6ULL,
    0x9317ACC314DD3BC7ULL, 0x2039E07D177A64A8ULL,
    0x67939A94BC9D9B9CULL, 0xD4BDD62ABF3AC4F3ULL,
    0xE8C76F47EB5265F4ULL, 0x5BE923F9E8F53A9BULL,
    0x1C4359104312C5AFULL, 0xAF6D15AE40B59AC0ULL,
    0x192D8AF2BAF0E1E8ULL, 0xAA03C64CB957BE87ULL,
    0xEDA9BCA512B041B3ULL, 0x5E87F01B11171EDCULL,
    0x62FD4976457FBFDBULL, 0xD1D305C846D8E0B4ULL,
    0x96797F21ED3F1F80ULL, 0x2557339FEE9840EFULL,
    0xEE8C0DFB45EE5D8EULL, 0x5DA24145464902E1ULL,
    0x1A083BACEDAEFDD5ULL, 0xA9267712EE09A2BAULL,
    0x955CCE7FBA6103BDULL, 0x267282C1B9C65CD2ULL,
    0x61D8F8281221A3E6ULL, 0xD2F6B4961186FC89ULL,
    0x9F8169BA49A54B33ULL, 0x2CAF25044A02145CULL,
    0x6B055FEDE1E5EB68ULL, 0xD82B1353E242B407ULL,
    0xE451AA3EB62A1500ULL, 0x577FE680B58D4A6FULL,
    0x10D59C691E6AB55BULL, 0xA3FBD0D71DCDEA34ULL,
    0x6820EEB3B6BBF755ULL, 0xDB0EA20DB51CA83AULL,
    0x9CA4D8E41EFB570EULL, 0x2F8A945A1D5C0861ULL,
    0x13F02D374934A966ULL, 0xA0DE61894A93F609ULL,
    0xE7741B60E174093DULL, 0x545A57DEE2D35652ULL,
    0xE21AC88218962D7AULL, 0x5134843C1B317215ULL,
    0x169EFED5B0D68D21ULL, 0xA5B0B26BB371D24EULL,
    0x99CA0B06E7197349ULL, 0x2AE447B8E4BE2C26ULL,
    0x6D4E3D514F59D312ULL, 0xDE6071EF4CFE8C7DULL,
    0x15BB4F8BE788911CULL, 0xA6950335E42FCE73ULL,
    0xE13F79DC4FC83147ULL, 0x521135624C6F6E28ULL,
    0x6E6B8C0F1807CF2FULL, 0xDD45C0B11BA09040ULL,
    0x9AEFBA58B0476F74ULL, 0x29C1F6E6B3E0301BULL,
    0xC96C5795D7870F42ULL, 0x7A421B2BD420502DULL,
    0x3DE861C27FC7AF19ULL, 0x8EC62D7C7C60F076ULL,
    0xB2BC941128085171ULL, 0x0192D8AF2BAF0E1EULL,
    0x4638A2468048F12AULL, 0xF516EEF883EFAE45ULL,
    0x3ECDD09C2899B324ULL, 0x8DE39C222B3EEC4BULL,
    0xCA49E6CB80D9137FULL, 0x7967AA75837E4C10ULL,
    0x451D1318D716ED17ULL, 0xF6335FA6D4B1B278ULL,
    0xB199254F7F564D4CULL, 0x02B769F17CF11223ULL,
    0xB4F7F6AD86B4690BULL, 0x07D9BA1385133664ULL,
    0x4073C0FA2EF4C950ULL, 0xF35D8C442D53963FULL,
    0xCF273529793B3738ULL, 0x7C0979977A9C6857ULL,
    0x3BA3037ED17B9763ULL, 0x888D4FC0D2DCC80CULL,
    0x435671A479AAD56DULL, 0xF0783D1A7A0D8A02ULL,
    0xB7D247F3D1EA7536ULL, 0x04FC0B4DD24D2A59ULL,
    0x3886B22086258B5EULL, 0x8BA8FE9E8582D431ULL,
    0xCC0284772E652B05ULL, 0x7F2CC8C92DC2746AULL,
    0x325B15E575E1C3D0ULL, 0x8175595B76469CBFULL,
    0xC6DF23B2DDA1638BULL, 0x75F16F0CDE063CE4ULL,
    0x498BD6618A6E9DE3ULL, 0xFAA59ADF89C9C28CULL,
    0xBD0FE036222E3DB8ULL, 0x0E21AC88218962D7ULL,
    0xC5FA92EC8AFF7FB6ULL, 0x76D4DE52895820D9ULL,
    0x317EA4BB22BFDFEDULL, 0x8250E80521188082ULL,
    0xBE2A516875702185ULL, 0x0D041DD676D77EEAULL,
    0x4AAE673FDD3081DEULL, 0xF9802B81DE97DEB1ULL,
    0x4FC0B4DD24D2A599ULL, 0xFCEEF8632775FAF6ULL,
    0xBB44828A8C9205C2ULL, 0x086ACE348F355AADULL,
    0x34107759DB5DFBAAULL, 0x873E3BE7D8FAA4C5ULL,
    0xC094410E731D5BF1ULL, 0x73BA0DB070BA049EULL,
    0xB86133D4DBCC19FFULL, 0x0B4F7F6AD86B4690ULL,
    0x4CE50583738CB9A4ULL, 0xFFCB493D702BE6CBULL,
    0xC3B1F050244347CCULL, 0x709FBCEE27E418A3ULL,
    0x3735C6078C03E797ULL, 0x841B8AB98FA4B8F8ULL,
    0xADDA7C5F3C4488E3ULL, 0x1EF430E13FE3D78CULL,
    0x595E4A08940428B8ULL, 0xEA7006B697A377D7ULL,
    0xD60ABFDBC3CBD6D0ULL, 0x6524F365C06C89BFULL,
    0x228E898C6B8B768BULL, 0x91A0C532682C29E4ULL,
    0x5A7BFB56C35A3485ULL, 0xE955B7E8C0FD6BEAULL,
    0xAEFFCD016B1A94DEULL, 0x1DD181BF68BDCBB1ULL,
    0x21AB38D23CD56AB6ULL, 0x9285746C3F7235D9ULL,
    0xD52F0E859495CAEDULL, 0x6601423B97329582ULL,
    0xD041DD676D77EEAAULL, 0x636F91D96ED0B1C5ULL,
    0x24C5EB30C5374EF1ULL, 0x97EBA78EC690119EULL,
    0xAB911EE392F8B099ULL, 0x18BF525D915FEFF6ULL,
    0x5F1528B43AB810C2ULL, 0xEC3B640A391F4FADULL,
    0x27E05A6E926952CCULL, 0x94CE16D091CE0DA3ULL,
    0xD3646C393A29F297ULL, 0x604A2087398EADF8ULL,
    0x5C3099EA6DE60CFFULL, 0xEF1ED5546E415390ULL,
    0xA8B4AFBDC5A6ACA4ULL, 0x1B9AE303C601F3CBULL,
    0x56ED3E2F9E224471ULL, 0xE5C372919D851B1EULL,
    0xA26908783662E42AULL, 0x114744C635C5BB45ULL,
    0x2D3DFDAB61AD1A42ULL, 0x9E13B115620A452DULL,
    0xD9B9CBFCC9EDBA19ULL, 0x6A978742CA4AE576ULL,
    0xA14CB926613CF817ULL, 0x1262F598629BA778ULL,
    0x55C88F71C97C584CULL, 0xE6E6C3CFCADB0723ULL,
    0xDA9C7AA29EB3A624ULL, 0x69B2361C9D14F94BULL,
    0x2E184CF536F3067FULL, 0x9D36004B35545910ULL,
    0x2B769F17CF112238ULL, 0x9858D3A9CCB67D57ULL,
    0xDFF2A94067518263ULL, 0x6CDCE5FE64F6DD0CULL,
    0x50A65C93309E7C0BULL, 0xE388102D33392364ULL,
    0xA4226AC498DEDC50ULL, 0x170C267A9B79833FULL,
    0xDCD7181E300F9E5EULL, 0x6FF954A033A8C131ULL,
    0x28532E49984F3E05ULL, 0x9B7D62F79BE8616AULL,
    0xA707DB9ACF80C06DULL, 0x14299724CC279F02ULL,
    0x5383EDCD67C06036ULL, 0xE0ADA17364673F59ULL,
};

uint64_t urdos_crc64(uint64_t crc, const uint8_t *data, size_t len)
{
    size_t i;

    crc = ~crc;
    for (i = 0u; i < len; i++) {
        crc = (crc >> 8) ^ CRC64_TABLE[(crc ^ data[i]) & 0xFFu];
    }
    return ~crc;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static bool geometry_ok(const urdos_flash *flash)
{
    return flash != NULL && flash->read != NULL && flash->program_unit >= URDOS_STORE_PAGE_MIN &&
           flash->program_unit <= URDOS_STORE_PAGE_MAX && flash->erase_unit >= flash->program_unit &&
           flash->erase_unit % flash->program_unit == 0u && flash->erase_unit / flash->program_unit <= 0x1000u &&
           flash->size >= 4u * flash->erase_unit && flash->size % flash->erase_unit == 0u &&
           flash->size / flash->program_unit < URDOS_STORE_NO_PAGE;
}

uint16_t urdos_store_max_logical_pages(const urdos_flash *flash)
{
    uint32_t pages;
    uint32_t per_unit;

    if (!geometry_ok(flash)) {
        return 0u;
    }
    pages = flash->size / flash->program_unit;
    per_unit = flash->erase_unit / flash->program_unit;
    if (pages < 2u * per_unit + slack(per_unit) + 3u) {
        return 0u;
    }
    /* Old and new copy of every page, the commit page, a unit to clean into, the rest of the writer's unit, the slack. */
    return (uint16_t)((pages - 1u - 2u * per_unit - slack(per_unit)) / 2u);
}

/* Whether the pages carry a tag (urdos/store.h): a cipher with one. */
static bool flash_tagged(const urdos_flash *flash)
{
    return flash->cipher != NULL && flash->cipher->tag != NULL;
}

static bool tagged(const urdos_store *s)
{
    return flash_tagged(s->flash);
}

/* Where a page's checksum is: the last octets of its header (four, or eight in version 3), after the tag when the pages carry one. */
static uint16_t crc_at(const urdos_store *s)
{
    return (uint16_t)(s->header - s->sum);
}

/* Whether the checksum of the page holds: over the header before it and the content, in the store's version. */
static bool sum_holds(const urdos_store *s, const uint8_t *page)
{
    uint16_t at = crc_at(s);
    uint64_t want;
    uint64_t have = 0u;
    uint16_t i;

    if (s->sum == URDOS_STORE_SUM) {
        want = urdos_crc64(urdos_crc64(0u, page, at), &page[s->header], s->content);
    } else {
        want = urdos_crc32(urdos_crc32(0u, page, at), &page[s->header], s->content);
    }
    for (i = 0u; i < s->sum; i++) {
        have = (have << 8) | page[at + i];
    }
    return have == want;
}

/* The checksum written into the page, big-endian, in the store's version. */
static void sum_put(const urdos_store *s, uint8_t *page)
{
    uint16_t at = crc_at(s);
    uint64_t sum;
    uint16_t i;

    if (s->sum == URDOS_STORE_SUM) {
        sum = urdos_crc64(urdos_crc64(0u, page, at), &page[s->header], s->content);
    } else {
        sum = urdos_crc32(urdos_crc32(0u, page, at), &page[s->header], s->content);
    }
    for (i = s->sum; i > 0u; i--) {
        page[at + i - 1u] = (uint8_t)sum;
        sum >>= 8;
    }
}

/* One byte from the parameters a store was made with: a page of another store is not taken for one of this. */
static uint8_t store_id(const urdos_store *s)
{
    return (uint8_t)(s->version ^ (s->logical_pages & 0xFFu) ^ (s->logical_pages >> 8) ^ (s->per_unit & 0xFFu) ^ (s->per_unit >> 8) ^
                     (s->content & 0xFFu));
}

static uint32_t page_address(const urdos_store *s, uint16_t ppn)
{
    return (uint32_t)ppn * s->flash->program_unit;
}

typedef enum {
    PAGE_BLANK = 0,
    PAGE_GARBAGE,
    PAGE_FOREIGN, /* a whole page of a store with other parameters */
    PAGE_FORGED,  /* its checksum holds and its tag does not (design row C25) */
    PAGE_VALID
} page_state;

typedef enum {
    TAG_ERROR = 0, /* the tag could not be computed: the page does not read */
    TAG_FAILS,
    TAG_HOLDS
} tag_verdict;

/*
 * Whether the page carries the tag of what it says and holds at `ppn`. Compared in constant time and twice, in two
 * forms that one skipped branch does not make agree: the library's comparison,
 * then the difference of every octet gathered; a page holds only when both say so.
 */
static tag_verdict tag_check(const urdos_store *s, uint16_t ppn, const uint8_t *page)
{
    uint8_t want[URDOS_STORE_TAG];
    volatile uint8_t differ = 0u;
    bool same;
    uint16_t i;

    if (!s->flash->cipher->tag(s->flash->cipher->ctx, ppn, page, &page[s->header], s->content, want)) {
        urdos_wipe(want, sizeof(want));
        return TAG_ERROR;
    }
    same = urdos_same_octets(want, &page[H_TAG], URDOS_STORE_TAG);
    for (i = 0u; i < URDOS_STORE_TAG; i++) {
        differ = (uint8_t)(differ | (uint8_t)(want[i] ^ page[H_TAG + i]));
    }
    urdos_wipe(want, sizeof(want));
    return (same && differ == 0u) ? TAG_HOLDS : TAG_FAILS;
}

/*
 * Read a page and say what it is. `page` holds one program unit. With a tag, a page whose checksum holds is proven
 * before anything of its header is taken (`prove`), and always before it may say that it is another store's; a
 * caller that only asks whether the page is blank, or that proves the one page it takes afterwards, leaves it.
 */
static bool load(const urdos_store *s, uint16_t ppn, uint8_t *page, page_state *state, bool prove)
{
    uint16_t size = s->flash->program_unit;
    uint16_t i;
    bool blank = true;

    if (!s->flash->read(s->flash->ctx, page_address(s, ppn), page, size)) {
        return false;
    }
    for (i = 0u; i < size; i++) {
        if (page[i] != 0xFFu) {
            blank = false;
            break;
        }
    }
    if (blank) {
        *state = PAGE_BLANK;
        return true;
    }
    *state = PAGE_GARBAGE;
    /* A page that a power cut stopped, or that an erase cut left half done: its checksum does not hold. */
    if (!sum_holds(s, page)) {
        return true;
    }
    /* Every page the store programs carries its tag: one whose checksum holds and whose tag does not was not written by it. */
    if (tagged(s) && (prove || page[H_ID] != store_id(s))) {
        tag_verdict verdict = tag_check(s, ppn, page);

        if (verdict == TAG_ERROR) {
            return false;
        }
        if (verdict != TAG_HOLDS) {
            *state = PAGE_FORGED;
            return true;
        }
    }
    if (page[H_KIND] != KIND_DATA && page[H_KIND] != KIND_COMMIT && page[H_KIND] != KIND_COPY) {
        return true;
    }
    if (page[H_ID] != store_id(s)) {
        *state = PAGE_FOREIGN;
        return true;
    }
    if (page[H_KIND] != KIND_COMMIT && get16(&page[H_LPN]) >= s->logical_pages) {
        return true;
    }
    *state = PAGE_VALID;
    return true;
}

/* A page whose tag does not hold was found: counted, and reported once (urdos_store_alarm). */
static void forged_found(urdos_store *s)
{
    if (s->forged != 0xFFFFu) {
        s->forged++;
    }
    s->alarm = true;
}

static uint32_t free_pages(const urdos_store *s)
{
    return (uint32_t)(s->per_unit - s->head_page) + (uint32_t)s->cleaned * s->per_unit;
}

/* Program one page at the head. `content` may be NULL for a page without content. */
static urdos_store_error append(urdos_store *s, uint8_t kind, uint16_t lpn, uint32_t txn, const uint8_t *content, uint16_t *where)
{
    uint8_t page[URDOS_STORE_PAGE_MAX];
    uint8_t back[URDOS_STORE_PAGE_MAX];
    uint16_t size = s->flash->program_unit;
    uint16_t ppn;
    bool programmed;

    for (;;) {
        if (s->head_page >= s->per_unit) {
            uint16_t next = (uint16_t)((s->head_unit + 1u) % s->units);

            if (s->cleaned == 0u) {
                return URDOS_STORE_ERR_FULL;
            }
            /* The unit is erased as the writer enters it; an earlier erase is not trusted. */
            if (s->flash->working != NULL) {
                s->flash->working(s->flash->ctx);
            }
            /* The writer is in the next unit from here on, also when the erase fails: its content is undefined. */
            s->head_unit = next;
            s->cleaned--;
            s->head_page = s->per_unit;
            if (s->flash->erase == NULL || !s->flash->erase(s->flash->ctx, (uint32_t)next * s->flash->erase_unit)) {
                /* An erase refused is a failure the store cannot absorb (EVENT_MEMORY_FAILURE). */
                s->failed = true;
                s->cleaned++;
                s->head_unit = (uint16_t)((next + s->units - 1u) % s->units);
                return URDOS_STORE_ERR_FLASH;
            }
            s->head_page = 0u;
            s->head_blank = true;
        }
        ppn = (uint16_t)(s->head_unit * s->per_unit + s->head_page);
        s->head_page++;
        if (!s->head_blank) {
            /*
             * After a start the writer goes on in the unit it stood in. The page a power cut
             * interrupted is not blank and is passed over; so is anything else that is not.
             */
            page_state state;

            if (!load(s, ppn, page, &state, false)) {
                return URDOS_STORE_ERR_FLASH;
            }
            if (state != PAGE_BLANK) {
                continue;
            }
        }
        memset(page, 0xFF, size);
        page[H_KIND] = kind;
        page[H_ID] = store_id(s);
        put16(&page[H_LPN], lpn);
        put32(&page[H_TXN], txn);
        put32(&page[H_SEQ], s->seq_next);
        if (content != NULL) {
            memcpy(&page[s->header], content, s->content);
            /* Ciphered under this page's running number and place, which no other page of this format has together. */
            if (s->flash->cipher != NULL
                && !s->flash->cipher->apply(s->flash->cipher->ctx, s->seq_next, ppn, lpn, &page[s->header], s->content)) {
                urdos_wipe(page, sizeof(page));
                return URDOS_STORE_ERR_FLASH;
            }
        }
        /* The tag over the header and the content as they go to the flash, at this place; then the checksum over both. */
        if (tagged(s) && !s->flash->cipher->tag(s->flash->cipher->ctx, ppn, page, &page[s->header], s->content, &page[H_TAG])) {
            urdos_wipe(page, sizeof(page));
            return URDOS_STORE_ERR_FLASH;
        }
        sum_put(s, page);
        programmed = s->flash->program != NULL && s->flash->program(s->flash->ctx, page_address(s, ppn), page, size);
        /*
         * The running number is spent with the attempt: a page the flash said it refused, or that did not read back,
         * may hold it whole all the same, and a second page with its number would be a ring this code did not write.
         */
        s->seq_next++;
        if (!programmed || !s->flash->read(s->flash->ctx, page_address(s, ppn), back, size)) {
            /* Refused, not retried on the next page as a page that did not take is (EVENT_MEMORY_FAILURE). */
            s->failed = true;
            return URDOS_STORE_ERR_FLASH;
        }
        if (memcmp(page, back, size) == 0) {
            *where = ppn;
            return URDOS_STORE_OK;
        }
        /* The page did not take what was programmed: it is left behind and the next one is tried. */
    }
}

/*
 * The content of a physical page that the map names; false when it no longer reads as it was written. Every read of a
 * page from the flash comes here and is proven (design row C25): a page changed since the mount by someone without the
 * key is counted and never deciphered.
 */
static bool content_of(urdos_store *s, uint16_t ppn, uint8_t *content)
{
    uint8_t page[URDOS_STORE_PAGE_MAX];
    page_state state;

    if (!load(s, ppn, page, &state, true)) {
        return false;
    }
    if (state == PAGE_FORGED) {
        forged_found(s);
    }
    if (state != PAGE_VALID) {
        /* A page of the map lost is an irrecoverable memory failure (TS 102 241 v18.1 clause 6.2). */
        s->failed = true;
        return false;
    }
    memcpy(content, &page[s->header], s->content);
    if (s->flash->cipher != NULL
        && !s->flash->cipher->apply(s->flash->cipher->ctx, get32(&page[H_SEQ]), ppn, get16(&page[H_LPN]), content, s->content)) {
        urdos_wipe(content, s->content);
        return false;
    }
    return true;
}

/* Move what is still current out of the oldest unit; it then holds nothing current. */
static urdos_store_error clean(urdos_store *s)
{
    uint16_t unit = (uint16_t)((s->head_unit + s->cleaned + 1u) % s->units);
    uint16_t *pending = &s->map[s->logical_pages];
    uint8_t header[URDOS_STORE_HEADER];
    uint8_t content[URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER];
    uint16_t i;

    for (i = 0u; i < s->per_unit; i++) {
        uint16_t ppn = (uint16_t)(unit * s->per_unit + i);
        uint16_t lpn;
        uint16_t moved;
        urdos_store_error error;

        if (!s->flash->read(s->flash->ctx, page_address(s, ppn), header, sizeof(header))) {
            return URDOS_STORE_ERR_FLASH;
        }
        lpn = get16(&header[H_LPN]);
        if ((header[H_KIND] != KIND_DATA && header[H_KIND] != KIND_COPY) || lpn >= s->logical_pages) {
            continue;
        }
        if (s->map[lpn] == ppn) {
            /* What the last commit made current: a copy that needs no commit. */
            if (!content_of(s, ppn, content)) {
                return URDOS_STORE_ERR_FLASH;
            }
            error = append(s, KIND_COPY, lpn, 0u, content, &moved);
            if (error != URDOS_STORE_OK) {
                return error;
            }
            s->map[lpn] = moved;
        } else if (s->open && pending[lpn] == ppn) {
            /* A page of the open transaction stays one: without its commit it counts for nothing. */
            if (!content_of(s, ppn, content)) {
                return URDOS_STORE_ERR_FLASH;
            }
            error = append(s, KIND_DATA, lpn, s->txn, content, &moved);
            if (error != URDOS_STORE_OK) {
                return error;
            }
            pending[lpn] = moved;
        }
    }
    urdos_wipe(content, sizeof(content));
    s->cleaned++;
    return URDOS_STORE_OK;
}

/*
 * Make room for `wanted` pages. Cleaning goes on until, after them, a whole unit could still be
 * moved and the slack is there; twice round the ring at most, which wins back everything that
 * can be won. It is enough when a unit could still be moved: the slack is what power cuts used.
 */
static urdos_store_error make_room(urdos_store *s, uint32_t wanted)
{
    uint32_t rounds = 0u;

    while (free_pages(s) < wanted + s->per_unit + slack(s->per_unit)) {
        urdos_store_error error;

        if (s->cleaned >= s->units - 1u || rounds > 2u * (uint32_t)s->units) {
            break;
        }
        error = clean(s);
        if (error != URDOS_STORE_OK) {
            return error;
        }
        rounds++;
    }
    return (free_pages(s) >= wanted + s->per_unit) ? URDOS_STORE_OK : URDOS_STORE_ERR_FULL;
}

static void forget_transaction(urdos_store *s)
{
    uint16_t *pending = &s->map[s->logical_pages];
    uint16_t i;

    /*
     * A slot the transaction wrote holds what is now nowhere, whether it still waits for the
     * flash or was put there for a commit that will not come.
     */
    for (i = 0u; i < URDOS_STORE_CACHE_SLOTS; i++) {
        if (s->cache[i].used && (s->cache[i].dirty || pending[s->cache[i].lpn] != URDOS_STORE_NO_PAGE)) {
            s->cache[i].used = false;
            s->cache[i].dirty = false;
            /* What the transaction wrote, a PIN or a key among it, is overwritten in the RAM as well. */
            urdos_wipe(s->cache[i].data, s->content);
        }
    }
    for (i = 0u; i < s->logical_pages; i++) {
        pending[i] = URDOS_STORE_NO_PAGE;
    }
    s->open = false;
    s->txn_pages = 0u;
}

void urdos_store_abort(urdos_store *store)
{
    if (store->mounted && store->open) {
        forget_transaction(store);
    }
    store->lost = false;
}

bool urdos_store_begin(urdos_store *store)
{
    if (!store->mounted || store->open) {
        return false;
    }
    store->lost = false;
    /* A number is used once, whether its transaction commits or not. */
    store->txn = store->txn_next++;
    store->txn_pages = 0u;
    store->open = true;
    return true;
}

static urdos_store_error flush(urdos_store *s, urdos_store_slot *slot)
{
    uint16_t *pending = &s->map[s->logical_pages];
    uint16_t where;
    urdos_store_error error;

    /* One page more than this one: the commit page has to fit after it. */
    error = make_room(s, 2u);
    if (error != URDOS_STORE_OK) {
        return error;
    }
    error = append(s, KIND_DATA, slot->lpn, s->txn, slot->data, &where);
    if (error != URDOS_STORE_OK) {
        return error;
    }
    pending[slot->lpn] = where;
    slot->dirty = false;
    s->txn_pages++;
    return URDOS_STORE_OK;
}

bool urdos_store_commit(urdos_store *store)
{
    uint16_t *pending = &store->map[store->logical_pages];
    uint16_t where;
    uint16_t i;

    if (!store->mounted || !store->open) {
        /* The end of a transaction that lost a write: its owner is told here, and the store takes writes again. */
        store->lost = false;
        return false;
    }
    for (i = 0u; i < URDOS_STORE_CACHE_SLOTS; i++) {
        if (store->cache[i].used && store->cache[i].dirty && flush(store, &store->cache[i]) != URDOS_STORE_OK) {
            forget_transaction(store);
            return false;
        }
    }
    if (store->txn_pages != 0u) {
        /* The one program operation that makes the transaction exist. */
        if (make_room(store, 1u) != URDOS_STORE_OK ||
            append(store, KIND_COMMIT, URDOS_STORE_NO_PAGE, store->txn, NULL, &where) != URDOS_STORE_OK) {
            forget_transaction(store);
            return false;
        }
        for (i = 0u; i < store->logical_pages; i++) {
            if (pending[i] != URDOS_STORE_NO_PAGE) {
                store->map[i] = pending[i];
                pending[i] = URDOS_STORE_NO_PAGE;
            }
        }
    }
    store->open = false;
    store->txn_pages = 0u;
    return true;
}

/* The slot that holds a logical page, loaded if it was not; NULL when the flash fails. */
static urdos_store_slot *slot_for(urdos_store *s, uint16_t lpn, bool for_write)
{
    uint16_t *pending = &s->map[s->logical_pages];
    urdos_store_slot *slot = NULL;
    urdos_store_slot *victim = NULL;
    uint16_t ppn;
    uint16_t i;

    for (i = 0u; i < URDOS_STORE_CACHE_SLOTS; i++) {
        if (s->cache[i].used && s->cache[i].lpn == lpn) {
            slot = &s->cache[i];
            break;
        }
    }
    if (slot == NULL) {
        /* A free slot, else the one not used for longest that needs no write, else the oldest: it is written out. */
        for (i = 0u; i < URDOS_STORE_CACHE_SLOTS; i++) {
            urdos_store_slot *c = &s->cache[i];

            if (!c->used) {
                victim = c;
                break;
            }
            if (victim == NULL || (victim->dirty && !c->dirty) || (victim->dirty == c->dirty && c->age < victim->age)) {
                victim = c;
            }
        }
        if (victim->used && victim->dirty) {
            if (!for_write || flush(s, victim) != URDOS_STORE_OK) {
                /* A read never writes: with every slot waiting for the commit it goes past the cache. */
                return NULL;
            }
        }
        slot = victim;
        slot->used = false;
        ppn = (s->open && pending[lpn] != URDOS_STORE_NO_PAGE) ? pending[lpn] : s->map[lpn];
        if (ppn == URDOS_STORE_NO_PAGE) {
            memset(slot->data, 0xFF, s->content);
        } else if (!content_of(s, ppn, slot->data)) {
            return NULL;
        }
        slot->lpn = lpn;
        slot->dirty = false;
        slot->used = true;
    }
    slot->age = ++s->clock;
    return slot;
}

uint32_t urdos_store_size(const urdos_store *store)
{
    return store->mounted ? (uint32_t)store->logical_pages * store->content : 0u;
}

bool urdos_store_read(urdos_store *store, uint32_t at, uint8_t *out, size_t len)
{
    uint16_t *pending = &store->map[store->logical_pages];

    if (!store->mounted || at > urdos_store_size(store) || len > urdos_store_size(store) - at) {
        return false;
    }
    while (len > 0u) {
        uint16_t lpn = (uint16_t)(at / store->content);
        uint16_t off = (uint16_t)(at % store->content);
        uint16_t n = (uint16_t)(store->content - off);
        uint8_t content[URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER];
        const uint8_t *from = NULL;
        uint16_t i;

        if (n > len) {
            n = (uint16_t)len;
        }
        for (i = 0u; i < URDOS_STORE_CACHE_SLOTS; i++) {
            if (store->cache[i].used && store->cache[i].lpn == lpn) {
                store->cache[i].age = ++store->clock;
                from = store->cache[i].data;
            }
        }
        if (from == NULL) {
            uint16_t ppn = (store->open && pending[lpn] != URDOS_STORE_NO_PAGE) ? pending[lpn] : store->map[lpn];

            /* A page nothing was written to reads as erased flash does. */
            if (ppn == URDOS_STORE_NO_PAGE) {
                memset(content, 0xFF, store->content);
            } else if (!content_of(store, ppn, content)) {
                return false;
            }
            from = content;
        }
        memcpy(out, &from[off], n);
        if (from == content) {
            urdos_wipe(content, sizeof(content));
        }
        out += n;
        at += n;
        len -= n;
    }
    return true;
}

bool urdos_store_write(urdos_store *store, uint32_t at, const uint8_t *data, size_t len)
{
    bool own = false;

    if (!store->mounted || store->lost || at > urdos_store_size(store) || len > urdos_store_size(store) - at) {
        return false;
    }
    if (!store->open) {
        if (!urdos_store_begin(store)) {
            return false;
        }
        own = true;
    }
    while (len > 0u) {
        uint16_t lpn = (uint16_t)(at / store->content);
        uint16_t off = (uint16_t)(at % store->content);
        uint16_t n = (uint16_t)(store->content - off);
        urdos_store_slot *slot;

        if (n > len) {
            n = (uint16_t)len;
        }
        slot = slot_for(store, lpn, true);
        if (slot == NULL) {
            forget_transaction(store);
            store->lost = !own;
            return false;
        }
        memcpy(&slot->data[off], data, n);
        slot->dirty = true;
        data += n;
        at += n;
        len -= n;
    }
    return own ? urdos_store_commit(store) : true;
}

static bool storage_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    return urdos_store_read((urdos_store *)ctx, at, out, len);
}

static bool storage_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    return urdos_store_write((urdos_store *)ctx, at, data, len);
}

static bool storage_begin(void *ctx)
{
    return urdos_store_begin((urdos_store *)ctx);
}

static bool storage_commit(void *ctx)
{
    return urdos_store_commit((urdos_store *)ctx);
}

static void storage_abort(void *ctx)
{
    urdos_store_abort((urdos_store *)ctx);
}

urdos_store *urdos_store_of(const urdos_storage *storage)
{
    /* Only a store's own view reads through storage_read, and its context is the store (urdos_store_storage). */
    return (storage != NULL && storage->read == storage_read) ? (urdos_store *)storage->ctx : NULL;
}

bool urdos_store_alarm(urdos_store *store)
{
    bool alarm;

    if (store == NULL) {
        return false;
    }
    alarm = store->alarm;
    store->alarm = false;
    return alarm;
}

bool urdos_store_failure(urdos_store *store)
{
    bool failed;

    if (store == NULL) {
        return false;
    }
    failed = store->failed;
    store->failed = false;
    return failed;
}

const urdos_storage *urdos_store_storage(urdos_store *store)
{
    store->storage.ctx = store;
    store->storage.size = urdos_store_size(store);
    store->storage.read = storage_read;
    store->storage.write = storage_write;
    store->storage.begin = storage_begin;
    store->storage.commit = storage_commit;
    store->storage.abort = storage_abort;
    /* The store's transactions are its own. */
    store->storage.tx = NULL;
    store->storage.room = NULL;
    return &store->storage;
}

/* The version of the format a flash of this cipher had before version 3: 1 in clear, 2 with a tag. */
static uint8_t version_before(const urdos_flash *flash)
{
    return flash_tagged(flash) ? FORMAT_VERSION_TAGGED : FORMAT_VERSION;
}

static urdos_store_error prepare(urdos_store *s, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages, uint8_t version)
{
    uint16_t i;

    memset(s, 0, sizeof(*s));
    if (!geometry_ok(flash) || map == NULL || logical_pages == 0u || logical_pages > urdos_store_max_logical_pages(flash)) {
        return URDOS_STORE_ERR_PARAMETER;
    }
    s->flash = flash;
    s->map = map;
    s->logical_pages = logical_pages;
    s->pages = (uint16_t)(flash->size / flash->program_unit);
    s->per_unit = (uint16_t)(flash->erase_unit / flash->program_unit);
    s->units = (uint16_t)(s->pages / s->per_unit);
    s->version = version;
    if (version == FORMAT_VERSION_3) {
        s->sum = URDOS_STORE_SUM;
        s->header = flash_tagged(flash) ? URDOS_STORE_HEADER_V3_TAGGED : URDOS_STORE_HEADER_V3;
    } else {
        s->sum = 4u;
        s->header = flash_tagged(flash) ? URDOS_STORE_HEADER_TAGGED : URDOS_STORE_HEADER;
    }
    s->content = (uint16_t)(flash->program_unit - s->header);
    for (i = 0u; i < logical_pages; i++) {
        map[i] = URDOS_STORE_NO_PAGE;
        map[logical_pages + i] = URDOS_STORE_NO_PAGE;
    }
    return URDOS_STORE_OK;
}

static bool unit_holds_current(const urdos_store *s, uint16_t unit)
{
    uint16_t i;

    for (i = 0u; i < s->logical_pages; i++) {
        if (s->map[i] != URDOS_STORE_NO_PAGE && s->map[i] / s->per_unit == unit) {
            return true;
        }
    }
    return false;
}

/*
 * One pass of the mount over the flash. The first scan finds the page written last: the writer stood there. With a tag,
 * it proves only the page it takes (`prove_all` false), since that page is all it keeps of the scan; if that page does
 * not hold, `*again` asks for a pass that proves every page of the first scan as well (a writer of the flash put a
 * page there, and the page written last is another). The second scan proves every page it takes. `*seen` is set when the
 * first scan found a page whose checksum holds in the store's version, whatever else it is.
 */
static urdos_store_error mount_pass(urdos_store *store, bool prove_all, bool *again, bool *seen)
{
    uint8_t page[URDOS_STORE_PAGE_MAX];
    uint16_t logical_pages = store->logical_pages;
    uint16_t *map = store->map;
    uint16_t *pending = &map[logical_pages];
    page_state state;
    uint32_t newest_seq = 0u;
    uint32_t newest_txn = 0u;
    uint32_t last_seq = 0u;
    uint32_t open_txn = 0u;
    uint16_t newest = URDOS_STORE_NO_PAGE;
    uint16_t ppn;
    uint16_t step;
    uint16_t i;
    bool any_open = false;
    bool first = true;

    *again = false;
    for (ppn = 0u; ppn < store->pages; ppn++) {
        if (!load(store, ppn, page, &state, prove_all)) {
            return URDOS_STORE_ERR_FLASH;
        }
        if (state == PAGE_FOREIGN || state == PAGE_FORGED || state == PAGE_VALID) {
            *seen = true;
        }
        if (state == PAGE_FOREIGN) {
            return URDOS_STORE_ERR_FORMAT;
        }
        if (state != PAGE_VALID) {
            continue;
        }
        if (newest == URDOS_STORE_NO_PAGE || get32(&page[H_SEQ]) > newest_seq) {
            newest = ppn;
            newest_seq = get32(&page[H_SEQ]);
        }
    }
    if (newest == URDOS_STORE_NO_PAGE) {
        return URDOS_STORE_ERR_FORMAT;
    }
    if (!prove_all && tagged(store)) {
        if (!load(store, newest, page, &state, true)) {
            return URDOS_STORE_ERR_FLASH;
        }
        if (state != PAGE_VALID) {
            *again = true;
            return URDOS_STORE_ERR_FORMAT;
        }
    }
    store->head_unit = (uint16_t)(newest / store->per_unit);
    /* The writer goes on behind that page; what it finds there is looked at before it is used. */
    store->head_page = (uint16_t)(newest % store->per_unit + 1u);
    store->head_blank = false;
    /* Every page in the order it was written: round the ring from the unit after the writer's. */
    for (step = 1u; step <= store->units; step++) {
        uint16_t unit = (uint16_t)((store->head_unit + step) % store->units);

        for (i = 0u; i < store->per_unit; i++) {
            uint16_t lpn;
            uint32_t txn;

            ppn = (uint16_t)(unit * store->per_unit + i);
            if (!load(store, ppn, page, &state, true)) {
                return URDOS_STORE_ERR_FLASH;
            }
            if (state == PAGE_FORGED) {
                /* Not taken, and counted: the map is made of what the store wrote. */
                forged_found(store);
                continue;
            }
            if (state != PAGE_VALID) {
                continue;
            }
            if (!first && get32(&page[H_SEQ]) <= last_seq) {
                /* Not the order of a ring this code wrote. */
                return URDOS_STORE_ERR_FORMAT;
            }
            first = false;
            last_seq = get32(&page[H_SEQ]);
            lpn = get16(&page[H_LPN]);
            txn = get32(&page[H_TXN]);
            if (page[H_KIND] != KIND_COPY && txn > newest_txn) {
                newest_txn = txn;
            }
            if (page[H_KIND] == KIND_COPY) {
                map[lpn] = ppn;
            } else if (page[H_KIND] == KIND_DATA) {
                if (!any_open || txn != open_txn) {
                    uint16_t k;

                    /* Pages of a transaction whose commit never came. */
                    for (k = 0u; k < logical_pages; k++) {
                        pending[k] = URDOS_STORE_NO_PAGE;
                    }
                    any_open = true;
                    open_txn = txn;
                }
                pending[lpn] = ppn;
            } else if (any_open && txn == open_txn) {
                uint16_t k;

                for (k = 0u; k < logical_pages; k++) {
                    if (pending[k] != URDOS_STORE_NO_PAGE) {
                        map[k] = pending[k];
                        pending[k] = URDOS_STORE_NO_PAGE;
                    }
                }
                any_open = false;
            }
        }
    }
    for (i = 0u; i < logical_pages; i++) {
        pending[i] = URDOS_STORE_NO_PAGE;
    }
    store->seq_next = newest_seq + 1u;
    store->txn_next = newest_txn + 1u;
    /* Units ahead of the writer that hold nothing current are its reserve. */
    while (store->cleaned < store->units - 1u &&
           !unit_holds_current(store, (uint16_t)((store->head_unit + store->cleaned + 1u) % store->units))) {
        store->cleaned++;
    }
    store->mounted = true;
    return URDOS_STORE_OK;
}

/* The mount in one version of the format. */
static urdos_store_error mount_version(urdos_store *store, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages, uint8_t version,
                                       bool *seen)
{
    urdos_store_error error = prepare(store, flash, map, logical_pages, version);
    bool again = false;

    if (error != URDOS_STORE_OK) {
        return error;
    }
    error = mount_pass(store, false, &again, seen);
    if (again) {
        /* From the start, with every page proven: what the first pass found is not kept, its count included. */
        (void)prepare(store, flash, map, logical_pages, version);
        error = mount_pass(store, true, &again, seen);
    }
    return error;
}

urdos_store_error urdos_store_mount(urdos_store *store, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages)
{
    bool seen = false;
    urdos_store_error error = mount_version(store, flash, map, logical_pages, FORMAT_VERSION_3, &seen);

    /*
     * A403: a flash where not one page holds its checksum as a page of version 3 is read as a store of the
     * version before, which it stays until it is formatted. A store of version 3 with a fault of its own (a
     * foreign page, pages out of their order) is not read in the other version: it has pages of version 3.
     */
    if (error == URDOS_STORE_ERR_FORMAT && !seen) {
        error = mount_version(store, flash, map, logical_pages, version_before(flash), &seen);
    }
    return error;
}

urdos_store_error urdos_store_format(urdos_store *store, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages)
{
    return urdos_store_format_version(store, flash, map, logical_pages, URDOS_STORE_VERSION);
}

urdos_store_error urdos_store_format_version(urdos_store *store, const urdos_flash *flash, uint16_t *map, uint16_t logical_pages,
                                             uint8_t version)
{
    urdos_store_error error;

    if (flash == NULL || (version != FORMAT_VERSION_3 && version != version_before(flash))) {
        memset(store, 0, sizeof(*store));
        return URDOS_STORE_ERR_PARAMETER;
    }
    error = prepare(store, flash, map, logical_pages, version);
    uint16_t unit;
    uint16_t where;

    if (error != URDOS_STORE_OK) {
        return error;
    }
    if (flash->erase == NULL || flash->program == NULL) {
        return URDOS_STORE_ERR_FLASH;
    }
    for (unit = 0u; unit < store->units; unit++) {
        if (flash->working != NULL) {
            flash->working(flash->ctx);
        }
        if (!flash->erase(flash->ctx, (uint32_t)unit * flash->erase_unit)) {
            return URDOS_STORE_ERR_FLASH;
        }
    }
    /* One commit page of a transaction without pages: the mark that a store is here. */
    store->head_unit = 0u;
    store->head_page = 0u;
    store->head_blank = true;
    store->cleaned = (uint16_t)(store->units - 1u);
    store->seq_next = 1u;
    error = append(store, KIND_COMMIT, URDOS_STORE_NO_PAGE, 0u, NULL, &where);
    if (error != URDOS_STORE_OK) {
        return error;
    }
    return urdos_store_mount(store, flash, map, logical_pages);
}
