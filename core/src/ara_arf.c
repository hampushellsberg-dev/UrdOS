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
 * UrdOS: the Access Rule Files of a profile read by the card's ARA-M (GPD_SPE_013 v1.1.0.10, "SEAC", chapter 7, pages
 * 75 to 85), for an ARA-M that has "the ARF reading capability" (clause 2.3, page 22: "It is the issuer's choice to
 * decide whether or not the ARA-M has the ARF reading capability"; Annex F, page 127). Each rule of the ARF becomes a
 * REF-AR-DO of Table 6-6 with every attribute written out as Table 7-4 (page 82) and Annex G Table G-2 (page 128) read
 * a missing one, so that an ACE reading 'FF 40' with Table G-1 grants what the ARF grants.
 *
 * The files are read where the device reads them (clause 7.1.2, page 75): the PKCS#15 application by its AID, else the
 * entry of EF.DIR with that AID and its path; in it the ODF ('5031', or the odfPath of the entry's DDO, PKCS #15 v1.1
 * clause 5.4.1), the DODFs it lists ('A7'), the oidDO entry with one of the two OIDs of clause 7.1.3 (page 76), the ACMF
 * it names, the ACRF the ACMF names, the ACCF of each Rule. Paths are relative to the PKCS#15 directory (clause 7.1,
 * page 75: "The full path starting from the UICC Master File (MF) shall not be used"); padding is 'FF' and only 'FF'
 * (clause 7.1.1). The ODF and the DODFs are PKCS #15's own directory files (PKCS #15 v1.1 clauses 6.2 and 6.7.1), so an
 * entry erased as PKCS #15 clause 5.8.2 (page 19) erases it, its tag '00' and its length kept, is an entry that is not
 * there; in the ACMF, ACRF and ACCF, SEAC's structures (clauses 7.1.4 to 7.1.6), a '00' tag is content that is invalid
 * (clause 7.4).
 */
#include <string.h>

#include "ara_internal.h"
#include "urdos/store.h"

#define FID_MF 0x3F00u
#define FID_DIR 0x2F00u
/* PKCS #15 v1.1 clause 5.6 Table 1 (pages 16 and 17): EF(ODF) '5031' "by default"; clause 5.4.1 (page 11): the DDO of the
 * EF DIR record may name another ("a way for issuers to use non-standard file identifiers"). */
#define FID_ODF 0x5031u
#define PAD 0xFFu
/* The longest path the walk follows: four file identifiers below the PKCS#15 directory. */
#define PATH_MAX_OCTETS 8u

/* Clause 7.1.3: {1 2 840 114283 200 1 1} (DODF(1), SHA-1) and {... 1 2} (DODF(2), SHA-256), DER without tag and length. */
static const uint8_t OID_PREFIX[] = { 0x2Au, 0x86u, 0x48u, 0x86u, 0xFCu, 0x6Bu, 0x81u, 0x48u, 0x01u };
static const uint8_t PKCS15_AID[URDOS_ARA_PKCS15_AID_LEN] = URDOS_ARA_PKCS15_AID;

/* A region of an EF: the file and the octets [start, start + len). */
typedef struct {
    urdos_node ef;
    uint32_t start;
    uint32_t len;
} region;

/* A Path (clause 7.1.3, page 76): its file identifiers, and index and length both present or both absent. */
typedef struct {
    uint8_t fids[PATH_MAX_OCTETS];
    uint8_t n;
    bool part;
    uint32_t index;
    uint32_t length;
} path;

typedef struct {
    const urdos_fs *fs;
    urdos_node dir;   /* the PKCS#15 directory */
    uint8_t *buf;     /* one element of a file: the lower URDOS_ARA_RULE_MAX octets of the scratch */
    uint8_t *out;     /* the rule built: the next URDOS_ARA_RULE_MAX */
    bool (*emit)(void *ctx, const uint8_t *rule, size_t len);
    void *ctx;
    uint64_t crc;
    bool stopped;
    bool dodf2; /* DODF(2)'s rules emitted too */
    bool v2;    /* the DODF walked is DODF(2) */
    bool odf_given; /* the EF DIR record's DDO names the ODF (odf_path) */
    bool odf_from_mf; /* that path starts at the MF ('3F00' first) */
    path odf_path;
} walk;

static void crc(walk *w, const uint8_t *data, size_t len)
{
    w->crc = urdos_crc64(w->crc, data, len);
}

/* One TLV of a value whose tag is one octet (every structure of chapter 7 and of the ODF and DODF entries). */
static bool tlv1(const uint8_t *in, size_t len, size_t *at, uint8_t *tag, const uint8_t **value, size_t *value_len)
{
    uint32_t t;

    if (*at >= len || (in[*at] & 0x1Fu) == 0x1Fu || !urdos_ara_tlv(in, len, at, &t, value, value_len)) {
        return false;
    }
    *tag = (uint8_t)t;
    return true;
}

/* An INTEGER (0..65535) of the Path, X.690 clause 8.3: one to three octets, not negative. */
static bool integer16(const uint8_t *v, size_t len, uint32_t *out)
{
    uint32_t x = 0u;
    size_t i;

    if (len == 0u || len > 3u || (v[0] & 0x80u) != 0u || (len == 3u && v[0] != 0u)) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        x = (x << 8) | v[i];
    }
    if (x > 0xFFFFu) {
        return false;
    }
    *out = x;
    return true;
}

/* A Path's value (the octets inside '30'): 'path OCTET STRING, index INTEGER OPTIONAL, length [0] INTEGER OPTIONAL'. */
static bool path_parse(const uint8_t *value, size_t len, path *p)
{
    size_t at = 0u;
    uint8_t tag;
    const uint8_t *v;
    size_t n;

    memset(p, 0, sizeof(*p));
    if (!tlv1(value, len, &at, &tag, &v, &n) || tag != 0x04u || n < 2u || n > PATH_MAX_OCTETS || n % 2u != 0u) {
        return false;
    }
    memcpy(p->fids, v, n);
    p->n = (uint8_t)n;
    if (at == len) {
        return true;
    }
    if (!tlv1(value, len, &at, &tag, &v, &n) || tag != 0x02u || !integer16(v, n, &p->index)) {
        return false;
    }
    if (!tlv1(value, len, &at, &tag, &v, &n) || tag != 0x80u || !integer16(v, n, &p->length) || at != len) {
        return false;
    }
    p->part = true;
    return true;
}

/* An EF that a device can read: not deactivated, not terminated (TS 102 221 Table 11.7b). */
static bool readable(const urdos_file_info *info)
{
    return (info->lcs & 0xFDu) != URDOS_LCS_DEACTIVATED && !URDOS_LCS_IS_TERMINATED(info->lcs);
}

/*
 * The region a Path names from `node`, its identifiers from octet `from` on: a transparent EF, or the part of it the index
 * and length give (PKCS #15 v1.1 clause 6.1.5, page 22: "index can be used to specify an offset within the file, and
 * length the length of the segment"). The MF is named nowhere on the way.
 */
static bool resolve_from(const walk *w, urdos_node node, const path *p, uint8_t from, region *r)
{
    urdos_file_info info;
    urdos_node owner;
    uint8_t i;

    for (i = from; i < p->n; i += 2u) {
        uint16_t fid = (uint16_t)(((uint16_t)p->fids[i] << 8) | p->fids[i + 1u]);

        if (fid == FID_MF || !urdos_fs_info(w->fs, node, &info) || !urdos_fs_is_directory(info.kind)) {
            return false;
        }
        node = urdos_fs_child(w->fs, node, fid);
        if (node == URDOS_NODE_NONE) {
            return false;
        }
    }
    owner = urdos_fs_content_owner(w->fs, node);
    if (!urdos_fs_info(w->fs, node, &info) || !readable(&info) || owner == URDOS_NODE_NONE || !urdos_fs_info(w->fs, owner, &info) ||
        info.kind != URDOS_FILE_EF_TRANSPARENT) {
        return false;
    }
    r->ef = node;
    r->start = p->part ? p->index : 0u;
    r->len = p->part ? p->length : info.size;
    return r->start <= info.size && r->len <= info.size - r->start;
}

/* The region a Path names below the PKCS#15 directory (clause 7.1, page 75: relative paths). */
static bool resolve(const walk *w, const path *p, region *r)
{
    return resolve_from(w, w->dir, p, 0u, r);
}

/*
 * The next element of a region into `buf`: 1 with it, 0 at the end (the region's, or its padding of 'FF' to the end),
 * -1 for octets that are neither (an element longer than the buffer, a length past the region, padding not only 'FF').
 */
static int element(walk *w, const region *r, uint32_t *at, size_t *len)
{
    uint8_t h[4];
    uint32_t left = r->len - *at;
    size_t hn = (left < sizeof(h)) ? left : sizeof(h);
    size_t total;

    *len = 0u;
    if (left == 0u) {
        return 0;
    }
    if (!urdos_fs_read(w->fs, r->ef, r->start + *at, h, hn)) {
        return -1;
    }
    if (h[0] == PAD) {
        /* Clause 7.1.1: "the end of the files shall be padded using 'FF', and only 'FF', bytes". */
        while (left != 0u) {
            size_t k = (left < URDOS_ARA_RULE_MAX) ? left : URDOS_ARA_RULE_MAX;
            size_t i;

            if (!urdos_fs_read(w->fs, r->ef, r->start + *at, w->buf, k)) {
                return -1;
            }
            for (i = 0u; i < k; i++) {
                if (w->buf[i] != PAD) {
                    return -1;
                }
            }
            *at += (uint32_t)k;
            left -= (uint32_t)k;
        }
        return 0;
    }
    if (hn < 2u || (h[0] & 0x1Fu) == 0x1Fu) {
        return -1;
    }
    if (h[1] < 0x80u) {
        total = 2u + h[1];
    } else if (h[1] == 0x81u && hn >= 3u) {
        total = 3u + h[2];
    } else if (h[1] == 0x82u && hn >= 4u) {
        total = 4u + (((size_t)h[2] << 8) | h[3]);
    } else {
        return -1;
    }
    if (total > left || total > URDOS_ARA_RULE_MAX || !urdos_fs_read(w->fs, r->ef, r->start + *at, w->buf, total)) {
        return -1;
    }
    *at += (uint32_t)total;
    *len = total;
    return 1;
}

/* The value of the element in `buf` when its tag is `tag`. */
static bool open_element(const walk *w, size_t len, uint8_t tag, const uint8_t **value, size_t *value_len)
{
    size_t at = 0u;
    uint8_t t;

    return tlv1(w->buf, len, &at, &t, value, value_len) && t == tag && at == len;
}

/* ---- the PKCS#15 directory (clause 7.1.2, Step 1 and Step 2) ---- */

/*
 * The DDO of an EF DIR record, the value of its '73' (PKCS #15 v1.1 clause 5.4.1, page 11; Annex A page 67): DDO ::=
 * SEQUENCE { oid OBJECT IDENTIFIER, odfPath Path OPTIONAL, tokenInfoPath [0] Path OPTIONAL, unusedPath [1] Path OPTIONAL,
 * ... }. The odfPath into the walk when it is given ("contain paths to elementary files EF(ODF) ..."); the rest read over,
 * each a whole TLV. False for a DDO that does not parse.
 */
static bool ddo_parse(walk *w, const uint8_t *v, size_t len)
{
    size_t at = 0u;
    uint8_t tag;
    const uint8_t *x;
    size_t xl;
    bool first = true;

    if (!tlv1(v, len, &at, &tag, &x, &xl) || tag != 0x06u || xl == 0u) {
        return false;
    }
    while (at < len) {
        if (!tlv1(v, len, &at, &tag, &x, &xl)) {
            return false;
        }
        /* odfPath, untagged, comes straight after the oid; '[0]' and '[1]' are the other two paths. */
        if (first && tag == 0x30u) {
            if (!path_parse(x, xl, &w->odf_path)) {
                return false;
            }
            w->odf_given = true;
            w->odf_from_mf = w->odf_path.n > 2u && w->odf_path.fids[0] == (uint8_t)(FID_MF >> 8) && w->odf_path.fids[1] == (uint8_t)FID_MF;
        }
        first = false;
    }
    return true;
}

/* 1: found; 0: none (clause 7.3, "no access rules"); -1: EF.DIR references one whose path leads nowhere, or whose DDO does
 * not parse. */
static int find_pkcs15(walk *w)
{
    urdos_node adf = URDOS_NODE_NONE;
    urdos_node dir_ef;
    urdos_node mf = urdos_fs_mf(w->fs);
    urdos_file_info info;
    uint8_t name[URDOS_DF_NAME_MAX];
    uint8_t n;

    while ((adf = urdos_fs_next_adf(w->fs, adf)) != URDOS_NODE_NONE) {
        if (urdos_fs_df_name(w->fs, adf, name) == sizeof(PKCS15_AID) && memcmp(name, PKCS15_AID, sizeof(PKCS15_AID)) == 0) {
            w->dir = adf;
            return 1;
        }
    }
    dir_ef = urdos_fs_child(w->fs, mf, FID_DIR);
    if (dir_ef == URDOS_NODE_NONE || !urdos_fs_info(w->fs, urdos_fs_content_owner(w->fs, dir_ef), &info) ||
        info.kind != URDOS_FILE_EF_LINEAR_FIXED || info.record_length > URDOS_RECORD_LENGTH_MAX) {
        return 0;
    }
    for (n = 1u; n <= info.record_count; n++) {
        size_t at = 0u;
        size_t inner = 0u;
        uint8_t tag;
        const uint8_t *v;
        size_t vl;
        const uint8_t *p = NULL;
        size_t pl = 0u;
        const uint8_t *x;
        size_t xl;
        const uint8_t *ddo = NULL;
        size_t ddo_len = 0u;
        bool ours = false;
        urdos_node node = mf;
        size_t i;

        if (!urdos_fs_read_record(w->fs, dir_ef, n, w->buf) || !tlv1(w->buf, info.record_length, &at, &tag, &v, &vl) || tag != 0x61u) {
            continue; /* an empty record ('FF'), or one that is no application template: not a PKCS#15 reference */
        }
        /* DIRRecord ::= [APPLICATION 1] SEQUENCE { aid '4F', label '50' OPTIONAL, path '51', ddo '73' OPTIONAL }. */
        while (tlv1(v, vl, &inner, &tag, &x, &xl)) {
            if (tag == 0x4Fu) {
                ours = xl == sizeof(PKCS15_AID) && memcmp(x, PKCS15_AID, sizeof(PKCS15_AID)) == 0;
            } else if (tag == 0x51u) {
                p = x;
                pl = xl;
            } else if (tag == 0x73u) {
                ddo = x;
                ddo_len = xl;
            }
        }
        if (!ours) {
            continue;
        }
        /* The DDO is read out of the buffer before anything else is read into it. */
        if (ddo != NULL && !ddo_parse(w, ddo, ddo_len)) {
            return -1;
        }
        /* The path of the DIRecord ('51'): from the MF, which it may name first. */
        if (p == NULL || pl < 2u || pl % 2u != 0u) {
            return -1;
        }
        for (i = 0u; i < pl; i += 2u) {
            uint16_t fid = (uint16_t)(((uint16_t)p[i] << 8) | p[i + 1u]);

            if (i == 0u && fid == FID_MF) {
                continue;
            }
            node = urdos_fs_child(w->fs, node, fid);
            if (node == URDOS_NODE_NONE) {
                return -1;
            }
        }
        if (!urdos_fs_info(w->fs, node, &info) || !urdos_fs_is_directory(info.kind)) {
            return -1;
        }
        w->dir = node;
        return 1;
    }
    return 0;
}

/* ---- the rules (clauses 7.1.5 and 7.1.6) ---- */

#define TARGET_AID 0u
#define TARGET_DEFAULT 1u
#define TARGET_OTHERS 2u

typedef struct {
    uint8_t kind;
    uint8_t aid_len;
    uint8_t aid[URDOS_ARA_AID_MAX];
    path conditions;
} rule;

/* A Rule ::= SEQUENCE { target Target, conditionsFile Path } (page 78) from the element in `buf`. */
static bool rule_parse(const walk *w, size_t len, rule *r)
{
    const uint8_t *v;
    size_t vl;
    size_t at = 0u;
    uint8_t tag;
    const uint8_t *t;
    size_t tl;
    const uint8_t *a;
    size_t al;
    size_t inner = 0u;

    memset(r, 0, sizeof(*r));
    if (!open_element(w, len, 0x30u, &v, &vl) || !tlv1(v, vl, &at, &tag, &t, &tl)) {
        return false;
    }
    /* Target ::= CHOICE { aid [0] EXPLICIT AID, default [1] NULL, others [2] NULL } (page 79). */
    if (tag == 0xA0u) {
        if (!tlv1(t, tl, &inner, &tag, &a, &al) || tag != 0x04u || inner != tl || al < URDOS_ARA_AID_MIN || al > URDOS_ARA_AID_MAX) {
            return false;
        }
        r->kind = TARGET_AID;
        r->aid_len = (uint8_t)al;
        memcpy(r->aid, a, al);
    } else if (tag == 0x81u && tl == 0u) {
        r->kind = TARGET_DEFAULT;
    } else if (tag == 0x82u && tl == 0u) {
        r->kind = TARGET_OTHERS;
    } else {
        return false;
    }
    return tlv1(v, vl, &at, &tag, &t, &tl) && tag == 0x30u && at == vl && path_parse(t, tl, &r->conditions);
}

/* What a Condition grants: Table 7-4 applied. */
#define P_NONE 0u
#define P_NEVER 1u
#define P_ALWAYS 2u
#define P_FILTERS 3u

typedef struct {
    const uint8_t *id;      /* the DeviceAppID, NULL for every device application */
    size_t id_len;
    uint8_t apdu;
    const uint8_t *filters; /* the APDU filters' octets, eight each */
    size_t filters_len;
    uint8_t nfc;
} condition;

/* BOOLEAN (X.690 clause 8.2): one octet, '00' FALSE, any other TRUE. */
static bool boolean(const uint8_t *v, size_t len, uint8_t *out)
{
    if (len != 1u) {
        return false;
    }
    *out = (v[0] == 0u) ? P_NEVER : P_ALWAYS;
    return true;
}

/*
 * A Condition ::= SEQUENCE { deviceAppID DeviceAppID OPTIONAL, accessRules [0] AccessRules OPTIONAL } (page 80), its
 * DeviceAppID of `id_len` octets (20 under DODF(1), 32 under DODF(2), page 81), then Table 7-4 on what is missing.
 */
static bool condition_parse(const uint8_t *v, size_t vl, size_t id_len, condition *c)
{
    size_t at = 0u;
    uint8_t tag;
    const uint8_t *x;
    size_t xl;
    bool rules = false;

    memset(c, 0, sizeof(*c));
    while (at < vl) {
        if (!tlv1(v, vl, &at, &tag, &x, &xl)) {
            return false;
        }
        if (tag == 0x04u && c->id == NULL && !rules) {
            if (xl != id_len) {
                return false;
            }
            c->id = x;
            c->id_len = xl;
        } else if (tag == 0xA0u && !rules) {
            size_t in = 0u;
            uint8_t rt;
            const uint8_t *r;
            size_t rl;

            rules = true;
            /* AccessRules ::= SEQUENCE OF AccessRule; "Each type of AccessRule can occur not more than once". */
            while (in < xl) {
                size_t k = 0u;
                uint8_t ct;
                const uint8_t *cv;
                size_t cl;

                if (!tlv1(x, xl, &in, &rt, &r, &rl) || !tlv1(r, rl, &k, &ct, &cv, &cl) || k != rl) {
                    return false;
                }
                if (rt == 0xA0u && c->apdu == P_NONE) {
                    /* APDUAccessRule ::= CHOICE { apduPermission [0] BOOLEAN, apduFilters [1] APDUFilters } (pages 80, 81). */
                    if (ct == 0x80u) {
                        if (!boolean(cv, cl, &c->apdu)) {
                            return false;
                        }
                    } else if (ct == 0xA1u && cl != 0u) {
                        size_t f = 0u;
                        uint8_t ft;
                        const uint8_t *fv;
                        size_t fl;

                        /* APDUFilters ::= SEQUENCE OF APDUFilter, each an OCTET STRING (SIZE(8)): '04 08' and its octets. */
                        while (f < cl) {
                            if (!tlv1(cv, cl, &f, &ft, &fv, &fl) || ft != 0x04u || fl != 8u) {
                                return false;
                            }
                        }
                        c->apdu = P_FILTERS;
                        c->filters = cv;
                        c->filters_len = cl;
                    } else {
                        return false;
                    }
                } else if (rt == 0xA1u && c->nfc == P_NONE) {
                    /* NFCAccessRule ::= CHOICE { nfcPermission [0] BOOLEAN } (page 81). */
                    if (ct != 0x80u || !boolean(cv, cl, &c->nfc)) {
                        return false;
                    }
                } else {
                    return false;
                }
            }
        } else {
            return false;
        }
    }
    /* Table 7-4 rows 1 and 3: "AccessRules attribute not present or ... present but empty": APDU and NFC ALWAYS. */
    if (c->apdu == P_NONE && c->nfc == P_NONE) {
        c->apdu = P_ALWAYS;
        c->nfc = P_ALWAYS;
    }
    /* Row 2: no APDUAccessRule, an NFCAccessRule: "For v1.1 (or newer) ... APDU permission NEVER allowed policy". */
    if (c->apdu == P_NONE) {
        c->apdu = P_NEVER;
    }
    /* Rows 4 and 5: no NFCAccessRule: ALWAYS after APDU ALWAYS or filters, NEVER after APDU NEVER. */
    if (c->nfc == P_NONE) {
        c->nfc = (c->apdu == P_NEVER) ? P_NEVER : P_ALWAYS;
    }
    return true;
}

/* A rule out: the REF-AR-DO of Table 6-6 for a target, a condition (NULL: every device application denied). */
static bool emit_rule(walk *w, const rule *r, const condition *c)
{
    uint8_t aid_ref[2u + URDOS_ARA_AID_MAX];
    uint8_t dev_ref[2u + 32u];
    uint8_t apdu[4u];
    uint8_t nfc[3];
    uint8_t *ap = apdu;
    size_t aid_len;
    size_t dev_len;
    size_t ap_len = 3u;
    size_t filters = 0u;
    size_t n;
    uint8_t ap_value = 0x00u;
    uint8_t nfc_value = 0x00u;

    /* The target as an AID-REF-DO (Table 6-3): an AID, 'C0' the implicitly selected application, '4F 00' all others. */
    if (r->kind == TARGET_AID) {
        aid_ref[0] = 0x4Fu;
        aid_ref[1] = r->aid_len;
        memcpy(&aid_ref[2], r->aid, r->aid_len);
        aid_len = 2u + r->aid_len;
    } else {
        aid_ref[0] = (r->kind == TARGET_DEFAULT) ? 0xC0u : 0x4Fu;
        aid_ref[1] = 0x00u;
        aid_len = 2u;
    }
    dev_ref[0] = 0xC1u;
    dev_ref[1] = (c != NULL && c->id != NULL) ? (uint8_t)c->id_len : 0u;
    if (dev_ref[1] != 0u) {
        memcpy(&dev_ref[2], c->id, c->id_len);
    }
    dev_len = 2u + dev_ref[1];
    if (c != NULL) {
        ap_value = (uint8_t)((c->apdu == P_NEVER) ? 0x00u : 0x01u);
        nfc_value = (uint8_t)((c->nfc == P_NEVER) ? 0x00u : 0x01u);
    }
    if (c != NULL && c->apdu == P_FILTERS) {
        /* The filters' octets without their '04 08' (Table 6-8: "APDU filter: 4-byte APDU filter header, 4-byte APDU filter mask"). */
        size_t f = 0u;
        uint8_t ft;
        const uint8_t *fv;
        size_t fl;
        size_t count = c->filters_len / 10u;
        uint8_t l[3];

        filters = count * 8u;
        ap_len = 1u + urdos_ara_length(filters, l) + filters;
        if (ap_len > URDOS_ARA_RULE_MAX) {
            return false;
        }
        /* Built in the output's upper end, then the rule around it (urdos_ara_rule_build copies; the two do not overlap). */
        ap = &w->out[URDOS_ARA_RULE_MAX - ap_len];
        ap[0] = 0xD0u;
        n = 1u + urdos_ara_length(filters, &ap[1]);
        while (tlv1(c->filters, c->filters_len, &f, &ft, &fv, &fl)) {
            memcpy(&ap[n], fv, 8u);
            n += 8u;
        }
        /* The rule goes into the buffer below the APDU-AR-DO; it is copied there from the lower scratch. */
        memmove(w->buf, ap, ap_len);
        ap = w->buf;
    } else {
        apdu[0] = 0xD0u;
        apdu[1] = 0x01u;
        apdu[2] = ap_value;
    }
    nfc[0] = 0xD1u;
    nfc[1] = 0x01u;
    nfc[2] = nfc_value;
    n = urdos_ara_rule_build(aid_ref, aid_len, dev_ref, dev_len, ap, ap_len, nfc, sizeof(nfc), w->out, URDOS_ARA_RULE_MAX);
    if (n == 0u) {
        return false;
    }
    crc(w, w->out, n);
    /* Page 76: DODF(2) is read by ACEs "that support the current version of this specification", DODF(1) by the others. */
    if (w->emit != NULL && (w->dodf2 || !w->v2) && !w->emit(w->ctx, w->out, n)) {
        w->stopped = true;
    }
    return true;
}

/*
 * The rules of one Rule of the ACRF from its ACCF. Clause 7.4 (page 85): an ACCF that cannot be found, read or parsed
 * denies the Rule's target when it is an AID ("access SHALL be denied") and discards it when it is all applications
 * ("SHALL be discarded"); the default target names one application and is denied. An empty ACCF denies (page 80).
 */
static bool rule_conditions(walk *w, const rule *r, size_t id_len)
{
    region acc;
    uint32_t at = 0u;
    size_t len;
    unsigned count = 0u;
    bool valid = resolve(w, &r->conditions, &acc);
    int e;

    /* First pass: the whole file parses, before any of its rules goes out. */
    while (valid && (e = element(w, &acc, &at, &len)) != 0) {
        const uint8_t *v;
        size_t vl;
        condition c;

        if (e < 0 || !open_element(w, len, 0x30u, &v, &vl) || !condition_parse(v, vl, id_len, &c)) {
            valid = false;
        }
        count++;
    }
    if (!valid) {
        return (r->kind == TARGET_OTHERS) ? true : emit_rule(w, r, NULL);
    }
    if (count == 0u) {
        return emit_rule(w, r, NULL);
    }
    at = 0u;
    while (!w->stopped && element(w, &acc, &at, &len) > 0) {
        const uint8_t *v;
        size_t vl;
        condition c;
        /* The condition is parsed from the lower scratch, and its filters copied out before the rule is built. */
        if (!open_element(w, len, 0x30u, &v, &vl) || !condition_parse(v, vl, id_len, &c) || !emit_rule(w, r, &c)) {
            return false;
        }
    }
    return true;
}

/* An ACMF (page 77) and the ACRF it names, every Rule's conditions out. False for a parse error of either (clause 7.4). */
static bool main_file(walk *w, const path *acmf, size_t id_len)
{
    region m;
    region rules;
    path acrf;
    uint32_t at = 0u;
    size_t len;
    const uint8_t *v;
    size_t vl;
    size_t in = 0u;
    uint8_t tag;
    const uint8_t *x;
    size_t xl;
    int e;

    /* AccessControlMainFile ::= SEQUENCE { refreshTag OCTET STRING (SIZE(8)), rulesFile Path }, one, then padding. */
    if (!resolve(w, acmf, &m) || element(w, &m, &at, &len) != 1 || !open_element(w, len, 0x30u, &v, &vl) ||
        !tlv1(v, vl, &in, &tag, &x, &xl) || tag != 0x04u || xl != URDOS_ARA_TAG_LEN) {
        return false;
    }
    crc(w, x, xl);
    if (!tlv1(v, vl, &in, &tag, &x, &xl) || tag != 0x30u || in != vl || !path_parse(x, xl, &acrf) ||
        element(w, &m, &at, &len) != 0 || !resolve(w, &acrf, &rules)) {
        return false;
    }
    /* First pass over the ACRF: every Rule parses ("If the ACRF ... content is invalid ... denied any access"). */
    at = 0u;
    while ((e = element(w, &rules, &at, &len)) != 0) {
        rule r;

        if (e < 0 || !rule_parse(w, len, &r)) {
            return false;
        }
    }
    at = 0u;
    while (!w->stopped && element(w, &rules, &at, &len) > 0) {
        rule r;

        /* The Rule copied out of the buffer: its ACCF is read into the same one. */
        if (!rule_parse(w, len, &r) || !rule_conditions(w, &r, id_len)) {
            return false;
        }
    }
    return true;
}

/*
 * One DODF (page 76): its oidDO entries, "PKCS15Object {CommonDataObjectAttributes, NULL, oidDO}" ('A1': the common
 * object attributes, the common data object attributes, '[1]' OidDO ::= SEQUENCE { id OBJECT IDENTIFIER, value Path }).
 * 1: an ACMF of one of the two OIDs found and its rules out; 0: none in this DODF; -1: an error past the OID.
 */
static int dodf(walk *w, const region *d)
{
    uint32_t at = 0u;
    size_t len;
    int found = 0;
    path acmf;
    size_t id_len = 0u;
    int e;

    while ((e = element(w, d, &at, &len)) > 0) {
        const uint8_t *v;
        size_t vl;
        size_t in = 0u;
        uint8_t tag;
        const uint8_t *x = NULL;
        size_t xl = 0u;
        size_t k = 0u;
        const uint8_t *o;
        size_t ol;
        const uint8_t *p;
        size_t pl;

        if (w->buf[0] != 0xA1u) {
            /* Another class of data object (opaqueDO '30', externalIDO '[0]' 'A0', PKCS #15 v1.1 clause 6.7.1), or an entry
             * erased with '00' (clause 5.8.2): not ours. */
            continue;
        }
        if (!open_element(w, len, 0xA1u, &v, &vl)) {
            return found ? -1 : 0;
        }
        while (tlv1(v, vl, &in, &tag, &x, &xl) && tag != 0xA1u) {
            x = NULL;
        }
        if (x == NULL || !tlv1(x, xl, &k, &tag, &o, &ol) || tag != 0x30u || k != xl) {
            continue;
        }
        k = 0u;
        if (!tlv1(o, ol, &k, &tag, &p, &pl) || tag != 0x06u || pl != sizeof(OID_PREFIX) + 1u ||
            memcmp(p, OID_PREFIX, sizeof(OID_PREFIX)) != 0 || (p[sizeof(OID_PREFIX)] != 0x01u && p[sizeof(OID_PREFIX)] != 0x02u)) {
            continue; /* clause 7.3: an oidDO of another mechanism */
        }
        /* Page 77: "There shall be only one ACMF file per DODF. If a DODF contains several ACMF files, then the security shall be considered compromised". */
        if (found) {
            return -1;
        }
        found = 1;
        id_len = (p[sizeof(OID_PREFIX)] == 0x01u) ? 20u : 32u;
        if (!tlv1(o, ol, &k, &tag, &p, &pl) || tag != 0x30u || k != ol || !path_parse(p, pl, &acmf)) {
            return -1;
        }
    }
    if (e < 0 && !found) {
        return 0; /* clause 7.3: no OID "referenced in a valid DODF file" */
    }
    if (e < 0) {
        return -1;
    }
    w->v2 = id_len == 32u;
    if (found && !main_file(w, &acmf, id_len)) {
        return -1;
    }
    return found;
}

urdos_ara_arf urdos_ara_arf_walk(const urdos_fs *fs, uint8_t *scratch, bool (*emit)(void *ctx, const uint8_t *rule, size_t len), void *ctx,
                                 bool dodf2, uint64_t *digest)
{
    walk w;
    region odf;
    urdos_node node;
    urdos_file_info info;
    uint32_t at = 0u;
    size_t len;
    bool any = false;
    int found;
    uint8_t mark;
    path dodfs[8];
    unsigned count = 0u;
    unsigned i;
    int e;
    bool odf_bad;

    memset(&w, 0, sizeof(w));
    w.fs = fs;
    w.buf = scratch;
    w.out = &scratch[URDOS_ARA_RULE_MAX];
    w.emit = emit;
    w.ctx = ctx;
    w.dodf2 = dodf2;
    *digest = 0u;
    found = find_pkcs15(&w);
    if (found <= 0) {
        mark = (found == 0) ? 0x00u : 0xEEu;
        crc(&w, &mark, 1u);
        *digest = w.crc;
        return (found == 0) ? URDOS_ARA_ARF_NONE : URDOS_ARA_ARF_ERROR;
    }
    if (w.odf_given) {
        /* PKCS #15 v1.1 clause 5.4.1: the ODF where the DDO's odfPath names it, from the MF when it starts with '3F00' (clause
         * 6.1.5: "an absolute or relative path"), else from the PKCS#15 directory. A DDO that names a file that is not
         * there leaves the PKCS#15 structure EF DIR references without its ODF: none of clause 7.3's cases of "no access
         * rules", so a parsing error. */
        if (!(w.odf_from_mf ? resolve_from(&w, urdos_fs_mf(fs), &w.odf_path, 2u, &odf) : resolve(&w, &w.odf_path, &odf))) {
            mark = 0xEEu;
            crc(&w, &mark, 1u);
            *digest = w.crc;
            return URDOS_ARA_ARF_ERROR;
        }
    } else {
        node = urdos_fs_child(fs, w.dir, FID_ODF);
        if (node == URDOS_NODE_NONE || !urdos_fs_info(fs, urdos_fs_content_owner(fs, node), &info) || info.kind != URDOS_FILE_EF_TRANSPARENT) {
            *digest = w.crc;
            return URDOS_ARA_ARF_NONE;
        }
        odf.ef = node;
        odf.start = 0u;
        odf.len = info.size;
    }
    /* The ODF's DODF entries ('A7' and a Path, as tools/lwm2m_pkcs15.py writes them), in its order (page 76: DODF(1) first);
     * any other entry, an erased one ('00', PKCS #15 v1.1 clause 5.8.2) among them, is read over. */
    e = 0;
    while (count < sizeof(dodfs) / sizeof(dodfs[0]) && (e = element(&w, &odf, &at, &len)) > 0) {
        const uint8_t *v;
        size_t vl;
        size_t k = 0u;
        uint8_t tag;
        const uint8_t *p;
        size_t pl;

        if (w.buf[0] != 0xA7u || !open_element(&w, len, 0xA7u, &v, &vl) || !tlv1(v, vl, &k, &tag, &p, &pl) || tag != 0x30u || k != vl ||
            !path_parse(p, pl, &dodfs[count])) {
            continue;
        }
        count++;
    }
    /* Octets that are neither entries nor 'FF' to the end (clause 7.1.1), such as a single '00' left of an erased entry:
     * an ODF that does not parse is none of clause 7.3's cases of "no access rules". */
    odf_bad = e < 0;
    if (odf_bad) {
        mark = 0xEEu;
        crc(&w, &mark, 1u);
        *digest = w.crc;
        return URDOS_ARA_ARF_ERROR;
    }
    for (i = 0u; i < count && !w.stopped; i++) {
        region d;
        int r;

        if (!resolve(&w, &dodfs[i], &d)) {
            continue;
        }
        r = dodf(&w, &d);
        if (r < 0) {
            mark = 0xEEu;
            crc(&w, &mark, 1u);
            *digest = w.crc;
            return URDOS_ARA_ARF_ERROR;
        }
        any = any || r > 0;
    }
    *digest = w.crc;
    return any ? URDOS_ARA_ARF_OK : URDOS_ARA_ARF_NONE;
}
