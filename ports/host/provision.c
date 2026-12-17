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
 * UrdOS on the workstation: a card's files and PINs from a provisioning script.
 *
 * The script is text, one operation per line, written by tools/upp2prov.py from a profile
 * package. The image itself is written by the core, the only writer of its own format:
 *
 *   urdos-provision 1
 *   mf   arr=2F06:01 lcs=05 pins=010A0B shareable=1
 *   df   7F10 in=3F00 arr=2F06:01 lcs=05 pins=81010A0B shareable=1
 *   adf  7FD0 name=A0000000871002FF49FF0589 arr=2F06:01 lcs=05 pins=81010A0B shareable=1
 *   ef   2FE2 in=3F00 type=tr size=10 sfi=2 arr=2F06:03 lcs=05 special=40 shareable=1 data=9800...
 *   ef   6F3B in=3F00/7FD0 type=lf reclen=28 records=10 sfi=fid arr=6F06:05 lcs=05 special=00 shareable=1 data=...
 *   link 6F3B in=3F00/7F10 to=3F00/7FD0/6F3B sfi=none arr=2F06:0D lcs=05 dflink 7FA1
 *   in=3F00 to=3F00/7F11 arr=2F06:0D lcs=05 a DF link (TCA v3.4.1 clause 8.3.5, "Create
 *                                DF Link"): a DF of its own identifier, access rule and
 *                                life cycle that names a DF; its file descriptor, PIN
 *                                status template and files are the named DF's
 *   pinshare in=3F00/7FE0 from=3F00/7FF1 the directory `in` uses the local PINs
 *                                of `from` (clause 8.5.1, pinCodes filePath)
 *   puk  01 in=3F00 max=10 left=10 value=3131313131313131
 *   pin  01 in=3F00 enabled=0 change=1 statechange=1 max=3 left=3 puk=01 value=31313131FFFFFFFF
 *   aka  in=3F00/7FD0 algorithm=3 options=02 key=<16 bytes in hex>
 *   aka  in=3F00/7FD0 algorithm=1 options=00 key=<16 bytes> opc=<16 bytes> [r= c= sqn_options= delta= age= sqn_init=]
 *   aka  in=3F00/7FD0 algorithm=2 options=01 key=<16 or 32 bytes> opc=<TOPc, 32 bytes> [keccak= sqn_options= delta= age= sqn_init=]
 *   aka  in=3F00/7FB0 map=3F00/7FD0 options=06 [sqn_options= delta= age= sqn_init=]
 *   authmax max=<3 bytes in hex>
 *   ssimeap in=<the SSIM's ADF> kdfs=<the KDFs, one octet each, in hex> [name=<networkName in hex>]
 *   sd   index=0 aid=A000000151000000 privileges=82DC00 lcs=0F
 *   key  sd=0 version=02 id=01 type=88 mac=08 data=<the key in hex> [counter=<5 bytes in hex>] [access=<1 byte>]
 *   key  sd=0 version=70 id=01 type=<type>[,<type>...] data=<component>[,<component>...] [usage=<1 or 2 bytes>] [access=<1 byte>]
 *   rfm  index=0 aid=A00000055910100002 sd=0 tars=B00140[,<TAR>...] msl=02 uicc=00 admin=00
 *        [adf=A0000000871002FF49FF0589 adfaccess=00 adfadmin=00]
 *   seed value=<32 bytes in hex>
 *   ara  kind=m|c aid=<AID> sd=<n> [lc=07] [privileges=000000] [pages=4]
 *                                an access rule application of the profile (urdos/ara.h; GPD_SPE_013 v1.1.0.10
 *                                clause 2): its ARA-M instance (aid A00000015141434C00) or an ARA-C,
 *                                associated with domain `sd`; the OS ARA-M reads the profile's ARF always
 *   ararule aid=<AID of the ARA> rule=<REF-AR-DO in hex> a rule stored as STORE DATA
 *                                (Command-Store-REF-AR-DO) stores it (clause 5.1.1.1), by
 *                                the same function the card runs (urdos_ara_store_rule)
 *   loadfile file=<load file> owner=profile|isda [sd=<the associated domain's AID>]
 *   key  owner=isda sd=0 ...     a key of the ISD-A (the fields of the key lines above)
 *   store owner=isda sd=0 ...    a write of the ISD-A's Data Store (the fields of the store line)
 *   key  owner=isdr sd=0 ...     a key of the ISD-R (an UrdOS extension beyond SGP.22 and
 *                                SGP.32): the fields of the key lines above
 *   application scws_local|usat_interpreter|ecat the card is made
 *                                for this optional toolkit
 *                                application: refused when the build
 *   does not carry it (urdos/features.h); nothing is written end
 *
 * A path is a chain of identifiers from the MF. An ADF has no identifier on the card; inside
 * a script it is named by the temporary one its profile package uses (TCA v3.4.1 clause 8.3.2).
 *
 * loadfile (the tests put a linked package on the card through the image tool's script): a load file of the
 * applet runtime's format (made by the runtime's own tools), linked by the card's own runtime into the registry
 * of load files of its owner (urdos/applet_rt.h), in the owner's package area: the card gives it its id, and its
 * scope is the owner's load files before it and the resident packages. Only on a platform (--flash). The profile
 * of the image tool is slot 0, whose package area the first line makes (URDOS_LOAD_FILE_AREA_ROOM units); its
 * load files are associated with its MNO-SD, the domain of index 0 (TCA v3.4.1 clause 8.7.2: "the package shall
 * be associated to the MNO-SD by default"), or with the domain of the profile `sd` names. owner=isda is the
 * ISD-A, which the eUICC's identity makes with its two areas (ports/host/slot.c), so those lines are linked after
 * the identity, by host_provision_isda; their domain is the ISD-A. So are the key and store lines of owner=isda
 * (urdos-build): the ISD-A's key sets and Data Store, put by the same functions as a profile domain's (op_key,
 * op_store: urdos_sd_key_put, urdos_sd_record_profile, urdos_sd_store_dgis) on the platform's file system,
 * index 0. The runtime's own check runs; every row of the resident API counts as built (urdos_applet_rt_image_add).
 *
 * key owner=isdr (the line format of urdos-build's `[[isd_r.keys]]`): the ISD-R's key sets on the platform's
 * file system. The first such line makes the ISD-R's record there (ports/host/slot.c host_slot_isdr, core/
 * src/sd_isdr.c); `sd=0` names it (the builder's ISD-R is its only domain) and is read as the record's
 * index. The lines are linked after the identity, by host_provision_isda, as the ISD-A's are; the main pass
 * leaves them. Each is held to the ranges the builder holds it to before op_key or op_key_record takes it
 * (isdr_line_allowed): SCP80 '01' to '0F' and SCP03 '30' to '3F' with ids '01' to '03', type '88' and mac
 * '04' or '08', a counter on SCP80 alone, access on SCP03 alone ('00', '01', '02', 'FF'); SCP81 '40' to '4F'
 * as key records with no access and no usage (TCA v3.4.1 clause 8.6.3: keyAccess and keyUsageQualifier never
 * on SCP80 or SCP81 keys). A script without them makes no record: its image is the image of before.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "provision.h"
#include "slot.h"
#include "urdos/features.h"
#include "urdos/access.h"
#include "urdos/applet_rt.h"
#include "urdos/osupdate.h"
#include "urdos/aka.h"
#include "urdos/ara.h"
#include "urdos/bertlv.h"
#include "urdos/privilege.h"
#include "urdos/random.h"
#include "urdos/sd.h"
#include "urdos/sems.h"
#include "urdos/sqn.h"
#include "urdos/ssim.h"
#include "urdos/tx.h"
#include "urdos/wipe.h"

#define MAX_ADFS 16u
#define MAX_FIELDS 24u
#define MAX_BODY 65535u

typedef struct {
    urdos_fs *fs;
    /* The platform the file system is a profile of, or NULL: where the card's seed goes. */
    urdos_platform *platform;
    FILE *report;
    const char *path;
    unsigned line;
    struct {
        uint16_t temp_fid;
        urdos_node node;
    } adfs[MAX_ADFS];
    unsigned adf_count;
    unsigned created[URDOS_FILE_EF_BER_TLV + 1u];
    unsigned links;
    unsigned pins;
    unsigned keys;
    unsigned mapped;
    unsigned domains;
    unsigned domain_keys;
    unsigned rfms;
    /* The access rule applications and their rules. */
    unsigned aras;
    unsigned ara_rules;
    /* loadfile: the lines of the ISD-A, which host_provision_isda links after the identity made the ISD-A; which pass this is. */
    unsigned isda_lines;
    bool isda_pass;
    /* The ISD-R's key lines taken, and its record's index once the first made it. */
    unsigned isdr_keys;
    uint8_t isdr_index;
    bool isdr_made;
    bool failed;
} ctx_t;

#if defined(__GNUC__)
#define URDOS_PRINTF(text, first) __attribute__((format(printf, text, first)))
#else
#define URDOS_PRINTF(text, first)
#endif

URDOS_PRINTF(2, 3) static void fail(ctx_t *c, const char *format, ...)
{
    va_list args;

    c->failed = true;
    fprintf(c->report, "%s:%u: ", c->path, c->line);
    va_start(args, format);
    vfprintf(c->report, format, args);
    va_end(args);
    fputc('\n', c->report);
}

static const char *fs_error_text(urdos_fs_error error)
{
    switch (error) {
    case URDOS_FS_OK:
        return "ok";
    case URDOS_FS_ERR_STORAGE:
        return "the storage refused a read or a write";
    case URDOS_FS_ERR_FORMAT:
        return "no file system of this version";
    case URDOS_FS_ERR_FULL:
        return "no node or no room left";
    case URDOS_FS_ERR_PARAMETER:
        return "a value outside what the file system allows";
    case URDOS_FS_ERR_PARENT:
        return "the parent is not a directory, or the MF is missing or doubled";
    case URDOS_FS_ERR_DUPLICATE_FID:
        return "the identifier, key reference or object exists there already";
    case URDOS_FS_ERR_DUPLICATE_SFI:
        return "the SFI exists under that parent already";
    case URDOS_FS_ERR_DUPLICATE_NAME:
        return "the DF name exists already";
    case URDOS_FS_ERR_LINK:
        return "the link target is no EF (a DF link's no DF), or a link names or shares what it may not";
    default:
        return "unknown error";
    }
}

static int hex_digit(int ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    ch = toupper(ch);
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

/* Hex text into bytes; returns the count, or -1 when it is not whole bytes of hex or too long. */
static long parse_hex(const char *text, uint8_t *out, size_t cap)
{
    size_t n = 0u;

    while (text[0] != '\0') {
        int hi = hex_digit((unsigned char)text[0]);
        int lo = (text[1] != '\0') ? hex_digit((unsigned char)text[1]) : -1;

        if (hi < 0 || lo < 0 || n >= cap) {
            return -1;
        }
        out[n++] = (uint8_t)((hi << 4) | lo);
        text += 2;
    }
    return (long)n;
}

static bool parse_number(const char *text, unsigned long max, unsigned long *value)
{
    char *end = NULL;
    unsigned long v;

    if (text == NULL || !isdigit((unsigned char)text[0])) {
        return false;
    }
    v = strtoul(text, &end, 10);
    if (*end != '\0' || v > max) {
        return false;
    }
    *value = v;
    return true;
}

static bool parse_hex_value(const char *text, size_t bytes, unsigned long *value)
{
    uint8_t raw[4];
    size_t i;

    if (text == NULL || strlen(text) != bytes * 2u || parse_hex(text, raw, sizeof(raw)) != (long)bytes) {
        return false;
    }
    *value = 0u;
    for (i = 0u; i < bytes; i++) {
        *value = (*value << 8) | raw[i];
    }
    return true;
}

typedef struct {
    char *key[MAX_FIELDS];
    char *value[MAX_FIELDS];
    bool used[MAX_FIELDS];
    unsigned count;
} fields_t;

static const char *field(fields_t *f, const char *key)
{
    unsigned i;

    for (i = 0u; i < f->count; i++) {
        if (strcmp(f->key[i], key) == 0) {
            f->used[i] = true;
            return f->value[i];
        }
    }
    return NULL;
}

/* Every field of a line has to be known to its operation: a misspelt one is an error, not a default. */
static bool all_used(ctx_t *c, const fields_t *f)
{
    unsigned i;

    for (i = 0u; i < f->count; i++) {
        if (!f->used[i]) {
            fail(c, "field '%s' is not known here", f->key[i]);
            return false;
        }
    }
    return true;
}

static urdos_node resolve(ctx_t *c, const char *path)
{
    urdos_node node = URDOS_NODE_NONE;
    const char *at = path;
    bool first = true;

    if (path == NULL) {
        return URDOS_NODE_NONE;
    }
    while (*at != '\0') {
        char part[5];
        unsigned long fid;
        unsigned i;
        urdos_node next = URDOS_NODE_NONE;

        if (strlen(at) < 4u) {
            return URDOS_NODE_NONE;
        }
        memcpy(part, at, 4u);
        part[4] = '\0';
        if (!parse_hex_value(part, 2u, &fid)) {
            return URDOS_NODE_NONE;
        }
        at += 4;
        if (*at == '/') {
            at++;
            if (*at == '\0') {
                return URDOS_NODE_NONE;
            }
        } else if (*at != '\0') {
            return URDOS_NODE_NONE;
        }
        if (first) {
            if (fid != URDOS_FID_MF) {
                return URDOS_NODE_NONE;
            }
            node = urdos_fs_mf(c->fs);
            first = false;
            continue;
        }
        if (node == urdos_fs_mf(c->fs)) {
            for (i = 0u; i < c->adf_count; i++) {
                if (c->adfs[i].temp_fid == fid) {
                    next = c->adfs[i].node;
                }
            }
        }
        if (next == URDOS_NODE_NONE) {
            next = urdos_fs_child(c->fs, node, (uint16_t)fid);
        }
        node = next;
        if (node == URDOS_NODE_NONE) {
            return URDOS_NODE_NONE;
        }
    }
    return node;
}

/* arr=FFFF:RR, lcs=XX, shareable=0|1: what every file line carries. */
static bool common(ctx_t *c, fields_t *f, urdos_file_spec *spec)
{
    const char *arr = field(f, "arr");
    const char *lcs = field(f, "lcs");
    const char *shareable = field(f, "shareable");
    char fid_text[5];
    unsigned long value;

    if (arr == NULL || strlen(arr) != 7u || arr[4] != ':') {
        fail(c, "arr=<EF.ARR identifier>:<record> is missing or malformed");
        return false;
    }
    memcpy(fid_text, arr, 4u);
    fid_text[4] = '\0';
    if (!parse_hex_value(fid_text, 2u, &value)) {
        fail(c, "arr: the file identifier is not hex");
        return false;
    }
    spec->arr_fid = (uint16_t)value;
    if (!parse_hex_value(&arr[5], 1u, &value) || value == 0u) {
        fail(c, "arr: the record number is not hex, or zero");
        return false;
    }
    spec->arr_record = (uint8_t)value;
    if (!parse_hex_value(lcs, 1u, &value)) {
        fail(c, "lcs=<life cycle status integer> is missing or malformed");
        return false;
    }
    spec->lcs = (uint8_t)value;
    if (shareable != NULL) {
        if (strcmp(shareable, "0") != 0 && strcmp(shareable, "1") != 0) {
            fail(c, "shareable is 0 or 1");
            return false;
        }
        spec->shareable = shareable[0] == '1';
    } else {
        spec->shareable = true;
    }
    return true;
}

static bool sfi_field(ctx_t *c, fields_t *f, urdos_file_spec *spec)
{
    const char *sfi = field(f, "sfi");
    unsigned long value;

    if (sfi == NULL) {
        fail(c, "sfi=fid|none|<1..30> is missing");
        return false;
    }
    if (strcmp(sfi, "fid") == 0) {
        spec->sfi_mode = URDOS_SFI_FROM_FID;
    } else if (strcmp(sfi, "none") == 0) {
        spec->sfi_mode = URDOS_SFI_NONE;
    } else if (parse_number(sfi, URDOS_SFI_MAX, &value) && value >= URDOS_SFI_MIN) {
        spec->sfi_mode = URDOS_SFI_EXPLICIT;
        spec->sfi = (uint8_t)value;
    } else {
        fail(c, "sfi=fid|none|<1..30>: '%s' is none of these", sfi);
        return false;
    }
    return true;
}

static void op_directory(ctx_t *c, const char *op, const char *arg, fields_t *f)
{
    static uint8_t name[URDOS_DF_NAME_MAX];
    static uint8_t refs[URDOS_PIN_REFS_MAX];
    urdos_file_spec spec;
    urdos_node created;
    urdos_fs_error error;
    unsigned long fid = 0u;
    const char *pins = field(f, "pins");
    long n;

    memset(&spec, 0, sizeof(spec));
    spec.link = URDOS_NODE_NONE;
    if (!common(c, f, &spec)) {
        return;
    }
    n = (pins != NULL) ? parse_hex(pins, refs, sizeof(refs)) : -1;
    if (n < 0) {
        fail(c, "pins=<key references in hex> is missing, malformed or longer than %u", URDOS_PIN_REFS_MAX);
        return;
    }
    spec.pin_refs = refs;
    spec.pin_ref_count = (uint8_t)n;
    if (strcmp(op, "mf") == 0) {
        spec.kind = URDOS_FILE_MF;
        spec.parent = URDOS_NODE_NONE;
    } else {
        if (!parse_hex_value(arg, 2u, &fid)) {
            fail(c, "%s needs a file identifier", op);
            return;
        }
        if (strcmp(op, "adf") == 0) {
            const char *name_text = field(f, "name");

            n = (name_text != NULL) ? parse_hex(name_text, name, sizeof(name)) : -1;
            if (n <= 0) {
                fail(c, "name=<DF name in hex, 1 to 16 bytes> is missing or malformed");
                return;
            }
            spec.kind = URDOS_FILE_ADF;
            spec.parent = urdos_fs_mf(c->fs);
            spec.df_name = name;
            spec.df_name_len = (uint8_t)n;
            if (c->adf_count >= MAX_ADFS) {
                fail(c, "more than %u ADFs", MAX_ADFS);
                return;
            }
        } else {
            spec.kind = URDOS_FILE_DF;
            spec.fid = (uint16_t)fid;
            spec.parent = resolve(c, field(f, "in"));
            if (spec.parent == URDOS_NODE_NONE) {
                fail(c, "in=<path>: the directory does not exist");
                return;
            }
        }
    }
    if (!all_used(c, f)) {
        return;
    }
    error = urdos_fs_create(c->fs, &spec, &created);
    if (error != URDOS_FS_OK) {
        fail(c, "%s: %s", op, fs_error_text(error));
        return;
    }
    if (spec.kind == URDOS_FILE_ADF) {
        unsigned i;

        for (i = 0u; i < c->adf_count; i++) {
            if (c->adfs[i].temp_fid == fid) {
                fail(c, "adf: the temporary identifier %04lX is used twice", fid);
                return;
            }
        }
        c->adfs[c->adf_count].temp_fid = (uint16_t)fid;
        c->adfs[c->adf_count].node = created;
        c->adf_count++;
    }
    c->created[spec.kind]++;
}

/* dflink <fid> in=<path> to=<path> arr= lcs=: a DF link; shareable as the DF it names, whose file descriptor it shows. */
static void op_dflink(ctx_t *c, const char *arg, fields_t *f)
{
    urdos_file_spec spec;
    urdos_file_info target;
    urdos_node created;
    urdos_fs_error error;
    unsigned long fid;

    memset(&spec, 0, sizeof(spec));
    if (!parse_hex_value(arg, 2u, &fid)) {
        fail(c, "dflink needs a file identifier");
        return;
    }
    if (field(f, "shareable") != NULL || field(f, "pins") != NULL) {
        fail(c, "dflink: a DF link takes its file descriptor and PIN status template from the DF it names");
        return;
    }
    if (!common(c, f, &spec)) {
        return;
    }
    spec.kind = URDOS_FILE_DF;
    spec.fid = (uint16_t)fid;
    spec.parent = resolve(c, field(f, "in"));
    if (spec.parent == URDOS_NODE_NONE) {
        fail(c, "in=<path>: the directory does not exist");
        return;
    }
    spec.link = resolve(c, field(f, "to"));
    if (spec.link == URDOS_NODE_NONE || !urdos_fs_info(c->fs, spec.link, &target) || target.kind != URDOS_FILE_DF) {
        fail(c, "to=<path>: the directory to link to does not exist or is no DF");
        return;
    }
    spec.shareable = (target.flags & URDOS_FILE_SHAREABLE) != 0u;
    if (!all_used(c, f)) {
        return;
    }
    error = urdos_fs_create(c->fs, &spec, &created);
    if (error != URDOS_FS_OK) {
        fail(c, "dflink %04lX: %s", fid, fs_error_text(error));
        return;
    }
    c->links++;
}

/* pinshare in=<path> from=<path>: a DF or ADF that uses another's local PINs. */
static void op_pinshare(ctx_t *c, const char *arg, fields_t *f)
{
    urdos_node directory = resolve(c, field(f, "in"));
    urdos_node source = resolve(c, field(f, "from"));
    urdos_fs_error error;

    if (arg != NULL) {
        fail(c, "pinshare takes no argument");
        return;
    }
    if (directory == URDOS_NODE_NONE || source == URDOS_NODE_NONE) {
        fail(c, "in=<path> and from=<path>: both directories have to exist");
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    error = urdos_fs_share_pins(c->fs, directory, source);
    if (error != URDOS_FS_OK) {
        fail(c, "pinshare: %s", fs_error_text(error));
    }
}

static void op_ef(ctx_t *c, const char *op, const char *arg, fields_t *f)
{
    static uint8_t body[MAX_BODY];
    urdos_file_spec spec;
    urdos_node created;
    urdos_fs_error error;
    unsigned long fid;
    unsigned long value;
    bool link = strcmp(op, "link") == 0;
    long data_len = 0;

    memset(&spec, 0, sizeof(spec));
    spec.link = URDOS_NODE_NONE;
    if (!parse_hex_value(arg, 2u, &fid)) {
        fail(c, "%s needs a file identifier", op);
        return;
    }
    spec.fid = (uint16_t)fid;
    if (!common(c, f, &spec) || !sfi_field(c, f, &spec)) {
        return;
    }
    spec.parent = resolve(c, field(f, "in"));
    if (spec.parent == URDOS_NODE_NONE) {
        fail(c, "in=<path>: the directory does not exist");
        return;
    }
    if (link) {
        urdos_file_info target;

        spec.link = resolve(c, field(f, "to"));
        if (spec.link == URDOS_NODE_NONE || !urdos_fs_info(c->fs, spec.link, &target) || !urdos_fs_is_ef(target.kind)) {
            fail(c, "to=<path>: the file to link to does not exist or is no EF");
            return;
        }
        spec.kind = target.kind;
    } else {
        const char *type = field(f, "type");
        const char *special = field(f, "special");
        const char *data = field(f, "data");

        if (type == NULL) {
            fail(c, "type=tr|lf|cy|bt is missing");
            return;
        }
        if (strcmp(type, "tr") == 0) {
            spec.kind = URDOS_FILE_EF_TRANSPARENT;
            if (!parse_number(field(f, "size"), MAX_BODY, &value) || value == 0u) {
                fail(c, "size=<bytes> is missing or out of range");
                return;
            }
            spec.size = (uint32_t)value;
        } else if (strcmp(type, "lf") == 0 || strcmp(type, "cy") == 0) {
            spec.kind = (type[0] == 'l') ? URDOS_FILE_EF_LINEAR_FIXED : URDOS_FILE_EF_CYCLIC;
            if (!parse_number(field(f, "reclen"), URDOS_RECORD_LENGTH_MAX, &value) || value == 0u) {
                fail(c, "reclen=<bytes> is missing or out of range");
                return;
            }
            spec.record_length = (uint16_t)value;
            if (!parse_number(field(f, "records"), URDOS_RECORDS_MAX, &value) || value == 0u) {
                fail(c, "records=<count> is missing or out of range");
                return;
            }
            spec.record_count = (uint8_t)value;
        } else if (strcmp(type, "bt") == 0) {
            /*
             * A BER-TLV structure EF: its reserved file size (TCA v3.4.1: efFileSize), and its
             * maximum file size when it has one; data= are its objects, which the final check holds
             * to clause 11.3.0 (urdos_bertlv_files_check, as the card's own installation does).
             */
            spec.kind = URDOS_FILE_EF_BER_TLV;
            if (!parse_number(field(f, "size"), MAX_BODY, &value)) {
                fail(c, "size=<bytes> is missing or out of range");
                return;
            }
            spec.size = (uint32_t)value;
            if (field(f, "max") != NULL) {
                if (!parse_number(field(f, "max"), MAX_BODY, &value) || value == 0u) {
                    fail(c, "max=<bytes> is out of range");
                    return;
                }
                spec.max_size = (uint32_t)value;
            }
            if (spec.size == 0u && spec.max_size == 0u) {
                fail(c, "a BER-TLV EF with neither a reserved nor a maximum file size holds nothing");
                return;
            }
        } else {
            fail(c, "type '%s' is not supported", type);
            return;
        }
        if (!parse_hex_value(special, 1u, &value)) {
            fail(c, "special=<special file information> is missing or malformed");
            return;
        }
        spec.special = (uint8_t)value;
        if (data != NULL) {
            data_len = parse_hex(data, body, sizeof(body));
            if (data_len < 0) {
                fail(c, "data is not hex");
                return;
            }
        }
    }
    if (!all_used(c, f)) {
        return;
    }
    error = urdos_fs_create(c->fs, &spec, &created);
    if (error != URDOS_FS_OK) {
        fail(c, "%s %04lX: %s", op, fid, fs_error_text(error));
        return;
    }
    if (data_len > 0 && !urdos_fs_write(c->fs, created, 0u, body, (size_t)data_len)) {
        fail(c, "ef %04lX: %ld bytes of data do not fit the file", fid, data_len);
        return;
    }
    if (link) {
        c->links++;
    } else {
        c->created[spec.kind]++;
    }
}

static void op_secret(ctx_t *c, const char *op, const char *arg, fields_t *f)
{
    urdos_pin_info pin;
    urdos_fs_error error;
    unsigned long value;
    const char *text;

    memset(&pin, 0, sizeof(pin));
    pin.kind = (strcmp(op, "pin") == 0) ? URDOS_SECRET_PIN : URDOS_SECRET_PUK;
    if (!parse_hex_value(arg, 1u, &value)) {
        fail(c, "%s needs a key reference", op);
        return;
    }
    pin.key_ref = (uint8_t)value;
    pin.context = resolve(c, field(f, "in"));
    if (pin.context == URDOS_NODE_NONE) {
        fail(c, "in=<path>: the directory does not exist");
        return;
    }
    if (!parse_number(field(f, "max"), 15u, &value)) {
        fail(c, "max=<attempts, 1 to 15> is missing or out of range");
        return;
    }
    pin.tries_max = (uint8_t)value;
    if (!parse_number(field(f, "left"), 15u, &value)) {
        fail(c, "left=<attempts left> is missing or out of range");
        return;
    }
    pin.tries_left = (uint8_t)value;
    text = field(f, "value");
    if (text == NULL || strlen(text) != 2u * URDOS_PIN_VALUE_SIZE || parse_hex(text, pin.value, sizeof(pin.value)) != (long)URDOS_PIN_VALUE_SIZE) {
        fail(c, "value=<8 bytes in hex> is missing or malformed");
        return;
    }
    if (pin.kind == URDOS_SECRET_PIN) {
        static const struct {
            const char *key;
            uint8_t flag;
        } flags[] = { { "enabled", URDOS_PIN_ENABLED }, { "change", URDOS_PIN_CHANGE_ALLOWED }, { "statechange", URDOS_PIN_STATE_CHANGE_ALLOWED } };
        size_t i;

        for (i = 0u; i < sizeof(flags) / sizeof(flags[0]); i++) {
            text = field(f, flags[i].key);
            if (text == NULL || (strcmp(text, "0") != 0 && strcmp(text, "1") != 0)) {
                fail(c, "%s=0|1 is missing or malformed", flags[i].key);
                return;
            }
            if (text[0] == '1') {
                pin.flags |= flags[i].flag;
            }
        }
        text = field(f, "puk");
        if (text == NULL) {
            fail(c, "puk=<key reference>|none is missing");
            return;
        }
        if (strcmp(text, "none") != 0) {
            if (!parse_hex_value(text, 1u, &value) || value == 0u) {
                fail(c, "puk=<key reference>|none: '%s' is neither", text);
                return;
            }
            pin.unblock_ref = (uint8_t)value;
        }
    }
    if (!all_used(c, f)) {
        return;
    }
    error = urdos_fs_pin_create(c->fs, &pin);
    if (error != URDOS_FS_OK) {
        fail(c, "%s %02X: %s", op, pin.key_ref, fs_error_text(error));
        return;
    }
    c->pins++;
}

/*
 * Parameters mapped from another application (TCA v3.4.1 clause 8.4.2, mappingParameter): the
 * source by its path and mappingOptions. What the options share with the source cannot be given
 * here; the tool that writes the script drops it, as the clause has the card ignore it.
 */
static void op_aka_mapping(ctx_t *c, fields_t *f, urdos_node adf, const char *source_path)
{
    static const struct {
        const char *name;
        unsigned at;
        unsigned len;
        const char *standard;
    } parts[] = {
        { "sqn_options", 0u, 1u, "02" },
        { "delta", 1u, 6u, "000010000000" },
        { "age", 7u, 6u, "000010000000" },
    };
    uint8_t rules[URDOS_AKA_RULES_LEN];
    uint8_t numbers[URDOS_SQN_ARRAY];
    unsigned long options;
    urdos_file_info info;
    urdos_fs_error error;
    urdos_node source = resolve(c, source_path);
    const char *text;
    uint8_t code;
    size_t i;

    if (source == URDOS_NODE_NONE || !urdos_fs_info(c->fs, source, &info) || info.kind != URDOS_FILE_ADF) {
        fail(c, "map=<path>: no application is there");
        return;
    }
    if (!parse_hex_value(field(f, "options"), 1u, &options)) {
        fail(c, "options=<mappingOptions, one byte in hex> is missing or malformed");
        return;
    }
    code = (uint8_t)(options & URDOS_AKA_MAP_SHARE);
    for (i = 0u; i < sizeof(parts) / sizeof(parts[0]); i++) {
        const char *value = field(f, parts[i].name);

        if (value != NULL && code != URDOS_AKA_MAP_OWN) {
            fail(c, "%s= cannot be given: with mappingOptions %02lX the rules for sequence numbers are the source's", parts[i].name, options);
            return;
        }
        if (value == NULL) {
            value = parts[i].standard;
        }
        if (parse_hex(value, &rules[parts[i].at], parts[i].len) != (long)parts[i].len) {
            fail(c, "%s=<%u bytes in hex> is malformed", parts[i].name, parts[i].len);
            return;
        }
    }
    memset(numbers, 0, sizeof(numbers));
    text = field(f, "sqn_init");
    if (text != NULL && code != URDOS_AKA_MAP_OWN && code != URDOS_AKA_MAP_RULES) {
        fail(c, "sqn_init= cannot be given: with mappingOptions %02lX the start values are the source's", options);
        return;
    }
    if (text != NULL && parse_hex(text, numbers, sizeof(numbers)) != (long)sizeof(numbers)) {
        fail(c, "sqn_init=<32 numbers of 6 bytes in hex> is malformed");
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    error = urdos_aka_create_mapping(c->fs, adf, (uint8_t)options, source, rules, numbers);
    if (error != URDOS_FS_OK) {
        fail(c, "aka: %s", (error == URDOS_FS_ERR_PARAMETER)
                               ? "a mapping takes mappingOptions 00, 02, 04 or 06 and as its source another application whose parameters "
                                 "stand above this line; rules and start values of its own have the limits Milenage's have"
                               : fs_error_text(error));
        return;
    }
    c->mapped++;
}

/*
 * The authentication parameters of an application (TCA v3.4.1 clause 8.4.2): the algorithm by its
 * algorithmID, the algorithmOptions byte and the key.
 */
static void op_aka(ctx_t *c, const char *arg, fields_t *f)
{
    uint8_t key[URDOS_OBJECT_SIZE_MAX];
    unsigned long algorithm;
    unsigned long options;
    urdos_file_info info;
    urdos_fs_error error;
    urdos_node adf;
    const char *text;
    long key_len;

    if (arg != NULL) {
        fail(c, "aka takes fields only");
        return;
    }
    adf = resolve(c, field(f, "in"));
    if (adf == URDOS_NODE_NONE || !urdos_fs_info(c->fs, adf, &info) || info.kind != URDOS_FILE_ADF) {
        fail(c, "in=<path>: no application is there");
        return;
    }
    text = field(f, "map");
    if (text != NULL) {
        op_aka_mapping(c, f, adf, text);
        return;
    }
    if (!parse_number(field(f, "algorithm"), 255u, &algorithm)) {
        fail(c, "algorithm=<algorithmID> is missing or out of range");
        return;
    }
    if (!parse_hex_value(field(f, "options"), 1u, &options)) {
        fail(c, "options=<algorithmOptions, one byte in hex> is missing or malformed");
        return;
    }
    text = field(f, "key");
    key_len = (text != NULL) ? parse_hex(text, key, sizeof(key)) : -1;
    if (key_len <= 0) {
        fail(c, "key=<bytes in hex> is missing or malformed");
        return;
    }
    if (algorithm == URDOS_AKA_MILENAGE) {
        /*
         * Milenage: K and OPc, and what TCA v3.4.1 clause 8.4.2 gives a default: the rotation and
         * XOR constants, sqnOptions, sqnDelta, sqnAgeLimit and the 32 sequence numbers to start from.
         */
        static const struct {
            const char *name;
            unsigned at;
            unsigned len;
            const char *standard;
        } parts[] = {
            { "opc", 16u, 16u, NULL },
            { "r", 32u, 5u, "4000204060" },
            { "c", 37u, 80u, "00000000000000000000000000000000" "00000000000000000000000000000001" "00000000000000000000000000000002"
                             "00000000000000000000000000000004" "00000000000000000000000000000008" },
            { "sqn_options", 117u, 1u, "02" },
            { "delta", 118u, 6u, "000010000000" },
            { "age", 124u, 6u, "000010000000" },
        };
        uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];
        uint8_t numbers[URDOS_SQN_ARRAY];
        size_t i;

        if (key_len != 16) {
            fail(c, "key=<16 bytes in hex>: Milenage has a key of 16 bytes");
            return;
        }
        memcpy(parameters, key, 16u);
        for (i = 0u; i < sizeof(parts) / sizeof(parts[0]); i++) {
            const char *value = field(f, parts[i].name);

            if (value == NULL) {
                value = parts[i].standard;
            }
            if (value == NULL || parse_hex(value, &parameters[parts[i].at], parts[i].len) != (long)parts[i].len) {
                fail(c, "%s=<%u bytes in hex> is missing or malformed", parts[i].name, parts[i].len);
                return;
            }
        }
        memset(numbers, 0, sizeof(numbers));
        text = field(f, "sqn_init");
        if (text != NULL && parse_hex(text, numbers, sizeof(numbers)) != (long)sizeof(numbers)) {
            fail(c, "sqn_init=<32 numbers of 6 bytes in hex> is malformed");
            return;
        }
        if (!all_used(c, f)) {
            return;
        }
        error = urdos_aka_create_milenage(c->fs, adf, (uint8_t)options, parameters, numbers);
        urdos_wipe(parameters, sizeof(parameters));
        urdos_wipe(key, sizeof(key));
        if (error != URDOS_FS_OK) {
            fail(c, "aka: %s", (error == URDOS_FS_ERR_PARAMETER)
                                   ? "Milenage takes rotations below 128 with no two pairs of constants the same, sqnOptions without RFU "
                                     "bits, and a delta, an age limit and sequence numbers of 43 bits at most"
                                   : fs_error_text(error));
            return;
        }
        c->keys++;
        return;
    }
    if (algorithm == URDOS_AKA_TUAK) {
        /*
         * Tuak: K of 16 or 32 bytes and TOPc, numberOfKeccak (default 1), and the rules and start
         * values for sequence numbers with the defaults Milenage has (TCA v3.4.1 clause 8.4.2).
         */
        static const struct {
            const char *name;
            unsigned at;
            unsigned len;
            const char *standard;
        } parts[] = {
            { "opc", URDOS_AKA_TUAK_AT_TOPC, 32u, NULL },
            { "keccak", URDOS_AKA_TUAK_AT_ITERATIONS, 1u, "01" },
            { "sqn_options", URDOS_AKA_TUAK_AT_SQN_OPTIONS, 1u, "02" },
            { "delta", URDOS_AKA_TUAK_AT_DELTA, 6u, "000010000000" },
            { "age", URDOS_AKA_TUAK_AT_AGE_LIMIT, 6u, "000010000000" },
        };
        uint8_t parameters[URDOS_AKA_TUAK_SIZE];
        uint8_t numbers[URDOS_SQN_ARRAY];
        size_t i;

        if (key_len != 16 && key_len != 32) {
            fail(c, "key=<16 or 32 bytes in hex>: Tuak has a key of 128 or 256 bits");
            return;
        }
        memset(parameters, 0, sizeof(parameters));
        memcpy(parameters, key, (size_t)key_len);
        parameters[URDOS_AKA_TUAK_AT_KEY_LEN] = (uint8_t)key_len;
        for (i = 0u; i < sizeof(parts) / sizeof(parts[0]); i++) {
            const char *value = field(f, parts[i].name);

            if (value == NULL) {
                value = parts[i].standard;
            }
            if (value == NULL || parse_hex(value, &parameters[parts[i].at], parts[i].len) != (long)parts[i].len) {
                fail(c, "%s=<%u bytes in hex> is missing or malformed", parts[i].name, parts[i].len);
                return;
            }
        }
        memset(numbers, 0, sizeof(numbers));
        text = field(f, "sqn_init");
        if (text != NULL && parse_hex(text, numbers, sizeof(numbers)) != (long)sizeof(numbers)) {
            fail(c, "sqn_init=<32 numbers of 6 bytes in hex> is malformed");
            return;
        }
        if (!all_used(c, f)) {
            return;
        }
        error = urdos_aka_create_tuak(c->fs, adf, (uint8_t)options, parameters, numbers);
        urdos_wipe(parameters, sizeof(parameters));
        urdos_wipe(key, sizeof(key));
        if (error != URDOS_FS_OK) {
            fail(c, "aka: %s", (error == URDOS_FS_ERR_PARAMETER)
                                   ? "Tuak is run with MACs of 64 bits, CK and IK of 128 bits and a RES of 32, 64 or 128 bits (3GPP TS 33.102 "
                                     "clause 6.3.7): options 00, 01 or 02; with keccak=01 or more, sqnOptions without RFU bits, and a "
                                     "delta, an age limit and sequence numbers of 43 bits at most"
                                   : fs_error_text(error));
            return;
        }
        c->keys++;
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    error = urdos_aka_create(c->fs, adf, (uint8_t)algorithm, (uint8_t)options, key, (uint16_t)key_len);
    urdos_wipe(key, sizeof(key));
    if (error != URDOS_FS_OK) {
        fail(c, "aka: %s", (error == URDOS_FS_ERR_PARAMETER)
                               ? "the algorithms are Milenage (algorithm=1), Tuak (algorithm=2) and the USIM test algorithm (algorithm=3, a "
                                 "key of 16 bytes, RES of 4, 8 or 16 bytes)"
                               : fs_error_text(error));
        return;
    }
    c->keys++;
}

/* authmax max=<3 bytes in hex>: the profile's limit on AUTHENTICATE commands (TCA v3.4.1 clause 8.4.2, authCounterMax). */
static void op_authmax(ctx_t *c, const char *arg, fields_t *f)
{
    urdos_object_info info = { URDOS_OBJECT_AUTH_COUNT, 0u, 0u, 0u, 6u };
    uint8_t raw[6] = { 0u };
    urdos_fs_error error;
    const char *text = field(f, "max");

    if (arg != NULL || text == NULL || parse_hex(text, raw, 3u) != 3) {
        fail(c, "authmax max=<3 bytes in hex> is missing or malformed");
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    info.owner = urdos_fs_mf(c->fs);
    error = urdos_fs_object_create(c->fs, &info, raw);
    if (error != URDOS_FS_OK) {
        fail(c, "authmax: %s", (error == URDOS_FS_ERR_DUPLICATE_FID) ? "a profile has one limit at most" : fs_error_text(error));
    }
}

/*
 * ssimeap in= kdfs= [name=]: an SSIM's EAP-AKA' parameters (TCA v3.4.1 PE-AKAParameter's ssimParameters, TS
 * 31.105 v19.2 clause 7.2): the object of kind URDOS_OBJECT_SSIM_EAP the card's own interpreter makes for a
 * PE-SSIM's application (core/src/pkg_secrets.c), by urdos_ssim_eap_encode, owned by the SSIM's ADF. The KDFs
 * are the list's octets in order (at least one: an empty list leaves the SSIM nothing to answer a challenge
 * with, as the interpreter's bad-values has it); no name is ssimParameters without its networkName.
 */
static void op_ssimeap(ctx_t *c, const char *arg, fields_t *f)
{
    uint8_t kdfs[URDOS_SSIM_KDFS_MAX];
    uint8_t name[URDOS_SSIM_NAME_MAX];
    uint8_t raw[URDOS_SSIM_EAP_OBJECT_MAX];
    urdos_object_info info = { URDOS_OBJECT_SSIM_EAP, 0u, 0u, 0u, 0u };
    urdos_file_info adf_info;
    urdos_fs_error error;
    urdos_node adf;
    const char *text;
    long kdf_count;
    long name_len = 0;
    size_t raw_len;

    if (arg != NULL) {
        fail(c, "ssimeap takes fields only");
        return;
    }
    adf = resolve(c, field(f, "in"));
    if (adf == URDOS_NODE_NONE || !urdos_fs_info(c->fs, adf, &adf_info) || adf_info.kind != URDOS_FILE_ADF || !urdos_ssim_is(c->fs, adf)) {
        fail(c, "ssimeap in=<path>: no SSIM is there (RID 'A000000087', application code '100C')");
        return;
    }
    text = field(f, "kdfs");
    kdf_count = (text != NULL) ? parse_hex(text, kdfs, sizeof(kdfs)) : -1;
    if (kdf_count <= 0) {
        fail(c, "ssimeap kdfs=<1 to %u octets in hex> is missing or malformed", (unsigned)URDOS_SSIM_KDFS_MAX);
        return;
    }
    text = field(f, "name");
    if (text != NULL) {
        name_len = parse_hex(text, name, sizeof(name));
        if (name_len < 0) {
            fail(c, "ssimeap name=<0 to %u octets in hex> is malformed", (unsigned)URDOS_SSIM_NAME_MAX);
            return;
        }
    }
    if (!all_used(c, f)) {
        return;
    }
    raw_len = urdos_ssim_eap_encode(text != NULL, name, (uint8_t)name_len, kdfs, (uint8_t)kdf_count, raw);
    if (raw_len == 0u) {
        fail(c, "ssimeap: the parameters do not fit the object");
        return;
    }
    info.owner = adf;
    info.size = (uint16_t)raw_len;
    error = urdos_fs_object_create(c->fs, &info, raw);
    if (error != URDOS_FS_OK) {
        fail(c, "ssimeap: %s", (error == URDOS_FS_ERR_DUPLICATE_FID) ? "an SSIM has one set of parameters" : fs_error_text(error));
    }
}

/* An index of a security domain or an RFM instance, or a one-octet value in hex. */
static bool index_field(fields_t *f, const char *key, unsigned long max, unsigned long *value)
{
    return parse_number(field(f, key), max, value);
}

static bool octet_field(fields_t *f, const char *key, uint8_t *value)
{
    unsigned long v = 0u;

    if (!parse_hex_value(field(f, key), 1u, &v)) {
        return false;
    }
    *value = (uint8_t)v;
    return true;
}

/* An access domain (TS 102 226 v19 clause 8.2.1.3.2.5): its parameter, and its data where the parameter has any. */
static bool domain_field(fields_t *f, const char *key, urdos_access_domain *domain)
{
    const char *text = field(f, key);
    long n = (text != NULL) ? parse_hex(text, domain->value, sizeof(domain->value)) : -1;

    if (n <= 0 || urdos_access_domain_check_of(domain->value, (uint8_t)n) != URDOS_ACCESS_DOMAIN_TAKEN) {
        return false;
    }
    domain->len = (uint8_t)n;
    return true;
}

/* sd index= aid= privileges= lcs=: a security domain of the profile (urdos/sd.h), the MNO-SD first. */
static void op_sd(ctx_t *c, const char *arg, fields_t *f)
{
    urdos_sd sd;
    unsigned long index = 0u;
    const char *aid = field(f, "aid");
    const char *privileges = field(f, "privileges");
    long aid_len;
    urdos_fs_error error;

    const char *assoc = field(f, "assoc");
    const char *msl = field(f, "msl");
    const char *tars = field(f, "tars");
    unsigned long associated = 0u;
    long msl_len = 0;
    long tar_len = 0;

    memset(&sd, 0, sizeof(sd));
    aid_len = (aid != NULL) ? parse_hex(aid, sd.aid, sizeof(sd.aid)) : -1;
    /* assoc=, msl= and tars=: the domain it is associated with, its Minimum Security Level and TARs (urdos/sd.h). */
    if (assoc != NULL && !index_field(f, "assoc", URDOS_SD_MAX - 1u, &associated)) {
        associated = URDOS_SD_MAX;
    }
    if (msl != NULL) {
        msl_len = parse_hex(msl, sd.msl, sizeof(sd.msl));
    }
    if (tars != NULL) {
        tar_len = parse_hex(tars, &sd.tars[0][0], sizeof(sd.tars));
    }
    if (arg != NULL || !index_field(f, "index", URDOS_SD_MAX - 1u, &index) || aid_len < 5 || privileges == NULL
        || parse_hex(privileges, sd.privileges, sizeof(sd.privileges)) != 3 || !octet_field(f, "lcs", &sd.life_cycle)
        || associated >= URDOS_SD_MAX || msl_len < 0 || tar_len < 0 || tar_len % 3 != 0) {
        fail(c, "sd index=<0 to %u> aid=<5 to 16 bytes> privileges=<3 bytes> lcs=<1 byte> [assoc=<index> msl=<2 bytes> tars=<TARs>] "
                "is missing or malformed", URDOS_SD_MAX - 1u);
        return;
    }
    /*
     * The privileges the card's own installer takes (urdos_privileges_check):
     * Security Domain and Trusted Path on every domain, nothing forbidden on
     * an eUICC; an image the installer would refuse is not made.
     */
    {
        urdos_privilege_verdict verdict =
            urdos_privileges_check((index == 0u) ? URDOS_PRIV_KIND_MNO_SD : URDOS_PRIV_KIND_SSD, sd.privileges, NULL);

        if (verdict != URDOS_PRIV_OK) {
            fail(c, "sd %lu: privileges %02X%02X%02X are not ones the card installs (urdos/privilege.h, verdict %d)", index,
                 sd.privileges[0], sd.privileges[1], sd.privileges[2], (int)verdict);
            return;
        }
    }
    sd.associated = (uint8_t)associated;
    sd.msl_len = (uint8_t)msl_len;
    sd.tar_count = (uint8_t)(tar_len / 3);
    if (!all_used(c, f)) {
        return;
    }
    sd.aid_len = (uint8_t)aid_len;
    error = urdos_sd_create(c->fs, (uint8_t)index, &sd);
    if (error != URDOS_FS_OK) {
        fail(c, "sd %lu: %s", index, (error == URDOS_FS_ERR_DUPLICATE_FID) ? "made twice" : fs_error_text(error));
        return;
    }
    c->domains++;
}

/*
 * A list of hex runs separated by commas, at most `max` of them, one after the other into
 * `out` (`cap` octets in all), each run's place and length in `at` and `len`: the count, or
 * 0 for a list that does not read (an empty run, an odd digit, too many runs or octets).
 */
static unsigned parse_hex_list(const char *text, uint8_t *out, size_t cap, uint16_t *at, uint16_t *len, unsigned max)
{
    size_t n = 0u;
    unsigned count = 0u;

    if (text == NULL) {
        return 0u;
    }
    for (;;) {
        size_t start = n;

        if (count >= max) {
            return 0u;
        }
        while (text[0] != '\0' && text[0] != ',') {
            int hi = hex_digit((unsigned char)text[0]);
            int lo = (text[1] != '\0') ? hex_digit((unsigned char)text[1]) : -1;

            if (hi < 0 || lo < 0 || n >= cap) {
                return 0u;
            }
            out[n++] = (uint8_t)((hi << 4) | lo);
            text += 2;
        }
        if (n == start) {
            return 0u;
        }
        at[count] = (uint16_t)start;
        len[count] = (uint16_t)(n - start);
        count++;
        if (text[0] == '\0') {
            return count;
        }
        text++;
    }
}

/*
 * Key sd= version= id= type=<t>[,<t>...] data=<c>[,<c>...] [usage=] [access=], a key of one of the
 * records' versions (urdos_sd_record_version: SCP11's '18' to '1F', SCP81's '40' to '4F', CIC v2.1
 * Table 4-2's '70' to '7F' but '74'), as the card's installer keeps the same KeyObject
 * (urdos_sd_record_profile): its components in the order given, keyUsageQualifier and keyAccess
 * (absent: '00', TCA v3.4.1 clause 8.6.3) with it. No macLength and no counter: a record has neither.
 */
static void op_key_record(ctx_t *c, fields_t *f, unsigned long sd, uint8_t version)
{
    urdos_sd_record record;
    urdos_sd domain;
    uint8_t types[URDOS_SD_COMPONENTS_MAX];
    uint16_t type_at[URDOS_SD_COMPONENTS_MAX];
    uint16_t type_len[URDOS_SD_COMPONENTS_MAX];
    uint16_t data_at[URDOS_SD_COMPONENTS_MAX];
    uint16_t data_len[URDOS_SD_COMPONENTS_MAX];
    const char *usage = field(f, "usage");
    const char *access = field(f, "access");
    unsigned count;
    unsigned i;
    long usage_len = 0;
    uint8_t id;
    urdos_sw sw;

    memset(&record, 0, sizeof(record));
    record.version = version;
    count = parse_hex_list(field(f, "type"), types, sizeof(types), type_at, type_len, URDOS_SD_COMPONENTS_MAX);
    for (i = 0u; i < count; i++) {
        count = (type_len[i] == 1u) ? count : 0u;
    }
    if (count == 0u || parse_hex_list(field(f, "data"), record.values, sizeof(record.values), data_at, data_len, URDOS_SD_COMPONENTS_MAX) != count
        || !octet_field(f, "id", &record.id) || (usage != NULL && ((usage_len = parse_hex(usage, record.attr.usage, sizeof(record.attr.usage))) < 1))
        || (access != NULL && !octet_field(f, "access", &record.attr.access))) {
        fail(c, "key sd= version=%02X id= type=<type>[,<type>...] data=<component>[,<component>...] [usage=<1 or 2 bytes>] [access=<1 byte>] "
                "is missing or malformed", version);
        urdos_wipe(&record, sizeof(record));
        return;
    }
    for (i = 0u; i < count; i++) {
        record.c[i].type = types[type_at[i]];
        record.c[i].at = data_at[i];
        record.c[i].len = data_len[i];
        record.values_len = (uint16_t)(record.values_len + data_len[i]);
    }
    record.count = (uint8_t)count;
    record.attr.usage_len = (uint8_t)usage_len;
    if (!all_used(c, f)) {
        urdos_wipe(&record, sizeof(record));
        return;
    }
    if (!urdos_sd_read(c->fs, (uint8_t)sd, &domain)) {
        fail(c, "key: security domain %lu is not made yet", sd);
        urdos_wipe(&record, sizeof(record));
        return;
    }
    id = record.id;
    sw = urdos_sd_record_profile(c->fs, (uint8_t)sd, &record);
    urdos_wipe(&record, sizeof(record));
    if (sw != URDOS_SW_OK) {
        fail(c, "key %02X of version %02X: a key record the card's installer refuses ('%02X %02X', urdos_sd_record_profile)", id,
             version, (unsigned)(sw >> 8), (unsigned)(sw & 0xFFu));
        return;
    }
    c->domain_keys++;
}

/*
 * key sd= version= id= type= mac= data= [counter=] [access=]: a key of a security domain's key set; a counter sets the
 * set's. A version of the records' goes to op_key_record.
 */
static void op_key(ctx_t *c, const char *arg, fields_t *f)
{
    urdos_sd_key key;
    urdos_sd_keyset set;
    urdos_sd domain;
    unsigned long sd = 0u;
    uint8_t version = 0u;
    uint8_t id = 0u;
    uint8_t counter[URDOS_SD_COUNTER];
    const char *data;
    const char *counter_text;
    const char *access_text;
    long len;
    bool existed;
    urdos_fs_error error;

    memset(&key, 0, sizeof(key));
    if (arg == NULL && index_field(f, "sd", URDOS_SD_MAX - 1u, &sd) && octet_field(f, "version", &version) && urdos_sd_record_version(version)) {
        op_key_record(c, f, sd, version);
        return;
    }
    data = field(f, "data");
    counter_text = field(f, "counter");
    access_text = field(f, "access");
    len = (data != NULL) ? parse_hex(data, key.data, sizeof(key.data)) : -1;
    if (arg != NULL || !index_field(f, "sd", URDOS_SD_MAX - 1u, &sd) || !octet_field(f, "version", &version) || !octet_field(f, "id", &id)
        || !octet_field(f, "type", &key.type) || !octet_field(f, "mac", &key.mac_len) || len <= 0
        || (counter_text != NULL && parse_hex(counter_text, counter, sizeof(counter)) != (long)URDOS_SD_COUNTER)) {
        fail(c, "key sd= version= id= type= mac= data= [counter=<5 bytes>] is missing or malformed");
        urdos_wipe(&key, sizeof(key));
        return;
    }
    /*
     * Access= the keyAccess the card's installer keeps with a key of a set that is not
     * SCP80's (core/src/pkg_sd.c key_ends; TCA v3.4.1 clause 8.6.3 has it ignored for
     * SCP80's), Table 11-19's '00', '01', '02' or 'FF' (GPCS v2.4); absent, none given.
     */
    if (access_text != NULL && (!octet_field(f, "access", &key.attr.access) || (version >= URDOS_SD_SCP80_FIRST && version <= URDOS_SD_SCP80_LAST)
                                || (key.attr.access > URDOS_SD_ACCESS_APPLICATIONS && key.attr.access != 0xFFu))) {
        fail(c, "key %02X of version %02X: access=%s is no keyAccess the card keeps with this key", id, version, access_text);
        urdos_wipe(&key, sizeof(key));
        return;
    }
    key.attr.access_given = (access_text != NULL) ? 1u : 0u;
    if (!all_used(c, f)) {
        urdos_wipe(&key, sizeof(key));
        return;
    }
    if (!urdos_sd_read(c->fs, (uint8_t)sd, &domain)) {
        fail(c, "key: security domain %lu is not made yet", sd);
        urdos_wipe(&key, sizeof(key));
        return;
    }
    key.len = (uint8_t)len;
    existed = urdos_sd_keyset_read(c->fs, (uint8_t)sd, version, &set);
    urdos_wipe(&set, sizeof(set));
    error = urdos_sd_key_put(c->fs, (uint8_t)sd, version, id, &key, (counter_text != NULL) ? counter : NULL);
    urdos_wipe(&key, sizeof(key));
    if (error == URDOS_FS_OK && counter_text != NULL && existed && !urdos_sd_counter_write(c->fs, (uint8_t)sd, version, counter)) {
        error = URDOS_FS_ERR_STORAGE;
    }
    if (error != URDOS_FS_OK) {
        fail(c, "key %02X of version %02X: %s", id, version, (error == URDOS_FS_ERR_DUPLICATE_FID) ? "given twice" : fs_error_text(error));
        return;
    }
    c->domain_keys++;
}

/*
 * store sd= (dgis= | tlvs=): one write of a security domain's Data Store (urdos/sd.h), DGIs (its sdPersoData, a STORE DATA
 * of DGI format in its processData) or BER-TLV objects (a STORE DATA of BER-TLV format), in the order the card writes them.
 */
static void op_store(ctx_t *c, const char *arg, fields_t *f)
{
    /* What one write takes: a STORE DATA's data field, or an sdPersoData record of up to that (urdos/package.h). */
    uint8_t data[261];
    unsigned long sd = 0u;
    const char *dgis = field(f, "dgis");
    const char *tlvs = field(f, "tlvs");
    const char *text = (dgis != NULL) ? dgis : tlvs;
    long len = (text != NULL) ? parse_hex(text, data, sizeof(data)) : -1;
    urdos_sd domain;
    urdos_sd_store_result result;
    static const char *const why[] = { "taken", "does not read", "an object the domain makes itself", "not supported", "no room",
                                       "the storage failed" };

    if (arg != NULL || !index_field(f, "sd", URDOS_SD_MAX - 1u, &sd) || (dgis == NULL) == (tlvs == NULL) || len < 0) {
        fail(c, "store sd=<0 to %u> (dgis=<hex> | tlvs=<hex>) is missing or malformed", URDOS_SD_MAX - 1u);
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    if (!urdos_sd_read(c->fs, (uint8_t)sd, &domain)) {
        fail(c, "store: security domain %lu is not made yet", sd);
        return;
    }
    result = (dgis != NULL) ? urdos_sd_store_dgis(c->fs, (uint8_t)sd, data, (size_t)len) : urdos_sd_store_tlvs(c->fs, (uint8_t)sd, data, (size_t)len);
    if (result != URDOS_SD_STORE_OK) {
        fail(c, "store sd=%lu: %s", sd, why[result]);
    }
}

/* Whether an ADF of this name is made. */
static bool adf_named(const urdos_fs *fs, const uint8_t *aid, size_t aid_len)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    urdos_node node;

    for (node = urdos_fs_next_adf(fs, URDOS_NODE_NONE); node != URDOS_NODE_NONE; node = urdos_fs_next_adf(fs, node)) {
        if (urdos_fs_df_name(fs, node, name) == aid_len && memcmp(name, aid, aid_len) == 0) {
            return true;
        }
    }
    return false;
}

/* rfm index= aid= sd= tars= msl= uicc= admin= [adf= adfaccess= adfadmin=]: an RFM instance (TCA v3.4.1 clause 8.8). */
static void op_rfm(ctx_t *c, const char *arg, fields_t *f)
{
    urdos_rfm rfm;
    urdos_sd domain;
    unsigned long index = 0u;
    unsigned long sd = 0u;
    const char *aid = field(f, "aid");
    const char *tars = field(f, "tars");
    const char *adf = field(f, "adf");
    long aid_len;
    long adf_len = 0;
    bool fine;
    urdos_fs_error error;

    memset(&rfm, 0, sizeof(rfm));
    aid_len = (aid != NULL) ? parse_hex(aid, rfm.aid, sizeof(rfm.aid)) : -1;
    fine = arg == NULL && index_field(f, "index", URDOS_RFM_MAX - 1u, &index) && aid_len >= 5 && index_field(f, "sd", URDOS_SD_MAX - 1u, &sd)
           && octet_field(f, "msl", &rfm.msl) && domain_field(f, "uicc", &rfm.uicc_access) && domain_field(f, "admin", &rfm.uicc_admin);
    /* tars: none, or TARs of 3 bytes separated by commas. */
    if (fine && tars != NULL && strcmp(tars, "none") != 0) {
        const char *at = tars;

        while (fine) {
            uint8_t tar[4];
            char one[7];
            size_t n = strcspn(at, ",");

            fine = n == 6u && rfm.tar_count < URDOS_RFM_TARS;
            if (fine) {
                memcpy(one, at, 6u);
                one[6] = '\0';
                fine = parse_hex(one, tar, sizeof(tar)) == 3;
            }
            if (fine) {
                memcpy(rfm.tars[rfm.tar_count], tar, 3u);
                rfm.tar_count++;
            }
            if (!fine || at[n] == '\0') {
                break;
            }
            at += n + 1u;
        }
    }
    fine = fine && tars != NULL;
    if (fine && adf != NULL) {
        adf_len = parse_hex(adf, rfm.adf_aid, sizeof(rfm.adf_aid));
        fine = adf_len >= 5 && domain_field(f, "adfaccess", &rfm.adf_access) && domain_field(f, "adfadmin", &rfm.adf_admin);
    }
    if (!fine) {
        fail(c, "rfm index= aid= sd= tars=<none or TARs, comma-separated> msl= uicc= admin= [adf= adfaccess= adfadmin=] is missing or malformed");
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    rfm.aid_len = (uint8_t)aid_len;
    rfm.sd = (uint8_t)sd;
    rfm.adf_aid_len = (uint8_t)adf_len;
    if (!urdos_sd_read(c->fs, rfm.sd, &domain)) {
        fail(c, "rfm %lu: security domain %lu is not made yet", index, sd);
        return;
    }
    if (adf_len != 0 && !adf_named(c->fs, rfm.adf_aid, (size_t)adf_len)) {
        fail(c, "rfm %lu: no ADF is named %s", index, adf);
        return;
    }
    error = urdos_rfm_create(c->fs, (uint8_t)index, &rfm);
    if (error != URDOS_FS_OK) {
        fail(c, "rfm %lu: %s", index, (error == URDOS_FS_ERR_DUPLICATE_FID) ? "made twice" : fs_error_text(error));
        return;
    }
    c->rfms++;
}

/* ara kind= aid= sd= [lc= privileges= pages=]: an access rule application (urdos/ara.h). */
static void op_ara(ctx_t *c, const char *arg, fields_t *f)
{
    uint8_t scratch[URDOS_ARA_SCRATCH];
    urdos_ara_env env = { c->fs, NULL, NULL, NULL, scratch, NULL };
    urdos_ara_spec spec;
    const char *kind = field(f, "kind");
    const char *aid = field(f, "aid");
    const char *privileges = field(f, "privileges");
    unsigned long sd = 0u;
    unsigned long pages = 0u;
    long aid_len;
    uint8_t index = 0u;
    bool fine;
    urdos_sw sw;

    memset(&spec, 0, sizeof(spec));
    spec.life_cycle = URDOS_ARA_SELECTABLE;
    aid_len = (aid != NULL) ? parse_hex(aid, spec.aid, sizeof(spec.aid)) : -1;
    fine = arg == NULL && kind != NULL && (strcmp(kind, "m") == 0 || strcmp(kind, "c") == 0) && aid_len >= (long)URDOS_ARA_AID_MIN &&
           index_field(f, "sd", URDOS_SD_MAX - 1u, &sd) && (field(f, "lc") == NULL || octet_field(f, "lc", &spec.life_cycle)) &&
           (privileges == NULL || parse_hex(privileges, spec.privileges, sizeof(spec.privileges)) == 3) &&
           (field(f, "pages") == NULL || index_field(f, "pages", URDOS_ARA_PAGES_MAX, &pages));
    if (!fine) {
        fail(c, "ara kind=m|c aid=<5 to 16 bytes> sd=<n> [lc=<1 byte>] [privileges=<3 bytes>] [pages=<1 to %u>] is missing or malformed",
             URDOS_ARA_PAGES_MAX);
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    spec.kind = (strcmp(kind, "m") == 0) ? URDOS_ARA_KIND_M : URDOS_ARA_KIND_C;
    spec.aid_len = (uint8_t)aid_len;
    spec.sd = (uint8_t)sd;
    spec.pages = (uint8_t)pages;
    sw = urdos_ara_create(&env, &spec, &index);
    if (sw != URDOS_SW_OK) {
        fail(c, "ara %s: refused, '%04X' (the ARA-M's AID is A00000015141434C00, one ARA-M, an AID once, the domain made first)", aid,
             (unsigned)sw);
        return;
    }
    c->aras++;
}

/* ararule aid= rule=: a rule of an access rule application, as STORE DATA (Command-Store-REF-AR-DO) stores it. */
static void op_ararule(ctx_t *c, const char *arg, fields_t *f)
{
    uint8_t scratch[URDOS_ARA_SCRATCH];
    uint8_t aid[URDOS_ARA_AID_MAX];
    uint8_t rule[URDOS_ARA_RULE_MAX];
    urdos_ara_env env = { c->fs, NULL, NULL, NULL, scratch, NULL };
    const char *aid_text = field(f, "aid");
    const char *rule_text = field(f, "rule");
    long aid_len = (aid_text != NULL) ? parse_hex(aid_text, aid, sizeof(aid)) : -1;
    long rule_len = (rule_text != NULL) ? parse_hex(rule_text, rule, sizeof(rule)) : -1;
    uint8_t index = 0u;
    urdos_sw sw;

    if (arg != NULL || aid_len < (long)URDOS_ARA_AID_MIN || rule_len <= 0) {
        fail(c, "ararule aid=<the ARA's AID> rule=<a REF-AR-DO of at most %u bytes> is missing or malformed", URDOS_ARA_RULE_MAX);
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    if (!urdos_ara_find(c->fs, aid, (size_t)aid_len, &index)) {
        fail(c, "ararule: no ara line made %s yet", aid_text);
        return;
    }
    /* An image takes a rule whole: '63 82' (unknown BER-TLVs discarded) is a script that says what the card does not keep. */
    sw = urdos_ara_store_rule(&env, index, rule, (size_t)rule_len);
    if (sw != URDOS_SW_OK) {
        fail(c, "ararule: refused, '%04X' (GPD_SPE_013 v1.1.0.10 Table 5-15)", (unsigned)sw);
        return;
    }
    c->ara_rules++;
}

/*
 * seed value=<32 bytes in hex>: what the card's random numbers start from (urdos/random.h). It is
 * the card's, not a profile's; in a script because an image is a card with its profile. The
 * builder cannot tell how random the bytes are. It refuses 32 times the same byte, which is a
 * placeholder someone forgot.
 */
/*
 * application <name>: the SCWS local server, the USAT Interpreter and the eCAT client are build
 * options, off in the release; a script that asks for one this build does not carry is refused, so that
 * no image is made for a card that would not run it. The name is the option's (meson_options.txt).
 */
static void op_application(ctx_t *c, const char *arg, fields_t *f)
{
    static const struct {
        const char *name;
        const char *what;
        bool built;
    } options[] = {
        { "scws_local", "the SCWS local server", URDOS_HAS_SCWS_LOCAL != 0 },
        { "usat_interpreter", "the USAT Interpreter", URDOS_HAS_USAT_INTERPRETER != 0 },
        { "ecat", "the eCAT client", URDOS_HAS_ECAT != 0 },
    };
    size_t i;

    if (arg == NULL) {
        fail(c, "application <scws_local|usat_interpreter|ecat>: the application is missing");
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    for (i = 0u; i < sizeof(options) / sizeof(options[0]); i++) {
        if (strcmp(arg, options[i].name) == 0) {
            if (!options[i].built) {
                fail(c, "application %s: this build does not carry %s (meson option %s off)", arg,
                     options[i].what, arg);
            }
            return;
        }
    }
    fail(c, "application %s: no optional application of that name (scws_local, usat_interpreter, ecat)", arg);
}

static void op_seed(ctx_t *c, const char *arg, fields_t *f)
{
    urdos_object_info info = { URDOS_OBJECT_SEED, 0u, 0u, 0u, URDOS_RANDOM_SEED_LEN };
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    urdos_fs_error error;
    const char *text = field(f, "value");
    bool varied = false;
    size_t i;

    if (arg != NULL || text == NULL || parse_hex(text, seed, sizeof(seed)) != (long)sizeof(seed)) {
        fail(c, "seed value=<32 bytes in hex> is missing or malformed");
        return;
    }
    for (i = 1u; i < sizeof(seed); i++) {
        varied = varied || seed[i] != seed[0];
    }
    if (!varied) {
        fail(c, "seed: 32 times the same byte is no seed");
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    if (c->platform != NULL) {
        uint8_t held[URDOS_RANDOM_SEED_LEN];
        bool twice = urdos_platform_seed_get(c->platform, held);

        urdos_wipe(held, sizeof(held));
        if (twice) {
            fail(c, "seed: a card has one seed");
        } else if (urdos_platform_seed_put(c->platform, seed) != URDOS_PLATFORM_OK) {
            fail(c, "seed: the platform did not take it");
        }
        urdos_wipe(seed, sizeof(seed));
        return;
    }
    info.owner = urdos_fs_mf(c->fs);
    error = urdos_fs_object_create(c->fs, &info, seed);
    urdos_wipe(seed, sizeof(seed));
    if (error != URDOS_FS_OK) {
        fail(c, "seed: %s", (error == URDOS_FS_ERR_DUPLICATE_FID) ? "a card has one seed" : fs_error_text(error));
    }
}

static bool seed_on_platform(const ctx_t *c)
{
    uint8_t held[URDOS_RANDOM_SEED_LEN];
    bool there = urdos_platform_seed_get(c->platform, held);

    urdos_wipe(held, sizeof(held));
    return there;
}

static const char *registry_error_text(urdos_load_file_status error)
{
    switch (error) {
    case URDOS_LOAD_FILE_OK:
        return "ok";
    case URDOS_LOAD_FILE_ERR_STATE:
        return "the package area is not open in a transaction";
    case URDOS_LOAD_FILE_ERR_PARAMETER:
        return "the associated domain's AID is not of 5 to 16 octets";
    case URDOS_LOAD_FILE_ERR_FORMAT:
        return "the registry of loaded packages does not read";
    case URDOS_LOAD_FILE_ERR_FULL:
        return "no room: the owner has its most load files, or its package area or the platform has no room for this one";
    case URDOS_LOAD_FILE_ERR_LINK:
        return "not linked";
    case URDOS_LOAD_FILE_ERR_LIMIT:
        return "more Executable Modules than the registry keeps";
    case URDOS_LOAD_FILE_ERR_STORAGE:
        return "the storage refused a write";
    default:
        return "unknown error";
    }
}

/* The AID of the domain the load file is associated with: `sd` if given, a domain of the owner's; else the owner's first. */
static bool associated_domain(ctx_t *c, const char *sd_text, bool isda, uint8_t *aid, uint8_t *aid_len)
{
    const urdos_fs *fs = isda ? &c->platform->fs : c->fs;
    uint8_t want[URDOS_SD_AID_MAX];
    long want_len = 0;
    urdos_sd sd;
    unsigned index;

    if (sd_text != NULL) {
        want_len = parse_hex(sd_text, want, sizeof(want));
        if (want_len < (long)URDOS_APPLET_AID_MIN) {
            fail(c, "loadfile: sd is an AID of 5 to 16 bytes");
            return false;
        }
    }
    /* The ISD-A is index 0 of the platform's file system and alone there; a profile's MNO-SD is its index 0 (urdos/sd.h). */
    for (index = 0u; index < (isda ? 1u : URDOS_SD_MAX); index++) {
        if (urdos_sd_read(fs, (uint8_t)index, &sd) &&
            (sd_text == NULL || (sd.aid_len == (uint8_t)want_len && memcmp(sd.aid, want, sd.aid_len) == 0))) {
            memcpy(aid, sd.aid, sd.aid_len);
            *aid_len = sd.aid_len;
            return true;
        }
        if (sd_text == NULL) {
            break;
        }
    }
    if (isda) {
        fail(c, "loadfile owner=isda: the card has no ISD-A%s", sd_text != NULL ? " with that AID" : "");
    } else if (sd_text == NULL) {
        fail(c, "loadfile: a profile's load file is associated with its MNO-SD, and no domain of index 0 is made before this line");
    } else {
        fail(c, "loadfile: sd names no domain of the profile made before this line");
    }
    return false;
}

static void op_loadfile(ctx_t *c, const char *arg, fields_t *f)
{
    static uint8_t load[URDOS_LOAD_FILE_OCTETS_MAX];
    static urdos_area area;
    static uint16_t table[URDOS_LOAD_FILE_AREA_ROOM];
    const char *path = field(f, "file");
    const char *owner_text = field(f, "owner");
    const char *sd_text = field(f, "sd");
    uint8_t sd_aid[URDOS_SD_AID_MAX];
    uint8_t sd_aid_len = 0u;
    urdos_load_file_record entry;
    char why[160];
    urdos_load_file_status rc;
    uint16_t owner;
    uint16_t room = 0u;
    uint32_t extent = 0u;
    bool isda;
    size_t len;
    FILE *in;

    if (arg != NULL || path == NULL || owner_text == NULL || (strcmp(owner_text, "profile") != 0 && strcmp(owner_text, "isda") != 0)) {
        fail(c, "loadfile file=<load file> owner=profile|isda [sd=<AID>] is missing or malformed");
        return;
    }
    if (!all_used(c, f)) {
        return;
    }
    if (c->platform == NULL) {
        fail(c, "loadfile: a package is written to the platform: make the image with --flash");
        return;
    }
    isda = strcmp(owner_text, "isda") == 0;
    /* The ISD-A's lines wait for the identity (host_provision_isda); the profile's are not linked a second time there. */
    if (isda != c->isda_pass) {
        c->isda_lines += isda ? 1u : 0u;
        return;
    }
    owner = isda ? (uint16_t)URDOS_AREA_ISDA : 0u;
    if (!associated_domain(c, sd_text, isda, sd_aid, &sd_aid_len)) {
        return;
    }
    in = fopen(path, "rb");
    if (in == NULL) {
        fail(c, "loadfile: cannot open %s", path);
        return;
    }
    len = fread(load, 1u, sizeof(load), in);
    fclose(in);
    if (len == 0u || len >= sizeof(load)) {
        fail(c, "loadfile: %s is empty or above %u octets", path, URDOS_LOAD_FILE_OCTETS_MAX - 1u);
        return;
    }
    /* The profile's package area is made with its first load file; the ISD-A's comes with its key set or not at all. */
    if (!urdos_platform_area_info(c->platform, owner, URDOS_AREA_PACKAGE, &room, &extent)) {
        if (isda) {
            fail(c, "loadfile owner=isda: the ISD-A has no package area (the identity makes it with the ISD-A's key set)");
            return;
        }
        if (urdos_platform_area_create(c->platform, owner, URDOS_AREA_PACKAGE, URDOS_LOAD_FILE_AREA_ROOM) != URDOS_PLATFORM_OK) {
            fail(c, "loadfile: the profile's package area cannot be made");
            return;
        }
    }
    if (urdos_platform_area_open(c->platform, owner, URDOS_AREA_PACKAGE, &area, table, URDOS_LOAD_FILE_AREA_ROOM) != URDOS_PLATFORM_OK) {
        fail(c, "loadfile: the package area does not open");
        return;
    }
    /* The runtime's link, every row of the resident API taken as built (urdos/applet_rt.h urdos_applet_rt_image_add). */
    rc = urdos_applet_rt_image_add(&area, load, (uint32_t)len, sd_aid, sd_aid_len, &entry, why, sizeof(why));
    urdos_platform_area_close(&area);
    if (rc == URDOS_LOAD_FILE_ERR_LINK) {
        fail(c, "loadfile: %s: %s", path, why);
        return;
    }
    if (rc != URDOS_LOAD_FILE_OK) {
        fail(c, "loadfile: %s: %s", path, registry_error_text(rc));
        return;
    }
    fprintf(c->report, "loadfile %u: %s linked, %lu octets at %lu of the %s package area\n", entry.id, path, (unsigned long)entry.size,
            (unsigned long)entry.at, isda ? "ISD-A's" : "profile's");
}

/* What a card would trip over later is found here: every reference inside the image has to resolve. */
static void verify(ctx_t *c)
{
    urdos_file_info info;
    urdos_file_info arr_info;
    urdos_pin_info pin;
    uint8_t refs[URDOS_PIN_REFS_MAX];
    urdos_node node;
    urdos_pin index;

    c->line = 0u;
    for (node = 0u; node < c->fs->node_count; node++) {
        urdos_node arr;
        size_t count;
        size_t i;

        if (!urdos_fs_info(c->fs, node, &info)) {
            if (!urdos_fs_slot_free(c->fs, node)) {
                fail(c, "node %u cannot be read back", (unsigned)node);
            }
            continue;
        }
        arr = urdos_access_arr(c->fs, node);
        if (arr == URDOS_NODE_NONE || !urdos_fs_info(c->fs, arr, &arr_info) || info.arr_record > arr_info.record_count) {
            fail(c, "file %04X (node %u): its access rule %04X record %u does not exist where clause 9.2.7 looks for it",
                 info.fid, (unsigned)node, info.arr_fid, info.arr_record);
        }
        if (!urdos_fs_is_directory(info.kind)) {
            continue;
        }
        count = urdos_fs_pin_refs(c->fs, node, refs);
        for (i = 0u; i < count; i++) {
            if (urdos_fs_pin_find(c->fs, URDOS_SECRET_PIN, refs[i], node) == URDOS_PIN_NONE) {
                fail(c, "directory %04X (node %u) lists key reference %02X, and no PIN with it exists there or above",
                     info.fid, (unsigned)node, refs[i]);
            }
        }
    }
    /* Without a seed the card makes no random numbers: GET CHALLENGE would answer '6F 00' for as long as the card lives. */
    if ((c->platform != NULL) ? !seed_on_platform(c) : (urdos_fs_object_find(c->fs, URDOS_OBJECT_SEED, urdos_fs_mf(c->fs)) == URDOS_OBJECT_NONE)) {
        fail(c, "the script has no 'seed value=<32 bytes in hex>' line: the card needs a seed for its random numbers");
    }
    /* TS 102 221 v18.4 clause 8.1: "EFDIR, EFPL, EFICCID and EFUMPC are all mandatory and reside directly under the Master File." */
    {
        static const struct {
            uint16_t fid;
            const char *name;
        } mandatory[] = { { 0x2F00u, "EF.DIR" }, { 0x2F05u, "EF.PL" }, { 0x2FE2u, "EF.ICCID" }, { 0x2F08u, "EF.UMPC" } };
        size_t i;

        for (i = 0u; i < sizeof(mandatory) / sizeof(mandatory[0]); i++) {
            node = urdos_fs_child(c->fs, urdos_fs_mf(c->fs), mandatory[i].fid);
            if (node == URDOS_NODE_NONE || !urdos_fs_info(c->fs, node, &info) || !urdos_fs_is_ef(info.kind)) {
                fail(c, "%s (%04X) is not under the MF, and clause 8.1 makes it mandatory", mandatory[i].name, mandatory[i].fid);
            }
        }
        /*
         * Clause 13.6: EF.UMPC says what the card draws and whether it supports the suspension
         * procedure, which a terminal acts on. As the card's own installation does, the card's
         * values go in and only T_OP stays the profile's (urdos_umpc_settle).
         */
        node = urdos_fs_child(c->fs, urdos_fs_mf(c->fs), 0x2F08u);
        if (node != URDOS_NODE_NONE && urdos_fs_info(c->fs, node, &info)) {
            if (info.kind != URDOS_FILE_EF_TRANSPARENT || info.size < 3u) {
                fail(c, "EF.UMPC (2F08) is not a transparent file with the three bytes of clause 13.6");
            } else if (!urdos_umpc_settle(c->fs, &urdos_build_features)) {
                fail(c, "EF.UMPC (2F08) cannot be written");
            }
        }
        /* EF.UST and EF.IST lose the services this build lacks, as in the card's own installation (urdos_services_settle). */
        if (!urdos_services_settle(c->fs, &urdos_build_features)) {
            fail(c, "a service table (EF.UST or EF.IST) cannot be written");
        }
        /*
         * The BER-TLV EFs hold objects one after the other, each tag once, and nothing past them: the
         * check of the card's own installation decides, and the message names the first file it fails.
         */
        if (urdos_bertlv_files_check(c->fs) != URDOS_BERTLV_OK) {
            urdos_node bad = 0u;

            while (bad < c->fs->node_count && !(urdos_fs_info(c->fs, bad, &info) && info.kind == URDOS_FILE_EF_BER_TLV &&
                                                (info.flags & URDOS_FILE_LINK) == 0u && urdos_bertlv_body_check(c->fs, bad) != URDOS_BERTLV_OK)) {
                bad++;
            }
            if (bad < c->fs->node_count) {
                fail(c, "BER-TLV EF %04X holds what are no data objects of TS 102 221 v18.4 clause 11.3.0, or a tag twice", (unsigned)info.fid);
            } else {
                fail(c, "a BER-TLV EF holds what are no data objects of TS 102 221 v18.4 clause 11.3.0, or a tag twice");
            }
        }
    }
    for (index = 0u; index < c->fs->pin_count; index++) {
        if (!urdos_fs_pin_info(c->fs, index, &pin)) {
            fail(c, "PIN entry %u cannot be read back", (unsigned)index);
            continue;
        }
        if (pin.kind == URDOS_SECRET_PIN && pin.unblock_ref != 0u &&
            urdos_fs_pin_find(c->fs, URDOS_SECRET_PUK, pin.unblock_ref, pin.context) == URDOS_PIN_NONE) {
            fail(c, "PIN %02X names the unblocking code %02X, which does not exist there or above", pin.key_ref, pin.unblock_ref);
        }
    }
}

/*
 * One line of the script into its operation, its argument and its fields; false for a line to pass over (empty, a
 * comment) or one that does not read (then c->failed).
 */
static bool split_line(ctx_t *c, FILE *script, char *line, char **op, char **arg, fields_t *f)
{
    char *save = NULL;
    char *token;
    size_t len = strlen(line);

    c->line++;
    *arg = NULL;
    if (len > 0u && line[len - 1u] != '\n' && !feof(script)) {
        fail(c, "line too long");
        return false;
    }
    *op = strtok_r(line, " \t\r\n", &save);
    if (*op == NULL || (*op)[0] == '#') {
        return false;
    }
    memset(f, 0, sizeof(*f));
    while ((token = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
        char *eq = strchr(token, '=');

        if (eq == NULL) {
            if (*arg != NULL || f->count != 0u) {
                fail(c, "'%s' is no field", token);
                return false;
            }
            *arg = token;
            continue;
        }
        if (f->count >= MAX_FIELDS) {
            fail(c, "too many fields");
            return false;
        }
        *eq = '\0';
        f->key[f->count] = token;
        f->value[f->count] = eq + 1;
        f->count++;
    }
    return true;
}

/*
 * The object entries the key records of one 'store ... dgis=' line may take. Each 'B9' CRT of a '00B9' DGI is at most
 * one key record (core/src/sd_perso.c plan_keep: one record of an asymmetric key, a key set or a record for each AES
 * key), and none holds more values than the line's key DGIs carry; so the count is the CRTs times the entries a
 * record of all those values takes (urdos_sd_record_places), never fewer than are written. Before, the format
 * reserved nothing for them, and a record took an entry another line had counted (the 'seed' line then had none).
 */
static unsigned dgi_key_records(const char *line)
{
    /* What op_store takes of one line (a longer one is refused there). */
    uint8_t data[261];
    const char *text = strstr(line, " dgis=");
    size_t n = 0u;
    size_t at = 0u;
    unsigned crts = 0u;
    size_t values = 0u;

    if (text == NULL) {
        return 0u;
    }
    for (text += 6; n < sizeof(data); text += 2) {
        int hi = hex_digit((unsigned char)text[0]);
        int lo = (hi >= 0) ? hex_digit((unsigned char)text[1]) : -1;

        if (hi < 0 || lo < 0) {
            break;
        }
        data[n++] = (uint8_t)((hi << 4) | lo);
    }
    while (at + 3u <= n) {
        uint16_t id = (uint16_t)((data[at] << 8) | data[at + 1u]);
        size_t len = data[at + 2u];
        size_t head = 3u;

        if (len == 0xFFu) {
            if (at + 5u > n) {
                break;
            }
            len = ((size_t)data[at + 3u] << 8) | data[at + 4u];
            head = 5u;
        }
        if (len > n - at - head) {
            len = n - at - head;
        }
        if (id == 0x00B9u) {
            size_t in = at + head;

            while (in + 2u <= at + head + len) {
                size_t tlv_len = data[in + 1u];
                size_t tlv_head = 2u;

                if (tlv_len == 0x81u && in + 3u <= at + head + len) {
                    tlv_len = data[in + 2u];
                    tlv_head = 3u;
                }
                crts += (data[in] == 0xB9u) ? 1u : 0u;
                in += tlv_head + tlv_len;
            }
        } else if (id != 0x00CFu && id != 0x9F70u && id != 0x0070u && id != 0x7F0Du) {
            values += len;
        }
        at += head + len;
    }
    if (values > URDOS_SD_VALUES_MAX) {
        values = URDOS_SD_VALUES_MAX;
    }
    return crts * urdos_sd_record_places((uint16_t)values);
}

/*
 * The object entries the key record of one 'key' line takes: those of the octets its data= carries
 * (the components' values, commas aside), at most URDOS_SD_VALUES_MAX, never fewer than are written.
 */
static unsigned key_record_places(const char *line)
{
    const char *text = strstr(line, " data=");
    size_t digits = 0u;

    if (text != NULL) {
        for (text += 6; *text != '\0' && *text != ' ' && *text != '\t' && *text != '\n' && *text != '\r'; text++) {
            digits += (hex_digit((unsigned char)*text) >= 0) ? 1u : 0u;
        }
    }
    if (digits / 2u > URDOS_SD_VALUES_MAX) {
        digits = 2u * URDOS_SD_VALUES_MAX;
    }
    return urdos_sd_record_places((uint16_t)(digits / 2u));
}

/* The folder a line names with in=, as written (at most GBA_PATH_MAX - 1 characters); false without one. */
#define GBA_APPLICATIONS_MAX 16u
#define GBA_PATH_MAX 64u
static bool gba_path(const char *line, char out[GBA_PATH_MAX])
{
    const char *at = strstr(line, " in=");
    size_t n = 0u;

    if (at == NULL) {
        return false;
    }
    at += 4;
    while (at[n] != '\0' && at[n] != ' ' && at[n] != '\t' && at[n] != '\n' && at[n] != '\r') {
        if (n + 1u >= GBA_PATH_MAX) {
            return false;
        }
        out[n] = at[n];
        n++;
    }
    out[n] = '\0';
    return n > 0u;
}

int host_provision(const char *script_path, urdos_fs *fs, const urdos_storage *storage, FILE *report, urdos_platform *platform)
{
    static char line[2u * MAX_BODY + 512u];
    ctx_t c;
    FILE *script;
    urdos_tx tx;
    urdos_tx *txp;
    unsigned files = 0u;
    unsigned secrets = 0u;
    unsigned objects = 0u;
    bool key_sets[URDOS_SD_MAX][16];
    bool stores[URDOS_SD_MAX];
    bool header_seen = false;
    bool end_seen = false;
    urdos_fs_error error;
    /* The applications of the 'aka' lines and the folders that hold an EF GBABP (A's GBA_U room). */
    static char gba_aka[GBA_APPLICATIONS_MAX][GBA_PATH_MAX];
    static char gba_bp[GBA_APPLICATIONS_MAX][GBA_PATH_MAX];
    unsigned gba_count = 0u;
    unsigned gbabp_count = 0u;

    memset(&c, 0, sizeof(c));
    memset(key_sets, 0, sizeof(key_sets));
    memset(stores, 0, sizeof(stores));
    c.fs = fs;
    c.platform = platform;
    c.report = report;
    c.path = script_path;
    script = fopen(script_path, "r");
    if (script == NULL) {
        fprintf(report, "%s: cannot open\n", script_path);
        return -1;
    }
    /* First pass: how many files and secrets, so that the tables are exactly as large as needed. */
    while (fgets(line, (int)sizeof(line), script) != NULL) {
        /* A key or store line of the ISD-A, or a key line of the ISD-R, takes no room of the profile's (host_provision_isda). */
        if ((strncmp(line, "key ", 4u) == 0 || strncmp(line, "store ", 6u) == 0) &&
            (strstr(line, " owner=isda") != NULL || strstr(line, " owner=isdr") != NULL)) {
            continue;
        }
        if (strncmp(line, "mf", 2u) == 0 || strncmp(line, "df ", 3u) == 0 || strncmp(line, "adf ", 4u) == 0 ||
            strncmp(line, "ef ", 3u) == 0 || strncmp(line, "link ", 5u) == 0 || strncmp(line, "dflink ", 7u) == 0) {
            files++;
            /* EF GBABP of a USIM ('6FD6') or an ISIM ('6FD5'), TS 31.102 v19.5 clause 4.2.79 and TS 31.103 v19 clause 4.2.9. */
            if ((strncmp(line, "ef   6FD6 ", 10u) == 0 || strncmp(line, "ef   6FD5 ", 10u) == 0 || strncmp(line, "ef 6FD6 ", 8u) == 0 ||
                 strncmp(line, "ef 6FD5 ", 8u) == 0) &&
                gbabp_count < GBA_APPLICATIONS_MAX && gba_path(line, gba_bp[gbabp_count])) {
                gbabp_count++;
            }
        } else if (strncmp(line, "pin ", 4u) == 0 || strncmp(line, "puk ", 4u) == 0) {
            secrets++;
        } else if (strncmp(line, "aka ", 4u) == 0) {
            /* The parameters, and for Milenage the sequence numbers beside them. */
            /* Milenage and Tuak keep an array beside the parameters; a mapped application may. */
            objects += (strstr(line, " algorithm=1 ") != NULL || strstr(line, " algorithm=2 ") != NULL || strstr(line, " map=") != NULL) ? 2u : 1u;
            /*
             * And the room for the application's GBA_U keys, made at its first bootstrapping (urdos/gba.h).
             * Only for an application with EF GBABP, the one the card makes the object beside (core/src/gba.c
             * urdos_gba_ready: no EF GBABP, URDOS_GBA_NO_FILES, no object); counted after the pass.
             */
            if (URDOS_HAS_AKA_GBA && gba_count < GBA_APPLICATIONS_MAX && gba_path(line, gba_aka[gba_count])) {
                gba_count++;
            }
        } else if (strncmp(line, "seed ", 5u) == 0) {
            /* On a platform the seed is the platform's object, not the profile's. */
            objects += (platform == NULL) ? 1u : 0u;
        } else if (strncmp(line, "sd ", 3u) == 0) {
            /*
             * The domain's record, and the object of its OTA counters per TAR
             * (urdos/ ota_counter.h), which urdos_sd_create makes with it.
             */
            objects += 2u;
        } else if (strncmp(line, "authmax ", 8u) == 0 || strncmp(line, "rfm ", 4u) == 0 || strncmp(line, "ssimeap ", 8u) == 0) {
            objects++;
        } else if (strncmp(line, "ara ", 4u) == 0) {
            /* The record and its pages of rules (urdos/ara.h). */
            unsigned pages = URDOS_ARA_PAGES_DEFAULT;
            const char *at_pages = strstr(line, " pages=");

            if (at_pages != NULL && (sscanf(at_pages, " pages=%u", &pages) != 1 || pages == 0u)) {
                pages = URDOS_ARA_PAGES_DEFAULT;
            }
            objects += 1u + pages;
        } else if (strncmp(line, "store ", 6u) == 0) {
            /* One Data Store per security domain, whatever number of writes it takes. */
            unsigned sd = 0u;
            const char *at_sd = strstr(line, " sd=");

            if (at_sd != NULL && sscanf(at_sd, " sd=%u", &sd) == 1 && sd < URDOS_SD_MAX) {
                if (!stores[sd]) {
                    stores[sd] = true;
                    /* The store is in parts, the MNO-SD's two (urdos/sd.h, A109). */
                    objects += URDOS_SD_STORE_PARTS(urdos_sd_store_room((uint8_t)sd));
                }
            } else {
                objects++;
            }
            objects += dgi_key_records(line);
        } else if (strncmp(line, "key ", 4u) == 0) {
            /* One key set per security domain and key version, whatever number of keys it has. */
            unsigned sd = 0u;
            unsigned version = 0u;
            const char *at_sd = strstr(line, " sd=");
            const char *at_version = strstr(line, " version=");

            if (at_sd != NULL && at_version != NULL && sscanf(at_sd, " sd=%u", &sd) == 1 && sscanf(at_version, " version=%2x", &version) == 1 &&
                sd < URDOS_SD_MAX && version <= 0x0Fu) {
                if (!key_sets[sd][version]) {
                    key_sets[sd][version] = true;
                    objects++;
                }
            } else if (at_version != NULL && sscanf(at_version, " version=%2x", &version) == 1 && version <= 0xFFu &&
                       urdos_sd_record_version((uint8_t)version)) {
                /* A key record takes the entries of its values (urdos_sd_record_places). */
                objects += key_record_places(line);
            } else {
                objects++;
            }
        }
    }
    for (unsigned a = 0u; a < gba_count; a++) {
        for (unsigned b = 0u; b < gbabp_count; b++) {
            if (strcmp(gba_aka[a], gba_bp[b]) == 0) {
                objects++;
                break;
            }
        }
    }
    rewind(script);
    if (files == 0u || files >= URDOS_NODE_NONE || secrets >= URDOS_PIN_NONE || objects > URDOS_OBJECT_SLOTS) {
        fprintf(report, "%s: no files, or too many\n", script_path);
        fclose(script);
        return -1;
    }
    /* On a slice the owner's transaction is the one, and it is open before the first write, the format's included. */
    if (storage->tx != NULL && !urdos_tx_begin(storage->tx)) {
        fprintf(report, "%s: the storage does not open a transaction\n", script_path);
        fclose(script);
        return -1;
    }
    error = urdos_fs_format(fs, storage, (uint16_t)files, (uint16_t)secrets, (uint16_t)objects);
    if (error != URDOS_FS_OK) {
        fprintf(report, "%s: cannot format the storage: %s\n", script_path, fs_error_text(error));
        fclose(script);
        return -1;
    }
    /* A profile is one transaction: on a storage that has them, all of it is there afterwards or none. */
    txp = urdos_tx_of(&tx, fs);
    if (!txp->open && !urdos_tx_begin(txp)) {
        fprintf(report, "%s: the storage does not open a transaction\n", script_path);
        fclose(script);
        return -1;
    }

    while (!c.failed && !end_seen && fgets(line, (int)sizeof(line), script) != NULL) {
        fields_t f;
        char *op;
        char *arg = NULL;

        if (!split_line(&c, script, line, &op, &arg, &f)) {
            if (c.failed) {
                break;
            }
            continue;
        }
        if (!header_seen) {
            if (strcmp(op, "urdos-provision") != 0 || arg == NULL || strcmp(arg, "1") != 0 || f.count != 0u) {
                fail(&c, "the first line has to be 'urdos-provision 1'");
                break;
            }
            header_seen = true;
            continue;
        }
        /* D9 (a): the SEMS Application's lines wait for it too (sems_line). */
        if (strcmp(op, "sems") == 0 || strcmp(op, "semscert") == 0) {
            if (field(&f, "owner") == NULL || strcmp(field(&f, "owner"), "isda") != 0) {
                fail(&c, "%s: owner=isda, the domain the SEMS Application is associated with", op);
            } else if (c.platform == NULL) {
                fail(&c, "%s owner=isda: the SEMS Application is the platform's, made only with --flash and an identity", op);
            }
            c.isda_lines++;
            continue;
        }
        /* The ISD-A's key and store lines wait for the identity's ISD-A (host_provision_isda). */
        if ((strcmp(op, "key") == 0 || strcmp(op, "store") == 0) && field(&f, "owner") != NULL) {
            if (strcmp(op, "key") == 0 && strcmp(field(&f, "owner"), "isdr") == 0) {
                if (c.platform == NULL) {
                    fail(&c, "key owner=isdr: the ISD-R is the platform's, made only with --flash and an identity");
                }
            } else if (strcmp(field(&f, "owner"), "isda") != 0) {
                fail(&c, "%s owner=%s: the only owner of a key or store line is isda (or isdr for a key)", op, field(&f, "owner"));
            } else if (c.platform == NULL) {
                fail(&c, "%s owner=isda: the ISD-A is the platform's, made only with --flash and an identity", op);
            }
            c.isda_lines++;
            continue;
        }
        if (strcmp(op, "mf") == 0 || strcmp(op, "df") == 0 || strcmp(op, "adf") == 0) {
            op_directory(&c, op, arg, &f);
        } else if (strcmp(op, "ef") == 0 || strcmp(op, "link") == 0) {
            op_ef(&c, op, arg, &f);
        } else if (strcmp(op, "dflink") == 0) {
            op_dflink(&c, arg, &f);
        } else if (strcmp(op, "pinshare") == 0) {
            op_pinshare(&c, arg, &f);
        } else if (strcmp(op, "pin") == 0 || strcmp(op, "puk") == 0) {
            op_secret(&c, op, arg, &f);
        } else if (strcmp(op, "aka") == 0) {
            op_aka(&c, arg, &f);
        } else if (strcmp(op, "authmax") == 0) {
            op_authmax(&c, arg, &f);
        } else if (strcmp(op, "ssimeap") == 0) {
            op_ssimeap(&c, arg, &f);
        } else if (strcmp(op, "sd") == 0) {
            op_sd(&c, arg, &f);
        } else if (strcmp(op, "key") == 0) {
            op_key(&c, arg, &f);
        } else if (strcmp(op, "rfm") == 0) {
            op_rfm(&c, arg, &f);
        } else if (strcmp(op, "store") == 0) {
            op_store(&c, arg, &f);
        } else if (strcmp(op, "seed") == 0) {
            op_seed(&c, arg, &f);
        } else if (strcmp(op, "application") == 0) {
            op_application(&c, arg, &f);
        } else if (strcmp(op, "ara") == 0) {
            op_ara(&c, arg, &f);
        } else if (strcmp(op, "ararule") == 0) {
            op_ararule(&c, arg, &f);
        } else if (strcmp(op, "loadfile") == 0) {
            op_loadfile(&c, arg, &f);
        } else if (strcmp(op, "end") == 0 && arg == NULL && f.count == 0u) {
            end_seen = true;
        } else {
            fail(&c, "'%s' is no operation", op);
        }
    }
    fclose(script);
    if (!c.failed && !end_seen) {
        fail(&c, "the script has no 'end' line: it may be cut short");
    }
    if (!c.failed) {
        verify(&c);
    }
    if (c.failed) {
        urdos_tx_abort(txp);
        return -1;
    }
    if (!urdos_tx_commit(txp)) {
        fprintf(report, "%s: the storage did not take the profile\n", script_path);
        return -1;
    }
    /* The BER-TLV EFs are named only when there are any, so that a summary of an image without them is as it was. */
    fprintf(report, "%u directories (1 MF, %u DF, %u ADF), %u EFs (%u transparent, %u linear fixed, %u cyclic", c.created[URDOS_FILE_MF] + c.created[URDOS_FILE_DF] + c.created[URDOS_FILE_ADF],
            c.created[URDOS_FILE_DF], c.created[URDOS_FILE_ADF],
            c.created[URDOS_FILE_EF_TRANSPARENT] + c.created[URDOS_FILE_EF_LINEAR_FIXED] + c.created[URDOS_FILE_EF_CYCLIC] + c.created[URDOS_FILE_EF_BER_TLV],
            c.created[URDOS_FILE_EF_TRANSPARENT], c.created[URDOS_FILE_EF_LINEAR_FIXED], c.created[URDOS_FILE_EF_CYCLIC]);
    if (c.created[URDOS_FILE_EF_BER_TLV] != 0u) {
        fprintf(report, ", %u BER-TLV", c.created[URDOS_FILE_EF_BER_TLV]);
    }
    fprintf(report, "), %u links, %u PINs and PUKs, %u authentication keys; %lu bytes\n", c.links, c.pins, c.keys, (unsigned long)urdos_fs_used(fs));
    if (c.mapped != 0u) {
        fprintf(report, "%u applications with authentication parameters mapped from another\n", c.mapped);
    }
    if (c.domains != 0u) {
        fprintf(report, "%u security domains with %u keys, %u RFM instances\n", c.domains, c.domain_keys, c.rfms);
    }
    if (c.aras != 0u) {
        fprintf(report, "%u access rule applications with %u rules\n", c.aras, c.ara_rules);
    }
    return 0;
}

/*
 * The ranges urdos-build holds an ISD-R key line to (plan.py read_domain_keys and its ISD-R check), held here
 * too, so that the card is never given a key set its sessions do not read: CIC v2.1 Table 4-1's versions of the
 * protocols the ISD-R takes (SCP80 '01' to '0F', SCP03 '30' to '3F', SCP81 '40' to '4F'); key ids '01' to '03'
 * of an AES key set (TS 102 225 v19 Annex A.1, CIC v2.1 clause 5.7.2.1); keyAccess on SCP03 alone and of Table
 * 11-19's values, keyUsageQualifier on none of them (TCA v3.4.1 clause 8.6.3, page 57). The reason, or NULL.
 */
static const char *isdr_line_refused(fields_t *f)
{
    uint8_t version = 0u;
    uint8_t id = 0u;
    uint8_t octet = 0u;
    bool scp80;
    bool scp03;
    bool scp81;

    if (!octet_field(f, "version", &version) || !octet_field(f, "id", &id)) {
        return "version and id are two hexadecimal digits each";
    }
    scp80 = version >= URDOS_SD_SCP80_FIRST && version <= URDOS_SD_SCP80_LAST;
    scp03 = version >= URDOS_SD_SCP03_FIRST && version <= URDOS_SD_SCP03_LAST;
    scp81 = version >= URDOS_SD_SCP81_FIRST && version <= URDOS_SD_SCP81_LAST;
    if (!scp80 && !scp03 && !scp81) {
        return "the version is none of SCP80 ('01' to '0F'), SCP03 ('30' to '3F') or SCP81 ('40' to '4F')";
    }
    if (field(f, "usage") != NULL) {
        return "a key of the ISD-R carries no keyUsageQualifier";
    }
    if (field(f, "access") != NULL && !scp03) {
        return "keyAccess is an SCP03 key's alone";
    }
    if (scp81) {
        return (field(f, "mac") != NULL || field(f, "counter") != NULL) ? "an SCP81 key is a key record, with no mac and no counter" : NULL;
    }
    if (id < 1u || id > 3u) {
        return "the id of a key of an SCP80 or SCP03 key set is '01', '02' or '03'";
    }
    if (field(f, "type") == NULL || strcmp(field(f, "type"), "88") != 0) {
        return "a key of an SCP80 or SCP03 key set is AES, type '88'";
    }
    if (!octet_field(f, "mac", &octet) || (octet != 0x04u && octet != 0x08u)) {
        return "mac is '04' or '08'";
    }
    if (field(f, "counter") != NULL && !scp80) {
        return "a counter is an SCP80 key set's alone";
    }
    return NULL;
}

/* The value of field `key` replaced (it was read and its text stays the line's). */
static void field_set(fields_t *f, const char *key, char *value)
{
    unsigned i;

    for (i = 0u; i < f->count; i++) {
        if (strcmp(f->key[i], key) == 0) {
            f->value[i] = value;
        }
    }
}

/*
 * A key line of owner=isdr: held to isdr_line_refused, the ISD-R's record made by the first
 * (slot.c), then the key put by op_key on that record, its `sd=0` read as the record's index.
 */
static void op_isdr_key(ctx_t *c, const char *arg, fields_t *f)
{
    static char index_text[4];
    const char *sd_text = field(f, "sd");
    const char *why;

    if (arg != NULL || sd_text == NULL || strcmp(sd_text, "0") != 0) {
        fail(c, "key owner=isdr: the ISD-R is sd=0");
        return;
    }
    why = isdr_line_refused(f);
    if (why != NULL) {
        /* Named without a value: urdos-build shows urdos-mkimage's reasons, never a line's values. */
        fail(c, "key owner=isdr: %s", why);
        return;
    }
    if (!c->isdr_made) {
        if (host_slot_isdr(c->platform, &c->isdr_index) != 0) {
            fail(c, "key owner=isdr: the ISD-R's record does not go into the platform's file system");
            return;
        }
        c->isdr_made = true;
    }
    /* field() marked what it read: op_key and op_key_record read the line again, the owner left marked. */
    memset(f->used, 0, sizeof(f->used));
    (void)field(f, "owner");
    (void)snprintf(index_text, sizeof(index_text), "%u", (unsigned)c->isdr_index);
    field_set(f, "sd", index_text);
    c->fs = &c->platform->fs;
    op_key(c, arg, f);
    if (!c->failed) {
        c->isdr_keys++;
    }
}

/*
 * D9 (a): the SEMS Application of GP Amendment I v1.2 and its credentials of clause 4.5 ("out of
 * scope of this specification", clause 4.5.1) as the image's script gives them, on the platform's
 * file system beside the ISD-A it is associated with (clause 4.7.1.1; core/src/sems.c):
 *   semscert owner=isda which=A0|01|03 cert=<the '7F21' TLV whole>   (Table 7-36: CERT.CASD.ECDSA, .AUT, .ECKA)
 *   sems owner=isda ca=<16> kid=<8> encid=<24> enccurve=<octet> enc=<32> autcurve=<octet> aut=<65> casdcurve=<octet> casd=<32>
 * (ca '42' the CA-SEMS Identifier, kid '45' its key identifier, encid '43' SK.CA-SEMS.ENC's, enc SK.CA-SEMS.ENC, aut
 * PK.CA-SEMS.AUT, casd SK.CASD.ECDSA; curves as Table B-2 numbers them). The certificates are put as the lines come; the
 * credentials once the pass has read every line, so that CERT.CASD.ECDSA is there when they make the state PERSONALIZED.
 */
/* The ISD-A's index on the platform's file system, where the identity makes it (ports/host/slot.c; the key lines' sd=0). */
#define SEMS_ISDA_INDEX 0u

static bool sems_ready(ctx_t *c, const char *op)
{
    uint8_t state = 0u;
    uint8_t associated = 0u;
    urdos_fs_error e;

    if (urdos_sems_present(&c->platform->fs, &state, &associated)) {
        return true;
    }
    e = urdos_sems_make(&c->platform->fs, SEMS_ISDA_INDEX);
    if (e != URDOS_FS_OK) {
        fail(c, "%s: the SEMS Application does not go into the platform's file system (%s)", op, fs_error_text(e));
        return false;
    }
    return true;
}

static void op_semscert(ctx_t *c, const char *arg, fields_t *f)
{
    static uint8_t cert[URDOS_SEMS_CERT_MAX];
    uint8_t which = 0u;
    const char *text = field(f, "cert");
    long n = text != NULL ? parse_hex(text, cert, sizeof(cert)) : -1;
    urdos_sw sw;

    (void)field(f, "owner");
    if (arg != NULL || !octet_field(f, "which", &which) || (which != 0xA0u && which != 0x01u && which != 0x03u)) {
        fail(c, "semscert which=A0|01|03 is missing or malformed (GP Amendment I v1.2 Table 7-36)");
        return;
    }
    if (n <= 0) {
        fail(c, "semscert cert=<the '7F21' TLV in hex, at most %u bytes> is missing or malformed", (unsigned)URDOS_SEMS_CERT_MAX);
        return;
    }
    if (!all_used(c, f) || !sems_ready(c, "semscert")) {
        return;
    }
    sw = urdos_sems_put_certificate(&c->platform->fs, which, cert, (size_t)n);
    if (sw != URDOS_SW_OK) {
        fail(c, "semscert which=%02X: refused (%04X%s)", which, (unsigned)sw,
             sw == URDOS_SW_INCORRECT_DATA ? ", not a certificate of Table 4-9" : "");
    }
}

/* One key field of the sems line into `out`, exactly `len` octets; false (the line failed) otherwise. */
static bool sems_octets(ctx_t *c, fields_t *f, const char *key, uint8_t *out, size_t len)
{
    const char *text = field(f, key);

    if (text == NULL || parse_hex(text, out, len) != (long)len) {
        fail(c, "sems %s=<%u bytes in hex> is missing or malformed", key, (unsigned)len);
        return false;
    }
    return true;
}

static bool op_sems(ctx_t *c, const char *arg, fields_t *f, urdos_sems_credentials *creds)
{
    bool ok;

    (void)field(f, "owner");
    memset(creds, 0, sizeof(*creds));
    ok = arg == NULL;
    if (!ok) {
        fail(c, "sems takes fields only");
    }
    ok = ok && sems_octets(c, f, "ca", creds->ca_id, sizeof(creds->ca_id)) && sems_octets(c, f, "kid", creds->key_id, sizeof(creds->key_id)) &&
         sems_octets(c, f, "encid", creds->enc_id, sizeof(creds->enc_id)) &&
         sems_octets(c, f, "enc", creds->enc_private, sizeof(creds->enc_private)) &&
         sems_octets(c, f, "aut", creds->aut_public, sizeof(creds->aut_public)) &&
         sems_octets(c, f, "casd", creds->casd_private, sizeof(creds->casd_private));
    if (ok && (!octet_field(f, "enccurve", &creds->enc_curve) || !octet_field(f, "autcurve", &creds->aut_curve) ||
               !octet_field(f, "casdcurve", &creds->casd_curve))) {
        fail(c, "sems enccurve, autcurve and casdcurve=<the curve's octet, Table B-2> are missing or malformed");
        ok = false;
    }
    ok = ok && all_used(c, f);
    if (!ok) {
        urdos_wipe(creds, sizeof(*creds));
    }
    return ok;
}

int host_provision_isda(const char *script_path, urdos_platform *platform, FILE *report)
{
    static char line[2u * MAX_BODY + 512u];
    ctx_t c;
    FILE *script;
    bool open = false;
    bool sems_seen = false;
    urdos_sems_credentials sems_creds;

    memset(&c, 0, sizeof(c));
    memset(&sems_creds, 0, sizeof(sems_creds));
    c.platform = platform;
    c.report = report;
    c.path = script_path;
    c.isda_pass = true;
    script = fopen(script_path, "r");
    if (script == NULL) {
        fprintf(report, "%s: cannot open\n", script_path);
        return -1;
    }
    /* host_provision read the script whole and refused what does not read: here only the ISD-A's loadfile lines are done. */
    while (!c.failed && fgets(line, (int)sizeof(line), script) != NULL) {
        fields_t f;
        char *op;
        char *arg = NULL;
        const char *owner;

        if (!split_line(&c, script, line, &op, &arg, &f)) {
            continue;
        }
        if (strcmp(op, "end") == 0) {
            break;
        }
        owner = field(&f, "owner");
        /* A key of the ISD-R, on the platform's file system beside the ISD-A. */
        if (strcmp(op, "key") == 0 && owner != NULL && strcmp(owner, "isdr") == 0) {
            if (!open && !urdos_tx_begin(&platform->tx)) {
                fprintf(report, "%s: the platform does not open a transaction\n", script_path);
                fclose(script);
                return -1;
            }
            open = true;
            op_isdr_key(&c, arg, &f);
            continue;
        }
        /*
         * urdos-build: a key or store line of the ISD-A, on the platform's file system where the identity made the
         * ISD-A at index 0 (ports/host/slot.c); its owner field stays read, op_key and op_store do not know it.
         */
        if ((strcmp(op, "key") == 0 || strcmp(op, "store") == 0) && owner != NULL && strcmp(owner, "isda") == 0) {
            const char *sd_text = field(&f, "sd");

            if (sd_text == NULL || strcmp(sd_text, "0") != 0) {
                fail(&c, "%s owner=isda: the ISD-A is sd=0", op);
                continue;
            }
            if (!open && !urdos_tx_begin(&platform->tx)) {
                fprintf(report, "%s: the platform does not open a transaction\n", script_path);
                fclose(script);
                return -1;
            }
            open = true;
            c.fs = &platform->fs;
            if (strcmp(op, "key") == 0) {
                op_key(&c, arg, &f);
            } else {
                op_store(&c, arg, &f);
            }
            continue;
        }
        /* The SEMS Application's lines (op_semscert, op_sems). */
        if (strcmp(op, "sems") == 0 || strcmp(op, "semscert") == 0) {
            if (!open && !urdos_tx_begin(&platform->tx)) {
                fprintf(report, "%s: the platform does not open a transaction\n", script_path);
                fclose(script);
                return -1;
            }
            open = true;
            if (strcmp(op, "semscert") == 0) {
                op_semscert(&c, arg, &f);
            } else if (sems_seen) {
                fail(&c, "sems: a card has one SEMS Application and one set of its credentials");
            } else {
                sems_seen = op_sems(&c, arg, &f, &sems_creds);
            }
            continue;
        }
        /* field() marks what it reads: the line is read again by op_loadfile from its own fields. */
        memset(f.used, 0, sizeof(f.used));
        if (strcmp(op, "loadfile") != 0 || owner == NULL || strcmp(owner, "isda") != 0) {
            continue;
        }
        /* The ISD-A's load files are one transaction of the platform's, made only when a line asks for one. */
        if (!open && !urdos_tx_begin(&platform->tx)) {
            fprintf(report, "%s: the platform does not open a transaction\n", script_path);
            fclose(script);
            return -1;
        }
        open = true;
        op_loadfile(&c, arg, &f);
    }
    fclose(script);
    if (!open) {
        return c.failed ? -1 : 0;
    }
    /* The credentials once every certificate line is in (Table A-2: PERSONALIZED with CERT.CASD.ECDSA). */
    if (!c.failed && sems_seen && sems_ready(&c, "sems")) {
        urdos_sw sw = urdos_sems_personalize(&platform->fs, &sems_creds);

        if (sw != URDOS_SW_OK) {
            fail(&c, "sems: the credentials are refused (%04X%s)", (unsigned)sw, sw == URDOS_SW_INCORRECT_DATA ? ", a key not on its curve" : "");
        } else {
            uint8_t state = 0u;
            uint8_t associated = 0u;

            (void)urdos_sems_present(&platform->fs, &state, &associated);
            fprintf(report, "sems: the SEMS Application associated with the ISD-A, state %02X\n", state);
        }
    }
    urdos_wipe(&sems_creds, sizeof(sems_creds));
    /*
     * What a factory reset puts back is taken once every line is stored, so that it has the
     * script's ISD-A key sets as well as the identity's, and the ISD-R's (urdos/osupdate.h).
     * A domain with more key sets than the item keeps is refused, never cut.
     */
    if (!c.failed && !urdos_osu_isda_retake(platform)) {
        fail(&c, "the ISD-A has more key sets than a factory reset keeps (URDOS_OSU_ISDA_SETS_MAX %u)", URDOS_OSU_ISDA_SETS_MAX);
    }
    if (!c.failed && !urdos_osu_isdr_keep(platform)) {
        fail(&c, "the ISD-R's key sets are not what a factory reset keeps (URDOS_OSU_ISDR_SETS_MAX %u, keyAccess the only attribute)",
             URDOS_OSU_ISDR_SETS_MAX);
    }
    if (c.failed) {
        urdos_tx_abort(&platform->tx);
        return -1;
    }
    if (!urdos_tx_commit(&platform->tx)) {
        fprintf(report, "%s: the storage did not take the ISD-A's load files\n", script_path);
        return -1;
    }
    if (c.isdr_keys > 0u) {
        fprintf(report, "isdr: %u key lines stored in the ISD-R's record (index %u of the platform's file system)\n", c.isdr_keys,
                (unsigned)c.isdr_index);
    }
    return 0;
}
