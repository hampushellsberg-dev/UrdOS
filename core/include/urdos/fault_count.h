/* SPDX-License-Identifier: GPL-3.0-or-later OR Apache-2.0
 * -----------------------------------------------------------------------------
 * This file is offered under either of two licences, at your choice,
 * as the SPDX line above says. UrdOS carries the full text of each: the
 * one in its LICENSE file, the other in the LICENSES folder. Each gives
 * its terms in full.
 *
 * It is one of UrdOS's interface headers that the applet runtime VefrRT
 * builds against. UrdOS's NOTICE file lists them under its interface
 * headers notice.
 *
 * The projects:
 * UrdOS: https://github.com/hampushellsberg-dev/UrdOS
 * VefrRT: https://github.com/hampushellsberg-dev/VefrRT
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS: the constants of the card's fault count (register UX-05). The count and its limit are two
 * items of the platform (urdos/platform.h FAULTS and FAULT_LIMIT), the card's own in every build, with
 * the applet runtime and without it: core/src/fault_count.c keeps them and core/src/card.c terminates
 * the card at the limit. The three functions that read and write them are declared in
 * urdos/applet_rt.h, which includes this header, so that a runtime counts its own faults through them.
 */
#ifndef URDOS_FAULT_COUNT_H
#define URDOS_FAULT_COUNT_H

/* Where a fault was detected outside the runtime: a page of the store whose tag does not hold. */
#define URDOS_FAULT_STORE_TAG 0x42u
/* The limit when the image gives none, or one of another length. */
#define URDOS_FAULT_LIMIT_DEFAULT 10u
/* A limit that never terminates the card (test images). */
#define URDOS_FAULT_LIMIT_NEVER 0xFFFFu

#endif
