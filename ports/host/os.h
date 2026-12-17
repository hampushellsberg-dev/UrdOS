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
 * UrdOS on the workstation: what the operating system gives the host port, one interface over POSIX (Linux, macOS) and
 * Windows: random octets, a clock, a pause, the TCP connection to the virtual reader, a serial device as a byte pipe.
 * Descriptors are ints on both; a read waits at most the time it is given.
 */
#ifndef URDOS_HOST_OS_H
#define URDOS_HOST_OS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* `len` octets of the system's random source (/dev/urandom; BCryptGenRandom), whole or not at all. */
bool host_os_random(uint8_t *out, size_t len);

/* Microseconds of a clock that only goes forward; 0 when the system has none. */
uint64_t host_os_now_us(void);
void host_os_sleep_ms(unsigned ms);

/* A TCP connection to the first address of `host` that takes one; -1 when none does. */
int host_os_connect(const char *host, const char *port);
void host_os_socket_close(int fd);

/*
 * A serial device as a byte pipe: no echo, no line editing, no translation of any octet, 115200 baud (a speed that means
 * nothing to the board: its USB serial resets it into the boot loader when a host selects 1200, the SDK's default
 * pico_usb_reset, and a port can keep that speed from whatever had it open before). -1 when it does not open.
 */
int host_os_serial_open(const char *path);
void host_os_serial_close(int fd);

/*
 * Reads: the count read (at least 1), HOST_OS_TIMEOUT when nothing came in `ms`, HOST_OS_AGAIN when a signal came first,
 * HOST_OS_END at the end of the stream, HOST_OS_FAILED otherwise. Writes: 0 when every octet went out, -1 otherwise.
 */
#define HOST_OS_END 0
#define HOST_OS_FAILED (-1)
#define HOST_OS_TIMEOUT (-2)
#define HOST_OS_AGAIN (-3)
int host_os_socket_read(int fd, uint8_t *buf, size_t cap, int ms);
int host_os_socket_write(int fd, const uint8_t *buf, size_t len);
int host_os_serial_read(int fd, uint8_t *buf, size_t cap, int ms);
int host_os_serial_write(int fd, const uint8_t *buf, size_t len);

/* `stop` is called when the user or the system asks the process to end (SIGINT, SIGTERM); a read that waits ends then. */
void host_os_catch_stop(void (*stop)(int));

#ifndef _WIN32
/* The terminal settings of host_os_serial_open on a descriptor that is open already (the card end of the link). */
void host_os_serial_raw(int fd);
#endif

#endif
