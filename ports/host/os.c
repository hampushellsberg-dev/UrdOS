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

/* UrdOS on the workstation: ports/host/os.h over POSIX. ports/host/os_windows.c is the other one. */
#ifdef __APPLE__
/* cfmakeraw's speeds and the rest of termios beside POSIX. */
#define _DARWIN_C_SOURCE
#endif
#define _XOPEN_SOURCE 700

#include "os.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

bool host_os_random(uint8_t *out, size_t len)
{
    FILE *source = fopen("/dev/urandom", "rb");
    size_t n;

    if (source == NULL) {
        return false;
    }
    n = fread(out, 1u, len, source);
    (void)fclose(source);
    return n == len;
}

uint64_t host_os_now_us(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0u;
    }
    return (uint64_t)now.tv_sec * 1000000u + (uint64_t)now.tv_nsec / 1000u;
}

void host_os_sleep_ms(unsigned ms)
{
    struct timespec pause;

    pause.tv_sec = (time_t)(ms / 1000u);
    pause.tv_nsec = (long)(ms % 1000u) * 1000000L;
    (void)nanosleep(&pause, NULL);
}

static int fd_read(int fd, uint8_t *buf, size_t cap, int ms)
{
    struct pollfd ready = { fd, POLLIN, 0 };
    ssize_t n;
    int r = poll(&ready, 1, ms);

    if (r == 0) {
        return HOST_OS_TIMEOUT;
    }
    if (r < 0) {
        return (errno == EINTR) ? HOST_OS_AGAIN : HOST_OS_FAILED;
    }
    n = read(fd, buf, cap);
    if (n < 0) {
        return (errno == EINTR) ? HOST_OS_AGAIN : HOST_OS_FAILED;
    }
    return (int)n;
}

static int fd_write(int fd, const uint8_t *buf, size_t len)
{
    size_t put = 0u;

    while (put < len) {
        ssize_t n = write(fd, buf + put, len - put);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        put += (size_t)n;
    }
    return 0;
}

int host_os_connect(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *list = NULL;
    struct addrinfo *item;
    int fd = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &list) != 0) {
        return -1;
    }
    for (item = list; item != NULL; item = item->ai_next) {
        fd = socket(item->ai_family, item->ai_socktype, item->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, item->ai_addr, item->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

void host_os_socket_close(int fd)
{
    close(fd);
}

int host_os_socket_read(int fd, uint8_t *buf, size_t cap, int ms)
{
    return fd_read(fd, buf, cap, ms);
}

int host_os_socket_write(int fd, const uint8_t *buf, size_t len)
{
    return fd_write(fd, buf, len);
}

void host_os_serial_raw(int fd)
{
    struct termios mode;

    if (isatty(fd) && tcgetattr(fd, &mode) == 0) {
        cfsetispeed(&mode, B115200);
        cfsetospeed(&mode, B115200);
        mode.c_iflag &= ~(tcflag_t)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
        mode.c_oflag &= ~(tcflag_t)OPOST;
        mode.c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
        mode.c_cflag &= ~(tcflag_t)(CSIZE | PARENB);
        mode.c_cflag |= CS8;
        mode.c_cc[VMIN] = 1;
        mode.c_cc[VTIME] = 0;
        tcsetattr(fd, TCSANOW, &mode);
        tcflush(fd, TCIOFLUSH);
    }
}

int host_os_serial_open(const char *path)
{
    int fd = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);

    if (fd >= 0) {
        host_os_serial_raw(fd);
    }
    return fd;
}

void host_os_serial_close(int fd)
{
    close(fd);
}

int host_os_serial_read(int fd, uint8_t *buf, size_t cap, int ms)
{
    return fd_read(fd, buf, cap, ms);
}

int host_os_serial_write(int fd, const uint8_t *buf, size_t len)
{
    return fd_write(fd, buf, len);
}

/* No SA_RESTART: a read that waits is to end when the signal comes. */
void host_os_catch_stop(void (*stop)(int))
{
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = stop;
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
}
