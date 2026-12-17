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

/* UrdOS on the workstation: ports/host/os.h over the Windows API. ports/host/os.c is the POSIX one. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include "os.h"

#include <fcntl.h>
#include <io.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

bool host_os_random(uint8_t *out, size_t len)
{
    return len <= ULONG_MAX && BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

uint64_t host_os_now_us(void)
{
    LARGE_INTEGER now;
    LARGE_INTEGER rate;

    if (!QueryPerformanceFrequency(&rate) || !QueryPerformanceCounter(&now) || rate.QuadPart <= 0) {
        return 0u;
    }
    /* Whole seconds apart from the rest, so that the product stays inside 64 bits. */
    return (uint64_t)(now.QuadPart / rate.QuadPart) * 1000000u +
           (uint64_t)(now.QuadPart % rate.QuadPart) * 1000000u / (uint64_t)rate.QuadPart;
}

void host_os_sleep_ms(unsigned ms)
{
    Sleep(ms);
}

/* ---- the virtual reader's connection ---- */

int host_os_connect(const char *host, const char *port)
{
    static bool started;
    struct addrinfo hints;
    struct addrinfo *list = NULL;
    struct addrinfo *item;
    SOCKET s = INVALID_SOCKET;

    if (!started) {
        WSADATA data;

        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
            return -1;
        }
        started = true;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &list) != 0) {
        return -1;
    }
    for (item = list; item != NULL; item = item->ai_next) {
        s = socket(item->ai_family, item->ai_socktype, item->ai_protocol);
        if (s == INVALID_SOCKET) {
            continue;
        }
        /* A socket is a kernel handle, whose value fits an int; one that would not is not used. */
        if (s <= (SOCKET)INT_MAX && connect(s, item->ai_addr, (int)item->ai_addrlen) == 0) {
            break;
        }
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(list);
    return (s == INVALID_SOCKET) ? -1 : (int)s;
}

void host_os_socket_close(int fd)
{
    closesocket((SOCKET)fd);
}

int host_os_socket_read(int fd, uint8_t *buf, size_t cap, int ms)
{
    WSAPOLLFD ready = { (SOCKET)fd, POLLRDNORM, 0 };
    int r = WSAPoll(&ready, 1u, ms);
    int n;

    if (r == 0) {
        return HOST_OS_TIMEOUT;
    }
    if (r < 0) {
        return HOST_OS_FAILED;
    }
    n = recv((SOCKET)fd, (char *)buf, (cap > INT_MAX) ? INT_MAX : (int)cap, 0);
    return (n < 0) ? HOST_OS_FAILED : n;
}

int host_os_socket_write(int fd, const uint8_t *buf, size_t len)
{
    while (len > 0u) {
        int n = send((SOCKET)fd, (const char *)buf, (len > INT_MAX) ? INT_MAX : (int)len, 0);

        if (n <= 0) {
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

/* ---- the board's serial device ---- */

int host_os_serial_open(const char *path)
{
    char name[300];
    HANDLE port;
    DCB mode;
    int fd;

    /* "COM3" is a device only up to COM9 by its short name; the long one takes every number. */
    (void)snprintf(name, sizeof(name), "%s%s", (_strnicmp(path, "COM", 3u) == 0) ? "\\\\.\\" : "", path);
    port = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (port == INVALID_HANDLE_VALUE) {
        return -1;
    }
    memset(&mode, 0, sizeof(mode));
    mode.DCBlength = sizeof(mode);
    if (GetCommState(port, &mode)) {
        mode.BaudRate = CBR_115200;
        mode.ByteSize = 8;
        mode.Parity = NOPARITY;
        mode.StopBits = ONESTOPBIT;
        mode.fBinary = TRUE;
        mode.fParity = FALSE;
        mode.fOutxCtsFlow = FALSE;
        mode.fOutxDsrFlow = FALSE;
        mode.fDsrSensitivity = FALSE;
        mode.fOutX = FALSE;
        mode.fInX = FALSE;
        mode.fErrorChar = FALSE;
        mode.fNull = FALSE;
        mode.fAbortOnError = FALSE;
        /* The board's USB serial takes DTR for a host that has it open. */
        mode.fDtrControl = DTR_CONTROL_ENABLE;
        mode.fRtsControl = RTS_CONTROL_ENABLE;
        if (!SetCommState(port, &mode)) {
            CloseHandle(port);
            return -1;
        }
        (void)PurgeComm(port, PURGE_RXCLEAR | PURGE_TXCLEAR);
    }
    fd = _open_osfhandle((intptr_t)port, _O_BINARY);
    if (fd < 0) {
        CloseHandle(port);
    }
    return fd;
}

void host_os_serial_close(int fd)
{
    _close(fd);
}

int host_os_serial_read(int fd, uint8_t *buf, size_t cap, int ms)
{
    HANDLE port = (HANDLE)_get_osfhandle(fd);
    COMMTIMEOUTS limits;
    DWORD n = 0u;

    /* ReadFile gives what is there at once, else waits for the first octet this long (COMMTIMEOUTS, MAXDWORD twice). */
    memset(&limits, 0, sizeof(limits));
    limits.ReadIntervalTimeout = MAXDWORD;
    limits.ReadTotalTimeoutMultiplier = MAXDWORD;
    limits.ReadTotalTimeoutConstant = (ms > 0) ? (DWORD)ms : 1u;
    limits.WriteTotalTimeoutConstant = 5000u;
    if (!SetCommTimeouts(port, &limits) || !ReadFile(port, buf, (cap > INT_MAX) ? INT_MAX : (DWORD)cap, &n, NULL)) {
        return HOST_OS_FAILED;
    }
    return (n == 0u) ? HOST_OS_TIMEOUT : (int)n;
}

int host_os_serial_write(int fd, const uint8_t *buf, size_t len)
{
    HANDLE port = (HANDLE)_get_osfhandle(fd);

    while (len > 0u) {
        DWORD n = 0u;

        if (!WriteFile(port, buf, (len > INT_MAX) ? INT_MAX : (DWORD)len, &n, NULL) || n == 0u) {
            return -1;
        }
        buf += n;
        len -= n;
    }
    return 0;
}

/* A read waits in slices, so the flag the handler sets is seen without the read being broken off. */
void host_os_catch_stop(void (*stop)(int))
{
    (void)signal(SIGINT, stop);
    (void)signal(SIGTERM, stop);
    (void)signal(SIGBREAK, stop);
}
