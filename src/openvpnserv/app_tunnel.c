/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single TCP/UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#include "service.h"
#include "app_tunnel.h"

#include <fwpmu.h>
#include <winioctl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN64

/*
 * Driver ABI, mirrored from openvpn-app-tunnel (src/defs/ioctl.h, initialize.h,
 * config.h, process.h, ipaddr.h). Keep in sync with the driver.
 */
#define ST_DEVICE_TYPE 0x8000

#define IOCTL_ST_INITIALIZE            CTL_CODE(ST_DEVICE_TYPE, 1, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ST_REGISTER_PROCESSES    CTL_CODE(ST_DEVICE_TYPE, 3, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ST_REGISTER_IP_ADDRESSES CTL_CODE(ST_DEVICE_TYPE, 4, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ST_SET_CONFIGURATION     CTL_CODE(ST_DEVICE_TYPE, 6, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ST_GET_STATE             CTL_CODE(ST_DEVICE_TYPE, 9, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ST_RESET                 CTL_CODE(ST_DEVICE_TYPE, 11, METHOD_NEITHER, FILE_ANY_ACCESS)

#define ST_DRIVER_STATE_STARTED 1

#define ST_TUNNEL_MODE_INCLUDE 1

typedef struct
{
    GUID Baseline;
    GUID Dns;
    ULONG TunnelMode;
} st_initialize_t;

typedef struct
{
    SIZE_T ImageNameOffset;
    USHORT ImageNameLength;
} st_configuration_entry_t;

typedef struct
{
    SIZE_T NumEntries;
    SIZE_T TotalLength;
} st_configuration_header_t;

typedef struct
{
    HANDLE ProcessId;
    HANDLE ParentProcessId;
    SIZE_T ImageNameOffset;
    USHORT ImageNameLength;
} st_process_discovery_entry_t;

typedef struct
{
    SIZE_T NumEntries;
    SIZE_T TotalLength;
} st_process_discovery_header_t;

typedef struct
{
    IN_ADDR TunnelIpv4;
    IN_ADDR InternetIpv4;
    IN6_ADDR TunnelIpv6;
    IN6_ADDR InternetIpv6;
} st_ip_addresses_t;

/* These layouts are the driver's 64-bit ABI; there is no 32-bit driver. */
static_assert(sizeof(st_initialize_t) == 36, "ST_INITIALIZE layout");
static_assert(sizeof(st_configuration_header_t) == 16, "ST_CONFIGURATION_HEADER layout");
static_assert(sizeof(st_configuration_entry_t) == 16, "ST_CONFIGURATION_ENTRY layout");
static_assert(sizeof(st_process_discovery_header_t) == 16, "ST_PROCESS_DISCOVERY_HEADER layout");
static_assert(sizeof(st_process_discovery_entry_t) == 32, "ST_PROCESS_DISCOVERY_ENTRY layout");
static_assert(sizeof(st_ip_addresses_t) == 40, "ST_IP_ADDRESSES layout");

#define APP_TUNNEL_DEVICE L"\\\\.\\OPENVPNAPPTUNNEL"
#define APP_TUNNEL_SERVICE L"openvpn-app-tunnel"
#define APP_TUNNEL_MAX_APPS 64

/*
 * WFP sublayers the driver registers its filters in. The driver only references them,
 * so they must exist: they are created as persistent sublayers on first use.
 *
 * The baseline sublayer is the one used by --block-outside-dns (wfp_block.c), so a
 * permit from the driver competes with the OpenVPN block filters on equal terms.
 */
static const GUID app_tunnel_baseline_sublayer = { 0x2f660d7e, 0x6a37, 0x11e6,
                                                   { 0xa1, 0x81, 0x00, 0x1e, 0x8c, 0x6e, 0x04, 0xa2 } };

/* {B3F2D8E6-7C41-4A0F-9E25-6D1C0A84F3B7} */
static const GUID app_tunnel_dns_sublayer = { 0xb3f2d8e6, 0x7c41, 0x4a0f,
                                              { 0x9e, 0x25, 0x6d, 0x1c, 0x0a, 0x84, 0xf3, 0xb7 } };

struct app_tunnel
{
    HANDLE device;
    size_t num_apps;
    WCHAR *apps[APP_TUNNEL_MAX_APPS]; /* NT device paths, e.g. \Device\HarddiskVolume3\... */
};

static DWORD
device_ioctl(HANDLE device, DWORD code, const void *in, DWORD in_size, void *out, DWORD out_size)
{
    DWORD returned = 0;
    if (!DeviceIoControl(device, code, (LPVOID)in, in_size, out, out_size, &returned, NULL))
    {
        return GetLastError();
    }
    return NO_ERROR;
}

/*
 * Make sure the driver service is running. It is installed by the installer as a
 * demand-start kernel driver.
 */
static DWORD
start_driver(void)
{
    DWORD err = NO_ERROR;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
    {
        return GetLastError();
    }

    SC_HANDLE svc = OpenServiceW(scm, APP_TUNNEL_SERVICE, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc)
    {
        err = GetLastError();
        MsgToEventLog(M_SYSERR, L"app-tunnel: driver service '%ls' is not installed",
                      APP_TUNNEL_SERVICE);
        goto out;
    }

    if (!StartServiceW(svc, 0, NULL))
    {
        err = GetLastError();
        if (err == ERROR_SERVICE_ALREADY_RUNNING)
        {
            err = NO_ERROR;
        }
        else
        {
            MsgToEventLog(M_SYSERR, L"app-tunnel: could not start driver service");
        }
    }

    CloseServiceHandle(svc);
out:
    CloseServiceHandle(scm);
    return err;
}

static DWORD
add_sublayer(HANDLE engine, const GUID *key, const WCHAR *name)
{
    FWPM_SUBLAYER0 sublayer;
    memset(&sublayer, 0, sizeof(sublayer));
    sublayer.subLayerKey = *key;
    sublayer.displayData.name = (WCHAR *)name;
    sublayer.displayData.description = (WCHAR *)name;
    sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sublayer.weight = 0x100;

    DWORD err = FwpmSubLayerAdd0(engine, &sublayer, NULL);
    return (err == FWP_E_ALREADY_EXISTS) ? NO_ERROR : err;
}

static DWORD
ensure_sublayers(void)
{
    FWPM_SESSION0 session;
    HANDLE engine = NULL;
    memset(&session, 0, sizeof(session));

    DWORD err = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine);
    if (err != ERROR_SUCCESS)
    {
        return err;
    }

    err = add_sublayer(engine, &app_tunnel_baseline_sublayer, L"OpenVPN");
    if (err == NO_ERROR)
    {
        err = add_sublayer(engine, &app_tunnel_dns_sublayer, L"OpenVPN App Tunnel DNS");
    }

    FwpmEngineClose0(engine);
    return err;
}

/*
 * Win32 path -> lower-case-insensitive NT device path ("\Device\HarddiskVolumeN\...").
 * The driver identifies processes by their device path.
 */
static WCHAR *
to_device_path(const WCHAR *path)
{
    if (wcslen(path) < 3 || path[1] != L':' || path[2] != L'\\')
    {
        return NULL;
    }

    WCHAR drive[3] = { path[0], L':', 0 };
    WCHAR target[MAX_PATH];
    if (!QueryDosDeviceW(drive, target, _countof(target)))
    {
        return NULL;
    }

    size_t len = wcslen(target) + wcslen(path + 2) + 1;
    WCHAR *out = malloc(len * sizeof(WCHAR));
    if (!out)
    {
        return NULL;
    }
    swprintf_s(out, len, L"%ls%ls", target, path + 2);
    return out;
}

/* Snapshot of all processes, packaged for IOCTL_ST_REGISTER_PROCESSES. */
static DWORD
register_processes(HANDLE device)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        return GetLastError();
    }

    size_t cap = 512, count = 0, strings = 0;
    struct proc
    {
        DWORD pid, ppid;
        ULONGLONG created; /* 0 when unknown */
        WCHAR *name;
        USHORT len;
    } *procs = malloc(cap * sizeof(*procs));
    DWORD err = procs ? NO_ERROR : ERROR_OUTOFMEMORY;

    PROCESSENTRY32W pe = { .dwSize = sizeof(pe) };
    for (BOOL more = Process32FirstW(snapshot, &pe); more && err == NO_ERROR;
         more = Process32NextW(snapshot, &pe))
    {
        if (count == cap)
        {
            void *grown = realloc(procs, 2 * cap * sizeof(*procs));
            if (!grown)
            {
                err = ERROR_OUTOFMEMORY;
                break;
            }
            procs = grown;
            cap *= 2;
        }

        struct proc *p = &procs[count++];
        p->pid = pe.th32ProcessID;
        p->ppid = pe.th32ParentProcessID;
        p->created = 0;
        p->name = NULL;
        p->len = 0;

        /* Processes without a path are still registered: they anchor ancestry. */
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        if (h)
        {
            FILETIME created, unused1, unused2, unused3;
            if (GetProcessTimes(h, &created, &unused1, &unused2, &unused3))
            {
                p->created = ((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime;
            }

            WCHAR buf[1024];
            DWORD n = GetProcessImageFileNameW(h, buf, _countof(buf));
            if (n > 0 && (p->name = malloc(n * sizeof(WCHAR))) != NULL)
            {
                memcpy(p->name, buf, n * sizeof(WCHAR));
                p->len = (USHORT)(n * sizeof(WCHAR));
                strings += p->len;
            }
            CloseHandle(h);
        }
    }
    CloseHandle(snapshot);

    /*
     * The snapshot reports the PID a process's parent had, which may since have been
     * reused by an unrelated process. Keep a parent link only if that process exists and
     * provably started before the child; otherwise the driver could attribute the wrong
     * ancestry and confine (or follow a cycle through) unrelated processes.
     */
    for (size_t i = 0; err == NO_ERROR && i < count; ++i)
    {
        struct proc *child = &procs[i];
        const struct proc *parent = NULL;

        for (size_t j = 0; child->ppid != 0 && j < count; ++j)
        {
            if (procs[j].pid == child->ppid && j != i)
            {
                parent = &procs[j];
                break;
            }
        }

        if (!parent || !parent->created || !child->created || parent->created > child->created)
        {
            child->ppid = 0;
        }
    }

    if (err == NO_ERROR)
    {
        size_t total = sizeof(st_process_discovery_header_t)
                       + count * sizeof(st_process_discovery_entry_t) + strings;
        unsigned char *blob = calloc(1, total);
        if (!blob)
        {
            err = ERROR_OUTOFMEMORY;
        }
        else
        {
            st_process_discovery_header_t *hdr = (void *)blob;
            st_process_discovery_entry_t *entry = (void *)(hdr + 1);
            unsigned char *str = (unsigned char *)(entry + count);
            SIZE_T offset = 0;

            hdr->NumEntries = count;
            hdr->TotalLength = total;

            for (size_t i = 0; i < count; ++i, ++entry)
            {
                entry->ProcessId = (HANDLE)(ULONG_PTR)procs[i].pid;
                entry->ParentProcessId = (HANDLE)(ULONG_PTR)procs[i].ppid;
                entry->ImageNameOffset = offset;
                entry->ImageNameLength = procs[i].len;
                if (procs[i].len)
                {
                    memcpy(str + offset, procs[i].name, procs[i].len);
                    offset += procs[i].len;
                }
            }

            err = device_ioctl(device, IOCTL_ST_REGISTER_PROCESSES, blob, (DWORD)total, NULL, 0);
            free(blob);
        }
    }

    for (size_t i = 0; i < count; ++i)
    {
        free(procs[i].name);
    }
    free(procs);
    return err;
}

/* Connect to the driver and bring it to the READY state in include mode. */
static DWORD
engage(app_tunnel_t *at)
{
    DWORD err = start_driver();
    if (err != NO_ERROR)
    {
        return err;
    }

    err = ensure_sublayers();
    if (err != NO_ERROR)
    {
        MsgToEventLog(M_ERR, L"app-tunnel: could not create WFP sublayers (0x%08x)", err);
        return err;
    }

    /* The device is exclusive: a second OpenVPN instance using app-tunnel fails here. */
    at->device = CreateFileW(APP_TUNNEL_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                             OPEN_EXISTING, 0, NULL);
    if (at->device == INVALID_HANDLE_VALUE)
    {
        err = GetLastError();
        MsgToEventLog(M_SYSERR, L"app-tunnel: could not open driver device");
        return err;
    }

    SIZE_T state = 0;
    err = device_ioctl(at->device, IOCTL_ST_GET_STATE, NULL, 0, &state, sizeof(state));
    if (err == NO_ERROR && state != ST_DRIVER_STATE_STARTED)
    {
        /* Left over from a previous session that ended without cleanup. */
        err = device_ioctl(at->device, IOCTL_ST_RESET, NULL, 0, NULL, 0);
    }

    if (err == NO_ERROR)
    {
        st_initialize_t init = { .Baseline = app_tunnel_baseline_sublayer,
                                 .Dns = app_tunnel_dns_sublayer,
                                 .TunnelMode = ST_TUNNEL_MODE_INCLUDE };
        err = device_ioctl(at->device, IOCTL_ST_INITIALIZE, &init, sizeof(init), NULL, 0);
    }

    if (err == NO_ERROR)
    {
        err = register_processes(at->device);
    }

    if (err != NO_ERROR)
    {
        MsgToEventLog(M_ERR, L"app-tunnel: driver initialization failed (%lu)", err);
        device_ioctl(at->device, IOCTL_ST_RESET, NULL, 0, NULL, 0);
        CloseHandle(at->device);
        at->device = INVALID_HANDLE_VALUE;
    }
    return err;
}

static DWORD
push_configuration(app_tunnel_t *at)
{
    size_t strings = 0;
    for (size_t i = 0; i < at->num_apps; ++i)
    {
        strings += wcslen(at->apps[i]) * sizeof(WCHAR);
    }

    size_t total = sizeof(st_configuration_header_t)
                   + at->num_apps * sizeof(st_configuration_entry_t) + strings;
    unsigned char *blob = calloc(1, total);
    if (!blob)
    {
        return ERROR_OUTOFMEMORY;
    }

    st_configuration_header_t *hdr = (void *)blob;
    st_configuration_entry_t *entry = (void *)(hdr + 1);
    unsigned char *str = (unsigned char *)(entry + at->num_apps);
    SIZE_T offset = 0;

    hdr->NumEntries = at->num_apps;
    hdr->TotalLength = total;

    for (size_t i = 0; i < at->num_apps; ++i, ++entry)
    {
        size_t len = wcslen(at->apps[i]) * sizeof(WCHAR);
        entry->ImageNameOffset = offset;
        entry->ImageNameLength = (USHORT)len;
        memcpy(str + offset, at->apps[i], len);
        offset += len;
    }

    DWORD err = device_ioctl(at->device, IOCTL_ST_SET_CONFIGURATION, blob, (DWORD)total, NULL, 0);
    free(blob);
    return err;
}

app_tunnel_t *
app_tunnel_new(void)
{
    app_tunnel_t *at = calloc(1, sizeof(*at));
    if (at)
    {
        at->device = INVALID_HANDLE_VALUE;
    }
    return at;
}

DWORD
app_tunnel_add_app(app_tunnel_t *at, const WCHAR *path)
{
    if (at->num_apps == APP_TUNNEL_MAX_APPS)
    {
        return ERROR_TOO_MANY_NAMES;
    }

    WCHAR *device_path = to_device_path(path);
    if (!device_path)
    {
        MsgToEventLog(M_ERR, L"app-tunnel: not an absolute local path: %ls", path);
        return ERROR_BAD_PATHNAME;
    }

    for (size_t i = 0; i < at->num_apps; ++i)
    {
        if (_wcsicmp(at->apps[i], device_path) == 0)
        {
            free(device_path);
            return NO_ERROR;
        }
    }

    if (at->device == INVALID_HANDLE_VALUE)
    {
        DWORD err = engage(at);
        if (err != NO_ERROR)
        {
            free(device_path);
            return err;
        }
    }

    at->apps[at->num_apps++] = device_path;

    DWORD err = push_configuration(at);
    if (err != NO_ERROR)
    {
        free(at->apps[--at->num_apps]);
        MsgToEventLog(M_ERR, L"app-tunnel: could not configure %ls (%lu)", path, err);
    }
    return err;
}

DWORD
app_tunnel_set_addresses(app_tunnel_t *at, const struct in_addr *ipv4, const struct in6_addr *ipv6)
{
    if (at->device == INVALID_HANDLE_VALUE)
    {
        return ERROR_INVALID_STATE;
    }

    /*
     * Include mode only uses the tunnel addresses. The internet addresses are left
     * empty: the driver never redirects included apps away from the tunnel.
     */
    st_ip_addresses_t ips;
    memset(&ips, 0, sizeof(ips));
    ips.TunnelIpv4 = *ipv4;
    ips.TunnelIpv6 = *ipv6;

    return device_ioctl(at->device, IOCTL_ST_REGISTER_IP_ADDRESSES, &ips, sizeof(ips), NULL, 0);
}

void
app_tunnel_close(app_tunnel_t *at)
{
    if (!at)
    {
        return;
    }

    if (at->device != INVALID_HANDLE_VALUE)
    {
        DWORD err = device_ioctl(at->device, IOCTL_ST_RESET, NULL, 0, NULL, 0);
        if (err != NO_ERROR)
        {
            MsgToEventLog(M_ERR, L"app-tunnel: driver reset failed (%lu)", err);
        }
        CloseHandle(at->device);
    }

    for (size_t i = 0; i < at->num_apps; ++i)
    {
        free(at->apps[i]);
    }
    free(at);
}

#else /* ifdef _WIN64 */

/* The openvpn-app-tunnel driver only exists for 64-bit Windows. */

struct app_tunnel
{
    int unused;
};

app_tunnel_t *
app_tunnel_new(void)
{
    return calloc(1, sizeof(app_tunnel_t));
}

DWORD
app_tunnel_add_app(app_tunnel_t *at, const WCHAR *path)
{
    (void)at;
    MsgToEventLog(M_ERR, L"app-tunnel: not supported on 32-bit Windows (%ls)", path);
    return ERROR_NOT_SUPPORTED;
}

DWORD
app_tunnel_set_addresses(app_tunnel_t *at, const struct in_addr *ipv4, const struct in6_addr *ipv6)
{
    (void)at;
    (void)ipv4;
    (void)ipv6;
    return ERROR_NOT_SUPPORTED;
}

void
app_tunnel_close(app_tunnel_t *at)
{
    free(at);
}

#endif /* ifdef _WIN64 */
