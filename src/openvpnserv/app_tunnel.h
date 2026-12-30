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

#ifndef APP_TUNNEL_H
#define APP_TUNNEL_H

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>

/*
 * Client for the openvpn-app-tunnel kernel driver (include mode).
 *
 * One session per OpenVPN client process. The session engages the driver when the
 * first application is added and keeps the configured applications confined to the
 * tunnel until app_tunnel_close().
 */
typedef struct app_tunnel app_tunnel_t;

/* Allocate an idle session. Returns NULL on allocation failure. */
app_tunnel_t *app_tunnel_new(void);

/*
 * Add an application by absolute Win32 path and push the configuration to the driver,
 * connecting to and initializing the driver on first use.
 */
DWORD app_tunnel_add_app(app_tunnel_t *at, const WCHAR *path);

/* Register tunnel addresses; pass zeroed addresses when the tunnel is down. */
DWORD app_tunnel_set_addresses(app_tunnel_t *at, const struct in_addr *ipv4,
                               const struct in6_addr *ipv6);

/* Stop enforcement, reset the driver and free the session. Accepts NULL. */
void app_tunnel_close(app_tunnel_t *at);

#endif /* APP_TUNNEL_H */
