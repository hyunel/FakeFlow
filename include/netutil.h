/*
 * netutil.h - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
 *
 * Original works Copyright (C) 2025  MikeWang000000
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef FF_NETUTIL_H
#define FF_NETUTIL_H

#include "common.h"

#include <sys/socket.h>

int ff_net_ifname_valid(const char *name);
int ff_net_parse_cidr(const char *str, ff_cidr_t *out);
int ff_net_parse_host(const char *str, ff_cidr_t *arr, size_t *cnt,
                      size_t max_cnt);
int ff_net_parse_mac(const char *str, ff_mac_t *out);
int ff_net_parse_port_range(const char *str, ff_port_range_t *out);
int ff_net_ip_is_private(const ff_ip_t *ip);
void ff_net_ip_to_str(const ff_ip_t *ip, char buf[INET6_ADDRSTRLEN]);
int ff_net_ip_equal(const ff_ip_t *a, const ff_ip_t *b);
int ff_net_cidr_match(const ff_ip_t *ip, const ff_cidr_t *cidr);
int ff_net_cidr_list_match(const ff_ip_t *ip, const ff_cidr_t *list,
                           size_t cnt);
int ff_net_cidr_pair_match(const ff_ip_t *ip1, const ff_ip_t *ip2,
                           const ff_cidr_t *list, size_t cnt);
int ff_net_mac_list_match(const uint8_t mac[6], int has_mac,
                          const ff_mac_t *list, size_t cnt);
int ff_net_port_list_match(uint16_t port, const ff_port_range_t *list,
                           size_t cnt);
int ff_net_port_pair_match(uint16_t p1, uint16_t p2,
                           const ff_port_range_t *list, size_t cnt);
int ff_net_domain_match(const char *host, const char *pattern);
int ff_net_domain_list_match(const char *host,
                             const char patterns[][FF_HOST_MAX], size_t cnt);
void ff_net_rand_seed(uint64_t seed);
uint64_t ff_net_rand_u64(void);
void ff_net_rand_bytes(uint8_t *buf, size_t len);

#endif /* FF_NETUTIL_H */
