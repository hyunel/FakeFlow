/*
 * flow.h - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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

#ifndef FF_FLOW_H
#define FF_FLOW_H

#include "common.h"

#include <time.h>

typedef enum {
    FF_FLOW_NEW = 0,
    FF_FLOW_INJECTED = 1,
    FF_FLOW_SKIPPED = 2
} ff_flow_state_t;

typedef struct {
    uint8_t l4_proto;
    ff_ip_t ip_a;
    uint16_t port_a;
    ff_ip_t ip_b;
    uint16_t port_b;
} ff_flow_key_t;

typedef struct {
    int in_use;
    ff_flow_key_t key;
    ff_flow_state_t state;
    ff_dir_t direction;
    ff_ip_t cli_ip;
    ff_ip_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint8_t src_mac[6];
    uint8_t has_mac;
    int rule_idx;
    int decoy_idx;
    uint32_t decoys_sent;
    time_t last_seen;
} ff_flow_entry_t;

int ff_flow_setup(void);
void ff_flow_cleanup(void);

/* WAN remote IP -> upstream next-hop L2 address cache */
void ff_flow_peer_put(const ff_ip_t *ip, const uint8_t hwaddr[8],
                      uint8_t halen);
int ff_flow_peer_get(const ff_ip_t *ip, uint8_t hwaddr_out[8],
                     uint8_t *halen_out);

void ff_flow_make_key(uint8_t l4_proto, const ff_ip_t *src_ip, uint16_t sport,
                      const ff_ip_t *dst_ip, uint16_t dport,
                      ff_flow_key_t *out);
ff_flow_entry_t *ff_flow_get_or_create(const ff_flow_key_t *key);
ff_flow_entry_t *ff_flow_lookup(const ff_flow_key_t *key);

#endif /* FF_FLOW_H */
