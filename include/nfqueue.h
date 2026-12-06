/*
 * nfqueue.h - FakeFlow libmnl-based NFQUEUE + conntrack integration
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

#ifndef FF_NFQUEUE_H
#define FF_NFQUEUE_H

#include "common.h"

typedef struct {
    ff_ip_t src_ip;
    ff_ip_t dst_ip;
    uint16_t sport;
    uint16_t dport;
    int valid;
} ff_ct_tuple_t;

typedef struct {
    uint32_t pkt_id;
    uint8_t hook;
    uint32_t iif;
    uint32_t oif;
    uint32_t ctinfo;
    int has_ct;
    int is_reply;
    ff_ct_tuple_t ct_orig;
    ff_ct_tuple_t ct_reply;
    uint8_t *pkt_data;
    size_t pkt_len;
} ff_nfq_pkt_t;

typedef struct {
    int verdict;
    int set_ct_done;
    int modified;
} ff_verdict_t;

typedef void (*ff_accept_now_fn)(void *arg, int set_ct_done);

int ff_nfq_setup(void);
void ff_nfq_cleanup(void);
int ff_nfq_loop(void);

#endif /* FF_NFQUEUE_H */
