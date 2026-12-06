/*
 * flow.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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

#define _GNU_SOURCE
#include "flow.h"

#include <stdlib.h>
#include <string.h>

#include "netutil.h"

#define PEER_BUCKETS 512
#define PEER_WAY     4
#define FLOW_BUCKETS 4096
#define FLOW_WAY     4
#define FLOW_EXPIRE  120

typedef struct {
    int in_use;
    ff_ip_t ip;
    uint8_t hwaddr[8];
    uint8_t halen;
    time_t last_seen;
} peer_entry_t;

static peer_entry_t *g_peers = NULL;
static ff_flow_entry_t *g_flows = NULL;

static time_t mono_sec(void)
{
    struct timespec ts;
#ifdef CLOCK_MONOTONIC_COARSE
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return ts.tv_sec;
}

static uint32_t fnv1a_acc(uint32_t h, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *) data;
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619U;
    }
    return h;
}

static uint32_t hash_ip(const ff_ip_t *ip)
{
    if (ip->family == AF_INET) {
        return fnv1a_acc(2166136261U, &ip->u.v4, sizeof(ip->u.v4));
    }
    return fnv1a_acc(2166136261U, &ip->u.v6, sizeof(ip->u.v6));
}

static int ip_cmp(const ff_ip_t *a, const ff_ip_t *b)
{
    if (a->family != b->family) {
        return a->family - b->family;
    }
    if (a->family == AF_INET) {
        return memcmp(&a->u.v4, &b->u.v4, sizeof(a->u.v4));
    }
    return memcmp(&a->u.v6, &b->u.v6, sizeof(a->u.v6));
}

int ff_flow_setup(void)
{
    ff_flow_cleanup();
    g_peers = calloc(PEER_BUCKETS * PEER_WAY, sizeof(*g_peers));
    g_flows = calloc(FLOW_BUCKETS * FLOW_WAY, sizeof(*g_flows));
    if (!g_peers || !g_flows) {
        ff_flow_cleanup();
        return -1;
    }
    return 0;
}

void ff_flow_cleanup(void)
{
    free(g_peers);
    free(g_flows);
    g_peers = NULL;
    g_flows = NULL;
}

void ff_flow_peer_put(const ff_ip_t *ip, const uint8_t hwaddr[8],
                      uint8_t halen)
{
    size_t i;
    time_t now;
    peer_entry_t *base, *victim;

    if (!g_peers || !ip || halen > 8) {
        return;
    }

    now = mono_sec();
    base = &g_peers[(hash_ip(ip) & (PEER_BUCKETS - 1)) * PEER_WAY];
    victim = &base[0];

    for (i = 0; i < PEER_WAY; i++) {
        if (base[i].in_use && ff_net_ip_equal(&base[i].ip, ip)) {
            memset(base[i].hwaddr, 0, 8);
            if (halen > 0 && hwaddr) {
                memcpy(base[i].hwaddr, hwaddr, halen);
            }
            base[i].halen = halen;
            base[i].last_seen = now;
            return;
        }
        if (!base[i].in_use ||
            (victim->in_use && base[i].last_seen < victim->last_seen)) {
            victim = &base[i];
        }
    }

    victim->in_use = 1;
    victim->ip = *ip;
    memset(victim->hwaddr, 0, 8);
    if (halen > 0 && hwaddr) {
        memcpy(victim->hwaddr, hwaddr, halen);
    }
    victim->halen = halen;
    victim->last_seen = now;
}

int ff_flow_peer_get(const ff_ip_t *ip, uint8_t hwaddr_out[8],
                     uint8_t *halen_out)
{
    size_t i;
    peer_entry_t *base;

    if (!g_peers || !ip) {
        return -1;
    }

    base = &g_peers[(hash_ip(ip) & (PEER_BUCKETS - 1)) * PEER_WAY];
    for (i = 0; i < PEER_WAY; i++) {
        if (base[i].in_use && ff_net_ip_equal(&base[i].ip, ip)) {
            if (hwaddr_out) {
                memcpy(hwaddr_out, base[i].hwaddr, 8);
            }
            if (halen_out) {
                *halen_out = base[i].halen;
            }
            return 0;
        }
    }
    return -1;
}

void ff_flow_make_key(uint8_t l4_proto, const ff_ip_t *src_ip, uint16_t sport,
                      const ff_ip_t *dst_ip, uint16_t dport,
                      ff_flow_key_t *out)
{
    memset(out, 0, sizeof(*out));
    out->l4_proto = l4_proto;
    int cmp = ip_cmp(src_ip, dst_ip);
    if (cmp < 0 || (cmp == 0 && sport <= dport)) {
        out->ip_a = *src_ip;
        out->port_a = sport;
        out->ip_b = *dst_ip;
        out->port_b = dport;
    } else {
        out->ip_a = *dst_ip;
        out->port_a = dport;
        out->ip_b = *src_ip;
        out->port_b = sport;
    }
}

static int key_equal(const ff_flow_key_t *a, const ff_flow_key_t *b)
{
    return a->l4_proto == b->l4_proto && a->port_a == b->port_a &&
           a->port_b == b->port_b && ff_net_ip_equal(&a->ip_a, &b->ip_a) &&
           ff_net_ip_equal(&a->ip_b, &b->ip_b);
}

static size_t bucket_of(const ff_flow_key_t *key)
{
    uint32_t h = 2166136261U;
    h = (h ^ key->l4_proto) * 16777619U;
    if (key->ip_a.family == AF_INET) {
        h = fnv1a_acc(h, &key->ip_a.u.v4, sizeof(key->ip_a.u.v4));
        h = fnv1a_acc(h, &key->ip_b.u.v4, sizeof(key->ip_b.u.v4));
    } else {
        h = fnv1a_acc(h, &key->ip_a.u.v6, sizeof(key->ip_a.u.v6));
        h = fnv1a_acc(h, &key->ip_b.u.v6, sizeof(key->ip_b.u.v6));
    }
    uint32_t ports = ((uint32_t) key->port_a << 16) | key->port_b;
    h = fnv1a_acc(h, &ports, sizeof(ports));
    return (size_t) (h & (FLOW_BUCKETS - 1));
}

static void reset_flow_entry(ff_flow_entry_t *e, const ff_flow_key_t *key,
                             time_t now)
{
    memset(e, 0, sizeof(*e));
    e->in_use = 1;
    e->key = *key;
    e->rule_idx = -1;
    e->decoy_idx = -1;
    e->last_seen = now;
}

ff_flow_entry_t *ff_flow_lookup(const ff_flow_key_t *key)
{
    if (!g_flows || !key) {
        return NULL;
    }
    time_t now = mono_sec();
    ff_flow_entry_t *base = &g_flows[bucket_of(key) * FLOW_WAY];
    size_t i;

    for (i = 0; i < FLOW_WAY; i++) {
        if (base[i].in_use && key_equal(&base[i].key, key)) {
            if (now - base[i].last_seen > FLOW_EXPIRE) {
                base[i].in_use = 0;
                return NULL;
            }
            base[i].last_seen = now;
            return &base[i];
        }
    }
    return NULL;
}

ff_flow_entry_t *ff_flow_get_or_create(const ff_flow_key_t *key)
{
    if (!g_flows || !key) {
        return NULL;
    }
    time_t now = mono_sec();
    ff_flow_entry_t *base = &g_flows[bucket_of(key) * FLOW_WAY];
    ff_flow_entry_t *victim = &base[0];
    size_t i;

    for (i = 0; i < FLOW_WAY; i++) {
        if (base[i].in_use && key_equal(&base[i].key, key)) {
            if (now - base[i].last_seen > FLOW_EXPIRE) {
                reset_flow_entry(&base[i], key, now);
            } else {
                base[i].last_seen = now;
            }
            return &base[i];
        }
        if (!base[i].in_use ||
            (victim->in_use && base[i].last_seen < victim->last_seen)) {
            victim = &base[i];
        }
    }

    reset_flow_entry(victim, key, now);
    return victim;
}
