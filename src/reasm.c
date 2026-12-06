/*
 * reasm.c - Short-lived TCP ClientHello segment reassembly cache
 *
 * Replaces the full-connection userspace flow table (now delegated to kernel
 * conntrack via ct mark). Only holds flows currently mid-ClientHello for <=
 * 3s.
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
#include "reasm.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "netutil.h"

#define REASM_BUCKETS 128
#define REASM_WAY     2
#define REASM_EXPIRE  3 /* seconds */

typedef struct {
    int in_use;
    ff_reasm_key_t key;
    uint32_t base_seq;
    size_t expected_len;
    size_t filled_len;
    time_t ts;
    uint8_t *buf;
} reasm_slot_t;

static reasm_slot_t *g_slots = NULL;
static uint8_t *g_pool = NULL;
static size_t g_cap = 0;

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

static uint32_t fnv1a(uint32_t h, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *) data;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619U;
    }
    return h;
}

static size_t bucket_of(const ff_reasm_key_t *k)
{
    uint32_t h = 2166136261U;
    if (k->src_ip.family == AF_INET) {
        h = fnv1a(h, &k->src_ip.u.v4, sizeof(k->src_ip.u.v4));
        h = fnv1a(h, &k->dst_ip.u.v4, sizeof(k->dst_ip.u.v4));
    } else {
        h = fnv1a(h, &k->src_ip.u.v6, sizeof(k->src_ip.u.v6));
        h = fnv1a(h, &k->dst_ip.u.v6, sizeof(k->dst_ip.u.v6));
    }
    uint32_t ports = ((uint32_t) k->sport << 16) | k->dport;
    h = fnv1a(h, &ports, sizeof(ports));
    return (size_t) (h & (REASM_BUCKETS - 1));
}

static int key_eq(const ff_reasm_key_t *a, const ff_reasm_key_t *b)
{
    return a->sport == b->sport && a->dport == b->dport &&
           ff_net_ip_equal(&a->src_ip, &b->src_ip) &&
           ff_net_ip_equal(&a->dst_ip, &b->dst_ip);
}

int ff_reasm_setup(size_t max_bytes)
{
    ff_reasm_cleanup();
    if (max_bytes < 512) {
        max_bytes = 512;
    }
    size_t total = REASM_BUCKETS * REASM_WAY;
    g_slots = calloc(total, sizeof(*g_slots));
    g_pool = calloc(total, max_bytes);
    if (!g_slots || !g_pool) {
        ff_reasm_cleanup();
        return -1;
    }
    g_cap = max_bytes;
    for (size_t i = 0; i < total; i++) {
        g_slots[i].buf = g_pool + i * max_bytes;
    }
    return 0;
}

void ff_reasm_cleanup(void)
{
    free(g_slots);
    free(g_pool);
    g_slots = NULL;
    g_pool = NULL;
    g_cap = 0;
}

int ff_reasm_start(const ff_reasm_key_t *key, uint32_t base_seq,
                   size_t expected_len, const uint8_t *data, size_t len)
{
    if (!g_slots || !key || !data || len == 0) {
        return -1;
    }
    time_t now = mono_sec();
    reasm_slot_t *base = &g_slots[bucket_of(key) * REASM_WAY];
    reasm_slot_t *slot = &base[0];

    for (size_t i = 0; i < REASM_WAY; i++) {
        if (base[i].in_use && key_eq(&base[i].key, key)) {
            slot = &base[i];
            break;
        }
        if (!base[i].in_use || (now - base[i].ts > REASM_EXPIRE) ||
            (slot->in_use && base[i].ts < slot->ts)) {
            slot = &base[i];
        }
    }

    size_t cap_expected = expected_len > g_cap ? g_cap : expected_len;
    size_t copy = len > cap_expected ? cap_expected : len;
    slot->in_use = 1;
    slot->key = *key;
    slot->base_seq = base_seq;
    slot->expected_len = cap_expected;
    slot->filled_len = copy;
    slot->ts = now;
    memcpy(slot->buf, data, copy);
    return 0;
}

int ff_reasm_feed(const ff_reasm_key_t *key, uint32_t seq, const uint8_t *data,
                  size_t len, const uint8_t **out_buf, size_t *out_len)
{
    if (!g_slots || !key || !data || len == 0) {
        return 0;
    }
    time_t now = mono_sec();
    reasm_slot_t *base = &g_slots[bucket_of(key) * REASM_WAY];

    for (size_t i = 0; i < REASM_WAY; i++) {
        reasm_slot_t *s = &base[i];
        if (!s->in_use || !key_eq(&s->key, key)) {
            continue;
        }
        if (now - s->ts > REASM_EXPIRE) {
            s->in_use = 0;
            return 0;
        }
        /* Sequence offset relative to base_seq (handles 32-bit wraparound) */
        int32_t diff = (int32_t) (seq - s->base_seq);
        if (diff < 0) {
            /* Retransmission before base_seq; skip overlap safely */
            size_t skip = (size_t) (uint32_t) (s->base_seq - seq);
            if (skip >= len) {
                return 1;
            }
            data += skip;
            len -= skip;
            diff = 0;
        }
        size_t off = (size_t) diff;
        if (off > s->filled_len) {
            /* Gap: wait for missing segment unless beyond buffer */
            return 1;
        }
        if (off < s->expected_len) {
            size_t avail = s->expected_len - off;
            size_t copy = len > avail ? avail : len;
            memcpy(s->buf + off, data, copy);
            if (off + copy > s->filled_len) {
                s->filled_len = off + copy;
            }
        }
        s->ts = now;
        if (s->filled_len >= s->expected_len) {
            if (out_buf) {
                *out_buf = s->buf;
            }
            if (out_len) {
                *out_len = s->filled_len;
            }
            return 2;
        }
        return 1;
    }
    return 0;
}

void ff_reasm_drop(const ff_reasm_key_t *key)
{
    if (!g_slots || !key) {
        return;
    }
    reasm_slot_t *base = &g_slots[bucket_of(key) * REASM_WAY];
    for (size_t i = 0; i < REASM_WAY; i++) {
        if (base[i].in_use && key_eq(&base[i].key, key)) {
            base[i].in_use = 0;
            return;
        }
    }
}
