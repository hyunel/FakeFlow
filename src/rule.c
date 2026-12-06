/*
 * rule.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "rule.h"

#include <string.h>

#include "netutil.h"

static uint32_t sticky_hash(const ff_ip_t *ip, uint16_t port)
{
    const uint8_t *p = (ip->family == AF_INET) ? (const uint8_t *) &ip->u.v4
                                               : ip->u.v6.s6_addr;
    size_t n = (ip->family == AF_INET) ? sizeof(ip->u.v4) : sizeof(ip->u.v6);
    uint32_t h = 2166136261U;
    size_t i;

    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619U;
    }
    h ^= (uint8_t) (port >> 8);
    h *= 16777619U;
    h ^= (uint8_t) (port & 0xFFU);
    h *= 16777619U;
    return h;
}

int ff_rule_pick_decoy(const ff_rule_t *rule, const ff_match_ctx_t *ctx)
{
    if (!rule || rule->decoy_cnt == 0) {
        return -1;
    }
    if (rule->decoy_cnt == 1 || !ctx) {
        return rule->decoy_indices[0];
    }
    /* Sticky per-endpoint selection: same peer IP + service port always gets
     * same decoy */
    const ff_ip_t *peer_ip = (ctx->direction == FF_DIR_INBOUND) ? &ctx->src_ip
                                                                : &ctx->dst_ip;
    uint32_t h = sticky_hash(peer_ip, ctx->dst_port);
    return rule->decoy_indices[h % rule->decoy_cnt];
}

static int rule_needs_l7(const ff_rule_t *r)
{
    return (r->proto_mask != 0 && r->proto_mask != FF_PROTO_ANY) ||
           r->domain_cnt > 0;
}

static int match_l3_l4(const ff_rule_t *r, const ff_match_ctx_t *ctx)
{
    if (r->l4 != FF_L4_ANY && r->l4 != ctx->l4) {
        return 0;
    }
    if (r->direction != FF_DIR_BOTH && (r->direction & ctx->direction) == 0) {
        return 0;
    }
    if (r->src_ip_cnt &&
        !ff_net_cidr_list_match(&ctx->src_ip, r->src_ips, r->src_ip_cnt)) {
        return 0;
    }
    if (r->dst_ip_cnt &&
        !ff_net_cidr_list_match(&ctx->dst_ip, r->dst_ips, r->dst_ip_cnt)) {
        return 0;
    }
    if (r->any_ip_cnt &&
        !ff_net_cidr_list_match(&ctx->src_ip, r->any_ips, r->any_ip_cnt) &&
        !ff_net_cidr_list_match(&ctx->dst_ip, r->any_ips, r->any_ip_cnt)) {
        return 0;
    }
    if (r->mac_cnt &&
        !ff_net_mac_list_match(ctx->mac, ctx->has_mac, r->macs, r->mac_cnt)) {
        return 0;
    }
    if (r->src_port_cnt && !ff_net_port_list_match(ctx->src_port, r->src_ports,
                                                   r->src_port_cnt)) {
        return 0;
    }
    if (r->dst_port_cnt && !ff_net_port_list_match(ctx->dst_port, r->dst_ports,
                                                   r->dst_port_cnt)) {
        return 0;
    }
    if (r->any_port_cnt &&
        !ff_net_port_list_match(ctx->src_port, r->any_ports,
                                r->any_port_cnt) &&
        !ff_net_port_list_match(ctx->dst_port, r->any_ports,
                                r->any_port_cnt)) {
        return 0;
    }
    return 1;
}

void ff_rule_eval(const ff_config_t *cfg, const ff_match_ctx_t *ctx,
                  ff_eval_phase_t phase, ff_decision_t *out)
{
    size_t i;
    int deferred_bypass = 0;
    int deferred_obfuscate = 0;

    memset(out, 0, sizeof(*out));
    out->rule_idx = -1;
    out->decoy_idx = -1;
    out->action = FF_ACTION_BYPASS;

    for (i = 0; i < cfg->rule_cnt; i++) {
        const ff_rule_t *r = &cfg->rules[i];
        if (!match_l3_l4(r, ctx)) {
            continue;
        }

        if (phase == FF_PHASE_HANDSHAKE) {
            if (r->trigger == FF_TRIGGER_PAYLOAD) {
                continue;
            }
            if (r->trigger == FF_TRIGGER_AUTO) {
                if (rule_needs_l7(r)) {
                    if (r->action == FF_ACTION_BYPASS) {
                        deferred_bypass = 1;
                    } else {
                        deferred_obfuscate = 1;
                    }
                    continue;
                }
                /* Defer only if an earlier L7 rule could yield a conflicting
                 * action */
                if ((r->action == FF_ACTION_OBFUSCATE && deferred_bypass) ||
                    (r->action == FF_ACTION_BYPASS && deferred_obfuscate)) {
                    return;
                }
            }
        } else {
            if (r->trigger == FF_TRIGGER_HANDSHAKE) {
                continue;
            }
            if (r->proto_mask != 0 && r->proto_mask != FF_PROTO_ANY) {
                if (!ctx->has_l7 || (ctx->l7.proto & r->proto_mask) == 0) {
                    continue;
                }
            }
            if (r->domain_cnt > 0) {
                if (!ctx->has_l7 ||
                    !ff_net_domain_list_match(
                        ctx->l7.domain,
                        (const char(*)[FF_HOST_MAX]) r->domains,
                        r->domain_cnt)) {
                    continue;
                }
            }
        }

        out->matched = 1;
        out->rule_idx = (int) i;
        out->action = r->action;
        if (r->action == FF_ACTION_OBFUSCATE) {
            out->decoy_idx = ff_rule_pick_decoy(r, ctx);
        }
        return;
    }
}
