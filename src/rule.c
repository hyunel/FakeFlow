/*
 * rule.c - FakeFlow layered policy evaluator (early & payload stages)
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

    for (size_t i = 0; i < n; i++) {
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
    const ff_ip_t *peer_ip = (ctx->direction == FF_DIR_INBOUND) ? &ctx->src_ip
                                                                : &ctx->dst_ip;
    uint32_t h = sticky_hash(peer_ip, ctx->dst_port);
    return rule->decoy_indices[h % rule->decoy_cnt];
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
    if (r->any_ip_cnt && !ff_net_cidr_pair_match(&ctx->src_ip, &ctx->dst_ip,
                                                 r->any_ips, r->any_ip_cnt)) {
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
        !ff_net_port_pair_match(ctx->src_port, ctx->dst_port, r->any_ports,
                                r->any_port_cnt)) {
        return 0;
    }
    return 1;
}

void ff_rule_eval_early(const ff_config_t *cfg, const ff_match_ctx_t *ctx,
                        ff_decision_t *out)
{
    memset(out, 0, sizeof(*out));
    out->rule_idx = -1;
    out->decoy_idx = -1;

    for (size_t i = 0; i < cfg->early_rule_cnt; i++) {
        const ff_rule_t *r = &cfg->early_rules[i];
        if (!match_l3_l4(r, ctx)) {
            continue;
        }
        out->matched = 1;
        out->rule_idx = (int) i;
        out->decoy_idx = ff_rule_pick_decoy(r, ctx);
        return;
    }
}

void ff_rule_eval_payload(const ff_config_t *cfg, const ff_match_ctx_t *ctx,
                          ff_decision_t *out)
{
    memset(out, 0, sizeof(*out));
    out->rule_idx = -1;
    out->decoy_idx = -1;

    for (size_t i = 0; i < cfg->payload_rule_cnt; i++) {
        const ff_rule_t *r = &cfg->payload_rules[i];
        if (!match_l3_l4(r, ctx)) {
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
                    ctx->l7.domain, (const char(*)[FF_HOST_MAX]) r->domains,
                    r->domain_cnt)) {
                continue;
            }
        }
        out->matched = 1;
        out->rule_idx = (int) i;
        out->decoy_idx = ff_rule_pick_decoy(r, ctx);
        return;
    }
}
