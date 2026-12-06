/*
 * rule.h - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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

#ifndef FF_RULE_H
#define FF_RULE_H

#include "common.h"
#include "proto.h"

typedef enum {
    FF_PHASE_HANDSHAKE = 0,
    FF_PHASE_PAYLOAD = 1
} ff_eval_phase_t;

typedef struct {
    ff_l4_t l4;
    ff_dir_t direction;
    ff_ip_t src_ip;
    ff_ip_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t mac[6];
    int has_mac;
    ff_l7_info_t l7;
    int has_l7;
} ff_match_ctx_t;

typedef struct {
    int matched;
    int rule_idx;
    int decoy_idx;
} ff_decision_t;

int ff_rule_needs_l7(const ff_rule_t *r);
void ff_rule_eval(const ff_config_t *cfg, const ff_match_ctx_t *ctx,
                  ff_eval_phase_t phase, ff_decision_t *out);
int ff_rule_pick_decoy(const ff_rule_t *rule, const ff_match_ctx_t *ctx);

#endif /* FF_RULE_H */
