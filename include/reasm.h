/*
 * reasm.h - Short-lived TCP ClientHello segment reassembly cache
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

#ifndef FF_REASM_H
#define FF_REASM_H

#include "common.h"

typedef struct {
    ff_ip_t src_ip;
    ff_ip_t dst_ip;
    uint16_t sport;
    uint16_t dport;
} ff_reasm_key_t;

int ff_reasm_setup(size_t max_bytes);
void ff_reasm_cleanup(void);

/*
 * Start buffering a split TLS ClientHello starting at TCP sequence base_seq.
 * Returns 0 on success, -1 on allocation/capacity error.
 */
int ff_reasm_start(const ff_reasm_key_t *key, uint32_t base_seq,
                   size_t expected_len, const uint8_t *data, size_t len);

/*
 * Append a subsequent TCP segment for an active reassembly entry.
 * Returns:
 *   0  - no active entry for this flow
 *   1  - entry updated, still incomplete (need more segments)
 *   2  - entry ready (reached expected_len or cap); *out_buf / *out_len valid
 *        until next ff_reasm_* call; caller should call ff_reasm_drop() after
 *        parsing.
 */
int ff_reasm_feed(const ff_reasm_key_t *key, uint32_t seq, const uint8_t *data,
                  size_t len, const uint8_t **out_buf, size_t *out_len);

void ff_reasm_drop(const ff_reasm_key_t *key);

#endif /* FF_REASM_H */
