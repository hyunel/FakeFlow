/*
 * proto.h - FakeFlow L7 protocol classifier & domain extractor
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

#ifndef FF_PROTO_H
#define FF_PROTO_H

#include "common.h"

typedef struct {
    uint32_t proto;
    char domain[FF_HOST_MAX];
    int need_more;       /* 1 when TLS ClientHello is split across segments */
    size_t expected_len; /* Total TLS record bytes (5 + record_len) */
} ff_l7_info_t;

void ff_proto_detect(ff_l4_t l4, const uint8_t *payload, size_t len,
                     ff_l7_info_t *out);
uint32_t ff_proto_from_name(const char *name);
const char *ff_proto_to_name(uint32_t proto_bit);
int ff_proto_extract_http_host(const uint8_t *data, size_t len, char *host_out,
                               size_t host_sz);
int ff_proto_extract_tls_sni(const uint8_t *data, size_t len, char *sni_out,
                             size_t sni_sz);

#endif /* FF_PROTO_H */
