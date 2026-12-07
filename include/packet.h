/*
 * packet.h - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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

#ifndef FF_PACKET_H
#define FF_PACKET_H

#include "common.h"

#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sys/socket.h>

typedef struct {
    int family;
    uint8_t l4_proto;
    uint8_t ttl;
    ff_ip_t src_ip;
    ff_ip_t dst_ip;
    uint16_t sport;
    uint16_t dport;
    struct tcphdr *tcph;
    struct udphdr *udph;
    uint8_t *payload;
    size_t payload_len;      /* bytes present in the (possibly truncated)
                                capture */
    size_t payload_wire_len; /* real payload length per IP header */
} ff_pkt_meta_t;

int ff_pkt_parse(uint8_t *pkt_data, size_t pkt_len, ff_pkt_meta_t *meta);
int ff_pkt_build_tcp(uint8_t *buf, size_t buf_sz, const ff_ip_t *src_ip,
                     const ff_ip_t *dst_ip, uint8_t ttl, uint16_t sport_be,
                     uint16_t dport_be, uint32_t seq_be, uint32_t ack_be,
                     int psh, const uint8_t *payload, size_t payload_len);
int ff_pkt_build_udp(uint8_t *buf, size_t buf_sz, const ff_ip_t *src_ip,
                     const ff_ip_t *dst_ip, uint8_t ttl, uint16_t sport_be,
                     uint16_t dport_be, const uint8_t *payload,
                     size_t payload_len);
int ff_pkt_strip_tfo(uint8_t *pkt_data, size_t pkt_len, ff_pkt_meta_t *meta);
uint16_t ff_pkt_ip4_checksum(const void *hdr, size_t hdr_len);
uint16_t ff_pkt_l4_checksum_v4(uint32_t saddr_be, uint32_t daddr_be,
                               uint8_t proto, const void *l4_pkt,
                               size_t l4_len);
uint16_t ff_pkt_l4_checksum_v6(const struct in6_addr *saddr,
                               const struct in6_addr *daddr, uint8_t proto,
                               const void *l4_pkt, size_t l4_len);

#endif /* FF_PACKET_H */
