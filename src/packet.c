/*
 * packet.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "packet.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <string.h>

#include "netutil.h"

static uint32_t csum_add(uint32_t sum, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *) buf;
    while (len >= 2) {
        sum += ((uint32_t) p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (uint32_t) p[0] << 8;
    }
    return sum;
}

static uint16_t csum_finish(uint32_t sum)
{
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return htons((uint16_t) (~sum & 0xFFFFU));
}

uint16_t ff_pkt_ip4_checksum(const void *hdr, size_t hdr_len)
{
    return csum_finish(csum_add(0, hdr, hdr_len));
}

uint16_t ff_pkt_l4_checksum_v4(uint32_t saddr_be, uint32_t daddr_be,
                               uint8_t proto, const void *l4_pkt,
                               size_t l4_len)
{
    uint8_t pseudo[12];
    memcpy(pseudo, &saddr_be, 4);
    memcpy(pseudo + 4, &daddr_be, 4);
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10] = (uint8_t) ((l4_len >> 8) & 0xFFU);
    pseudo[11] = (uint8_t) (l4_len & 0xFFU);

    uint32_t sum = csum_add(0, pseudo, sizeof(pseudo));
    sum = csum_add(sum, l4_pkt, l4_len);
    uint16_t res = csum_finish(sum);
    if (proto == IPPROTO_UDP && res == 0) {
        return 0xFFFFU;
    }
    return res;
}

uint16_t ff_pkt_l4_checksum_v6(const struct in6_addr *saddr,
                               const struct in6_addr *daddr, uint8_t proto,
                               const void *l4_pkt, size_t l4_len)
{
    uint8_t pseudo[40];
    uint32_t len_be = htonl((uint32_t) l4_len);

    memcpy(pseudo, saddr, 16);
    memcpy(pseudo + 16, daddr, 16);
    memcpy(pseudo + 32, &len_be, 4);
    pseudo[36] = 0;
    pseudo[37] = 0;
    pseudo[38] = 0;
    pseudo[39] = proto;

    uint32_t sum = csum_add(0, pseudo, sizeof(pseudo));
    sum = csum_add(sum, l4_pkt, l4_len);
    uint16_t res = csum_finish(sum);
    if (proto == IPPROTO_UDP && res == 0) {
        return 0xFFFFU;
    }
    return res;
}

int ff_pkt_parse(uint8_t *pkt_data, size_t pkt_len, ff_pkt_meta_t *meta)
{
    size_t l3_len;
    size_t ip_len = 0; /* datagram length per IP header (0 = unknown) */
    uint8_t version;

    if (!pkt_data || !meta || pkt_len < 1) {
        return -1;
    }

    version = pkt_data[0] >> 4;
    if (version == 4) {
        if (pkt_len < sizeof(struct iphdr)) {
            return -1;
        }
        struct iphdr *iph = (struct iphdr *) pkt_data;
        if ((ntohs(iph->frag_off) & 0x1FFFU) != 0) {
            return -1; /* Non-first IPv4 fragment has no L4 header */
        }
        l3_len = (size_t) iph->ihl * 4;
        uint16_t tot_len = ntohs(iph->tot_len);
        if (l3_len < sizeof(struct iphdr) || pkt_len < l3_len ||
            (tot_len != 0 && tot_len < l3_len)) {
            return -1;
        }
        if (tot_len != 0 && tot_len < pkt_len) {
            pkt_len = tot_len; /* Strip trailing L2 padding */
        }
        ip_len = tot_len;
        meta->family = AF_INET;
        meta->l4_proto = iph->protocol;
        meta->ttl = iph->ttl;
        meta->src_ip.family = AF_INET;
        meta->src_ip.u.v4.s_addr = iph->saddr;
        meta->dst_ip.family = AF_INET;
        meta->dst_ip.u.v4.s_addr = iph->daddr;
    } else if (version == 6) {
        if (pkt_len < sizeof(struct ip6_hdr)) {
            return -1;
        }
        struct ip6_hdr *ip6 = (struct ip6_hdr *) pkt_data;
        l3_len = sizeof(struct ip6_hdr);
        uint16_t plen6 = ntohs(ip6->ip6_plen);
        if (plen6 != 0) {
            size_t tot_len = l3_len + plen6;
            if (tot_len < pkt_len) {
                pkt_len = tot_len;
            }
            ip_len = tot_len;
        }
        uint8_t nxt = ip6->ip6_nxt;
        int ext_hops = 0;
        while ((nxt == IPPROTO_HOPOPTS || nxt == IPPROTO_ROUTING ||
                nxt == IPPROTO_FRAGMENT || nxt == IPPROTO_DSTOPTS) &&
               ext_hops < 6) {
            if (nxt == IPPROTO_FRAGMENT) {
                if (pkt_len < l3_len + 8) {
                    return -1;
                }
                const uint8_t *fh = pkt_data + l3_len;
                uint16_t foff = (uint16_t) (((uint16_t) fh[2] << 8) | fh[3]);
                if ((foff & 0xFFF8U) != 0) {
                    return -1; /* Non-first IPv6 fragment */
                }
                nxt = fh[0];
                l3_len += 8;
            } else {
                if (pkt_len < l3_len + 8) {
                    return -1;
                }
                const uint8_t *eh = pkt_data + l3_len;
                size_t elen = ((size_t) eh[1] + 1U) * 8U;
                if (pkt_len < l3_len + elen) {
                    return -1;
                }
                nxt = eh[0];
                l3_len += elen;
            }
            ext_hops++;
        }
        meta->family = AF_INET6;
        meta->l4_proto = nxt;
        meta->ttl = ip6->ip6_hlim;
        meta->src_ip.family = AF_INET6;
        meta->src_ip.u.v6 = ip6->ip6_src;
        meta->dst_ip.family = AF_INET6;
        meta->dst_ip.u.v6 = ip6->ip6_dst;
    } else {
        return -1;
    }

    if (meta->l4_proto == IPPROTO_TCP) {
        if (pkt_len < l3_len + sizeof(struct tcphdr)) {
            return -1;
        }
        struct tcphdr *tcph = (struct tcphdr *) (pkt_data + l3_len);
        size_t l4_len = (size_t) tcph->doff * 4;
        if (l4_len < sizeof(struct tcphdr) || pkt_len < l3_len + l4_len) {
            return -1;
        }
        meta->tcph = tcph;
        meta->udph = NULL;
        meta->sport = ntohs(tcph->source);
        meta->dport = ntohs(tcph->dest);
        meta->payload = pkt_data + l3_len + l4_len;
        meta->payload_len = pkt_len - l3_len - l4_len;
        /* NFQUEUE copy range may truncate GSO/GRO packets */
        meta->payload_wire_len = ip_len > pkt_len ? ip_len - l3_len - l4_len
                                                  : meta->payload_len;
        return 0;
    }

    if (meta->l4_proto == IPPROTO_UDP) {
        if (pkt_len < l3_len + sizeof(struct udphdr)) {
            return -1;
        }
        struct udphdr *udph = (struct udphdr *) (pkt_data + l3_len);
        uint16_t ulen = ntohs(udph->len);
        if (ulen < sizeof(struct udphdr)) {
            return -1;
        }
        if (l3_len + ulen < pkt_len) {
            pkt_len = l3_len + ulen;
        }
        meta->tcph = NULL;
        meta->udph = udph;
        meta->sport = ntohs(udph->source);
        meta->dport = ntohs(udph->dest);
        meta->payload = pkt_data + l3_len + sizeof(struct udphdr);
        meta->payload_len = pkt_len - l3_len - sizeof(struct udphdr);
        meta->payload_wire_len = meta->payload_len;
        return 0;
    }

    return -1;
}

static int fill_l3_header(uint8_t *buf, size_t buf_sz, const ff_ip_t *src_ip,
                          const ff_ip_t *dst_ip, uint8_t ttl, uint8_t proto,
                          size_t l4_total_len, size_t *l3_len_out)
{
    if (src_ip->family != dst_ip->family) {
        return -1;
    }

    if (src_ip->family == AF_INET) {
        size_t tot = sizeof(struct iphdr) + l4_total_len;
        if (buf_sz < tot || tot > 65535) {
            return -1;
        }
        struct iphdr *iph = (struct iphdr *) buf;
        memset(iph, 0, sizeof(*iph));
        iph->version = 4;
        iph->ihl = sizeof(*iph) / 4;
        iph->tot_len = htons((uint16_t) tot);
        iph->id = (uint16_t) (ff_net_rand_u64() & 0xFFFFU);
        iph->frag_off = htons(1U << 14); /* DF */
        iph->ttl = ttl;
        iph->protocol = proto;
        iph->saddr = src_ip->u.v4.s_addr;
        iph->daddr = dst_ip->u.v4.s_addr;
        iph->check = ff_pkt_ip4_checksum(iph, sizeof(*iph));
        *l3_len_out = sizeof(*iph);
        return 0;
    }

    if (src_ip->family == AF_INET6) {
        size_t tot = sizeof(struct ip6_hdr) + l4_total_len;
        if (buf_sz < tot || l4_total_len > 65535) {
            return -1;
        }
        struct ip6_hdr *ip6 = (struct ip6_hdr *) buf;
        memset(ip6, 0, sizeof(*ip6));
        ip6->ip6_flow = htonl(6U << 28);
        ip6->ip6_plen = htons((uint16_t) l4_total_len);
        ip6->ip6_nxt = proto;
        ip6->ip6_hops = ttl;
        ip6->ip6_src = src_ip->u.v6;
        ip6->ip6_dst = dst_ip->u.v6;
        *l3_len_out = sizeof(*ip6);
        return 0;
    }

    return -1;
}

int ff_pkt_build_tcp(uint8_t *buf, size_t buf_sz, const ff_ip_t *src_ip,
                     const ff_ip_t *dst_ip, uint8_t ttl, uint16_t sport_be,
                     uint16_t dport_be, uint32_t seq_be, uint32_t ack_be,
                     int psh, const uint8_t *payload, size_t payload_len)
{
    size_t l3_len = 0;
    size_t l4_len = sizeof(struct tcphdr) + payload_len;

    if (fill_l3_header(buf, buf_sz, src_ip, dst_ip, ttl, IPPROTO_TCP, l4_len,
                       &l3_len) < 0) {
        return -1;
    }

    struct tcphdr *tcph = (struct tcphdr *) (buf + l3_len);
    memset(tcph, 0, sizeof(*tcph));
    tcph->source = sport_be;
    tcph->dest = dport_be;
    tcph->seq = seq_be;
    tcph->ack_seq = ack_be;
    tcph->doff = sizeof(*tcph) / 4;
    tcph->psh = psh ? 1 : 0;
    tcph->ack = 1;
    tcph->window = htons(0x0400);

    if (payload_len > 0 && payload) {
        memcpy(buf + l3_len + sizeof(*tcph), payload, payload_len);
    }

    if (src_ip->family == AF_INET) {
        tcph->check = ff_pkt_l4_checksum_v4(src_ip->u.v4.s_addr,
                                            dst_ip->u.v4.s_addr, IPPROTO_TCP,
                                            tcph, l4_len);
    } else {
        tcph->check = ff_pkt_l4_checksum_v6(&src_ip->u.v6, &dst_ip->u.v6,
                                            IPPROTO_TCP, tcph, l4_len);
    }

    return (int) (l3_len + l4_len);
}

int ff_pkt_build_udp(uint8_t *buf, size_t buf_sz, const ff_ip_t *src_ip,
                     const ff_ip_t *dst_ip, uint8_t ttl, uint16_t sport_be,
                     uint16_t dport_be, const uint8_t *payload,
                     size_t payload_len)
{
    size_t l3_len = 0;
    size_t l4_len = sizeof(struct udphdr) + payload_len;

    if (fill_l3_header(buf, buf_sz, src_ip, dst_ip, ttl, IPPROTO_UDP, l4_len,
                       &l3_len) < 0) {
        return -1;
    }

    struct udphdr *udph = (struct udphdr *) (buf + l3_len);
    memset(udph, 0, sizeof(*udph));
    udph->source = sport_be;
    udph->dest = dport_be;
    udph->len = htons((uint16_t) l4_len);

    if (payload_len > 0 && payload) {
        memcpy(buf + l3_len + sizeof(*udph), payload, payload_len);
    }

    if (src_ip->family == AF_INET) {
        udph->check = ff_pkt_l4_checksum_v4(src_ip->u.v4.s_addr,
                                            dst_ip->u.v4.s_addr, IPPROTO_UDP,
                                            udph, l4_len);
    } else {
        udph->check = ff_pkt_l4_checksum_v6(&src_ip->u.v6, &dst_ip->u.v6,
                                            IPPROTO_UDP, udph, l4_len);
    }

    return (int) (l3_len + l4_len);
}

int ff_pkt_strip_tfo(uint8_t *pkt_data, size_t pkt_len, ff_pkt_meta_t *meta)
{
    if (!meta || !meta->tcph) {
        return 0;
    }
    struct tcphdr *tcph = meta->tcph;
    size_t opt_len = (size_t) tcph->doff * 4 - sizeof(*tcph);
    uint8_t *opt = (uint8_t *) tcph + sizeof(*tcph);
    size_t i = 0;
    int modified = 0;

    while (i < opt_len) {
        uint8_t kind = opt[i];
        if (kind == 0 || kind == 1) {
            i++;
            continue;
        }
        if (i + 1 >= opt_len) {
            break;
        }
        uint8_t len = opt[i + 1];
        if (len < 2 || i + len > opt_len) {
            break;
        }
        if (kind == 34) { /* TCP Fast Open cookie */
            memset(&opt[i], 0x01, len);
            modified = 1;
        }
        i += len;
    }

    if (modified) {
        size_t l3_len = (size_t) ((uint8_t *) tcph - pkt_data);
        size_t l4_len = pkt_len - l3_len;
        tcph->check = 0;
        if (meta->family == AF_INET) {
            struct iphdr *iph = (struct iphdr *) pkt_data;
            tcph->check = ff_pkt_l4_checksum_v4(iph->saddr, iph->daddr,
                                                IPPROTO_TCP, tcph, l4_len);
        } else if (meta->family == AF_INET6) {
            struct ip6_hdr *ip6 = (struct ip6_hdr *) pkt_data;
            tcph->check = ff_pkt_l4_checksum_v6(&ip6->ip6_src, &ip6->ip6_dst,
                                                IPPROTO_TCP, tcph, l4_len);
        }
    }

    return modified;
}
