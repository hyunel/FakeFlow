/*
 * rawsend.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "rawsend.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common.h"
#include "config.h"
#include "decoy.h"
#include "firewall.h"
#include "flow.h"
#include "logging.h"
#include "netutil.h"
#include "packet.h"
#include "proto.h"
#include "rule.h"

static int g_pkt_fd = -1;
static int g_raw4_fd = -1;
static int g_raw4_if = -1;
static int g_raw6_fd = -1;
static int g_raw6_if = -1;

static int open_marked_socket(int af, int type, int proto)
{
    int fd = socket(af, type, proto);
    if (fd < 0) {
        FF_ERR("socket(%d,%d) failed: %s", af, type, strerror(errno));
        return -1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &g_ctx.cfg.fwmark,
                   sizeof(g_ctx.cfg.fwmark)) < 0) {
        FF_ERR("setsockopt(SO_MARK) failed: %s", strerror(errno));
        close(fd);
        return -1;
    }
    int prio = 7;
    (void) setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &prio, sizeof(prio));
    int rcvbuf = 128;
    (void) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    return fd;
}

int ff_rawsend_setup(void)
{
    ff_rawsend_cleanup();
    /* protocol=0 avoids registering a ptype_all kernel tap while still
     * allowing sendto() */
    g_pkt_fd = open_marked_socket(AF_PACKET, SOCK_DGRAM, 0);
    if (g_pkt_fd < 0) {
        return -1;
    }
    if (g_ctx.cfg.use_ipv4) {
        g_raw4_fd = open_marked_socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        if (g_raw4_fd < 0) {
            ff_rawsend_cleanup();
            return -1;
        }
    }
    if (g_ctx.cfg.use_ipv6) {
        g_raw6_fd = open_marked_socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
        if (g_raw6_fd < 0) {
            ff_rawsend_cleanup();
            return -1;
        }
    }
    return 0;
}

void ff_rawsend_cleanup(void)
{
    if (g_pkt_fd >= 0) {
        close(g_pkt_fd);
        g_pkt_fd = -1;
    }
    if (g_raw4_fd >= 0) {
        close(g_raw4_fd);
        g_raw4_fd = -1;
        g_raw4_if = -1;
    }
    if (g_raw6_fd >= 0) {
        close(g_raw6_fd);
        g_raw6_fd = -1;
        g_raw6_if = -1;
    }
}

static int bind_raw_iface(int fd, int ifindex)
{
#ifdef SO_BINDTOIFINDEX
    static int try_ifindex = 1;
    if (try_ifindex) {
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &ifindex,
                       sizeof(ifindex)) == 0) {
            return 0;
        }
        if (errno == ENOPROTOOPT) {
            try_ifindex = 0;
        } else {
            return -1;
        }
    }
#endif
    char ifname[IF_NAMESIZE];
    if (!if_indextoname((unsigned int) ifindex, ifname)) {
        return -1;
    }
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, strlen(ifname));
}

static int raw_send_buf(struct sockaddr_ll *sll, const ff_ip_t *dst_ip,
                        const uint8_t *buf, size_t len, int need_snat)
{
    ssize_t n;
    if (!need_snat) {
        n = sendto(g_pkt_fd, buf, len, 0, (const struct sockaddr *) sll,
                   sizeof(*sll));
        return n < 0 ? -1 : 0;
    }

    int fd;
    struct sockaddr_in d4;
    struct sockaddr_in6 d6;
    const struct sockaddr *daddr;
    socklen_t dlen;

    if (dst_ip->family == AF_INET) {
        fd = g_raw4_fd;
        if (fd < 0) {
            return -1;
        }
        if (sll->sll_ifindex != g_raw4_if) {
            if (bind_raw_iface(fd, sll->sll_ifindex) < 0) {
                return -1;
            }
            g_raw4_if = sll->sll_ifindex;
        }
        memset(&d4, 0, sizeof(d4));
        d4.sin_family = AF_INET;
        d4.sin_addr = dst_ip->u.v4;
        daddr = (const struct sockaddr *) &d4;
        dlen = sizeof(d4);
    } else if (dst_ip->family == AF_INET6) {
        fd = g_raw6_fd;
        if (fd < 0) {
            return -1;
        }
        if (sll->sll_ifindex != g_raw6_if) {
            if (bind_raw_iface(fd, sll->sll_ifindex) < 0) {
                return -1;
            }
            g_raw6_if = sll->sll_ifindex;
        }
        memset(&d6, 0, sizeof(d6));
        d6.sin6_family = AF_INET6;
        d6.sin6_addr = dst_ip->u.v6;
        daddr = (const struct sockaddr *) &d6;
        dlen = sizeof(d6);
    } else {
        return -1;
    }

    n = sendto(fd, buf, len, 0, daddr, dlen);
    if (n < 0 && errno != EPERM) {
        if (dst_ip->family == AF_INET) {
            g_raw4_if = -1;
        } else {
            g_raw6_if = -1;
        }
        FF_DBG("sendto(raw) failed: %s", strerror(errno));
        return -1;
    }
    return 0;
}

static int inject_tcp_decoy(struct sockaddr_ll *sll, const ff_ip_t *src_ip,
                            const ff_ip_t *dst_ip, uint8_t ttl,
                            uint16_t sport_be, uint16_t dport_be,
                            uint32_t seq_be, uint32_t ack_be,
                            const ff_decoy_t *decoy, int repeat, int need_snat)
{
    uint8_t pl[FF_DECOY_MAX_LEN];
    uint8_t pkt[1600];
    size_t pl_len = 0;
    int i, pkt_len;

    if (ff_decoy_render(decoy, pl, sizeof(pl), &pl_len) < 0) {
        return -1;
    }
    pkt_len = ff_pkt_build_tcp(pkt, sizeof(pkt), src_ip, dst_ip, ttl, sport_be,
                               dport_be, seq_be, ack_be, 1, pl, pl_len);
    if (pkt_len < 0) {
        return -1;
    }
    for (i = 0; i < repeat; i++) {
        if (raw_send_buf(sll, dst_ip, pkt, (size_t) pkt_len, need_snat) < 0) {
            return -1;
        }
    }
    return 0;
}

static int inject_udp_decoy(struct sockaddr_ll *sll, const ff_ip_t *src_ip,
                            const ff_ip_t *dst_ip, uint8_t ttl,
                            uint16_t sport_be, uint16_t dport_be,
                            const ff_decoy_t *decoy, int repeat, int need_snat)
{
    uint8_t pl[FF_DECOY_MAX_LEN];
    uint8_t pkt[1600];
    size_t pl_len = 0;
    int i, pkt_len;

    if (ff_decoy_render(decoy, pl, sizeof(pl), &pl_len) < 0) {
        return -1;
    }
    pkt_len = ff_pkt_build_udp(pkt, sizeof(pkt), src_ip, dst_ip, ttl, sport_be,
                               dport_be, pl, pl_len);
    if (pkt_len < 0) {
        return -1;
    }
    for (i = 0; i < repeat; i++) {
        if (raw_send_buf(sll, dst_ip, pkt, (size_t) pkt_len, need_snat) < 0) {
            return -1;
        }
    }
    return 0;
}

static void log_action(const char *tag, const ff_pkt_meta_t *m,
                       const char *rule, const char *decoy, uint8_t ttl,
                       const ff_l7_info_t *l7)
{
    if (g_ctx.cfg.log_level < FF_LOG_INFO) {
        return;
    }
    char sip[INET6_ADDRSTRLEN], dip[INET6_ADDRSTRLEN];
    ff_net_ip_to_str(&m->src_ip, sip);
    ff_net_ip_to_str(&m->dst_ip, dip);
    if (l7 && l7->proto) {
        FF_INFO("%s %s:%u -> %s:%u proto=%s%s%s rule=%s decoy=%s ttl=%u", tag,
                sip, m->sport, dip, m->dport, ff_proto_to_name(l7->proto),
                l7->domain[0] ? "(" : "", l7->domain[0] ? l7->domain : "",
                rule ? rule : "-", decoy ? decoy : "-", (unsigned) ttl);
    } else {
        FF_INFO("%s %s:%u -> %s:%u rule=%s decoy=%s ttl=%u", tag, sip,
                m->sport, dip, m->dport, rule ? rule : "-",
                decoy ? decoy : "-", (unsigned) ttl);
    }
}

static void fill_src_mac(int has_hw_mac, const uint8_t hw_mac[6],
                         ff_match_ctx_t *mctx)
{
    if (has_hw_mac) {
        memcpy(mctx->mac, hw_mac, 6);
        mctx->has_mac = 1;
    }
}

static int handle_tcp(struct sockaddr_ll *sll, uint8_t *pkt_data,
                      size_t pkt_len, ff_pkt_meta_t *m, int *modified,
                      ff_rawsend_accept_fn accept_now, void *accept_arg)
{
    int is_in_pkt = (sll->sll_pkttype == PACKET_HOST);
    int is_out_pkt = (sll->sll_pkttype == PACKET_OUTGOING);
    int has_src_mac = (is_out_pkt && sll->sll_halen == 6);
    uint8_t src_mac[6];
    struct tcphdr *tcph = m->tcph;
    ff_flow_key_t fkey;
    ff_flow_entry_t *flow;

    if (has_src_mac) {
        memcpy(src_mac, sll->sll_addr, 6);
    }
    sll->sll_pkttype = 0;

    /* Fast path: pure ACK / FIN / RST never triggers injection; skip flow
     * table */
    if (!tcph->syn && (tcph->fin || tcph->rst || m->payload_len == 0)) {
        return NF_ACCEPT;
    }

    /* SYN (without ACK): strip TFO cookie, cache peer MAC, reset reused
     * 5-tuple without allocating */
    if (tcph->syn && !tcph->ack) {
        ff_flow_make_key(IPPROTO_TCP, &m->src_ip, m->sport, &m->dst_ip,
                         m->dport, &fkey);
        flow = ff_flow_lookup(&fkey);
        if (flow) {
            flow->state = FF_FLOW_NEW;
            flow->rule_idx = -1;
            flow->decoy_idx = -1;
            flow->decoys_sent = 0;
        }

        if (is_in_pkt) {
            ff_flow_peer_put(&m->src_ip, sll->sll_addr);
            *modified = ff_pkt_strip_tfo(pkt_data, pkt_len, m);
        } else if (is_out_pkt) {
            *modified = ff_pkt_strip_tfo(pkt_data, pkt_len, m);
        }
        return NF_ACCEPT;
    }

    /* SYN-ACK: evaluate handshake-phase rules (early injection before any L7
     * data) */
    if (tcph->syn && tcph->ack) {
        ff_match_ctx_t mctx;
        ff_decision_t dec;
        uint8_t ttl = g_ctx.cfg.ttl;
        int repeat = g_ctx.cfg.repeat;
        memset(&mctx, 0, sizeof(mctx));
        mctx.l4 = FF_L4_TCP;

        if (is_in_pkt) {
            /* Outbound TCP connection: SYN-ACK arrived from remote server */
            mctx.direction = FF_DIR_OUTBOUND;
            mctx.src_ip = m->dst_ip;
            mctx.dst_ip = m->src_ip;
            mctx.src_port = m->dport;
            mctx.dst_port = m->sport;

            ff_rule_eval(&g_ctx.cfg, &mctx, FF_PHASE_HANDSHAKE, &dec);
            if (!dec.matched) {
                return NF_ACCEPT;
            }
            ff_flow_make_key(IPPROTO_TCP, &m->src_ip, m->sport, &m->dst_ip,
                             m->dport, &fkey);
            flow = ff_flow_get_or_create(&fkey);
            if (dec.action == FF_ACTION_BYPASS) {
                if (flow)
                    flow->state = FF_FLOW_BYPASSED;
                return NF_ACCEPT;
            }

            const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
            uint32_t ack_new = htonl(ntohl(tcph->seq) + 1);
            if (inject_tcp_decoy(sll, &m->dst_ip, &m->src_ip, ttl, tcph->dest,
                                 tcph->source, tcph->ack_seq, ack_new, d,
                                 repeat, 0) == 0) {
                if (flow) {
                    flow->state = FF_FLOW_OBFUSCATED;
                    flow->rule_idx = dec.rule_idx;
                    flow->decoy_idx = dec.decoy_idx;
                    flow->decoys_sent += (uint32_t) repeat;
                }
                log_action("[TCP-HS-OUT]", m,
                           g_ctx.cfg.rules[dec.rule_idx].name, d->name, ttl,
                           NULL);
            }
            return NF_ACCEPT;
        }

        if (is_out_pkt) {
            /* Inbound TCP connection: SYN-ACK leaving local server */
            int has_peer = (ff_flow_peer_get(&m->dst_ip, sll->sll_addr) == 0);
            if (!has_peer && !ff_fw_tcp_needs_snat()) {
                return NF_ACCEPT;
            }

            mctx.direction = FF_DIR_INBOUND;
            mctx.src_ip = m->dst_ip;
            mctx.dst_ip = m->src_ip;
            mctx.src_port = m->dport;
            mctx.dst_port = m->sport;
            fill_src_mac(has_src_mac, src_mac, &mctx);

            ff_rule_eval(&g_ctx.cfg, &mctx, FF_PHASE_HANDSHAKE, &dec);
            if (!dec.matched) {
                return NF_ACCEPT;
            }
            ff_flow_make_key(IPPROTO_TCP, &m->src_ip, m->sport, &m->dst_ip,
                             m->dport, &fkey);
            flow = ff_flow_get_or_create(&fkey);
            if (dec.action == FF_ACTION_BYPASS) {
                if (flow)
                    flow->state = FF_FLOW_BYPASSED;
                return NF_ACCEPT;
            }

            const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
            uint32_t seq_new = htonl(ntohl(tcph->seq) + 1);
            int snat = ff_fw_tcp_needs_snat();

            /* Release SYN-ACK first so DPI observes valid handshake order
             * before decoy */
            if (accept_now) {
                accept_now(accept_arg);
            }
            if (inject_tcp_decoy(sll, &m->src_ip, &m->dst_ip, ttl,
                                 tcph->source, tcph->dest, seq_new,
                                 tcph->ack_seq, d, repeat, snat) == 0) {
                if (flow) {
                    flow->state = FF_FLOW_OBFUSCATED;
                    flow->rule_idx = dec.rule_idx;
                    flow->decoy_idx = dec.decoy_idx;
                    flow->decoys_sent += (uint32_t) repeat;
                }
                log_action("[TCP-HS-IN]", m,
                           g_ctx.cfg.rules[dec.rule_idx].name, d->name, ttl,
                           NULL);
            }
            return NF_ACCEPT;
        }
        return NF_ACCEPT;
    }

    /* Data packet: check flow state before running L7 classification */
    ff_flow_make_key(IPPROTO_TCP, &m->src_ip, m->sport, &m->dst_ip, m->dport,
                     &fkey);
    flow = ff_flow_get_or_create(&fkey);
    if (!flow || flow->state != FF_FLOW_NEW) {
        return NF_ACCEPT;
    }

    ff_match_ctx_t mctx;
    ff_decision_t dec;
    memset(&mctx, 0, sizeof(mctx));
    mctx.l4 = FF_L4_TCP;
    mctx.direction = is_out_pkt ? FF_DIR_OUTBOUND : FF_DIR_INBOUND;
    mctx.src_ip = m->src_ip;
    mctx.dst_ip = m->dst_ip;
    mctx.src_port = m->sport;
    mctx.dst_port = m->dport;
    fill_src_mac(has_src_mac, src_mac, &mctx);
    mctx.has_l7 = 1;
    ff_proto_detect(FF_L4_TCP, m->payload, m->payload_len, &mctx.l7);

    ff_rule_eval(&g_ctx.cfg, &mctx, FF_PHASE_PAYLOAD, &dec);
    if (!dec.matched || dec.action == FF_ACTION_BYPASS) {
        if (dec.matched || is_out_pkt) {
            flow->state = FF_FLOW_BYPASSED;
        }
        FF_DBG("[TCP-BYPASS] proto=%s domain=%s",
               ff_proto_to_name(mctx.l7.proto), mctx.l7.domain);
        return NF_ACCEPT;
    }

    int has_peer = is_in_pkt
                       ? 1
                       : (ff_flow_peer_get(&m->dst_ip, sll->sll_addr) == 0);
    uint8_t ttl = g_ctx.cfg.ttl;
    int repeat = g_ctx.cfg.repeat;
    const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
    int snat = is_out_pkt && (ff_fw_tcp_needs_snat() || !has_peer);
    int res;
    if (is_out_pkt) {
        /* Inject ttl-limited decoy directly before real outbound data packet
         */
        res = inject_tcp_decoy(sll, &m->src_ip, &m->dst_ip, ttl, tcph->source,
                               tcph->dest, tcph->seq, tcph->ack_seq, d, repeat,
                               snat);
    } else {
        uint32_t ack_next = htonl(ntohl(tcph->seq) +
                                  (uint32_t) m->payload_len);
        res = inject_tcp_decoy(sll, &m->dst_ip, &m->src_ip, ttl, tcph->dest,
                               tcph->source, tcph->ack_seq, ack_next, d,
                               repeat, 0);
    }

    if (res == 0) {
        flow->state = FF_FLOW_OBFUSCATED;
        flow->rule_idx = dec.rule_idx;
        flow->decoy_idx = dec.decoy_idx;
        flow->decoys_sent += (uint32_t) repeat;
        log_action(is_out_pkt ? "[TCP-L7-OUT]" : "[TCP-L7-IN]", m,
                   g_ctx.cfg.rules[dec.rule_idx].name, d->name, ttl, &mctx.l7);
    }
    return NF_ACCEPT;
}

static int handle_udp(struct sockaddr_ll *sll, ff_pkt_meta_t *m)
{
    int is_in_pkt = (sll->sll_pkttype == PACKET_HOST);
    int is_out_pkt = (sll->sll_pkttype == PACKET_OUTGOING);
    int has_src_mac = (is_out_pkt && sll->sll_halen == 6);
    uint8_t src_mac[6];
    struct udphdr *udph = m->udph;
    ff_flow_key_t fkey;
    ff_flow_entry_t *flow;
    ff_l7_info_t l7;

    if (!is_in_pkt && !is_out_pkt) {
        return NF_ACCEPT;
    }
    if (has_src_mac) {
        memcpy(src_mac, sll->sll_addr, 6);
    }
    sll->sll_pkttype = 0;
    l7.proto = FF_PROTO_NONE;
    l7.domain[0] = '\0';

    ff_flow_make_key(IPPROTO_UDP, &m->src_ip, m->sport, &m->dst_ip, m->dport,
                     &fkey);
    flow = ff_flow_get_or_create(&fkey);
    if (!flow || flow->state == FF_FLOW_BYPASSED || flow->decoys_sent >= 2) {
        return NF_ACCEPT;
    }

    if (flow->state == FF_FLOW_NEW) {
        ff_match_ctx_t mctx;
        ff_decision_t dec;
        memset(&mctx, 0, sizeof(mctx));
        mctx.l4 = FF_L4_UDP;
        mctx.direction = is_out_pkt ? FF_DIR_OUTBOUND : FF_DIR_INBOUND;
        mctx.src_ip = m->src_ip;
        mctx.dst_ip = m->dst_ip;
        mctx.src_port = m->sport;
        mctx.dst_port = m->dport;
        fill_src_mac(has_src_mac, src_mac, &mctx);
        mctx.has_l7 = 1;
        ff_proto_detect(FF_L4_UDP, m->payload, m->payload_len, &mctx.l7);
        l7 = mctx.l7;

        ff_rule_eval(&g_ctx.cfg, &mctx, FF_PHASE_PAYLOAD, &dec);
        if (!dec.matched || dec.action == FF_ACTION_BYPASS) {
            if (dec.matched || is_out_pkt) {
                flow->state = FF_FLOW_BYPASSED;
            }
            FF_DBG("[UDP-BYPASS] proto=%s", ff_proto_to_name(l7.proto));
            return NF_ACCEPT;
        }
        flow->state = FF_FLOW_OBFUSCATED;
        flow->rule_idx = dec.rule_idx;
        flow->decoy_idx = dec.decoy_idx;
    }

    if (flow->decoy_idx < 0 ||
        (size_t) flow->decoy_idx >= g_ctx.cfg.decoy_cnt) {
        return NF_ACCEPT;
    }

    uint8_t ttl = g_ctx.cfg.ttl;
    int repeat = g_ctx.cfg.repeat;
    const ff_decoy_t *d = &g_ctx.cfg.decoys[flow->decoy_idx];
    int res;
    if (is_in_pkt) {
        /* Inbound UDP: send outbound decoy toward peer/DPI via AF_PACKET */
        res = inject_udp_decoy(sll, &m->dst_ip, &m->src_ip, ttl, udph->dest,
                               udph->source, d, repeat, 0);
    } else {
        /* Outbound UDP (pre-SNAT hook): use SOCK_RAW so decoy gets SNATed
         * identically */
        res = inject_udp_decoy(sll, &m->src_ip, &m->dst_ip, ttl, udph->source,
                               udph->dest, d, repeat, 1);
    }

    if (res == 0) {
        flow->decoys_sent++;
        if (flow->decoys_sent == 1) {
            log_action(is_out_pkt ? "[UDP-OUT]" : "[UDP-IN]", m,
                       g_ctx.cfg.rules[flow->rule_idx].name, d->name, ttl,
                       l7.proto ? &l7 : NULL);
        }
    }
    return NF_ACCEPT;
}

int ff_rawsend_handle(struct sockaddr_ll *sll, uint8_t *pkt_data,
                      size_t pkt_len, int *modified,
                      ff_rawsend_accept_fn accept_now, void *accept_arg)
{
    ff_pkt_meta_t meta;
    *modified = 0;

    if (ff_pkt_parse(pkt_data, pkt_len, &meta) < 0) {
        return NF_ACCEPT;
    }
    if (meta.family == AF_INET && !g_ctx.cfg.use_ipv4) {
        return NF_ACCEPT;
    }
    if (meta.family == AF_INET6 && !g_ctx.cfg.use_ipv6) {
        return NF_ACCEPT;
    }

    if (meta.l4_proto == IPPROTO_TCP) {
        return handle_tcp(sll, pkt_data, pkt_len, &meta, modified, accept_now,
                          accept_arg);
    }
    if (meta.l4_proto == IPPROTO_UDP) {
        return handle_udp(sll, &meta);
    }
    return NF_ACCEPT;
}
