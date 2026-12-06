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
#include <linux/if_ether.h>
#include <linux/netfilter.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common.h"
#include "config.h"
#include "decoy.h"
#include "flow.h"
#include "logging.h"
#include "netutil.h"
#include "packet.h"
#include "proto.h"
#include "rule.h"

#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif

static int g_pkt_fd = -1;
static int g_raw4_fd = -1;
static int g_raw4_if = -1;
static int g_raw6_fd = -1;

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
    if (af == AF_INET6) {
        int one = 1;
        (void) setsockopt(fd, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof(one));
    }
    return fd;
}

int ff_rawsend_setup(void)
{
    ff_rawsend_cleanup();
    /* protocol=0 avoids registering a ptype_all kernel tap while still
     * allowing sendto() as L2 fallback */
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

static int send_pkt_fallback(int wan_ifindex, const ff_ip_t *dst_ip,
                             const uint8_t *buf, size_t len)
{
    struct sockaddr_ll sll;
    uint8_t peer_hw[8];
    uint8_t peer_halen = 0;

    if (g_pkt_fd < 0 || wan_ifindex <= 0) {
        return -1;
    }
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(dst_ip->family == AF_INET6 ? ETH_P_IPV6
                                                        : ETH_P_IP);
    sll.sll_ifindex = wan_ifindex;
    if (ff_flow_peer_get(dst_ip, peer_hw, &peer_halen) == 0 &&
        peer_halen <= sizeof(sll.sll_addr)) {
        sll.sll_halen = peer_halen;
        memcpy(sll.sll_addr, peer_hw, peer_halen);
    }
    return sendto(g_pkt_fd, buf, len, 0, (const struct sockaddr *) &sll,
                  sizeof(sll)) < 0
               ? -1
               : 0;
}

static int raw_send_buf(int wan_ifindex, const ff_ip_t *src_ip,
                        const ff_ip_t *dst_ip, const uint8_t *buf, size_t len)
{
    ssize_t n;

    if (dst_ip->family == AF_INET) {
        if (g_raw4_fd < 0) {
            return -1;
        }
        if (wan_ifindex != g_raw4_if) {
            if (bind_raw_iface(g_raw4_fd, wan_ifindex) < 0) {
                return send_pkt_fallback(wan_ifindex, dst_ip, buf, len);
            }
            g_raw4_if = wan_ifindex;
        }
        struct sockaddr_in d4;
        memset(&d4, 0, sizeof(d4));
        d4.sin_family = AF_INET;
        d4.sin_addr = dst_ip->u.v4;
        n = sendto(g_raw4_fd, buf, len, 0, (const struct sockaddr *) &d4,
                   sizeof(d4));
        if (n < 0 && errno != EPERM) {
            g_raw4_if = -1;
            if (send_pkt_fallback(wan_ifindex, dst_ip, buf, len) == 0) {
                return 0;
            }
            FF_DBG("sendto(raw4) failed: %s", strerror(errno));
            return -1;
        }
        return 0;
    }

    if (dst_ip->family == AF_INET6) {
        if (g_raw6_fd < 0) {
            return -1;
        }
        struct sockaddr_in6 d6;
        struct iovec iov;
        uint8_t cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo))];
        struct msghdr msg;
        struct cmsghdr *cm;
        struct in6_pktinfo *pi;

        memset(&d6, 0, sizeof(d6));
        d6.sin6_family = AF_INET6;
        d6.sin6_addr = dst_ip->u.v6;

        iov.iov_base = (void *) buf;
        iov.iov_len = len;

        memset(cbuf, 0, sizeof(cbuf));
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &d6;
        msg.msg_namelen = sizeof(d6);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = IPPROTO_IPV6;
        cm->cmsg_type = IPV6_PKTINFO;
        cm->cmsg_len = CMSG_LEN(sizeof(*pi));
        pi = (struct in6_pktinfo *) CMSG_DATA(cm);
        pi->ipi6_addr = src_ip->u.v6;
        pi->ipi6_ifindex = (unsigned int) wan_ifindex;

        n = sendmsg(g_raw6_fd, &msg, 0);
        if (n < 0 && errno != EPERM) {
            if (send_pkt_fallback(wan_ifindex, dst_ip, buf, len) == 0) {
                return 0;
            }
            FF_DBG("sendmsg(raw6) failed: %s", strerror(errno));
            return -1;
        }
        return 0;
    }

    return -1;
}

static int inject_tcp_decoy(int wan_ifindex, const ff_ip_t *src_ip,
                            const ff_ip_t *dst_ip, uint8_t ttl,
                            uint16_t sport_be, uint16_t dport_be,
                            uint32_t seq_be, uint32_t ack_be,
                            const ff_decoy_t *decoy, int repeat)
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
        if (raw_send_buf(wan_ifindex, src_ip, dst_ip, pkt, (size_t) pkt_len) <
            0) {
            return -1;
        }
    }
    return 0;
}

static int inject_udp_decoy(int wan_ifindex, const ff_ip_t *src_ip,
                            const ff_ip_t *dst_ip, uint8_t ttl,
                            uint16_t sport_be, uint16_t dport_be,
                            const ff_decoy_t *decoy, int repeat)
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
        if (raw_send_buf(wan_ifindex, src_ip, dst_ip, pkt, (size_t) pkt_len) <
            0) {
            return -1;
        }
    }
    return 0;
}

static void log_action(const char *tag, const ff_flow_entry_t *flow,
                       const char *rule, const char *decoy, uint8_t ttl,
                       const ff_l7_info_t *l7)
{
    if (g_ctx.cfg.log_level < FF_LOG_INFO) {
        return;
    }
    char sip[INET6_ADDRSTRLEN], dip[INET6_ADDRSTRLEN];
    ff_net_ip_to_str(&flow->cli_ip, sip);
    ff_net_ip_to_str(&flow->srv_ip, dip);
    if (l7 && l7->proto) {
        FF_INFO("%s %s:%u -> %s:%u proto=%s%s%s%s rule=%s decoy=%s ttl=%u",
                tag, sip, flow->cli_port, dip, flow->srv_port,
                ff_proto_to_name(l7->proto), l7->domain[0] ? "(" : "",
                l7->domain[0] ? l7->domain : "", l7->domain[0] ? ")" : "",
                rule ? rule : "-", decoy ? decoy : "-", (unsigned) ttl);
    } else {
        FF_INFO("%s %s:%u -> %s:%u rule=%s decoy=%s ttl=%u", tag, sip,
                flow->cli_port, dip, flow->srv_port, rule ? rule : "-",
                decoy ? decoy : "-", (unsigned) ttl);
    }
}

static void sync_flow_meta(ff_flow_entry_t *flow, const ff_pkt_meta_t *m,
                           int is_out_pkt, int is_syn_ack, int has_src_mac,
                           const uint8_t src_mac[6])
{
    if (flow->direction == FF_DIR_NONE) {
        if (is_syn_ack) {
            flow->direction = is_out_pkt ? FF_DIR_INBOUND : FF_DIR_OUTBOUND;
            flow->cli_ip = m->dst_ip;
            flow->cli_port = m->dport;
            flow->srv_ip = m->src_ip;
            flow->srv_port = m->sport;
        } else {
            flow->direction = is_out_pkt ? FF_DIR_OUTBOUND : FF_DIR_INBOUND;
            flow->cli_ip = m->src_ip;
            flow->cli_port = m->sport;
            flow->srv_ip = m->dst_ip;
            flow->srv_port = m->dport;
        }
    }
    if (has_src_mac && !flow->has_mac) {
        memcpy(flow->src_mac, src_mac, 6);
        flow->has_mac = 1;
    }
}

static void fill_match_ctx(const ff_flow_entry_t *flow, ff_l4_t l4,
                           int has_src_mac, const uint8_t src_mac[6],
                           ff_match_ctx_t *mctx)
{
    memset(mctx, 0, sizeof(*mctx));
    mctx->l4 = l4;
    mctx->direction = flow->direction;
    mctx->src_ip = flow->cli_ip;
    mctx->dst_ip = flow->srv_ip;
    mctx->src_port = flow->cli_port;
    mctx->dst_port = flow->srv_port;
    if (has_src_mac) {
        memcpy(mctx->mac, src_mac, 6);
        mctx->has_mac = 1;
    } else if (flow->has_mac) {
        memcpy(mctx->mac, flow->src_mac, 6);
        mctx->has_mac = 1;
    }
}

static int handle_tcp(struct sockaddr_ll *sll, uint8_t *pkt_data,
                      size_t pkt_len, ff_pkt_meta_t *m, int *modified,
                      ff_rawsend_accept_fn accept_now, void *accept_arg)
{
    int is_in_pkt = (sll->sll_pkttype == PACKET_HOST);
    int is_out_pkt = (sll->sll_pkttype == PACKET_OUTGOING);
    int wan_ifindex = sll->sll_ifindex;
    int has_src_mac = (is_out_pkt && sll->sll_halen == 6);
    uint8_t src_mac[6] = {0};
    struct tcphdr *tcph = m->tcph;
    ff_flow_key_t fkey;
    ff_flow_entry_t *flow;

    if (!is_in_pkt && !is_out_pkt) {
        return NF_ACCEPT;
    }
    if (has_src_mac) {
        memcpy(src_mac, sll->sll_addr, 6);
    } else if (is_in_pkt) {
        ff_flow_peer_put(&m->src_ip, sll->sll_addr, sll->sll_halen);
    }

    /* Fast path: pure ACK / FIN / RST never triggers injection; skip flow
     * table */
    if (!tcph->syn && (tcph->fin || tcph->rst || m->payload_len == 0)) {
        return NF_ACCEPT;
    }

    /* SYN (without ACK): strip TFO cookie and initialize connection tuple */
    if (tcph->syn && !tcph->ack) {
        ff_flow_make_key(IPPROTO_TCP, &m->src_ip, m->sport, &m->dst_ip,
                         m->dport, &fkey);
        flow = ff_flow_get_or_create(&fkey);
        if (flow) {
            flow->state = FF_FLOW_NEW;
            flow->direction = FF_DIR_NONE;
            flow->has_mac = 0;
            flow->rule_idx = -1;
            flow->decoy_idx = -1;
            flow->decoys_sent = 0;
            sync_flow_meta(flow, m, is_out_pkt, 0, has_src_mac, src_mac);
        }
        *modified = ff_pkt_strip_tfo(pkt_data, pkt_len, m);
        return NF_ACCEPT;
    }

    /* SYN-ACK: evaluate handshake-phase rules */
    if (tcph->syn && tcph->ack) {
        ff_match_ctx_t mctx;
        ff_decision_t dec;
        uint8_t ttl = g_ctx.cfg.ttl;
        int repeat = g_ctx.cfg.repeat;

        ff_flow_make_key(IPPROTO_TCP, &m->src_ip, m->sport, &m->dst_ip,
                         m->dport, &fkey);
        flow = ff_flow_get_or_create(&fkey);
        if (!flow) {
            return NF_ACCEPT;
        }
        sync_flow_meta(flow, m, is_out_pkt, 1, has_src_mac, src_mac);
        if (flow->state != FF_FLOW_NEW) {
            return NF_ACCEPT;
        }

        fill_match_ctx(flow, FF_L4_TCP, has_src_mac, src_mac, &mctx);
        ff_rule_eval(&g_ctx.cfg, &mctx, FF_PHASE_HANDSHAKE, &dec);
        if (!dec.matched) {
            return NF_ACCEPT;
        }

        const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
        if (is_in_pkt) {
            /* Outbound TCP connection: SYN-ACK arrived from remote server */
            uint32_t ack_new = htonl(ntohl(tcph->seq) + 1);
            if (inject_tcp_decoy(wan_ifindex, &m->dst_ip, &m->src_ip, ttl,
                                 tcph->dest, tcph->source, tcph->ack_seq,
                                 ack_new, d, repeat) == 0) {
                flow->state = FF_FLOW_INJECTED;
                flow->rule_idx = dec.rule_idx;
                flow->decoy_idx = dec.decoy_idx;
                flow->decoys_sent += (uint32_t) repeat;
                log_action("[TCP-HS-OUT]", flow,
                           g_ctx.cfg.rules[dec.rule_idx].name, d->name, ttl,
                           NULL);
            }
            return NF_ACCEPT;
        }

        /* Inbound TCP connection: SYN-ACK leaving local/LAN server */
        uint32_t seq_new = htonl(ntohl(tcph->seq) + 1);
        if (accept_now) {
            accept_now(accept_arg);
        }
        if (inject_tcp_decoy(wan_ifindex, &m->src_ip, &m->dst_ip, ttl,
                             tcph->source, tcph->dest, seq_new, tcph->ack_seq,
                             d, repeat) == 0) {
            flow->state = FF_FLOW_INJECTED;
            flow->rule_idx = dec.rule_idx;
            flow->decoy_idx = dec.decoy_idx;
            flow->decoys_sent += (uint32_t) repeat;
            log_action("[TCP-HS-IN]", flow, g_ctx.cfg.rules[dec.rule_idx].name,
                       d->name, ttl, NULL);
        }
        return NF_ACCEPT;
    }

    /* Data packet: check flow state before running L7 classification */
    ff_flow_make_key(IPPROTO_TCP, &m->src_ip, m->sport, &m->dst_ip, m->dport,
                     &fkey);
    flow = ff_flow_get_or_create(&fkey);
    if (!flow) {
        return NF_ACCEPT;
    }
    sync_flow_meta(flow, m, is_out_pkt, 0, has_src_mac, src_mac);
    if (flow->state != FF_FLOW_NEW) {
        return NF_ACCEPT;
    }

    ff_match_ctx_t mctx;
    ff_decision_t dec;
    fill_match_ctx(flow, FF_L4_TCP, has_src_mac, src_mac, &mctx);
    mctx.has_l7 = 1;
    ff_proto_detect(FF_L4_TCP, m->payload, m->payload_len, &mctx.l7);

    ff_rule_eval(&g_ctx.cfg, &mctx, FF_PHASE_PAYLOAD, &dec);
    if (!dec.matched) {
        if (is_out_pkt || ((!g_ctx.cfg.has_mac_rule || flow->has_mac) &&
                           mctx.l7.proto != FF_PROTO_RAW)) {
            flow->state = FF_FLOW_SKIPPED;
        }
        FF_DBG("[TCP-SKIP] proto=%s domain=%s",
               ff_proto_to_name(mctx.l7.proto), mctx.l7.domain);
        return NF_ACCEPT;
    }

    uint8_t ttl = g_ctx.cfg.ttl;
    int repeat = g_ctx.cfg.repeat;
    const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
    int res;
    if (is_out_pkt) {
        res = inject_tcp_decoy(wan_ifindex, &m->src_ip, &m->dst_ip, ttl,
                               tcph->source, tcph->dest, tcph->seq,
                               tcph->ack_seq, d, repeat);
    } else {
        uint32_t ack_next = htonl(ntohl(tcph->seq) +
                                  (uint32_t) m->payload_len);
        res = inject_tcp_decoy(wan_ifindex, &m->dst_ip, &m->src_ip, ttl,
                               tcph->dest, tcph->source, tcph->ack_seq,
                               ack_next, d, repeat);
    }

    if (res == 0) {
        flow->state = FF_FLOW_INJECTED;
        flow->rule_idx = dec.rule_idx;
        flow->decoy_idx = dec.decoy_idx;
        flow->decoys_sent += (uint32_t) repeat;
        log_action(is_out_pkt ? "[TCP-L7-OUT]" : "[TCP-L7-IN]", flow,
                   g_ctx.cfg.rules[dec.rule_idx].name, d->name, ttl, &mctx.l7);
    }
    return NF_ACCEPT;
}

static int handle_udp(struct sockaddr_ll *sll, ff_pkt_meta_t *m)
{
    int is_in_pkt = (sll->sll_pkttype == PACKET_HOST);
    int is_out_pkt = (sll->sll_pkttype == PACKET_OUTGOING);
    int wan_ifindex = sll->sll_ifindex;
    int has_src_mac = (is_out_pkt && sll->sll_halen == 6);
    uint8_t src_mac[6] = {0};
    struct udphdr *udph = m->udph;
    ff_flow_key_t fkey;
    ff_flow_entry_t *flow;
    ff_l7_info_t l7;

    if (!is_in_pkt && !is_out_pkt) {
        return NF_ACCEPT;
    }
    if (has_src_mac) {
        memcpy(src_mac, sll->sll_addr, 6);
    } else if (is_in_pkt) {
        ff_flow_peer_put(&m->src_ip, sll->sll_addr, sll->sll_halen);
    }
    l7.proto = FF_PROTO_NONE;
    l7.domain[0] = '\0';

    ff_flow_make_key(IPPROTO_UDP, &m->src_ip, m->sport, &m->dst_ip, m->dport,
                     &fkey);
    flow = ff_flow_get_or_create(&fkey);
    if (!flow) {
        return NF_ACCEPT;
    }
    sync_flow_meta(flow, m, is_out_pkt, 0, has_src_mac, src_mac);
    if (flow->state == FF_FLOW_SKIPPED || flow->decoys_sent >= 2) {
        return NF_ACCEPT;
    }

    if (flow->state == FF_FLOW_NEW) {
        ff_match_ctx_t mctx;
        ff_decision_t dec;
        fill_match_ctx(flow, FF_L4_UDP, has_src_mac, src_mac, &mctx);
        mctx.has_l7 = 1;
        ff_proto_detect(FF_L4_UDP, m->payload, m->payload_len, &mctx.l7);
        l7 = mctx.l7;

        ff_rule_eval(&g_ctx.cfg, &mctx, FF_PHASE_PAYLOAD, &dec);
        if (!dec.matched) {
            if (is_out_pkt || ((!g_ctx.cfg.has_mac_rule || flow->has_mac) &&
                               mctx.l7.proto != FF_PROTO_UDP_RAW)) {
                flow->state = FF_FLOW_SKIPPED;
            }
            FF_DBG("[UDP-SKIP] proto=%s", ff_proto_to_name(l7.proto));
            return NF_ACCEPT;
        }
        flow->state = FF_FLOW_INJECTED;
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
        res = inject_udp_decoy(wan_ifindex, &m->dst_ip, &m->src_ip, ttl,
                               udph->dest, udph->source, d, repeat);
    } else {
        res = inject_udp_decoy(wan_ifindex, &m->src_ip, &m->dst_ip, ttl,
                               udph->source, udph->dest, d, repeat);
    }

    if (res == 0) {
        flow->decoys_sent++;
        if (flow->decoys_sent == 1) {
            log_action(is_out_pkt ? "[UDP-OUT]" : "[UDP-IN]", flow,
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
