/*
 * rawsend.c - FakeFlow stateless packet handler & notrack raw injector
 *
 * All injected decoys carry SO_MARK = fwmark and are marked `notrack` in the
 * kernel `raw OUTPUT` hook, so they never touch conntrack or NAT.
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
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "decoy.h"
#include "firewall.h"
#include "logging.h"
#include "netutil.h"
#include "packet.h"
#include "proto.h"
#include "reasm.h"
#include "rule.h"

#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif

#ifndef NF_INET_PRE_ROUTING
#define NF_INET_PRE_ROUTING  0
#define NF_INET_LOCAL_IN     1
#define NF_INET_FORWARD      2
#define NF_INET_LOCAL_OUT    3
#define NF_INET_POST_ROUTING 4
#endif

static int g_raw4_fd = -1;
static int g_raw4_if = -1;
static int g_raw6_fd = -1;

static int open_marked_raw(int af)
{
    int fd = socket(af, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        FF_ERR("socket(%d, SOCK_RAW) failed: %s", af, strerror(errno));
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
    if (g_ctx.cfg.use_ipv4) {
        g_raw4_fd = open_marked_raw(AF_INET);
        if (g_raw4_fd < 0) {
            ff_rawsend_cleanup();
            return -1;
        }
    }
    if (g_ctx.cfg.use_ipv6) {
        g_raw6_fd = open_marked_raw(AF_INET6);
        if (g_raw6_fd < 0) {
            ff_rawsend_cleanup();
            return -1;
        }
    }
    return 0;
}

void ff_rawsend_cleanup(void)
{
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

static int raw_send_buf(int wan_ifindex, const ff_ip_t *src_ip,
                        const ff_ip_t *dst_ip, const uint8_t *buf, size_t len)
{
    if (wan_ifindex <= 0) {
        return -1;
    }

    if (dst_ip->family == AF_INET) {
        if (g_raw4_fd < 0) {
            return -1;
        }
        if (wan_ifindex != g_raw4_if) {
            if (bind_raw_iface(g_raw4_fd, wan_ifindex) < 0) {
                FF_DBG("bind_raw_iface(%d) failed: %s", wan_ifindex,
                       strerror(errno));
                return -1;
            }
            g_raw4_if = wan_ifindex;
        }
        struct sockaddr_in d4;
        memset(&d4, 0, sizeof(d4));
        d4.sin_family = AF_INET;
        d4.sin_addr = dst_ip->u.v4;
        ssize_t n = sendto(g_raw4_fd, buf, len, 0,
                           (const struct sockaddr *) &d4, sizeof(d4));
        if (n < 0) {
            if (errno != EPERM) {
                g_raw4_if = -1;
            }
            FF_DBG("sendto(raw4, if=%d) failed: %s", wan_ifindex,
                   strerror(errno));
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

        ssize_t n = sendmsg(g_raw6_fd, &msg, 0);
        if (n < 0) {
            FF_DBG("sendmsg(raw6, if=%d) failed: %s", wan_ifindex,
                   strerror(errno));
            return -1;
        }
        return 0;
    }

    return -1;
}

/*
 * Fallback for legacy iptables mangle POSTROUTING on outbound IPv4 UDP
 * packet 1 (before MASQUERADE runs). Only resolves primary WAN IPv4; if
 * MASQUERADE remaps the source port or custom SNAT changes the IP, prefer
 * nftables (srcnat + 10).
 */
static int get_iface_ipv4(int ifindex, struct in_addr *out)
{
    static int cached_if = -1;
    static struct in_addr cached_addr;
    static time_t cached_ts = 0;

    if (ifindex <= 0 || g_raw4_fd < 0) {
        return -1;
    }
    struct timespec ts;
#ifdef CLOCK_MONOTONIC_COARSE
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    if (ifindex == cached_if && ts.tv_sec - cached_ts <= 5) {
        *out = cached_addr;
        return 0;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    if (!if_indextoname((unsigned int) ifindex, ifr.ifr_name)) {
        return -1;
    }
    if (ioctl(g_raw4_fd, SIOCGIFADDR, &ifr) < 0) {
        return -1;
    }
    cached_if = ifindex;
    cached_addr = ((struct sockaddr_in *) &ifr.ifr_addr)->sin_addr;
    cached_ts = ts.tv_sec;
    *out = cached_addr;
    return 0;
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

    if (ff_decoy_render(decoy, pl, sizeof(pl), &pl_len) < 0) {
        return -1;
    }
    int pkt_len = ff_pkt_build_tcp(pkt, sizeof(pkt), src_ip, dst_ip, ttl,
                                   sport_be, dport_be, seq_be, ack_be, 1, pl,
                                   pl_len);
    if (pkt_len < 0) {
        return -1;
    }
    for (int i = 0; i < repeat; i++) {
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

    if (ff_decoy_render(decoy, pl, sizeof(pl), &pl_len) < 0) {
        return -1;
    }
    int pkt_len = ff_pkt_build_udp(pkt, sizeof(pkt), src_ip, dst_ip, ttl,
                                   sport_be, dport_be, pl, pl_len);
    if (pkt_len < 0) {
        return -1;
    }
    for (int i = 0; i < repeat; i++) {
        if (raw_send_buf(wan_ifindex, src_ip, dst_ip, pkt, (size_t) pkt_len) <
            0) {
            return -1;
        }
    }
    return 0;
}

static void log_inject(const char *tag, const ff_match_ctx_t *mctx,
                       const char *rule, const char *decoy, uint8_t ttl)
{
    if (g_ctx.cfg.log_level < FF_LOG_DEBUG) {
        return;
    }
    char sip[INET6_ADDRSTRLEN], dip[INET6_ADDRSTRLEN];
    ff_net_ip_to_str(&mctx->src_ip, sip);
    ff_net_ip_to_str(&mctx->dst_ip, dip);
    if (mctx->has_l7 && mctx->l7.proto) {
        FF_DBG("%s %s:%u -> %s:%u proto=%s%s%s%s rule=%s decoy=%s ttl=%u", tag,
               sip, mctx->src_port, dip, mctx->dst_port,
               ff_proto_to_name(mctx->l7.proto), mctx->l7.domain[0] ? "(" : "",
               mctx->l7.domain[0] ? mctx->l7.domain : "",
               mctx->l7.domain[0] ? ")" : "", rule ? rule : "-",
               decoy ? decoy : "-", (unsigned) ttl);
    } else {
        FF_DBG("%s %s:%u -> %s:%u rule=%s decoy=%s ttl=%u", tag, sip,
               mctx->src_port, dip, mctx->dst_port, rule ? rule : "-",
               decoy ? decoy : "-", (unsigned) ttl);
    }
}

/* Populate match context directly from kernel NFQA_CT + ctmark (stateless) */
static void build_match_ctx(const ff_nfq_pkt_t *pkt, const ff_pkt_meta_t *m,
                            ff_l4_t l4, int is_egress, ff_match_ctx_t *mctx)
{
    memset(mctx, 0, sizeof(*mctx));
    mctx->l4 = l4;

    if (is_egress) {
        mctx->direction = pkt->is_reply ? FF_DIR_INBOUND : FF_DIR_OUTBOUND;
    } else {
        mctx->direction = FF_DIR_INBOUND;
    }

    if (pkt->ct_orig.valid) {
        mctx->src_ip = pkt->ct_orig.src_ip;
        mctx->src_port = pkt->ct_orig.sport;
        if (mctx->direction == FF_DIR_INBOUND && pkt->ct_reply.valid) {
            mctx->dst_ip = pkt->ct_reply.src_ip;
            mctx->dst_port = pkt->ct_reply.sport;
        } else {
            mctx->dst_ip = pkt->ct_orig.dst_ip;
            mctx->dst_port = pkt->ct_orig.dport;
        }
    } else if (pkt->is_reply) {
        mctx->src_ip = m->dst_ip;
        mctx->src_port = m->dport;
        mctx->dst_ip = m->src_ip;
        mctx->dst_port = m->sport;
    } else {
        mctx->src_ip = m->src_ip;
        mctx->src_port = m->sport;
        mctx->dst_ip = m->dst_ip;
        mctx->dst_port = m->dport;
    }
}

/* Resolve exact WAN post-NAT 5-tuple for notrack decoy injection */
static void resolve_wan_tuple(const ff_nfq_pkt_t *pkt, const ff_pkt_meta_t *m,
                              int is_egress, int wan_ifindex, ff_ip_t *wan_src,
                              ff_ip_t *wan_dst, uint16_t *sport_be,
                              uint16_t *dport_be)
{
    if (is_egress) {
        *wan_src = m->src_ip;
        *wan_dst = m->dst_ip;
        *sport_be = htons(m->sport);
        *dport_be = htons(m->dport);

        /* Under legacy iptables, mangle POSTROUTING runs before nat
         * POSTROUTING; translate src IP/port from conntrack or WAN iface. */
        if (ff_fw_is_iptables()) {
            if (pkt->is_reply && pkt->ct_orig.valid) {
                *wan_src = pkt->ct_orig.dst_ip;
                *sport_be = htons(pkt->ct_orig.dport);
            } else if (!pkt->is_reply && pkt->ct_reply.valid &&
                       !ff_net_ip_equal(&pkt->ct_reply.dst_ip, &m->src_ip)) {
                *wan_src = pkt->ct_reply.dst_ip;
                *sport_be = htons(pkt->ct_reply.dport);
            } else if (!pkt->is_reply && m->family == AF_INET &&
                       g_ctx.cfg.mode == FF_MODE_ROUTER) {
                struct in_addr wan_v4;
                if (get_iface_ipv4(wan_ifindex, &wan_v4) == 0) {
                    wan_src->family = AF_INET;
                    wan_src->u.v4 = wan_v4;
                }
            }
        }
    } else {
        /* Ingress (INPUT/FORWARD): send decoy back out WAN toward client */
        if (pkt->ct_orig.valid) {
            *wan_src = pkt->ct_orig.dst_ip;
            *wan_dst = pkt->ct_orig.src_ip;
            *sport_be = htons(pkt->ct_orig.dport);
            *dport_be = htons(pkt->ct_orig.sport);
        } else {
            *wan_src = m->dst_ip;
            *wan_dst = m->src_ip;
            *sport_be = htons(m->dport);
            *dport_be = htons(m->sport);
        }
    }
}

static int has_payload_rules_for(ff_l4_t l4, ff_dir_t dir)
{
    for (size_t i = 0; i < g_ctx.cfg.payload_rule_cnt; i++) {
        const ff_rule_t *r = &g_ctx.cfg.payload_rules[i];
        if ((r->l4 == FF_L4_ANY || r->l4 == l4) && (r->direction & dir)) {
            return 1;
        }
    }
    return 0;
}

static int has_tls_domain_rule(ff_dir_t dir)
{
    for (size_t i = 0; i < g_ctx.cfg.payload_rule_cnt; i++) {
        const ff_rule_t *r = &g_ctx.cfg.payload_rules[i];
        if ((r->l4 == FF_L4_ANY || r->l4 == FF_L4_TCP) &&
            (r->direction & dir) && r->domain_cnt > 0 &&
            (r->proto_mask == 0 || (r->proto_mask & FF_PROTO_TLS))) {
            return 1;
        }
    }
    return 0;
}

static void handle_tcp(ff_nfq_pkt_t *pkt, ff_pkt_meta_t *m, int is_egress,
                       int wan_ifindex, ff_verdict_t *out,
                       ff_accept_now_fn accept_now, void *accept_arg)
{
    struct tcphdr *tcph = m->tcph;
    ff_match_ctx_t mctx;
    ff_decision_t dec;
    ff_ip_t wan_src, wan_dst;
    uint16_t sport_be, dport_be;

    if (tcph->fin || tcph->rst) {
        return;
    }

    /* Outbound SYN: strip TCP Fast Open cookie so payload isn't piggybacked */
    if (is_egress && !pkt->is_reply && tcph->syn && !tcph->ack) {
        out->modified = ff_pkt_strip_tfo(pkt->pkt_data, pkt->pkt_len, m);
        out->set_ct_done = 0;
        return;
    }

    build_match_ctx(pkt, m, FF_L4_TCP, is_egress, &mctx);
    resolve_wan_tuple(pkt, m, is_egress, wan_ifindex, &wan_src, &wan_dst,
                      &sport_be, &dport_be);

    /* Inbound SYN-ACK leaving WAN: evaluate early rules */
    if (is_egress && pkt->is_reply && tcph->syn && tcph->ack) {
        ff_rule_eval_early(&g_ctx.cfg, &mctx, &dec);
        if (dec.matched) {
            const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
            uint32_t seq_new = htonl(ntohl(tcph->seq) + 1);
            if (accept_now) {
                accept_now(accept_arg, 1);
            }
            if (inject_tcp_decoy(wan_ifindex, &wan_src, &wan_dst,
                                 g_ctx.cfg.ttl, sport_be, dport_be, seq_new,
                                 tcph->ack_seq, d, g_ctx.cfg.repeat) == 0) {
                log_inject("[TCP-EARLY-IN]", &mctx,
                           g_ctx.cfg.early_rules[dec.rule_idx].name, d->name,
                           g_ctx.cfg.ttl);
            }
            out->set_ct_done = 1;
            return;
        }
        if (!has_payload_rules_for(FF_L4_TCP, FF_DIR_INBOUND)) {
            out->set_ct_done = 1;
        }
        return;
    }

    if (tcph->syn) {
        return;
    }

    /* Outbound 3rd-handshake pure ACK: evaluate early rules */
    if (m->payload_len == 0) {
        if (is_egress && !pkt->is_reply) {
            ff_rule_eval_early(&g_ctx.cfg, &mctx, &dec);
            if (dec.matched) {
                const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
                if (inject_tcp_decoy(wan_ifindex, &wan_src, &wan_dst,
                                     g_ctx.cfg.ttl, sport_be, dport_be,
                                     tcph->seq, tcph->ack_seq, d,
                                     g_ctx.cfg.repeat) == 0) {
                    log_inject("[TCP-EARLY-OUT]", &mctx,
                               g_ctx.cfg.early_rules[dec.rule_idx].name,
                               d->name, g_ctx.cfg.ttl);
                }
                out->set_ct_done = 1;
                return;
            }
            if (!has_payload_rules_for(FF_L4_TCP, FF_DIR_OUTBOUND)) {
                out->set_ct_done = 1;
            }
        }
        return;
    }

    /* Data packet: check early rules first (e.g. piggybacked data on 3WHS ACK)
     */
    if (g_ctx.cfg.early_rule_cnt > 0) {
        ff_rule_eval_early(&g_ctx.cfg, &mctx, &dec);
        if (dec.matched) {
            const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
            uint32_t seq_be = is_egress ? tcph->seq : tcph->ack_seq;
            uint32_t ack_be = is_egress ? tcph->ack_seq
                                        : htonl(ntohl(tcph->seq) +
                                                (uint32_t) m->payload_len);
            if (inject_tcp_decoy(wan_ifindex, &wan_src, &wan_dst,
                                 g_ctx.cfg.ttl, sport_be, dport_be, seq_be,
                                 ack_be, d, g_ctx.cfg.repeat) == 0) {
                log_inject(is_egress ? "[TCP-EARLY-OUT]" : "[TCP-EARLY-IN]",
                           &mctx, g_ctx.cfg.early_rules[dec.rule_idx].name,
                           d->name, g_ctx.cfg.ttl);
            }
            out->set_ct_done = 1;
            return;
        }
    }

    /* Payload L7 stage with split TLS ClientHello reassembly */
    ff_reasm_key_t rkey = {mctx.src_ip, mctx.dst_ip, mctx.src_port,
                           mctx.dst_port};
    const uint8_t *rbuf = NULL;
    size_t rlen = 0;
    uint32_t seq_host = ntohl(tcph->seq);
    int rstate = ff_reasm_feed(&rkey, seq_host, m->payload, m->payload_len,
                               &rbuf, &rlen);

    if (rstate == 1) {
        /* Still accumulating split ClientHello; keep ct DONE unset */
        out->set_ct_done = 0;
        return;
    }

    mctx.has_l7 = 1;
    if (rstate == 2) {
        ff_proto_detect(FF_L4_TCP, rbuf, rlen, &mctx.l7);
        ff_reasm_drop(&rkey);
    } else {
        ff_proto_detect(FF_L4_TCP, m->payload, m->payload_len, &mctx.l7);
        if (mctx.l7.need_more && has_tls_domain_rule(mctx.direction)) {
            if (ff_reasm_start(&rkey, seq_host, mctx.l7.expected_len,
                               m->payload, m->payload_len) == 0) {
                out->set_ct_done = 0;
                return;
            }
        }
    }

    /* Final payload decision: mark flow DONE in kernel conntrack */
    out->set_ct_done = 1;

    ff_rule_eval_payload(&g_ctx.cfg, &mctx, &dec);
    if (!dec.matched) {
        FF_DBG("[TCP-SKIP] proto=%s domain=%s",
               ff_proto_to_name(mctx.l7.proto), mctx.l7.domain);
        return;
    }

    const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
    uint32_t seq_be = is_egress ? tcph->seq : tcph->ack_seq;
    uint32_t ack_be = is_egress ? tcph->ack_seq
                                : htonl(ntohl(tcph->seq) +
                                        (uint32_t) m->payload_len);
    if (inject_tcp_decoy(wan_ifindex, &wan_src, &wan_dst, g_ctx.cfg.ttl,
                         sport_be, dport_be, seq_be, ack_be, d,
                         g_ctx.cfg.repeat) == 0) {
        log_inject(is_egress ? "[TCP-L7-OUT]" : "[TCP-L7-IN]", &mctx,
                   g_ctx.cfg.payload_rules[dec.rule_idx].name, d->name,
                   g_ctx.cfg.ttl);
    }
}

static void handle_udp(ff_nfq_pkt_t *pkt, ff_pkt_meta_t *m, int is_egress,
                       int wan_ifindex, ff_verdict_t *out)
{
    ff_match_ctx_t mctx;
    ff_decision_t dec;
    ff_ip_t wan_src, wan_dst;
    uint16_t sport_be, dport_be;

    build_match_ctx(pkt, m, FF_L4_UDP, is_egress, &mctx);
    resolve_wan_tuple(pkt, m, is_egress, wan_ifindex, &wan_src, &wan_dst,
                      &sport_be, &dport_be);

    out->set_ct_done = 1;

    /* Early rules first */
    if (g_ctx.cfg.early_rule_cnt > 0) {
        ff_rule_eval_early(&g_ctx.cfg, &mctx, &dec);
        if (dec.matched) {
            const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
            if (inject_udp_decoy(wan_ifindex, &wan_src, &wan_dst,
                                 g_ctx.cfg.ttl, sport_be, dport_be, d,
                                 g_ctx.cfg.repeat) == 0) {
                log_inject(is_egress ? "[UDP-EARLY-OUT]" : "[UDP-EARLY-IN]",
                           &mctx, g_ctx.cfg.early_rules[dec.rule_idx].name,
                           d->name, g_ctx.cfg.ttl);
            }
            return;
        }
    }

    /* Payload L7 stage */
    mctx.has_l7 = 1;
    ff_proto_detect(FF_L4_UDP, m->payload, m->payload_len, &mctx.l7);
    ff_rule_eval_payload(&g_ctx.cfg, &mctx, &dec);
    if (!dec.matched) {
        FF_DBG("[UDP-SKIP] proto=%s domain=%s",
               ff_proto_to_name(mctx.l7.proto), mctx.l7.domain);
        return;
    }

    const ff_decoy_t *d = &g_ctx.cfg.decoys[dec.decoy_idx];
    if (inject_udp_decoy(wan_ifindex, &wan_src, &wan_dst, g_ctx.cfg.ttl,
                         sport_be, dport_be, d, g_ctx.cfg.repeat) == 0) {
        log_inject(is_egress ? "[UDP-L7-OUT]" : "[UDP-L7-IN]", &mctx,
                   g_ctx.cfg.payload_rules[dec.rule_idx].name, d->name,
                   g_ctx.cfg.ttl);
    }
}

void ff_rawsend_handle(ff_nfq_pkt_t *pkt, ff_verdict_t *out,
                       ff_accept_now_fn accept_now, void *accept_arg)
{
    ff_pkt_meta_t meta;
    int is_egress = (pkt->hook == NF_INET_POST_ROUTING ||
                     pkt->hook == NF_INET_LOCAL_OUT);
    int wan_ifindex = is_egress ? (int) pkt->oif : (int) pkt->iif;

    out->verdict = NF_ACCEPT;
    out->set_ct_done = 0;
    out->modified = 0;

    if (wan_ifindex <= 0) {
        return;
    }
    if (ff_pkt_parse(pkt->pkt_data, pkt->pkt_len, &meta) < 0) {
        return;
    }
    if ((meta.family == AF_INET && !g_ctx.cfg.use_ipv4) ||
        (meta.family == AF_INET6 && !g_ctx.cfg.use_ipv6)) {
        return;
    }

    if (meta.l4_proto == IPPROTO_TCP) {
        handle_tcp(pkt, &meta, is_egress, wan_ifindex, out, accept_now,
                   accept_arg);
    } else if (meta.l4_proto == IPPROTO_UDP) {
        handle_udp(pkt, &meta, is_egress, wan_ifindex, out);
    }
}
