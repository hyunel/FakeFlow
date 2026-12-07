/*
 * nfqueue.c - FakeFlow libmnl-based NFQUEUE + conntrack integration
 *
 * Uses libmnl + libnetfilter_queue (nfq_nlmsg_*) directly with:
 *   - NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_CONNTRACK | NFQA_CFG_F_GSO
 *   - NETLINK_NO_ENOBUFS
 *   - Direct parsing of NFQA_CT (CTA_TUPLE_ORIG, CTA_TUPLE_REPLY)
 *     and NFQA_CT_INFO (IP_CT_IS_REPLY)
 *   - Direct kernel ct->mark update via NFQA_CT (CTA_MARK + CTA_MARK_MASK)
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
#include "nfqueue.h"

#include <arpa/inet.h>
#include <errno.h>
#include <libmnl/libmnl.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "common.h"
#include "logging.h"
#include "rawsend.h"
#include "sysutil.h"

#ifndef NETLINK_NO_ENOBUFS
#define NETLINK_NO_ENOBUFS 5
#endif

/* Only the first data packet's leading bytes are classified */
#define NFQ_COPY_LEN     4096
#define NFQ_RECV_BUF     65536
#define NFQ_QUEUE_MAXLEN 4096 /* kernel default 1024; overflow = fail-open */

static struct mnl_socket *g_nl = NULL;
static uint32_t g_portid = 0;

/* ---------------- NFQA_CT Nested Attribute Parsers ---------------- */

static int parse_tuple_ip_cb(const struct nlattr *attr, void *data)
{
    ff_ct_tuple_t *t = (ff_ct_tuple_t *) data;
    uint16_t type = mnl_attr_get_type(attr);
    uint16_t len = mnl_attr_get_payload_len(attr);

    if (type == CTA_IP_V4_SRC && len == 4) {
        t->src_ip.family = AF_INET;
        memcpy(&t->src_ip.u.v4, mnl_attr_get_payload(attr), 4);
    } else if (type == CTA_IP_V4_DST && len == 4) {
        t->dst_ip.family = AF_INET;
        memcpy(&t->dst_ip.u.v4, mnl_attr_get_payload(attr), 4);
    } else if (type == CTA_IP_V6_SRC && len == 16) {
        t->src_ip.family = AF_INET6;
        memcpy(&t->src_ip.u.v6, mnl_attr_get_payload(attr), 16);
    } else if (type == CTA_IP_V6_DST && len == 16) {
        t->dst_ip.family = AF_INET6;
        memcpy(&t->dst_ip.u.v6, mnl_attr_get_payload(attr), 16);
    }
    return MNL_CB_OK;
}

static int parse_tuple_proto_cb(const struct nlattr *attr, void *data)
{
    ff_ct_tuple_t *t = (ff_ct_tuple_t *) data;
    uint16_t type = mnl_attr_get_type(attr);

    if (type == CTA_PROTO_SRC_PORT && mnl_attr_get_payload_len(attr) == 2) {
        t->sport = ntohs(mnl_attr_get_u16(attr));
    } else if (type == CTA_PROTO_DST_PORT &&
               mnl_attr_get_payload_len(attr) == 2) {
        t->dport = ntohs(mnl_attr_get_u16(attr));
    }
    return MNL_CB_OK;
}

static int parse_tuple_cb(const struct nlattr *attr, void *data)
{
    ff_ct_tuple_t *t = (ff_ct_tuple_t *) data;
    uint16_t type = mnl_attr_get_type(attr);

    if (type == CTA_TUPLE_IP) {
        mnl_attr_parse_nested(attr, parse_tuple_ip_cb, t);
    } else if (type == CTA_TUPLE_PROTO) {
        mnl_attr_parse_nested(attr, parse_tuple_proto_cb, t);
    }
    return MNL_CB_OK;
}

static int parse_ct_cb(const struct nlattr *attr, void *data)
{
    ff_nfq_pkt_t *p = (ff_nfq_pkt_t *) data;
    uint16_t type = mnl_attr_get_type(attr);

    if (type == CTA_TUPLE_ORIG) {
        mnl_attr_parse_nested(attr, parse_tuple_cb, &p->ct_orig);
        if (p->ct_orig.src_ip.family != 0 && p->ct_orig.dst_ip.family != 0) {
            p->ct_orig.valid = 1;
        }
    } else if (type == CTA_TUPLE_REPLY) {
        mnl_attr_parse_nested(attr, parse_tuple_cb, &p->ct_reply);
        if (p->ct_reply.src_ip.family != 0 && p->ct_reply.dst_ip.family != 0) {
            p->ct_reply.valid = 1;
        }
    }
    return MNL_CB_OK;
}

/* ---------------- Verdict Sending ---------------- */

static int send_verdict(uint32_t pkt_id, uint32_t verdict, int set_ct_done,
                        const uint8_t *mod_pkt, size_t mod_len)
{
    char buf[NFQ_COPY_LEN + 512];
    struct nlmsghdr *nlh = nfq_nlmsg_put(buf, NFQNL_MSG_VERDICT,
                                         g_ctx.cfg.nfq_num);

    nfq_nlmsg_verdict_put(nlh, (int) pkt_id, (int) verdict);
    if (set_ct_done) {
        struct nlattr *nest = mnl_attr_nest_start(nlh, NFQA_CT);
        mnl_attr_put_u32(nlh, CTA_MARK, htonl(g_ctx.cfg.ctmark_done));
        mnl_attr_put_u32(nlh, CTA_MARK_MASK, htonl(g_ctx.cfg.ctmark_done));
        mnl_attr_nest_end(nlh, nest);
    }
    if (mod_pkt && mod_len > 0 && mod_len < NFQ_COPY_LEN) {
        nfq_nlmsg_verdict_put_pkt(nlh, mod_pkt, (uint32_t) mod_len);
    }
    return mnl_socket_sendto(g_nl, nlh, nlh->nlmsg_len) < 0 ? -1 : 0;
}

typedef struct {
    uint32_t pkt_id;
    int done;
} accept_ctx_t;

static void accept_now_cb(void *arg, int set_ct_done)
{
    accept_ctx_t *a = (accept_ctx_t *) arg;
    if (!a->done) {
        (void) send_verdict(a->pkt_id, NF_ACCEPT, set_ct_done, NULL, 0);
        a->done = 1;
    }
}

static int queue_cb(const struct nlmsghdr *nlh, void *data)
{
    struct nlattr *attr[NFQA_MAX + 1];
    ff_nfq_pkt_t pkt;
    ff_verdict_t v;

    (void) data;
    memset(attr, 0, sizeof(attr));
    if (nfq_nlmsg_parse(nlh, attr) < 0) {
        return MNL_CB_OK;
    }
    if (!attr[NFQA_PACKET_HDR]) {
        return MNL_CB_OK;
    }

    struct nfqnl_msg_packet_hdr *ph = (struct nfqnl_msg_packet_hdr *)
        mnl_attr_get_payload(attr[NFQA_PACKET_HDR]);

    memset(&pkt, 0, sizeof(pkt));
    pkt.pkt_id = ntohl(ph->packet_id);
    pkt.hook = ph->hook;
    if (attr[NFQA_IFINDEX_INDEV]) {
        pkt.iif = ntohl(mnl_attr_get_u32(attr[NFQA_IFINDEX_INDEV]));
    }
    if (attr[NFQA_IFINDEX_OUTDEV]) {
        pkt.oif = ntohl(mnl_attr_get_u32(attr[NFQA_IFINDEX_OUTDEV]));
    }
    if (attr[NFQA_CT_INFO]) {
        pkt.ctinfo = ntohl(mnl_attr_get_u32(attr[NFQA_CT_INFO]));
        pkt.is_reply = (pkt.ctinfo >= IP_CT_IS_REPLY) ? 1 : 0;
    }
    if (attr[NFQA_CT]) {
        pkt.has_ct = 1;
        mnl_attr_parse_nested(attr[NFQA_CT], parse_ct_cb, &pkt);
    }
    if (attr[NFQA_PAYLOAD]) {
        pkt.pkt_data = (uint8_t *) mnl_attr_get_payload(attr[NFQA_PAYLOAD]);
        pkt.pkt_len = mnl_attr_get_payload_len(attr[NFQA_PAYLOAD]);
    }

    if (!pkt.pkt_data || pkt.pkt_len == 0) {
        (void) send_verdict(pkt.pkt_id, NF_ACCEPT, 0, NULL, 0);
        return MNL_CB_OK;
    }

    accept_ctx_t actx = {pkt.pkt_id, 0};
    memset(&v, 0, sizeof(v));
    v.verdict = NF_ACCEPT;

    ff_rawsend_handle(&pkt, &v, accept_now_cb, &actx);
    if (!actx.done) {
        (void) send_verdict(pkt.pkt_id, (uint32_t) v.verdict, v.set_ct_done,
                            v.modified ? pkt.pkt_data : NULL,
                            v.modified ? pkt.pkt_len : 0);
    }
    return MNL_CB_OK;
}

/* ---------------- Setup & Main Loop ---------------- */

static int send_cfg_ack(struct nlmsghdr *nlh)
{
    char rbuf[4096];
    nlh->nlmsg_flags |= NLM_F_ACK;
    if (mnl_socket_sendto(g_nl, nlh, nlh->nlmsg_len) < 0) {
        return -1;
    }
    ssize_t r = mnl_socket_recvfrom(g_nl, rbuf, sizeof(rbuf));
    if (r < 0) {
        return -1;
    }
    return mnl_cb_run(rbuf, (size_t) r, 0, g_portid, NULL, NULL) < 0 ? -1 : 0;
}

int ff_nfq_setup(void)
{
    char buf[512];
    struct nlmsghdr *nlh;
    int fd, opt;

    ff_nfq_cleanup();
    g_nl = mnl_socket_open(NETLINK_NETFILTER);
    if (!g_nl) {
        FF_ERR("mnl_socket_open(NETLINK_NETFILTER) failed: %s",
               strerror(errno));
        return -1;
    }
    if (mnl_socket_bind(g_nl, 0, MNL_SOCKET_AUTOPID) < 0) {
        FF_ERR("mnl_socket_bind() failed: %s", strerror(errno));
        goto fail;
    }
    g_portid = mnl_socket_get_portid(g_nl);

    nlh = nfq_nlmsg_put(buf, NFQNL_MSG_CONFIG, g_ctx.cfg.nfq_num);
    nfq_nlmsg_cfg_put_cmd(nlh, AF_UNSPEC, NFQNL_CFG_CMD_BIND);
    if (send_cfg_ack(nlh) < 0) {
        int saved = errno;
        if ((saved == EPERM || saved == EBUSY) &&
            ff_sys_kill_running(0) == 0) {
            FF_ERR("NFQUEUE %u bind failed: another instance is running",
                   (unsigned) g_ctx.cfg.nfq_num);
        } else {
            FF_ERR("NFQUEUE %u bind failed: %s", (unsigned) g_ctx.cfg.nfq_num,
                   strerror(saved));
        }
        goto fail;
    }

    /* Try FAIL_OPEN | CONNTRACK | GSO first; fall back without GSO on old
     * kernels */
    uint32_t flags = NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_CONNTRACK |
                     NFQA_CFG_F_GSO;
    nlh = nfq_nlmsg_put(buf, NFQNL_MSG_CONFIG, g_ctx.cfg.nfq_num);
    nfq_nlmsg_cfg_put_params(nlh, NFQNL_COPY_PACKET, NFQ_COPY_LEN);
    mnl_attr_put_u32(nlh, NFQA_CFG_FLAGS, htonl(flags));
    mnl_attr_put_u32(nlh, NFQA_CFG_MASK, htonl(flags));
    mnl_attr_put_u32(nlh, NFQA_CFG_QUEUE_MAXLEN, htonl(NFQ_QUEUE_MAXLEN));
    if (send_cfg_ack(nlh) < 0) {
        flags = NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_CONNTRACK;
        nlh = nfq_nlmsg_put(buf, NFQNL_MSG_CONFIG, g_ctx.cfg.nfq_num);
        nfq_nlmsg_cfg_put_params(nlh, NFQNL_COPY_PACKET, NFQ_COPY_LEN);
        mnl_attr_put_u32(nlh, NFQA_CFG_FLAGS, htonl(flags));
        mnl_attr_put_u32(nlh, NFQA_CFG_MASK, htonl(flags));
        mnl_attr_put_u32(nlh, NFQA_CFG_QUEUE_MAXLEN, htonl(NFQ_QUEUE_MAXLEN));
        if (send_cfg_ack(nlh) < 0) {
            FF_ERR("NFQUEUE config(CONNTRACK|FAIL_OPEN) failed: %s "
                   "(missing nf_conntrack_netlink kernel module?)",
                   strerror(errno));
            goto fail;
        }
        FF_WARN(
            "NFQA_CFG_F_GSO unsupported by kernel; continuing without GSO");
    }

    fd = mnl_socket_get_fd(g_nl);
    opt = 1;
    (void) setsockopt(fd, SOL_NETLINK, NETLINK_NO_ENOBUFS, &opt, sizeof(opt));
    opt = 2 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &opt, sizeof(opt)) < 0) {
        (void) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &opt, sizeof(opt));
    }

    return 0;

fail:
    ff_nfq_cleanup();
    return -1;
}

void ff_nfq_cleanup(void)
{
    if (g_nl) {
        char buf[256];
        struct nlmsghdr *nlh = nfq_nlmsg_put(buf, NFQNL_MSG_CONFIG,
                                             g_ctx.cfg.nfq_num);
        nfq_nlmsg_cfg_put_cmd(nlh, AF_UNSPEC, NFQNL_CFG_CMD_UNBIND);
        (void) mnl_socket_sendto(g_nl, nlh, nlh->nlmsg_len);
        mnl_socket_close(g_nl);
        g_nl = NULL;
        g_portid = 0;
    }
}

int ff_nfq_loop(void)
{
    uint8_t *buff = malloc(NFQ_RECV_BUF);
    int err_cnt = 0;

    if (!buff) {
        FF_ERR("malloc(NFQ_RECV_BUF) failed");
        return -1;
    }

    while (!g_ctx.exit_flag) {
        if (err_cnt >= 20) {
            FF_ERR("Too many consecutive NFQUEUE errors, exiting");
            free(buff);
            return -1;
        }
        ssize_t n = mnl_socket_recvfrom(g_nl, buff, NFQ_RECV_BUF);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            err_cnt++;
            if (errno == ENOBUFS || errno == EAGAIN || errno == ETIMEDOUT) {
                FF_WARN("NFQUEUE recv(): %s", strerror(errno));
                continue;
            }
            FF_ERR("NFQUEUE recv() fatal: %s", strerror(errno));
            free(buff);
            return -1;
        }
        if (mnl_cb_run(buff, (size_t) n, 0, g_portid, queue_cb, NULL) < 0) {
            /* NLMSG_ERROR for a verdict we sent (e.g. ct mark rejected) */
            FF_DBG("NFQUEUE verdict error: %s", strerror(errno));
            err_cnt++;
            continue;
        }
        err_cnt = 0;
    }

    free(buff);
    return 0;
}
