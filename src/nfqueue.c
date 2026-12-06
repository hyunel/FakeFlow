/*
 * nfqueue.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/if_packet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <net/if.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "common.h"
#include "firewall.h"
#include "logging.h"
#include "netutil.h"
#include "packet.h"
#include "rawsend.h"
#include "sysutil.h"

#ifndef NF_INET_PRE_ROUTING
#define NF_INET_PRE_ROUTING  0
#define NF_INET_LOCAL_IN     1
#define NF_INET_FORWARD      2
#define NF_INET_LOCAL_OUT    3
#define NF_INET_POST_ROUTING 4
#endif

#define NFQ_COPY_LEN 2048
#define NFQ_RECV_BUF 8192

static int g_nfq_fd = -1;
static struct nfq_handle *g_nfq_h = NULL;
static struct nfq_q_handle *g_nfq_qh = NULL;

typedef struct {
    struct nfq_q_handle *qh;
    uint32_t pkt_id;
    int done;
    int ret;
} nfq_accept_ctx_t;

static void nfq_accept_now(void *arg)
{
    nfq_accept_ctx_t *a = (nfq_accept_ctx_t *) arg;
    if (!a->done) {
        a->ret = nfq_set_verdict(a->qh, a->pkt_id, NF_ACCEPT, 0, NULL);
        a->done = 1;
    }
}

static int iface_pattern_match(const char *ifname, const char *pat)
{
    size_t plen = strlen(pat);
    if (plen > 0 && (pat[plen - 1] == '+' || pat[plen - 1] == '*')) {
        return strncmp(ifname, pat, plen - 1) == 0;
    }
    return strcmp(ifname, pat) == 0;
}

static int is_configured_wan(uint32_t ifidx)
{
    /* Kernel ifindex increases monotonically (redial allocates a new index),
     * so memoizing last WAN/LAN index avoids per-packet if_indextoname(). */
    static uint32_t last_wan = 0, last_lan = 0;
    char ifname[IF_NAMESIZE];
    size_t i;

    if (!ifidx || ifidx == last_lan) {
        return 0;
    }
    if (ifidx == last_wan) {
        return 1;
    }
    if (if_indextoname(ifidx, ifname)) {
        for (i = 0; i < g_ctx.cfg.iface_cnt; i++) {
            if (iface_pattern_match(ifname, g_ctx.cfg.ifaces[i])) {
                last_wan = ifidx;
                return 1;
            }
        }
    }
    last_lan = ifidx;
    return 0;
}

static int resolve_direction_and_iface(uint8_t hook, uint32_t iif,
                                       uint32_t oif, uint8_t *pkt_data,
                                       size_t pkt_len, struct sockaddr_ll *sll)
{
    if (hook == NF_INET_PRE_ROUTING || hook == NF_INET_LOCAL_IN) {
        if (!iif) {
            return -1;
        }
        sll->sll_pkttype = PACKET_HOST;
        sll->sll_ifindex = (int) iif;
        return 0;
    }
    if (hook == NF_INET_LOCAL_OUT || hook == NF_INET_POST_ROUTING ||
        (!ff_fw_is_iptables() && g_ctx.cfg.fw_mode != FF_FW_NONE)) {
        if (!oif) {
            return -1;
        }
        sll->sll_pkttype = PACKET_OUTGOING;
        sll->sll_ifindex = (int) oif;
        return 0;
    }

    /* iptables FORWARD sees both WAN->LAN and LAN->WAN post-DNAT */
    if (!g_ctx.cfg.all_ifaces) {
        if (oif && is_configured_wan(oif)) {
            sll->sll_pkttype = PACKET_OUTGOING;
            sll->sll_ifindex = (int) oif;
            return 0;
        }
        if (iif && is_configured_wan(iif)) {
            sll->sll_pkttype = PACKET_HOST;
            sll->sll_ifindex = (int) iif;
            return 0;
        }
    } else {
        ff_pkt_meta_t meta;
        if (ff_pkt_parse(pkt_data, pkt_len, &meta) == 0 &&
            ff_net_ip_is_private(&meta.dst_ip) &&
            !ff_net_ip_is_private(&meta.src_ip) && iif) {
            sll->sll_pkttype = PACKET_HOST;
            sll->sll_ifindex = (int) iif;
            return 0;
        }
    }
    if (oif) {
        sll->sll_pkttype = PACKET_OUTGOING;
        sll->sll_ifindex = (int) oif;
        return 0;
    }
    if (iif) {
        sll->sll_pkttype = PACKET_HOST;
        sll->sll_ifindex = (int) iif;
        return 0;
    }
    return -1;
}

static int nfq_cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                  struct nfq_data *nfa, void *data)
{
    struct nfqnl_msg_packet_hdr *ph;
    struct nfqnl_msg_packet_hw *hwph;
    unsigned char *pkt_data = NULL;
    struct sockaddr_ll sll;
    uint32_t pkt_id, iif, oif;
    int pkt_len, verdict, modified = 0;

    (void) nfmsg;
    (void) data;

    ph = nfq_get_msg_packet_hdr(nfa);
    if (!ph) {
        return -1;
    }
    pkt_id = ntohl(ph->packet_id);

    pkt_len = nfq_get_payload(nfa, &pkt_data);
    if (pkt_len <= 0 || !pkt_data) {
        return nfq_set_verdict(qh, pkt_id, NF_ACCEPT, 0, NULL);
    }

    iif = nfq_get_indev(nfa);
    oif = nfq_get_outdev(nfa);

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = ph->hw_protocol;
    if (resolve_direction_and_iface(ph->hook, iif, oif, pkt_data,
                                    (size_t) pkt_len, &sll) < 0) {
        return nfq_set_verdict(qh, pkt_id, NF_ACCEPT, 0, NULL);
    }

    hwph = nfq_get_packet_hw(nfa);
    if (hwph) {
        uint16_t alen = ntohs(hwph->hw_addrlen);
        if (alen > 0 && alen <= sizeof(hwph->hw_addr)) {
            sll.sll_halen = (unsigned char) alen;
            memcpy(sll.sll_addr, hwph->hw_addr, alen);
        }
    }

    nfq_accept_ctx_t actx = {qh, pkt_id, 0, 0};
    verdict = ff_rawsend_handle(&sll, pkt_data, (size_t) pkt_len, &modified,
                                nfq_accept_now, &actx);
    if (actx.done) {
        return actx.ret;
    }
    if (verdict < 0) {
        return nfq_set_verdict(qh, pkt_id, NF_ACCEPT, 0, NULL);
    }

    /* Only write back modified packets when not truncated (e.g. SYN TFO strip)
     */
    if (modified && verdict != NF_DROP && pkt_len < NFQ_COPY_LEN) {
        return nfq_set_verdict(qh, pkt_id, (uint32_t) verdict,
                               (uint32_t) pkt_len, pkt_data);
    }
    return nfq_set_verdict(qh, pkt_id, (uint32_t) verdict, 0, NULL);
}

int ff_nfq_setup(void)
{
    int opt = 0;
    socklen_t opt_len = sizeof(opt);

    g_nfq_h = nfq_open();
    if (!g_nfq_h) {
        FF_ERR("nfq_open() failed: %s", strerror(errno));
        return -1;
    }

    g_nfq_qh = nfq_create_queue(g_nfq_h, (uint16_t) g_ctx.cfg.nfq_num, &nfq_cb,
                                NULL);
    if (!g_nfq_qh) {
        int saved = errno;
        if (saved == EPERM && ff_sys_kill_running(0) == 0) {
            FF_ERR("nfq_create_queue() failed: another instance is running");
        } else {
            FF_ERR("nfq_create_queue(%u) failed: %s",
                   (unsigned) g_ctx.cfg.nfq_num, strerror(saved));
        }
        goto fail_close;
    }

    if (nfq_set_mode(g_nfq_qh, NFQNL_COPY_PACKET, NFQ_COPY_LEN) < 0) {
        FF_ERR("nfq_set_mode() failed: %s", strerror(errno));
        goto fail_destroy;
    }

    if (nfq_set_queue_flags(g_nfq_qh, NFQA_CFG_F_FAIL_OPEN,
                            NFQA_CFG_F_FAIL_OPEN) < 0) {
        FF_ERR("nfq_set_queue_flags(FAIL_OPEN) failed: %s", strerror(errno));
        goto fail_destroy;
    }

    g_nfq_fd = nfq_fd(g_nfq_h);
    if (getsockopt(g_nfq_fd, SOL_SOCKET, SO_RCVBUF, &opt, &opt_len) == 0 &&
        opt < 1048576) {
        opt = 1048576;
        (void) setsockopt(g_nfq_fd, SOL_SOCKET, SO_RCVBUFFORCE, &opt,
                          sizeof(opt));
    }

    return 0;

fail_destroy:
    nfq_destroy_queue(g_nfq_qh);
    g_nfq_qh = NULL;
fail_close:
    nfq_close(g_nfq_h);
    g_nfq_h = NULL;
    g_nfq_fd = -1;
    return -1;
}

void ff_nfq_cleanup(void)
{
    if (g_nfq_qh) {
        nfq_destroy_queue(g_nfq_qh);
        g_nfq_qh = NULL;
    }
    if (g_nfq_h) {
        nfq_close(g_nfq_h);
        g_nfq_h = NULL;
        g_nfq_fd = -1;
    }
}

int ff_nfq_loop(void)
{
    uint8_t buff[NFQ_RECV_BUF] __attribute__((aligned(8)));
    int err_cnt = 0;

    while (!g_ctx.exit_flag) {
        if (err_cnt >= 20) {
            FF_ERR("Too many consecutive NFQUEUE errors, exiting");
            return -1;
        }
        ssize_t n = recv(g_nfq_fd, buff, sizeof(buff), 0);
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
            return -1;
        }
        if (nfq_handle_packet(g_nfq_h, (char *) buff, (int) n) < 0) {
            err_cnt++;
            continue;
        }
        err_cnt = 0;
    }
    return 0;
}
