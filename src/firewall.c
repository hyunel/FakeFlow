/*
 * firewall.c - FakeFlow unified Netfilter (nftables inet / iptables) setup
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
#include "firewall.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "logging.h"
#include "rule.h"
#include "sysutil.h"

static int g_using_iptables = 0;

int ff_fw_is_iptables(void)
{
    return g_using_iptables;
}

static const char *const PRIV4[] = {
    "0.0.0.0/8",      "10.0.0.0/8",    "100.64.0.0/10",  "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"};
static const char *const PRIV6[] = {
    "::/127",    "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
    "2002::/16", "fc00::/7",      "fe80::/10"};

#define PRIV4_CNT (sizeof(PRIV4) / sizeof(PRIV4[0]))
#define PRIV6_CNT (sizeof(PRIV6) / sizeof(PRIV6[0]))

typedef struct {
    int need_tcp;
    int need_tcp_synack;
    int need_tcp_pay;
    int need_udp;
    int need_local_out;
    uint8_t pos_macs[FF_MAX_MACS][6];
    size_t pos_mac_cnt;
    ff_port_range_t auto_ports[FF_MAX_PORTS];
    size_t auto_port_cnt;
} fw_plan_t;

static int append_fmt(char *buf, size_t sz, size_t *off, const char *fmt, ...)
{
    va_list ap;
    int n;
    if (*off >= sz) {
        return -1;
    }
    va_start(ap, fmt);
    n = vsnprintf(buf + *off, sz - *off, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t) n >= sz - *off) {
        return -1;
    }
    *off += (size_t) n;
    return 0;
}

static void add_unique_port(ff_port_range_t *dst, size_t *cnt, size_t cap,
                            uint16_t min, uint16_t max, int *overflow)
{
    size_t i;
    for (i = 0; i < *cnt; i++) {
        if (dst[i].min == min && dst[i].max == max) {
            return;
        }
    }
    if (*cnt >= cap) {
        *overflow = 1;
        return;
    }
    dst[*cnt].min = min;
    dst[*cnt].max = max;
    dst[*cnt].negate = 0;
    (*cnt)++;
}

static int collect_rule_pos_ports(const ff_port_range_t *src, size_t scnt,
                                  ff_port_range_t *dst, size_t *dcnt,
                                  int *overflow)
{
    size_t i;
    int has_pos = 0;
    for (i = 0; i < scnt; i++) {
        if (src[i].negate) {
            return 0;
        }
        has_pos = 1;
    }
    if (!has_pos) {
        return 0;
    }
    for (i = 0; i < scnt; i++) {
        add_unique_port(dst, dcnt, FF_MAX_PORTS, src[i].min, src[i].max,
                        overflow);
    }
    return 1;
}

/* Single pass to derive kernel prefilter envelope from config rules */
static void analyze_rules(const ff_config_t *cfg, fw_plan_t *p)
{
    size_t i, j, k;
    int all_pos_mac = (cfg->rule_cnt > 0);
    int all_pos_port = (cfg->rule_cnt > 0 && cfg->nf_port_cnt == 0);
    int port_overflow = 0;

    memset(p, 0, sizeof(*p));

    for (i = 0; i < cfg->rule_cnt; i++) {
        const ff_rule_t *r = &cfg->rules[i];
        int rule_pos_mac = (r->mac_cnt > 0);
        for (j = 0; j < r->mac_cnt; j++) {
            if (r->macs[j].negate) {
                rule_pos_mac = 0;
                break;
            }
        }
        if (rule_pos_mac) {
            for (j = 0; j < r->mac_cnt && all_pos_mac; j++) {
                int dup = 0;
                for (k = 0; k < p->pos_mac_cnt; k++) {
                    if (memcmp(p->pos_macs[k], r->macs[j].addr, 6) == 0) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup) {
                    if (p->pos_mac_cnt >= FF_MAX_MACS) {
                        all_pos_mac = 0;
                    } else {
                        memcpy(p->pos_macs[p->pos_mac_cnt++], r->macs[j].addr,
                               6);
                    }
                }
            }
        } else {
            all_pos_mac = 0;
            p->need_local_out = 1;
        }

        if (all_pos_port) {
            int sp = collect_rule_pos_ports(r->src_ports, r->src_port_cnt,
                                            p->auto_ports, &p->auto_port_cnt,
                                            &port_overflow);
            int dp = collect_rule_pos_ports(r->dst_ports, r->dst_port_cnt,
                                            p->auto_ports, &p->auto_port_cnt,
                                            &port_overflow);
            int ap = collect_rule_pos_ports(r->any_ports, r->any_port_cnt,
                                            p->auto_ports, &p->auto_port_cnt,
                                            &port_overflow);
            if ((!sp && !dp && !ap) || port_overflow) {
                all_pos_port = 0;
            }
        }

        if (r->l4 == FF_L4_TCP || r->l4 == FF_L4_ANY) {
            p->need_tcp = 1;
            if (r->trigger == FF_TRIGGER_HANDSHAKE ||
                (r->trigger == FF_TRIGGER_AUTO && !ff_rule_needs_l7(r))) {
                p->need_tcp_synack = 1;
            }
            if (r->trigger == FF_TRIGGER_PAYLOAD ||
                (r->trigger == FF_TRIGGER_AUTO && ff_rule_needs_l7(r))) {
                p->need_tcp_pay = 1;
            }
        }
        if (r->l4 == FF_L4_UDP || r->l4 == FF_L4_ANY) {
            p->need_udp = 1;
        }
    }

    if (!all_pos_mac) {
        p->pos_mac_cnt = 0;
    }
    if (!all_pos_port) {
        p->auto_port_cnt = 0;
    }
}

/* --- Unified nftables (table inet fakeflow) backend --- */

static size_t count_ports(const ff_port_range_t *list, size_t cnt, int negate)
{
    size_t i, c = 0;
    for (i = 0; i < cnt; i++) {
        if ((list[i].negate ? 1 : 0) == (negate ? 1 : 0)) {
            c++;
        }
    }
    return c;
}

static int append_nft_ports(char *buf, size_t sz, size_t *off,
                            const ff_port_range_t *list, size_t cnt,
                            int negate)
{
    size_t i, n = 0;
    if (append_fmt(buf, sz, off, "{ ") < 0) {
        return -1;
    }
    for (i = 0; i < cnt; i++) {
        if ((list[i].negate ? 1 : 0) != (negate ? 1 : 0)) {
            continue;
        }
        if (n++ > 0 && append_fmt(buf, sz, off, ", ") < 0) {
            return -1;
        }
        if (list[i].min == list[i].max) {
            if (append_fmt(buf, sz, off, "%u", (unsigned) list[i].min) < 0) {
                return -1;
            }
        } else if (append_fmt(buf, sz, off, "%u-%u", (unsigned) list[i].min,
                              (unsigned) list[i].max) < 0) {
            return -1;
        }
    }
    return append_fmt(buf, sz, off, " }");
}

static int append_nft_port_return(char *buf, size_t sz, size_t *off,
                                  const char *l4, const ff_port_range_t *list,
                                  size_t cnt, int select_neg)
{
    if (count_ports(list, cnt, select_neg) == 0) {
        return 0;
    }
    if (append_fmt(buf, sz, off, "    %s sport ", l4) < 0 ||
        append_nft_ports(buf, sz, off, list, cnt, select_neg) < 0 ||
        append_fmt(buf, sz, off, " return;\n    %s dport ", l4) < 0 ||
        append_nft_ports(buf, sz, off, list, cnt, select_neg) < 0 ||
        append_fmt(buf, sz, off, " return;\n") < 0) {
        return -1;
    }
    return 0;
}

static int append_nft_port_allow_only(char *buf, size_t sz, size_t *off,
                                      const char *l4,
                                      const ff_port_range_t *list, size_t cnt)
{
    if (count_ports(list, cnt, 0) == 0) {
        return 0;
    }
    if (append_fmt(buf, sz, off, "    %s sport != ", l4) < 0 ||
        append_nft_ports(buf, sz, off, list, cnt, 0) < 0 ||
        append_fmt(buf, sz, off, " %s dport != ", l4) < 0 ||
        append_nft_ports(buf, sz, off, list, cnt, 0) < 0 ||
        append_fmt(buf, sz, off, " return;\n") < 0) {
        return -1;
    }
    return 0;
}

static int append_nft_hook_chain(char *buf, size_t sz, size_t *off,
                                 const ff_config_t *cfg, const fw_plan_t *p,
                                 const char *cname, const char *hook_spec,
                                 int is_in, int filter_mac)
{
    size_t i;
    const char *adir = is_in ? "saddr" : "daddr";
    const char *ifkw = is_in ? "iifname" : "oifname";

    if (append_fmt(buf, sz, off,
                   "  chain %s {\n    type filter hook %s; policy accept;\n",
                   cname, hook_spec) < 0) {
        return -1;
    }
    if (!cfg->use_ipv4 &&
        append_fmt(buf, sz, off, "    meta nfproto ipv4 return;\n") < 0) {
        return -1;
    }
    if (!cfg->use_ipv6 &&
        append_fmt(buf, sz, off, "    meta nfproto ipv6 return;\n") < 0) {
        return -1;
    }
    if (cfg->all_ifaces &&
        append_fmt(buf, sz, off, "    %s \"lo\" return;\n", ifkw) < 0) {
        return -1;
    }
    if (cfg->use_ipv4) {
        for (i = 0; i < PRIV4_CNT; i++) {
            if (append_fmt(buf, sz, off, "    ip %s %s return;\n", adir,
                           PRIV4[i]) < 0) {
                return -1;
            }
        }
    }
    if (cfg->use_ipv6) {
        for (i = 0; i < PRIV6_CNT; i++) {
            if (append_fmt(buf, sz, off, "    ip6 %s %s return;\n", adir,
                           PRIV6[i]) < 0) {
                return -1;
            }
        }
    }
    if (filter_mac && p->pos_mac_cnt > 0) {
        if (append_fmt(buf, sz, off, "    ether saddr != { ") < 0) {
            return -1;
        }
        for (i = 0; i < p->pos_mac_cnt; i++) {
            if (append_fmt(buf, sz, off, "%s%02x:%02x:%02x:%02x:%02x:%02x",
                           i ? ", " : "", p->pos_macs[i][0], p->pos_macs[i][1],
                           p->pos_macs[i][2], p->pos_macs[i][3],
                           p->pos_macs[i][4], p->pos_macs[i][5]) < 0) {
                return -1;
            }
        }
        if (append_fmt(buf, sz, off, " } return;\n") < 0) {
            return -1;
        }
    }
    if (cfg->all_ifaces) {
        if (append_fmt(buf, sz, off, "    jump ff_dispatch;\n") < 0) {
            return -1;
        }
    } else {
        for (i = 0; i < cfg->iface_cnt; i++) {
            char pat[32];
            size_t len = strlen(cfg->ifaces[i]);
            snprintf(pat, sizeof(pat), "%s", cfg->ifaces[i]);
            if (len > 0 && pat[len - 1] == '+') {
                pat[len - 1] = '*';
            }
            if (append_fmt(buf, sz, off, "    %s \"%s\" jump ff_dispatch;\n",
                           ifkw, pat) < 0) {
                return -1;
            }
        }
    }
    return append_fmt(buf, sz, off, "  }\n");
}

static void nft_cleanup_all(void)
{
    char *const c_inet[] = {"nft",  "delete",   "table",
                            "inet", "fakeflow", NULL};
    char *const c_ip4[] = {"nft", "delete", "table", "ip", "fakeflow", NULL};
    char *const c_ip6[] = {"nft", "delete", "table", "ip6", "fakeflow", NULL};
    ff_sys_exec(c_inet, 1, NULL);
    ff_sys_exec(c_ip4, 1, NULL);
    ff_sys_exec(c_ip6, 1, NULL);
}

static int nft_available(void)
{
    char *const cmd[] = {"nft", "--version", NULL};
    return ff_sys_exec(cmd, 1, NULL) == 0;
}

static int try_nft_setup(const ff_config_t *cfg, const fw_plan_t *p)
{
    char script[8192];
    size_t off = 0;
    const ff_port_range_t *allow_p = cfg->nf_port_cnt ? cfg->nf_ports
                                                      : p->auto_ports;
    size_t allow_cnt = cfg->nf_port_cnt ? cfg->nf_port_cnt : p->auto_port_cnt;

    if (append_fmt(script, sizeof(script), &off,
                   "table inet fakeflow\n"
                   "delete table inet fakeflow\n"
                   "table inet fakeflow {\n"
                   "  chain ff_raw_pre {\n"
                   "    type filter hook prerouting priority raw; "
                   "policy accept;\n") < 0) {
        return -1;
    }
    if (cfg->use_ipv4 &&
        append_fmt(script, sizeof(script), &off,
                   "    icmp type time-exceeded drop;\n") < 0) {
        return -1;
    }
    if (cfg->use_ipv6 &&
        append_fmt(script, sizeof(script), &off,
                   "    icmpv6 type time-exceeded drop;\n") < 0) {
        return -1;
    }
    if (append_fmt(script, sizeof(script), &off, "  }\n") < 0) {
        return -1;
    }

    if (append_nft_hook_chain(script, sizeof(script), &off, cfg, p, "ff_in",
                              "prerouting priority dstnat + 5", 1, 0) < 0 ||
        append_nft_hook_chain(script, sizeof(script), &off, cfg, p, "ff_fwd",
                              "forward priority mangle - 5", 0, 1) < 0) {
        return -1;
    }
    if (p->need_local_out &&
        append_nft_hook_chain(script, sizeof(script), &off, cfg, p, "ff_out",
                              "output priority mangle - 5", 0, 0) < 0) {
        return -1;
    }

    if (append_fmt(script, sizeof(script), &off,
                   "  chain ff_dispatch {\n"
                   "    meta mark and %" PRIu32 " == %" PRIu32 " return;\n",
                   cfg->fwmask, cfg->fwmark) < 0) {
        return -1;
    }

    if (p->need_tcp) {
        if (append_nft_port_return(script, sizeof(script), &off, "tcp",
                                   cfg->nf_ports, cfg->nf_port_cnt, 1) < 0 ||
            append_nft_port_allow_only(script, sizeof(script), &off, "tcp",
                                       allow_p, allow_cnt) < 0) {
            return -1;
        }
    }
    if (p->need_udp) {
        if (append_nft_port_return(script, sizeof(script), &off, "udp",
                                   cfg->nf_ports, cfg->nf_port_cnt, 1) < 0 ||
            append_nft_port_allow_only(script, sizeof(script), &off, "udp",
                                       allow_p, allow_cnt) < 0) {
            return -1;
        }
    }

    if (p->need_tcp) {
        const char *syn_mask = p->need_tcp_synack ? "(syn | fin | rst)"
                                                  : "(syn | ack | fin | rst)";
        if (append_fmt(script, sizeof(script), &off,
                       "    tcp flags & %s == syn queue num %" PRIu32
                       " bypass;\n",
                       syn_mask, cfg->nfq_num) < 0) {
            return -1;
        }
        if (p->need_tcp_pay &&
            append_fmt(script, sizeof(script), &off,
                       "    tcp flags & (syn | fin | rst) == 0 ct packets "
                       "2-%d queue num %" PRIu32 " bypass;\n",
                       cfg->inspect_packets, cfg->nfq_num) < 0) {
            return -1;
        }
    }
    if (p->need_udp &&
        append_fmt(script, sizeof(script), &off,
                   "    meta l4proto udp ct packets 1-%d queue num %" PRIu32
                   " bypass;\n",
                   cfg->inspect_packets, cfg->nfq_num) < 0) {
        return -1;
    }

    if (append_fmt(script, sizeof(script), &off, "  }\n}\n") < 0) {
        return -1;
    }

    char *const c_ip4[] = {"nft", "delete", "table", "ip", "fakeflow", NULL};
    char *const c_ip6[] = {"nft", "delete", "table", "ip6", "fakeflow", NULL};
    ff_sys_exec(c_ip4, 1, NULL);
    ff_sys_exec(c_ip6, 1, NULL);

    char *const add_cmd[] = {"nft", "-f", "-", NULL};
    if (ff_sys_exec(add_cmd, 0, script) < 0) {
        nft_cleanup_all();
        return -1;
    }
    return 0;
}

/* --- Symmetric iptables / ip6tables -t mangle fallback --- */

static int ipt_run(const char *bin, char *const args[], int silent)
{
    char *argv[32];
    int i = 0, j = 0;
    argv[i++] = (char *) bin;
    argv[i++] = "-w";
    argv[i++] = "-t";
    argv[i++] = "mangle";
    while (args[j] && i < 31) {
        argv[i++] = args[j++];
    }
    argv[i] = NULL;
    return ff_sys_exec(argv, silent, NULL);
}

static void ipt_cleanup_family(int is_v6)
{
    const char *bin = is_v6 ? "ip6tables" : "iptables";
    char *const seq[][6] = {
        {"-F", "FAKEFLOW_PRE", NULL},
        {"-F", "FAKEFLOW_IN", NULL},
        {"-F", "FAKEFLOW_OUT", NULL},
        {"-F", "FAKEFLOW_R", NULL},
        {"-F", "FAKEFLOW_S", NULL},
        {"-F", "FAKEFLOW_D", NULL},
        {"-D", "PREROUTING", "-j", "FAKEFLOW_PRE", NULL},
        {"-D", "PREROUTING", "-j", "FAKEFLOW_IN", NULL},
        {"-D", "PREROUTING", "-j", "FAKEFLOW_S", NULL},
        {"-D", "INPUT", "-j", "FAKEFLOW_IN", NULL},
        {"-D", "FORWARD", "-j", "FAKEFLOW_IN", NULL},
        {"-D", "FORWARD", "-j", "FAKEFLOW_OUT", NULL},
        {"-D", "FORWARD", "-j", "FAKEFLOW_D", NULL},
        {"-D", "OUTPUT", "-j", "FAKEFLOW_OUT", NULL},
        {"-D", "OUTPUT", "-j", "FAKEFLOW_D", NULL},
        {"-D", "POSTROUTING", "-j", "FAKEFLOW_D", NULL},
        {"-X", "FAKEFLOW_PRE", NULL},
        {"-X", "FAKEFLOW_IN", NULL},
        {"-X", "FAKEFLOW_OUT", NULL},
        {"-X", "FAKEFLOW_R", NULL},
        {"-X", "FAKEFLOW_S", NULL},
        {"-X", "FAKEFLOW_D", NULL},
    };
    size_t i;
    for (i = 0; i < sizeof(seq) / sizeof(seq[0]); i++) {
        ipt_run(bin, seq[i], 1);
    }
}

static void normalize_ipt_iface(const char *src, char *dst, size_t sz)
{
    size_t len;
    snprintf(dst, sz, "%s", src);
    len = strlen(dst);
    if (len > 0 && dst[len - 1] == '*') {
        dst[len - 1] = '+';
    }
}

/* Return 1 if ports were formatted, 0 if none matched, -1 on limit/buffer
 * error. */
static int build_ipt_ports(const ff_port_range_t *list, size_t cnt, int neg,
                           char *buf, size_t sz)
{
    size_t i, off = 0, n = 0, slots = 0;
    for (i = 0; i < cnt; i++) {
        if ((list[i].negate ? 1 : 0) != (neg ? 1 : 0)) {
            continue;
        }
        slots += (list[i].min == list[i].max) ? 1 : 2;
        if (slots > 15) { /* xt_multiport hard limit */
            return -1;
        }
        if (n++ > 0 && append_fmt(buf, sz, &off, ",") < 0) {
            return -1;
        }
        if (list[i].min == list[i].max) {
            if (append_fmt(buf, sz, &off, "%u", (unsigned) list[i].min) < 0) {
                return -1;
            }
        } else if (append_fmt(buf, sz, &off, "%u:%u", (unsigned) list[i].min,
                              (unsigned) list[i].max) < 0) {
            return -1;
        }
    }
    return n > 0 ? 1 : 0;
}

static int ipt_setup_family(const ff_config_t *cfg, const fw_plan_t *p,
                            int is_v6)
{
    const char *bin = is_v6 ? "ip6tables" : "iptables";
    const char *const *priv = is_v6 ? PRIV6 : PRIV4;
    size_t priv_cnt = is_v6 ? PRIV6_CNT : PRIV4_CNT;
    const ff_port_range_t *allow_p = cfg->nf_port_cnt ? cfg->nf_ports
                                                      : p->auto_ports;
    size_t allow_cnt = cfg->nf_port_cnt ? cfg->nf_port_cnt : p->auto_port_cnt;
    char xmark[64], nfq[32], tcp_cb[32], udp_cb[32];
    char pos_ports[256], neg_ports[256];
    size_t i;

    snprintf(xmark, sizeof(xmark), "%" PRIu32 "/%" PRIu32, cfg->fwmark,
             cfg->fwmask);
    snprintf(nfq, sizeof(nfq), "%" PRIu32, cfg->nfq_num);
    snprintf(tcp_cb, sizeof(tcp_cb), "2:%d", cfg->inspect_packets);
    snprintf(udp_cb, sizeof(udp_cb), "1:%d", cfg->inspect_packets);

    ipt_cleanup_family(is_v6);

    char *const init_seq[][6] = {
        {"-N", "FAKEFLOW_PRE", NULL},
        {"-N", "FAKEFLOW_IN", NULL},
        {"-N", "FAKEFLOW_OUT", NULL},
        {"-N", "FAKEFLOW_R", NULL},
        {"-I", "PREROUTING", "-j", "FAKEFLOW_PRE", NULL},
        {"-I", "INPUT", "-j", "FAKEFLOW_IN", NULL},
        {"-I", "FORWARD", "-j", "FAKEFLOW_OUT", NULL},
    };
    for (i = 0; i < sizeof(init_seq) / sizeof(init_seq[0]); i++) {
        if (ipt_run(bin, init_seq[i], 0) < 0) {
            goto fail;
        }
    }
    /* Avoid double-queuing global IPv6 GUA packets on FORWARD when all_ifaces
     * cannot distinguish WAN from LAN */
    if (!(cfg->all_ifaces && is_v6)) {
        char *const hfin[] = {"-I", "FORWARD", "-j", "FAKEFLOW_IN", NULL};
        if (ipt_run(bin, hfin, 0) < 0) {
            goto fail;
        }
    }
    if (p->need_local_out) {
        char *const hout[] = {"-I", "OUTPUT", "-j", "FAKEFLOW_OUT", NULL};
        if (ipt_run(bin, hout, 0) < 0) {
            goto fail;
        }
    }

    if (!is_v6) {
        char *const a[] = {"-A", "FAKEFLOW_PRE", "-p",   "icmp", "--icmp-type",
                           "11", "-j",           "DROP", NULL};
        ipt_run(bin, a, 1);
    } else {
        char *const a[] = {"-A",        "FAKEFLOW_PRE",  "-p",
                           "ipv6-icmp", "--icmpv6-type", "3",
                           "-j",        "DROP",          NULL};
        ipt_run(bin, a, 1);
    }

    if (cfg->all_ifaces) {
        char *const li[] = {"-A", "FAKEFLOW_IN", "-i", "lo",
                            "-j", "RETURN",      NULL};
        char *const lo[] = {"-A", "FAKEFLOW_OUT", "-o", "lo",
                            "-j", "RETURN",       NULL};
        if (ipt_run(bin, li, 0) < 0 || ipt_run(bin, lo, 0) < 0) {
            goto fail;
        }
    }

    for (i = 0; i < priv_cnt; i++) {
        char *const s[] = {"-A", "FAKEFLOW_IN", "-s", (char *) priv[i],
                           "-j", "RETURN",      NULL};
        char *const d[] = {"-A", "FAKEFLOW_OUT", "-d", (char *) priv[i],
                           "-j", "RETURN",       NULL};
        if (ipt_run(bin, s, 0) < 0 || ipt_run(bin, d, 0) < 0) {
            goto fail;
        }
    }

    if (cfg->all_ifaces) {
        char *const ji[] = {"-A", "FAKEFLOW_IN", "-j", "FAKEFLOW_R", NULL};
        if (ipt_run(bin, ji, 0) < 0) {
            goto fail;
        }
    } else {
        for (i = 0; i < cfg->iface_cnt; i++) {
            char pat[32];
            normalize_ipt_iface(cfg->ifaces[i], pat, sizeof(pat));
            char *const ji[] = {"-A", "FAKEFLOW_IN", "-i", pat,
                                "-j", "FAKEFLOW_R",  NULL};
            if (ipt_run(bin, ji, 0) < 0) {
                goto fail;
            }
        }
    }

    if (p->pos_mac_cnt > 0) {
        size_t j;
        for (j = 0; j < p->pos_mac_cnt; j++) {
            char mstr[24];
            snprintf(mstr, sizeof(mstr), "%02x:%02x:%02x:%02x:%02x:%02x",
                     p->pos_macs[j][0], p->pos_macs[j][1], p->pos_macs[j][2],
                     p->pos_macs[j][3], p->pos_macs[j][4], p->pos_macs[j][5]);
            if (cfg->all_ifaces) {
                char *const jo[] = {"-A",  "FAKEFLOW_OUT", "-m",
                                    "mac", "--mac-source", mstr,
                                    "-j",  "FAKEFLOW_R",   NULL};
                if (ipt_run(bin, jo, 0) < 0) {
                    FF_ERR("%s xt_mac failed (missing xt_mac kernel module?)",
                           bin);
                    goto fail;
                }
            } else {
                for (i = 0; i < cfg->iface_cnt; i++) {
                    char pat[32];
                    normalize_ipt_iface(cfg->ifaces[i], pat, sizeof(pat));
                    char *const jo[] = {
                        "-A",  "FAKEFLOW_OUT", "-o", pat,  "-m",
                        "mac", "--mac-source", mstr, "-j", "FAKEFLOW_R",
                        NULL};
                    if (ipt_run(bin, jo, 0) < 0) {
                        FF_ERR(
                            "%s xt_mac failed (missing xt_mac kernel module?)",
                            bin);
                        goto fail;
                    }
                }
            }
        }
    } else if (cfg->all_ifaces) {
        char *const jo[] = {"-A", "FAKEFLOW_OUT", "-j", "FAKEFLOW_R", NULL};
        if (ipt_run(bin, jo, 0) < 0) {
            goto fail;
        }
    } else {
        for (i = 0; i < cfg->iface_cnt; i++) {
            char pat[32];
            normalize_ipt_iface(cfg->ifaces[i], pat, sizeof(pat));
            char *const jo[] = {"-A", "FAKEFLOW_OUT", "-o", pat,
                                "-j", "FAKEFLOW_R",   NULL};
            if (ipt_run(bin, jo, 0) < 0) {
                goto fail;
            }
        }
    }

    char *const mk[] = {"-A",  "FAKEFLOW_R", "-m",     "mark", "--mark",
                        xmark, "-j",         "RETURN", NULL};
    if (ipt_run(bin, mk, 0) < 0) {
        goto fail;
    }

    int rc_neg = build_ipt_ports(cfg->nf_ports, cfg->nf_port_cnt, 1, neg_ports,
                                 sizeof(neg_ports));
    if (rc_neg < 0) {
        FF_ERR("%s multiport limit exceeded (>15 port slots in negated "
               "nf_ports); use nftables or reduce port entries",
               bin);
        goto fail;
    }
    if (rc_neg > 0) {
        char *const nt[] = {"-A", "FAKEFLOW_R", "-p",      "tcp",
                            "-m", "multiport",  "--ports", neg_ports,
                            "-j", "RETURN",     NULL};
        char *const nu[] = {"-A", "FAKEFLOW_R", "-p",      "udp",
                            "-m", "multiport",  "--ports", neg_ports,
                            "-j", "RETURN",     NULL};
        if ((p->need_tcp && ipt_run(bin, nt, 0) < 0) ||
            (p->need_udp && ipt_run(bin, nu, 0) < 0)) {
            goto fail;
        }
    }

    int rc_pos = build_ipt_ports(allow_p, allow_cnt, 0, pos_ports,
                                 sizeof(pos_ports));
    if (rc_pos < 0) {
        FF_ERR("%s multiport limit exceeded (>15 port slots); use nftables "
               "or reduce port entries",
               bin);
        goto fail;
    }
    if (rc_pos > 0) {
        char *const pt[] = {"-A",      "FAKEFLOW_R", "-p",     "tcp",
                            "-m",      "multiport",  "!",      "--ports",
                            pos_ports, "-j",         "RETURN", NULL};
        char *const pu[] = {"-A",      "FAKEFLOW_R", "-p",     "udp",
                            "-m",      "multiport",  "!",      "--ports",
                            pos_ports, "-j",         "RETURN", NULL};
        if ((p->need_tcp && ipt_run(bin, pt, 0) < 0) ||
            (p->need_udp && ipt_run(bin, pu, 0) < 0)) {
            goto fail;
        }
    }

    if (p->need_tcp) {
        const char *syn_m = p->need_tcp_synack ? "SYN,FIN,RST"
                                               : "SYN,ACK,FIN,RST";
        char *const syn[] = {
            "-A",           "FAKEFLOW_R", "-p", "tcp",     "--tcp-flags",
            (char *) syn_m, "SYN",        "-j", "NFQUEUE", "--queue-bypass",
            "--queue-num",  nfq,          NULL};
        if (ipt_run(bin, syn, 0) < 0) {
            goto fail;
        }
        if (p->need_tcp_pay) {
            char *const cb[] = {"-A",          "FAKEFLOW_R",
                                "-p",          "tcp",
                                "--tcp-flags", "SYN,FIN,RST",
                                "NONE",        "-m",
                                "connbytes",   "--connbytes",
                                tcp_cb,        "--connbytes-dir",
                                "both",        "--connbytes-mode",
                                "packets",     "-j",
                                "NFQUEUE",     "--queue-bypass",
                                "--queue-num", nfq,
                                NULL};
            if (ipt_run(bin, cb, 0) < 0) {
                FF_ERR(
                    "%s connbytes failed (missing kmod-ipt-conntrack-extra?)",
                    bin);
                goto fail;
            }
        }
    }

    if (p->need_udp) {
        char *const ucb[] = {"-A",
                             "FAKEFLOW_R",
                             "-p",
                             "udp",
                             "-m",
                             "connbytes",
                             "--connbytes",
                             udp_cb,
                             "--connbytes-dir",
                             "both",
                             "--connbytes-mode",
                             "packets",
                             "-j",
                             "NFQUEUE",
                             "--queue-bypass",
                             "--queue-num",
                             nfq,
                             NULL};
        if (ipt_run(bin, ucb, 0) < 0) {
            goto fail;
        }
    }

    return 0;

fail:
    ipt_cleanup_family(is_v6);
    return -1;
}

int ff_fw_setup(ff_config_t *cfg)
{
    fw_plan_t plan;
    analyze_rules(cfg, &plan);

    if (cfg->fw_mode == FF_FW_NONE) {
        g_using_iptables = 0;
        FF_INFO("Firewall setup skipped (firewall = none)");
        return 0;
    }

    if (!plan.need_tcp && !plan.need_udp) {
        FF_WARN("No active rules; firewall queues nothing");
        return 0;
    }
    if (cfg->all_ifaces && cfg->use_ipv6) {
        FF_WARN("interfaces='all' with IPv6 cannot distinguish WAN/LAN GUA; "
                "specify WAN interfaces explicitly");
    }

    if (cfg->fw_mode == FF_FW_NFT) {
        g_using_iptables = 0;
        if (try_nft_setup(cfg, &plan) < 0) {
            return -1;
        }
    } else if (cfg->fw_mode == FF_FW_IPTABLES) {
        g_using_iptables = 1;
        if ((cfg->use_ipv4 && ipt_setup_family(cfg, &plan, 0) < 0) ||
            (cfg->use_ipv6 && ipt_setup_family(cfg, &plan, 1) < 0)) {
            ipt_cleanup_family(0);
            ipt_cleanup_family(1);
            return -1;
        }
    } else {
        g_using_iptables = 0;
        if (!nft_available() || try_nft_setup(cfg, &plan) < 0) {
            FF_WARN("nftables NFQUEUE unavailable, falling back to iptables");
            g_using_iptables = 1;
            if ((cfg->use_ipv4 && ipt_setup_family(cfg, &plan, 0) < 0) ||
                (cfg->use_ipv6 && ipt_setup_family(cfg, &plan, 1) < 0)) {
                ipt_cleanup_family(0);
                ipt_cleanup_family(1);
                return -1;
            }
        }
    }

    FF_INFO("Firewall active (%s, tcp=%d, udp=%d, nfq=%" PRIu32 ")",
            g_using_iptables ? "iptables" : "nftables", plan.need_tcp,
            plan.need_udp, cfg->nfq_num);
    return 0;
}

void ff_fw_cleanup(const ff_config_t *cfg)
{
    if (cfg->fw_mode == FF_FW_NONE) {
        return;
    }
    if (g_using_iptables) {
        if (cfg->use_ipv4) {
            ipt_cleanup_family(0);
        }
        if (cfg->use_ipv6) {
            ipt_cleanup_family(1);
        }
    } else {
        nft_cleanup_all();
    }
}
