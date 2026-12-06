/*
 * firewall.c - FakeFlow Netfilter (nftables / iptables) pipeline setup
 *
 * Architecture:
 *   1. raw OUTPUT: notrack injected packets (meta mark == fwmark)
 *   2. raw PREROUTING: drop ICMP/ICMPv6 Time Exceeded on WAN only
 *   3. Optional FORWARD (filter+5): kernel-level LAN MAC allow/exclude -> DONE
 *   4. POSTROUTING (srcnat+10): unified WAN egress queue after filter & SNAT
 *   5. Optional INPUT/FORWARD (filter+10): inbound payload queue after filter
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

#include <arpa/inet.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "logging.h"
#include "netutil.h"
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
    "2002::/16", "fc00::/7",      "fe80::/10",    "ff00::/8"};

#define PRIV4_CNT (sizeof(PRIV4) / sizeof(PRIV4[0]))
#define PRIV6_CNT (sizeof(PRIV6) / sizeof(PRIV6[0]))

typedef struct {
    int need_tcp_out_early;
    int need_tcp_out_pay;
    int need_tcp_in_early;
    int need_tcp_in_pay;
    int need_udp_out;
    int need_udp_in_early;
    int need_udp_in_pay;
    int need_tcp;
    int need_udp;
    int need_in_hook;
    int need_mac_filter;
} fw_plan_t;

static void build_plan(const ff_config_t *cfg, fw_plan_t *p)
{
    memset(p, 0, sizeof(*p));

    for (size_t i = 0; i < cfg->early_rule_cnt; i++) {
        const ff_rule_t *r = &cfg->early_rules[i];
        int is_tcp = (r->l4 == FF_L4_TCP || r->l4 == FF_L4_ANY);
        int is_udp = (r->l4 == FF_L4_UDP || r->l4 == FF_L4_ANY);
        if (is_tcp && (r->direction & FF_DIR_OUTBOUND))
            p->need_tcp_out_early = 1;
        if (is_tcp && (r->direction & FF_DIR_INBOUND))
            p->need_tcp_in_early = 1;
        if (is_udp && (r->direction & FF_DIR_OUTBOUND))
            p->need_udp_out = 1;
        if (is_udp && (r->direction & FF_DIR_INBOUND))
            p->need_udp_in_early = 1;
    }

    for (size_t i = 0; i < cfg->payload_rule_cnt; i++) {
        const ff_rule_t *r = &cfg->payload_rules[i];
        int is_tcp = (r->l4 == FF_L4_TCP || r->l4 == FF_L4_ANY);
        int is_udp = (r->l4 == FF_L4_UDP || r->l4 == FF_L4_ANY);
        if (is_tcp && (r->direction & FF_DIR_OUTBOUND))
            p->need_tcp_out_pay = 1;
        if (is_tcp && (r->direction & FF_DIR_INBOUND))
            p->need_tcp_in_pay = 1;
        if (is_udp && (r->direction & FF_DIR_OUTBOUND))
            p->need_udp_out = 1;
        if (is_udp && (r->direction & FF_DIR_INBOUND))
            p->need_udp_in_pay = 1;
    }

    p->need_tcp = p->need_tcp_out_early || p->need_tcp_out_pay ||
                  p->need_tcp_in_early || p->need_tcp_in_pay;
    p->need_udp = p->need_udp_out || p->need_udp_in_early ||
                  p->need_udp_in_pay;
    p->need_mac_filter = (cfg->mode == FF_MODE_ROUTER &&
                          (cfg->excl_mac_cnt > 0 || cfg->lan_mac_cnt > 0));
    /* When MAC filtering is active, evaluate inbound UDP / TCP-payload on
     * POSTROUTING reply packets (after FORWARD ether saddr check) instead of
     * WAN->LAN ingress hooks where LAN MAC is not yet known. */
    p->need_in_hook = !p->need_mac_filter &&
                      (p->need_tcp_in_pay || p->need_udp_in_early ||
                       p->need_udp_in_pay);
}

/* ---------------- Dynamic string builder ---------------- */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int err;
} strbuf_t;

static void sb_init(strbuf_t *sb)
{
    sb->cap = 8192;
    sb->len = 0;
    sb->err = 0;
    sb->data = malloc(sb->cap);
    if (!sb->data) {
        sb->err = 1;
        sb->cap = 0;
    } else {
        sb->data[0] = '\0';
    }
}

static void sb_free(strbuf_t *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = sb->cap = 0;
}

static void sb_fmt(strbuf_t *sb, const char *fmt, ...)
{
    va_list ap, ap2;
    int n;

    if (sb->err)
        return;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        sb->err = 1;
        return;
    }
    if ((size_t) n >= sb->cap - sb->len) {
        size_t need = sb->len + (size_t) n + 1;
        size_t ncap = sb->cap;
        while (ncap < need)
            ncap *= 2;
        char *nb = realloc(sb->data, ncap);
        if (!nb) {
            va_end(ap2);
            sb->err = 1;
            return;
        }
        sb->data = nb;
        sb->cap = ncap;
        vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, ap2);
    }
    va_end(ap2);
    sb->len += (size_t) n;
}

static void fmt_iface(const char *src, char dst[32], char from, char to)
{
    snprintf(dst, 32, "%s", src);
    size_t len = strlen(dst);
    if (len > 0 && dst[len - 1] == from)
        dst[len - 1] = to;
}

static void fmt_cidr(const ff_cidr_t *c, char buf[64])
{
    char ip[INET6_ADDRSTRLEN];
    ff_net_ip_to_str(&c->addr, ip);
    snprintf(buf, 64, "%s/%u", ip, (unsigned) c->prefix_len);
}

/* ---------------- nftables (table inet fakeflow) ---------------- */

static void sb_nft_ports(strbuf_t *sb, const ff_port_range_t *list, size_t cnt)
{
    sb_fmt(sb, "{ ");
    for (size_t i = 0; i < cnt; i++) {
        if (i > 0)
            sb_fmt(sb, ", ");
        if (list[i].min == list[i].max)
            sb_fmt(sb, "%u", (unsigned) list[i].min);
        else
            sb_fmt(sb, "%u-%u", (unsigned) list[i].min,
                   (unsigned) list[i].max);
    }
    sb_fmt(sb, " }");
}

static void sb_nft_macs(strbuf_t *sb, const ff_mac_t *list, size_t cnt)
{
    sb_fmt(sb, "{ ");
    for (size_t i = 0; i < cnt; i++) {
        const uint8_t *m = list[i].addr;
        sb_fmt(sb, "%s%02x:%02x:%02x:%02x:%02x:%02x", i ? ", " : "", m[0],
               m[1], m[2], m[3], m[4], m[5]);
    }
    sb_fmt(sb, " }");
}

static void sb_nft_excl_sets(strbuf_t *sb, const ff_config_t *cfg)
{
    if (cfg->use_ipv4) {
        sb_fmt(sb, "  set excl_v4 {\n"
                   "    type ipv4_addr; flags interval; auto-merge;\n"
                   "    elements = { ");
        for (size_t i = 0; i < PRIV4_CNT; i++)
            sb_fmt(sb, "%s%s", i ? ", " : "", PRIV4[i]);
        for (size_t i = 0; i < cfg->excl_cidr_cnt; i++) {
            if (cfg->excl_cidrs[i].addr.family == AF_INET) {
                char cs[64];
                fmt_cidr(&cfg->excl_cidrs[i], cs);
                sb_fmt(sb, ", %s", cs);
            }
        }
        sb_fmt(sb, " }\n  }\n");
    }
    if (cfg->use_ipv6) {
        sb_fmt(sb, "  set excl_v6 {\n"
                   "    type ipv6_addr; flags interval; auto-merge;\n"
                   "    elements = { ");
        for (size_t i = 0; i < PRIV6_CNT; i++)
            sb_fmt(sb, "%s%s", i ? ", " : "", PRIV6[i]);
        for (size_t i = 0; i < cfg->excl_cidr_cnt; i++) {
            if (cfg->excl_cidrs[i].addr.family == AF_INET6) {
                char cs[64];
                fmt_cidr(&cfg->excl_cidrs[i], cs);
                sb_fmt(sb, ", %s", cs);
            }
        }
        sb_fmt(sb, " }\n  }\n");
    }
}

static void sb_nft_common_filters(strbuf_t *sb, const ff_config_t *cfg,
                                  const fw_plan_t *p, const char *adir)
{
    if (!cfg->use_ipv4)
        sb_fmt(sb, "    meta nfproto ipv4 return;\n");
    if (!cfg->use_ipv6)
        sb_fmt(sb, "    meta nfproto ipv6 return;\n");
    sb_fmt(sb, "    meta mark and 0x%" PRIx32 " == 0x%" PRIx32 " return;\n",
           cfg->fwmask, cfg->fwmark);
    sb_fmt(sb, "    ct mark and 0x%" PRIx32 " != 0 return;\n",
           cfg->ctmark_done);

    if (cfg->use_ipv4)
        sb_fmt(sb, "    ip %s @excl_v4 return;\n", adir);
    if (cfg->use_ipv6)
        sb_fmt(sb, "    ip6 %s @excl_v6 return;\n", adir);

    if (cfg->excl_port_cnt > 0) {
        if (p->need_tcp) {
            sb_fmt(sb, "    tcp sport ");
            sb_nft_ports(sb, cfg->excl_ports, cfg->excl_port_cnt);
            sb_fmt(sb, " return;\n    tcp dport ");
            sb_nft_ports(sb, cfg->excl_ports, cfg->excl_port_cnt);
            sb_fmt(sb, " return;\n");
        }
        if (p->need_udp) {
            sb_fmt(sb, "    udp sport ");
            sb_nft_ports(sb, cfg->excl_ports, cfg->excl_port_cnt);
            sb_fmt(sb, " return;\n    udp dport ");
            sb_nft_ports(sb, cfg->excl_ports, cfg->excl_port_cnt);
            sb_fmt(sb, " return;\n");
        }
    }
}

static void sb_nft_iface_jump(strbuf_t *sb, const ff_config_t *cfg,
                              const char *ifkw, const char *target)
{
    if (cfg->all_wan_ifaces) {
        sb_fmt(sb, "    %s \"lo\" return;\n    jump %s;\n", ifkw, target);
    } else {
        for (size_t i = 0; i < cfg->wan_iface_cnt; i++) {
            char pat[32];
            fmt_iface(cfg->wan_ifaces[i], pat, '+', '*');
            sb_fmt(sb, "    %s \"%s\" jump %s;\n", ifkw, pat, target);
        }
    }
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
    strbuf_t sb;
    sb_init(&sb);

    sb_fmt(&sb, "table inet fakeflow\n"
                "delete table inet fakeflow\n"
                "table inet fakeflow {\n");
    sb_nft_excl_sets(&sb, cfg);

    /* 1. raw OUTPUT: exempt injected packets from conntrack & NAT */
    sb_fmt(&sb,
           "  chain raw_out {\n"
           "    type filter hook output priority raw; policy accept;\n"
           "    meta mark and 0x%" PRIx32 " == 0x%" PRIx32 " notrack;\n"
           "  }\n",
           cfg->fwmask, cfg->fwmark);

    /* 2. raw PREROUTING: drop ICMP Time Exceeded on WAN only */
    sb_fmt(&sb,
           "  chain raw_pre {\n"
           "    type filter hook prerouting priority raw; policy accept;\n");
    if (cfg->all_wan_ifaces) {
        if (cfg->use_ipv4)
            sb_fmt(&sb,
                   "    iifname != \"lo\" icmp type time-exceeded drop;\n");
        if (cfg->use_ipv6)
            sb_fmt(&sb,
                   "    iifname != \"lo\" icmpv6 type time-exceeded drop;\n");
    } else {
        for (size_t i = 0; i < cfg->wan_iface_cnt; i++) {
            char pat[32];
            fmt_iface(cfg->wan_ifaces[i], pat, '+', '*');
            if (cfg->use_ipv4)
                sb_fmt(&sb,
                       "    iifname \"%s\" icmp type time-exceeded drop;\n",
                       pat);
            if (cfg->use_ipv6)
                sb_fmt(&sb,
                       "    iifname \"%s\" icmpv6 type time-exceeded drop;\n",
                       pat);
        }
    }
    sb_fmt(&sb, "  }\n");

    /* 3. Optional FORWARD (filter + 5): kernel-level LAN MAC allow/exclude */
    if (p->need_mac_filter) {
        sb_fmt(&sb,
               "  chain fwd_mac {\n"
               "    type filter hook forward priority filter + 5; "
               "policy accept;\n"
               "    ct mark and 0x%" PRIx32 " != 0 return;\n",
               cfg->ctmark_done);
        sb_nft_iface_jump(&sb, cfg, "oifname", "ff_mac_chk");
        sb_fmt(&sb, "  }\n  chain ff_mac_chk {\n");
        if (cfg->excl_mac_cnt > 0) {
            sb_fmt(&sb, "    ether saddr ");
            sb_nft_macs(&sb, cfg->excl_macs, cfg->excl_mac_cnt);
            sb_fmt(&sb, " ct mark set ct mark or 0x%" PRIx32 " return;\n",
                   cfg->ctmark_done);
        }
        if (cfg->lan_mac_cnt > 0) {
            sb_fmt(&sb, "    ether saddr != ");
            sb_nft_macs(&sb, cfg->lan_macs, cfg->lan_mac_cnt);
            sb_fmt(&sb, " ct mark set ct mark or 0x%" PRIx32 " return;\n",
                   cfg->ctmark_done);
        }
        sb_fmt(&sb, "  }\n");

        if (cfg->lan_mac_cnt > 0) {
            sb_fmt(&sb,
                   "  chain out_skip {\n"
                   "    type filter hook output priority filter + 5; "
                   "policy accept;\n"
                   "    meta mark and 0x%" PRIx32 " == 0x%" PRIx32 " return;\n"
                   "    ct mark and 0x%" PRIx32 " != 0 return;\n",
                   cfg->fwmask, cfg->fwmark, cfg->ctmark_done);
            sb_nft_iface_jump(&sb, cfg, "oifname", "ff_out_mark");
            sb_fmt(&sb,
                   "  }\n  chain ff_out_mark {\n"
                   "    ct mark set ct mark or 0x%" PRIx32 ";\n"
                   "  }\n",
                   cfg->ctmark_done);
        }
    }

    /* 4. POSTROUTING (srcnat + 10): unified WAN egress queue after SNAT */
    sb_fmt(&sb, "  chain post_q {\n"
                "    type filter hook postrouting priority srcnat + 10; "
                "policy accept;\n");
    sb_nft_common_filters(&sb, cfg, p, "daddr");
    sb_nft_iface_jump(&sb, cfg, "oifname", "ff_post_dispatch");
    sb_fmt(&sb, "  }\n");

    sb_fmt(&sb, "  chain ff_post_dispatch {\n");
    if (p->need_tcp_out_early || p->need_tcp_out_pay) {
        sb_fmt(&sb,
               "    ct direction original tcp flags & (syn | ack | fin | rst) "
               "== syn tcp option fastopen exists queue num %" PRIu32
               " bypass;\n"
               "    ct direction original tcp flags & (syn | fin | rst) == 0 "
               "ct original packets 2-%d queue num %" PRIu32 " bypass;\n",
               cfg->nfq_num, cfg->inspect_packets, cfg->nfq_num);
    }
    if (p->need_tcp_in_early) {
        sb_fmt(&sb,
               "    ct direction reply tcp flags & (syn | ack | fin | rst) == "
               "(syn | ack) ct reply packets 1-2 queue num %" PRIu32
               " bypass;\n",
               cfg->nfq_num);
    }
    if (p->need_mac_filter && p->need_tcp_in_pay) {
        sb_fmt(&sb,
               "    ct direction reply tcp flags & (syn | fin | rst) == 0 "
               "ct reply packets 2-%d queue num %" PRIu32 " bypass;\n",
               cfg->inspect_packets, cfg->nfq_num);
    }
    if (p->need_udp_out) {
        sb_fmt(&sb,
               "    ct direction original meta l4proto udp "
               "ct original packets 1-%d queue num %" PRIu32 " bypass;\n",
               cfg->inspect_packets, cfg->nfq_num);
    }
    if (p->need_mac_filter && (p->need_udp_in_early || p->need_udp_in_pay)) {
        sb_fmt(&sb,
               "    ct direction reply meta l4proto udp "
               "ct reply packets 1-%d queue num %" PRIu32 " bypass;\n",
               cfg->inspect_packets, cfg->nfq_num);
    }
    sb_fmt(&sb, "  }\n");

    /* 5. Optional inbound payload queue (strictly AFTER filter) */
    if (p->need_in_hook) {
        sb_fmt(&sb, "  chain in_local {\n"
                    "    type filter hook input priority filter + 10; "
                    "policy accept;\n");
        sb_nft_common_filters(&sb, cfg, p, "saddr");
        sb_nft_iface_jump(&sb, cfg, "iifname", "ff_in_dispatch");
        sb_fmt(&sb, "  }\n");

        if (cfg->mode == FF_MODE_ROUTER) {
            sb_fmt(&sb, "  chain in_fwd {\n"
                        "    type filter hook forward priority filter + 10; "
                        "policy accept;\n");
            sb_nft_common_filters(&sb, cfg, p, "saddr");
            sb_nft_iface_jump(&sb, cfg, "iifname", "ff_in_dispatch");
            sb_fmt(&sb, "  }\n");
        }

        sb_fmt(&sb, "  chain ff_in_dispatch {\n");
        if (p->need_tcp_in_pay) {
            sb_fmt(
                &sb,
                "    ct direction original tcp flags & (syn | fin | rst) == "
                "0 ct original packets 2-%d queue num %" PRIu32 " bypass;\n",
                cfg->inspect_packets, cfg->nfq_num);
        }
        if (p->need_udp_in_early || p->need_udp_in_pay) {
            sb_fmt(&sb,
                   "    ct direction original meta l4proto udp "
                   "ct original packets 1-%d queue num %" PRIu32 " bypass;\n",
                   cfg->inspect_packets, cfg->nfq_num);
        }
        sb_fmt(&sb, "  }\n");
    }

    sb_fmt(&sb, "}\n");

    if (sb.err) {
        FF_ERR("Out of memory building nftables ruleset");
        sb_free(&sb);
        return -1;
    }

    char *const c_ip4[] = {"nft", "delete", "table", "ip", "fakeflow", NULL};
    char *const c_ip6[] = {"nft", "delete", "table", "ip6", "fakeflow", NULL};
    ff_sys_exec(c_ip4, 1, NULL);
    ff_sys_exec(c_ip6, 1, NULL);

    char *const add_cmd[] = {"nft", "-f", "-", NULL};
    int rc = ff_sys_exec(add_cmd, 0, sb.data);
    sb_free(&sb);
    if (rc < 0) {
        nft_cleanup_all();
        return -1;
    }
    return 0;
}

/* ---------------- iptables / ip6tables fallback ---------------- */

static int ipt_run_tbl(const char *bin, const char *tbl, char *const args[],
                       int silent)
{
    char *argv[32];
    int i = 0, j = 0;
    argv[i++] = (char *) bin;
    argv[i++] = "-w";
    argv[i++] = "-t";
    argv[i++] = (char *) tbl;
    while (args[j] && i < 31)
        argv[i++] = args[j++];
    argv[i] = NULL;
    return ff_sys_exec(argv, silent, NULL);
}

static void ipt_cleanup_family(int is_v6)
{
    const char *bin = is_v6 ? "ip6tables" : "iptables";
    char *const raw_seq[][6] = {
        {"-F", "FF_RAW_PRE", NULL},
        {"-F", "FF_RAW_OUT", NULL},
        {"-D", "PREROUTING", "-j", "FF_RAW_PRE", NULL},
        {"-D", "OUTPUT", "-j", "FF_RAW_OUT", NULL},
        {"-X", "FF_RAW_PRE", NULL},
        {"-X", "FF_RAW_OUT", NULL},
    };
    char *const m_seq[][6] = {
        {"-F", "FF_FWD_MAC", NULL},
        {"-F", "FF_MAC_CHK", NULL},
        {"-F", "FF_OUT_SKIP", NULL},
        {"-F", "FF_OUT_MARK", NULL},
        {"-F", "FF_POST_Q", NULL},
        {"-F", "FF_POST_D", NULL},
        {"-F", "FF_IN_Q", NULL},
        {"-F", "FF_IN_D", NULL},
        {"-D", "FORWARD", "-j", "FF_FWD_MAC", NULL},
        {"-D", "OUTPUT", "-j", "FF_OUT_SKIP", NULL},
        {"-D", "POSTROUTING", "-j", "FF_POST_Q", NULL},
        {"-D", "INPUT", "-j", "FF_IN_Q", NULL},
        {"-D", "FORWARD", "-j", "FF_IN_Q", NULL},
        {"-X", "FF_FWD_MAC", NULL},
        {"-X", "FF_MAC_CHK", NULL},
        {"-X", "FF_OUT_SKIP", NULL},
        {"-X", "FF_OUT_MARK", NULL},
        {"-X", "FF_POST_Q", NULL},
        {"-X", "FF_POST_D", NULL},
        {"-X", "FF_IN_Q", NULL},
        {"-X", "FF_IN_D", NULL},
    };
    for (size_t i = 0; i < sizeof(raw_seq) / sizeof(raw_seq[0]); i++)
        ipt_run_tbl(bin, "raw", raw_seq[i], 1);
    for (size_t i = 0; i < sizeof(m_seq) / sizeof(m_seq[0]); i++)
        ipt_run_tbl(bin, "mangle", m_seq[i], 1);
}

static int build_ipt_ports(const ff_port_range_t *list, size_t cnt, char *buf,
                           size_t sz)
{
    size_t off = 0, slots = 0;
    for (size_t i = 0; i < cnt; i++) {
        slots += (list[i].min == list[i].max) ? 1 : 2;
        if (slots > 15)
            return -1;
        int n = (list[i].min == list[i].max)
                    ? snprintf(buf + off, sz - off, "%s%u", i ? "," : "",
                               (unsigned) list[i].min)
                    : snprintf(buf + off, sz - off, "%s%u:%u", i ? "," : "",
                               (unsigned) list[i].min, (unsigned) list[i].max);
        if (n < 0 || (size_t) n >= sz - off)
            return -1;
        off += (size_t) n;
    }
    return cnt > 0 ? 1 : 0;
}

static int ipt_add_excl_ports(const char *bin, const char *chain,
                              const ff_config_t *cfg, const fw_plan_t *p)
{
    char ports[256];
    int rc = build_ipt_ports(cfg->excl_ports, cfg->excl_port_cnt, ports,
                             sizeof(ports));
    if (rc < 0) {
        FF_ERR("%s multiport limit exceeded (>15 slots in exclude.ports); "
               "use nftables or reduce exclude.ports",
               bin);
        return -1;
    }
    if (rc == 0)
        return 0;
    if (p->need_tcp) {
        char *const r[] = {"-A", (char *) chain, "-p",      "tcp",
                           "-m", "multiport",    "--ports", ports,
                           "-j", "RETURN",       NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            return -1;
    }
    if (p->need_udp) {
        char *const r[] = {"-A", (char *) chain, "-p",      "udp",
                           "-m", "multiport",    "--ports", ports,
                           "-j", "RETURN",       NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            return -1;
    }
    return 0;
}

static int ipt_iface_jump(const char *bin, const char *chain,
                          const ff_config_t *cfg, const char *ifflag,
                          const char *target)
{
    if (cfg->all_wan_ifaces) {
        char *const lo[] = {
            "-A", (char *) chain, (char *) ifflag, "lo", "-j", "RETURN", NULL};
        char *const jp[] = {"-A", (char *) chain, "-j", (char *) target, NULL};
        return (ipt_run_tbl(bin, "mangle", lo, 0) == 0 &&
                ipt_run_tbl(bin, "mangle", jp, 0) == 0)
                   ? 0
                   : -1;
    }
    for (size_t i = 0; i < cfg->wan_iface_cnt; i++) {
        char pat[32];
        fmt_iface(cfg->wan_ifaces[i], pat, '*', '+');
        char *const jp[] = {"-A", (char *) chain, (char *) ifflag,
                            pat,  "-j",           (char *) target,
                            NULL};
        if (ipt_run_tbl(bin, "mangle", jp, 0) < 0)
            return -1;
    }
    return 0;
}

static int ipt_setup_family(const ff_config_t *cfg, const fw_plan_t *p,
                            int is_v6)
{
    const char *bin = is_v6 ? "ip6tables" : "iptables";
    const char *const *priv = is_v6 ? PRIV6 : PRIV4;
    size_t priv_cnt = is_v6 ? PRIV6_CNT : PRIV4_CNT;
    char fwm[48], cm_done[48], nfq[16], tcp_cb[24], udp_cb[24];

    snprintf(fwm, sizeof(fwm), "0x%" PRIx32 "/0x%" PRIx32, cfg->fwmark,
             cfg->fwmask);
    snprintf(cm_done, sizeof(cm_done), "0x%" PRIx32 "/0x%" PRIx32,
             cfg->ctmark_done, cfg->ctmark_done);
    snprintf(nfq, sizeof(nfq), "%" PRIu32, cfg->nfq_num);
    snprintf(tcp_cb, sizeof(tcp_cb), "2:%d", cfg->inspect_packets);
    snprintf(udp_cb, sizeof(udp_cb), "1:%d", cfg->inspect_packets);

    ipt_cleanup_family(is_v6);

    /* 1. raw table: notrack injected packets + WAN-only ICMP time-exceeded */
    char *const raw_init[][6] = {
        {"-N", "FF_RAW_OUT", NULL},
        {"-I", "OUTPUT", "-j", "FF_RAW_OUT", NULL},
        {"-N", "FF_RAW_PRE", NULL},
        {"-I", "PREROUTING", "-j", "FF_RAW_PRE", NULL},
    };
    for (size_t i = 0; i < 4; i++) {
        if (ipt_run_tbl(bin, "raw", raw_init[i], 0) < 0)
            goto fail;
    }
    {
        char *const nt[] = {"-A", "FF_RAW_OUT", "-m", "mark",      "--mark",
                            fwm,  "-j",         "CT", "--notrack", NULL};
        if (ipt_run_tbl(bin, "raw", nt, 0) < 0) {
            FF_ERR("%s -t raw CT --notrack failed (missing xt_CT?)", bin);
            goto fail;
        }
    }
    if (cfg->all_wan_ifaces) {
        if (!is_v6) {
            char *const r[] = {"-A", "FF_RAW_PRE", "!",    "-i",
                               "lo", "-p",         "icmp", "--icmp-type",
                               "11", "-j",         "DROP", NULL};
            ipt_run_tbl(bin, "raw", r, 1);
        } else {
            char *const r[] = {
                "-A",        "FF_RAW_PRE",    "!", "-i", "lo",   "-p",
                "ipv6-icmp", "--icmpv6-type", "3", "-j", "DROP", NULL};
            ipt_run_tbl(bin, "raw", r, 1);
        }
    } else {
        for (size_t i = 0; i < cfg->wan_iface_cnt; i++) {
            char pat[32];
            fmt_iface(cfg->wan_ifaces[i], pat, '*', '+');
            if (!is_v6) {
                char *const r[] = {"-A", "FF_RAW_PRE", "-i",          pat,
                                   "-p", "icmp",       "--icmp-type", "11",
                                   "-j", "DROP",       NULL};
                ipt_run_tbl(bin, "raw", r, 1);
            } else {
                char *const r[] = {
                    "-A",        "FF_RAW_PRE",    "-i", pat,  "-p",
                    "ipv6-icmp", "--icmpv6-type", "3",  "-j", "DROP",
                    NULL};
                ipt_run_tbl(bin, "raw", r, 1);
            }
        }
    }

    /* 2. Optional mangle FORWARD: kernel-level LAN MAC allow/exclude -> DONE
     */
    if (p->need_mac_filter) {
        char *const init[][6] = {
            {"-N", "FF_FWD_MAC", NULL},
            {"-N", "FF_MAC_CHK", NULL},
            {"-I", "FORWARD", "-j", "FF_FWD_MAC", NULL},
        };
        for (size_t i = 0; i < 3; i++) {
            if (ipt_run_tbl(bin, "mangle", init[i], 0) < 0)
                goto fail;
        }
        char *const sk[] = {"-A",       "FF_FWD_MAC", "-m",
                            "connmark", "--mark",     cm_done,
                            "-j",       "RETURN",     NULL};
        if (ipt_run_tbl(bin, "mangle", sk, 0) < 0 ||
            ipt_iface_jump(bin, "FF_FWD_MAC", cfg, "-o", "FF_MAC_CHK") < 0)
            goto fail;

        for (size_t i = 0; i < cfg->excl_mac_cnt; i++) {
            const uint8_t *m = cfg->excl_macs[i].addr;
            char ms[24];
            snprintf(ms, sizeof(ms), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],
                     m[1], m[2], m[3], m[4], m[5]);
            char *const r[] = {"-A",           "FF_MAC_CHK", "-m", "mac",
                               "--mac-source", ms,           "-j", "CONNMARK",
                               "--set-xmark",  cm_done,      NULL};
            if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
                goto fail;
        }
        if (cfg->lan_mac_cnt > 0) {
            for (size_t i = 0; i < cfg->lan_mac_cnt; i++) {
                const uint8_t *m = cfg->lan_macs[i].addr;
                char ms[24];
                snprintf(ms, sizeof(ms), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],
                         m[1], m[2], m[3], m[4], m[5]);
                char *const r[] = {"-A",  "FF_MAC_CHK",   "-m",
                                   "mac", "--mac-source", ms,
                                   "-j",  "RETURN",       NULL};
                if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
                    goto fail;
            }
            char *const dn[] = {"-A",          "FF_MAC_CHK", "-j", "CONNMARK",
                                "--set-xmark", cm_done,      NULL};
            char *const o1[] = {"-N", "FF_OUT_SKIP", NULL};
            char *const o2[] = {"-N", "FF_OUT_MARK", NULL};
            char *const o3[] = {"-I", "OUTPUT", "-j", "FF_OUT_SKIP", NULL};
            char *const o4[] = {"-A",   "FF_OUT_SKIP", "-m",
                                "mark", "--mark",      fwm,
                                "-j",   "RETURN",      NULL};
            char *const o5[] = {"-A",       "FF_OUT_SKIP", "-m",
                                "connmark", "--mark",      cm_done,
                                "-j",       "RETURN",      NULL};
            char *const o6[] = {"-A",          "FF_OUT_MARK", "-j", "CONNMARK",
                                "--set-xmark", cm_done,       NULL};
            if (ipt_run_tbl(bin, "mangle", dn, 0) < 0 ||
                ipt_run_tbl(bin, "mangle", o1, 0) < 0 ||
                ipt_run_tbl(bin, "mangle", o2, 0) < 0 ||
                ipt_run_tbl(bin, "mangle", o3, 0) < 0 ||
                ipt_run_tbl(bin, "mangle", o4, 0) < 0 ||
                ipt_run_tbl(bin, "mangle", o5, 0) < 0 ||
                ipt_run_tbl(bin, "mangle", o6, 0) < 0 ||
                ipt_iface_jump(bin, "FF_OUT_SKIP", cfg, "-o", "FF_OUT_MARK") <
                    0)
                goto fail;
        }
    }

    /* 3. mangle POSTROUTING: WAN egress queue (after filter) */
    char *const p_init[][6] = {
        {"-N", "FF_POST_Q", NULL},
        {"-N", "FF_POST_D", NULL},
        {"-I", "POSTROUTING", "-j", "FF_POST_Q", NULL},
    };
    for (size_t i = 0; i < 3; i++) {
        if (ipt_run_tbl(bin, "mangle", p_init[i], 0) < 0)
            goto fail;
    }
    {
        char *const r1[] = {"-A", "FF_POST_Q", "-m",     "mark", "--mark",
                            fwm,  "-j",        "RETURN", NULL};
        char *const r2[] = {"-A",       "FF_POST_Q", "-m",
                            "connmark", "--mark",    cm_done,
                            "-j",       "RETURN",    NULL};
        if (ipt_run_tbl(bin, "mangle", r1, 0) < 0 ||
            ipt_run_tbl(bin, "mangle", r2, 0) < 0)
            goto fail;
    }
    for (size_t i = 0; i < priv_cnt; i++) {
        char *const r[] = {"-A", "FF_POST_Q", "-d", (char *) priv[i],
                           "-j", "RETURN",    NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }
    for (size_t i = 0; i < cfg->excl_cidr_cnt; i++) {
        if ((cfg->excl_cidrs[i].addr.family == AF_INET6) != is_v6)
            continue;
        char cs[64];
        fmt_cidr(&cfg->excl_cidrs[i], cs);
        char *const r[] = {"-A", "FF_POST_Q", "-d", cs, "-j", "RETURN", NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }
    if (ipt_add_excl_ports(bin, "FF_POST_Q", cfg, p) < 0 ||
        ipt_iface_jump(bin, "FF_POST_Q", cfg, "-o", "FF_POST_D") < 0)
        goto fail;

    if (p->need_tcp_out_pay || p->need_tcp_out_early) {
        char *const syn[] = {
            "-A",          "FF_POST_D",       "-p",          "tcp",
            "-m",          "conntrack",       "--ctdir",     "ORIGINAL",
            "--tcp-flags", "SYN,ACK,FIN,RST", "SYN",         "-j",
            "NFQUEUE",     "--queue-bypass",  "--queue-num", nfq,
            NULL};
        char *const r[] = {"-A",          "FF_POST_D",
                           "-p",          "tcp",
                           "-m",          "conntrack",
                           "--ctdir",     "ORIGINAL",
                           "--tcp-flags", "SYN,FIN,RST",
                           "NONE",        "-m",
                           "connbytes",   "--connbytes",
                           tcp_cb,        "--connbytes-dir",
                           "original",    "--connbytes-mode",
                           "packets",     "-j",
                           "NFQUEUE",     "--queue-bypass",
                           "--queue-num", nfq,
                           NULL};
        if (ipt_run_tbl(bin, "mangle", syn, 0) < 0 ||
            ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }
    if (p->need_tcp_in_early) {
        char *const r[] = {"-A",          "FF_POST_D",
                           "-p",          "tcp",
                           "-m",          "conntrack",
                           "--ctdir",     "REPLY",
                           "--tcp-flags", "SYN,ACK,FIN,RST",
                           "SYN,ACK",     "-m",
                           "connbytes",   "--connbytes",
                           "1:2",         "--connbytes-dir",
                           "reply",       "--connbytes-mode",
                           "packets",     "-j",
                           "NFQUEUE",     "--queue-bypass",
                           "--queue-num", nfq,
                           NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }
    if (p->need_mac_filter && p->need_tcp_in_pay) {
        char *const r[] = {"-A",          "FF_POST_D",
                           "-p",          "tcp",
                           "-m",          "conntrack",
                           "--ctdir",     "REPLY",
                           "--tcp-flags", "SYN,FIN,RST",
                           "NONE",        "-m",
                           "connbytes",   "--connbytes",
                           tcp_cb,        "--connbytes-dir",
                           "reply",       "--connbytes-mode",
                           "packets",     "-j",
                           "NFQUEUE",     "--queue-bypass",
                           "--queue-num", nfq,
                           NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }
    if (p->need_udp_out) {
        char *const r[] = {"-A",
                           "FF_POST_D",
                           "-p",
                           "udp",
                           "-m",
                           "conntrack",
                           "--ctdir",
                           "ORIGINAL",
                           "-m",
                           "connbytes",
                           "--connbytes",
                           udp_cb,
                           "--connbytes-dir",
                           "original",
                           "--connbytes-mode",
                           "packets",
                           "-j",
                           "NFQUEUE",
                           "--queue-bypass",
                           "--queue-num",
                           nfq,
                           NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }
    if (p->need_udp_in_early || p->need_udp_in_pay) {
        /* Under iptables, always queue inbound UDP on POSTROUTING reply
         * (after filter and service response) to avoid scan reflection and
         * filter ACCEPT shadowing. */
        char *const r[] = {"-A",
                           "FF_POST_D",
                           "-p",
                           "udp",
                           "-m",
                           "conntrack",
                           "--ctdir",
                           "REPLY",
                           "-m",
                           "connbytes",
                           "--connbytes",
                           udp_cb,
                           "--connbytes-dir",
                           "reply",
                           "--connbytes-mode",
                           "packets",
                           "-j",
                           "NFQUEUE",
                           "--queue-bypass",
                           "--queue-num",
                           nfq,
                           NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }

    /* 4. Optional inbound TCP payload queue (mangle INPUT/FORWARD with
     * --ctstate ESTABLISHED so blocked scans never match and filter ACCEPT
     * rules cannot shadow us) */
    if (p->need_in_hook && p->need_tcp_in_pay) {
        char *const i_init[][6] = {
            {"-N", "FF_IN_Q", NULL},
            {"-N", "FF_IN_D", NULL},
            {"-I", "INPUT", "-j", "FF_IN_Q", NULL},
        };
        for (size_t i = 0; i < 3; i++) {
            if (ipt_run_tbl(bin, "mangle", i_init[i], 0) < 0)
                goto fail;
        }
        if (cfg->mode == FF_MODE_ROUTER) {
            char *const i4[] = {"-A", "FORWARD", "-j", "FF_IN_Q", NULL};
            if (ipt_run_tbl(bin, "mangle", i4, 0) < 0)
                goto fail;
        }
        char *const m1[] = {"-A",    "FF_IN_Q", "-m",     "connmark", "--mark",
                            cm_done, "-j",      "RETURN", NULL};
        if (ipt_run_tbl(bin, "mangle", m1, 0) < 0)
            goto fail;
        for (size_t i = 0; i < priv_cnt; i++) {
            char *const r[] = {"-A", "FF_IN_Q", "-s", (char *) priv[i],
                               "-j", "RETURN",  NULL};
            if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
                goto fail;
        }
        for (size_t i = 0; i < cfg->excl_cidr_cnt; i++) {
            if ((cfg->excl_cidrs[i].addr.family == AF_INET6) != is_v6)
                continue;
            char cs[64];
            fmt_cidr(&cfg->excl_cidrs[i], cs);
            char *const r[] = {"-A", "FF_IN_Q", "-s", cs,
                               "-j", "RETURN",  NULL};
            if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
                goto fail;
        }
        if (ipt_add_excl_ports(bin, "FF_IN_Q", cfg, p) < 0 ||
            ipt_iface_jump(bin, "FF_IN_Q", cfg, "-i", "FF_IN_D") < 0)
            goto fail;

        char *const r[] = {"-A",          "FF_IN_D",
                           "-p",          "tcp",
                           "-m",          "conntrack",
                           "--ctstate",   "ESTABLISHED",
                           "--ctdir",     "ORIGINAL",
                           "--tcp-flags", "SYN,FIN,RST",
                           "NONE",        "-m",
                           "connbytes",   "--connbytes",
                           tcp_cb,        "--connbytes-dir",
                           "original",    "--connbytes-mode",
                           "packets",     "-j",
                           "NFQUEUE",     "--queue-bypass",
                           "--queue-num", nfq,
                           NULL};
        if (ipt_run_tbl(bin, "mangle", r, 0) < 0)
            goto fail;
    }

    return 0;

fail:
    ipt_cleanup_family(is_v6);
    return -1;
}

int ff_fw_setup(const ff_config_t *cfg)
{
    fw_plan_t plan;
    build_plan(cfg, &plan);

    if (cfg->fw_mode == FF_FW_NONE) {
        g_using_iptables = 0;
        FF_INFO("Firewall setup skipped (network.firewall = none)");
        return 0;
    }

    if (!plan.need_tcp && !plan.need_udp) {
        FF_WARN("No active rules; firewall queues nothing");
        return 0;
    }

    if (cfg->fw_mode == FF_FW_NFT) {
        g_using_iptables = 0;
        if (try_nft_setup(cfg, &plan) < 0)
            return -1;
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
            FF_WARN("nftables setup unavailable, falling back to iptables");
            g_using_iptables = 1;
            if ((cfg->use_ipv4 && ipt_setup_family(cfg, &plan, 0) < 0) ||
                (cfg->use_ipv6 && ipt_setup_family(cfg, &plan, 1) < 0)) {
                ipt_cleanup_family(0);
                ipt_cleanup_family(1);
                return -1;
            }
        }
    }

    FF_INFO("Firewall active (%s, tcp=%d, udp=%d, in_hook=%d, mac_filter=%d, "
            "nfq=%" PRIu32 ")",
            g_using_iptables ? "iptables" : "nftables", plan.need_tcp,
            plan.need_udp, plan.need_in_hook, plan.need_mac_filter,
            cfg->nfq_num);
    return 0;
}

void ff_fw_cleanup(const ff_config_t *cfg)
{
    if (cfg->fw_mode == FF_FW_NONE)
        return;
    if (g_using_iptables) {
        if (cfg->use_ipv4)
            ipt_cleanup_family(0);
        if (cfg->use_ipv6)
            ipt_cleanup_family(1);
    } else {
        nft_cleanup_all();
    }
}
