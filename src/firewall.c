/*
 * firewall.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "netutil.h"
#include "sysutil.h"

static int g_using_iptables = 0;
static int g_tcp_pre_snat = 0;

int ff_fw_tcp_needs_snat(void)
{
    return g_using_iptables || g_tcp_pre_snat;
}

static int rules_match_private_ip(const ff_config_t *cfg)
{
    size_t i, j;
    for (i = 0; i < cfg->rule_cnt; i++) {
        const ff_rule_t *r = &cfg->rules[i];
        if (r->mac_cnt > 0) {
            return 1;
        }
        for (j = 0; j < r->src_ip_cnt; j++) {
            if (ff_net_ip_is_private(&r->src_ips[j].addr)) {
                return 1;
            }
        }
        for (j = 0; j < r->dst_ip_cnt; j++) {
            if (ff_net_ip_is_private(&r->dst_ips[j].addr)) {
                return 1;
            }
        }
        for (j = 0; j < r->any_ip_cnt; j++) {
            if (ff_net_ip_is_private(&r->any_ips[j].addr)) {
                return 1;
            }
        }
    }
    return 0;
}

static int nft_available(void)
{
    char *const cmd[] = {"nft", "--version", NULL};
    return ff_sys_exec(cmd, 1, NULL) == 0;
}

static void detect_needed_l4(const ff_config_t *cfg, int *need_tcp,
                             int *need_udp)
{
    size_t i;
    *need_tcp = 0;
    *need_udp = 0;
    for (i = 0; i < cfg->rule_cnt; i++) {
        const ff_rule_t *r = &cfg->rules[i];
        if (r->action != FF_ACTION_OBFUSCATE) {
            continue;
        }
        if (r->l4 == FF_L4_TCP || r->l4 == FF_L4_ANY) {
            *need_tcp = 1;
        }
        if (r->l4 == FF_L4_UDP || r->l4 == FF_L4_ANY) {
            *need_udp = 1;
        }
    }
}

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

/* Format nftables port set "{ 5201, 6881-6889 }" for kernel-level port
 * filtering */
static int build_nft_port_set(const ff_config_t *cfg, char *buf, size_t sz)
{
    size_t i, off = 0;
    int count = 0;
    if (append_fmt(buf, sz, &off, "{ ") < 0) {
        return -1;
    }
    for (i = 0; i < cfg->nf_port_cnt; i++) {
        if (cfg->nf_ports[i].negate) {
            continue;
        }
        if (count > 0 && append_fmt(buf, sz, &off, ", ") < 0) {
            return -1;
        }
        if (cfg->nf_ports[i].min == cfg->nf_ports[i].max) {
            if (append_fmt(buf, sz, &off, "%u", cfg->nf_ports[i].min) < 0) {
                return -1;
            }
        } else {
            if (append_fmt(buf, sz, &off, "%u-%u", cfg->nf_ports[i].min,
                           cfg->nf_ports[i].max) < 0) {
                return -1;
            }
        }
        count++;
    }
    if (count == 0 || append_fmt(buf, sz, &off, " }") < 0) {
        return -1;
    }
    return 0;
}

/* Return 1 if every obfuscate rule restricts to positive MAC(s) so filtering
 * can be pushed directly into the kernel FORWARD hook. */
static int collect_kernel_macs(const ff_config_t *cfg,
                               uint8_t macs[FF_MAX_MACS][6], size_t *cnt_out)
{
    size_t i, j, k, cnt = 0;
    int has_obf = 0;

    for (i = 0; i < cfg->rule_cnt; i++) {
        const ff_rule_t *r = &cfg->rules[i];
        int rule_pos = 0;
        if (r->action != FF_ACTION_OBFUSCATE) {
            continue;
        }
        has_obf = 1;
        for (j = 0; j < r->mac_cnt; j++) {
            if (r->macs[j].negate) {
                continue;
            }
            rule_pos = 1;
            int dup = 0;
            for (k = 0; k < cnt; k++) {
                if (memcmp(macs[k], r->macs[j].addr, 6) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                if (cnt >= FF_MAX_MACS) {
                    return 0;
                }
                memcpy(macs[cnt++], r->macs[j].addr, 6);
            }
        }
        if (!rule_pos) {
            return 0;
        }
    }
    *cnt_out = cnt;
    return has_obf && cnt > 0;
}

static int build_nft_mac_set(uint8_t macs[][6], size_t cnt, char *buf,
                             size_t sz)
{
    size_t i, off = 0;
    if (cnt == 0 || append_fmt(buf, sz, &off, "{ ") < 0) {
        return -1;
    }
    for (i = 0; i < cnt; i++) {
        if (i > 0 && append_fmt(buf, sz, &off, ", ") < 0) {
            return -1;
        }
        if (append_fmt(buf, sz, &off, "%02x:%02x:%02x:%02x:%02x:%02x",
                       macs[i][0], macs[i][1], macs[i][2], macs[i][3],
                       macs[i][4], macs[i][5]) < 0) {
            return -1;
        }
    }
    return append_fmt(buf, sz, &off, " }");
}

static int nft_setup_family(const ff_config_t *cfg, int is_v6, int need_tcp,
                            int need_udp)
{
    static const char *const priv4[] = {
        "0.0.0.0/8",      "10.0.0.0/8",    "100.64.0.0/10",  "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"};
    static const char *const priv6[] = {
        "::/127",    "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
        "2002::/16", "fc00::/7",      "fe80::/10"};

    char script[8192];
    char port_set[512];
    char mac_set[512];
    uint8_t kmacs[FF_MAX_MACS][6];
    size_t kmac_cnt = 0;
    size_t off = 0, i;
    int has_ports = 0;
    int mac_only = collect_kernel_macs(cfg, kmacs, &kmac_cnt);
    const char *fam = is_v6 ? "ip6" : "ip";
    const char *const *priv = is_v6 ? priv6 : priv4;
    size_t priv_cnt = is_v6 ? (sizeof(priv6) / sizeof(priv6[0]))
                            : (sizeof(priv4) / sizeof(priv4[0]));

    if (cfg->nf_port_cnt > 0 &&
        build_nft_port_set(cfg, port_set, sizeof(port_set)) == 0) {
        has_ports = 1;
    }
    if (mac_only &&
        build_nft_mac_set(kmacs, kmac_cnt, mac_set, sizeof(mac_set)) < 0) {
        mac_only = 0;
    }

    if (append_fmt(script, sizeof(script), &off, "table %s fakeflow {\n",
                   fam) < 0) {
        return -1;
    }

    /* Prerouting chain: always drop hop-2 ICMP Time Exceeded; skip NFQUEUE
     * queuing when all rules are kernel MAC-filtered on FORWARD. */
    if (append_fmt(script, sizeof(script), &off,
                   "  chain ff_prerouting {\n"
                   "    type filter hook prerouting priority mangle - 5; "
                   "policy accept;\n"
                   "    %s type time-exceeded drop;\n",
                   is_v6 ? "icmpv6" : "icmp") < 0) {
        return -1;
    }
    if (!mac_only) {
        for (i = 0; i < priv_cnt; i++) {
            if (append_fmt(script, sizeof(script), &off,
                           "    %s saddr %s return;\n", fam, priv[i]) < 0) {
                return -1;
            }
        }
        if (cfg->all_ifaces) {
            if (append_fmt(script, sizeof(script), &off,
                           "    jump ff_dispatch;\n") < 0) {
                return -1;
            }
        } else {
            for (i = 0; i < cfg->iface_cnt; i++) {
                if (append_fmt(script, sizeof(script), &off,
                               "    iifname \"%s\" jump ff_dispatch;\n",
                               cfg->ifaces[i]) < 0) {
                    return -1;
                }
            }
        }
    }
    if (append_fmt(script, sizeof(script), &off, "  }\n") < 0) {
        return -1;
    }

    if (cfg->has_mac_rule) {
        /* Hook FORWARD while skb->dev is still the LAN Ethernet interface so
         * ether saddr and NFQA_HWADDR work even when oif is L3 (e.g. PPPoE).
         */
        if (append_fmt(script, sizeof(script), &off,
                       "  chain ff_forward {\n"
                       "    type filter hook forward priority mangle - 5; "
                       "policy accept;\n") < 0) {
            return -1;
        }
        for (i = 0; i < priv_cnt; i++) {
            if (append_fmt(script, sizeof(script), &off,
                           "    %s daddr %s return;\n", fam, priv[i]) < 0) {
                return -1;
            }
        }
        if (mac_only &&
            append_fmt(script, sizeof(script), &off,
                       "    ether saddr != %s return;\n", mac_set) < 0) {
            return -1;
        }
        if (cfg->all_ifaces) {
            if (append_fmt(script, sizeof(script), &off,
                           "    jump ff_dispatch;\n") < 0) {
                return -1;
            }
        } else {
            for (i = 0; i < cfg->iface_cnt; i++) {
                if (append_fmt(script, sizeof(script), &off,
                               "    oifname \"%s\" jump ff_dispatch;\n",
                               cfg->ifaces[i]) < 0) {
                    return -1;
                }
            }
        }
        if (append_fmt(script, sizeof(script), &off, "  }\n") < 0) {
            return -1;
        }

        if (!mac_only) {
            if (append_fmt(script, sizeof(script), &off,
                           "  chain ff_output {\n"
                           "    type filter hook output priority mangle - 5; "
                           "policy accept;\n") < 0) {
                return -1;
            }
            for (i = 0; i < priv_cnt; i++) {
                if (append_fmt(script, sizeof(script), &off,
                               "    %s daddr %s return;\n", fam,
                               priv[i]) < 0) {
                    return -1;
                }
            }
            if (cfg->all_ifaces) {
                if (append_fmt(script, sizeof(script), &off,
                               "    jump ff_dispatch;\n") < 0) {
                    return -1;
                }
            } else {
                for (i = 0; i < cfg->iface_cnt; i++) {
                    if (append_fmt(script, sizeof(script), &off,
                                   "    oifname \"%s\" jump ff_dispatch;\n",
                                   cfg->ifaces[i]) < 0) {
                        return -1;
                    }
                }
            }
            if (append_fmt(script, sizeof(script), &off, "  }\n") < 0) {
                return -1;
            }
        }
    } else {
        /* Postrouting TCP: use pre-SNAT (mangle - 5) if rules match
         * LAN/private IPs */
        if (need_tcp) {
            const char *tcp_prio = g_tcp_pre_snat ? "mangle - 5"
                                                  : "srcnat + 5";
            if (append_fmt(
                    script, sizeof(script), &off,
                    "  chain ff_post_tcp {\n"
                    "    type filter hook postrouting priority %s; policy "
                    "accept;\n",
                    tcp_prio) < 0) {
                return -1;
            }
            for (i = 0; i < priv_cnt; i++) {
                if (append_fmt(script, sizeof(script), &off,
                               "    %s daddr %s return;\n", fam,
                               priv[i]) < 0) {
                    return -1;
                }
            }
            if (cfg->all_ifaces) {
                if (append_fmt(script, sizeof(script), &off,
                               "    jump ff_rules_tcp;\n") < 0) {
                    return -1;
                }
            } else {
                for (i = 0; i < cfg->iface_cnt; i++) {
                    if (append_fmt(script, sizeof(script), &off,
                                   "    oifname \"%s\" jump ff_rules_tcp;\n",
                                   cfg->ifaces[i]) < 0) {
                        return -1;
                    }
                }
            }
            if (append_fmt(script, sizeof(script), &off, "  }\n") < 0) {
                return -1;
            }
        }

        /* Postrouting UDP chain: priority mangle - 5 (pre-SNAT so SOCK_RAW
         * decoy gets SNATed) */
        if (need_udp) {
            if (append_fmt(
                    script, sizeof(script), &off,
                    "  chain ff_post_udp {\n"
                    "    type filter hook postrouting priority mangle - 5; "
                    "policy accept;\n") < 0) {
                return -1;
            }
            for (i = 0; i < priv_cnt; i++) {
                if (append_fmt(script, sizeof(script), &off,
                               "    %s daddr %s return;\n", fam,
                               priv[i]) < 0) {
                    return -1;
                }
            }
            if (cfg->all_ifaces) {
                if (append_fmt(script, sizeof(script), &off,
                               "    jump ff_rules_udp;\n") < 0) {
                    return -1;
                }
            } else {
                for (i = 0; i < cfg->iface_cnt; i++) {
                    if (append_fmt(script, sizeof(script), &off,
                                   "    oifname \"%s\" jump ff_rules_udp;\n",
                                   cfg->ifaces[i]) < 0) {
                        return -1;
                    }
                }
            }
            if (append_fmt(script, sizeof(script), &off, "  }\n") < 0) {
                return -1;
            }
        }
    }

    /* Protocol dispatch chain */
    if (append_fmt(script, sizeof(script), &off,
                   "  chain ff_dispatch {\n"
                   "    meta mark and %" PRIu32 " == %" PRIu32 " return;\n",
                   cfg->fwmask, cfg->fwmark) < 0) {
        return -1;
    }
    if (need_tcp &&
        append_fmt(script, sizeof(script), &off,
                   "    meta l4proto tcp jump ff_rules_tcp;\n") < 0) {
        return -1;
    }
    if (need_udp &&
        append_fmt(script, sizeof(script), &off,
                   "    meta l4proto udp jump ff_rules_udp;\n") < 0) {
        return -1;
    }
    if (append_fmt(script, sizeof(script), &off, "  }\n") < 0) {
        return -1;
    }

    /* TCP NFQUEUE rules */
    if (need_tcp) {
        if (append_fmt(script, sizeof(script), &off,
                       "  chain ff_rules_tcp {\n"
                       "    meta mark and %" PRIu32 " == %" PRIu32
                       " return;\n",
                       cfg->fwmask, cfg->fwmark) < 0) {
            return -1;
        }
        if (has_ports) {
            if (append_fmt(script, sizeof(script), &off,
                           "    tcp sport != %s tcp dport != %s return;\n",
                           port_set, port_set) < 0) {
                return -1;
            }
        }
        if (append_fmt(
                script, sizeof(script), &off,
                "    tcp flags & (syn | fin | rst) == syn queue num %" PRIu32
                " bypass;\n"
                "    meta l4proto tcp ct packets 2-%d queue num %" PRIu32
                " bypass;\n"
                "  }\n",
                cfg->nfq_num, cfg->inspect_packets, cfg->nfq_num) < 0) {
            return -1;
        }
    }

    /* UDP NFQUEUE rules */
    if (need_udp) {
        if (append_fmt(script, sizeof(script), &off,
                       "  chain ff_rules_udp {\n"
                       "    meta mark and %" PRIu32 " == %" PRIu32
                       " return;\n",
                       cfg->fwmask, cfg->fwmark) < 0) {
            return -1;
        }
        if (has_ports) {
            if (append_fmt(script, sizeof(script), &off,
                           "    udp sport != %s udp dport != %s return;\n",
                           port_set, port_set) < 0) {
                return -1;
            }
        }
        if (append_fmt(
                script, sizeof(script), &off,
                "    meta l4proto udp ct packets 1-%d queue num %" PRIu32
                " bypass;\n"
                "  }\n",
                cfg->inspect_packets, cfg->nfq_num) < 0) {
            return -1;
        }
    }

    if (append_fmt(script, sizeof(script), &off, "}\n") < 0) {
        return -1;
    }

    char *const del_cmd[] = {"nft",        "delete",   "table",
                             (char *) fam, "fakeflow", NULL};
    ff_sys_exec(del_cmd, 1, NULL);

    char *const add_cmd[] = {"nft", "-f", "-", NULL};
    return ff_sys_exec(add_cmd, 0, script);
}

static void nft_cleanup_family(int is_v6)
{
    char *const cmd[] = {"nft",      "delete", "table", is_v6 ? "ip6" : "ip",
                         "fakeflow", NULL};
    ff_sys_exec(cmd, 1, NULL);
}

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
        {"-F", "FAKEFLOW_R", NULL},
        {"-F", "FAKEFLOW_S", NULL},
        {"-F", "FAKEFLOW_D", NULL},
        {"-D", "PREROUTING", "-j", "FAKEFLOW_S", NULL},
        {"-D", "POSTROUTING", "-j", "FAKEFLOW_D", NULL},
        {"-D", "FORWARD", "-j", "FAKEFLOW_D", NULL},
        {"-D", "OUTPUT", "-j", "FAKEFLOW_D", NULL},
        {"-X", "FAKEFLOW_R", NULL},
        {"-X", "FAKEFLOW_S", NULL},
        {"-X", "FAKEFLOW_D", NULL},
    };
    size_t i;
    for (i = 0; i < sizeof(seq) / sizeof(seq[0]); i++) {
        ipt_run(bin, seq[i], 1);
    }
}

static int build_ipt_port_list(const ff_config_t *cfg, char *buf, size_t sz)
{
    size_t i, off = 0;
    int count = 0;
    for (i = 0; i < cfg->nf_port_cnt; i++) {
        if (cfg->nf_ports[i].negate) {
            continue;
        }
        if (count > 0 && append_fmt(buf, sz, &off, ",") < 0) {
            return -1;
        }
        if (cfg->nf_ports[i].min == cfg->nf_ports[i].max) {
            if (append_fmt(buf, sz, &off, "%u", cfg->nf_ports[i].min) < 0) {
                return -1;
            }
        } else {
            if (append_fmt(buf, sz, &off, "%u:%u", cfg->nf_ports[i].min,
                           cfg->nf_ports[i].max) < 0) {
                return -1;
            }
        }
        count++;
    }
    return count > 0 ? 0 : -1;
}

static int ipt_setup_family(const ff_config_t *cfg, int is_v6, int need_tcp,
                            int need_udp)
{
    static const char *const priv4[] = {
        "0.0.0.0/8",      "10.0.0.0/8",    "100.64.0.0/10",  "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"};
    static const char *const priv6[] = {
        "::/127",    "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
        "2002::/16", "fc00::/7",      "fe80::/10"};

    const char *bin = is_v6 ? "ip6tables" : "iptables";
    const char *const *priv = is_v6 ? priv6 : priv4;
    size_t priv_cnt = is_v6 ? (sizeof(priv6) / sizeof(priv6[0]))
                            : (sizeof(priv4) / sizeof(priv4[0]));
    char xmark[64], nfq[32], tcp_cb[32], udp_cb[32], mp_ports[256];
    uint8_t kmacs[FF_MAX_MACS][6];
    size_t kmac_cnt = 0;
    int mac_only = collect_kernel_macs(cfg, kmacs, &kmac_cnt);
    int has_ports = 0;
    size_t i, j;

    snprintf(xmark, sizeof(xmark), "%" PRIu32 "/%" PRIu32, cfg->fwmark,
             cfg->fwmask);
    snprintf(nfq, sizeof(nfq), "%" PRIu32, cfg->nfq_num);
    snprintf(tcp_cb, sizeof(tcp_cb), "2:%d", cfg->inspect_packets);
    snprintf(udp_cb, sizeof(udp_cb), "1:%d", cfg->inspect_packets);
    if (cfg->nf_port_cnt > 0 &&
        build_ipt_port_list(cfg, mp_ports, sizeof(mp_ports)) == 0) {
        has_ports = 1;
    }

    ipt_cleanup_family(is_v6);

    char *const init_seq[][6] = {
        {"-N", "FAKEFLOW_S", NULL},
        {"-N", "FAKEFLOW_D", NULL},
        {"-N", "FAKEFLOW_R", NULL},
        {"-I", "PREROUTING", "-j", "FAKEFLOW_S", NULL},
    };
    for (i = 0; i < sizeof(init_seq) / sizeof(init_seq[0]); i++) {
        if (ipt_run(bin, init_seq[i], 0) < 0) {
            goto fail;
        }
    }
    if (cfg->has_mac_rule) {
        /* Hook FORWARD while skb->dev is still LAN Ethernet so -m mac and
         * NFQA_HWADDR work even when oif is L3 (e.g. PPPoE). */
        char *const fwd[] = {"-I", "FORWARD", "-j", "FAKEFLOW_D", NULL};
        if (ipt_run(bin, fwd, 0) < 0) {
            goto fail;
        }
        if (!mac_only) {
            char *const out[] = {"-I", "OUTPUT", "-j", "FAKEFLOW_D", NULL};
            if (ipt_run(bin, out, 0) < 0) {
                goto fail;
            }
        }
    } else {
        char *const post[] = {"-I", "POSTROUTING", "-j", "FAKEFLOW_D", NULL};
        if (ipt_run(bin, post, 0) < 0) {
            goto fail;
        }
    }

    if (!is_v6) {
        char *const a[] = {"-A", "FAKEFLOW_S", "-p",   "icmp", "--icmp-type",
                           "11", "-j",         "DROP", NULL};
        ipt_run(bin, a, 1);
    } else {
        char *const a[] = {"-A",        "FAKEFLOW_S",    "-p",
                           "ipv6-icmp", "--icmpv6-type", "3",
                           "-j",        "DROP",          NULL};
        ipt_run(bin, a, 1);
    }

    for (i = 0; i < priv_cnt; i++) {
        char *const d[] = {"-A", "FAKEFLOW_D", "-d", (char *) priv[i],
                           "-j", "RETURN",     NULL};
        if (ipt_run(bin, d, 0) < 0) {
            goto fail;
        }
        if (!mac_only) {
            char *const s[] = {"-A", "FAKEFLOW_S", "-s", (char *) priv[i],
                               "-j", "RETURN",     NULL};
            if (ipt_run(bin, s, 0) < 0) {
                goto fail;
            }
        }
    }

    char *const mk[] = {"-A",  "FAKEFLOW_R", "-m",     "mark", "--mark",
                        xmark, "-j",         "RETURN", NULL};
    if (ipt_run(bin, mk, 0) < 0) {
        goto fail;
    }

    if (need_tcp) {
        if (has_ports) {
            char *const syn[] = {
                "-A",          "FAKEFLOW_R",     "-p",          "tcp",
                "-m",          "multiport",      "--ports",     mp_ports,
                "--tcp-flags", "SYN,FIN,RST",    "SYN",         "-j",
                "NFQUEUE",     "--queue-bypass", "--queue-num", nfq,
                NULL};
            char *const cb[] = {"-A",
                                "FAKEFLOW_R",
                                "-p",
                                "tcp",
                                "-m",
                                "multiport",
                                "--ports",
                                mp_ports,
                                "-m",
                                "connbytes",
                                "--connbytes",
                                tcp_cb,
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
            if (ipt_run(bin, syn, 0) < 0) {
                goto fail;
            }
            ipt_run(bin, cb, 1);
        } else {
            char *const syn[] = {
                "-A",          "FAKEFLOW_R", "-p", "tcp",     "--tcp-flags",
                "SYN,FIN,RST", "SYN",        "-j", "NFQUEUE", "--queue-bypass",
                "--queue-num", nfq,          NULL};
            char *const cb[] = {"-A",
                                "FAKEFLOW_R",
                                "-p",
                                "tcp",
                                "-m",
                                "connbytes",
                                "--connbytes",
                                tcp_cb,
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
            if (ipt_run(bin, syn, 0) < 0) {
                goto fail;
            }
            ipt_run(bin, cb, 1);
        }
    }

    if (need_udp) {
        if (has_ports) {
            char *const ucb[] = {"-A",
                                 "FAKEFLOW_R",
                                 "-p",
                                 "udp",
                                 "-m",
                                 "multiport",
                                 "--ports",
                                 mp_ports,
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
        } else {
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
    }

    if (!mac_only) {
        if (cfg->all_ifaces) {
            char *const s[] = {"-A", "FAKEFLOW_S", "-j", "FAKEFLOW_R", NULL};
            if (ipt_run(bin, s, 0) < 0) {
                goto fail;
            }
        } else {
            for (i = 0; i < cfg->iface_cnt; i++) {
                char *const s[] = {
                    "-A", "FAKEFLOW_S", "-i", (char *) cfg->ifaces[i],
                    "-j", "FAKEFLOW_R", NULL};
                if (ipt_run(bin, s, 0) < 0) {
                    goto fail;
                }
            }
        }
    }

    int use_xt_mac = mac_only;
    if (use_xt_mac) {
        for (j = 0; j < kmac_cnt && use_xt_mac; j++) {
            char mstr[24];
            snprintf(mstr, sizeof(mstr), "%02x:%02x:%02x:%02x:%02x:%02x",
                     kmacs[j][0], kmacs[j][1], kmacs[j][2], kmacs[j][3],
                     kmacs[j][4], kmacs[j][5]);
            if (cfg->all_ifaces) {
                char *const d[] = {"-A",  "FAKEFLOW_D",   "-m",
                                   "mac", "--mac-source", mstr,
                                   "-j",  "FAKEFLOW_R",   NULL};
                if (ipt_run(bin, d, j == 0 ? 1 : 0) < 0) {
                    if (j == 0) {
                        FF_WARN("xt_mac unavailable, filtering MAC in "
                                "userspace");
                        use_xt_mac = 0;
                    } else {
                        goto fail;
                    }
                }
            } else {
                for (i = 0; i < cfg->iface_cnt; i++) {
                    char *const d[] = {"-A",
                                       "FAKEFLOW_D",
                                       "-o",
                                       (char *) cfg->ifaces[i],
                                       "-m",
                                       "mac",
                                       "--mac-source",
                                       mstr,
                                       "-j",
                                       "FAKEFLOW_R",
                                       NULL};
                    if (ipt_run(bin, d, (j == 0 && i == 0) ? 1 : 0) < 0) {
                        if (j == 0 && i == 0) {
                            FF_WARN("xt_mac unavailable, filtering MAC in "
                                    "userspace");
                            use_xt_mac = 0;
                            break;
                        }
                        goto fail;
                    }
                }
            }
        }
    }
    if (!use_xt_mac) {
        if (cfg->all_ifaces) {
            char *const d[] = {"-A", "FAKEFLOW_D", "-j", "FAKEFLOW_R", NULL};
            if (ipt_run(bin, d, 0) < 0) {
                goto fail;
            }
        } else {
            for (i = 0; i < cfg->iface_cnt; i++) {
                char *const d[] = {
                    "-A", "FAKEFLOW_D", "-o", (char *) cfg->ifaces[i],
                    "-j", "FAKEFLOW_R", NULL};
                if (ipt_run(bin, d, 0) < 0) {
                    goto fail;
                }
            }
        }
    }

    return 0;

fail:
    ipt_cleanup_family(is_v6);
    return -1;
}

static int try_nft_setup(const ff_config_t *cfg, int need_tcp, int need_udp)
{
    if (cfg->use_ipv4 && nft_setup_family(cfg, 0, need_tcp, need_udp) < 0) {
        nft_cleanup_family(0);
        return -1;
    }
    if (cfg->use_ipv6 && nft_setup_family(cfg, 1, need_tcp, need_udp) < 0) {
        nft_cleanup_family(0);
        nft_cleanup_family(1);
        return -1;
    }
    return 0;
}

int ff_fw_setup(ff_config_t *cfg)
{
    int need_tcp = 0, need_udp = 0;
    detect_needed_l4(cfg, &need_tcp, &need_udp);
    g_tcp_pre_snat = rules_match_private_ip(cfg);

    if (cfg->fw_mode == FF_FW_NONE) {
        g_using_iptables = 0;
        FF_INFO("Firewall setup skipped (firewall = none)");
        return 0;
    }

    if (!need_tcp && !need_udp) {
        FF_WARN("No active obfuscate rules; firewall queues nothing");
        return 0;
    }

    if (cfg->fw_mode == FF_FW_NFT) {
        g_using_iptables = 0;
        if (try_nft_setup(cfg, need_tcp, need_udp) < 0) {
            return -1;
        }
    } else if (cfg->fw_mode == FF_FW_IPTABLES) {
        g_using_iptables = 1;
        if ((cfg->use_ipv4 &&
             ipt_setup_family(cfg, 0, need_tcp, need_udp) < 0) ||
            (cfg->use_ipv6 &&
             ipt_setup_family(cfg, 1, need_tcp, need_udp) < 0)) {
            return -1;
        }
    } else {
        /* Auto: prefer nftables, fall back to iptables if nft_queue is missing
         */
        g_using_iptables = 0;
        if (!nft_available() || try_nft_setup(cfg, need_tcp, need_udp) < 0) {
            FF_WARN("nftables NFQUEUE unavailable, falling back to iptables");
            g_using_iptables = 1;
            if ((cfg->use_ipv4 &&
                 ipt_setup_family(cfg, 0, need_tcp, need_udp) < 0) ||
                (cfg->use_ipv6 &&
                 ipt_setup_family(cfg, 1, need_tcp, need_udp) < 0)) {
                return -1;
            }
        }
    }

    FF_INFO("Firewall active (%s, tcp=%d, udp=%d, nfq=%" PRIu32 ")",
            g_using_iptables ? "iptables" : "nftables", need_tcp, need_udp,
            cfg->nfq_num);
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
        if (cfg->use_ipv4) {
            nft_cleanup_family(0);
        }
        if (cfg->use_ipv6) {
            nft_cleanup_family(1);
        }
    }
}
