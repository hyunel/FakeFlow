/*
 * config.c - FakeFlow Netfilter-aligned configuration loader & validator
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
#include "config.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "jsonc.h"
#include "logging.h"
#include "netutil.h"
#include "proto.h"

#define TCP_ONLY_PROTOS                                          \
    (FF_PROTO_RAW | FF_PROTO_HTTP | FF_PROTO_TLS | FF_PROTO_BT | \
     FF_PROTO_SSH | FF_PROTO_RTMP | FF_PROTO_RTSP | FF_PROTO_IPERF3)
#define UDP_ONLY_PROTOS                                                  \
    (FF_PROTO_UDP_RAW | FF_PROTO_BT_UTP | FF_PROTO_BT_DHT |              \
     FF_PROTO_WIREGUARD | FF_PROTO_RTP | FF_PROTO_STUN | FF_PROTO_QUIC | \
     FF_PROTO_DNS)

void ff_config_init_defaults(ff_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = FF_MODE_ROUTER;
    cfg->use_ipv4 = 1;
    cfg->use_ipv6 = 1;
    cfg->fw_mode = FF_FW_AUTO;
    cfg->nfq_num = 512;
    cfg->fwmark = 0x8000;
    cfg->fwmask = 0x8000;
    cfg->ctmark_done = 0x00800000U;
    cfg->ttl = 2;
    cfg->repeat = 2;
    cfg->inspect_packets = 6;
    cfg->log_level = FF_LOG_INFO;
}

typedef struct {
    char name[FF_NAME_MAX];
    int indices[FF_MAX_RULE_DECOYS];
    size_t cnt;
} decoy_group_t;

static int parse_u32_str(const char *s, uint32_t *out)
{
    char *endp = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &endp, 0);
    if (errno != 0 || !s[0] || !endp || *endp != '\0' || v > UINT32_MAX) {
        return -1;
    }
    *out = (uint32_t) v;
    return 0;
}

static int parse_l4_str(const char *s, ff_l4_t *out)
{
    if (strcasecmp(s, "tcp") == 0) {
        *out = FF_L4_TCP;
    } else if (strcasecmp(s, "udp") == 0) {
        *out = FF_L4_UDP;
    } else if (strcasecmp(s, "any") == 0 || strcasecmp(s, "both") == 0) {
        *out = FF_L4_ANY;
    } else {
        return -1;
    }
    return 0;
}

typedef int (*str_item_fn)(const char *s, int line, void *ctx,
                           const char *src);

static int foreach_str(const ff_jval_t *v, str_item_fn fn, void *ctx,
                       const char *src, const char *field)
{
    if (v->type == FF_J_STR) {
        return fn(v->sval, v->line, ctx, src);
    }
    if (v->type == FF_J_ARR) {
        for (size_t i = 0; i < v->len; i++) {
            if (v->items[i]->type != FF_J_STR) {
                FF_ERR("%s:%d: '%s' items must be strings", src,
                       v->items[i]->line, field);
                return -1;
            }
            if (fn(v->items[i]->sval, v->items[i]->line, ctx, src) < 0) {
                return -1;
            }
        }
        return 0;
    }
    FF_ERR("%s:%d: '%s' must be string or array", src, v->line, field);
    return -1;
}

static int parse_port_jval(const ff_jval_t *v, ff_port_range_t *arr,
                           size_t *cnt, size_t max_cnt, int allow_neg,
                           const char *src)
{
    if (v->type == FF_J_INT) {
        if (v->ival < 0 || v->ival > 65535 || *cnt >= max_cnt) {
            FF_ERR("%s:%d: invalid port %" PRId64, src, v->line, v->ival);
            return -1;
        }
        arr[*cnt].min = arr[*cnt].max = (uint16_t) v->ival;
        arr[*cnt].negate = 0;
        (*cnt)++;
        return 0;
    }
    if (v->type == FF_J_STR) {
        if (*cnt >= max_cnt ||
            ff_net_parse_port_range(v->sval, &arr[*cnt]) < 0 ||
            (!allow_neg && arr[*cnt].negate)) {
            FF_ERR("%s:%d: invalid port range '%s'", src, v->line, v->sval);
            return -1;
        }
        (*cnt)++;
        return 0;
    }
    if (v->type == FF_J_ARR) {
        for (size_t i = 0; i < v->len; i++) {
            if (parse_port_jval(v->items[i], arr, cnt, max_cnt, allow_neg,
                                src) < 0) {
                return -1;
            }
        }
        return 0;
    }
    FF_ERR("%s:%d: expected port number, string, or array", src, v->line);
    return -1;
}

typedef struct {
    ff_cidr_t *arr;
    size_t *cnt;
    size_t max;
    int allow_neg;
} cidr_list_ctx_t;

static int add_host_item(const char *s, int line, void *ctx, const char *src)
{
    cidr_list_ctx_t *c = (cidr_list_ctx_t *) ctx;
    size_t before = *c->cnt;
    if (ff_net_parse_host(s, c->arr, c->cnt, c->max) < 0) {
        FF_ERR("%s:%d: invalid host/CIDR '%s'", src, line, s);
        return -1;
    }
    if (!c->allow_neg) {
        for (size_t i = before; i < *c->cnt; i++) {
            if (c->arr[i].negate) {
                FF_ERR("%s:%d: negated CIDR '%s' not allowed here", src, line,
                       s);
                return -1;
            }
        }
    }
    return 0;
}

typedef struct {
    ff_mac_t *arr;
    size_t *cnt;
    size_t max;
} mac_list_ctx_t;

static int add_mac_item(const char *s, int line, void *ctx, const char *src)
{
    mac_list_ctx_t *c = (mac_list_ctx_t *) ctx;
    if (*c->cnt >= c->max || ff_net_parse_mac(s, &c->arr[*c->cnt]) < 0 ||
        c->arr[*c->cnt].negate) {
        FF_ERR("%s:%d: invalid MAC '%s'", src, line, s);
        return -1;
    }
    (*c->cnt)++;
    return 0;
}

static int add_iface_item(const char *s, int line, void *ctx, const char *src)
{
    ff_config_t *cfg = (ff_config_t *) ctx;
    if (strcasecmp(s, "all") == 0 || strcmp(s, "*") == 0) {
        cfg->all_wan_ifaces = 1;
        return 0;
    }
    if (cfg->wan_iface_cnt >= FF_MAX_IFACES || !ff_net_ifname_valid(s)) {
        FF_ERR("%s:%d: invalid interface '%s'", src, line, s);
        return -1;
    }
    snprintf(cfg->wan_ifaces[cfg->wan_iface_cnt++], 32, "%s", s);
    return 0;
}

static int add_proto_item(const char *s, int line, void *ctx, const char *src)
{
    uint32_t *mask = (uint32_t *) ctx;
    uint32_t pm = ff_proto_from_name(s);
    if (!pm) {
        FF_ERR("%s:%d: unknown proto '%s'", src, line, s);
        return -1;
    }
    *mask |= pm;
    return 0;
}

static int add_domain_item(const char *s, int line, void *ctx, const char *src)
{
    ff_rule_t *r = (ff_rule_t *) ctx;
    if (r->domain_cnt >= FF_MAX_DOMAINS) {
        FF_ERR("%s:%d: too many domains (max %d)", src, line, FF_MAX_DOMAINS);
        return -1;
    }
    snprintf(r->domains[r->domain_cnt++], FF_HOST_MAX, "%s", s);
    return 0;
}

static int parse_network_obj(const ff_jval_t *obj, ff_config_t *cfg,
                             const char *src)
{
    if (obj->type != FF_J_OBJ) {
        FF_ERR("%s:%d: 'network' must be an object", src, obj->line);
        return -1;
    }
    for (size_t i = 0; i < obj->len; i++) {
        const char *k = obj->pairs[i].key;
        const ff_jval_t *v = obj->pairs[i].val;

        if (strcmp(k, "mode") == 0 && v->type == FF_J_STR) {
            if (strcasecmp(v->sval, "router") == 0)
                cfg->mode = FF_MODE_ROUTER;
            else if (strcasecmp(v->sval, "host") == 0)
                cfg->mode = FF_MODE_HOST;
            else
                goto bad;
        } else if (strcmp(k, "wan_interfaces") == 0) {
            if (foreach_str(v, add_iface_item, cfg, src, k) < 0)
                return -1;
        } else if (strcmp(k, "lan_macs") == 0) {
            mac_list_ctx_t mc = {cfg->lan_macs, &cfg->lan_mac_cnt,
                                 FF_MAX_MACS};
            if (foreach_str(v, add_mac_item, &mc, src, k) < 0)
                return -1;
        } else if (strcmp(k, "ipv4") == 0 && v->type == FF_J_BOOL) {
            cfg->use_ipv4 = v->bval;
        } else if (strcmp(k, "ipv6") == 0 && v->type == FF_J_BOOL) {
            cfg->use_ipv6 = v->bval;
        } else if (strcmp(k, "firewall") == 0 && v->type == FF_J_STR) {
            if (strcasecmp(v->sval, "auto") == 0)
                cfg->fw_mode = FF_FW_AUTO;
            else if (strcasecmp(v->sval, "nft") == 0 ||
                     strcasecmp(v->sval, "nftables") == 0)
                cfg->fw_mode = FF_FW_NFT;
            else if (strcasecmp(v->sval, "iptables") == 0)
                cfg->fw_mode = FF_FW_IPTABLES;
            else if (strcasecmp(v->sval, "none") == 0)
                cfg->fw_mode = FF_FW_NONE;
            else
                goto bad;
        } else if (strcmp(k, "nfq_num") == 0 && v->type == FF_J_INT &&
                   v->ival >= 0 && v->ival <= 65535) {
            cfg->nfq_num = (uint32_t) v->ival;
        } else if (strcmp(k, "fwmark") == 0) {
            if (v->type == FF_J_INT && v->ival > 0 && v->ival <= UINT32_MAX) {
                cfg->fwmark = cfg->fwmask = (uint32_t) v->ival;
            } else if (v->type == FF_J_STR) {
                const char *slash = strchr(v->sval, '/');
                if (slash) {
                    char m1[64];
                    size_t n1 = (size_t) (slash - v->sval);
                    if (n1 == 0 || n1 >= sizeof(m1))
                        goto bad;
                    memcpy(m1, v->sval, n1);
                    m1[n1] = '\0';
                    if (parse_u32_str(m1, &cfg->fwmark) < 0 ||
                        parse_u32_str(slash + 1, &cfg->fwmask) < 0 ||
                        cfg->fwmark == 0)
                        goto bad;
                } else {
                    if (parse_u32_str(v->sval, &cfg->fwmark) < 0 ||
                        cfg->fwmark == 0)
                        goto bad;
                    cfg->fwmask = cfg->fwmark;
                }
            } else {
                goto bad;
            }
        } else if (strcmp(k, "ctmark") == 0) {
            uint32_t cm = 0;
            if (v->type == FF_J_INT && v->ival > 0 && v->ival <= UINT32_MAX) {
                cm = (uint32_t) v->ival;
            } else if (v->type == FF_J_STR) {
                if (parse_u32_str(v->sval, &cm) < 0)
                    goto bad;
            } else {
                goto bad;
            }
            if (cm == 0 || (cm & (cm - 1)) != 0) {
                FF_ERR("%s:%d: ctmark 0x%x must be a single power-of-2 bit "
                       "(e.g. 0x00800000)",
                       src, v->line, cm);
                return -1;
            }
            cfg->ctmark_done = cm;
        } else {
        bad:
            FF_ERR("%s:%d: invalid network key/value '%s'", src, v->line, k);
            return -1;
        }
    }
    return 0;
}

static int parse_exclude_obj(const ff_jval_t *obj, ff_config_t *cfg,
                             const char *src)
{
    if (obj->type != FF_J_OBJ) {
        FF_ERR("%s:%d: 'exclude' must be an object", src, obj->line);
        return -1;
    }
    for (size_t i = 0; i < obj->len; i++) {
        const char *k = obj->pairs[i].key;
        const ff_jval_t *v = obj->pairs[i].val;
        if (strcmp(k, "ports") == 0) {
            if (parse_port_jval(v, cfg->excl_ports, &cfg->excl_port_cnt,
                                FF_MAX_EXCL_PORTS, 0, src) < 0)
                return -1;
        } else if (strcmp(k, "macs") == 0 || strcmp(k, "src_macs") == 0) {
            mac_list_ctx_t mc = {cfg->excl_macs, &cfg->excl_mac_cnt,
                                 FF_MAX_MACS};
            if (foreach_str(v, add_mac_item, &mc, src, k) < 0)
                return -1;
        } else if (strcmp(k, "cidrs") == 0) {
            cidr_list_ctx_t cc = {cfg->excl_cidrs, &cfg->excl_cidr_cnt,
                                  FF_MAX_CIDRS, 0};
            if (foreach_str(v, add_host_item, &cc, src, k) < 0)
                return -1;
        } else {
            FF_ERR("%s:%d: unknown exclude key '%s'", src, v->line, k);
            return -1;
        }
    }
    return 0;
}

static ff_l4_t decoy_l4_from_type(ff_decoy_type_t t)
{
    switch (t) {
        case FF_DECOY_HTTP:
        case FF_DECOY_TLS:
        case FF_DECOY_SSH:
            return FF_L4_TCP;
        case FF_DECOY_RTP:
        case FF_DECOY_QUIC:
            return FF_L4_UDP;
        default:
            return FF_L4_ANY;
    }
}

static int parse_decoy_obj(const ff_jval_t *obj, const char *auto_name,
                           ff_config_t *cfg, const char *src)
{
    if (obj->type != FF_J_OBJ || cfg->decoy_cnt >= FF_MAX_DECOYS) {
        FF_ERR("%s:%d: invalid decoy or max (%d) exceeded", src, obj->line,
               FF_MAX_DECOYS);
        return -1;
    }

    int idx = (int) cfg->decoy_cnt++;
    ff_decoy_t *d = &cfg->decoys[idx];
    memset(d, 0, sizeof(*d));
    snprintf(d->name, sizeof(d->name), "%s", auto_name);
    d->rtp_pt = 96;

    for (size_t i = 0; i < obj->len; i++) {
        const char *k = obj->pairs[i].key;
        const ff_jval_t *v = obj->pairs[i].val;

        if (strcmp(k, "name") == 0 && v->type == FF_J_STR) {
            snprintf(d->name, sizeof(d->name), "%s", v->sval);
        } else if (strcmp(k, "type") == 0 && v->type == FF_J_STR) {
            if (strcasecmp(v->sval, "http") == 0)
                d->type = FF_DECOY_HTTP;
            else if (strcasecmp(v->sval, "tls") == 0 ||
                     strcasecmp(v->sval, "https") == 0)
                d->type = FF_DECOY_TLS;
            else if (strcasecmp(v->sval, "ssh") == 0)
                d->type = FF_DECOY_SSH;
            else if (strcasecmp(v->sval, "sip") == 0)
                d->type = FF_DECOY_SIP;
            else if (strcasecmp(v->sval, "rtp") == 0)
                d->type = FF_DECOY_RTP;
            else if (strcasecmp(v->sval, "quic") == 0)
                d->type = FF_DECOY_QUIC;
            else if (strcasecmp(v->sval, "custom") == 0)
                d->type = FF_DECOY_CUSTOM;
            else {
                FF_ERR("%s:%d: unknown decoy type '%s'", src, v->line,
                       v->sval);
                return -1;
            }
        } else if ((strcmp(k, "host") == 0 || strcmp(k, "sni") == 0 ||
                    strcmp(k, "uri") == 0) &&
                   v->type == FF_J_STR) {
            snprintf(d->host, sizeof(d->host), "%s", v->sval);
        } else if (strcmp(k, "path") == 0 && v->type == FF_J_STR) {
            snprintf(d->path, sizeof(d->path), "%s", v->sval);
        } else if (strcmp(k, "user_agent") == 0 && v->type == FF_J_STR) {
            snprintf(d->user_agent, sizeof(d->user_agent), "%s", v->sval);
        } else if (strcmp(k, "banner") == 0 && v->type == FF_J_STR) {
            snprintf(d->banner, sizeof(d->banner), "%s", v->sval);
        } else if (strcmp(k, "file") == 0 && v->type == FF_J_STR) {
            snprintf(d->file, sizeof(d->file), "%s", v->sval);
        } else if (strcmp(k, "payload_type") == 0 && v->type == FF_J_INT &&
                   v->ival >= 0 && v->ival <= 127) {
            d->rtp_pt = (uint8_t) v->ival;
        } else if (strcmp(k, "size") == 0 && v->type == FF_J_INT &&
                   v->ival >= 16 && v->ival <= FF_DECOY_MAX_LEN) {
            d->packet_size = (uint16_t) v->ival;
        } else {
            FF_ERR("%s:%d: invalid decoy key/value '%s'", src, v->line, k);
            return -1;
        }
    }

    if (d->type == FF_DECOY_NONE) {
        FF_ERR("%s:%d: decoy '%s' missing 'type'", src, obj->line, d->name);
        return -1;
    }
    d->l4 = decoy_l4_from_type(d->type);
    if ((d->type == FF_DECOY_HTTP || d->type == FF_DECOY_TLS) &&
        d->host[0] == '\0') {
        FF_ERR("%s:%d: decoy '%s' requires 'host' or 'sni'", src, obj->line,
               d->name);
        return -1;
    }
    if (d->type == FF_DECOY_CUSTOM && d->file[0] == '\0') {
        FF_ERR("%s:%d: custom decoy '%s' requires 'file'", src, obj->line,
               d->name);
        return -1;
    }
    return idx;
}

static int parse_match_obj(const ff_jval_t *m, ff_rule_t *r, int allow_l7,
                           const char *src)
{
    if (m->type != FF_J_OBJ) {
        FF_ERR("%s:%d: 'match' must be an object", src, m->line);
        return -1;
    }
    for (size_t i = 0; i < m->len; i++) {
        const char *k = m->pairs[i].key;
        const ff_jval_t *v = m->pairs[i].val;

        if (strcmp(k, "direction") == 0 && v->type == FF_J_STR) {
            if (strcasecmp(v->sval, "inbound") == 0)
                r->direction = FF_DIR_INBOUND;
            else if (strcasecmp(v->sval, "outbound") == 0)
                r->direction = FF_DIR_OUTBOUND;
            else if (strcasecmp(v->sval, "both") == 0 ||
                     strcasecmp(v->sval, "any") == 0)
                r->direction = FF_DIR_BOTH;
            else {
                FF_ERR("%s:%d: invalid direction '%s'", src, v->line, v->sval);
                return -1;
            }
        } else if (strcmp(k, "l4") == 0 && v->type == FF_J_STR) {
            if (parse_l4_str(v->sval, &r->l4) < 0) {
                FF_ERR("%s:%d: invalid l4 '%s'", src, v->line, v->sval);
                return -1;
            }
        } else if (strcmp(k, "src_host") == 0) {
            cidr_list_ctx_t cc = {r->src_ips, &r->src_ip_cnt, FF_MAX_CIDRS, 1};
            if (foreach_str(v, add_host_item, &cc, src, k) < 0)
                return -1;
        } else if (strcmp(k, "dst_host") == 0) {
            cidr_list_ctx_t cc = {r->dst_ips, &r->dst_ip_cnt, FF_MAX_CIDRS, 1};
            if (foreach_str(v, add_host_item, &cc, src, k) < 0)
                return -1;
        } else if (strcmp(k, "host") == 0) {
            cidr_list_ctx_t cc = {r->any_ips, &r->any_ip_cnt, FF_MAX_CIDRS, 1};
            if (foreach_str(v, add_host_item, &cc, src, k) < 0)
                return -1;
        } else if (strcmp(k, "src_port") == 0) {
            if (parse_port_jval(v, r->src_ports, &r->src_port_cnt,
                                FF_MAX_PORTS, 1, src) < 0)
                return -1;
        } else if (strcmp(k, "dst_port") == 0) {
            if (parse_port_jval(v, r->dst_ports, &r->dst_port_cnt,
                                FF_MAX_PORTS, 1, src) < 0)
                return -1;
        } else if (strcmp(k, "port") == 0) {
            if (parse_port_jval(v, r->any_ports, &r->any_port_cnt,
                                FF_MAX_PORTS, 1, src) < 0)
                return -1;
        } else if (strcmp(k, "proto") == 0) {
            if (!allow_l7) {
                FF_ERR("%s:%d: 'proto' is only allowed in policies.payload",
                       src, v->line);
                return -1;
            }
            if (foreach_str(v, add_proto_item, &r->proto_mask, src, k) < 0)
                return -1;
        } else if (strcmp(k, "domain") == 0) {
            if (!allow_l7) {
                FF_ERR("%s:%d: 'domain' is only allowed in policies.payload",
                       src, v->line);
                return -1;
            }
            if (foreach_str(v, add_domain_item, r, src, k) < 0)
                return -1;
        } else {
            FF_ERR("%s:%d: unknown match key '%s'", src, v->line, k);
            return -1;
        }
    }
    return 0;
}

static int append_decoy_ref(ff_rule_t *r, const ff_jval_t *v, size_t sub_idx,
                            ff_config_t *cfg, const decoy_group_t *groups,
                            size_t group_cnt, const char *src)
{
    if (v->type == FF_J_STR) {
        for (size_t i = 0; i < group_cnt; i++) {
            if (strcmp(groups[i].name, v->sval) == 0) {
                for (size_t j = 0; j < groups[i].cnt; j++) {
                    if (r->decoy_cnt >= FF_MAX_RULE_DECOYS) {
                        FF_ERR("%s:%d: too many decoys in rule '%s'", src,
                               v->line, r->name);
                        return -1;
                    }
                    r->decoy_indices[r->decoy_cnt++] = groups[i].indices[j];
                }
                return 0;
            }
        }
        FF_ERR("%s:%d: rule '%s' references unknown decoy '%s'", src, v->line,
               r->name, v->sval);
        return -1;
    }
    if (v->type == FF_J_OBJ) {
        char aname[FF_NAME_MAX];
        snprintf(aname, sizeof(aname), "%.40s_d%zu", r->name, sub_idx);
        int idx = parse_decoy_obj(v, aname, cfg, src);
        if (idx < 0 || r->decoy_cnt >= FF_MAX_RULE_DECOYS) {
            return -1;
        }
        r->decoy_indices[r->decoy_cnt++] = idx;
        return 0;
    }
    FF_ERR("%s:%d: invalid decoy reference", src, v->line);
    return -1;
}

static int parse_rule_obj(const ff_jval_t *obj, size_t ridx, int is_payload,
                          ff_config_t *cfg, const decoy_group_t *groups,
                          size_t group_cnt, const char *src)
{
    ff_rule_t *arr = is_payload ? cfg->payload_rules : cfg->early_rules;
    size_t *cnt = is_payload ? &cfg->payload_rule_cnt : &cfg->early_rule_cnt;

    if (obj->type != FF_J_OBJ || *cnt >= FF_MAX_RULES) {
        FF_ERR("%s:%d: invalid rule or max (%d) exceeded", src, obj->line,
               FF_MAX_RULES);
        return -1;
    }

    ff_rule_t *r = &arr[(*cnt)++];
    memset(r, 0, sizeof(*r));
    snprintf(r->name, sizeof(r->name), "%s_%zu",
             is_payload ? "payload" : "early", ridx);
    r->l4 = FF_L4_ANY;
    r->direction = FF_DIR_BOTH;

    for (size_t i = 0; i < obj->len; i++) {
        const char *k = obj->pairs[i].key;
        const ff_jval_t *v = obj->pairs[i].val;

        if (strcmp(k, "name") == 0 && v->type == FF_J_STR) {
            snprintf(r->name, sizeof(r->name), "%s", v->sval);
        } else if (strcmp(k, "match") == 0) {
            if (parse_match_obj(v, r, is_payload, src) < 0)
                return -1;
        } else if (strcmp(k, "decoy") == 0) {
            if (v->type == FF_J_ARR) {
                for (size_t j = 0; j < v->len; j++) {
                    if (append_decoy_ref(r, v->items[j], j, cfg, groups,
                                         group_cnt, src) < 0)
                        return -1;
                }
            } else if (append_decoy_ref(r, v, 0, cfg, groups, group_cnt, src) <
                       0) {
                return -1;
            }
        } else {
            FF_ERR("%s:%d: unknown rule key '%s'", src, v->line, k);
            return -1;
        }
    }

    if (r->decoy_cnt == 0) {
        FF_ERR("%s:%d: rule '%s' requires 'decoy'", src, obj->line, r->name);
        return -1;
    }

    /* Validate rule L4 against every referenced decoy */
    for (size_t i = 0; i < r->decoy_cnt; i++) {
        const ff_decoy_t *d = &cfg->decoys[r->decoy_indices[i]];
        if (d->l4 == FF_L4_ANY)
            continue;
        if (r->l4 == FF_L4_ANY) {
            FF_ERR(
                "%s:%d: rule '%s' uses L4-specific decoy '%s'; set match.l4 "
                "explicitly",
                src, obj->line, r->name, d->name);
            return -1;
        }
        if (r->l4 != d->l4) {
            FF_ERR("%s:%d: rule '%s' l4 does not match decoy '%s'", src,
                   obj->line, r->name, d->name);
            return -1;
        }
    }

    if (is_payload) {
        if (r->l4 == FF_L4_TCP && r->proto_mask != 0 &&
            r->proto_mask != FF_PROTO_ANY &&
            (r->proto_mask & ~UDP_ONLY_PROTOS) == 0) {
            FF_ERR("%s:%d: TCP rule '%s' only specifies UDP protocols", src,
                   obj->line, r->name);
            return -1;
        }
        if (r->l4 == FF_L4_UDP && r->proto_mask != 0 &&
            r->proto_mask != FF_PROTO_ANY &&
            (r->proto_mask & ~TCP_ONLY_PROTOS) == 0) {
            FF_ERR("%s:%d: UDP rule '%s' only specifies TCP protocols", src,
                   obj->line, r->name);
            return -1;
        }
        if (r->domain_cnt > 0) {
            int has_pos_dom = 0;
            for (size_t i = 0; i < r->domain_cnt; i++) {
                if (r->domains[i][0] != '!') {
                    has_pos_dom = 1;
                    break;
                }
            }
            if (r->proto_mask == 0) {
                if (r->l4 == FF_L4_UDP) {
                    FF_ERR("%s:%d: UDP rule '%s' cannot use 'domain' filter "
                           "(supported: http, tls)",
                           src, obj->line, r->name);
                    return -1;
                }
                r->proto_mask = FF_PROTO_DOMAIN_MASK;
            } else if (r->proto_mask != FF_PROTO_ANY) {
                if ((r->proto_mask & FF_PROTO_DOMAIN_MASK) == 0) {
                    FF_ERR("%s:%d: rule '%s' has 'domain' filter but none of "
                           "its 'proto' values support domain extraction "
                           "(supported: http, tls)",
                           src, obj->line, r->name);
                    return -1;
                }
                if (has_pos_dom &&
                    (r->proto_mask & ~FF_PROTO_DOMAIN_MASK) != 0) {
                    FF_ERR("%s:%d: rule '%s' has positive 'domain' filter "
                           "combined with non-domain protocols",
                           src, obj->line, r->name);
                    return -1;
                }
            }
        }
    }
    return 0;
}

int ff_config_load_string(const char *text, const char *source_name,
                          ff_config_t *cfg)
{
    char err[256];
    ff_jval_t *root = NULL;
    decoy_group_t groups[FF_MAX_DECOYS];
    size_t group_cnt = 0;
    const ff_jval_t *policies_val = NULL;

    ff_config_init_defaults(cfg);
    memset(groups, 0, sizeof(groups));

    root = ff_jsonc_parse(text, source_name, err, sizeof(err));
    if (!root || root->type != FF_J_OBJ) {
        FF_ERR("%s", err[0] ? err : "root config must be a JSON object");
        ff_jsonc_free(root);
        return -1;
    }

    for (size_t i = 0; i < root->len; i++) {
        const char *k = root->pairs[i].key;
        const ff_jval_t *v = root->pairs[i].val;

        if (strcmp(k, "network") == 0) {
            if (parse_network_obj(v, cfg, source_name) < 0)
                goto fail;
        } else if (strcmp(k, "exclude") == 0) {
            if (parse_exclude_obj(v, cfg, source_name) < 0)
                goto fail;
        } else if (strcmp(k, "ttl") == 0 && v->type == FF_J_INT &&
                   v->ival >= 1 && v->ival <= 255) {
            cfg->ttl = (uint8_t) v->ival;
        } else if (strcmp(k, "repeat") == 0 && v->type == FF_J_INT &&
                   v->ival >= 1 && v->ival <= 10) {
            cfg->repeat = (int) v->ival;
        } else if (strcmp(k, "inspect_packets") == 0 && v->type == FF_J_INT &&
                   v->ival >= 2 && v->ival <= 32) {
            cfg->inspect_packets = (int) v->ival;
        } else if (strcmp(k, "log_level") == 0 && v->type == FF_J_STR) {
            if (strcasecmp(v->sval, "error") == 0)
                cfg->log_level = FF_LOG_ERROR;
            else if (strcasecmp(v->sval, "warn") == 0)
                cfg->log_level = FF_LOG_WARN;
            else if (strcasecmp(v->sval, "info") == 0)
                cfg->log_level = FF_LOG_INFO;
            else if (strcasecmp(v->sval, "debug") == 0)
                cfg->log_level = FF_LOG_DEBUG;
            else
                goto bad_kv;
        } else if (strcmp(k, "log_file") == 0 && v->type == FF_J_STR) {
            snprintf(cfg->log_file, sizeof(cfg->log_file), "%s", v->sval);
        } else if (strcmp(k, "decoys") == 0 && v->type == FF_J_OBJ) {
            for (size_t j = 0; j < v->len; j++) {
                const char *gname = v->pairs[j].key;
                const ff_jval_t *gval = v->pairs[j].val;
                if (group_cnt >= FF_MAX_DECOYS) {
                    FF_ERR("%s:%d: too many decoy groups", source_name,
                           gval->line);
                    goto fail;
                }
                decoy_group_t *g = &groups[group_cnt++];
                snprintf(g->name, sizeof(g->name), "%s", gname);
                if (gval->type == FF_J_OBJ) {
                    int idx = parse_decoy_obj(gval, gname, cfg, source_name);
                    if (idx < 0)
                        goto fail;
                    g->indices[g->cnt++] = idx;
                } else if (gval->type == FF_J_ARR) {
                    for (size_t m = 0; m < gval->len; m++) {
                        char aname[FF_NAME_MAX];
                        snprintf(aname, sizeof(aname), "%.40s[%zu]", gname, m);
                        int idx = parse_decoy_obj(gval->items[m], aname, cfg,
                                                  source_name);
                        if (idx < 0 || g->cnt >= FF_MAX_RULE_DECOYS)
                            goto fail;
                        g->indices[g->cnt++] = idx;
                    }
                } else {
                    FF_ERR("%s:%d: decoy group '%s' must be object or array",
                           source_name, gval->line, gname);
                    goto fail;
                }
            }
        } else if (strcmp(k, "policies") == 0 && v->type == FF_J_OBJ) {
            policies_val = v;
        } else {
        bad_kv:
            FF_ERR("%s:%d: unknown or invalid top-level key '%s'", source_name,
                   v->line, k);
            goto fail;
        }
    }

    if (!policies_val) {
        FF_ERR("%s: 'policies' object is required", source_name);
        goto fail;
    }
    for (size_t i = 0; i < policies_val->len; i++) {
        const char *k = policies_val->pairs[i].key;
        const ff_jval_t *v = policies_val->pairs[i].val;
        int is_pay = (strcmp(k, "payload") == 0);
        if ((!is_pay && strcmp(k, "early") != 0) || v->type != FF_J_ARR) {
            FF_ERR("%s:%d: policies key must be 'early' or 'payload' array",
                   source_name, v->line);
            goto fail;
        }
        for (size_t j = 0; j < v->len; j++) {
            if (parse_rule_obj(v->items[j], j, is_pay, cfg, groups, group_cnt,
                               source_name) < 0)
                goto fail;
        }
    }

    if (cfg->early_rule_cnt == 0 && cfg->payload_rule_cnt == 0) {
        FF_ERR("%s: at least one rule in policies.early or policies.payload "
               "is required",
               source_name);
        goto fail;
    }
    if (!cfg->use_ipv4 && !cfg->use_ipv6) {
        FF_ERR("%s: at least one of network.ipv4 or network.ipv6 must be true",
               source_name);
        goto fail;
    }
    if (cfg->mode == FF_MODE_ROUTER) {
        if (!cfg->all_wan_ifaces && cfg->wan_iface_cnt == 0) {
            FF_ERR("%s: network.wan_interfaces is required in router mode",
                   source_name);
            goto fail;
        }
        if (cfg->all_wan_ifaces && cfg->use_ipv6) {
            FF_ERR("%s: router mode with ipv6=true requires explicit "
                   "network.wan_interfaces (cannot use 'all')",
                   source_name);
            goto fail;
        }
    } else {
        if (cfg->wan_iface_cnt == 0) {
            cfg->all_wan_ifaces = 1;
        }
        if (cfg->lan_mac_cnt > 0 || cfg->excl_mac_cnt > 0) {
            FF_ERR("%s: lan_macs / exclude.macs require network.mode = "
                   "'router'",
                   source_name);
            goto fail;
        }
    }
    if ((cfg->fwmark & cfg->fwmask) != cfg->fwmark) {
        FF_ERR("%s: fwmark 0x%x not covered by fwmask 0x%x", source_name,
               cfg->fwmark, cfg->fwmask);
        goto fail;
    }

    ff_jsonc_free(root);
    return 0;

fail:
    ff_jsonc_free(root);
    return -1;
}

int ff_config_load_file(const char *path, ff_config_t *cfg)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        FF_ERR("Cannot open config file '%s': %s", path, strerror(errno));
        return -1;
    }
    long sz;
    if (fseek(fp, 0, SEEK_END) < 0 || (sz = ftell(fp)) < 0 ||
        fseek(fp, 0, SEEK_SET) < 0 || sz > 1024 * 1024) {
        FF_ERR("Invalid config file size: '%s'", path);
        fclose(fp);
        return -1;
    }
    char *buf = malloc((size_t) sz + 1);
    if (!buf) {
        fclose(fp);
        return -1;
    }
    size_t rd = fread(buf, 1, (size_t) sz, fp);
    buf[rd] = '\0';
    fclose(fp);

    int res = ff_config_load_string(buf, path, cfg);
    free(buf);
    return res;
}

static void dump_rules(const char *stage, const ff_rule_t *rules, size_t cnt)
{
    for (size_t i = 0; i < cnt; i++) {
        const ff_rule_t *r = &rules[i];
        FF_INFO(
            "  [%s:%zu] '%s': dir=%s l4=%s proto=0x%05x domains=%zu "
            "decoys=%zu",
            stage, i, r->name,
            r->direction == FF_DIR_INBOUND
                ? "in"
                : (r->direction == FF_DIR_OUTBOUND ? "out" : "both"),
            r->l4 == FF_L4_TCP ? "tcp" : (r->l4 == FF_L4_UDP ? "udp" : "any"),
            r->proto_mask, r->domain_cnt, r->decoy_cnt);
    }
}

void ff_config_dump(const ff_config_t *cfg)
{
    FF_INFO("Config: mode=%s ipv4=%d ipv6=%d ttl=%u repeat=%d nfq=%" PRIu32
            " fwmark=0x%" PRIx32 "/0x%" PRIx32 " ctmark=0x%" PRIx32
            " lan_macs=%zu decoys=%zu early=%zu payload=%zu",
            cfg->mode == FF_MODE_ROUTER ? "router" : "host", cfg->use_ipv4,
            cfg->use_ipv6, (unsigned) cfg->ttl, cfg->repeat, cfg->nfq_num,
            cfg->fwmark, cfg->fwmask, cfg->ctmark_done, cfg->lan_mac_cnt,
            cfg->decoy_cnt, cfg->early_rule_cnt, cfg->payload_rule_cnt);
    dump_rules("early", cfg->early_rules, cfg->early_rule_cnt);
    dump_rules("payload", cfg->payload_rules, cfg->payload_rule_cnt);
}
