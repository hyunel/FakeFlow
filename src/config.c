/*
 * config.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "rule.h"

void ff_config_init_defaults(ff_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->use_ipv4 = 1;
    cfg->use_ipv6 = 1;
    cfg->fw_mode = FF_FW_AUTO;
    cfg->nfq_num = 512;
    cfg->fwmark = 0x8000;
    cfg->fwmask = 0x8000;
    cfg->ttl = 2;
    cfg->repeat = 2;
    cfg->inspect_packets = 6;
    cfg->log_level = FF_LOG_INFO;
}

/* --- JSON DOM -> ff_config_t mapping --- */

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

static int parse_port_jval(const ff_jval_t *v, ff_port_range_t *arr,
                           size_t *cnt, size_t max_cnt, const char *src)
{
    if (v->type == FF_J_INT) {
        if (v->ival < 0 || v->ival > 65535 || *cnt >= max_cnt) {
            FF_ERR("%s:%d: invalid port %" PRId64, src, v->line, v->ival);
            return -1;
        }
        arr[*cnt].min = (uint16_t) v->ival;
        arr[*cnt].max = (uint16_t) v->ival;
        arr[*cnt].negate = 0;
        (*cnt)++;
        return 0;
    }
    if (v->type == FF_J_STR) {
        if (*cnt >= max_cnt ||
            ff_net_parse_port_range(v->sval, &arr[*cnt]) < 0) {
            FF_ERR("%s:%d: invalid port range '%s'", src, v->line, v->sval);
            return -1;
        }
        (*cnt)++;
        return 0;
    }
    if (v->type == FF_J_ARR) {
        size_t i;
        for (i = 0; i < v->len; i++) {
            if (parse_port_jval(v->items[i], arr, cnt, max_cnt, src) < 0) {
                return -1;
            }
        }
        return 0;
    }
    FF_ERR("%s:%d: expected port number, string, or array", src, v->line);
    return -1;
}

static int parse_host_jval(const ff_jval_t *v, ff_cidr_t *arr, size_t *cnt,
                           size_t max_cnt, const char *src)
{
    if (v->type == FF_J_STR) {
        if (ff_net_parse_host(v->sval, arr, cnt, max_cnt) < 0) {
            FF_ERR("%s:%d: invalid host/CIDR '%s'", src, v->line, v->sval);
            return -1;
        }
        return 0;
    }
    if (v->type == FF_J_ARR) {
        size_t i;
        for (i = 0; i < v->len; i++) {
            if (parse_host_jval(v->items[i], arr, cnt, max_cnt, src) < 0) {
                return -1;
            }
        }
        return 0;
    }
    FF_ERR("%s:%d: expected host/IP string or array", src, v->line);
    return -1;
}

static int parse_decoy_obj(const ff_jval_t *obj, const char *auto_name,
                           ff_config_t *cfg, const char *src)
{
    size_t i;
    if (obj->type != FF_J_OBJ) {
        FF_ERR("%s:%d: decoy entry must be an object", src, obj->line);
        return -1;
    }
    if (cfg->decoy_cnt >= FF_MAX_DECOYS) {
        FF_ERR("%s:%d: too many decoys (max %d)", src, obj->line,
               FF_MAX_DECOYS);
        return -1;
    }

    int idx = (int) cfg->decoy_cnt++;
    ff_decoy_t *d = &cfg->decoys[idx];
    memset(d, 0, sizeof(*d));
    snprintf(d->name, sizeof(d->name), "%s", auto_name);
    d->rtp_pt = 96;

    for (i = 0; i < obj->len; i++) {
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
    if ((d->type == FF_DECOY_HTTP || d->type == FF_DECOY_TLS ||
         d->type == FF_DECOY_QUIC) &&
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

static int parse_match_obj(const ff_jval_t *m, ff_rule_t *r, const char *src)
{
    size_t i, j;
    if (m->type != FF_J_OBJ) {
        FF_ERR("%s:%d: 'match' must be an object", src, m->line);
        return -1;
    }

    for (i = 0; i < m->len; i++) {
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
            if (strcasecmp(v->sval, "tcp") == 0)
                r->l4 = FF_L4_TCP;
            else if (strcasecmp(v->sval, "udp") == 0)
                r->l4 = FF_L4_UDP;
            else if (strcasecmp(v->sval, "any") == 0 ||
                     strcasecmp(v->sval, "both") == 0)
                r->l4 = FF_L4_ANY;
            else {
                FF_ERR("%s:%d: invalid l4 '%s'", src, v->line, v->sval);
                return -1;
            }
        } else if (strcmp(k, "src_host") == 0) {
            if (parse_host_jval(v, r->src_ips, &r->src_ip_cnt, FF_MAX_CIDRS,
                                src) < 0)
                return -1;
        } else if (strcmp(k, "dst_host") == 0) {
            if (parse_host_jval(v, r->dst_ips, &r->dst_ip_cnt, FF_MAX_CIDRS,
                                src) < 0)
                return -1;
        } else if (strcmp(k, "host") == 0) {
            if (parse_host_jval(v, r->any_ips, &r->any_ip_cnt, FF_MAX_CIDRS,
                                src) < 0)
                return -1;
        } else if (strcmp(k, "mac") == 0) {
            if (v->type == FF_J_STR) {
                if (r->mac_cnt >= FF_MAX_MACS ||
                    ff_net_parse_mac(v->sval, &r->macs[r->mac_cnt]) < 0) {
                    FF_ERR("%s:%d: invalid mac '%s'", src, v->line, v->sval);
                    return -1;
                }
                r->mac_cnt++;
            } else if (v->type == FF_J_ARR) {
                for (j = 0; j < v->len; j++) {
                    if (v->items[j]->type != FF_J_STR ||
                        r->mac_cnt >= FF_MAX_MACS ||
                        ff_net_parse_mac(v->items[j]->sval,
                                         &r->macs[r->mac_cnt]) < 0) {
                        FF_ERR("%s:%d: invalid mac entry", src,
                               v->items[j]->line);
                        return -1;
                    }
                    r->mac_cnt++;
                }
            } else {
                FF_ERR("%s:%d: 'mac' must be string or array", src, v->line);
                return -1;
            }
        } else if (strcmp(k, "src_port") == 0) {
            if (parse_port_jval(v, r->src_ports, &r->src_port_cnt,
                                FF_MAX_PORTS, src) < 0)
                return -1;
        } else if (strcmp(k, "dst_port") == 0) {
            if (parse_port_jval(v, r->dst_ports, &r->dst_port_cnt,
                                FF_MAX_PORTS, src) < 0)
                return -1;
        } else if (strcmp(k, "port") == 0) {
            if (parse_port_jval(v, r->any_ports, &r->any_port_cnt,
                                FF_MAX_PORTS, src) < 0)
                return -1;
        } else if (strcmp(k, "proto") == 0) {
            if (v->type == FF_J_STR) {
                uint32_t pm = ff_proto_from_name(v->sval);
                if (!pm) {
                    FF_ERR("%s:%d: unknown proto '%s'", src, v->line, v->sval);
                    return -1;
                }
                r->proto_mask |= pm;
            } else if (v->type == FF_J_ARR) {
                for (j = 0; j < v->len; j++) {
                    if (v->items[j]->type != FF_J_STR) {
                        FF_ERR("%s:%d: proto item must be string", src,
                               v->items[j]->line);
                        return -1;
                    }
                    uint32_t pm = ff_proto_from_name(v->items[j]->sval);
                    if (!pm) {
                        FF_ERR("%s:%d: unknown proto '%s'", src,
                               v->items[j]->line, v->items[j]->sval);
                        return -1;
                    }
                    r->proto_mask |= pm;
                }
            } else {
                FF_ERR("%s:%d: 'proto' must be string or array", src, v->line);
                return -1;
            }
        } else if (strcmp(k, "domain") == 0) {
            if (v->type == FF_J_STR) {
                if (r->domain_cnt >= FF_MAX_DOMAINS) {
                    return -1;
                }
                snprintf(r->domains[r->domain_cnt++], FF_HOST_MAX, "%s",
                         v->sval);
            } else if (v->type == FF_J_ARR) {
                for (j = 0; j < v->len; j++) {
                    if (v->items[j]->type != FF_J_STR ||
                        r->domain_cnt >= FF_MAX_DOMAINS) {
                        FF_ERR("%s:%d: invalid domain entry", src,
                               v->items[j]->line);
                        return -1;
                    }
                    snprintf(r->domains[r->domain_cnt++], FF_HOST_MAX, "%s",
                             v->items[j]->sval);
                }
            } else {
                FF_ERR("%s:%d: 'domain' must be string or array", src,
                       v->line);
                return -1;
            }
        } else {
            FF_ERR("%s:%d: unknown match key '%s'", src, v->line, k);
            return -1;
        }
    }
    return 0;
}

static int append_decoy_group(ff_rule_t *r, const char *gname,
                              const decoy_group_t *groups, size_t group_cnt,
                              const char *src, int line)
{
    size_t i, j;
    for (i = 0; i < group_cnt; i++) {
        if (strcmp(groups[i].name, gname) == 0) {
            for (j = 0; j < groups[i].cnt; j++) {
                if (r->decoy_cnt >= FF_MAX_RULE_DECOYS) {
                    FF_ERR("%s:%d: too many decoys in rule '%s'", src, line,
                           r->name);
                    return -1;
                }
                r->decoy_indices[r->decoy_cnt++] = groups[i].indices[j];
            }
            return 0;
        }
    }
    FF_ERR("%s:%d: rule '%s' references unknown decoy group '%s'", src, line,
           r->name, gname);
    return -1;
}

static int parse_rule_obj(const ff_jval_t *obj, size_t ridx, ff_config_t *cfg,
                          const decoy_group_t *groups, size_t group_cnt,
                          const char *src)
{
    size_t i, j;
    if (obj->type != FF_J_OBJ) {
        FF_ERR("%s:%d: rule must be an object", src, obj->line);
        return -1;
    }
    if (cfg->rule_cnt >= FF_MAX_RULES) {
        FF_ERR("%s:%d: too many rules (max %d)", src, obj->line, FF_MAX_RULES);
        return -1;
    }

    ff_rule_t *r = &cfg->rules[cfg->rule_cnt++];
    memset(r, 0, sizeof(*r));
    snprintf(r->name, sizeof(r->name), "rule_%zu", ridx);
    r->l4 = FF_L4_ANY;
    r->direction = FF_DIR_BOTH;
    r->trigger = FF_TRIGGER_AUTO;

    for (i = 0; i < obj->len; i++) {
        const char *k = obj->pairs[i].key;
        const ff_jval_t *v = obj->pairs[i].val;

        if (strcmp(k, "name") == 0 && v->type == FF_J_STR) {
            snprintf(r->name, sizeof(r->name), "%s", v->sval);
        } else if (strcmp(k, "trigger") == 0 && v->type == FF_J_STR) {
            if (strcasecmp(v->sval, "auto") == 0)
                r->trigger = FF_TRIGGER_AUTO;
            else if (strcasecmp(v->sval, "handshake") == 0)
                r->trigger = FF_TRIGGER_HANDSHAKE;
            else if (strcasecmp(v->sval, "payload") == 0)
                r->trigger = FF_TRIGGER_PAYLOAD;
            else {
                FF_ERR("%s:%d: invalid trigger '%s'", src, v->line, v->sval);
                return -1;
            }
        } else if (strcmp(k, "match") == 0) {
            if (parse_match_obj(v, r, src) < 0) {
                return -1;
            }
        } else if (strcmp(k, "decoy") == 0) {
            if (v->type == FF_J_STR) {
                if (append_decoy_group(r, v->sval, groups, group_cnt, src,
                                       v->line) < 0)
                    return -1;
            } else if (v->type == FF_J_OBJ) {
                int idx = parse_decoy_obj(v, r->name, cfg, src);
                if (idx < 0 || r->decoy_cnt >= FF_MAX_RULE_DECOYS)
                    return -1;
                r->decoy_indices[r->decoy_cnt++] = idx;
            } else if (v->type == FF_J_ARR) {
                for (j = 0; j < v->len; j++) {
                    if (v->items[j]->type == FF_J_STR) {
                        if (append_decoy_group(r, v->items[j]->sval, groups,
                                               group_cnt, src,
                                               v->items[j]->line) < 0)
                            return -1;
                    } else if (v->items[j]->type == FF_J_OBJ) {
                        char aname[FF_NAME_MAX];
                        snprintf(aname, sizeof(aname), "%.40s_d%zu", r->name,
                                 j);
                        int idx = parse_decoy_obj(v->items[j], aname, cfg,
                                                  src);
                        if (idx < 0 || r->decoy_cnt >= FF_MAX_RULE_DECOYS)
                            return -1;
                        r->decoy_indices[r->decoy_cnt++] = idx;
                    } else {
                        FF_ERR("%s:%d: invalid 'decoy' array item", src,
                               v->items[j]->line);
                        return -1;
                    }
                }
            } else {
                FF_ERR("%s:%d: 'decoy' must be name, object, or array", src,
                       v->line);
                return -1;
            }
        } else {
            FF_ERR("%s:%d: unknown/invalid rule key '%s'", src, v->line, k);
            return -1;
        }
    }

    if (r->decoy_cnt == 0) {
        FF_ERR("%s:%d: rule '%s' requires 'decoy'", src, obj->line, r->name);
        return -1;
    }
    if (r->trigger == FF_TRIGGER_HANDSHAKE) {
        if (r->l4 == FF_L4_UDP) {
            FF_ERR("%s:%d: UDP rule '%s' cannot use 'handshake' trigger", src,
                   obj->line, r->name);
            return -1;
        }
        if (ff_rule_needs_l7(r)) {
            FF_ERR("%s:%d: rule '%s' with 'handshake' trigger cannot match "
                   "L7 'proto' or 'domain'",
                   src, obj->line, r->name);
            return -1;
        }
        if (r->l4 == FF_L4_ANY) {
            r->l4 = FF_L4_TCP;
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
    size_t group_cnt = 0, i, j;
    const ff_jval_t *rules_val = NULL;

    ff_config_init_defaults(cfg);
    memset(groups, 0, sizeof(groups));

    root = ff_jsonc_parse(text, source_name, err, sizeof(err));
    if (!root) {
        FF_ERR("%s", err[0] ? err : "JSON parse error");
        return -1;
    }
    if (root->type != FF_J_OBJ) {
        FF_ERR("%s: root config must be a JSON object", source_name);
        ff_jsonc_free(root);
        return -1;
    }

    /* Pass 1: parse top-level settings and decoy groups first */
    for (i = 0; i < root->len; i++) {
        const char *k = root->pairs[i].key;
        const ff_jval_t *v = root->pairs[i].val;

        if (strcmp(k, "interfaces") == 0) {
            if (v->type == FF_J_STR) {
                if (strcasecmp(v->sval, "all") == 0 ||
                    strcmp(v->sval, "*") == 0) {
                    cfg->all_ifaces = 1;
                } else {
                    if (cfg->iface_cnt >= FF_MAX_IFACES ||
                        !ff_net_ifname_valid(v->sval)) {
                        FF_ERR("%s:%d: invalid or too many interfaces '%s'",
                               source_name, v->line, v->sval);
                        goto fail;
                    }
                    snprintf(cfg->ifaces[cfg->iface_cnt++], 32, "%s", v->sval);
                }
            } else if (v->type == FF_J_ARR) {
                for (j = 0; j < v->len; j++) {
                    if (v->items[j]->type != FF_J_STR ||
                        cfg->iface_cnt >= FF_MAX_IFACES) {
                        FF_ERR("%s:%d: invalid interface entry", source_name,
                               v->items[j]->line);
                        goto fail;
                    }
                    if (strcasecmp(v->items[j]->sval, "all") == 0 ||
                        strcmp(v->items[j]->sval, "*") == 0) {
                        cfg->all_ifaces = 1;
                    } else {
                        if (!ff_net_ifname_valid(v->items[j]->sval)) {
                            FF_ERR("%s:%d: invalid interface name '%s'",
                                   source_name, v->items[j]->line,
                                   v->items[j]->sval);
                            goto fail;
                        }
                        snprintf(cfg->ifaces[cfg->iface_cnt++], 32, "%s",
                                 v->items[j]->sval);
                    }
                }
            } else {
                FF_ERR("%s:%d: 'interfaces' must be string or array",
                       source_name, v->line);
                goto fail;
            }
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
            else {
                FF_ERR("%s:%d: invalid firewall '%s'", source_name, v->line,
                       v->sval);
                goto fail;
            }
        } else if (strcmp(k, "nfq_num") == 0 && v->type == FF_J_INT &&
                   v->ival >= 0 && v->ival <= 65535) {
            cfg->nfq_num = (uint32_t) v->ival;
        } else if (strcmp(k, "fwmark") == 0) {
            if (v->type == FF_J_INT && v->ival > 0 && v->ival <= UINT32_MAX) {
                cfg->fwmark = (uint32_t) v->ival;
                cfg->fwmask = cfg->fwmark;
            } else if (v->type == FF_J_STR) {
                const char *slash = strchr(v->sval, '/');
                if (slash) {
                    char m1[64];
                    size_t n1 = (size_t) (slash - v->sval);
                    if (n1 == 0 || n1 >= sizeof(m1))
                        goto bad_kv;
                    memcpy(m1, v->sval, n1);
                    m1[n1] = '\0';
                    if (parse_u32_str(m1, &cfg->fwmark) < 0 ||
                        parse_u32_str(slash + 1, &cfg->fwmask) < 0 ||
                        cfg->fwmark == 0)
                        goto bad_kv;
                } else {
                    if (parse_u32_str(v->sval, &cfg->fwmark) < 0 ||
                        cfg->fwmark == 0)
                        goto bad_kv;
                    cfg->fwmask = cfg->fwmark;
                }
            } else {
                goto bad_kv;
            }
        } else if (strcmp(k, "nf_ports") == 0) {
            if (parse_port_jval(v, cfg->nf_ports, &cfg->nf_port_cnt,
                                FF_MAX_NF_PORTS, source_name) < 0)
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
            for (j = 0; j < v->len; j++) {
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
                    size_t m;
                    for (m = 0; m < gval->len; m++) {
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
        } else if (strcmp(k, "rules") == 0 && v->type == FF_J_ARR) {
            rules_val = v;
        } else {
        bad_kv:
            FF_ERR("%s:%d: unknown or invalid top-level key '%s'", source_name,
                   v->line, k);
            goto fail;
        }
    }

    /* Pass 2: parse rules after all decoy groups are loaded */
    if (!rules_val || rules_val->len == 0) {
        FF_ERR("%s: non-empty 'rules' array is required", source_name);
        goto fail;
    }
    for (i = 0; i < rules_val->len; i++) {
        if (parse_rule_obj(rules_val->items[i], i, cfg, groups, group_cnt,
                           source_name) < 0) {
            goto fail;
        }
        if (cfg->rules[cfg->rule_cnt - 1].mac_cnt > 0) {
            cfg->has_mac_rule = 1;
        }
    }

    if (!cfg->use_ipv4 && !cfg->use_ipv6) {
        FF_ERR("%s: at least one of ipv4 or ipv6 must be true", source_name);
        goto fail;
    }
    if (!cfg->all_ifaces && cfg->iface_cnt == 0) {
        FF_ERR("%s: 'interfaces' is required", source_name);
        goto fail;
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
    FILE *fp;
    long sz;
    char *buf;
    size_t rd;
    int res;

    fp = fopen(path, "rb");
    if (!fp) {
        FF_ERR("Cannot open config file '%s': %s", path, strerror(errno));
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) < 0 || (sz = ftell(fp)) < 0 ||
        fseek(fp, 0, SEEK_SET) < 0 || sz > 1024 * 1024) {
        FF_ERR("Invalid config file size: '%s'", path);
        fclose(fp);
        return -1;
    }
    buf = malloc((size_t) sz + 1);
    if (!buf) {
        fclose(fp);
        return -1;
    }
    rd = fread(buf, 1, (size_t) sz, fp);
    buf[rd] = '\0';
    fclose(fp);

    res = ff_config_load_string(buf, path, cfg);
    free(buf);
    return res;
}

void ff_config_dump(const ff_config_t *cfg)
{
    size_t i;
    FF_INFO("Config: ipv4=%d ipv6=%d ttl=%u repeat=%d nfq=%" PRIu32
            " fwmark=0x%" PRIx32 "/0x%" PRIx32 " decoys=%zu rules=%zu",
            cfg->use_ipv4, cfg->use_ipv6, (unsigned) cfg->ttl, cfg->repeat,
            cfg->nfq_num, cfg->fwmark, cfg->fwmask, cfg->decoy_cnt,
            cfg->rule_cnt);
    for (i = 0; i < cfg->rule_cnt; i++) {
        const ff_rule_t *r = &cfg->rules[i];
        FF_INFO(
            "  Rule[%zu] '%s': dir=%s l4=%s trigger=%s proto_mask=0x%05x "
            "decoys=%zu",
            i, r->name,
            r->direction == FF_DIR_INBOUND
                ? "in"
                : (r->direction == FF_DIR_OUTBOUND ? "out" : "both"),
            r->l4 == FF_L4_TCP ? "tcp" : (r->l4 == FF_L4_UDP ? "udp" : "any"),
            r->trigger == FF_TRIGGER_HANDSHAKE
                ? "handshake"
                : (r->trigger == FF_TRIGGER_PAYLOAD ? "payload" : "auto"),
            r->proto_mask, r->decoy_cnt);
    }
}
