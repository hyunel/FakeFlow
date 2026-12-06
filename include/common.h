/*
 * common.h - FakeFlow (Netfilter-native TCP/UDP DPI-aware Obfuscator)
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

#ifndef FF_COMMON_H
#define FF_COMMON_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define FF_NAME_MAX        64
#define FF_PATH_MAX        256
#define FF_HOST_MAX        256
#define FF_DECOY_MAX_LEN   1400
#define FF_MAX_IFACES      32
#define FF_MAX_EXCL_PORTS  64
#define FF_MAX_DECOYS      32
#define FF_MAX_RULES       64
#define FF_MAX_CIDRS       32
#define FF_MAX_MACS        16
#define FF_MAX_PORTS       32
#define FF_MAX_DOMAINS     32
#define FF_MAX_RULE_DECOYS 16

#define FF_TLS_REASM_MAX 4096

typedef enum {
    FF_LOG_ERROR = 0,
    FF_LOG_WARN = 1,
    FF_LOG_INFO = 2,
    FF_LOG_DEBUG = 3
} ff_log_level_t;

typedef enum {
    FF_MODE_ROUTER = 0,
    FF_MODE_HOST = 1
} ff_net_mode_t;

typedef enum {
    FF_FW_AUTO = 0,
    FF_FW_NFT = 1,
    FF_FW_IPTABLES = 2,
    FF_FW_NONE = 3
} ff_fw_mode_t;

typedef enum {
    FF_DIR_NONE = 0,
    FF_DIR_INBOUND = 1,
    FF_DIR_OUTBOUND = 2,
    FF_DIR_BOTH = 3
} ff_dir_t;

typedef enum {
    FF_L4_ANY = 0,
    FF_L4_TCP = 1,
    FF_L4_UDP = 2
} ff_l4_t;

typedef enum {
    FF_DECOY_NONE = 0,
    FF_DECOY_HTTP = 1,
    FF_DECOY_TLS = 2,
    FF_DECOY_SSH = 3,
    FF_DECOY_SIP = 4,
    FF_DECOY_RTP = 5,
    FF_DECOY_QUIC = 6,
    FF_DECOY_CUSTOM = 7
} ff_decoy_type_t;

enum {
    FF_PROTO_NONE = 0U,
    FF_PROTO_RAW = (1U << 0),
    FF_PROTO_HTTP = (1U << 1),
    FF_PROTO_TLS = (1U << 2),
    FF_PROTO_BT = (1U << 3),
    FF_PROTO_SSH = (1U << 4),
    FF_PROTO_SIP = (1U << 5),
    FF_PROTO_RTMP = (1U << 6),
    FF_PROTO_RTSP = (1U << 7),
    FF_PROTO_IPERF3 = (1U << 8),
    FF_PROTO_UDP_RAW = (1U << 9),
    FF_PROTO_BT_UTP = (1U << 10),
    FF_PROTO_BT_DHT = (1U << 11),
    FF_PROTO_WIREGUARD = (1U << 12),
    FF_PROTO_RTP = (1U << 13),
    FF_PROTO_STUN = (1U << 14),
    FF_PROTO_QUIC = (1U << 15),
    FF_PROTO_DNS = (1U << 16)
};

#define FF_PROTO_ANY         0xFFFFFFFFU
#define FF_PROTO_DOMAIN_MASK (FF_PROTO_HTTP | FF_PROTO_TLS)

typedef struct {
    int family;
    union {
        struct in_addr v4;
        struct in6_addr v6;
    } u;
} ff_ip_t;

typedef struct {
    ff_ip_t addr;
    uint8_t prefix_len;
    int negate;
} ff_cidr_t;

typedef struct {
    uint8_t addr[6];
    int negate;
} ff_mac_t;

typedef struct {
    uint16_t min;
    uint16_t max;
    int negate;
} ff_port_range_t;

typedef struct {
    char name[FF_NAME_MAX];
    ff_l4_t l4;
    ff_decoy_type_t type;
    char host[FF_HOST_MAX];
    char path[FF_HOST_MAX];
    char user_agent[FF_HOST_MAX];
    char banner[FF_HOST_MAX];
    char file[FF_PATH_MAX];
    uint8_t rtp_pt;
    uint16_t packet_size;
    uint8_t data[FF_DECOY_MAX_LEN];
    size_t data_len;
    int dynamic;
} ff_decoy_t;

typedef struct {
    char name[FF_NAME_MAX];
    ff_l4_t l4;
    ff_dir_t direction;

    ff_cidr_t src_ips[FF_MAX_CIDRS];
    size_t src_ip_cnt;
    ff_cidr_t dst_ips[FF_MAX_CIDRS];
    size_t dst_ip_cnt;
    ff_cidr_t any_ips[FF_MAX_CIDRS];
    size_t any_ip_cnt;

    ff_port_range_t src_ports[FF_MAX_PORTS];
    size_t src_port_cnt;
    ff_port_range_t dst_ports[FF_MAX_PORTS];
    size_t dst_port_cnt;
    ff_port_range_t any_ports[FF_MAX_PORTS];
    size_t any_port_cnt;

    uint32_t proto_mask;
    char domains[FF_MAX_DOMAINS][FF_HOST_MAX];
    size_t domain_cnt;

    int decoy_indices[FF_MAX_RULE_DECOYS];
    size_t decoy_cnt;
} ff_rule_t;

typedef struct {
    /* network */
    ff_net_mode_t mode;
    int all_wan_ifaces;
    char wan_ifaces[FF_MAX_IFACES][32];
    size_t wan_iface_cnt;
    ff_mac_t lan_macs[FF_MAX_MACS]; /* optional router LAN MAC allowlist */
    size_t lan_mac_cnt;

    int use_ipv4;
    int use_ipv6;

    ff_fw_mode_t fw_mode;
    uint32_t nfq_num;
    uint32_t fwmark;
    uint32_t fwmask;
    uint32_t ctmark_done; /* single conntrack mark bit: flow finished */

    /* runtime defaults */
    uint8_t ttl;
    int repeat;
    int inspect_packets;

    ff_log_level_t log_level;
    char log_file[FF_PATH_MAX];

    /* exclude (kernel RETURN / DONE) */
    ff_port_range_t excl_ports[FF_MAX_EXCL_PORTS];
    size_t excl_port_cnt;
    ff_mac_t excl_macs[FF_MAX_MACS];
    size_t excl_mac_cnt;
    ff_cidr_t excl_cidrs[FF_MAX_CIDRS];
    size_t excl_cidr_cnt;

    /* decoys & layered policies */
    ff_decoy_t decoys[FF_MAX_DECOYS];
    size_t decoy_cnt;
    ff_rule_t early_rules[FF_MAX_RULES];
    size_t early_rule_cnt;
    ff_rule_t payload_rules[FF_MAX_RULES];
    size_t payload_rule_cnt;
} ff_config_t;

typedef struct {
    volatile int exit_flag;
    FILE *log_fp;
    ff_config_t cfg;
} ff_context_t;

extern ff_context_t g_ctx;

#endif /* FF_COMMON_H */
