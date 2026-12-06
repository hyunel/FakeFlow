/*
 * netutil.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "netutil.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

static uint64_t g_rng_state = 0x9e3779b97f4a7c15ULL;

void ff_net_rand_seed(uint64_t seed)
{
    if (seed == 0) {
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd >= 0) {
            if (read(fd, &seed, sizeof(seed)) != (ssize_t) sizeof(seed)) {
                seed = 0;
            }
            close(fd);
        }
        if (seed == 0) {
            seed = ((uint64_t) time(NULL) << 32) ^ (uint64_t) getpid() ^
                   0x2545F4914F6CDD1DULL;
        }
    }
    g_rng_state = seed ? seed : 0x9e3779b97f4a7c15ULL;
}

uint64_t ff_net_rand_u64(void)
{
    uint64_t x = g_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

void ff_net_rand_bytes(uint8_t *buf, size_t len)
{
    size_t i = 0;
    while (i < len) {
        uint64_t r = ff_net_rand_u64();
        size_t chunk = (len - i < 8) ? (len - i) : 8;
        memcpy(buf + i, &r, chunk);
        i += chunk;
    }
}

int ff_net_ifname_valid(const char *name)
{
    size_t i, len;
    if (!name || !name[0] || name[0] == '-' || name[0] == '.') {
        return 0;
    }
    len = strlen(name);
    if (len >= 16) { /* IFNAMSIZ = 16 */
        return 0;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) name[i];
        if (isalnum(c) || c == '_' || c == '-' || c == '.' || c == ':' ||
            c == '@' || c == '+' || c == '*') {
            continue;
        }
        return 0;
    }
    return 1;
}

int ff_net_parse_cidr(const char *str, ff_cidr_t *out)
{
    char buf[128];
    char *slash;
    const char *p = str;

    if (!str || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    while (*p && isspace((unsigned char) *p)) {
        p++;
    }
    if (*p == '!') {
        out->negate = 1;
        p++;
    }
    if (!*p || strlen(p) >= sizeof(buf)) {
        return -1;
    }
    strcpy(buf, p);

    /* Strip trailing whitespace */
    size_t n = strlen(buf);
    while (n > 0 && isspace((unsigned char) buf[n - 1])) {
        buf[--n] = '\0';
    }

    slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        char *endp = NULL;
        unsigned long plen = strtoul(slash + 1, &endp, 10);
        if (!slash[1] || !endp || *endp != '\0' || plen > 128) {
            return -1;
        }
        out->prefix_len = (uint8_t) plen;
    }

    if (inet_pton(AF_INET, buf, &out->addr.u.v4) == 1) {
        out->addr.family = AF_INET;
        if (!slash) {
            out->prefix_len = 32;
        } else if (out->prefix_len > 32) {
            return -1;
        }
        return 0;
    }

    if (inet_pton(AF_INET6, buf, &out->addr.u.v6) == 1) {
        out->addr.family = AF_INET6;
        if (!slash) {
            out->prefix_len = 128;
        } else if (out->prefix_len > 128) {
            return -1;
        }
        return 0;
    }

    return -1;
}

int ff_net_parse_host(const char *str, ff_cidr_t *arr, size_t *cnt,
                      size_t max_cnt)
{
    ff_cidr_t single;
    if (ff_net_parse_cidr(str, &single) == 0) {
        if (*cnt >= max_cnt) {
            return -1;
        }
        arr[(*cnt)++] = single;
        return 0;
    }

    const char *p = str;
    int negate = 0;
    while (*p && isspace((unsigned char) *p)) {
        p++;
    }
    if (*p == '!') {
        negate = 1;
        p++;
    }
    if (!*p || strchr(p, '/')) {
        return -1;
    }

    struct addrinfo hints, *res = NULL, *it;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(p, NULL, &hints, &res) != 0 || !res) {
        return -1;
    }

    int added = 0;
    for (it = res; it && *cnt < max_cnt; it = it->ai_next) {
        ff_cidr_t c;
        memset(&c, 0, sizeof(c));
        c.negate = negate;
        if (it->ai_family == AF_INET) {
            c.addr.family = AF_INET;
            c.addr.u.v4 = ((struct sockaddr_in *) it->ai_addr)->sin_addr;
            c.prefix_len = 32;
        } else if (it->ai_family == AF_INET6) {
            c.addr.family = AF_INET6;
            c.addr.u.v6 = ((struct sockaddr_in6 *) it->ai_addr)->sin6_addr;
            c.prefix_len = 128;
        } else {
            continue;
        }
        arr[(*cnt)++] = c;
        added = 1;
    }
    freeaddrinfo(res);
    return added ? 0 : -1;
}

int ff_net_parse_mac(const char *str, ff_mac_t *out)
{
    const char *p = str;
    int i;

    if (!str || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    while (*p && isspace((unsigned char) *p)) {
        p++;
    }
    if (*p == '!') {
        out->negate = 1;
        p++;
    }
    for (i = 0; i < 6; i++) {
        unsigned int val = 0;
        int d;
        for (d = 0; d < 2; d++) {
            unsigned char c = (unsigned char) *p++;
            unsigned int nib;
            if (c >= '0' && c <= '9') {
                nib = (unsigned int) (c - '0');
            } else if (c >= 'a' && c <= 'f') {
                nib = (unsigned int) (c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                nib = (unsigned int) (c - 'A' + 10);
            } else {
                return -1;
            }
            val = (val << 4) | nib;
        }
        out->addr[i] = (uint8_t) val;
        if (i < 5) {
            if (*p != ':' && *p != '-') {
                return -1;
            }
            p++;
        }
    }
    while (*p && isspace((unsigned char) *p)) {
        p++;
    }
    return *p == '\0' ? 0 : -1;
}

int ff_net_ip_is_private(const ff_ip_t *ip)
{
    if (ip->family == AF_INET) {
        uint32_t a = ntohl(ip->u.v4.s_addr);
        return (a >> 24) == 10 || (a >> 24) == 127 ||
               (a >> 20) == (172U << 4 | 1U) ||
               (a >> 16) == ((192U << 8) | 168U) ||
               (a >> 22) == ((100U << 2) | 1U);
    }
    if (ip->family == AF_INET6) {
        uint8_t b0 = ip->u.v6.s6_addr[0];
        return (b0 & 0xFEU) == 0xFCU ||
               (b0 == 0xFEU && (ip->u.v6.s6_addr[1] & 0xC0U) == 0x80U);
    }
    return 0;
}

int ff_net_parse_port_range(const char *str, ff_port_range_t *out)
{
    const char *p = str;
    char *endp = NULL;
    unsigned long a, b;

    if (!str || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    while (*p && isspace((unsigned char) *p)) {
        p++;
    }
    if (*p == '!') {
        out->negate = 1;
        p++;
    }
    if (!isdigit((unsigned char) *p)) {
        return -1;
    }

    a = strtoul(p, &endp, 10);
    if (a > 65535) {
        return -1;
    }
    if (*endp == '-') {
        p = endp + 1;
        if (!isdigit((unsigned char) *p)) {
            return -1;
        }
        b = strtoul(p, &endp, 10);
        if (b > 65535 || b < a) {
            return -1;
        }
    } else {
        b = a;
    }

    while (*endp && isspace((unsigned char) *endp)) {
        endp++;
    }
    if (*endp != '\0') {
        return -1;
    }

    out->min = (uint16_t) a;
    out->max = (uint16_t) b;
    return 0;
}

void ff_net_ip_to_str(const ff_ip_t *ip, char buf[INET6_ADDRSTRLEN])
{
    if (ip->family == AF_INET) {
        if (inet_ntop(AF_INET, &ip->u.v4, buf, INET6_ADDRSTRLEN)) {
            return;
        }
    } else if (ip->family == AF_INET6) {
        if (inet_ntop(AF_INET6, &ip->u.v6, buf, INET6_ADDRSTRLEN)) {
            return;
        }
    }
    strcpy(buf, "INVALID");
}

int ff_net_ip_equal(const ff_ip_t *a, const ff_ip_t *b)
{
    if (a->family != b->family) {
        return 0;
    }
    if (a->family == AF_INET) {
        return a->u.v4.s_addr == b->u.v4.s_addr;
    }
    if (a->family == AF_INET6) {
        return memcmp(&a->u.v6, &b->u.v6, sizeof(a->u.v6)) == 0;
    }
    return 0;
}

int ff_net_cidr_match(const ff_ip_t *ip, const ff_cidr_t *cidr)
{
    if (ip->family != cidr->addr.family) {
        return 0;
    }
    if (ip->family == AF_INET) {
        if (cidr->prefix_len == 0) {
            return 1;
        }
        uint32_t mask = htonl(0xFFFFFFFFU << (32 - cidr->prefix_len));
        return (ip->u.v4.s_addr & mask) == (cidr->addr.u.v4.s_addr & mask);
    }
    if (ip->family == AF_INET6) {
        uint8_t full = cidr->prefix_len / 8;
        uint8_t rem = cidr->prefix_len % 8;
        if (full > 0 &&
            memcmp(ip->u.v6.s6_addr, cidr->addr.u.v6.s6_addr, full) != 0) {
            return 0;
        }
        if (rem > 0) {
            uint8_t mask = (uint8_t) (0xFFU << (8 - rem));
            if ((ip->u.v6.s6_addr[full] & mask) !=
                (cidr->addr.u.v6.s6_addr[full] & mask)) {
                return 0;
            }
        }
        return 1;
    }
    return 0;
}

int ff_net_cidr_list_match(const ff_ip_t *ip, const ff_cidr_t *list,
                           size_t cnt)
{
    int has_positive = 0;
    int matched_positive = 0;
    size_t i;

    if (cnt == 0) {
        return 1;
    }

    for (i = 0; i < cnt; i++) {
        int m = ff_net_cidr_match(ip, &list[i]);
        if (list[i].negate) {
            if (m) {
                return 0; /* Explicitly excluded */
            }
        } else {
            has_positive = 1;
            if (m) {
                matched_positive = 1;
            }
        }
    }

    return has_positive ? matched_positive : 1;
}

int ff_net_cidr_pair_match(const ff_ip_t *ip1, const ff_ip_t *ip2,
                           const ff_cidr_t *list, size_t cnt)
{
    int has_positive = 0;
    int matched_positive = 0;
    size_t i;

    if (cnt == 0) {
        return 1;
    }
    for (i = 0; i < cnt; i++) {
        int m = ff_net_cidr_match(ip1, &list[i]) ||
                ff_net_cidr_match(ip2, &list[i]);
        if (list[i].negate) {
            if (m) {
                return 0;
            }
        } else {
            has_positive = 1;
            if (m) {
                matched_positive = 1;
            }
        }
    }
    return has_positive ? matched_positive : 1;
}

int ff_net_mac_list_match(const uint8_t mac[6], int has_mac,
                          const ff_mac_t *list, size_t cnt)
{
    int has_positive = 0;
    int matched_positive = 0;
    size_t i;

    if (cnt == 0) {
        return 1;
    }
    if (!has_mac) {
        return 0;
    }
    for (i = 0; i < cnt; i++) {
        int m = memcmp(mac, list[i].addr, 6) == 0;
        if (list[i].negate) {
            if (m) {
                return 0;
            }
        } else {
            has_positive = 1;
            if (m) {
                matched_positive = 1;
            }
        }
    }
    return has_positive ? matched_positive : 1;
}

int ff_net_port_list_match(uint16_t port, const ff_port_range_t *list,
                           size_t cnt)
{
    int has_positive = 0;
    int matched_positive = 0;
    size_t i;

    if (cnt == 0) {
        return 1;
    }

    for (i = 0; i < cnt; i++) {
        int m = (port >= list[i].min && port <= list[i].max);
        if (list[i].negate) {
            if (m) {
                return 0;
            }
        } else {
            has_positive = 1;
            if (m) {
                matched_positive = 1;
            }
        }
    }

    return has_positive ? matched_positive : 1;
}

int ff_net_port_pair_match(uint16_t p1, uint16_t p2,
                           const ff_port_range_t *list, size_t cnt)
{
    int has_positive = 0;
    int matched_positive = 0;
    size_t i;

    if (cnt == 0) {
        return 1;
    }
    for (i = 0; i < cnt; i++) {
        int m = (p1 >= list[i].min && p1 <= list[i].max) ||
                (p2 >= list[i].min && p2 <= list[i].max);
        if (list[i].negate) {
            if (m) {
                return 0;
            }
        } else {
            has_positive = 1;
            if (m) {
                matched_positive = 1;
            }
        }
    }
    return has_positive ? matched_positive : 1;
}

static int ci_strstr(const char *hay, const char *needle)
{
    size_t nlen = strlen(needle);
    size_t hlen = strlen(hay);
    size_t i, j;

    if (nlen == 0) {
        return 1;
    }
    if (nlen > hlen) {
        return 0;
    }
    for (i = 0; i <= hlen - nlen; i++) {
        for (j = 0; j < nlen; j++) {
            if (tolower((unsigned char) hay[i + j]) !=
                tolower((unsigned char) needle[j])) {
                break;
            }
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

int ff_net_domain_match(const char *host, const char *pattern)
{
    size_t hlen, plen;

    if (!host || !host[0] || !pattern || !pattern[0]) {
        return 0;
    }

    hlen = strlen(host);
    plen = strlen(pattern);

    /* Substring wildcard: "*keyword*" */
    if (plen >= 2 && pattern[0] == '*' && pattern[plen - 1] == '*') {
        char sub[FF_HOST_MAX];
        if (plen - 2 >= sizeof(sub)) {
            return 0;
        }
        memcpy(sub, pattern + 1, plen - 2);
        sub[plen - 2] = '\0';
        return ci_strstr(host, sub);
    }

    /* Prefix wildcard: "*.example.com" or ".example.com" */
    if (pattern[0] == '*' && pattern[1] == '.') {
        pattern += 1;
        plen -= 1;
    }
    if (pattern[0] == '.') {
        const char *bare = pattern + 1;
        size_t blen = plen - 1;
        if (hlen == blen && strcasecmp(host, bare) == 0) {
            return 1;
        }
        if (hlen > plen && strcasecmp(host + hlen - plen, pattern) == 0) {
            return 1;
        }
        return 0;
    }

    /* Exact match (also match host:port by comparing up to ':') */
    const char *colon = strchr(host, ':');
    if (colon) {
        size_t no_port_len = (size_t) (colon - host);
        if (no_port_len == plen && strncasecmp(host, pattern, plen) == 0) {
            return 1;
        }
    }
    return strcasecmp(host, pattern) == 0;
}

int ff_net_domain_list_match(const char *host,
                             const char patterns[][FF_HOST_MAX], size_t cnt)
{
    int has_positive = 0;
    int matched_positive = 0;
    size_t i;

    if (cnt == 0) {
        return 1;
    }
    for (i = 0; i < cnt; i++) {
        const char *pat = patterns[i];
        if (pat[0] == '!') {
            if (host && host[0] && ff_net_domain_match(host, pat + 1)) {
                return 0;
            }
        } else {
            has_positive = 1;
            if (host && host[0] && ff_net_domain_match(host, pat)) {
                matched_positive = 1;
            }
        }
    }
    return has_positive ? matched_positive : 1;
}
