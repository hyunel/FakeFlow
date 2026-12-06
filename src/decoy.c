/*
 * decoy.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "decoy.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "logging.h"
#include "netutil.h"

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) (v & 0xFFU);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) ((v >> 16) & 0xFFU);
    p[2] = (uint8_t) ((v >> 8) & 0xFFU);
    p[3] = (uint8_t) (v & 0xFFU);
}

/* Expand wildcard "*.example.com" into "<random-hex>.example.com" */
static void resolve_host(const char *tmpl, char out[FF_HOST_MAX])
{
    if (tmpl[0] == '*' && tmpl[1] == '.') {
        uint32_t r = (uint32_t) (ff_net_rand_u64() & 0xFFFFFFU);
        snprintf(out, FF_HOST_MAX, "s%06x%.246s", r, tmpl + 1);
    } else {
        snprintf(out, FF_HOST_MAX, "%s", tmpl);
    }
}

static int build_http_req(const ff_decoy_t *d, uint8_t *buf, size_t buf_sz,
                          size_t *out_len)
{
    char host[FF_HOST_MAX];
    const char *path = d->path[0] ? d->path : "/download?size=100000000";
    const char *ua = d->user_agent[0] ? d->user_agent : "Speedtest/1.0";
    int n;

    resolve_host(d->host, host);
    n = snprintf((char *) buf, buf_sz,
                 "GET %s HTTP/1.1\r\n"
                 "Host: %s\r\n"
                 "User-Agent: %s\r\n"
                 "Accept: */*\r\n"
                 "Connection: keep-alive\r\n\r\n",
                 path, host, ua);
    if (n < 0 || (size_t) n >= buf_sz) {
        return -1;
    }
    *out_len = (size_t) n;
    return 0;
}

static int build_tls_client_hello(const char *sni_tmpl, uint8_t *buf,
                                  size_t buf_sz, size_t *out_len)
{
    static const uint8_t ciphers[] = {0x13, 0x01, 0x13, 0x02, 0x13,
                                      0x03, 0xc0, 0x2b, 0xc0, 0x2f,
                                      0xcc, 0xa9, 0xcc, 0xa8};
    static const uint8_t
        ext_tail[] =
            {
                0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04,
                0x03, 0x03, /* supported_versions */
                0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00,
                0x1d, 0x00, 0x17, /* supported_groups */
                0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04,
                0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, /* sig_algs */
                0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02,
                'h',  '2',  0x08, 'h',  't',  't',  'p',
                '/',  '1',  '.',  '1' /* ALPN */
            };

    char sni[FF_HOST_MAX];
    resolve_host(sni_tmpl, sni);
    size_t sni_len = strlen(sni);
    size_t ext_sni_len = 9 + sni_len;
    size_t ext_ks_len = 4 + 2 + 4 + 32; /* key_share x25519 */
    size_t exts_len = ext_sni_len + sizeof(ext_tail) + ext_ks_len;
    size_t body_len = 2 + 32 + 1 + 32 + 2 + sizeof(ciphers) + 2 + 2 + exts_len;
    size_t total_len = 5 + 4 + body_len;

    if (total_len > buf_sz || sni_len == 0 || sni_len > 250) {
        return -1;
    }

    size_t p = 0;
    buf[p++] = 0x16;
    buf[p++] = 0x03;
    buf[p++] = 0x01;
    put_be16(buf + p, (uint16_t) (4 + body_len));
    p += 2;

    buf[p++] = 0x01;
    buf[p++] = (uint8_t) ((body_len >> 16) & 0xFFU);
    put_be16(buf + p, (uint16_t) (body_len & 0xFFFFU));
    p += 2;

    buf[p++] = 0x03;
    buf[p++] = 0x03;
    ff_net_rand_bytes(buf + p, 32);
    p += 32;

    buf[p++] = 32;
    ff_net_rand_bytes(buf + p, 32);
    p += 32;

    put_be16(buf + p, (uint16_t) sizeof(ciphers));
    p += 2;
    memcpy(buf + p, ciphers, sizeof(ciphers));
    p += sizeof(ciphers);

    buf[p++] = 0x01;
    buf[p++] = 0x00;

    put_be16(buf + p, (uint16_t) exts_len);
    p += 2;

    /* SNI extension (0x0000) */
    put_be16(buf + p, 0x0000);
    put_be16(buf + p + 2, (uint16_t) (sni_len + 5));
    put_be16(buf + p + 4, (uint16_t) (sni_len + 3));
    buf[p + 6] = 0x00;
    put_be16(buf + p + 7, (uint16_t) sni_len);
    memcpy(buf + p + 9, sni, sni_len);
    p += ext_sni_len;

    memcpy(buf + p, ext_tail, sizeof(ext_tail));
    p += sizeof(ext_tail);

    /* key_share extension (0x0033) with random 32B x25519 key */
    put_be16(buf + p, 0x0033);
    put_be16(buf + p + 2, 38);
    put_be16(buf + p + 4, 36);
    put_be16(buf + p + 6, 0x001d);
    put_be16(buf + p + 8, 32);
    ff_net_rand_bytes(buf + p + 10, 32);
    p += ext_ks_len;

    *out_len = p;
    return 0;
}

static int build_ssh_banner(const ff_decoy_t *d, uint8_t *buf, size_t buf_sz,
                            size_t *out_len)
{
    const char *banner = d->banner[0]
                             ? d->banner
                             : "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13";
    int n = snprintf((char *) buf, buf_sz, "%s\r\n", banner);
    if (n < 0 || (size_t) n >= buf_sz) {
        return -1;
    }
    *out_len = (size_t) n;
    return 0;
}

static int build_sip_invite(const ff_decoy_t *d, uint8_t *buf, size_t buf_sz,
                            size_t *out_len)
{
    char uri_buf[FF_HOST_MAX + 8], local_ip[32], sdp_buf[256];
    const char *uri, *user;
    uint32_t r[5];
    size_t i;
    int sdp_len, total;

    for (i = 0; i < 5; i++) {
        r[i] = (uint32_t) ff_net_rand_u64();
    }

    if (d->host[0]) {
        if (strncmp(d->host, "sip:", 4) != 0) {
            snprintf(uri_buf, sizeof(uri_buf), "sip:%s", d->host);
            uri = uri_buf;
        } else {
            uri = d->host;
        }
    } else {
        snprintf(uri_buf, sizeof(uri_buf), "sip:user@203.0.113.%u",
                 (unsigned) (r[0] % 254 + 1));
        uri = uri_buf;
    }
    user = uri + 4;

    snprintf(local_ip, sizeof(local_ip), "198.51.100.%u",
             (unsigned) (r[1] % 254 + 1));
    sdp_len = snprintf(sdp_buf, sizeof(sdp_buf),
                       "v=0\r\n"
                       "o=Admin %u %u IN IP4 %s\r\n"
                       "s=-\r\n"
                       "c=IN IP4 %s\r\n"
                       "t=0 0\r\n"
                       "m=audio 6000 RTP/AVP 0\r\n"
                       "a=rtpmap:0 PCMU/8000\r\n",
                       r[0], r[1], local_ip, local_ip);
    if (sdp_len < 0 || (size_t) sdp_len >= sizeof(sdp_buf)) {
        return -1;
    }

    total = snprintf((char *) buf, buf_sz,
                     "INVITE %s SIP/2.0\r\n"
                     "Via: SIP/2.0/UDP %s;branch=z9hG4bK%08x\r\n"
                     "From: <sip:%s>;tag=%08x\r\n"
                     "To: \"%s\" <%s>\r\n"
                     "Call-ID: %08x@%s\r\n"
                     "CSeq: 1 INVITE\r\n"
                     "Contact: <sip:%s>\r\n"
                     "Content-Type: application/sdp\r\n"
                     "Content-Length: %d\r\n"
                     "\r\n"
                     "%s",
                     uri, local_ip, r[2], local_ip, r[3], user, uri, r[4],
                     local_ip, local_ip, sdp_len, sdp_buf);
    if (total < 0 || (size_t) total >= buf_sz) {
        return -1;
    }
    *out_len = (size_t) total;
    return 0;
}

static int build_rtp_pkt(const ff_decoy_t *d, uint8_t *buf, size_t buf_sz,
                         size_t *out_len)
{
    size_t sz = d->packet_size >= 16 ? d->packet_size : 172;
    if (sz > buf_sz) {
        return -1;
    }
    buf[0] = 0x80; /* V=2, P=0, X=0, CC=0 */
    buf[1] = (uint8_t) (d->rtp_pt & 0x7FU);
    put_be16(buf + 2, (uint16_t) (ff_net_rand_u64() & 0xFFFFU));
    put_be32(buf + 4, (uint32_t) ff_net_rand_u64());
    put_be32(buf + 8, (uint32_t) ff_net_rand_u64());
    ff_net_rand_bytes(buf + 12, sz - 12);
    *out_len = sz;
    return 0;
}

static int build_quic_initial(const ff_decoy_t *d, uint8_t *buf, size_t buf_sz,
                              size_t *out_len)
{
    size_t pkt_len = d->packet_size >= 600 ? d->packet_size : 1200;
    uint8_t tls_ch[600];
    size_t tls_len = 0;

    if (pkt_len > buf_sz ||
        build_tls_client_hello(d->host, tls_ch, sizeof(tls_ch), &tls_len) <
            0 ||
        tls_len <= 5) {
        return -1;
    }
    /* RFC 9001: QUIC CRYPTO frames carry raw TLS handshake messages without
     * the 5-byte TLS record header. */
    const uint8_t *hs = tls_ch + 5;
    size_t hs_len = tls_len - 5;

    size_t p = 0;
    buf[p++] = 0xC3; /* Long header, Initial, 4B packet number */
    put_be32(buf + p, 0x00000001U); /* QUIC v1 */
    p += 4;
    buf[p++] = 8;
    ff_net_rand_bytes(buf + p, 8); /* DCID */
    p += 8;
    buf[p++] = 8;
    ff_net_rand_bytes(buf + p, 8); /* SCID */
    p += 8;
    buf[p++] = 0x00; /* Token length = 0 */

    if (p + 2 + 8 + hs_len > pkt_len) {
        return -1;
    }
    size_t rem = pkt_len - p - 2;
    put_be16(buf + p, (uint16_t) (0x4000U | (rem & 0x3FFFU)));
    p += 2;

    put_be32(buf + p, 1); /* Packet number */
    p += 4;
    buf[p++] = 0x06; /* CRYPTO frame */
    buf[p++] = 0x00; /* Offset 0 */
    put_be16(buf + p, (uint16_t) (0x4000U | (hs_len & 0x3FFFU)));
    p += 2;
    memcpy(buf + p, hs, hs_len);
    p += hs_len;

    if (p < pkt_len) {
        memset(buf + p, 0, pkt_len - p);
    }
    *out_len = pkt_len;
    return 0;
}

static int load_custom_file(const char *path, uint8_t *buf, size_t buf_sz,
                            size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        FF_ERR("fopen(%s) failed: %s", path, strerror(errno));
        return -1;
    }
    size_t n = fread(buf, 1, buf_sz, fp);
    if (ferror(fp)) {
        fclose(fp);
        return -1;
    }
    if (!feof(fp)) {
        FF_ERR("Custom decoy file '%s' exceeds max length %zu", path, buf_sz);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    if (n == 0) {
        FF_ERR("Custom decoy file '%s' is empty", path);
        return -1;
    }
    *out_len = n;
    return 0;
}

int ff_decoy_setup_all(ff_config_t *cfg)
{
    size_t i;
    for (i = 0; i < cfg->decoy_cnt; i++) {
        ff_decoy_t *d = &cfg->decoys[i];
        int res = -1;
        d->dynamic = 0;

        switch (d->type) {
            case FF_DECOY_HTTP:
                d->dynamic = (d->host[0] == '*' && d->host[1] == '.') ? 1 : 0;
                res = build_http_req(d, d->data, sizeof(d->data),
                                     &d->data_len);
                break;
            case FF_DECOY_TLS:
                d->dynamic = 1;
                res = build_tls_client_hello(d->host, d->data, sizeof(d->data),
                                             &d->data_len);
                break;
            case FF_DECOY_SSH:
                res = build_ssh_banner(d, d->data, sizeof(d->data),
                                       &d->data_len);
                break;
            case FF_DECOY_SIP:
                d->dynamic = 1;
                res = build_sip_invite(d, d->data, sizeof(d->data),
                                       &d->data_len);
                break;
            case FF_DECOY_RTP:
                d->dynamic = 1;
                res = build_rtp_pkt(d, d->data, sizeof(d->data), &d->data_len);
                break;
            case FF_DECOY_QUIC:
                d->dynamic = 1;
                res = build_quic_initial(d, d->data, sizeof(d->data),
                                         &d->data_len);
                break;
            case FF_DECOY_CUSTOM:
                res = load_custom_file(d->file, d->data, sizeof(d->data),
                                       &d->data_len);
                break;
            default:
                break;
        }
        if (res < 0) {
            FF_ERR("Failed to initialize decoy '%s'", d->name);
            return -1;
        }
    }
    return 0;
}

int ff_decoy_render(const ff_decoy_t *d, uint8_t *out_buf, size_t buf_sz,
                    size_t *out_len)
{
    if (!d || !out_buf || !out_len) {
        return -1;
    }
    if (!d->dynamic) {
        if (d->data_len > buf_sz) {
            return -1;
        }
        memcpy(out_buf, d->data, d->data_len);
        *out_len = d->data_len;
        return 0;
    }

    switch (d->type) {
        case FF_DECOY_HTTP:
            return build_http_req(d, out_buf, buf_sz, out_len);
        case FF_DECOY_TLS:
            return build_tls_client_hello(d->host, out_buf, buf_sz, out_len);
        case FF_DECOY_SIP:
            return build_sip_invite(d, out_buf, buf_sz, out_len);
        case FF_DECOY_RTP:
            return build_rtp_pkt(d, out_buf, buf_sz, out_len);
        case FF_DECOY_QUIC:
            return build_quic_initial(d, out_buf, buf_sz, out_len);
        default:
            return -1;
    }
}
