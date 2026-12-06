/*
 * proto.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "proto.h"

#include <ctype.h>
#include <string.h>
#include <strings.h>

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8) | p[3];
}

int ff_proto_extract_http_host(const uint8_t *data, size_t len, char *host_out,
                               size_t host_sz)
{
    size_t i = 0;
    if (!data || len < 12 || !host_out || host_sz < 2) {
        return 0;
    }
    host_out[0] = '\0';

    while (i + 6 < len) {
        if (data[i] == '\r' && i + 1 < len && data[i + 1] == '\n') {
            break;
        }
        if (strncasecmp((const char *) (data + i), "Host:", 5) == 0) {
            size_t j = i + 5;
            while (j < len && (data[j] == ' ' || data[j] == '\t')) {
                j++;
            }
            size_t k = 0;
            while (j < len && data[j] != '\r' && data[j] != '\n' &&
                   k + 1 < host_sz) {
                host_out[k++] = (char) data[j++];
            }
            while (k > 0 &&
                   (host_out[k - 1] == ' ' || host_out[k - 1] == '\t')) {
                k--;
            }
            host_out[k] = '\0';
            return k > 0 ? 1 : 0;
        }
        while (i < len && data[i] != '\n') {
            i++;
        }
        if (i < len) {
            i++;
        }
    }
    return 0;
}

static int extract_tls_hs_sni(const uint8_t *hs, size_t len, char *sni_out,
                              size_t sni_sz)
{
    size_t pos;

    if (!hs || len < 38 || !sni_out || sni_sz < 2) {
        return 0;
    }
    sni_out[0] = '\0';

    if (hs[0] != 0x01 || hs[4] != 0x03 || hs[5] > 0x04) {
        return 0;
    }

    pos = 4 + 2 + 32; /* hs_hdr(4) + legacy_ver(2) + random(32) */
    if (pos >= len) {
        return 0;
    }

    uint8_t sid_len = hs[pos++];
    pos += sid_len;
    if (pos + 2 > len) {
        return 0;
    }

    uint16_t cs_len = rd_be16(hs + pos);
    pos += 2 + cs_len;
    if (pos + 1 > len) {
        return 0;
    }

    uint8_t comp_len = hs[pos++];
    pos += comp_len;
    if (pos + 2 > len) {
        return 0;
    }

    uint16_t ext_total = rd_be16(hs + pos);
    pos += 2;
    size_t ext_end = pos + ext_total;
    if (ext_end > len) {
        ext_end = len;
    }

    while (pos + 4 <= ext_end) {
        uint16_t etype = rd_be16(hs + pos);
        uint16_t elen = rd_be16(hs + pos + 2);
        pos += 4;
        if (pos + elen > ext_end) {
            break;
        }
        if (etype == 0x0000 && elen >= 5) { /* SNI extension */
            uint16_t list_len = rd_be16(hs + pos);
            size_t sp = pos + 2;
            size_t send = sp + list_len;
            if (send > pos + elen) {
                send = pos + elen;
            }
            if (sp + 3 <= send && hs[sp] == 0x00) {
                uint16_t nlen = rd_be16(hs + sp + 1);
                sp += 3;
                if (sp + nlen <= send && nlen > 0 && nlen < sni_sz) {
                    memcpy(sni_out, hs + sp, nlen);
                    sni_out[nlen] = '\0';
                    return 1;
                }
            }
        }
        pos += elen;
    }
    return 0;
}

int ff_proto_extract_tls_sni(const uint8_t *data, size_t len, char *sni_out,
                             size_t sni_sz)
{
    if (!data || len < 43 || data[0] != 0x16 || data[1] != 0x03 ||
        data[2] > 0x04) {
        return 0;
    }
    return extract_tls_hs_sni(data + 5, len - 5, sni_out, sni_sz);
}

static int is_http_prefix(const uint8_t *p, size_t len)
{
    static const char *const meths[] = {"GET ",   "POST ",    "PUT ",
                                        "HEAD ",  "DELETE ",  "OPTIONS ",
                                        "PATCH ", "CONNECT ", "HTTP/1."};
    size_t i;
    if (p[0] < 'A' || p[0] > 'Z') {
        return 0;
    }
    for (i = 0; i < sizeof(meths) / sizeof(meths[0]); i++) {
        size_t mlen = strlen(meths[i]);
        if (len >= mlen && memcmp(p, meths[i], mlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_sip_prefix(const uint8_t *p, size_t len)
{
    static const char *const meths[] = {"INVITE ",  "REGISTER ", "OPTIONS ",
                                        "MESSAGE ", "ACK ",      "BYE ",
                                        "CANCEL ",  "SIP/2.0 "};
    size_t i;
    if (p[0] < 'A' || p[0] > 'Z') {
        return 0;
    }
    for (i = 0; i < sizeof(meths) / sizeof(meths[0]); i++) {
        size_t mlen = strlen(meths[i]);
        if (len >= mlen && memcmp(p, meths[i], mlen) == 0) {
            if (i == 2 && !memmem(p, len > 128 ? 128 : len, "SIP/2.0", 7)) {
                continue;
            }
            return 1;
        }
    }
    return 0;
}

static int is_rtsp_prefix(const uint8_t *p, size_t len)
{
    static const char *const meths[] = {"DESCRIBE ", "SETUP ", "PLAY ",
                                        "ANNOUNCE ", "RTSP/1.0 "};
    size_t i;
    if (p[0] < 'A' || p[0] > 'Z') {
        return 0;
    }
    for (i = 0; i < sizeof(meths) / sizeof(meths[0]); i++) {
        size_t mlen = strlen(meths[i]);
        if (len >= mlen && memcmp(p, meths[i], mlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_iperf3_cookie(const uint8_t *p, size_t len)
{
    size_t i;
    if (len != 37 || p[36] != '\0') {
        return 0;
    }
    for (i = 0; i < 36; i++) {
        if (!isalnum(p[i]) && p[i] != '.' && p[i] != '-') {
            return 0;
        }
    }
    return 1;
}

static int is_tls_record(const uint8_t *p, size_t len)
{
    if (len < 6 || p[1] != 0x03 || p[2] > 0x04) {
        return 0;
    }
    uint16_t rlen = rd_be16(p + 3);
    if (rlen == 0 || rlen > 16640) {
        return 0;
    }
    if (p[0] == 0x16) {
        /* Handshake: ClientHello(1), ServerHello(2), NewSessionTicket(4),
         * EncryptedExtensions(8), Certificate(11), ServerKeyExchange(12),
         * ServerHelloDone(14), CertificateVerify(15), ClientKeyExchange(16),
         * Finished(20) */
        uint8_t ht = p[5];
        return ht == 1 || ht == 2 || ht == 4 || ht == 8 || ht == 11 ||
               ht == 12 || ht == 14 || ht == 15 || ht == 16 || ht == 20;
    }
    /* ChangeCipherSpec(0x14) or ApplicationData(0x17) */
    if (p[0] == 0x14) {
        return rlen == 1 && p[5] == 0x01;
    }
    if (p[0] == 0x17 && p[2] >= 0x01) {
        return rlen >= 16;
    }
    return 0;
}

static void detect_tcp(const uint8_t *p, size_t len, ff_l7_info_t *out)
{
    if (is_tls_record(p, len)) {
        out->proto = FF_PROTO_TLS;
        if (p[0] == 0x16 && p[5] == 0x01) {
            (void) ff_proto_extract_tls_sni(p, len, out->domain,
                                            sizeof(out->domain));
        }
        return;
    }

    if (len >= 20 && p[0] == 0x13 &&
        memcmp(p + 1, "BitTorrent protocol", 19) == 0) {
        out->proto = FF_PROTO_BT;
        return;
    }

    if (len >= 8 && memcmp(p, "SSH-2.0-", 8) == 0) {
        out->proto = FF_PROTO_SSH;
        return;
    }

    if (is_iperf3_cookie(p, len)) {
        out->proto = FF_PROTO_IPERF3;
        return;
    }

    if (is_sip_prefix(p, len)) {
        out->proto = FF_PROTO_SIP;
        return;
    }

    if (is_rtsp_prefix(p, len)) {
        out->proto = FF_PROTO_RTSP;
        return;
    }

    if (is_http_prefix(p, len)) {
        out->proto = FF_PROTO_HTTP;
        (void) ff_proto_extract_http_host(p, len, out->domain,
                                          sizeof(out->domain));
        return;
    }

    /* RTMP C0+C1 handshake: version 0x03 + 4B timestamp + 4B zero */
    if (len >= 9 && p[0] == 0x03 &&
        (len == 1537 || (p[5] == 0 && p[6] == 0 && p[7] == 0 && p[8] == 0))) {
        out->proto = FF_PROTO_RTMP;
        return;
    }

    out->proto = FF_PROTO_RAW;
}

static void scan_embedded_tls_sni(const uint8_t *p, size_t len, char *sni_out,
                                  size_t sni_sz)
{
    size_t i, limit = len > 256 ? 256 : len;
    for (i = 0; i + 38 <= limit; i++) {
        if (p[i] == 0x01 && p[i + 1] == 0x00 && p[i + 4] == 0x03 &&
            p[i + 5] <= 0x04) {
            if (extract_tls_hs_sni(p + i, len - i, sni_out, sni_sz)) {
                return;
            }
        }
    }
}

static void detect_udp(const uint8_t *p, size_t len, ff_l7_info_t *out)
{
    if (len >= 20 && (p[0] & 0xC0) == 0x00 && rd_be32(p + 4) == 0x2112A442U) {
        out->proto = FF_PROTO_STUN;
        return;
    }

    if (len >= 32 && p[1] == 0x00 && p[2] == 0x00 && p[3] == 0x00) {
        if ((p[0] == 0x01 && len == 148) || (p[0] == 0x02 && len == 92) ||
            (p[0] == 0x03 && len == 64) || (p[0] == 0x04 && len >= 32)) {
            out->proto = FF_PROTO_WIREGUARD;
            return;
        }
    }

    if (is_sip_prefix(p, len)) {
        out->proto = FF_PROTO_SIP;
        return;
    }

    if (len >= 12 && p[0] == 'd' && p[1] == '1' && p[2] == ':') {
        out->proto = FF_PROTO_BT_DHT;
        return;
    }

    if (len >= 40 && (p[0] & 0xC0) == 0xC0) {
        uint32_t ver = rd_be32(p + 1);
        if (ver == 0x00000001U || ver == 0x6B3343CFU) {
            out->proto = FF_PROTO_QUIC;
            scan_embedded_tls_sni(p, len, out->domain, sizeof(out->domain));
            return;
        }
    }

    /* BitTorrent uTP (BEP-29): low nibble ver=1, high nibble type 0..4 */
    if (len >= 20 && (p[0] & 0x0F) == 0x01 && (p[0] >> 4) <= 4 && p[1] <= 2) {
        uint8_t utp_type = p[0] >> 4;
        if (utp_type == 4 || utp_type == 2 || utp_type == 0) {
            out->proto = FF_PROTO_BT_UTP;
            return;
        }
    }

    if (len >= 12 && (p[0] & 0xC0) == 0x80) {
        uint8_t pt = p[1] & 0x7F;
        if (pt <= 34 || pt >= 96) {
            out->proto = FF_PROTO_RTP;
            return;
        }
    }

    if (len >= 17) {
        uint16_t qd = rd_be16(p + 4);
        uint16_t an = rd_be16(p + 6);
        uint8_t lab = p[12];
        if (qd >= 1 && qd <= 4 && an <= 32 && lab >= 1 && lab <= 63 &&
            (size_t) (13 + lab) < len) {
            out->proto = FF_PROTO_DNS;
            return;
        }
    }

    out->proto = FF_PROTO_UDP_RAW;
}

uint32_t ff_proto_from_name(const char *name)
{
    if (strcasecmp(name, "any") == 0)
        return FF_PROTO_ANY;
    if (strcasecmp(name, "raw") == 0 || strcasecmp(name, "tcp_raw") == 0)
        return FF_PROTO_RAW;
    if (strcasecmp(name, "http") == 0)
        return FF_PROTO_HTTP;
    if (strcasecmp(name, "tls") == 0 || strcasecmp(name, "https") == 0)
        return FF_PROTO_TLS;
    if (strcasecmp(name, "bt") == 0 || strcasecmp(name, "pt") == 0 ||
        strcasecmp(name, "bittorrent") == 0)
        return FF_PROTO_BT;
    if (strcasecmp(name, "ssh") == 0)
        return FF_PROTO_SSH;
    if (strcasecmp(name, "sip") == 0)
        return FF_PROTO_SIP;
    if (strcasecmp(name, "rtmp") == 0)
        return FF_PROTO_RTMP;
    if (strcasecmp(name, "rtsp") == 0)
        return FF_PROTO_RTSP;
    if (strcasecmp(name, "iperf3") == 0)
        return FF_PROTO_IPERF3;
    if (strcasecmp(name, "udp_raw") == 0)
        return FF_PROTO_UDP_RAW;
    if (strcasecmp(name, "bt_utp") == 0 || strcasecmp(name, "utp") == 0)
        return FF_PROTO_BT_UTP;
    if (strcasecmp(name, "bt_dht") == 0 || strcasecmp(name, "dht") == 0)
        return FF_PROTO_BT_DHT;
    if (strcasecmp(name, "wireguard") == 0 || strcasecmp(name, "wg") == 0)
        return FF_PROTO_WIREGUARD;
    if (strcasecmp(name, "rtp") == 0)
        return FF_PROTO_RTP;
    if (strcasecmp(name, "stun") == 0 || strcasecmp(name, "webrtc") == 0)
        return FF_PROTO_STUN;
    if (strcasecmp(name, "quic") == 0)
        return FF_PROTO_QUIC;
    if (strcasecmp(name, "dns") == 0)
        return FF_PROTO_DNS;
    return 0;
}

const char *ff_proto_to_name(uint32_t proto_bit)
{
    switch (proto_bit) {
        case FF_PROTO_RAW:
            return "raw";
        case FF_PROTO_HTTP:
            return "http";
        case FF_PROTO_TLS:
            return "tls";
        case FF_PROTO_BT:
            return "bt";
        case FF_PROTO_SSH:
            return "ssh";
        case FF_PROTO_SIP:
            return "sip";
        case FF_PROTO_RTMP:
            return "rtmp";
        case FF_PROTO_RTSP:
            return "rtsp";
        case FF_PROTO_IPERF3:
            return "iperf3";
        case FF_PROTO_UDP_RAW:
            return "udp_raw";
        case FF_PROTO_BT_UTP:
            return "bt_utp";
        case FF_PROTO_BT_DHT:
            return "bt_dht";
        case FF_PROTO_WIREGUARD:
            return "wireguard";
        case FF_PROTO_RTP:
            return "rtp";
        case FF_PROTO_STUN:
            return "stun";
        case FF_PROTO_QUIC:
            return "quic";
        case FF_PROTO_DNS:
            return "dns";
        default:
            return "unknown";
    }
}

void ff_proto_detect(ff_l4_t l4, const uint8_t *payload, size_t len,
                     ff_l7_info_t *out)
{
    out->proto = FF_PROTO_NONE;
    out->domain[0] = '\0';
    if (!payload || len == 0) {
        out->proto = (l4 == FF_L4_UDP) ? FF_PROTO_UDP_RAW : FF_PROTO_RAW;
        return;
    }

    if (l4 == FF_L4_TCP) {
        detect_tcp(payload, len, out);
    } else if (l4 == FF_L4_UDP) {
        detect_udp(payload, len, out);
    } else {
        out->proto = FF_PROTO_RAW;
    }
}
