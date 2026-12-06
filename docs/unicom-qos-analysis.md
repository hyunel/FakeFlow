# China Unicom Residential Broadband Upload QoS & DPI Analysis

> [!IMPORTANT]
> **Key Findings**: On the tested China Unicom residential broadband uplink (physical ceiling ~56–60 Mbps, with an initial ~10–15 MB token-bucket burst reaching 100–129 Mbps for 1–2 s), the ISP enforces a **persistent, bidirectional-initiation, five-tier DPI-based upload policing policy**:
> - **Speed-test & whitelisted protocols are explicitly exempted**: `iperf3`, major speed-test HTTP/TLS hosts, `SSH`, `RTP`, and whitelisted-SNI `QUIC` consistently reach **45–60 Mbps**, completely masking real-world throttling during standard speed tests.
> - **P2P/BitTorrent, unknown encrypted streams, generic HTTP, WireGuard, SIP, RTMP, and major video/cloud-storage CDNs are aggressively policed to 0.3–4 Mbps** (collapsing to **0.0–0.1 Mbps** on high-RTT international TCP paths).
> - The policing engine is deployed near the ISP access/metro edge (observed at hop 2) and applies identically across both domestic cross-ISP links and high-RTT overseas cloud links, regardless of connection direction or destination port.

---

## 1. Test Topology & Methodology

| Node | Network Class | Role & Baseline RTT |
|---|---|---|
| **Test Host (Sender)** | China Unicom Residential Broadband (Linux, TCP `cubic`) | Uplink under test (~60 Mbps physical ceiling) |
| **Target A (Domestic)** | Domestic Cross-ISP Peer | ~43–55 ms RTT (domestic cross-network control) |
| **Target B (Overseas)** | Overseas Cloud VM (Linux) | ~195–218 ms RTT (high-RTT & multi-port control) |

**Methodology**:
- Custom zero-dependency probe sending **authentic wire-format protocol payloads from byte 0** (no proprietary framing headers that could distort DPI classification).
- Simultaneous measurement of per-second receiver goodput, UDP packet loss, and sender-side Linux `TCP_INFO` (`rtt`, `total_retrans`, `snd_cwnd`) to isolate network policing from local CPU or buffer bottlenecks.

---

## 2. Five-Tier DPI QoS Architecture

```mermaid
flowchart LR
    U["Broadband Uplink (TCP/UDP)"] --> DPI["China Unicom Edge DPI Classifier"]
    DPI -->|"T1: Speedtest Whitelist / SSH / RTP / Whitelisted QUIC"| T1["Full Line: 45-60 Mbps\n(1-2s burst 100-129 Mbps)"]
    DPI -->|"T2A: STUN / WebRTC UDP"| T2A["Hard Cap: 29.3 Mbps"]
    DPI -->|"T2B: Generic TLS / Portal"| T2B["Aggregate Cap: ~10 Mbps"]
    DPI -->|"T3: Raw TCP & UDP / P2P (BT,uTP,DHT) / SIP / WG / Video CDN"| T3["Severe Policing: 1.2-4 Mbps\n(High-RTT TCP collapses to 0.0-0.8M)"]
    DPI -->|"T4: Generic HTTP / PCDN / Cloud Drive / RTMP"| T4["Extreme Policing: 0.3-1.1 Mbps"]
```

| Tier | Steady State (Domestic ~45 ms) | Steady State (Overseas ~200 ms) | Matched Protocols / Domains / Signatures | Enforcement Scope |
|---|---:|---:|---|---|
| **Tier 1 (Full-Speed Whitelist)** | **42–57 Mbps** (burst 100–129M) | **47–55 Mbps** (burst 75–107M) | `iperf3`, HTTP (`speedtest.net`, `speedtest.cn`, `speedtest.10010.com`, `*.cloudflare.com`, `test.ustc.edu.cn`, `www.baidu.com`), TLS (`*speedtest*`, `www.10010.com`, `www.baidu.com`), `SSH`, `RTP`, `QUIC` (whitelisted SNI), obfuscated BT | Physical line limit (~60M token bucket) |
| **Tier 2A (WebRTC)** | **29.3 Mbps** | **29.3 Mbps** | `STUN (0x2112A442)` + RTP/SRTP UDP | Exact hard cap (identical to 0.01 Mbps across targets) |
| **Tier 2B (Generic TLS)** | **~9.8 Mbps** (avg 11M) | **~10.2 Mbps** | Generic TLS (`example.com`, `github.com`, `www.qq.com`, `speed.cloudflare.com`), HTTP (`www.qq.com`) | **Per-class aggregate cap** (4 parallel flows remain ~9.3M) |
| **Tier 3 (P2P / Unknown / Video CDN)** | **1.2–4.1 Mbps** | **0.0–0.8 Mbps** (TCP) / **3–4M** (UDP) | Raw TCP (random/zero/ASCII), raw UDP, **BitTorrent (`plain`/PT/MSE/uTP/DHT)**, `SIP` (TCP/UDP), `WireGuard`, `RTSP`, `DNS UDP`, generic `QUIC`, `bilivideo.com` (HTTP/TLS) | **Per-class aggregate cap** (4 parallel flows remain ~1–1.8M) |
| **Tier 4 (Extreme / PCDN Blacklist)** | **0.3–1.1 Mbps** | **0.1 Mbps** | `douyinvod.com` (HTTP 0.3M / TLS 0.7M), `d.pcs.baidu.com` (1.1M), generic HTTP (`example.com`, raw-IP `Host`, malformed HTTP without `Content-Length`), `RTMP` (0.9M) | Extreme packet-drop policing |

---

## 3. Empirical Measurements

### 3.1 `iperf3` Baseline & Directionality

| Test Case | Direction | Avg Rate | Initial Burst | Steady Range | Retrans / Loss | Notes |
|---|---|---:|---:|---:|---|---|
| TCP 1 stream (20 s) | Upload → Target A | **42.5 Mbps** | **129 Mbps** (0–1 s) | 30–49 Mbps | 5,325 retr | Token-bucket hard policer + CUBIC sawtooth |
| TCP 4 streams (12 s) | Upload → Target A | **49.1 Mbps** | 74.9 Mbps | 41–47 Mbps | 6,397 retr | Shared ~60M physical ceiling |
| TCP 1 stream (10 s) | Download ← Target A | **41.9 Mbps** | 44.9 Mbps | 40–45 Mbps | — | Cross-ISP single-stream baseline |
| UDP 50M (8 s) | Upload → Target A | **49.3 Mbps** | 49.7 Mbps | 49.3 Mbps | 1.4% loss, 0.14 ms jitter | Minimal loss below 60M ceiling |
| UDP 150M (8 s) | Upload → Target A | **68.7 Mbps** | **95.5 Mbps** (0–2 s) | **58.1–60.8 Mbps** | 54% loss, 0.16 ms jitter | **Pinpoints physical ceiling = 60 Mbps** |
| TCP 1 stream (15 s) | Upload → Target B | **46.8 Mbps** | 88.0 Mbps | 38–51 Mbps | 3,426 retr | ~50M sustainable even at 205 ms RTT |
| TCP 4 streams (10 s) | Upload → Target B | **51.4 Mbps** | 69.4 Mbps | 41–53 Mbps | 21,614 retr | International transit is uncongested |
| Retest TCP 1 stream (8 s) | Upload → Target A | **55.1 Mbps** | 87.0 Mbps | 38–51 Mbps | 1,475 retr | **Run immediately after 1.5M raw-TCP throttle; confirms static whitelist rather than dynamic penalty** |

### 3.2 Domestic Cross-ISP TCP Matrix (Target A, ~45 ms RTT)

| Category | Protocol / Spoofed Target | Streams | Avg Mbps | Burst | Steady Mbps | Retrans | RTT (ms) | Tier |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **Baseline / Entropy** | `tcp_raw_random` (high entropy) | 1 | 2.1 | 6.2 | **1.5** | 843 | 43.7 | Tier 3 |
| | `tcp_raw_random` (high entropy) | **4** | 1.8 | 5.0 | **1.4** | 713 | 49.2 | Tier 3 (aggregate) |
| | `tcp_raw_zero` (all `0x00`, zero entropy) | 1 | 1.7 | 4.8 | **1.4** | 726 | 44.4 | Tier 3 (not entropy-based) |
| | `tcp_raw_ascii` (plain ASCII) | 1 | 1.3 | 6.0 | **0.8** | 420 | 43.7 | Tier 3 |
| **HTTP Whitelist** | `Host: speedtest.net` | 1 | **53.1** | **122.5** | **42.2** | 1,842 | 62.7 | **Tier 1** |
| | `Host: speedtest.10010.com` | 1 | **54.4** | **120.9** | **43.1** | 7,136 | 41.2 | **Tier 1** |
| | `Host: www.speedtest.cn` | 1 | **52.7** | **122.3** | **40.5** | 5,466 | 45.3 | **Tier 1** |
| | `Host: speed.cloudflare.com` | 1 | **56.5** | 99.8 | **46.2** | 2,581 | 45.6 | **Tier 1** |
| | `Host: www.cloudflare.com` | 1 | **48.5** | **115.0** | **37.2** | 4,907 | 43.6 | **Tier 1** |
| | `Host: test.ustc.edu.cn` | 1 | **54.4** | 102.2 | **55.5** | 1,226 | 46.5 | **Tier 1** |
| | `Host: www.baidu.com` (standard binary resp) | 1 | **48.6** | 79.5 | **47.2** | 1,074 | 54.1 | **Tier 1** |
| **HTTP Portal / CDN / Generic** | `Host: www.qq.com` | 1 | 11.4 | 22.8 | **9.7** | 5,809 | 46.0 | **Tier 2B** |
| | `Host: upos-sz-mirrorcos.bilivideo.com` | 1 | 2.2 | 3.5 | **1.9** | 500 | 48.3 | Tier 3 (~2M) |
| | `Host: d.pcs.baidu.com` | 1 | 1.1 | 4.0 | **0.7** | 505 | 46.3 | Tier 4 |
| | `Host: v3-web.douyinvod.com` | 1 | **0.3** | 0.4 | **0.3** | 107 | 56.8 | **Tier 4 (strictest)** |
| | `Host: example.com` (unknown domain) | 1 | 0.6 | 3.0 | **0.0–0.3** | 76 | 43.6 | Tier 4 |
| | `Host: <raw-ip>:<port>` | 1 | 0.6 | 1.1 | **0.5** | 105 | 57.4 | Tier 4 |
| **HTTP Substring & Obfuscation** | `Host: speedtest.example.com` (spoofed substring) | 1 | **0.6** | 0.5 | **0.6** | 72 | 44.9 | Tier 4 (no HTTP substring match) |
| | `Host: test.example.org` | 1 | 1.0 | 2.0 | **0.9** | 258 | 48.2 | Tier 4 |
| | Minimal `baidu.com` + `text/html` (no `Content-Length`) | 1 | 0.6 | 0.8 | **0.7** | 75 | 51.5 | Tier 4 |
| | Minimal `GET /` + `text/html` (`speedtest.net`) | 1 | 1.2 | 1.9 | **1.2** | 102 | 48.2 | Tier 3/4 |
| | **`GET /download` (`speedtest.net`) + real BitTorrent payload** | 1 | **51.9** (25 s: **42.2**) | **100.0** | **40.2** (25 s: **39.2**) | 1,312 | 43.3 | **Tier 1 (~40x speedup)** |
| **TLS SNI Variants** | `SNI: speedtest.net` | 1 | **55.0** | **102.8** | **45.0** | 1,760 | 45.4 | **Tier 1** |
| | **`SNI: speedtest.example.com` (spoofed substring)** | 1 | **51.2** | **126.5** | **38.5** | 4,294 | 44.3 | **Tier 1 (substring match!)** |
| | `SNI: www.10010.com` | 1 | **52.4** | **123.2** | **41.9** | 14,988 | 41.6 | **Tier 1** |
| | `SNI: www.baidu.com` | 1 | **52.0** | **125.7** | **41.5** | 9,464 | 49.9 | **Tier 1** |
| | `SNI: example.com` (generic TLS) | 1 / **4** | 11.6 / **11.7** | 25.1 / 26.2 | **9.8 / 9.3** | 1,989 / 2,611 | 47.2 | **Tier 2B (10M aggregate)** |
| | `SNI: speed.cloudflare.com` (TLS) | 1 | 11.6 | 24.4 | **9.8** | 4,898 | 51.1 | **Tier 2B** |
| | `SNI: www.qq.com` | 1 | 10.8 | 18.2 | **9.8** | 3,167 | 46.0 | **Tier 2B** |
| | `SNI: github.com` | 1 | 10.7 | 17.6 | **9.7** | 3,784 | 50.8 | **Tier 2B** |
| | `SNI: upos-sz-mirrorcos.bilivideo.com` | 1 | 2.2 | 3.8 | **1.9** | 208 | 50.0 | Tier 3 (~2M) |
| | `SNI: v3-web.douyinvod.com` | 1 | **0.7** | 0.9 | **0.7** | 97 | 57.7 | **Tier 4** |
| **BitTorrent / P2P** | `bt_plain` (standard handshake + Piece) | 1 / **4** | 1.2 / **1.0** | 1.0 / 1.6 | **1.1 / 1.0** | 163 / 324 | 45.0 | **Tier 3 (aggregate)** |
| | `bt_private` (private tracker flags) | 1 | 1.8 | 5.8 | **1.2** | 940 | 45.0 | Tier 3 |
| | `bt_mse` (MSE/PE encrypted handshake) | 1 | 1.7 | 5.0 | **1.3** | 547 | 44.5 | Tier 3 |
| **VoIP / Streaming / Tunnel** | **`ssh_tcp` (`SSH-2.0-OpenSSH`)** | 1 | **49.6** | **128.9** | **37.8** | 1,752 | 44.1 | **Tier 1 (exempt)** |
| | `sip_tcp` (`INVITE` / `MESSAGE SIP/2.0`) | 1 | 2.1 | 6.2 | **1.5** | 501 | 50.2 | Tier 3 |
| | `rtsp_tcp` (`RTSP/1.0` + interleaved RTP) | 1 | 2.1 | 3.7 | **1.9** | 746 | 48.3 | Tier 3 |
| | `rtmp_tcp` (RTMP publish handshake) | 1 | **0.9** | 1.2 | **0.8** | 180 | 54.7 | **Tier 4** |

### 3.3 Domestic Cross-ISP UDP Matrix (Target A, ~45 ms RTT)

| Protocol / Rate Sweep | Send Rate | Avg Recv | Steady Mbps (3–6 s) | Loss | Tier |
|---|---:|---:|---:|---:|---|
| **`rtp_udp`** (RTP v2 `0x80 0x60`) | 80.0 Mbps | **66.7 Mbps** | **55.9 Mbps** (0–3 s: 74–80M) | **16.6%** | **Tier 1 (exempt)** |
| **`quic_udp`** (QUIC v1 Initial, `SNI=www.baidu.com`) | 80.0 Mbps | **65.2 Mbps** | **56.8 Mbps** (0–3 s: 66–80M) | **18.5%** | **Tier 1 (whitelisted SNI)** |
| **`stun_webrtc_udp`** (`STUN 0x2112A442` → RTP) | 79.3 Mbps | **36.9 Mbps** | **29.32 Mbps** (0–1 s: 74M) | **53.5%** | **Tier 2A (exact ~30M cap)** |
| `quic_generic_udp` (QUIC v1, `SNI=example.com`) | 80.0 Mbps | 3.4 Mbps | **3.9 Mbps** | **95.8%** | Tier 3 (non-whitelisted QUIC) |
| `quic_short_only_udp` (QUIC 1-RTT short header) | 80.0 Mbps | 3.9 Mbps | **3.9 Mbps** | **95.2%** | Tier 3 |
| `bt_utp_udp` (BitTorrent uTP BEP-29) | 80.0 Mbps | 4.0 Mbps | **3.7 Mbps** | **95.0%** | Tier 3 |
| `bt_dht_udp` (BitTorrent DHT KRPC Bencode) | 78.6 Mbps | 4.1 Mbps | **3.8 Mbps** | **94.8%** | Tier 3 |
| `wireguard_udp` (WireGuard Type 1/4) | 80.0 Mbps | 3.1 Mbps | **3.8 Mbps** | **96.1%** | Tier 3 |
| `sip_udp` (`SIP/2.0 MESSAGE`) | 69.2 Mbps | 3.1 Mbps | **3.3 Mbps** | **95.5%** | Tier 3 |
| `dns_udp` (DNS payload) | 80.0 Mbps | 4.0 Mbps | **3.9 Mbps** | ~95.0% | Tier 3 |
| `udp_zero` (all-zero payload) | 80.0 Mbps | 3.3 Mbps | **3.3 Mbps** | **95.9%** | Tier 3 (not entropy-based) |
| `udp_raw` (random sweep: 20 / 50 / 80 / 120M) | 20 → 120M | 2.1 → 4.1M | **2.0 → 4.6 Mbps** | **89.6% → 96.6%** | Tier 3 (~2–4M hard cap) |

### 3.4 Overseas High-RTT Control & Connection Direction Verification (Target B, ~200 ms RTT)

#### A. Inbound Connection (`server_to_client` upload)

| Protocol | L4 | Avg Mbps | Steady Mbps | Retrans / Loss | Comparison vs Target A |
|---|---|---:|---:|---|---|
| `http_speedtest_net` / `http_10010` | TCP | **46.9 / 48.2** | **49.6 / 49.2** | 4,340 / 3,871 retr | **Identical (Tier 1)** |
| `tls_speedtest_net` / `tls_baidu` | TCP | **47.0 / 47.6** | **49.6 / 48.4** | 2,223 / 3,178 retr | **Identical (Tier 1)** |
| `ssh_tcp` | TCP | **48.0** | **51.1** | 3,962 retr | **Identical (Tier 1)** |
| `tls_generic` (`example.com`) | TCP | **10.3** | **10.2** | 4,386 retr | **Identical (Tier 2B = 10M)** |
| `http_bilibili` (`bilivideo.com`) | TCP | **2.1** | **2.0** | 855 retr | **Identical (Tier 3 = 2M)** |
| `tcp_raw_random` / `http_generic` / `bt_plain` / `sip_tcp` | TCP | **0.0–0.1** | **0.0–0.1** | 22–52 retr (RTO) | **200 ms RTT amplifies drop policing into complete TCP collapse** |
| `rtp_udp` / `quic_udp` (`SNI=baidu`) | UDP 80M | **64.8 / 64.2** | **54–56 Mbps** | 19.0% / 19.8% | **Identical (Tier 1)** |
| `stun_webrtc_udp` | UDP 80M | **35.7** | **29.31 Mbps** | 55.4% | **Identical to 0.01 Mbps (Tier 2A)** |
| `udp_raw` / `bt_utp_udp` / `wireguard_udp` / `sip_udp` | UDP 80M | **3.2–3.9** | **3.5–3.9 Mbps** | 95.1%–96.1% | **Identical (Tier 3)** |

#### B. Outbound Connection (`client_to_server` upload, multi-port)

| Dst Port | Protocol | Avg Mbps | Steady Mbps | RTT (ms) | Notes |
|---:|---|---:|---:|---:|---|
| `5201` | `http_post_speedtest` / `tls_speedtest_net` / `ssh_tcp` | **47.8 / 48.2 / 47.4** | **50–51** | 200–212 | Outbound `POST`/TLS/SSH also hits Tier 1 |
| `5201` | `tls_generic` | **12.9** | **9.3** | 210.0 | Outbound also hits Tier 2B (10M) |
| `5201` | `tcp_raw_random` / `http_post_generic` / `bt_plain` | **0.2 / 0.1 / 0.4** | **0.1–0.2** | 201–216 | **Outbound and inbound face identical DPI policing** |
| `6881` | `bt_plain` / `tcp_raw_random` | **0.4 / 0.4** | **0.3 / 0.2** | 219–232 | Standard BitTorrent port shows identical throttling |

---

## 4. Mechanism Analysis & Implications for Obfuscation

1. **Tail-Drop Policing (Not Buffered Shaping)**:
   - Across all throttled tiers (Tier 2B / 3 / 4), RTT stays flat near the physical baseline (~44–50 ms domestic, ~200 ms overseas) with no queue-delay inflation, accompanied by sharp TCP retransmission spikes and exact proportional UDP drop rates.
   - Because policing relies on packet drops, high-RTT links (~200 ms) suffer repeated TCP RTOs and collapse to **0.0–0.1 Mbps** under Tier 3/4.

2. **Asymmetric DPI Matching Rules**:
   - **TLS SNI substring whitelist**: `SNI: speedtest.example.com` reaches **51.2 Mbps** (burst 126.5 Mbps), proving substring matching on `*speedtest*`. Conversely, `speed.cloudflare.com` is Tier 1 over HTTP (56.5M) but Tier 2B over TLS (11.6M).
   - **HTTP structural validation**: `Host: speedtest.example.com` stays at 0.6 Mbps (exact/suffix match only), and stripped/minimal `text/html` headers without `Content-Length` also fall back to Tier 3/4 even for whitelisted hosts. Standard download headers (`GET /download`, `User-Agent: Speedtest/1.0`) reliably trigger Tier 1.
   - **QUIC Initial SNI inspection**: Only QUIC v1 Initial packets carrying a whitelisted SNI (e.g., `www.baidu.com`) reach 56–65 Mbps; generic SNIs and 1-RTT short headers fall back to Tier 3 (3–4 Mbps).
   - **First-packet flow-lifetime caching**: A stream starting with a whitelisted HTTP/TLS header followed immediately by real BitTorrent handshake and 16 KB Piece payloads sustained **42.2 Mbps over 25 s (>130 MB)** without mid-flow downgrade, confirming that classification locks onto initial flow packets.
   - **Inbound vs. Outbound TCP timing**:
     - For **outbound** connections, payload-phase injection (`trigger: "payload"`) intercepts packet #4 before it leaves the router, beating the hop-2 DPI.
     - For **inbound** connections where a remote peer sends a recognizable signature first (e.g., BitTorrent handshake), payload-phase injection arrives too late because the peer's packet has already crossed the ISP DPI. Releasing `SYN-ACK` (`NF_ACCEPT`) followed immediately (~60 µs later) by a `ttl=2` handshake-phase decoy (`trigger: "handshake"`) beats the peer's first L7 packet by a full RTT and restores inbound BitTorrent upload from **1.68 Mbps to 57.94 Mbps**.
   - **Not entropy- or connection-count-based**: Zero-entropy payloads (`0x00`) receive the same Tier 3 throttling as high-entropy random payloads, and opening 4 parallel connections does not bypass the per-class aggregate caps (~10M for Tier 2B, ~1–1.8M for Tier 3).
