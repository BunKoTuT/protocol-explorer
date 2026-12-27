# 🌐 Protocol Explorer

[![CI](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml/badge.svg)](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/demo-GitHub%20Pages-38bdf8)](https://bunkotut.github.io/protocol-explorer/)
![Vanilla JS](https://img.shields.io/badge/stack-Vanilla%20JS%20%2B%20SVG-818cf8)
![No dependencies](https://img.shields.io/badge/dependencies-0-34d399)

**An interactive, byte-accurate visualizer & lab spanning the full OSI stack (L2 → L3 → L4/TLS 1.3 → L7).** Experiment with ARP/DHCP/Switch Learning, OSPF/RIP/BGP routing, IPv4 Fragmentation (MTU), ICMP Traceroute, live TCP Congestion Control (Tahoe vs Reno), real hex bit-flips, Wireshark `.pcap` export, DNS, and Web Caching.

👉 **Live demo:** https://bunkotut.github.io/protocol-explorer/

---

## ✨ Features

- **23 interactive scenarios** across the full stack — including **"What Happens When You Type a URL?"**, Link (L2), Network Routing & IPv4/ICMP Labs (L3), Transport & TLS 1.3 (L4), and Application (L7) — in a searchable sidebar
- **Full-Stack End-to-End Capstone (`#url-journey`):** traces `https://example.com/` across all 5 live stages: **L2 ARP (`0x0806`) → L7 DNS (`UDP/53`) → L3 Source NAT + L4 TCP 3-Way Handshake → TLS 1.3 (1-RTT X25519) → Encrypted HTTPS `200 OK`** with a live 5-stage progress checklist!
- **Layer 2 (Link) LAN & Bootstrapping:**
  - **ARP (RFC 826 · EtherType `0x0806`):** authentic 42-byte broadcast Request → unicast Reply → live ARP Cache Table
  - **DHCP DORA (UDP 68 ↔ 67):** Discover → Offer → Request → ACK with live client interface lease binding
  - **Switch Self-Learning (Interactive):** toggle **Cold Start (Empty Table → Learn & Flood)** vs **Warm Table (Direct Unicast · 0 Floods)** with a live Switch MAC Forwarding Table
- **Interactive L3 Network Layer Labs (Routing + IPv4/ICMP):**
  - **OSPF Link-State (Dijkstra SPF):** choose any source router (`u..z`) or simulate link congestion / link failure (`(x,y)=12`, `(u,x)` down) and watch the SPT & Forwarding Table recompute live
  - **RIP Distance-Vector (Bellman-Ford):** toggle **Standard RIP (Count-to-Infinity routing loop!)** vs **Poisoned Reverse (instant 3-step convergence)** over real UDP/520 updates
  - **BGP Path-Vector (eBGP over TCP/179):** toggle **Shortest AS-Path** vs **High LocalPref=200 Policy Override** and inspect live AS1 BGP RIB selection
  - **IPv4 Fragmentation & Reassembly Lab (RFC 791):** vary Original Datagram Size (`1500–4000 B`) and Bottleneck MTU (`1500 / 1000 / 576 B`) to inspect live 8-byte aligned Fragment Offsets, `MF` bits (`bytes 20–21`), and destination reassembly
  - **ICMP Traceroute Lab (RFC 792):** watch UDP probes (`TTL=1..4`) bounce back real **ICMP Type 11 Code 0 (Time Exceeded)** and **Type 3 Code 3 (Port Unreachable)** packets quoting the original 28-byte IPv4+UDP header — or toggle a **Silent Firewall at Hop 2 (`* * *`)**!
- **Interactive TCP Congestion Control Lab (Tahoe vs Reno):** tweak `ssthresh`, choose loss rounds for **3 Dup ACKs** or **RTO Timeout**, switch algorithms, and watch the live `cwnd` sawtooth chart and packet stream recalculate instantly
- **Live Hex Bit-Flip Checksum Lab:** enable **⚡ Bit-Flip Lab** in the Packet Inspector and click any hex byte to flip bits in transit — immediately recomputing IPv4 / TCP / UDP RFC 1071 checksums and flagging mismatches
- **One-Click Wireshark `.pcap` Export & Copy Hex:** press **⬇ `.pcap`** (or `E`) to download a real libpcap binary capture (`magic 0xa1b2c3d4`, `LINKTYPE_ETHERNET=1`) that opens directly in **Wireshark** — even preserving your live bit-flips so Wireshark flags `[BAD CHECKSUM]`!
- **Real wire formats:** every frame is assembled byte-by-byte (Ethernet II → IPv4 → TCP/UDP → DNS/HTTP) with authentic checksums, TTL decrements, and NAT rewrites
- **4 synced views:** animated SVG stage · sequence diagram · packet-capture table · bidirectional **field ↔ hex** inspector
- **Playback & deep links:** play/pause, step, scrubbable timeline, phase jump pills, 0.5× / 1× / 2× speed, URL hash links (e.g. `#tcp-congestion`, `#dns-iterated`), and keyboard shortcuts (`Space`, `←/→`, `[ / ]`, `F`, `/`, `?`)

## 📚 Scenarios

| Layer | Topic | Scenarios |
|---|---|---|
| **ALL · Full Stack** | End-to-End Journey | **What Happens When You Type a URL? (`ARP → DNS → NAT → TCP → TLS 1.3 → HTTPS`)** |
| **L2 Link Layer** | LAN & Bootstrapping | **ARP Resolution (RFC 826 · `0x0806`)** · **DHCP DORA Lease (`68↔67`)** · **Switch Self-Learning MAC Table (Interactive)** |
| **L3 Network Layer** | Routing & IPv4/ICMP | **OSPF Link-State & Dijkstra SPF (Interactive)** · **RIP Distance-Vector & Poisoned Reverse (Interactive)** · **BGP Path-Vector & Policy (Interactive)** · **IPv4 Fragmentation & Reassembly Lab (Interactive · MTU)** · **ICMP Traceroute: TTL Hop Discovery Lab (Interactive)** |
| **L4 Transport & TLS** | TCP, TLS 1.3 & UDP | **TCP Congestion Control Lab (Tahoe vs Reno · Interactive)** · TCP 3-Way Handshake · **TCP 4-Way Teardown (`FIN` / `TIME_WAIT`)** · TCP Loss & Retransmission · **TLS 1.3 Handshake (1-RTT · X25519)** · UDP Datagram Exchange · UDP Best-Effort Stream (Loss) · **UDP Checksum Bit-Flip Lab** |
| **L7 DNS** | Name Resolution | Iterated Query · Recursive Query (Host → Local → Root → TLD → Authoritative) |
| **L7 Web Cache** | Local Proxies | Explicit Proxy HIT / MISS · Transparent (Intercepting) Proxy HIT / MISS |

## 🚀 Run locally

```bash
git clone https://github.com/BunKoTuT/protocol-explorer.git
cd protocol-explorer
python3 -m http.server 8000
# open http://localhost:8000
```

## 🗂️ Project structure

```
protocol-explorer/
├── index.html             # layout, lab controls, topology & chart SVGs, guide modal
├── styles.css             # design tokens, glassmorphic dark theme, lab controls, responsive rules
├── app.js                 # state store, SVG renderers, Bit-Flip Inspector & UX controller
├── js/
│   ├── wire.js            # Ethernet/IPv4/ICMP/TCP/UDP/DNS/HTTP binary encoders & RFC 1071 checksums
│   ├── pcap.js            # zero-dependency standard libpcap (.pcap) binary encoder (Wireshark)
│   ├── routing.js         # L3 Control Plane algorithms: OSPF Dijkstra, RIP Poisoned Reverse, BGP
│   └── scenarios.js       # all 23 protocol scenarios & interactive lab builders (Full Stack + L2 → L7)
├── tests/
│   ├── test_wire.js       # RFC 826 ARP, RFC 791 Frag, RFC 792 ICMP, RFC 1071 checksum & all-23 sweep
│   ├── test_pcap.js       # PCAP global/packet header, microsecond rollover & end-to-end tests
│   └── test_routing.js    # OSPF SPF, RIP Count-to-Infinity vs Poisoned Reverse & BGP policy tests
└── .github/workflows/ci.yml
```

## 🧠 What I learned

- Simulating TCP Slow Start, AIMD Congestion Avoidance, Fast Recovery (Reno), and Tahoe resets dynamically from user parameters
- Encoding protocol headers byte-by-byte (big-endian fields, DNS label compression, IPv4/TCP/UDP pseudo-header RFC 1071 checksums) and verifying live bit-flips
- Building a zero-dependency SVG animation & interactive charting engine with scrubbing and step-accurate state
