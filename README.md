# 🌐 Protocol Explorer

[![CI](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml/badge.svg)](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/demo-GitHub%20Pages-38bdf8)](https://bunkotut.github.io/protocol-explorer/)
![Vanilla JS](https://img.shields.io/badge/stack-Vanilla%20JS%20%2B%20SVG-818cf8)
![No dependencies](https://img.shields.io/badge/dependencies-0-34d399)

**An interactive, byte-accurate visualizer & lab for computer-networking protocols.** Experiment with live TCP Congestion Control (Tahoe vs Reno), flip individual bits in a real hex dump to break RFC 1071 checksums, and trace TCP, UDP, DNS, and Web Caching step by step.

👉 **Live demo:** https://bunkotut.github.io/protocol-explorer/

---

## ✨ Features

- **12 interactive scenarios** across Transport (L4) & Application (L7) layers in a searchable sidebar
- **Interactive TCP Congestion Control Lab (Tahoe vs Reno):** tweak `ssthresh`, choose loss rounds for **3 Dup ACKs** or **RTO Timeout**, switch algorithms, and watch the live `cwnd` sawtooth chart and packet stream recalculate instantly
- **Live Hex Bit-Flip Checksum Lab:** enable **⚡ Bit-Flip Lab** in the Packet Inspector and click any hex byte to flip bits in transit — immediately recomputing IPv4 / TCP / UDP RFC 1071 checksums and flagging mismatches
- **One-Click Wireshark `.pcap` Export & Copy Hex:** press **⬇ `.pcap`** (or `E`) to download a real libpcap binary capture (`magic 0xa1b2c3d4`, `LINKTYPE_ETHERNET=1`) that opens directly in **Wireshark** — even preserving your live bit-flips so Wireshark flags `[BAD CHECKSUM]`!
- **Real wire formats:** every frame is assembled byte-by-byte (Ethernet II → IPv4 → TCP/UDP → DNS/HTTP) with authentic checksums, TTL decrements, and NAT rewrites
- **4 synced views:** animated SVG stage · sequence diagram · packet-capture table · bidirectional **field ↔ hex** inspector
- **Playback & deep links:** play/pause, step, scrubbable timeline, phase jump pills, 0.5× / 1× / 2× speed, URL hash links (e.g. `#tcp-congestion`, `#dns-iterated`), and keyboard shortcuts (`Space`, `←/→`, `[ / ]`, `F`, `/`, `?`)

## 📚 Scenarios

| Layer | Topic | Scenarios |
|---|---|---|
| **L4 Transport** | TCP & UDP | **TCP Congestion Control Lab (Tahoe vs Reno · Interactive)** · TCP 3-Way Handshake · TCP Loss & Retransmission · UDP Datagram Exchange · UDP Best-Effort Stream (Loss) · **UDP Checksum Bit-Flip Lab** |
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
index.html     # layout, interactive lab controls, topology & chart SVGs, guide modal
styles.css     # design tokens, glassmorphic dark theme, lab controls, responsive rules
pcap.js        # zero-dependency standard libpcap (.pcap) binary encoder (Wireshark-compatible)
app.js         # wire-format builders → interactive labs & scenarios → renderers → UX layer
test_pcap.js   # unit tests verifying PCAP global/packet headers & byte integrity (runs in CI)
```

## 🧠 What I learned

- Simulating TCP Slow Start, AIMD Congestion Avoidance, Fast Recovery (Reno), and Tahoe resets dynamically from user parameters
- Encoding protocol headers byte-by-byte (big-endian fields, DNS label compression, IPv4/TCP/UDP pseudo-header RFC 1071 checksums) and verifying live bit-flips
- Building a zero-dependency SVG animation & interactive charting engine with scrubbing and step-accurate state
