# 🌐 Protocol Explorer

[![CI](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml/badge.svg)](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/demo-GitHub%20Pages-38bdf8)](https://bunkotut.github.io/protocol-explorer/)
![Vanilla JS](https://img.shields.io/badge/stack-Vanilla%20JS%20%2B%20SVG-818cf8)
![No dependencies](https://img.shields.io/badge/dependencies-0-34d399)

**An interactive, byte-accurate visualizer for computer-networking protocols.** Watch packets move through router hardware, TCP/UDP, DNS and web caches, step by step and down to individual bytes.

👉 **Live demo:** https://bunkotut.github.io/protocol-explorer/

---

## ✨ Features

- **17 animated scenarios** across 4 layers, grouped in a searchable sidebar
- **Real wire formats.** Every frame is built byte-by-byte (Ethernet → IPv4 → TCP/UDP → DNS/HTTP), with real IPv4/UDP/TCP **one's-complement checksums**, TTL decrements and NAT rewrites
- **4 synced views:** animated topology · sequence diagram · packet-capture table · bidirectional **field ↔ hex** inspector
- **Playback controls:** play/pause, step, scrubbable timeline, phase chapters, 0.5× / 1× / 2× speed
- **Deep links:** every scenario has its own URL (e.g. `#dns-iterated`), so you can share a specific animation
- **Keyboard-first:** `Space` play · `←/→` step · `[ / ]` switch scenario · `F` fullscreen · `/` search · `?` guide
- Responsive layout and `prefers-reduced-motion` support. **Zero dependencies, no build step**

## 📚 Scenarios

| Layer | Topic | Scenarios |
|---|---|---|
| **L3 Data Plane** | Router architecture | Input-port queuing (LPM, HOL blocking) · Switching fabrics (memory / bus / crossbar) · Output queuing (ECN, tail drop) · Scheduling: Priority, Round Robin, WFQ |
| **L4 Transport** | TCP & UDP | TCP 3-way handshake · TCP loss & retransmission · UDP exchange · UDP loss (no retransmit) · UDP checksum bit-flip |
| **L7 DNS** | Name resolution | Iterated query · Recursive query (root → TLD → authoritative) |
| **L7 Web Cache** | Proxies | Explicit proxy HIT / MISS · Transparent (intercepting) proxy HIT / MISS |

## 🚀 Run locally

```bash
git clone https://github.com/BunKoTuT/protocol-explorer.git
cd protocol-explorer
python3 -m http.server 8000
# open http://localhost:8000
```

## 🗂️ Project structure

```
index.html   # layout, topology SVGs, guide modal
styles.css   # design tokens, glassmorphic dark theme, responsive rules
app.js       # wire-format builders → scenario data → state store → renderers → UX layer
```

`app.js` is organised as a small pipeline:

1. **Wire builders:** `buildFrame`, `onesComplementChecksum`, `buildDnsPayload`, `buildHttpPayload`
2. **Scenario builders:** each returns `{ topology, phases, hops[] }`, where every hop carries its exact bytes and decoded fields
3. **Deterministic state store** (`hopIndex`, `progress`, `speed`) driven by a `requestAnimationFrame` loop
4. **Renderers** for the topology, sequence diagram, capture table and inspector
5. **UX layer:** sidebar navigator, search, deep links, tabs, guide, shortcuts

## 🧠 What I learned

- Encoding protocol headers by hand (big-endian fields, DNS label compression, checksum pseudo-headers)
- How HOL blocking, ECN marking and WFQ fairness actually play out slot-by-slot
- Building a fluid SVG animation engine with scrubbing and step-accurate state, without any framework
