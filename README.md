<div align="center">

<img src="docs/logo.svg" alt="Protocol Explorer Logo" width="68" height="68" />

# Protocol Explorer

**An interactive networking visualizer & laboratory spanning the OSI stack (L2 → L7), with byte-accurate Ethernet, ARP, IPv4, ICMP, TCP, UDP, DNS & HTTP frames.**

[![CI](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml/badge.svg)](https://github.com/BunKoTuT/protocol-explorer/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-38bdf8?style=flat&logo=githubpages)](https://bunkotut.github.io/protocol-explorer/)
![Scenarios](https://img.shields.io/badge/scenarios-23%20interactive%20labs-c084fc)
![Tests](https://img.shields.io/badge/assertions-1%2C500%2B%20passing-34d399)
![No Build Step](https://img.shields.io/badge/build-No%20Build%20Step%20·%203D%20via%20Three.js-fbbf24)

👉 **[Launch Interactive Demo](https://bunkotut.github.io/protocol-explorer/)** · [Full-Stack URL Journey](https://bunkotut.github.io/protocol-explorer/#url-journey) · [TCP Congestion Lab](https://bunkotut.github.io/protocol-explorer/#tcp-congestion) · [IPv4 Fragmentation Lab](https://bunkotut.github.io/protocol-explorer/#l3-ipv4-frag) · [ICMP Traceroute Lab](https://bunkotut.github.io/protocol-explorer/#l3-traceroute)

<br />

<a href="https://bunkotut.github.io/protocol-explorer/#url-journey">
  <img src="docs/hero-url-journey.png" alt="Protocol Explorer — What Happens When You Type a URL? Full-Stack Journey" width="100%" />
</a>

*Ethernet, ARP, IPv4, ICMP, TCP, UDP, DNS, and HTTP headers are assembled byte-by-byte with real RFC 1071 checksums, live hex bit-flips, and Wireshark `.pcap` export (TLS 1.3 carries clearly labeled simulated payloads inside real L2–L4 headers).*

</div>

---

## 🎯 Interactive Labs Showcase

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="https://bunkotut.github.io/protocol-explorer/#tcp-congestion">
        <img src="docs/lab-tcp-congestion.png" alt="TCP Congestion Control Lab — Tahoe vs Reno" width="100%" />
      </a>
      <br />
      <strong>📈 <a href="https://bunkotut.github.io/protocol-explorer/#tcp-congestion">TCP Congestion Control Lab (Tahoe vs Reno)</a></strong><br />
      <sub>Adjust <code>ssthresh</code>, trigger <strong>3 Dup ACKs</strong> or <strong>RTO Timeout</strong>, and click any round on the live <code>cwnd</code> sawtooth chart to inspect each RTT.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="https://bunkotut.github.io/protocol-explorer/#l3-ipv4-frag">
        <img src="docs/lab-ipv4-frag.png" alt="IPv4 Fragmentation & Reassembly Lab (RFC 791)" width="100%" />
      </a>
      <br />
      <strong>✂️ <a href="https://bunkotut.github.io/protocol-explorer/#l3-ipv4-frag">IPv4 Fragmentation &amp; Reassembly Lab (RFC 791)</a></strong><br />
      <sub>Vary Datagram Size (1500–4000 B) and Bottleneck MTU (1500 / 1000 / 576 B) to inspect real 8-byte aligned Fragment Offsets &amp; <code>MF</code> bits in bytes 20–21.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="https://bunkotut.github.io/protocol-explorer/#l3-traceroute">
        <img src="docs/lab-traceroute-bitflip.png" alt="ICMP Traceroute & Live Bit-Flip Checksum Lab" width="100%" />
      </a>
      <br />
      <strong>🛰️ <a href="https://bunkotut.github.io/protocol-explorer/#l3-traceroute">ICMP Traceroute + ⚡ Live Bit-Flip Checksum Lab</a></strong><br />
      <sub>Toggle a <strong>Silent Firewall at Hop 2 (<code>* * *</code>)</strong>, inspect real RFC 792 ICMP replies quoting the original 28B IPv4+UDP header, and flip any hex byte to break RFC 1071 checksums live!</sub>
    </td>
    <td width="50%" valign="top">
      <strong>🧭 More Interactive Labs Included:</strong>
      <ul>
        <li><a href="https://bunkotut.github.io/protocol-explorer/#l3-ospf-ls"><strong>OSPF Link-State (Dijkstra SPF)</strong></a> — pick any source router (<code>u..z</code>) or inject link congestion / failure.</li>
        <li><a href="https://bunkotut.github.io/protocol-explorer/#l3-rip-dv"><strong>RIP Distance-Vector</strong></a> — watch Count-to-Infinity routing loops vs. instant <strong>Poisoned Reverse</strong> convergence.</li>
        <li><a href="https://bunkotut.github.io/protocol-explorer/#l3-bgp-path"><strong>BGP-4 Path-Vector &amp; Policy</strong></a> — compare Shortest AS-Path vs. <code>LOCAL-PREF = 200</code> policy overrides.</li>
        <li><a href="https://bunkotut.github.io/protocol-explorer/#l2-switch-learning"><strong>L2 Switch Self-Learning</strong></a> — compare Cold Start (MAC learning &amp; flooding) vs. Warm MAC Table (0 floods).</li>
        <li><strong>Wireshark <code>.pcap</code> Export</strong> — press <kbd>E</kbd> on any scenario (even with live bit-flips!) and open directly in Wireshark.</li>
      </ul>
    </td>
  </tr>
</table>

---

## ✨ Key Engineering Highlights

- **Byte-Accurate Core Wire Encoders (Ethernet II, ARP, IPv4, ICMP, TCP, UDP, DNS, HTTP/1.1):** Real big-endian header fields, RFC 826 ARP, RFC 791 fragmentation, RFC 792 ICMP quoted headers, RFC 1035 DNS labels, TCP `Seq`/`Ack` arithmetic, Source/Reverse NAT rewrites, and RFC 1071 one's-complement checksums.
  - *Scope note on TLS 1.3 & control-plane payloads:* TLS 1.3 handshake/AEAD messages (and routing lab messages such as OSPF/RIP/BGP/DHCP) use readable **simulated payloads** inside byte-accurate Ethernet/IPv4/TCP/UDP headers and are explicitly labeled `Simulated Payload` in the Packet Inspector — so Wireshark decodes L2–L4 natively without pretending the placeholder text is binary RFC 8446 TLS records.
- **Live Hex ⚡ Bit-Flip Checksum Lab:** Arm Bit-Flip Lab and click any hex byte (Shift+Click for MSB) to flip bits in transit and watch IPv4, TCP, UDP (pseudo-header), and ICMP (header+data) checksum verification react live.
- **Zero-Dependency Wireshark `.pcap` Exporter (Single Capture Point):** Encodes standard libpcap binary files (`magic 0xa1b2c3d4`, v2.4, `LINKTYPE_ETHERNET = 1`) from a single vantage point (e.g., Client NIC, Server NIC for UDP bit-flip, or Receiver NIC for IPv4 fragment reassembly) so Wireshark never flags duplicate multi-hop frames — while preserving live bit-flips so Wireshark flags `[BAD CHECKSUM]`!
- **Built-in 💡 Lab Guide on All 23 Scenarios:** Every scenario ships with a toggleable (`G`) contextual guide with one-click jump pills (`↗ Step 6 (NAT + SYN)`), concrete experiments, and key takeaways.
- **4 Synchronized Views + Keyboard-First UX:** Animated SVG topology/chart · sequence diagram · Wireshark-style capture table · bidirectional **field ↔ hex** inspector · keyboard shortcuts (`Space`, `←/→`, `R`, `[ / ]`, `G`, `F`, `E`, `/`, `?`).

---

## 📚 Full 23-Scenario Curriculum

| Layer | Topic | Scenarios & Deep Links |
|---|---|---|
| **ALL · Full Stack** | End-to-End Capstone | [**What Happens When You Type a URL?**](https://bunkotut.github.io/protocol-explorer/#url-journey) (`ARP → DNS → NAT → TCP → TLS 1.3 → HTTPS 200 OK`) |
| **L2 · Link Layer** | LAN & Bootstrapping | [ARP Resolution (`0x0806`)](https://bunkotut.github.io/protocol-explorer/#l2-arp) · [DHCP DORA Lease (`68↔67`)](https://bunkotut.github.io/protocol-explorer/#l2-dhcp) · [**Switch Self-Learning Lab**](https://bunkotut.github.io/protocol-explorer/#l2-switch-learning) |
| **L3 · Network Layer** | Routing & IPv4 / ICMP | [**OSPF Dijkstra SPF Lab**](https://bunkotut.github.io/protocol-explorer/#l3-ospf-ls) · [**RIP Poisoned Reverse Lab**](https://bunkotut.github.io/protocol-explorer/#l3-rip-dv) · [**BGP Policy Lab**](https://bunkotut.github.io/protocol-explorer/#l3-bgp-path) · [**IPv4 Fragmentation Lab (MTU)**](https://bunkotut.github.io/protocol-explorer/#l3-ipv4-frag) · [**ICMP Traceroute Lab**](https://bunkotut.github.io/protocol-explorer/#l3-traceroute) |
| **L4 · Transport & TLS** | TCP, TLS 1.3 & UDP | [**TCP Congestion Control Lab**](https://bunkotut.github.io/protocol-explorer/#tcp-congestion) · [TCP 3-Way Handshake](https://bunkotut.github.io/protocol-explorer/#tcp-handshake) · [TCP 4-Way Teardown (`FIN`/`TIME_WAIT`)](https://bunkotut.github.io/protocol-explorer/#tcp-teardown) · [TCP Loss & Retransmit](https://bunkotut.github.io/protocol-explorer/#tcp-retransmit) · [TLS 1.3 Handshake (1-RTT)](https://bunkotut.github.io/protocol-explorer/#tls-handshake) · [UDP Exchange](https://bunkotut.github.io/protocol-explorer/#udp-exchange) · [UDP Packet Loss](https://bunkotut.github.io/protocol-explorer/#udp-loss) · [**UDP Bit-Flip Lab**](https://bunkotut.github.io/protocol-explorer/#udp-corrupt) |
| **L7 · DNS** | Name Resolution | [Iterated Query (Referrals)](https://bunkotut.github.io/protocol-explorer/#dns-iterated) · [Recursive Query (Heavy Load)](https://bunkotut.github.io/protocol-explorer/#dns-recursive) |
| **L7 · Web Cache** | Local Proxies | [Explicit Proxy HIT](https://bunkotut.github.io/protocol-explorer/#cache-explicit-hit) / [MISS](https://bunkotut.github.io/protocol-explorer/#cache-explicit-miss) · [Transparent Proxy HIT](https://bunkotut.github.io/protocol-explorer/#cache-transparent-hit) / [MISS](https://bunkotut.github.io/protocol-explorer/#cache-transparent-miss) |

---

## 🏗️ Modular No-Build Architecture

> **No build step:** The core 2D engine, wire encoders, `.pcap` exporter, and routing algorithms are 100% Vanilla JS + SVG. **Three.js** is loaded lazily from CDN **only** for the optional interactive 3D diorama view (with automatic graceful 2D fallback offline).

```mermaid
flowchart LR
    W["js/wire.js\nRFC Frame Builders & Checksums"] --> S["js/scenarios.js\n23 Scenarios & Interactive Labs"]
    R["js/routing.js\nOSPF Dijkstra · RIP · BGP"] --> S
    S --> A["app.js\nState Store · 2D SVG · Bit-Flip Inspector"]
    A <--> P["js/pcap.js\nLibpcap (.pcap) Binary Encoder"]
    A <--> T["js/stage3d.js\nOptional Three.js 3D Diorama"]
    A --> UI["index.html + styles.css\n4 Synced Views & Lab Guide"]
```

All `js/*.js` modules use UMD wrappers, so they load directly in the browser via GitHub Pages **and** execute natively in Node.js (GitHub Actions CI) and macOS JavaScriptCore for unit testing.

```
protocol-explorer/
├── index.html                  # Semantic layout, lab controls, SVG topologies, OpenGraph tags
├── styles.css                  # Glassmorphic dark theme, layer tokens, responsive grid
├── app.js                      # Deterministic animation loop, SVG renderers, Bit-Flip & Lab Guide
├── js/
│   ├── wire.js                 # Ethernet/ARP/IPv4/ICMP/TCP/UDP/DNS/HTTP encoders & RFC 1071
│   ├── pcap.js                 # Standard libpcap (.pcap) binary encoder for Wireshark
│   ├── routing.js              # L3 Control Plane algorithms (OSPF SPF, RIP, BGP)
│   └── scenarios.js            # All 23 protocol scenarios & interactive lab builders
├── tests/
│   ├── test_wire.js            # 1,534 assertions: RFC 791 reassembly, 792/826/1071, TCP Seq/Ack & full-23 sweep
│   ├── test_pcap.js            # 29 assertions: libpcap headers, single-capture-point export, E2E capture
│   └── test_routing.js         # 18 assertions: Dijkstra SPF, RIP loops vs Poisoned Reverse, BGP
├── docs/                       # High-res showcase screenshots
└── .github/workflows/ci.yml    # Automated syntax, 1,581-assertion test suite & DOM ID checks
```

---

## 🚀 Run Locally & Run Tests

```bash
git clone https://github.com/BunKoTuT/protocol-explorer.git
cd protocol-explorer

# Start local static server (zero build step)
python3 -m http.server 8000
# Open http://localhost:8000

# Run full 1,581-assertion test suite (Node.js)
node tests/test_wire.js && node tests/test_pcap.js && node tests/test_routing.js
```

## 🧠 What I Learned

- Implementing real wire-level protocol framing (Ethernet II, RFC 826 ARP, RFC 791 IPv4 fragmentation offsets, RFC 792 ICMP quoted headers, RFC 1035 DNS label encoding, and RFC 1071 checksums with/without IPv4 pseudo-headers).
- Simulating L3 control-plane algorithms (Dijkstra SPF, Bellman-Ford Count-to-Infinity vs. Poisoned Reverse, BGP LocalPref policy selection) and L4 congestion control (TCP Tahoe vs. Reno `cwnd` sawtooth) deterministically from live user inputs.
- Engineering a zero-dependency client-side `.pcap` binary encoder verified against Wireshark and backed by a 1,581-assertion GitHub Actions CI suite.
