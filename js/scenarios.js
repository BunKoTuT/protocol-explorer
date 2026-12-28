/* =============================================================================
   Protocol Explorer — Scenario Builders (L3 Routing, L4 TCP/UDP/TLS, L7 DNS/Cache)
   Depends on Wire (js/wire.js) and RoutingEngine (js/routing.js).
   ============================================================================= */
(function (root) {
  const Wire = root.Wire || (typeof require === "function" ? require("./wire.js") : null);
  const RoutingEngine = root.RoutingEngine || (typeof require === "function" ? require("./routing.js") : null);
  const {
    MACS, IPS, toHex, u16Bytes, asciiBytes, onesComplementChecksum,
    buildDnsPayload, buildHttpPayload, buildUdpAppPayload, buildBinaryPayload,
    buildFrame, buildArpFrame, buildThreeHopTrip
  } = Wire;

    /* =========================================================================
       2. BUILD ALL 23 PROTOCOLS (FULL STACK + L2 + L3 + L4/TLS + L7)
       ========================================================================= */
    function buildUrlJourneyProtocol() {
      const nodes = [
        { id: "Browser", role: "192.168.1.42", mac: "AA:BB:CC:11:22:33", x: 88,  y: 132, color: "#38bdf8" },
        { id: "Local DNS", role: "192.168.1.53", mac: "UDP/53 Cache",    x: 268, y: 72,  color: "#fb7185" },
        { id: "Gateway NAT", role: "192.168.1.1", mac: "WAN 203.0.113.5", x: 268, y: 192, color: "#fbbf24" },
        { id: "Internet", role: "ISP Backbone", mac: "Transit ASNs",      x: 462, y: 132, color: "#818cf8" },
        { id: "example.com", role: "93.184.216.34", mac: "HTTPS :443",    x: 642, y: 132, color: "#34d399" }
      ];
      const edges = [
        { u: "Browser", v: "Local DNS", port: "LAN" },
        { u: "Browser", v: "Gateway NAT", port: "LAN" },
        { u: "Gateway NAT", v: "Internet", port: "WAN" },
        { u: "Internet", v: "example.com", port: "TLS/443" }
      ];
      const byId = Object.fromEntries(nodes.map(n => [n.id, n]));

      const dnsQ = buildDnsPayload({ txId: 0xab12, isResponse: false, rd: true, domain: "example.com" });
      const dnsA = buildDnsPayload({ txId: 0xab12, isResponse: true, rd: true, ra: true, domain: "example.com", answerIp: IPS.SERVER, dnsTtl: 300 });
      const tlsSimOpts = {
        simulated: true,
        simulatedNote: "Simulated payload: readable placeholder text inside byte-accurate Ethernet/IPv4/TCP headers — Wireshark decodes L2–L4, not binary RFC 8446 TLS records."
      };
      const tlsCh = buildUdpAppPayload([
        { name: "TLS 1.3 Flight 1", value: "ClientHello + X25519 KeyShare", raw: "TLS1.3:ClientHello X25519 ", desc: "Proposes TLS 1.3 cipher suites and sends ephemeral X25519 public key share in flight 1 (simulated payload inside real L2–L4 headers)." }
      ], "TLS 1.3 — ClientHello (Simulated Payload)", tlsSimOpts);
      const tlsSh = buildUdpAppPayload([
        { name: "TLS 1.3 Flight 2", value: "ServerHello + Encrypted {Cert, Finished}", raw: "TLS1.3:ServerHello {Cert,Fin}", desc: "Derives ECDHE session keys immediately and encrypts the server certificate & Finished MAC (simulated payload inside real L2–L4 headers)." }
      ], "TLS 1.3 — ServerHello + {Cert} (Simulated Payload)", tlsSimOpts);
      const httpsGet = buildUdpAppPayload([
        { name: "TLS + HTTP/2", value: "{Client Finished} + AEAD(GET / HTTP/2)", raw: "TLS1.3:Fin AEAD[GET / HTTP/2]", desc: "Completes 1-RTT TLS 1.3 handshake and sends the encrypted HTTPS request in the same flight (simulated payload inside real L2–L4 headers)." }
      ], "HTTPS — Encrypted GET / (Simulated Payload)", tlsSimOpts);
      const https200 = buildUdpAppPayload([
        { name: "Encrypted Response", value: "AEAD(HTTP/2 200 OK · <html>...)", raw: "AEAD[200 OK <h1>Example</h1>]", desc: "Encrypted HTML document delivered over TLS 1.3; browser decrypts, parses DOM, and paints the page (simulated payload inside real L2–L4 headers)." }
      ], "HTTPS — Encrypted 200 OK (Simulated Payload)", tlsSimOpts);
      const ujCSeq1 = 1001;
      const ujCSeq2 = ujCSeq1 + tlsCh.bytes.length;
      const ujCSeq3 = ujCSeq2 + httpsGet.bytes.length;
      const ujSSeq1 = 5001;
      const ujSSeq2 = ujSSeq1 + tlsSh.bytes.length;

      const raw = [
        // Phase 0: L2 ARP (Steps 1-2)
        {
          from: "Browser", to: "Gateway NAT", stage: 0,
          summary: { arp: "Resolving 192.168.1.1...", dns: "Pending", tcp: "Pending", tls: "Pending", http: "Pending" },
          frame: buildArpFrame({
            id: 1, phase: 0, phaseColor: "#f472b6", markerId: "arr-rose", flagClass: "flag-dns",
            hopLabel: "Browser → Gateway (ARP)", fromCol: 0, toCol: 2,
            ethSrcMac: MACS.CLIENT, ethDstMac: MACS.BROADCAST, opcode: 1,
            senderMac: MACS.CLIENT, senderIp: IPS.CLIENT, targetMac: MACS.ZERO, targetIp: IPS.GATEWAY,
            badgeText: "L2 ARP REQ", pillText: "1. ARP Broadcast",
            info: "Who has 192.168.1.1? Tell 192.168.1.42 (EtherType 0x0806)",
            title: "Stage 1 (L2 ARP) · Step 1: Resolve Default Gateway MAC Address (Cold Cache)",
            desc: "Assuming a cold cache (HTTP/2 over TCP + TLS 1.3), your OS first checks its ARP table for Gateway 192.168.1.1 and broadcasts an RFC 826 ARP Request (FF:FF:FF:FF:FF:FF, EtherType 0x0806). Real page loads often skip ARP/DNS when cached, and HTTP/3 replaces TCP with QUIC."
          })
        },
        {
          from: "Gateway NAT", to: "Browser", stage: 0,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "Pending", tcp: "Pending", tls: "Pending", http: "Pending" },
          frame: buildArpFrame({
            id: 2, phase: 0, phaseColor: "#f472b6", markerId: "arr-rose", flagClass: "flag-dns",
            hopLabel: "Gateway → Browser (ARP)", fromCol: 2, toCol: 0,
            ethSrcMac: MACS.ROUTER_LAN, ethDstMac: MACS.CLIENT, opcode: 2,
            senderMac: MACS.ROUTER_LAN, senderIp: IPS.GATEWAY, targetMac: MACS.CLIENT, targetIp: IPS.CLIENT,
            badgeText: "L2 ARP REP", pillText: "2. GW MAC Learned ✓",
            info: "192.168.1.1 is at DE:AD:BE:EF:00:01 (Cached)",
            title: "Stage 1 (L2 ARP) · Step 2: Gateway Replies with Unicast MAC",
            desc: "Gateway replies with its hardware MAC (DE:AD:BE:EF:00:01). Your OS caches it — Layer 2 framing to the gateway is now ready!"
          })
        },
        // Phase 1: L7 DNS (Steps 3-4)
        {
          from: "Browser", to: "Local DNS", stage: 1,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "Querying example.com...", tcp: "Pending", tls: "Pending", http: "Pending" },
          frame: buildFrame({
            id: 3, phase: 1, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
            hopLabel: "Browser → Local DNS", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
            srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_DNS, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_DNS,
            l4: "udp", srcPort: 53410, dstPort: 53, ipId: 0xaa03, ttl: 64,
            badgeText: "L7 DNS Q", pillText: "3. DNS Query (UDP/53)",
            info: "Standard query A example.com (RD=1)", l7: dnsQ,
            title: "Stage 2 (L7 DNS) · Step 3: Browser Queries Local DNS for example.com",
            desc: "Browser misses its local DNS cache and sends a UDP/53 query to Local DNS (192.168.1.53) asking for the IPv4 A record of example.com."
          })
        },
        {
          from: "Local DNS", to: "Browser", stage: 1,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "Pending", tls: "Pending", http: "Pending" },
          frame: buildFrame({
            id: 4, phase: 1, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
            hopLabel: "Local DNS → Browser", linkIndex: 0, dir: "fwd", fromCol: 1, toCol: 0,
            srcMac: MACS.LOCAL_DNS, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_DNS, dstIp: IPS.CLIENT,
            l4: "udp", srcPort: 53, dstPort: 53410, ipId: 0xaa04, ttl: 64,
            badgeText: "L7 DNS A", pillText: "4. IP 93.184.216.34 ✓",
            info: "Answer A example.com → 93.184.216.34 (TTL 300s)", l7: dnsA,
            title: "Stage 2 (L7 DNS) · Step 4: DNS Resolves example.com → 93.184.216.34",
            desc: "Local DNS returns the IPv4 address 93.184.216.34 (TTL 300s). Now the browser knows the server IP and can open a TCP connection on port 443!"
          })
        },
        // Phase 2: L4 TCP 3-Way Handshake + L3 NAT (Steps 5-8)
        {
          from: "Browser", to: "Gateway NAT", stage: 2,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "SYN_SENT (LAN)", tls: "Pending", http: "Pending" },
          frame: buildFrame({
            id: 5, phase: 2, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "TCP",
            hopLabel: "Browser → Gateway (SYN)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 2,
            srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
            l4: "tcp", srcPort: 51234, dstPort: 443, ipId: 0xaa05, ttl: 64, seq: 1000, ack: 0, tcpFlags: 0x02,
            badgeText: "L4 SYN", pillText: "5. TCP SYN (LAN)",
            info: "192.168.1.42:51234 → 93.184.216.34:443 [SYN] Seq=1000",
            title: "Stage 3 (L4 TCP + L3 NAT) · Step 5: Browser Sends TCP SYN to Gateway",
            desc: "Browser enters SYN_SENT and transmits TCP SYN (Seq=1000) addressed to Dst IP 93.184.216.34:443 with Dst MAC = Gateway's MAC learned in Step 2!"
          })
        },
        {
          from: "Gateway NAT", to: "example.com", stage: 2,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "SYN (NAT → Origin)", tls: "Pending", http: "Pending" },
          frame: buildFrame({
            id: 6, phase: 2, phaseColor: "#fbbf24", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "TCP/NAT",
            hopLabel: "Gateway → example.com (NAT)", linkIndex: 0, dir: "fwd", fromCol: 2, toCol: 4,
            srcMac: MACS.EDGE, dstMac: MACS.SERVER, srcIp: IPS.ROUTER_WAN, dstIp: IPS.SERVER,
            l4: "tcp", srcPort: 51234, dstPort: 443, ipId: 0xaa06, ttl: 56, seq: 1000, ack: 0, tcpFlags: 0x02,
            badgeText: "NAT + SYN", pillText: "6. Source NAT → Origin",
            info: "203.0.113.5:51234 → 93.184.216.34:443 [SYN] (NAT · TTL 56)",
            changedFields: ["srcMac", "dstMac", "srcIp", "ttl", "ipChecksum", "tcpChecksum"],
            title: "Stage 3 (L3 NAT + Routing) · Step 6: Gateway Performs Source NAT & Routes Across Internet",
            desc: "Gateway translates private IP 192.168.1.42 → public WAN IP 203.0.113.5, recalculates IPv4 & TCP checksums, and BGP/OSPF routers forward the SYN across the Internet (TTL 64 → 56) to example.com!"
          })
        },
        {
          from: "example.com", to: "Browser", stage: 2,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "SYN-ACK Received", tls: "Pending", http: "Pending" },
          frame: buildFrame({
            id: 7, phase: 2, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-synack", protoLabel: "TCP",
            hopLabel: "example.com → Browser", linkIndex: 0, dir: "fwd", fromCol: 4, toCol: 0,
            srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
            l4: "tcp", srcPort: 443, dstPort: 51234, ipId: 0xaa07, ttl: 56, seq: 5000, ack: 1001, tcpFlags: 0x12,
            badgeText: "L4 SYN-ACK", pillText: "7. TCP SYN-ACK",
            info: "443 → 51234 [SYN, ACK] Seq=5000 Ack=1001 (Reverse NAT)",
            changedFields: ["srcMac", "dstMac", "dstIp", "ttl", "ipChecksum", "tcpChecksum"],
            title: "Stage 3 (L4 TCP) · Step 7: Server Replies with SYN-ACK (Reverse NAT)",
            desc: "example.com responds with [SYN, ACK] (Seq=5000, Ack=1001). Gateway performs Reverse NAT back to 192.168.1.42 and delivers it to your browser."
          })
        },
        {
          from: "Browser", to: "example.com", stage: 2,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "ESTABLISHED ✓", tls: "Pending", http: "Pending" },
          frame: buildFrame({
            id: 8, phase: 2, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-ack", protoLabel: "TCP",
            hopLabel: "Browser → example.com", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 4,
            srcMac: MACS.EDGE, dstMac: MACS.SERVER, srcIp: IPS.ROUTER_WAN, dstIp: IPS.SERVER,
            l4: "tcp", srcPort: 51234, dstPort: 443, ipId: 0xaa08, ttl: 56, seq: 1001, ack: 5001, tcpFlags: 0x10,
            badgeText: "L4 ACK ✓", pillText: "8. TCP ESTABLISHED ✓",
            info: "51234 → 443 [ACK] Seq=1001 Ack=5001 (3-Way Handshake Done)",
            title: "Stage 3 (L4 TCP) · Step 8: Final ACK — Reliable TCP Connection ESTABLISHED!",
            desc: "Browser sends the final ACK (Ack=5001). Both sides are now ESTABLISHED — ready to negotiate end-to-end TLS 1.3 encryption!"
          })
        },
        // Phase 3: TLS 1.3 Security (Steps 9-10)
        {
          from: "Browser", to: "example.com", stage: 3,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "ESTABLISHED ✓", tls: "ClientHello (X25519)", http: "Pending" },
          frame: buildFrame({
            id: 9, phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "TLS 1.3",
            hopLabel: "Browser → example.com", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 4,
            srcMac: MACS.EDGE, dstMac: MACS.SERVER, srcIp: IPS.ROUTER_WAN, dstIp: IPS.SERVER,
            l4: "tcp", srcPort: 51234, dstPort: 443, ipId: 0xaa09, ttl: 56, seq: 1001, ack: 5001, tcpFlags: 0x18,
            badgeText: "TLS Hello", pillText: "9. TLS ClientHello",
            info: "TLS 1.3 ClientHello + X25519 KeyShare (SNI: example.com)", l7: tlsCh,
            title: "Stage 4 (TLS 1.3) · Step 9: Browser Sends ClientHello + X25519 KeyShare",
            desc: "Browser initiates TLS 1.3 with SNI=example.com and its ephemeral X25519 public key share so encryption can finish in just 1 RTT."
          })
        },
        {
          from: "example.com", to: "Browser", stage: 3,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "ESTABLISHED ✓", tls: "Verified Cert + Keys ✓", http: "Pending" },
          frame: buildFrame({
            id: 10, phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "TLS 1.3",
            hopLabel: "example.com → Browser", linkIndex: 0, dir: "fwd", fromCol: 4, toCol: 0,
            srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
            l4: "tcp", srcPort: 443, dstPort: 51234, ipId: 0xaa0a, ttl: 56, seq: ujSSeq1, ack: ujCSeq2, tcpFlags: 0x18,
            badgeText: "TLS {Cert}", pillText: "10. ServerHello + {Cert}",
            info: "ServerHello (X25519) + Encrypted {Certificate, Finished}", l7: tlsSh,
            title: "Stage 4 (TLS 1.3) · Step 10: ServerHello + Encrypted Certificate & Session Keys",
            desc: "Server derives the ECDHE shared secret, sends ServerHello + encrypted Certificate + Finished. Browser validates the CA chain — encrypted tunnel is ready!"
          })
        },
        // Phase 4: HTTPS Request & Browser Render (Steps 11-12)
        {
          from: "Browser", to: "example.com", stage: 4,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "ESTABLISHED ✓", tls: "1-RTT Encrypted ✓", http: "Sending GET /..." },
          frame: buildFrame({
            id: 11, phase: 4, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-http", protoLabel: "HTTPS",
            hopLabel: "Browser → example.com", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 4,
            srcMac: MACS.EDGE, dstMac: MACS.SERVER, srcIp: IPS.ROUTER_WAN, dstIp: IPS.SERVER,
            l4: "tcp", srcPort: 51234, dstPort: 443, ipId: 0xaa0b, ttl: 56, seq: ujCSeq2, ack: ujSSeq2, tcpFlags: 0x18,
            badgeText: "HTTPS GET", pillText: "11. {Fin} + GET /",
            info: "Encrypted {Client Finished} + AEAD(GET / HTTP/2)", l7: httpsGet,
            title: "Stage 5 (HTTPS) · Step 11: Client Sends {Finished} + Encrypted GET /",
            desc: "Browser sends TLS Client Finished alongside the encrypted HTTP/2 GET / request. Intermediate ISPs only see ciphertext (AEAD AES-GCM)!"
          })
        },
        {
          from: "example.com", to: "Browser", stage: 4,
          summary: { arp: "DE:AD:BE:EF:00:01 ✓", dns: "93.184.216.34 ✓", tcp: "ESTABLISHED ✓", tls: "1-RTT Encrypted ✓", http: "200 OK · Rendered! ✓" },
          frame: buildFrame({
            id: 12, phase: 4, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTPS",
            hopLabel: "example.com → Browser", linkIndex: 0, dir: "fwd", fromCol: 4, toCol: 0,
            srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
            l4: "tcp", srcPort: 443, dstPort: 51234, ipId: 0xaa0c, ttl: 56, seq: ujSSeq2, ack: ujCSeq3, tcpFlags: 0x18,
            badgeText: "200 OK ✓", pillText: "12. 200 OK · Rendered!",
            info: "Encrypted HTTP/2 200 OK (HTML) → Browser Decrypts & Renders DOM!", l7: https200,
            title: "Stage 5 (Page Rendered!) · Step 12: Encrypted 200 OK → DOM Parsed & Painted!",
            desc: "example.com returns the encrypted HTML inside HTTP/2 200 OK. Your browser decrypts the payload, parses HTML/CSS/JS into the DOM, and paints https://example.com/ on screen — full L2 → L7 complete!"
          })
        }
      ];

      const hops = raw.map(s => {
        s.frame.l2Step = { from: s.from, to: s.to, stage: s.stage, summary: s.summary };
        s.frame.rtFromPt = { x: byId[s.from].x, y: byId[s.from].y };
        s.frame.rtToPt = { x: byId[s.to].x, y: byId[s.to].y };
        return s.frame;
      });

      return {
        id: "url-journey",
        topology: "l2-lan",
        l2Mode: "url-journey",
        l2Data: { nodes, edges },
        seqCols: [
          { label: "Browser", x: 60, color: "#38bdf8" },
          { label: "Local DNS", x: 176, color: "#fb7185" },
          { label: "Gateway", x: 292, color: "#fbbf24" },
          { label: "Internet", x: 408, color: "#818cf8" },
          { label: "example.com", x: 524, color: "#34d399" }
        ],
        subtitle: "Cold-Cache Baseline (HTTP/2 over TCP) · 12 Steps · ARP → DNS → NAT/TCP → TLS 1.3 → HTTPS",
        topoTitle: "What Happens When You Type https://example.com/? — Complete L2 → L7 Journey",
        dimmedNodes: [],
        phases: [
          { label: "1. L2 ARP", startHop: 0, color: "#f472b6" },
          { label: "2. L7 DNS", startHop: 2, color: "#fb7185" },
          { label: "3. L4 TCP+NAT", startHop: 4, color: "#38bdf8" },
          { label: "4. TLS 1.3", startHop: 8, color: "#c084fc" },
          { label: "5. HTTPS 200", startHop: 10, color: "#34d399" }
        ],
        hops
      };
    }

    /* Layer 2 Interactive Lab configuration */
    const switchConfig = { prelearned: false };

    function buildArpProtocol() {
      const nodes = [
        { id: "Host A", role: "192.168.1.42", mac: "AA:BB:CC:11:22:33", x: 112, y: 132, color: "#38bdf8" },
        { id: "L2 Switch", role: "LAN Bridge", mac: "Ports 1–3", x: 360, y: 132, color: "#c084fc", isSwitch: true },
        { id: "Host B", role: "192.168.1.20", mac: "AA:BB:CC:22:33:44", x: 610, y: 72, color: "#94a3b8" },
        { id: "Gateway", role: "192.168.1.1", mac: "DE:AD:BE:EF:00:01", x: 610, y: 192, color: "#fbbf24" }
      ];
      const edges = [
        { u: "Host A", v: "L2 Switch", port: "P1" },
        { u: "L2 Switch", v: "Host B", port: "P2" },
        { u: "L2 Switch", v: "Gateway", port: "P3" }
      ];
      const byId = Object.fromEntries(nodes.map(n => [n.id, n]));

      const stepsData = [
        {
          from: "Host A", to: "Gateway", fromCol: 0, toCol: 3,
          arpTable: [{ ip: "192.168.1.42", mac: "AA:BB:CC:11:22:33", owner: "Gateway Cache", state: "LEARNED" }],
          banner: "BROADCAST (FF:FF:FF...): Switch floods → Host B ignores, Gateway matches!",
          frame: buildArpFrame({
            id: 1, phase: 0, phaseColor: "#f472b6", markerId: "arr-rose", flagClass: "flag-dns",
            hopLabel: "Host A → Broadcast (LAN)", fromCol: 0, toCol: 3,
            ethSrcMac: MACS.CLIENT, ethDstMac: MACS.BROADCAST, opcode: 1,
            senderMac: MACS.CLIENT, senderIp: IPS.CLIENT, targetMac: MACS.ZERO, targetIp: IPS.GATEWAY,
            badgeText: "ARP REQ", pillText: "ARP REQ (FF:FF:FF...)",
            info: "Who has 192.168.1.1? Tell 192.168.1.42 (Broadcast; Host B ignores)",
            title: "Step 1 (ARP Request Broadcast) · Host A Broadcasts via L2 Switch (EtherType 0x0806)",
            desc: "Host A needs Gateway 192.168.1.1's MAC address, so it sends ONE 42-byte RFC 826 ARP Request to Broadcast MAC FF:FF:FF:FF:FF:FF. The L2 Switch floods it to every port: Host B (192.168.1.20) silently ignores it, while Gateway (192.168.1.1) matches its IP and opportunistically caches Host A's MAC."
          })
        },
        {
          from: "Gateway", to: "Host A", fromCol: 3, toCol: 0,
          arpTable: [{ ip: "192.168.1.1", mac: "DE:AD:BE:EF:00:01", owner: "Host A Cache", state: "DYNAMIC" }],
          banner: "UNICAST REPLY: 192.168.1.1 is at DE:AD:BE:EF:00:01",
          frame: buildArpFrame({
            id: 2, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack",
            hopLabel: "Gateway → Host A (Unicast)", fromCol: 3, toCol: 0,
            ethSrcMac: MACS.ROUTER_LAN, ethDstMac: MACS.CLIENT, opcode: 2,
            senderMac: MACS.ROUTER_LAN, senderIp: IPS.GATEWAY, targetMac: MACS.CLIENT, targetIp: IPS.CLIENT,
            badgeText: "ARP REPLY", pillText: "ARP REPLY (Unicast)",
            info: "192.168.1.1 is at DE:AD:BE:EF:00:01 (Opcode=2, Unicast)",
            title: "Step 2 (Unicast ARP Reply) · Gateway → Host A (Opcode = 2)",
            desc: "Gateway replies directly to Host A's unicast MAC (AA:BB:CC:11:22:33) with Opcode=2 and its hardware address DE:AD:BE:EF:00:01. Host A stores this mapping in its ARP Cache!"
          })
        },
        {
          from: "Host A", to: "Gateway", fromCol: 0, toCol: 3,
          arpTable: [{ ip: "192.168.1.1", mac: "DE:AD:BE:EF:00:01", owner: "Host A Cache", state: "CACHE HIT ✓" }],
          banner: "ARP RESOLVED! Queued ICMP Echo Request sent to Gateway MAC",
          frame: buildFrame({
            id: 3, phase: 2, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "ICMP",
            hopLabel: "Host A → Gateway (ICMP)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 3,
            srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
            l4: "icmp", icmpType: 8, icmpCode: 0, icmpRest: [0x12, 0x34, 0x00, 0x01],
            icmpTypeName: "Echo (ping) Request", icmpCodeName: "No Code",
            ipId: 0x2201, ttl: 64,
            badgeText: "ICMP PING", pillText: "ICMP Echo (Dst MAC Known!)",
            info: "Echo (ping) request to 93.184.216.34 · Dst MAC DE:AD:BE:EF:00:01",
            l7: buildUdpAppPayload([{ name: "ICMP Echo Data", value: "ping 93.184.216.34 (18B payload)", raw: "ping 93.184.216.34", desc: "Real RFC 792 ICMP Echo Request payload transmitted once Host A resolves the Default Gateway's MAC via ARP." }], "ICMP Echo Payload (Data)"),
            title: "Step 3 (ARP Cache Hit) · Host A Sends Queued ICMP Echo Request to Gateway",
            desc: "With 192.168.1.1 → DE:AD:BE:EF:00:01 cached, Host A immediately encapsulates its queued ICMP Echo Request (EtherType 0x0800, Dst IP 93.184.216.34) with the Gateway's MAC and sends it on the wire!"
          })
        }
      ];

      const hops = stepsData.map(s => {
        s.frame.l2Step = { from: s.from, to: s.to, arpTable: s.arpTable, banner: s.banner };
        s.frame.rtFromPt = { x: byId[s.from].x, y: byId[s.from].y };
        s.frame.rtToPt = { x: byId[s.to].x, y: byId[s.to].y };
        return s.frame;
      });

      return {
        id: "l2-arp",
        topology: "l2-lan",
        l2Mode: "arp",
        l2Data: { nodes, edges },
        seqCols: [
          { label: "Host A", x: 70, color: "#38bdf8" },
          { label: "L2 Switch", x: 215, color: "#c084fc" },
          { label: "Host B", x: 360, color: "#94a3b8" },
          { label: "Gateway", x: 505, color: "#fbbf24" }
        ],
        subtitle: "Layer 2 (Link) · RFC 826 ARP (EtherType 0x0806) · Broadcast Request → Unicast Reply → ICMP Echo Sent",
        topoTitle: "ARP (Address Resolution Protocol) — Resolving Gateway IP 192.168.1.1 to MAC",
        dimmedNodes: [],
        phases: [
          { label: "1. ARP Broadcast", startHop: 0, color: "#f472b6" },
          { label: "2. Unicast Reply", startHop: 1, color: "#34d399" },
          { label: "3. ICMP Sent", startHop: 2, color: "#38bdf8" }
        ],
        hops
      };
    }

    function buildDhcpProtocol() {
      const nodes = [
        { id: "New Client", role: "No IP Yet", mac: "AA:BB:CC:11:22:33", x: 118, y: 145, color: "#38bdf8" },
        { id: "L2 Switch", role: "LAN Bridge", mac: "Broadcast Domain", x: 365, y: 145, color: "#c084fc", isSwitch: true },
        { id: "DHCP Server", role: "192.168.1.1", mac: "DE:AD:BE:EF:00:01", x: 610, y: 145, color: "#34d399" }
      ];
      const edges = [
        { u: "New Client", v: "L2 Switch", port: "P1" },
        { u: "L2 Switch", v: "DHCP Server", port: "P2" }
      ];
      const byId = Object.fromEntries(nodes.map(n => [n.id, n]));

      const dora = [
        {
          id: 1, phase: 0, color: "#38bdf8", marker: "arr-blue", flag: "flag-syn",
          from: "New Client", to: "DHCP Server", fromCol: 0, toCol: 2,
          srcMac: MACS.CLIENT, dstMac: MACS.BROADCAST, srcIp: IPS.ZERO, dstIp: IPS.BROADCAST,
          srcPort: 68, dstPort: 67,
          badge: "1. DISCOVER", pill: "DHCP DISCOVER (Bcast)",
          info: "0.0.0.0:68 → 255.255.255.255:67 [DHCP DISCOVER]",
          lease: { state: "SELECTING", ip: "0.0.0.0 (Unassigned)", mask: "—", gw: "—", dns: "—", ttl: "—" },
          payload: [
            { name: "DHCP Message", value: "DISCOVER (Type 1) · xid=0x3903F326", raw: "DHCP:DISCOVER XID=3903 ", desc: "Client has no IP yet (0.0.0.0) and broadcasts on 255.255.255.255:67 to locate any DHCP server." },
            { name: "Client MAC", value: "AA:BB:CC:11:22:33 (chaddr)", raw: "CHADDR=AABBCC112233", desc: "Identifies the client NIC so the DHCP server knows who to offer an IP lease to." }
          ],
          title: "D — Step 1 (DHCP DISCOVER) · Client Broadcasts 0.0.0.0 → 255.255.255.255 (UDP 68→67)",
          desc: "A newly connected laptop has no IP address (0.0.0.0). It broadcasts a DHCP DISCOVER datagram over UDP port 68 → 67 to 255.255.255.255 asking: 'Is there a DHCP server on this LAN?'"
        },
        {
          id: 2, phase: 1, color: "#c084fc", marker: "arr-purple", flag: "flag-synack",
          from: "DHCP Server", to: "New Client", fromCol: 2, toCol: 0,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.BROADCAST, srcIp: IPS.GATEWAY, dstIp: IPS.BROADCAST,
          srcPort: 67, dstPort: 68,
          badge: "2. OFFER", pill: "DHCP OFFER (192.168.1.42)",
          info: "192.168.1.1:67 → 255.255.255.255:68 [OFFER 192.168.1.42]",
          lease: { state: "OFFERED", ip: "192.168.1.42 (Offered)", mask: "255.255.255.0", gw: "192.168.1.1", dns: "192.168.1.53", ttl: "86400s (Offer)" },
          payload: [
            { name: "DHCP Message", value: "OFFER (Type 2) · yiaddr=192.168.1.42", raw: "DHCP:OFFER IP=192.168.1.42 ", desc: "Server proposes available IPv4 address 192.168.1.42 from its address pool." },
            { name: "Network Options", value: "Mask /24 · GW 192.168.1.1 · DNS 192.168.1.53", raw: "GW=1.1 DNS=1.53 T=86400", desc: "Bundled DHCP options providing subnet mask, default gateway, local DNS server, and 24h lease time." }
          ],
          title: "O — Step 2 (DHCP OFFER) · Server Offers 192.168.1.42 + Subnet, Gateway & DNS",
          desc: "The DHCP server (192.168.1.1) reserves an available IP (192.168.1.42) and responds with a DHCP OFFER containing the subnet mask (/24), default gateway, DNS server, and lease duration (86,400s)."
        },
        {
          id: 3, phase: 2, color: "#fbbf24", marker: "arr-amber", flag: "flag-origin",
          from: "New Client", to: "DHCP Server", fromCol: 0, toCol: 2,
          srcMac: MACS.CLIENT, dstMac: MACS.BROADCAST, srcIp: IPS.ZERO, dstIp: IPS.BROADCAST,
          srcPort: 68, dstPort: 67,
          badge: "3. REQUEST", pill: "DHCP REQUEST (Accept)",
          info: "0.0.0.0:68 → 255.255.255.255:67 [REQUEST 192.168.1.42]",
          lease: { state: "REQUESTING", ip: "192.168.1.42 (Pending)", mask: "255.255.255.0", gw: "192.168.1.1", dns: "192.168.1.53", ttl: "Confirming..." },
          payload: [
            { name: "DHCP Message", value: "REQUEST (Type 3) · ServerID=192.168.1.1", raw: "DHCP:REQUEST IP=192.168.1.42 ", desc: "Broadcasts acceptance of 192.168.1.42 from Server 192.168.1.1 (so any other DHCP servers can reclaim their offers)." },
            { name: "Requested IP", value: "192.168.1.42 (Option 50)", raw: "OPT50=192.168.1.42", desc: "Formally requests commit of the offered lease." }
          ],
          title: "R — Step 3 (DHCP REQUEST) · Client Broadcasts Acceptance of 192.168.1.42",
          desc: "Client broadcasts a DHCP REQUEST specifying Server ID 192.168.1.1 and Requested IP 192.168.1.42. Broadcasting lets any other DHCP servers on the LAN know their offers were declined."
        },
        {
          id: 4, phase: 3, color: "#34d399", marker: "arr-green", flag: "flag-ack",
          from: "DHCP Server", to: "New Client", fromCol: 2, toCol: 0,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.GATEWAY, dstIp: IPS.CLIENT,
          srcPort: 67, dstPort: 68,
          badge: "4. ACK (BOUND)", pill: "DHCP ACK · BOUND ✓",
          info: "192.168.1.1:67 → 192.168.1.42:68 [DHCP ACK · Lease 86400s]",
          lease: { state: "BOUND ✓", ip: "192.168.1.42 /24", mask: "255.255.255.0", gw: "192.168.1.1", dns: "192.168.1.53", ttl: "86,400 s (24h)" },
          payload: [
            { name: "DHCP Message", value: "ACK (Type 5) · Lease Committed!", raw: "DHCP:ACK BOUND=192.168.1.42 ", desc: "Server commits 192.168.1.42 to Client's MAC for 86,400 seconds." },
            { name: "Bound Config", value: "IP 192.168.1.42/24 · GW 192.168.1.1 · DNS 192.168.1.53", raw: "LEASE=86400S OK", desc: "Client configures its OS network interface and is now fully online!" }
          ],
          title: "A — Step 4 (DHCP ACK) · Lease Committed — Client Interface Configured & Online!",
          desc: "DHCP Server sends DHCP ACK committing the 24-hour lease. The client binds 192.168.1.42/24, installs default route 192.168.1.1, configures DNS 192.168.1.53, and is ready for Internet traffic!"
        }
      ];

      const hops = dora.map(s => {
        const frame = buildFrame({
          id: s.id, phase: s.phase, phaseColor: s.color, markerId: s.marker, flagClass: s.flag,
          protoLabel: "DHCP", hopLabel: `${s.from} → ${s.to}`,
          linkIndex: 0, dir: "fwd", fromCol: s.fromCol, toCol: s.toCol,
          srcMac: s.srcMac, dstMac: s.dstMac, srcIp: s.srcIp, dstIp: s.dstIp,
          l4: "udp", srcPort: s.srcPort, dstPort: s.dstPort, ipId: 0x2300 + s.id, ttl: 64,
          badgeText: s.badge, pillText: s.pill, info: s.info,
          l7: buildUdpAppPayload(s.payload, `DHCP (BOOTP · UDP ${s.srcPort}→${s.dstPort}) (Simulated Payload)`, {
            simulated: true,
            simulatedNote: "Simulated payload: readable DHCP/BOOTP fields inside byte-accurate Ethernet/IPv4/UDP (68↔67) headers — Wireshark decodes L2–L4, not binary RFC 2131 BOOTP/DHCP options."
          }),
          title: s.title, desc: s.desc
        });
        frame.l2Step = { from: s.from, to: s.to, lease: s.lease };
        frame.rtFromPt = { x: byId[s.from].x, y: byId[s.from].y };
        frame.rtToPt = { x: byId[s.to].x, y: byId[s.to].y };
        return frame;
      });

      return {
        id: "l2-dhcp",
        topology: "l2-lan",
        l2Mode: "dhcp",
        l2Data: { nodes, edges },
        seqCols: [
          { label: "New Client", x: 110, color: "#38bdf8" },
          { label: "L2 Switch", x: 292, color: "#c084fc" },
          { label: "DHCP Server", x: 474, color: "#34d399" }
        ],
        subtitle: "Layer 2 / Bootstrapping · DHCP DORA (UDP 68 ↔ 67) · Discover → Offer → Request → ACK",
        topoTitle: "DHCP DORA Lease — Dynamic IP, Subnet Mask, Default Gateway & DNS Assignment",
        dimmedNodes: [],
        phases: [
          { label: "1. Discover", startHop: 0, color: "#38bdf8" },
          { label: "2. Offer", startHop: 1, color: "#c084fc" },
          { label: "3. Request", startHop: 2, color: "#fbbf24" },
          { label: "4. ACK (Bound)", startHop: 3, color: "#34d399" }
        ],
        hops
      };
    }

    function buildSwitchLearningProtocol(cfg = switchConfig) {
      const warm = !!(cfg && cfg.prelearned);
      const nodes = [
        { id: "Host A", role: "Port 1 · ..:11:22:33", mac: "AA:BB:CC:11:22:33", x: 112, y: 132, color: "#38bdf8" },
        { id: "L2 Switch", role: "Self-Learning", mac: "3-Port Bridge", x: 365, y: 132, color: "#c084fc", isSwitch: true },
        { id: "Host B", role: "Port 2 · ..:22:33:44", mac: "AA:BB:CC:22:33:44", x: 610, y: 72, color: "#fbbf24" },
        { id: "Host C", role: "Port 3 · ..:33:44:55", mac: "AA:BB:CC:33:44:55", x: 610, y: 192, color: "#34d399" }
      ];
      const edges = [
        { u: "Host A", v: "L2 Switch", port: "Port 1" },
        { u: "L2 Switch", v: "Host B", port: "Port 2" },
        { u: "L2 Switch", v: "Host C", port: "Port 3" }
      ];
      const byId = Object.fromEntries(nodes.map(n => [n.id, n]));

      const entryA = { mac: "AA:BB:CC:11:22:33", host: "Host A", port: "Port 1", ttl: "300s" };
      const entryC = { mac: "AA:BB:CC:33:44:55", host: "Host C", port: "Port 3", ttl: "300s" };

      const rawSteps = warm ? [
        {
          from: "Host A", to: "L2 Switch", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.HOST_C, srcIp: IPS.CLIENT, dstIp: IPS.HOST_C,
          macTable: [entryA, entryC], action: "LOOKUP HIT: Port 3 (Unicast!)",
          phase: 0, color: "#38bdf8", marker: "arr-blue", flag: "flag-syn",
          badge: "A → SW (HIT)", pill: "A → C (Table Warm)",
          info: "Src AA:..:33 → Dst AA:..:55 · Switch table HIT (Port 3)!",
          title: "Step 1 (Warm MAC Table) · Host A Sends Frame to Host C",
          desc: "Because the Switch already knows Host C's MAC (AA:BB:CC:33:44:55) lives on Port 3, NO flooding is needed!"
        },
        {
          from: "L2 Switch", to: "Host C", fromCol: 1, toCol: 3,
          srcMac: MACS.CLIENT, dstMac: MACS.HOST_C, srcIp: IPS.CLIENT, dstIp: IPS.HOST_C,
          macTable: [entryA, entryC], action: "UNICAST → Port 3 ONLY (Host B Isolated!)",
          phase: 0, color: "#34d399", marker: "arr-green", flag: "flag-ack",
          badge: "UNICAST P3", pill: "SW → Host C (Port 3)",
          info: "Forwarded ONLY out Port 3 · Host B on Port 2 sees 0 frames!",
          title: "Step 2 (Direct Unicast) · Switch Forwards Exclusively to Port 3 (Host C)",
          desc: "Switch sends the frame ONLY out Port 3. Host B (Port 2) stays completely quiet — isolating traffic and multiplying LAN bandwidth!"
        },
        {
          from: "Host C", to: "L2 Switch", fromCol: 3, toCol: 1,
          srcMac: MACS.HOST_C, dstMac: MACS.CLIENT, srcIp: IPS.HOST_C, dstIp: IPS.CLIENT,
          macTable: [entryA, entryC], action: "LOOKUP HIT: Port 1 (Unicast!)",
          phase: 1, color: "#34d399", marker: "arr-green", flag: "flag-ack",
          badge: "C → SW (HIT)", pill: "C → A Reply",
          info: "Src AA:..:55 → Dst AA:..:33 · Switch table HIT (Port 1)",
          title: "Step 3 (Reply) · Host C Sends Unicast Reply to Host A",
          desc: "Host C replies to Host A. Switch looks up AA:BB:CC:11:22:33 → immediate Port 1 hit."
        },
        {
          from: "L2 Switch", to: "Host A", fromCol: 1, toCol: 0,
          srcMac: MACS.HOST_C, dstMac: MACS.CLIENT, srcIp: IPS.HOST_C, dstIp: IPS.CLIENT,
          macTable: [entryA, entryC], action: "UNICAST → Port 1 ONLY (Zero Flooding!)",
          phase: 1, color: "#38bdf8", marker: "arr-blue", flag: "flag-syn",
          badge: "UNICAST P1", pill: "SW → Host A (Port 1)",
          info: "Zero flooding! Full-duplex switched delivery complete",
          title: "Step 4 (Complete) · Switch Forwards Reply Exclusively to Port 1 (Host A)",
          desc: "With a warm MAC table, 100% of frames are forwarded via targeted unicast — zero unnecessary broadcast/flooding!"
        }
      ] : [
        {
          from: "Host A", to: "L2 Switch", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.HOST_C, srcIp: IPS.CLIENT, dstIp: IPS.HOST_C,
          macTable: [{ ...entryA, isNew: true }], action: "LEARNED: Host A = Port 1 · Dst C UNKNOWN!",
          phase: 0, color: "#38bdf8", marker: "arr-blue", flag: "flag-syn",
          badge: "LEARN P1", pill: "A → SW (Learn P1)",
          info: "Switch learns AA:..:33 → Port 1; Dst AA:..:55 unknown → FLOOD!",
          title: "Step 1 (Self-Learning) · Switch Learns Host A on Port 1, Misses Host C",
          desc: "MAC Table starts EMPTY! When Host A's frame arrives on Port 1, the Switch records (AA:BB:CC:11:22:33 → Port 1). Because Dst MAC (Host C) is unknown, the Switch must FLOOD all other ports!"
        },
        {
          from: "L2 Switch", to: "Host B", fromCol: 1, toCol: 2,
          srcMac: MACS.CLIENT, dstMac: MACS.HOST_C, srcIp: IPS.CLIENT, dstIp: IPS.HOST_C,
          macTable: [entryA], action: "FLOOD → Port 2 (Host B drops: wrong MAC)",
          phase: 0, color: "#fbbf24", marker: "arr-amber", flag: "flag-origin",
          badge: "FLOOD P2", pill: "FLOOD → Host B (Drop)",
          info: "Unknown Unicast Flood to Port 2 · Host B NIC drops frame",
          title: "Step 2 (Unknown Unicast Flood 1/2) · Flooded to Port 2 (Host B Drops)",
          desc: "Switch floods the unknown-destination frame to Port 2. Host B's NIC sees Dst MAC ≠ its own MAC and silently discards the frame."
        },
        {
          from: "L2 Switch", to: "Host C", fromCol: 1, toCol: 3,
          srcMac: MACS.CLIENT, dstMac: MACS.HOST_C, srcIp: IPS.CLIENT, dstIp: IPS.HOST_C,
          macTable: [entryA], action: "FLOOD → Port 3 (Host C accepts!)",
          phase: 0, color: "#fbbf24", marker: "arr-amber", flag: "flag-origin",
          badge: "FLOOD P3", pill: "FLOOD → Host C (OK)",
          info: "Unknown Unicast Flood to Port 3 · Host C accepts frame!",
          title: "Step 3 (Unknown Unicast Flood 2/2) · Flooded to Port 3 (Host C Receives)",
          desc: "Simultaneously flooded to Port 3, Host C recognizes its own MAC address (AA:BB:CC:33:44:55) and accepts the frame!"
        },
        {
          from: "Host C", to: "L2 Switch", fromCol: 3, toCol: 1,
          srcMac: MACS.HOST_C, dstMac: MACS.CLIENT, srcIp: IPS.HOST_C, dstIp: IPS.CLIENT,
          macTable: [entryA, { ...entryC, isNew: true }], action: "LEARNED: Host C = Port 3 · Dst A HIT (Port 1)!",
          phase: 1, color: "#c084fc", marker: "arr-purple", flag: "flag-synack",
          badge: "LEARN P3", pill: "C → SW (Learn P3)",
          info: "Switch learns AA:..:55 → Port 3; Dst AA:..:33 HIT (Port 1)!",
          title: "Step 4 (Learn Host C + Table Hit!) · Switch Learns Port 3 & Finds Port 1",
          desc: "Host C replies to Host A on Port 3. The Switch records (AA:BB:CC:33:44:55 → Port 3), looks up Dst MAC (Host A), and gets a CACHE HIT → Port 1!"
        },
        {
          from: "L2 Switch", to: "Host A", fromCol: 1, toCol: 0,
          srcMac: MACS.HOST_C, dstMac: MACS.CLIENT, srcIp: IPS.HOST_C, dstIp: IPS.CLIENT,
          macTable: [entryA, entryC], action: "UNICAST → Port 1 ONLY (No Flood to Host B!)",
          phase: 1, color: "#34d399", marker: "arr-green", flag: "flag-ack",
          badge: "UNICAST P1", pill: "UNICAST → Host A ✓",
          info: "Direct Unicast out Port 1 · Host B is NOT flooded!",
          title: "Step 5 (Targeted Unicast!) · Reply Sent ONLY to Port 1 — Host B Untouched",
          desc: "Because Host A was already learned in Step 1, the Switch forwards Host C's reply ONLY out Port 1! Host B never sees it — proving how self-learning switches eliminate unnecessary flooding."
        }
      ];

      const hops = rawSteps.map((s, i) => {
        const frame = buildFrame({
          id: i + 1, phase: s.phase, phaseColor: s.color, markerId: s.marker, flagClass: s.flag,
          protoLabel: "ETH/SW", hopLabel: `${s.from} → ${s.to}`,
          linkIndex: 0, dir: "fwd", fromCol: s.fromCol, toCol: s.toCol,
          srcMac: s.srcMac, dstMac: s.dstMac, srcIp: s.srcIp, dstIp: s.dstIp,
          l4: "udp", srcPort: 55000, dstPort: 55001, ipId: 0x2400 + i, ttl: 64,
          badgeText: s.badge, pillText: s.pill, info: s.info,
          l7: buildUdpAppPayload([
            { name: "Switch Action", value: s.action, raw: `SW:${s.badge} `, desc: s.desc },
            { name: "MAC Entries", value: `${s.macTable.length} learned`, raw: `ENTRIES=${s.macTable.length}`, desc: "Number of active MAC-to-Port entries currently stored in the Switch forwarding table." }
          ], `L2 Switched Ethernet Frame — Step ${i + 1}`),
          title: s.title, desc: s.desc
        });
        frame.l2Step = { from: s.from, to: s.to, macTable: s.macTable, action: s.action };
        frame.rtFromPt = { x: byId[s.from].x, y: byId[s.from].y };
        frame.rtToPt = { x: byId[s.to].x, y: byId[s.to].y };
        return frame;
      });

      return {
        id: "l2-switch-learning",
        topology: "l2-lan",
        l2Mode: "switch",
        l2Data: { nodes, edges, warm },
        seqCols: [
          { label: "Host A", x: 70, color: "#38bdf8" },
          { label: "L2 Switch", x: 215, color: "#c084fc" },
          { label: "Host B", x: 360, color: "#fbbf24" },
          { label: "Host C", x: 505, color: "#34d399" }
        ],
        subtitle: warm
          ? "Layer 2 (Link) · Switch Self-Learning · Warm MAC Table (Direct Unicast, 0 Floods)"
          : "Layer 2 (Link) · Switch Self-Learning · Cold Start (Learn Src MAC → Flood Unknown → Unicast)",
        topoTitle: warm
          ? "Ethernet Switch Self-Learning — Warm MAC Table (100% Targeted Unicast)"
          : "Ethernet Switch Self-Learning — Empty Table → Learn Port 1 → Flood → Learn Port 3 → Unicast",
        dimmedNodes: [],
        phases: warm
          ? [
              { label: "1. A → C Unicast (1–2)", startHop: 0, color: "#38bdf8" },
              { label: "2. C → A Unicast (3–4)", startHop: 2, color: "#34d399" }
            ]
          : [
              { label: "1. Learn & Flood (1–3)", startHop: 0, color: "#fbbf24" },
              { label: "2. Learn & Unicast (4–5)", startHop: 3, color: "#34d399" }
            ],
        hops
      };
    }

    /* L3 Control Plane Interactive Lab configurations */
    const ospfConfig = { source: "u", preset: "classic" };
    const ripConfig  = { poisonedReverse: false };
    const bgpConfig  = { policy: "shortest" };

    function buildOspfProtocol(cfg = ospfConfig) {
      const sim = RoutingEngine.computeOspfSteps(cfg);
      const nodeIdx = Object.fromEntries(sim.graph.nodes.map((n, i) => [n.id, i]));
      const nodeById = Object.fromEntries(sim.graph.nodes.map(n => [n.id, n]));

      const hops = sim.steps.map((st, i) => {
        const srcN = nodeById[st.from] || sim.graph.nodes[0];
        const dstN = nodeById[st.to] || sim.graph.nodes[1];
        const payload = buildUdpAppPayload([
          {
            name: "OSPF Event",
            value: st.kind === "lsa" ? `LSA Flood (${sim.graph.label})` : `Dijkstra SPF Lock ${st.current}`,
            raw: `OSPF:${st.kind.toUpperCase()} SRC=${sim.source} CUR=${st.current} `,
            desc: st.desc
          },
          {
            name: "Confirmed Set N'",
            value: `{ ${st.visited.join(", ") || "empty"} }`,
            raw: `N=[${st.visited.join(",")}]`,
            desc: "Set of routers whose least-cost path from the source is permanently confirmed."
          }
        ], `OSPF Link-State Control Message — Step ${i + 1} (Simulated Payload)`, {
          simulated: true,
          simulatedNote: "Simulated payload: real OSPF runs directly over IPv4 Protocol 89 (no UDP/TCP transport header). Wrapped in UDP here with readable LSA/SPF state for interactive inspection."
        });

        const frame = buildFrame({
          id: i + 1,
          phase: st.kind === "lsa" ? 0 : st.kind === "done" ? 2 : 1,
          phaseColor: st.color,
          markerId: st.kind === "lsa" ? "arr-amber" : st.kind === "done" ? "arr-green" : "arr-blue",
          flagClass: st.kind === "lsa" ? "flag-origin" : st.kind === "done" ? "flag-ack" : "flag-syn",
          protoLabel: "OSPF",
          hopLabel: `${st.from} → ${st.to}`,
          linkIndex: 0,
          dir: "fwd",
          fromCol: nodeIdx[st.from],
          toCol: nodeIdx[st.to],
          srcMac: MACS.ROUTER_LAN,
          dstMac: MACS.ROUTER_WAN,
          srcIp: srcN.ip,
          dstIp: dstN.ip,
          l4: "udp",
          srcPort: 8900,
          dstPort: 8900,
          ipId: 0x5100 + i,
          ttl: 1,
          badgeText: st.badge,
          pillText: st.pill,
          info: st.kind === "lsa"
            ? `LSA DB Sync (${sim.graph.nodes.length} routers)`
            : `N'={${st.visited.join(",")}} · D(${st.current})=${st.dist[st.current]}`,
          l7: payload,
          title: st.title,
          desc: st.desc
        });
        frame.rtStep = st;
        frame.rtFromPt = { x: srcN.x, y: srcN.y };
        frame.rtToPt = { x: dstN.x, y: dstN.y };
        return frame;
      });

      const colColors = ["#38bdf8", "#818cf8", "#fbbf24", "#c084fc", "#2dd4bf", "#34d399"];
      const seqCols = sim.graph.nodes.map((n, i) => ({
        label: `Rtr ${n.id}`,
        x: 52 + i * 96,
        color: colColors[i % colColors.length]
      }));

      return {
        id: "l3-ospf-ls",
        topology: "l3-routing",
        rtMode: "ospf",
        rtData: sim,
        seqCols,
        subtitle: `L3 Control Plane · OSPF Dijkstra SPF from Router ${sim.source} · Real OSPF runs directly over IP (Protocol 89); wrapped in UDP here as a simulated payload`,
        topoTitle: `Link-State Routing (OSPF · Real IP Proto 89, Simulated Payload) — Source Router ${sim.source}`,
        dimmedNodes: [],
        phases: [
          { label: "1. LSA Flood", startHop: 0, color: "#fbbf24" },
          { label: "2. Dijkstra SPF", startHop: 1, color: "#38bdf8" },
          { label: "3. Converged", startHop: hops.length - 1, color: "#34d399" }
        ],
        hops
      };
    }

    function buildRipProtocol(cfg = ripConfig) {
      const sim = RoutingEngine.computeRipSteps(cfg);
      const nodeIdx = Object.fromEntries(sim.nodes.map((n, i) => [n.id, i]));
      const nodeById = Object.fromEntries(sim.nodes.map(n => [n.id, n]));

      const hops = sim.steps.map((st, i) => {
        const srcN = nodeById[st.from];
        const dstN = nodeById[st.to];
        const phase = i === 0 ? 0 : st.loopWarn ? 1 : (i === sim.steps.length - 1 ? 2 : 1);
        const payload = buildUdpAppPayload([
          {
            name: "RIPv2 Vector Update",
            value: st.advText,
            raw: `RIP:${st.advText} `,
            desc: st.desc
          },
          {
            name: "Distance Table (to x)",
            value: `D_y(x)=${st.dv.y.cost} (via ${st.dv.y.nh}), D_z(x)=${st.dv.z.cost} (via ${st.dv.z.nh})`,
            raw: `DY=${st.dv.y.cost} DZ=${st.dv.z.cost}`,
            desc: "Current Bellman-Ford least-cost estimates toward destination x at routers y and z."
          }
        ], `RIP Distance-Vector (UDP/520) — Step ${i + 1} (Simulated Payload)`, {
          simulated: true,
          simulatedNote: "Simulated payload: readable RIP distance-vector updates inside byte-accurate Ethernet/IPv4/UDP (520) headers — Wireshark decodes L2–L4, not binary RFC 2453 RIPv2 entries."
        });

        const frame = buildFrame({
          id: i + 1,
          phase,
          phaseColor: st.color,
          markerId: st.loopWarn ? "arr-red" : i === sim.steps.length - 1 ? "arr-green" : "arr-purple",
          flagClass: st.loopWarn ? "flag-drop" : i === sim.steps.length - 1 ? "flag-ack" : "flag-synack",
          protoLabel: "RIP",
          hopLabel: `Rtr ${st.from} → Rtr ${st.to}`,
          linkIndex: 0,
          dir: "fwd",
          fromCol: nodeIdx[st.from],
          toCol: nodeIdx[st.to],
          srcMac: MACS.ROUTER_LAN,
          dstMac: MACS.ROUTER_WAN,
          srcIp: srcN.ip,
          dstIp: dstN.ip,
          l4: "udp",
          srcPort: 520,
          dstPort: 520,
          ipId: 0x5200 + i,
          ttl: 1,
          badgeText: st.badge,
          pillText: st.pill,
          info: `${st.advText} · D_y=${st.dv.y.cost}, D_z=${st.dv.z.cost}`,
          l7: payload,
          title: st.title,
          desc: st.desc
        });
        frame.rtStep = st;
        frame.rtFromPt = { x: srcN.x, y: srcN.y };
        frame.rtToPt = { x: dstN.x, y: dstN.y };
        return frame;
      });

      const seqCols = [
        { label: "Router x", x: 110, color: "#34d399" },
        { label: "Router y", x: 292, color: "#38bdf8" },
        { label: "Router z", x: 474, color: "#c084fc" }
      ];

      return {
        id: "l3-rip-dv",
        topology: "l3-routing",
        rtMode: "rip",
        rtData: sim,
        seqCols,
        subtitle: sim.poisoned
          ? "L3 Control Plane · RIP with Poisoned Reverse (Zero Loops · 5 Steps)"
          : "L3 Control Plane · Standard RIP Distance-Vector (Count-to-Infinity Loop!)",
        topoTitle: sim.poisoned
          ? "Distance-Vector Routing (RIP) — Poisoned Reverse Prevents Count-to-Infinity"
          : "Distance-Vector Routing (RIP) — Link Cost 4 → 60 Triggers Count-to-Infinity Loop!",
        dimmedNodes: [],
        phases: sim.poisoned
          ? [
              { label: "1. Converged", startHop: 0, color: "#34d399" },
              { label: "2. Poison & Switch", startHop: 1, color: "#c084fc" },
              { label: "3. Converged (3 Steps)", startHop: hops.length - 1, color: "#34d399" }
            ]
          : [
              { label: "1. Normal (c=4)", startHop: 0, color: "#34d399" },
              { label: "2. Count-to-Infinity!", startHop: 1, color: "#f43f5e" },
              { label: "3. t44 End", startHop: hops.length - 1, color: "#fbbf24" }
            ],
        hops
      };
    }

    function buildBgpProtocol(cfg = bgpConfig) {
      const sim = RoutingEngine.computeBgpSteps(cfg);
      const nodeIdx = Object.fromEntries(sim.nodes.map((n, i) => [n.id, i]));
      const nodeById = Object.fromEntries(sim.nodes.map(n => [n.id, n]));

      const hops = sim.steps.map((st, i) => {
        const srcN = nodeById[st.from];
        const dstN = nodeById[st.to];
        const phase = i < 3 ? 0 : i < 5 ? 1 : 2;
        const payload = buildUdpAppPayload([
          {
            name: "BGP NLRI Prefix",
            value: sim.prefix,
            raw: `BGP-UPD NLRI=${sim.prefix} `,
            desc: "Network Layer Reachability Information advertised in this BGP UPDATE over TCP port 179."
          },
          {
            name: "Path Attributes",
            value: `AS-PATH=[${st.asPath}] · NEXT-HOP=${st.nextHop} · LP=${st.localPref}`,
            raw: `AS=[${st.asPath}] LP=${st.localPref}`,
            desc: "BGP evaluates LOCAL-PREF first (highest wins), then shortest AS-PATH length."
          }
        ], `BGP-4 UPDATE (TCP/179) — Step ${i + 1} (Simulated Payload)`, {
          simulated: true,
          simulatedNote: "Simulated payload: readable BGP-4 NLRI/AS-PATH attributes inside byte-accurate Ethernet/IPv4/TCP (179) headers — Wireshark decodes L2–L4, not binary RFC 4271 BGP UPDATE messages."
        });

        const frame = buildFrame({
          id: i + 1,
          phase,
          phaseColor: st.color,
          markerId: phase === 0 ? "arr-blue" : phase === 1 ? "arr-amber" : "arr-green",
          flagClass: phase === 0 ? "flag-syn" : phase === 1 ? "flag-origin" : "flag-ack",
          protoLabel: "BGP",
          hopLabel: `${st.from} → ${st.to}`,
          linkIndex: 0,
          dir: "fwd",
          fromCol: nodeIdx[st.from],
          toCol: nodeIdx[st.to],
          srcMac: MACS.ROUTER_WAN,
          dstMac: MACS.ISP,
          srcIp: srcN.ip,
          dstIp: dstN.ip,
          l4: "tcp",
          srcPort: 50179,
          dstPort: 179,
          ipId: 0x5300 + i,
          ttl: 1,
          seq: 7000 + i * 64,
          ack: 9001,
          tcpFlags: 0x18,
          badgeText: st.badge,
          pillText: st.pill,
          info: `NLRI ${sim.prefix} AS-PATH=[${st.asPath}] LP=${st.localPref}`,
          l7: payload,
          title: st.title,
          desc: st.desc
        });
        frame.rtStep = st;
        frame.rtFromPt = { x: srcN.x, y: srcN.y };
        frame.rtToPt = { x: dstN.x, y: dstN.y };
        return frame;
      });

      const seqCols = [
        { label: "AS1", x: 60, color: "#38bdf8" },
        { label: "AS2", x: 176, color: "#c084fc" },
        { label: "AS3", x: 292, color: "#fbbf24" },
        { label: "AS5", x: 408, color: "#2dd4bf" },
        { label: "AS4", x: 524, color: "#34d399" }
      ];

      return {
        id: "l3-bgp-path",
        topology: "l3-routing",
        rtMode: "bgp",
        rtData: sim,
        seqCols,
        subtitle: `L3 Control Plane · BGP-4 eBGP UPDATE (TCP/179) · Policy: ${sim.policy === "localpref" ? "High LocalPref (AS2)" : "Shortest AS-Path (AS3)"}`,
        topoTitle: `Inter-AS Routing (BGP Path-Vector) — Prefix ${sim.prefix} Policy Decision`,
        dimmedNodes: [],
        phases: [
          { label: "1. Upper Path (AS2)", startHop: 0, color: "#38bdf8" },
          { label: "2. Lower Path (AS3)", startHop: 3, color: "#fbbf24" },
          { label: `3. Select ${sim.winner}`, startHop: 5, color: "#34d399" }
        ],
        hops
      };
    }

    /* Interactive IPv4 Fragmentation & Reassembly Lab (RFC 791) */
    const fragConfig = {
      origSize: 4000, // 1500 | 2400 | 3000 | 4000 (bytes incl. 20B IPv4 header)
      mtu: 1500       // 1500 | 1000 | 576 (bytes)
    };

    function buildIpv4FragProtocol(cfg = fragConfig) {
      const origSize = cfg.origSize || 4000;
      const mtu = cfg.mtu || 1500;
      const ipId = 0x7777;
      const origPayload = origSize - 20;
      const maxData = Math.floor((mtu - 20) / 8) * 8;

      const fragments = [];
      for (let off = 0; off < origPayload; off += maxData) {
        const dataLen = Math.min(maxData, origPayload - off);
        const totalLen = 20 + dataLen;
        const mf = (off + dataLen < origPayload) ? 1 : 0;
        const offsetUnits = off / 8;
        const flagsOffset = (mf ? 0x2000 : 0x0000) | offsetUnits;
        fragments.push({
          index: fragments.length + 1,
          totalLen,
          dataLen,
          mf,
          offsetUnits,
          offsetBytes: off,
          byteEnd: off + dataLen - 1,
          flagsOffset
        });
      }

      const nodes = [
        { id: "Sender", role: "192.168.1.42", mac: `Orig ${origSize} B`, x: 112, y: 132, color: "#38bdf8" },
        { id: "Router R1", role: "203.0.113.5", mac: `Out MTU ${mtu} B`, x: 364, y: 132, color: "#fbbf24" },
        { id: "Receiver", role: "93.184.216.34", mac: "Reassembly Host", x: 616, y: 132, color: "#34d399" }
      ];
      const edges = [
        { u: "Sender", v: "Router R1", port: "MTU 4000" },
        { u: "Router R1", v: "Receiver", port: `MTU ${mtu}` }
      ];
      const seqCols = [
        { label: "Sender", x: 100, color: "#38bdf8" },
        { label: "Router R1", x: 292, color: "#fbbf24" },
        { label: "Receiver", x: 484, color: "#34d399" }
      ];

      const hops = [];

      // Build the ACTUAL full-size original UDP datagram payload (8B real UDP header + full payload bytes)
      // so every IPv4 fragment carries real full-length bytes that Wireshark reassembles cleanly!
      const udpDataLen = origPayload - 8;
      const pattern = asciiBytes("IPV4_FRAG_DATA__");
      const udpDataBytes = new Array(udpDataLen);
      for (let i = 0; i < udpDataLen; i++) udpDataBytes[i] = pattern[i % pattern.length];

      const fullUdpHdr = [...u16Bytes(54000), ...u16Bytes(5000), ...u16Bytes(origPayload), 0x00, 0x00];
      const fullUdpPseudo = [...IPS.CLIENT, ...IPS.SERVER, 0x00, 17, ...u16Bytes(origPayload)];
      const fullUdpChecksum = onesComplementChecksum([...fullUdpPseudo, ...fullUdpHdr, ...udpDataBytes]);
      fullUdpHdr[6] = (fullUdpChecksum >>> 8) & 0xff;
      fullUdpHdr[7] = fullUdpChecksum & 0xff;
      const fullIpPayload = [...fullUdpHdr, ...udpDataBytes]; // Exact length = origPayload (origSize - 20)

      // Step 1: Original unfragmented datagram from Sender -> Router R1 (full wire size = 14 + origSize)
      const origL7 = buildBinaryPayload([
        {
          name: "Full UDP Payload",
          value: `${udpDataLen} bytes of data (${origSize}B total = 20B IPv4 + 8B UDP + ${udpDataLen}B data)`,
          rawBytes: udpDataBytes,
          desc: `Full-size ${udpDataLen}-byte UDP payload transmitted with DF=0 across an MTU 4000B local link before hitting Router R1's ${mtu}B bottleneck.`
        }
      ], `UDP Application Payload (${udpDataLen} Bytes)`);

      const hop0 = buildFrame({
        id: 1, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "IPv4",
        hopLabel: "Sender → Router R1", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
        srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
        l4: "udp", srcPort: 54000, dstPort: 5000, ipId, ttl: 64,
        fragFlagsOffset: 0x0000,
        fragFlagsLabel: "0x0000 (DF=0, MF=0, Offset=0)",
        fragFlagsDesc: "DF=0 permits intermediate routers to fragment this datagram if the outgoing link MTU is smaller than Total Length.",
        badgeText: `ORIG ${origSize}B`, pillText: `Orig ${origSize}B (ID=0x7777)`,
        info: `Total=${origSize}B Payload=${origPayload}B ID=0x7777 DF=0 MF=0 Off=0`,
        l7: origL7,
        title: `Step 1: Sender Transmits ${origSize}-Byte Datagram (DF=0) to Router R1`,
        desc: fragments.length > 1
          ? `Sender puts a real ${origSize}B IPv4 datagram (20B header + ${origPayload}B UDP datagram, ID=0x7777) onto the local link. Router R1's outgoing link has MTU=${mtu}B, so R1 slices the payload into ${fragments.length} full-size RFC 791 fragments (max ${maxData}B data per fragment, multiple of 8 bytes) that Wireshark can reassemble.`
          : `Sender transmits a real ${origSize}B IPv4 datagram (ID=0x7777). Because ${origSize}B ≤ outgoing MTU (${mtu}B), Router R1 forwards it intact without fragmentation!`
      });
      hop0.l2Step = {
        from: "Sender", to: "Router R1", origSize, origPayload, mtu, maxData,
        fragments, currentFragIdx: -1, receivedBytes: 0, reassembled: false
      };
      hops.push(hop0);

      // Steps 2..(K+1): Each full-size RFC 791 fragment forwarded Router R1 -> Receiver
      let cumBytes = 0;
      fragments.forEach((f, idx) => {
        cumBytes += f.dataLen;
        const isLast = idx === fragments.length - 1;
        const isSingle = fragments.length === 1;
        const phase = isSingle ? 1 : isLast ? 2 : 1;
        const phaseColor = isLast ? "#34d399" : "#fbbf24";
        const markerId = isLast ? "arr-green" : "arr-amber";
        const flagClass = isLast ? "flag-ack" : "flag-origin";
        const hexWord = `0x${toHex(f.flagsOffset, 4)}`;
        const sliceBytes = fullIpPayload.slice(f.offsetBytes, f.offsetBytes + f.dataLen);

        const rawLayers = [];
        if (f.offsetBytes === 0) {
          // RFC 791: Only Fragment #1 (Offset 0) carries the 8-byte UDP header!
          rawLayers.push({
            id: "udp", cssClass: "layer-udp",
            name: isSingle ? "User Datagram Protocol (UDP)" : "User Datagram Protocol (UDP — Carried in Fragment #1 Only)",
            range: [34, 41],
            fields: [
              { name: "Source Port", value: `54000 (0x${toHex(54000, 4)})`, range: [34, 35], changed: false, desc: "Transmitting UDP port (present only in Fragment #1 at Offset 0)." },
              { name: "Destination Port", value: `5000 (0x${toHex(5000, 4)})`, range: [36, 37], changed: false, desc: "Receiving UDP port (5000)." },
              { name: "Length", value: `${origPayload} bytes (full reassembled UDP datagram)`, range: [38, 39], changed: false, desc: `RFC 768 UDP Length covers the entire ${origPayload}-byte reassembled datagram across all ${fragments.length} fragments.` },
              { name: "Checksum", value: `0x${toHex(fullUdpChecksum, 4)} (Valid over full ${origPayload}B)`, range: [40, 41], changed: false, desc: "RFC 1071 UDP checksum computed over the complete unfragmented datagram; verified by Receiver after IPv4 reassembly." }
            ]
          });
          rawLayers.push({
            id: "data", cssClass: "layer-data",
            name: isSingle ? `UDP Payload (${f.dataLen - 8} Bytes)` : `IPv4 Fragment #1 Data Slice (${f.dataLen - 8}B after 8B UDP hdr)`,
            range: [42, 33 + f.dataLen],
            fields: [
              {
                name: isSingle ? "Intact Payload" : `Fragment #1 / ${fragments.length}`,
                value: `IP payload bytes 8..${f.byteEnd} (${f.dataLen - 8}B UDP data · Total IP ${f.totalLen}B)`,
                range: [42, 33 + f.dataLen], changed: false,
                desc: isSingle
                  ? `Forwarded whole because ${origSize}B ≤ MTU ${mtu}B.`
                  : `Full-size RFC 791 fragment #1: 8B UDP header + ${f.dataLen - 8}B payload = ${f.dataLen}B IP payload (Offset=0, MF=1).`
              }
            ]
          });
        } else {
          // RFC 791: Subsequent fragments (Offset > 0) carry raw IP payload bytes with NO duplicate UDP header!
          rawLayers.push({
            id: "data", cssClass: "layer-data",
            name: `IPv4 Fragment #${f.index} Raw Payload (${f.dataLen}B · No UDP Header)`,
            range: [34, 33 + f.dataLen],
            fields: [
              {
                name: `Fragment #${f.index} / ${fragments.length}`,
                value: `IP payload bytes ${f.offsetBytes}..${f.byteEnd} (${f.dataLen}B · Total IP ${f.totalLen}B)`,
                range: [34, 33 + f.dataLen], changed: false,
                desc: `RFC 791 continuation slice (no L4 header): Offset = ${f.offsetBytes} / 8 = ${f.offsetUnits}, MF = ${f.mf} (${f.mf ? "more fragments follow" : "final fragment — triggers Wireshark & host reassembly!"}).`
              }
            ]
          });
        }

        const frame = buildFrame({
          id: idx + 2, phase, phaseColor, markerId, flagClass, protoLabel: "IPv4",
          hopLabel: "Router R1 → Receiver", linkIndex: 0, dir: "fwd", fromCol: 1, toCol: 2,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.SERVER, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          rawIpProto: 17,
          rawIpPayload: { bytes: sliceBytes, layers: rawLayers },
          ipId, ttl: 63,
          fragFlagsOffset: f.flagsOffset,
          fragFlagsLabel: `${hexWord} (DF=0, MF=${f.mf}, Offset=${f.offsetUnits} → ${f.offsetBytes}B)`,
          fragFlagsDesc: `Bit 13 MF=${f.mf} (${f.mf ? "More Fragments follow" : "Last fragment of ID 0x7777"}). 13-bit Fragment Offset = ${f.offsetUnits} × 8 = byte ${f.offsetBytes} of original payload.`,
          changedFields: isSingle ? ["ttl", "ipChecksum"] : ["totalLen", "fragFlags", "ttl", "ipChecksum"],
          badgeText: isSingle ? `INTACT ${f.totalLen}B` : `FRAG #${f.index} MF=${f.mf}`,
          pillText: isSingle ? `Intact ${f.totalLen}B ✓` : `Frag #${f.index} · ${f.totalLen}B · Off=${f.offsetUnits}`,
          info: isSingle
            ? `No fragmentation (${origSize}B ≤ MTU ${mtu}B) · MF=0 Off=0`
            : `Len=${f.totalLen}B (20+${f.dataLen}) ID=0x7777 MF=${f.mf} Off=${f.offsetUnits} (${f.offsetBytes}..${f.byteEnd})`,
          title: isSingle
            ? `Step 2: Router R1 Forwards ${origSize}B Datagram Intact (No Fragmentation)`
            : isLast
            ? `Step ${idx + 2}: Final Fragment #${f.index}/${fragments.length} (MF=0, Off=${f.offsetUnits}) → Reassembled ${origSize}B ✓`
            : `Step ${idx + 2}: Router R1 Sends Fragment #${f.index}/${fragments.length} (${f.totalLen}B · MF=1, Off=${f.offsetUnits})`,
          desc: isSingle
            ? `Datagram size (${origSize}B) fits inside MTU=${mtu}B. Router R1 only decrements TTL (64→63), recalculates the IPv4 checksum, and forwards it whole.`
            : isLast
            ? `Final full-size fragment carries the remaining ${f.dataLen}B (bytes ${f.offsetBytes}..${f.byteEnd}, Total Length ${f.totalLen}B) with MF=0 and Offset=${f.offsetUnits} (${hexWord}). Receiver & Wireshark match ID=0x7777, verify all ${origPayload}B arrived with zero gaps, and reassemble the original ${origSize}B UDP datagram!`
            : `Router R1 slices ${f.dataLen} real payload bytes (multiple of 8: ${f.dataLen / 8}×8, Total Length ${f.totalLen}B) starting at byte ${f.offsetBytes} (Offset=${f.offsetUnits}), sets MF=1 (bytes 20–21 = ${hexWord}), keeps ID=0x7777, and recalculates the IPv4 header checksum.`
        });
        frame.l2Step = {
          from: "Router R1", to: "Receiver", origSize, origPayload, mtu, maxData,
          fragments, currentFragIdx: idx, receivedBytes: cumBytes, reassembled: isLast
        };
        hops.push(frame);
      });

      const phases = fragments.length === 1
        ? [
            { label: "1. Orig Datagram", startHop: 0, color: "#38bdf8" },
            { label: "2. Forward Intact", startHop: 1, color: "#34d399" }
          ]
        : [
            { label: `1. Orig (${origSize}B)`, startHop: 0, color: "#38bdf8" },
            { label: `2. Split ×${fragments.length} (MTU ${mtu})`, startHop: 1, color: "#fbbf24" },
            { label: "3. MF=0 & Reassemble", startHop: hops.length - 1, color: "#34d399" }
          ];

      return {
        id: "l3-ipv4-frag",
        topology: "l2-lan",
        l2Mode: "ipv4-frag",
        l2Data: { nodes, edges, origSize, mtu, maxData, fragments },
        seqCols,
        subtitle: `L3 IPv4 Lab · ${origSize}B Datagram → MTU ${mtu}B · ${fragments.length} Fragment${fragments.length > 1 ? "s" : ""} (RFC 791)`,
        topoTitle: `IPv4 Fragmentation & Reassembly Lab — ${origSize}B Datagram across MTU ${mtu}B Link`,
        dimmedNodes: [],
        phases,
        hops
      };
    }

    /* Interactive ICMP Traceroute Lab (TTL Hop Discovery · RFC 792) */
    const traceConfig = {
      firewallHop2: false // false = normal 3-hop path, true = Hop 2 drops ICMP (* * *)
    };

    function buildTracerouteProtocol(cfg = traceConfig) {
      const fw = !!cfg.firewallHop2;
      const IP_R1 = IPS.GATEWAY;        // 192.168.1.1
      const IP_R2 = [100, 64, 10, 1];   // 100.64.10.1 (ISP CGNAT/Access)
      const IP_R3 = [198, 51, 100, 2];  // 198.51.100.2 (Core Transit)
      const IP_DST = IPS.SERVER;        // 93.184.216.34

      const nodes = [
        { id: "Your Mac", role: "192.168.1.42", mac: "UDP Probes", x: 78, y: 132, color: "#38bdf8" },
        { id: "R1 Home", role: "192.168.1.1", mac: "Hop 1 Router", x: 222, y: 86, color: "#fbbf24" },
        { id: "R2 ISP", role: "100.64.10.1", mac: fw ? "ICMP Firewall!" : "Hop 2 Router", x: 366, y: 178, color: fw ? "#f43f5e" : "#c084fc" },
        { id: "R3 Core", role: "198.51.100.2", mac: "Hop 3 Router", x: 510, y: 86, color: "#2dd4bf" },
        { id: "Target", role: "93.184.216.34", mac: "example.com", x: 654, y: 132, color: "#34d399" }
      ];
      const edges = [
        { u: "Your Mac", v: "R1 Home", port: "TTL 1" },
        { u: "R1 Home", v: "R2 ISP", port: "TTL 2" },
        { u: "R2 ISP", v: "R3 Core", port: "TTL 3" },
        { u: "R3 Core", v: "Target", port: "TTL 4" }
      ];
      const seqCols = [
        { label: "Your Mac", x: 60, color: "#38bdf8" },
        { label: "R1 Home", x: 176, color: "#fbbf24" },
        { label: "R2 ISP", x: 292, color: fw ? "#f43f5e" : "#c084fc" },
        { label: "R3 Core", x: 408, color: "#2dd4bf" },
        { label: "Target", x: 524, color: "#34d399" }
      ];

      function buildQuotedProbe(probeFrame, origTtl, dstPort) {
        const quotedIp = probeFrame.bytes.slice(14, 34);  // 20B original IPv4 header
        const quotedUdp = probeFrame.bytes.slice(34, 42); // 8B original UDP header
        return buildBinaryPayload([
          {
            name: "Quoted IPv4 Header (20B)",
            value: `Orig TTL=${origTtl}, Src 192.168.1.42 → Dst 93.184.216.34`,
            rawBytes: quotedIp,
            desc: "RFC 792 requires ICMP error replies to quote the original 20-byte IPv4 header so the sender can match the reply to its probe."
          },
          {
            name: "Quoted UDP Header (8B)",
            value: `Orig UDP Dst Port ${dstPort} (Traceroute Probe #${origTtl})`,
            rawBytes: quotedUdp,
            desc: `First 8 bytes of the original UDP datagram (Dst Port ${dstPort}), allowing traceroute to compute exact per-hop RTT.`
          }
        ], "RFC 792 Quoted Original Datagram (28B)");
      }

      const probeSpecs = [
        {
          ttl: 1, port: 33434, targetNode: "R1 Home", targetCol: 1, targetIp: IP_R1, targetIpStr: "192.168.1.1",
          targetMac: MACS.ROUTER_LAN, rtt: "1.2 ms", phase: 0, color: "#fbbf24", marker: "arr-amber",
          isFinal: false, isBlocked: false,
          probeTitle: "Hop 1 Probe: Send UDP Probe (TTL=1, Port 33434)",
          probeDesc: "traceroute sends a UDP probe to 93.184.216.34:33434 with IPv4 TTL=1. R1 Home decrements TTL (1 → 0) and must discard the packet!",
          replyTitle: "Hop 1 Discovered: R1 Home Replies ICMP Time Exceeded (Type 11, Code 0)",
          replyDesc: "Because TTL hit 0, R1 Home (192.168.1.1) returns an RFC 792 ICMP Type 11 Code 0 message quoting the original IPv4+UDP header. Hop 1 RTT = 1.2 ms!"
        },
        {
          ttl: 2, port: 33435, targetNode: "R2 ISP", targetCol: 2, targetIp: IP_R2, targetIpStr: "100.64.10.1",
          targetMac: MACS.ISP, rtt: "8.4 ms", phase: 1, color: fw ? "#f43f5e" : "#c084fc", marker: fw ? "arr-red" : "arr-purple",
          isFinal: false, isBlocked: fw,
          probeTitle: "Hop 2 Probe: Send UDP Probe (TTL=2, Port 33435)",
          probeDesc: "traceroute increments TTL to 2. R1 decrements TTL (2→1) and forwards to R2 ISP, where R2 decrements TTL (1→0).",
          replyTitle: fw
            ? "Hop 2 Silent Firewall: R2 ISP Drops ICMP Reply → * * * Timeout!"
            : "Hop 2 Discovered: R2 ISP Replies ICMP Time Exceeded (Type 11, Code 0)",
          replyDesc: fw
            ? "R2 ISP's firewall suppresses outbound ICMP Time Exceeded replies! traceroute waits, prints '2  * * *', and STILL moves on to TTL=3 — because R2 forwards normal transit packets fine!"
            : "R2 ISP (100.64.10.1) sends ICMP Type 11 Code 0 back to your Mac with a valid RFC 1071 ICMP checksum (no pseudo-header). Hop 2 RTT = 8.4 ms!"
        },
        {
          ttl: 3, port: 33436, targetNode: "R3 Core", targetCol: 3, targetIp: IP_R3, targetIpStr: "198.51.100.2",
          targetMac: MACS.EDGE, rtt: "19.7 ms", phase: 2, color: "#2dd4bf", marker: "arr-teal",
          isFinal: false, isBlocked: false,
          probeTitle: "Hop 3 Probe: Send UDP Probe (TTL=3, Port 33436)",
          probeDesc: fw
            ? "Even though Hop 2 printed '* * *', traceroute sends TTL=3! R1 (3→2) and R2 (2→1) forward the probe right past the firewall to R3 Core (1→0)."
            : "traceroute increments TTL to 3. The probe survives R1 (3→2) and R2 (2→1), then expires at R3 Core (1→0).",
          replyTitle: "Hop 3 Discovered: R3 Core Replies ICMP Time Exceeded (Type 11, Code 0)",
          replyDesc: "R3 Core (198.51.100.2) returns ICMP Type 11 Code 0 (TTL Expired in Transit). Hop 3 RTT = 19.7 ms!"
        },
        {
          ttl: 4, port: 33437, targetNode: "Target", targetCol: 4, targetIp: IP_DST, targetIpStr: "93.184.216.34",
          targetMac: MACS.SERVER, rtt: "28.1 ms", phase: 3, color: "#34d399", marker: "arr-green",
          isFinal: true, isBlocked: false,
          probeTitle: "Hop 4 Probe: Send UDP Probe (TTL=4, Port 33437) → Reaches Target!",
          probeDesc: "With TTL=4, the UDP probe reaches example.com (93.184.216.34) with TTL=1 remaining! No service listens on high UDP port 33437.",
          replyTitle: "Destination Reached: Target Replies ICMP Port Unreachable (Type 3, Code 3) ✓",
          replyDesc: "Because UDP port 33437 is closed, the destination OS sends ICMP Type 3 Code 3 (Port Unreachable) — telling traceroute it has reached the final target and can stop!"
        }
      ];

      const hops = [];
      const tableRows = [];

      probeSpecs.forEach((sp, i) => {
        const probeId = i * 2 + 1;
        const replyId = i * 2 + 2;
        const probePayload = buildUdpAppPayload([
          {
            name: `Traceroute Probe #${sp.ttl}`,
            value: `UDP Dst Port ${sp.port} · Initial IPv4 TTL = ${sp.ttl}`,
            raw: `TRACE_PROBE_TTL=${sp.ttl}`,
            desc: `Unix/macOS traceroute probes unlikely high UDP ports (33434+) with incrementing TTL=${sp.ttl} to provoke ICMP errors from each router.`
          }
        ], `Traceroute UDP Probe (TTL=${sp.ttl})`);

        const probeFrame = buildFrame({
          id: probeId, phase: sp.phase, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-udp", protoLabel: "UDP",
          hopLabel: `Your Mac → ${sp.targetNode}`, linkIndex: 0, dir: "fwd", fromCol: 0, toCol: sp.targetCol,
          srcMac: MACS.CLIENT, dstMac: sp.targetMac, srcIp: IPS.CLIENT, dstIp: IP_DST,
          l4: "udp", srcPort: 55000 + sp.ttl, dstPort: sp.port, ipId: 0x6100 + probeId, ttl: sp.ttl,
          changedFields: sp.ttl > 1 ? ["ttl", "ipChecksum"] : [],
          badgeText: `PROBE TTL=${sp.ttl}`, pillText: `UDP Probe (TTL=${sp.ttl})`,
          info: `5500${sp.ttl} → ${sp.port} IPv4 TTL=${sp.ttl} (Expires at ${sp.targetNode})`,
          l7: probePayload,
          title: sp.probeTitle,
          desc: sp.probeDesc
        });

        const rowsBeforeReply = [
          ...tableRows,
          { hop: sp.ttl, ip: "probing...", rtt: "...", note: `TTL=${sp.ttl} in flight`, state: "probing" }
        ];
        probeFrame.l2Step = {
          from: "Your Mac", to: sp.targetNode, probeTtl: sp.ttl,
          hopRows: rowsBeforeReply,
          statusBanner: `Sending UDP Probe #${sp.ttl} (IPv4 TTL=${sp.ttl}, Dst Port ${sp.port})`
        };
        hops.push(probeFrame);

        // Reply frame (ICMP Type 11 Code 0 OR Type 3 Code 3)
        const quoted = buildQuotedProbe(probeFrame, sp.ttl, sp.port);
        const icmpType = sp.isFinal ? 3 : 11;
        const icmpCode = sp.isFinal ? 3 : 0;
        const replyFrame = buildFrame({
          id: replyId, phase: sp.phase, phaseColor: sp.color, markerId: sp.marker,
          flagClass: sp.isBlocked ? "flag-drop" : sp.isFinal ? "flag-ack" : "flag-ecn",
          protoLabel: "ICMP",
          hopLabel: `${sp.targetNode} → Your Mac`, linkIndex: 0, dir: "fwd", fromCol: sp.targetCol, toCol: 0,
          srcMac: sp.targetMac, dstMac: MACS.CLIENT, srcIp: sp.targetIp, dstIp: IPS.CLIENT,
          l4: "icmp", icmpType, icmpCode, ipId: 0x6100 + replyId, ttl: 64,
          dropped: sp.isBlocked,
          dropReason: sp.isBlocked ? "FIREWALL (* * *)" : null,
          badgeText: sp.isBlocked ? "ICMP BLOCKED" : sp.isFinal ? "PORT UNREACH" : "TIME EXCEED",
          pillText: sp.isBlocked ? "✕ ICMP Dropped (* * *)" : sp.isFinal ? "ICMP T3/C3 Done ✓" : `ICMP T11/C0 (${sp.rtt})`,
          info: sp.isBlocked
            ? `ICMP Type 11 Code 0 dropped by R2 Firewall → traceroute prints * * *`
            : sp.isFinal
            ? `ICMP Type 3 Code 3 (Port Unreachable) from ${sp.targetIpStr} (${sp.rtt})`
            : `ICMP Type 11 Code 0 (TTL Expired) from ${sp.targetIpStr} (${sp.rtt})`,
          l7: quoted,
          title: sp.replyTitle,
          desc: sp.replyDesc
        });

        tableRows.push(
          sp.isBlocked
            ? { hop: sp.ttl, ip: "* * *", rtt: "timeout", note: "ICMP Blocked", state: "timeout" }
            : sp.isFinal
            ? { hop: sp.ttl, ip: sp.targetIpStr, rtt: sp.rtt, note: "Type 3/3 Done ✓", state: "done" }
            : { hop: sp.ttl, ip: sp.targetIpStr, rtt: sp.rtt, note: "Type 11/0 TTL=0", state: "ok" }
        );
        replyFrame.l2Step = {
          from: sp.targetNode, to: "Your Mac", probeTtl: sp.ttl,
          hopRows: [...tableRows],
          statusBanner: sp.isBlocked
            ? `Hop 2 Firewall dropped ICMP Type 11 → * * * (Transit still works!)`
            : sp.isFinal
            ? `ICMP Type 3 Code 3 (Port Unreachable) → Traceroute Complete (4 Hops)!`
            : `ICMP Type 11 Code 0 from ${sp.targetIpStr} · RTT ${sp.rtt}`
        };
        if (sp.isBlocked) replyFrame.dropAt = 0.22;
        hops.push(replyFrame);
      });

      return {
        id: "l3-traceroute",
        topology: "l2-lan",
        l2Mode: "traceroute",
        l2Data: { nodes, edges, firewallHop2: fw },
        seqCols,
        subtitle: `L3 ICMP Lab · RFC 792 Traceroute · ${fw ? "Silent Firewall at Hop 2 (* * *)" : "Normal 4-Hop Internet Path"}`,
        topoTitle: `ICMP Traceroute Lab — TTL=1, 2, 3, 4 Hop Discovery (${fw ? "Hop 2 Firewall * * *" : "Normal Path"})`,
        dimmedNodes: [],
        phases: [
          { label: "1. Hop 1 (TTL=1)", startHop: 0, color: "#fbbf24" },
          { label: fw ? "2. Hop 2 (* * *)" : "2. Hop 2 (TTL=2)", startHop: 2, color: fw ? "#f43f5e" : "#c084fc" },
          { label: "3. Hop 3 (TTL=3)", startHop: 4, color: "#2dd4bf" },
          { label: "4. Target (T3/C3)", startHop: 6, color: "#34d399" }
        ],
        hops
      };
    }

    /* Interactive TCP Congestion Control Lab configuration */
    const ccConfig = {
      algo: "reno",       // "reno" | "tahoe"
      initSsthresh: 8,    // 4..16 MSS
      dupRound: 8,        // 0 = none, or 4..12
      rtoRound: 12,       // 0 = none, or 5..13
      totalRounds: 14
    };

    function buildTcpCongestionProtocol(cfg = ccConfig) {
      const MSS = 1460;
      const rounds = [];
      let cwnd = 1;
      let ssthresh = cfg.initSsthresh;
      let seq = 1001;

      for (let r = 1; r <= cfg.totalRounds; r++) {
        const isDup = cfg.dupRound > 0 && r === cfg.dupRound;
        const isRto = cfg.rtoRound > 0 && r === cfg.rtoRound && !isDup;
        const inSlowStart = cwnd < ssthresh;

        let phaseIdx = inSlowStart ? 0 : 1;
        let phaseColor = inSlowStart ? "#38bdf8" : "#34d399";
        let markerId = inSlowStart ? "arr-blue" : "arr-green";
        let flagClass = inSlowStart ? "flag-syn" : "flag-ack";
        let stateLabel = inSlowStart ? "SLOW START" : "CONGESTION AVOIDANCE";
        let eventType = inSlowStart ? "ss" : "ca";
        let ruleText = inSlowStart
          ? "cwnd doubles each RTT (+1 MSS per ACK)"
          : "AIMD additive increase (+1 MSS per RTT)";
        let badgeText = `RTT ${r} · ${cwnd}M`;
        let pillText = `RTT ${r}: cwnd=${cwnd}`;
        let title = `RTT ${r} (${stateLabel}) · cwnd = ${cwnd} MSS, ssthresh = ${ssthresh} MSS`;
        let desc = "";
        let nextCwnd = cwnd;
        let nextSsthresh = ssthresh;

        if (isDup) {
          nextSsthresh = Math.max(2, Math.floor(cwnd / 2));
          nextCwnd = cfg.algo === "reno" ? nextSsthresh : 1;
          phaseIdx = 2;
          phaseColor = "#c084fc";
          markerId = "arr-purple";
          flagClass = "flag-synack";
          stateLabel = cfg.algo === "reno" ? "FAST RECOVERY (3 DUP ACKs)" : "TAHOE RESET (3 DUP ACKs)";
          eventType = "dup";
          ruleText = cfg.algo === "reno"
            ? `ssthresh=${nextSsthresh}, cwnd halved to ${nextCwnd} MSS`
            : `Tahoe: ssthresh=${nextSsthresh}, cwnd drops to 1 MSS`;
          badgeText = "3 DUP ACKs";
          pillText = cfg.algo === "reno" ? `3 DUP → cwnd=${nextCwnd}` : "3 DUP → cwnd=1";
          title = `RTT ${r} · Triple Duplicate ACK Loss Detected! (${cfg.algo === "reno" ? "TCP Reno Fast Recovery" : "TCP Tahoe Reset"})`;
          desc = cfg.algo === "reno"
            ? `At cwnd = ${cwnd} MSS, the sender receives 3 duplicate ACKs. TCP Reno sets ssthresh = ⌊${cwnd}/2⌋ = ${nextSsthresh} MSS and cuts cwnd in half to ${nextCwnd} MSS (Fast Recovery) instead of collapsing to 1.`
            : `At cwnd = ${cwnd} MSS, the sender receives 3 duplicate ACKs. TCP Tahoe sets ssthresh = ⌊${cwnd}/2⌋ = ${nextSsthresh} MSS and resets cwnd all the way back to 1 MSS (re-entering Slow Start).`;
        } else if (isRto) {
          nextSsthresh = Math.max(2, Math.floor(cwnd / 2));
          nextCwnd = 1;
          phaseIdx = 3;
          phaseColor = "#f43f5e";
          markerId = "arr-red";
          flagClass = "flag-drop";
          stateLabel = "TIMEOUT (RTO)";
          eventType = "rto";
          ruleText = `Timeout: ssthresh=${nextSsthresh}, cwnd resets to 1 MSS`;
          badgeText = "TIMEOUT";
          pillText = "✕ RTO TIMEOUT";
          title = `RTT ${r} · Retransmission Timeout (RTO) — Severe Congestion!`;
          desc = `No ACK arrived before RTO expired at cwnd = ${cwnd} MSS! Both TCP Reno and Tahoe treat a timeout as severe congestion: ssthresh = ⌊${cwnd}/2⌋ = ${nextSsthresh} MSS and cwnd collapses to 1 MSS.`;
        } else if (inSlowStart) {
          nextCwnd = Math.min(cwnd * 2, ssthresh);
          desc = `Slow Start: sender transmits ${cwnd} segment${cwnd > 1 ? "s" : ""} (${(cwnd * MSS).toLocaleString()} B). Every ACK increments cwnd by 1 MSS, growing cwnd exponentially (${cwnd} → ${nextCwnd} MSS) until hitting ssthresh (${ssthresh} MSS).`;
        } else {
          nextCwnd = cwnd + 1;
          desc = `Congestion Avoidance (AIMD): cwnd (${cwnd} MSS) ≥ ssthresh (${ssthresh} MSS), so the sender probes cautiously with linear growth (+1 MSS per full RTT: ${cwnd} → ${nextCwnd} MSS).`;
        }

        const payload = buildUdpAppPayload([
          {
            name: "Congestion State",
            value: `${cfg.algo.toUpperCase()} · ${stateLabel}`,
            raw: `CC=${cfg.algo.toUpperCase()} RTT=${String(r).padStart(2, "0")} `,
            desc: `Active algorithm (${cfg.algo.toUpperCase()}) and congestion phase at transmission round ${r}.`
          },
          {
            name: "Window Telemetry",
            value: `cwnd=${cwnd} MSS (${cwnd * MSS} B), ssthresh=${ssthresh} MSS`,
            raw: `CWND=${cwnd} SSTH=${ssthresh}`,
            desc: `Sender may keep up to ${cwnd} MSS (${(cwnd * MSS).toLocaleString()} bytes) in flight during RTT ${r}.`
          }
        ], `TCP Congestion Lab — RTT ${r} (Representative Sample · cwnd=${cwnd} MSS)`, {
          simulated: true,
          badgeLabel: "Representative Sample",
          simulatedNote: `Representative sample frame: stands in for an entire burst of ${cwnd} MSS (${(cwnd * MSS).toLocaleString()} B) during RTT ${r}. Because intervening segments in the burst are not emitted individually, TCP Seq advances by cwnd×MSS per round (Wireshark flags uncaptured segments).`
        });

        const frame = buildFrame({
          id: r,
          phase: phaseIdx,
          phaseColor,
          markerId,
          flagClass,
          protoLabel: "TCP-CC",
          hopLabel: isRto ? "Sender ✕ Receiver (RTO)" : isDup ? "Receiver → Sender (3 Dup)" : `Sender → Receiver (×${cwnd})`,
          linkIndex: 0,
          dir: isDup ? "rev" : "fwd",
          fromCol: isDup ? 1 : 0,
          toCol: isDup ? 0 : 1,
          srcMac: isDup ? MACS.SERVER : MACS.CLIENT,
          dstMac: isDup ? MACS.CLIENT : MACS.SERVER,
          srcIp: isDup ? IPS.SERVER : IPS.CLIENT,
          dstIp: isDup ? IPS.CLIENT : IPS.SERVER,
          l4: "tcp",
          srcPort: isDup ? 443 : 51234,
          dstPort: isDup ? 51234 : 443,
          ipId: 0x4c00 + r,
          ttl: 64,
          seq,
          ack: 5001 + (r - 1) * 100,
          tcpFlags: isDup ? 0x10 : 0x18,
          badgeText,
          pillText,
          info: `cwnd=${cwnd} ssthresh=${ssthresh} [${stateLabel}]`,
          l7: payload,
          dropped: isRto,
          dropReason: isRto ? "RTO TIMEOUT" : null,
          title,
          desc
        });

        frame.ccMeta = {
          round: r,
          cwnd,
          ssthresh,
          nextCwnd,
          nextSsthresh,
          stateLabel,
          ruleText,
          eventType,
          algo: cfg.algo
        };

        rounds.push(frame);
        seq += cwnd * MSS;
        cwnd = nextCwnd;
        ssthresh = nextSsthresh;
      }

      // Dynamic phase buttons matching whichever phases occur in the current configuration
      const phaseDefs = [
        { idx: 0, label: "Slow Start", color: "#38bdf8" },
        { idx: 1, label: "Cong. Avoid", color: "#34d399" },
        { idx: 2, label: "3 Dup ACKs", color: "#c084fc" },
        { idx: 3, label: "Timeout (RTO)", color: "#f43f5e" }
      ];
      const phases = [];
      for (const pd of phaseDefs) {
        const firstIdx = rounds.findIndex(h => h.phase === pd.idx);
        if (firstIdx !== -1) phases.push({ label: pd.label, startHop: firstIdx, color: pd.color, phaseId: pd.idx });
      }
      // Keep timeline markers & jump pills strictly chronological even if RTO precedes 3 Dup ACKs
      phases.sort((a, b) => a.startHop - b.startHop);
      // Remap phase indices on hops so phase pill highlighting stays 1:1
      rounds.forEach(h => {
        const mapped = phases.findIndex(p => p.phaseId === h.phase);
        h.phase = mapped >= 0 ? mapped : 0;
      });

      return {
        id: "tcp-congestion",
        topology: "tcp-cc",
        subtitle: `Interactive Lab · ${cfg.algo === "reno" ? "TCP Reno" : "TCP Tahoe"} · Init ssthresh=${cfg.initSsthresh} · ${cfg.totalRounds} RTTs (1 representative sample frame per round)`,
        topoTitle: `TCP Congestion Control Lab (${cfg.algo === "reno" ? "TCP Reno" : "TCP Tahoe"}) — Adjust Parameters Above to Simulate Live`,
        dimmedNodes: [],
        phases,
        hops: rounds
      };
    }

    function buildTcpHandshakeProtocol() {
      const hops = [
        ...buildThreeHopTrip({
          startId: 1, direction: "out", targetNode: "server", phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue",
          flagClass: "flag-syn", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1a01, seq: 1000, ack: 0, tcpFlags: 0x02, badgeText: "SYN", pillText: "SYN",
          info: "51234 → 443 [SYN] Seq=1000", titlePrefix: "Phase 1 (SYN)",
          descBase: "Client enters SYN_SENT and transmits a SYN segment (Seq=1000) to initiate the TCP handshake."
        }),
        ...buildThreeHopTrip({
          startId: 4, direction: "in", targetNode: "server", phase: 1, phaseColor: "#c084fc", markerId: "arr-purple",
          flagClass: "flag-synack", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x7b01, seq: 5000, ack: 1001, tcpFlags: 0x12, badgeText: "SYN, ACK", pillText: "SYN-ACK",
          info: "443 → 51234 [SYN, ACK] Seq=5000 Ack=1001", titlePrefix: "Phase 2 (SYN-ACK)",
          descBase: "Server transitions to SYN_RCVD, proposes ISN=5000, and acknowledges Client's SYN (Ack=1001)."
        }),
        ...buildThreeHopTrip({
          startId: 7, direction: "out", targetNode: "server", phase: 2, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1a02, seq: 1001, ack: 5001, tcpFlags: 0x10, badgeText: "ACK", pillText: "ACK",
          info: "51234 → 443 [ACK] Seq=1001 Ack=5001", titlePrefix: "Phase 3 (ACK)",
          descBase: "Client enters ESTABLISHED and sends the final ACK (Ack=5001) to complete the 3-way handshake."
        })
      ];

      return {
        id: "tcp-handshake",
        topology: "4node",
        subtitle: "4-Node Topology · 9 Hops · Ethernet / IPv4 / TCP",
        topoTitle: "4-Node Network Topology · Client → Router → Internet → HTTPS Server",
        dimmedNodes: [],
        phases: [
          { label: "SYN", startHop: 0, color: "#38bdf8" },
          { label: "SYN-ACK", startHop: 3, color: "#c084fc" },
          { label: "ACK", startHop: 6, color: "#34d399" }
        ],
        hops
      };
    }


    function buildTcpTeardownProtocol() {
      const hops = [
        ...buildThreeHopTrip({
          startId: 1, direction: "out", targetNode: "server", phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue",
          flagClass: "flag-syn", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1d01, seq: 2048, ack: 8192, tcpFlags: 0x11, badgeText: "FIN, ACK", pillText: "FIN (Client)",
          info: "51234 → 443 [FIN, ACK] Seq=2048 Ack=8192 (Active Close)",
          titlePrefix: "Phase 1 (Active Close: Client FIN)",
          descBase: "Client has no more data to send, enters FIN_WAIT_1, and transmits [FIN, ACK] (Seq=2048). Note that FIN consumes 1 sequence number."
        }),
        ...buildThreeHopTrip({
          startId: 4, direction: "in", targetNode: "server", phase: 1, phaseColor: "#c084fc", markerId: "arr-purple",
          flagClass: "flag-synack", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x7d01, seq: 8192, ack: 2049, tcpFlags: 0x10, badgeText: "ACK 2049", pillText: "ACK (Half-Close)",
          info: "443 → 51234 [ACK] Seq=8192 Ack=2049 (CLOSE_WAIT)",
          titlePrefix: "Phase 2 (Half-Close: Server ACK)",
          descBase: "Server acknowledges Client's FIN (Ack=2049) and enters CLOSE_WAIT while flushing any remaining response data. On receipt, Client enters FIN_WAIT_2."
        }),
        ...buildThreeHopTrip({
          startId: 7, direction: "in", targetNode: "server", phase: 2, phaseColor: "#fbbf24", markerId: "arr-amber",
          flagClass: "flag-origin", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x7d02, seq: 8192, ack: 2049, tcpFlags: 0x11, badgeText: "FIN, ACK", pillText: "FIN (Server)",
          info: "443 → 51234 [FIN, ACK] Seq=8192 Ack=2049 (LAST_ACK)",
          titlePrefix: "Phase 3 (Passive Close: Server FIN)",
          descBase: "Server finishes closing its application socket, enters LAST_ACK, and sends its own [FIN, ACK] (Seq=8192) to close the reverse direction."
        }),
        ...buildThreeHopTrip({
          startId: 10, direction: "out", targetNode: "server", phase: 3, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1d02, seq: 2049, ack: 8193, tcpFlags: 0x10, badgeText: "FINAL ACK", pillText: "ACK → TIME_WAIT",
          info: "51234 → 443 [ACK] Seq=2049 Ack=8193 (TIME_WAIT 2MSL)",
          titlePrefix: "Phase 4 (TIME_WAIT 2MSL & CLOSED)",
          descBase: "Client replies with final ACK (Ack=8193) and enters TIME_WAIT for 2×MSL (protecting against a lost final ACK or delayed duplicate packets). Server receives it and enters CLOSED."
        })
      ];

      return {
        id: "tcp-teardown",
        topology: "4node",
        subtitle: "4-Node Topology · 12 Hops · TCP 4-Way Teardown (FIN_WAIT_1 → FIN_WAIT_2 → TIME_WAIT 2MSL)",
        topoTitle: "TCP 4-Way Teardown (Graceful Close) · Active Close vs Passive Close & TIME_WAIT",
        dimmedNodes: [],
        phases: [
          { label: "1. Client FIN", startHop: 0, color: "#38bdf8" },
          { label: "2. Server ACK", startHop: 3, color: "#c084fc" },
          { label: "3. Server FIN", startHop: 6, color: "#fbbf24" },
          { label: "4. TIME_WAIT", startHop: 9, color: "#34d399" }
        ],
        hops
      };
    }

    function buildTls13HandshakeProtocol() {
      const tlsSimOpts = {
        simulated: true,
        simulatedNote: "Simulated payload: readable placeholder text inside byte-accurate Ethernet/IPv4/TCP headers — Wireshark decodes L2–L4, not binary RFC 8446 TLS records."
      };
      const clientHello = buildUdpAppPayload([
        { name: "TLS Record", value: "Handshake (0x16) · TLS 1.3 (0x0304)", raw: "TLS1.3:ClientHello ", desc: "TLS 1.3 ClientHello sent immediately after TCP handshake — includes cipher suites and key share in the very first flight (simulated payload)." },
        { name: "Key Share (ECDHE)", value: "X25519 Ephemeral PubKey (32B)", raw: "KeyShare=X25519_PUB_C", desc: "By guessing X25519 up front, TLS 1.3 eliminates an entire round trip compared to TLS 1.2 (1-RTT total!)." }
      ], "TLS 1.3 Record — ClientHello (Simulated Payload)", tlsSimOpts);

      const serverHello = buildUdpAppPayload([
        { name: "TLS Record", value: "ServerHello + EncryptedExtensions", raw: "TLS1.3:ServerHello ", desc: "Server selects TLS_AES_128_GCM_SHA256, returns its X25519 KeyShare, and immediately derives handshake keys (simulated payload)." },
        { name: "Encrypted Auth", value: "{Certificate, CertVerify, Finished}", raw: "ENC[Cert+Verify+Fin]", desc: "Unlike TLS 1.2, the server's Certificate and Finished MAC are already encrypted inside the same 1-RTT flight!" }
      ], "TLS 1.3 Record — ServerHello + Encrypted Flight (Simulated Payload)", tlsSimOpts);

      const clientFinished = buildUdpAppPayload([
        { name: "Handshake Finish", value: "{Client Finished MAC}", raw: "TLS1.3:ClientFin ", desc: "Client verifies server certificate, derives traffic keys, and sends encrypted Finished MAC (simulated payload)." },
        { name: "Encrypted App Data", value: "AEAD(GET /index.html HTTP/2)", raw: "AEAD_GCM[GET /]", desc: "Client piggybacks its first encrypted HTTPS request right behind Finished — achieving true 1-RTT HTTPS!" }
      ], "TLS 1.3 Record — Finished + Application Data (Simulated Payload)", tlsSimOpts);

      const tlsClientNext = 1001 + clientHello.bytes.length;
      const tlsServerNext = 5001 + serverHello.bytes.length;

      const hops = [
        ...buildThreeHopTrip({
          startId: 1, direction: "out", targetNode: "server", phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue",
          flagClass: "flag-syn", protoLabel: "TLS 1.3", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1e01, seq: 1001, ack: 5001, tcpFlags: 0x18, badgeText: "ClientHello", pillText: "ClientHello (X25519)",
          info: "TLS 1.3 ClientHello + KeyShare (X25519)", l7: clientHello,
          titlePrefix: "Phase 1 (ClientHello + KeyShare)",
          descBase: "Client proposes TLS 1.3 cipher suites and sends its ephemeral X25519 public key share in flight 1."
        }),
        ...buildThreeHopTrip({
          startId: 4, direction: "in", targetNode: "server", phase: 1, phaseColor: "#c084fc", markerId: "arr-purple",
          flagClass: "flag-synack", protoLabel: "TLS 1.3", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x7e01, seq: 5001, ack: tlsClientNext, tcpFlags: 0x18, badgeText: "ServerHello+", pillText: "ServerHello + {Cert,Fin}",
          info: "ServerHello (X25519) + Encrypted {Cert, Verify, Finished}", l7: serverHello,
          titlePrefix: "Phase 2 (ServerHello + Encrypted Auth)",
          descBase: "Server computes the ECDHE shared secret, sends ServerHello + its X25519 share, and encrypts its Certificate + Finished in the same flight!"
        }),
        ...buildThreeHopTrip({
          startId: 7, direction: "out", targetNode: "server", phase: 2, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "TLS 1.3", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1e02, seq: tlsClientNext, ack: tlsServerNext, tcpFlags: 0x18, badgeText: "Fin + AppData", pillText: "{Finished + GET /}",
          info: "Encrypted {Finished} + AEAD Application Data (1-RTT Complete!)", l7: clientFinished,
          titlePrefix: "Phase 3 (1-RTT Complete + Encrypted HTTP)",
          descBase: "Client verifies the certificate and sends {Finished} alongside encrypted HTTP application data — full forward-secret HTTPS in just 1 RTT!"
        })
      ];

      return {
        id: "tls-handshake",
        topology: "4node",
        subtitle: "4-Node Topology · 9 Hops · TLS 1.3 (RFC 8446) 1-RTT Handshake with X25519 & Encrypted Cert",
        topoTitle: "TLS 1.3 Handshake (1-RTT HTTPS) · ECDHE Key Share, Encrypted Certificate & AEAD Data",
        dimmedNodes: [],
        phases: [
          { label: "1. ClientHello", startHop: 0, color: "#38bdf8" },
          { label: "2. ServerHello+{Cert}", startHop: 3, color: "#c084fc" },
          { label: "3. Fin + AppData", startHop: 6, color: "#34d399" }
        ],
        hops
      };
    }

    function buildTcpRetransmitProtocol() {
      const seg1Data = buildUdpAppPayload([
        { name: "Chunk Tag", value: "\"CHUNK=01/02 \"", raw: "CHUNK=01/02 ", desc: "12 bytes of reliable stream data (Seq=1001..1012)." }
      ], "TCP Application Data (12 Bytes)");
      const seg2Data = buildUdpAppPayload([
        { name: "Chunk Tag", value: "\"CHUNK=02/02 \"", raw: "CHUNK=02/02 ", desc: "12 bytes of reliable stream data (Seq=1013..1024). Retransmitted automatically if lost!" }
      ], "TCP Application Data (12 Bytes)");

      const hops = [
        // Phase 0: Segment #1 Delivered (Hops 1..3)
        ...buildThreeHopTrip({
          startId: 1, direction: "out", targetNode: "server", phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue",
          flagClass: "flag-syn", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1c01, seq: 1001, ack: 5001, tcpFlags: 0x18, badgeText: "SEG #1", pillText: "SEG #1 (12B)",
          info: "51234 → 443 [PSH, ACK] Seq=1001 Len=12", l7: seg1Data,
          titlePrefix: "Phase 1 (Segment #1)",
          descBase: "On an ESTABLISHED connection, Client sends 12 bytes (Seq=1001) and arms its RTO timer while awaiting Ack=1013."
        }),
        // Phase 1: ACK #1 (Hops 4..6)
        ...buildThreeHopTrip({
          startId: 4, direction: "in", targetNode: "server", phase: 1, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x7c01, seq: 5001, ack: 1013, tcpFlags: 0x10, badgeText: "ACK 1013", pillText: "ACK=1013",
          info: "443 → 51234 [ACK] Seq=5001 Ack=1013",
          titlePrefix: "Phase 2 (ACK #1)",
          descBase: "Server receives Seq=1001..1012 intact and replies with cumulative Ack=1013 (1001 + 12)."
        }),
        // Phase 2: Segment #2 Dropped in Transit (Hops 7..9)
        ...buildThreeHopTrip({
          startId: 7, direction: "out", targetNode: "server", phase: 2, phaseColor: "#c084fc", markerId: "arr-purple",
          flagClass: "flag-synack", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1c02, seq: 1013, ack: 5001, tcpFlags: 0x18, badgeText: "SEG #2", pillText: "SEG #2 (12B)",
          info: "51234 → 443 [PSH, ACK] Seq=1013 Len=12", l7: seg2Data, dropLastHop: true,
          titlePrefix: "Phase 3 (Segment #2 Lost)",
          descBase: "Client transmits Segment #2 (Seq=1013, Len=12) and starts its Retransmission Timeout (RTO) timer."
        }),
        // Phase 3: RTO Expires -> TCP Retransmission (Hops 10..12)
        ...buildThreeHopTrip({
          startId: 10, direction: "out", targetNode: "server", phase: 3, phaseColor: "#fbbf24", markerId: "arr-amber",
          flagClass: "flag-retrans", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1c03, seq: 1013, ack: 5001, tcpFlags: 0x18, badgeText: "RETRANS", pillText: "RETRANSMIT #2",
          info: "51234 → 443 [PSH, ACK] Seq=1013 Len=12 (RTO Retransmit)", l7: seg2Data,
          titlePrefix: "Phase 4 (RTO Retransmission)",
          descBase: "No Ack=1025 arrived before RTO expired! TCP automatically retransmits the exact same Segment #2 (Seq=1013) from its send buffer."
        }),
        // Phase 4: Final ACK #2 (Hops 13..15)
        ...buildThreeHopTrip({
          startId: 13, direction: "in", targetNode: "server", phase: 4, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "TCP", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x7c02, seq: 5001, ack: 1025, tcpFlags: 0x10, badgeText: "ACK 1025", pillText: "ACK=1025",
          info: "443 → 51234 [ACK] Seq=5001 Ack=1025 (All Delivered!)",
          titlePrefix: "Phase 5 (Final ACK)",
          descBase: "Server receives the retransmitted Segment #2 and sends Ack=1025 (1013 + 12). Every byte is delivered reliably and in order!"
        })
      ];

      return {
        id: "tcp-retransmit",
        topology: "4node",
        subtitle: "4-Node Topology · 15 Hops · TCP Sequence Numbers, RTO Timeout & Automatic Retransmission",
        topoTitle: "TCP Reliable Delivery: Packet Loss & Retransmission · Contrast with Best-Effort UDP",
        dimmedNodes: [],
        phases: [
          { label: "1. Seg #1", startHop: 0, color: "#38bdf8" },
          { label: "2. ACK 1013", startHop: 3, color: "#34d399" },
          { label: "3. Seg #2 (LOST)", startHop: 6, color: "#f43f5e" },
          { label: "4. Retransmit", startHop: 9, color: "#fbbf24" },
          { label: "5. ACK 1025", startHop: 12, color: "#34d399" }
        ],
        hops
      };
    }

    function buildUdpExchangeProtocol() {
      const reqPayload = buildUdpAppPayload([
        { name: "App Header", value: "PING id=0001 ", raw: "PING id=0001 ", desc: "Application-layer tag (UDP itself has no sequence numbers or handshake)." },
        { name: "Message Body", value: "\"Hello UDP!\"", raw: "Hello UDP!", desc: "Payload sent immediately in the very first packet with 0 RTT connection setup." }
      ]);
      const repPayload = buildUdpAppPayload([
        { name: "App Header", value: "PONG id=0001 ", raw: "PONG id=0001 ", desc: "Stateless UDP server replies directly to the source IP/port in the incoming datagram." },
        { name: "Message Body", value: "\"OK:Hello UDP!\"", raw: "OK:Hello UDP!", desc: "Application reply payload encapsulated inside an 8-byte UDP header." }
      ]);

      const hops = [
        ...buildThreeHopTrip({
          startId: 1, direction: "out", targetNode: "server", phase: 0, phaseColor: "#a78bfa", markerId: "arr-violet",
          flagClass: "flag-udp", protoLabel: "UDP", l4: "udp", clientPort: 54321, targetPort: 5000,
          ipId: 0x2a01, badgeText: "UDP REQ", pillText: "UDP DATAGRAM",
          info: "54321 → 5000 Len=23 (No Handshake!)", l7: reqPayload,
          titlePrefix: "Phase 1 (UDP Request)",
          descBase: "Without any handshake, the Client immediately encapsulates its application payload inside an 8-byte UDP header (bytes 34–41) and transmits it."
        }),
        ...buildThreeHopTrip({
          startId: 4, direction: "in", targetNode: "server", phase: 1, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "UDP", l4: "udp", clientPort: 54321, targetPort: 5000,
          ipId: 0x2a02, badgeText: "UDP REP", pillText: "UDP REPLY",
          info: "5000 → 54321 Len=26 (Stateless Reply)", l7: repPayload,
          titlePrefix: "Phase 2 (UDP Reply)",
          descBase: "The stateless UDP Server receives the datagram on port 5000 and immediately replies to 203.0.113.5:54321—completing the entire exchange in just 1 RTT (6 hops)!"
        })
      ];

      return {
        id: "udp-exchange",
        topology: "4node",
        transportMode: "udp",
        subtitle: "4-Node Topology · 6 Hops · Connectionless 8-Byte UDP Header (0 Handshake Overhead)",
        topoTitle: "UDP Protocol: Connectionless Datagram Exchange · Client → Router → Internet → UDP Server",
        dimmedNodes: [],
        phases: [
          { label: "1. UDP Request (1–3)", startHop: 0, color: "#a78bfa" },
          { label: "2. UDP Reply (4–6)", startHop: 3, color: "#34d399" }
        ],
        hops
      };
    }

    function buildUdpLossProtocol() {
      const p1 = buildUdpAppPayload([
        { name: "Stream Seq", value: "FRAME=01/03 ", raw: "FRAME=01/03 ", desc: "Application-level frame tag (UDP itself does not track packet ordering)." },
        { name: "Media Chunk", value: "[Audio/Video #1]", raw: "AudioVideoChunk01", desc: "Real-time media payload where low latency matters more than guaranteed delivery." }
      ]);
      const p2 = buildUdpAppPayload([
        { name: "Stream Seq", value: "FRAME=02/03 ", raw: "FRAME=02/03 ", desc: "Second datagram in the stream—will be lost to backbone congestion." },
        { name: "Media Chunk", value: "[Audio/Video #2]", raw: "AudioVideoChunk02", desc: "Dropped in transit; UDP will NOT detect or retransmit this lost datagram." }
      ]);
      const p3 = buildUdpAppPayload([
        { name: "Stream Seq", value: "FRAME=03/03 ", raw: "FRAME=03/03 ", desc: "Third datagram sent immediately without waiting for any ACK of Frame #2." },
        { name: "Media Chunk", value: "[Audio/Video #3]", raw: "AudioVideoChunk03", desc: "Arrives at UDP Server leaving a gap (#1, #3 received; #2 permanently lost)." }
      ]);

      const hops = [
        ...buildThreeHopTrip({
          startId: 1, direction: "out", targetNode: "server", phase: 0, phaseColor: "#a78bfa", markerId: "arr-violet",
          flagClass: "flag-udp", protoLabel: "UDP", l4: "udp", clientPort: 54321, targetPort: 5000,
          ipId: 0x3b01, badgeText: "DGRAM #1", pillText: "DGRAM #1",
          info: "54321 → 5000 Len=29 [FRAME=01/03]", l7: p1,
          titlePrefix: "Datagram #1 (Delivered)",
          descBase: "Client blasts UDP Datagram #1 (Frame 1/3) immediately without a handshake or waiting for acknowledgments."
        }),
        ...buildThreeHopTrip({
          startId: 4, direction: "out", targetNode: "server", phase: 1, phaseColor: "#fbbf24", markerId: "arr-amber",
          flagClass: "flag-origin", protoLabel: "UDP", l4: "udp", clientPort: 54321, targetPort: 5000,
          ipId: 0x3b02, badgeText: "DGRAM #2", pillText: "DGRAM #2",
          info: "54321 → 5000 Len=29 [FRAME=02/03]", l7: p2, dropLastHop: true,
          titlePrefix: "Datagram #2 (Congestion Drop)",
          descBase: "Client immediately sends UDP Datagram #2 (Frame 2/3) without waiting for any feedback from Datagram #1."
        }),
        ...buildThreeHopTrip({
          startId: 7, direction: "out", targetNode: "server", phase: 2, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "UDP", l4: "udp", clientPort: 54321, targetPort: 5000,
          ipId: 0x3b03, badgeText: "DGRAM #3", pillText: "DGRAM #3",
          info: "54321 → 5000 Len=29 [FRAME=03/03]", l7: p3,
          titlePrefix: "Datagram #3 (No Retransmission)",
          descBase: "Unaware that Datagram #2 was dropped, Client keeps streaming Datagram #3. The UDP Server receives #1 and #3 with no retransmission delay."
        })
      ];

      return {
        id: "udp-loss",
        topology: "4node",
        transportMode: "udp",
        subtitle: "4-Node Topology · 9 Hops · Best-Effort Unreliable UDP Stream (Drop Without Retransmit)",
        topoTitle: "UDP Protocol: Best-Effort Stream & Packet Loss · No ACKs, No Retransmission",
        dimmedNodes: [],
        phases: [
          { label: "1. DGRAM #1 (OK)", startHop: 0, color: "#a78bfa" },
          { label: "2. DGRAM #2 (LOST)", startHop: 3, color: "#f43f5e" },
          { label: "3. DGRAM #3 (OK)", startHop: 6, color: "#34d399" }
        ],
        hops
      };
    }

    function buildUdpCorruptProtocol() {
      const p1 = buildBinaryPayload([
        {
          name: "Binary Word #1",
          value: "00000000 00001010 (bin 1010 · 0x000A)",
          rawBytes: [0x00, 0x0a],
          desc: "16-bit binary value 1010₂ (0x000A, decimal 10) included in the RFC 1071 UDP checksum."
        },
        {
          name: "Binary Word #2",
          value: "00000000 00001100 (bin 1100 · 0x000C)",
          rawBytes: [0x00, 0x0c],
          desc: "16-bit binary value 1100₂ (0x000C, decimal 12). Arrives intact with a valid UDP checksum."
        }
      ]);
      const p2 = buildBinaryPayload([
        {
          name: "Binary Word #1",
          value: "00000000 00001010 (bin 1010 · 0x000A)",
          rawBytes: [0x00, 0x0a],
          desc: "16-bit binary value 1010₂ (0x000A) sent cleanly by the Client."
        },
        {
          name: "Binary Word #2",
          value: "00000000 00001010 (bin 1010 · 0x000A)",
          rawBytes: [0x00, 0x0a],
          desc: "16-bit binary value 1010₂ (0x000A) sent by Client—will flip to 1001₂ (0x0009) on the backbone!"
        }
      ]);

      const bitFlipSpec = {
        l7RelIndex: 3, // Byte 45 in the Ethernet frame: 0x0A (00001010) XOR 0x03 -> 0x09 (00001001)
        xorMask: 0x03,
        fieldName: "Binary Word #2",
        pillText: "✕ 1001 BAD CHK",
        corruptedValue: "00000000 00001001 (0x0009 · flipped 1010 → 1001!)",
        corruptedDesc: "CORRUPTED IN TRANSIT! Byte 45 flipped from 00001010 (1010₂ / 0x0A) to 00001001 (1001₂ / 0x09) without updating the UDP checksum.",
        hopDesc: "Line noise corrupted byte 45 on the backbone, flipping binary 00001010 (1010₂ / 0x0A) into 00001001 (1001₂ / 0x09). When the UDP Server recomputes the 16-bit RFC 1071 checksum, the sum is off by 1 and fails—so UDP silently discards the datagram!"
      };

      const hops = [
        ...buildThreeHopTrip({
          startId: 1, direction: "out", targetNode: "server", phase: 0, phaseColor: "#a78bfa", markerId: "arr-violet",
          flagClass: "flag-udp", protoLabel: "UDP", l4: "udp", clientPort: 54321, targetPort: 5000,
          ipId: 0x3c01, badgeText: "VALID #1", pillText: "BIN 1010",
          info: "54321 → 5000 Len=12 [1010 / 1100] (Chk Valid)", l7: p1,
          titlePrefix: "Phase 1 (Valid Binary Datagram #1)",
          descBase: "Client sends raw binary words 1010₂ (0x000A) and 1100₂ (0x000C) with a valid 16-bit RFC 1071 checksum. The server verifies the checksum and accepts the data."
        }),
        ...buildThreeHopTrip({
          startId: 4, direction: "out", targetNode: "server", phase: 1, phaseColor: "#fbbf24", markerId: "arr-amber",
          flagClass: "flag-origin", protoLabel: "UDP", l4: "udp", clientPort: 54321, targetPort: 5000,
          ipId: 0x3c02, badgeText: "DGRAM #2", pillText: "BIN 1010",
          info: "54321 → 5000 Len=12 [1010 / 1010]", l7: p2, corruptLastHop: bitFlipSpec,
          titlePrefix: "Phase 2 (Corrupted Binary Datagram #2)",
          descBase: "Client sends binary payload 1010₂ (0x000A) with a valid UDP checksum, unaware that noise on the backbone will flip 1010₂ into 1001₂ (0x0009)."
        })
      ];

      return {
        id: "udp-corrupt",
        topology: "4node",
        transportMode: "udp",
        subtitle: "4-Node Topology · 6 Hops · Raw Binary Payload (1010₂ → 1001₂) & UDP Checksum Failure",
        topoTitle: "UDP Checksum Error: Binary 1010 → 1001 Bit-Flip → Checksum Fails → Silent Discard",
        dimmedNodes: [],
        phases: [
          { label: "1. Valid 1010₂ (1–3)", startHop: 0, color: "#a78bfa" },
          { label: "2. Flip 1010→1001 (4–6)", startHop: 3, color: "#f43f5e" }
        ],
        hops
      };
    }

    function buildDnsIteratedProtocol() {
      const domain = "gaia.cs.umass.edu";
      const qStub = buildDnsPayload({ txId: 0x1001, isResponse: false, rd: true, domain });
      const qIter1 = buildDnsPayload({ txId: 0x2001, isResponse: false, rd: false, domain });
      const rRoot = buildDnsPayload({
        txId: 0x2001, isResponse: true, rd: false, domain,
        authority: { zone: "edu", nsHost: "a.edu-servers.net", ttl: 172800 },
        additional: { host: "a.edu-servers.net", ip: IPS.TLD_DNS, ttl: 172800 }
      });
      const qIter2 = buildDnsPayload({ txId: 0x2002, isResponse: false, rd: false, domain });
      const rTld = buildDnsPayload({
        txId: 0x2002, isResponse: true, rd: false, domain,
        authority: { zone: "cs.umass.edu", nsHost: "dns.cs.umass.edu", ttl: 172800 },
        additional: { host: "dns.cs.umass.edu", ip: IPS.AUTH_DNS, ttl: 172800 }
      });
      const qIter3 = buildDnsPayload({ txId: 0x2003, isResponse: false, rd: false, domain });
      const rAuth = buildDnsPayload({
        txId: 0x2003, isResponse: true, rd: false, aa: true, domain, answerIp: IPS.GAIA_IP, dnsTtl: 3600
      });
      const rFinal = buildDnsPayload({
        txId: 0x1001, isResponse: true, rd: true, ra: true, domain, answerIp: IPS.GAIA_IP, dnsTtl: 3600
      });

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "DNS",
          hopLabel: "Host → Local DNS", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.NYU_HOST, dstMac: MACS.NYU_DNS, srcIp: IPS.NYU_HOST, dstIp: IPS.NYU_DNS,
          l4: "udp", srcPort: 54001, dstPort: 53, ipId: 0x3101, ttl: 64,
          badgeText: "1. Query", pillText: "1. QUERY (RD=1)", info: "Query A gaia.cs.umass.edu (RD=1)", l7: qStub,
          title: "Step 1: Requesting Host → Local DNS (dns.nyu.edu)",
          desc: "Host at engineering.nyu.edu asks its configured Local DNS server (dns.nyu.edu) for the IPv4 address of gaia.cs.umass.edu with RD=1."
        }),
        buildFrame({
          id: 2, phase: 1, phaseColor: "#f59e0b", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "DNS",
          hopLabel: "Local DNS → Root", linkIndex: 1, dir: "fwd", fromCol: 1, toCol: 2,
          srcMac: MACS.NYU_DNS, dstMac: MACS.ROOT_DNS, srcIp: IPS.NYU_DNS, dstIp: IPS.ROOT_DNS,
          l4: "udp", srcPort: 55001, dstPort: 53, ipId: 0x3102, ttl: 64,
          badgeText: "2. Iter Q", pillText: "2. ITER Q (RD=0)", info: "Iterated Query A gaia.cs.umass.edu (RD=0)", l7: qIter1,
          title: "Step 2: Local DNS → Root DNS Server (a.root-servers.net)",
          desc: "Local DNS does not have gaia.cs.umass.edu cached, so it sends an iterated query (RD=0) to a Root DNS server (198.41.0.4)."
        }),
        buildFrame({
          id: 3, phase: 1, phaseColor: "#f59e0b", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "DNS",
          hopLabel: "Root → Local DNS", linkIndex: 1, dir: "rev", fromCol: 2, toCol: 1,
          srcMac: MACS.ROOT_DNS, dstMac: MACS.NYU_DNS, srcIp: IPS.ROOT_DNS, dstIp: IPS.NYU_DNS,
          l4: "udp", srcPort: 53, dstPort: 55001, ipId: 0x3103, ttl: 64,
          badgeText: "3. Refer .edu", pillText: "3. REFERRAL (.edu)", info: "Referral: NS a.edu-servers.net (192.5.6.30)", l7: rRoot,
          title: "Step 3: Root DNS → Local DNS (TLD Referral)",
          desc: "Root DNS replies with AN=0, NS=1, AR=1: \"I don't know this name, but ask the .edu TLD server a.edu-servers.net (192.5.6.30).\""
        }),
        buildFrame({
          id: 4, phase: 2, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "DNS",
          hopLabel: "Local DNS → TLD", linkIndex: 2, dir: "fwd", fromCol: 1, toCol: 3,
          srcMac: MACS.NYU_DNS, dstMac: MACS.TLD_DNS, srcIp: IPS.NYU_DNS, dstIp: IPS.TLD_DNS,
          l4: "udp", srcPort: 55002, dstPort: 53, ipId: 0x3104, ttl: 64,
          badgeText: "4. Iter Q", pillText: "4. ITER Q (RD=0)", info: "Iterated Query A gaia.cs.umass.edu (RD=0)", l7: qIter2,
          title: "Step 4: Local DNS → .edu TLD DNS Server (192.5.6.30)",
          desc: "Following the Root referral, Local DNS sends an iterated query (RD=0) to the .edu TLD server a.edu-servers.net."
        }),
        buildFrame({
          id: 5, phase: 2, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "DNS",
          hopLabel: "TLD → Local DNS", linkIndex: 2, dir: "rev", fromCol: 3, toCol: 1,
          srcMac: MACS.TLD_DNS, dstMac: MACS.NYU_DNS, srcIp: IPS.TLD_DNS, dstIp: IPS.NYU_DNS,
          l4: "udp", srcPort: 53, dstPort: 55002, ipId: 0x3105, ttl: 64,
          badgeText: "5. Refer Auth", pillText: "5. REFERRAL (Auth)", info: "Referral: NS dns.cs.umass.edu (128.119.240.1)", l7: rTld,
          title: "Step 5: .edu TLD DNS → Local DNS (Authoritative Referral)",
          desc: "TLD DNS replies with AN=0, NS=1, AR=1: \"I don't know this name, but ask authoritative server dns.cs.umass.edu (128.119.240.1).\""
        }),
        buildFrame({
          id: 6, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "DNS",
          hopLabel: "Local DNS → Auth", linkIndex: 3, dir: "fwd", fromCol: 1, toCol: 4,
          srcMac: MACS.NYU_DNS, dstMac: MACS.AUTH_DNS, srcIp: IPS.NYU_DNS, dstIp: IPS.AUTH_DNS,
          l4: "udp", srcPort: 55003, dstPort: 53, ipId: 0x3106, ttl: 64,
          badgeText: "6. Iter Q", pillText: "6. ITER Q (RD=0)", info: "Iterated Query A gaia.cs.umass.edu (RD=0)", l7: qIter3,
          title: "Step 6: Local DNS → Authoritative DNS (dns.cs.umass.edu)",
          desc: "Local DNS contacts the authoritative name server dns.cs.umass.edu (128.119.240.1) for the cs.umass.edu zone."
        }),
        buildFrame({
          id: 7, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "DNS",
          hopLabel: "Auth → Local DNS", linkIndex: 3, dir: "rev", fromCol: 4, toCol: 1,
          srcMac: MACS.AUTH_DNS, dstMac: MACS.NYU_DNS, srcIp: IPS.AUTH_DNS, dstIp: IPS.NYU_DNS,
          l4: "udp", srcPort: 53, dstPort: 55003, ipId: 0x3107, ttl: 64,
          badgeText: "7. Auth Ans", pillText: "7. A 128.119.245.12", info: "Authoritative Answer (AA=1): A 128.119.245.12", l7: rAuth,
          title: "Step 7: Authoritative DNS → Local DNS (Authoritative Answer)",
          desc: "dns.cs.umass.edu returns the authoritative A record (AA=1, AN=1): gaia.cs.umass.edu → 128.119.245.12 (TTL 3600s)."
        }),
        buildFrame({
          id: 8, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "DNS",
          hopLabel: "Local DNS → Host", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.NYU_DNS, dstMac: MACS.NYU_HOST, srcIp: IPS.NYU_DNS, dstIp: IPS.NYU_HOST,
          l4: "udp", srcPort: 53, dstPort: 54001, ipId: 0x3108, ttl: 64,
          badgeText: "8. Final Ans", pillText: "8. A 128.119.245.12", info: "Final Answer (RA=1): A 128.119.245.12 (Cached)", l7: rFinal,
          title: "Step 8: Local DNS → Requesting Host (Final Answer Cached)",
          desc: "dns.nyu.edu caches the mapping for 3600s and returns the final IPv4 address (128.119.245.12) to engineering.nyu.edu."
        })
      ];

      return {
        id: "dns-iterated",
        topology: "dns",
        dnsMode: "iterated",
        subtitle: "5-Node DNS Hierarchy · 8 Steps · Iterated Queries (Referrals from Root & TLD)",
        topoTitle: "DNS Name Resolution: (1) Iterated Query — Local DNS Does the Work",
        dimmedNodes: [],
        phases: [
          { label: "1. Stub→Local", startHop: 0, color: "#38bdf8" },
          { label: "2. Root Referral", startHop: 1, color: "#f59e0b" },
          { label: "3. TLD Referral", startHop: 3, color: "#c084fc" },
          { label: "4. Auth Answer", startHop: 5, color: "#34d399" }
        ],
        hops
      };
    }

    function buildDnsRecursiveProtocol() {
      const domain = "gaia.cs.umass.edu";
      const q1 = buildDnsPayload({ txId: 0x5101, isResponse: false, rd: true, domain });
      const q2 = buildDnsPayload({ txId: 0x5102, isResponse: false, rd: true, domain });
      const q3 = buildDnsPayload({ txId: 0x5103, isResponse: false, rd: true, domain });
      const q4 = buildDnsPayload({ txId: 0x5104, isResponse: false, rd: true, domain });
      const r5 = buildDnsPayload({ txId: 0x5104, isResponse: true, rd: true, aa: true, domain, answerIp: IPS.GAIA_IP, dnsTtl: 3600 });
      const r6 = buildDnsPayload({ txId: 0x5103, isResponse: true, rd: true, ra: true, domain, answerIp: IPS.GAIA_IP, dnsTtl: 3600 });
      const r7 = buildDnsPayload({ txId: 0x5102, isResponse: true, rd: true, ra: true, domain, answerIp: IPS.GAIA_IP, dnsTtl: 3600 });
      const r8 = buildDnsPayload({ txId: 0x5101, isResponse: true, rd: true, ra: true, domain, answerIp: IPS.GAIA_IP, dnsTtl: 3600 });

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Host → Local DNS", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.NYU_HOST, dstMac: MACS.NYU_DNS, srcIp: IPS.NYU_HOST, dstIp: IPS.NYU_DNS,
          l4: "udp", srcPort: 54010, dstPort: 53, ipId: 0x4101, ttl: 64,
          badgeText: "1. Rec Q", pillText: "1. REC Q (RD=1)", info: "Recursive Query A gaia.cs.umass.edu (RD=1)", l7: q1,
          title: "Step 1: Requesting Host → Local DNS (Recursive Query)",
          desc: "Host at engineering.nyu.edu sends a recursive query (RD=1) to dns.nyu.edu asking for gaia.cs.umass.edu."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Local DNS → Root", linkIndex: 1, dir: "fwd", fromCol: 1, toCol: 2,
          srcMac: MACS.NYU_DNS, dstMac: MACS.ROOT_DNS, srcIp: IPS.NYU_DNS, dstIp: IPS.ROOT_DNS,
          l4: "udp", srcPort: 55010, dstPort: 53, ipId: 0x4102, ttl: 64,
          badgeText: "2. Rec Q", pillText: "2. REC Q (RD=1)", info: "Recursive Query to Root (Heavy Load!)", l7: q2,
          title: "Step 2: Local DNS → Root DNS (Textbook Model — Burden Shifted to Root!)",
          desc: "Textbook comparison model: Local DNS forwards a recursive query (RD=1) to Root DNS, shifting heavy state onto Root. Note: Real-world Root & TLD servers disable recursion (RA=0) and only return iterative referrals — only Stub → Local Resolver is recursive in practice."
        }),
        buildFrame({
          id: 3, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Root → TLD DNS", linkIndex: 4, dir: "fwd", fromCol: 2, toCol: 3,
          srcMac: MACS.ROOT_DNS, dstMac: MACS.TLD_DNS, srcIp: IPS.ROOT_DNS, dstIp: IPS.TLD_DNS,
          l4: "udp", srcPort: 56010, dstPort: 53, ipId: 0x4103, ttl: 64,
          badgeText: "3. Rec Q", pillText: "3. REC Q (RD=1)", info: "Root forwards Recursive Query to .edu TLD", l7: q3,
          title: "Step 3: Root DNS → .edu TLD DNS (Root Waiting)",
          desc: "Root DNS forwards the recursive query (RD=1) down to the .edu TLD server and holds the pending transaction in memory."
        }),
        buildFrame({
          id: 4, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "TLD → Auth DNS", linkIndex: 5, dir: "fwd", fromCol: 3, toCol: 4,
          srcMac: MACS.TLD_DNS, dstMac: MACS.AUTH_DNS, srcIp: IPS.TLD_DNS, dstIp: IPS.AUTH_DNS,
          l4: "udp", srcPort: 57010, dstPort: 53, ipId: 0x4104, ttl: 64,
          badgeText: "4. Rec Q", pillText: "4. REC Q (RD=1)", info: "TLD forwards Recursive Query to Auth DNS", l7: q4,
          title: "Step 4: .edu TLD DNS → Authoritative DNS (TLD Waiting)",
          desc: "The .edu TLD server forwards the recursive query (RD=1) down to dns.cs.umass.edu and waits for the authoritative answer."
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "DNS",
          hopLabel: "Auth → TLD DNS", linkIndex: 5, dir: "rev", fromCol: 4, toCol: 3,
          srcMac: MACS.AUTH_DNS, dstMac: MACS.TLD_DNS, srcIp: IPS.AUTH_DNS, dstIp: IPS.TLD_DNS,
          l4: "udp", srcPort: 53, dstPort: 57010, ipId: 0x4105, ttl: 64,
          badgeText: "5. Auth Ans", pillText: "5. A 128.119.245.12", info: "Authoritative Answer (AA=1): A 128.119.245.12", l7: r5,
          title: "Step 5: Authoritative DNS → .edu TLD DNS (Answer)",
          desc: "dns.cs.umass.edu returns the authoritative A record (AA=1): gaia.cs.umass.edu → 128.119.245.12 back up to the TLD server."
        }),
        buildFrame({
          id: 6, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "DNS",
          hopLabel: "TLD → Root DNS", linkIndex: 4, dir: "rev", fromCol: 3, toCol: 2,
          srcMac: MACS.TLD_DNS, dstMac: MACS.ROOT_DNS, srcIp: IPS.TLD_DNS, dstIp: IPS.ROOT_DNS,
          l4: "udp", srcPort: 53, dstPort: 56010, ipId: 0x4106, ttl: 64,
          badgeText: "6. Rec Ans", pillText: "6. A 128.119.245.12", info: "Recursive Reply: A 128.119.245.12", l7: r6,
          title: "Step 6: .edu TLD DNS → Root DNS (Answer Propagates Up)",
          desc: "TLD DNS relays the resolved IP (128.119.245.12) back up to the waiting Root DNS server."
        }),
        buildFrame({
          id: 7, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "DNS",
          hopLabel: "Root → Local DNS", linkIndex: 1, dir: "rev", fromCol: 2, toCol: 1,
          srcMac: MACS.ROOT_DNS, dstMac: MACS.NYU_DNS, srcIp: IPS.ROOT_DNS, dstIp: IPS.NYU_DNS,
          l4: "udp", srcPort: 53, dstPort: 55010, ipId: 0x4107, ttl: 64,
          badgeText: "7. Rec Ans", pillText: "7. A 128.119.245.12", info: "Recursive Reply: A 128.119.245.12", l7: r7,
          title: "Step 7: Root DNS → Local DNS (Answer Propagates Up)",
          desc: "Root DNS returns the resolved IP (128.119.245.12) to dns.nyu.edu, releasing its pending recursive state."
        }),
        buildFrame({
          id: 8, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "DNS",
          hopLabel: "Local DNS → Host", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.NYU_DNS, dstMac: MACS.NYU_HOST, srcIp: IPS.NYU_DNS, dstIp: IPS.NYU_HOST,
          l4: "udp", srcPort: 53, dstPort: 54010, ipId: 0x4108, ttl: 64,
          badgeText: "8. Final Ans", pillText: "8. A 128.119.245.12", info: "Final Answer (RA=1): A 128.119.245.12", l7: r8,
          title: "Step 8: Local DNS → Requesting Host (Final Answer)",
          desc: "dns.nyu.edu caches the record and returns 128.119.245.12 to engineering.nyu.edu. Note how recursive queries overload upper-tier servers!"
        })
      ];

      return {
        id: "dns-recursive",
        topology: "dns",
        dnsMode: "recursive",
        subtitle: "5-Node DNS Hierarchy · 8 Steps · Textbook Recursive Model (Real Root & TLD servers disable recursion and return iterative referrals)",
        topoTitle: "DNS Name Resolution: (2) Recursive Query — Textbook Model (Real Root/TLD Do Not Recurse)",
        dimmedNodes: [],
        phases: [
          { label: "1. Downward Queries (1–4)", startHop: 0, color: "#fb7185" },
          { label: "2. Upward Answers (5–8)", startHop: 4, color: "#34d399" }
        ],
        hops
      };
    }

    function buildCacheExplicitHitProtocol() {
      const htmlBody = "<html><body><h1>Example</h1></body></html>";
      const httpProxyGet = buildHttpPayload("GET http://example.com/index.html HTTP/1.1", [
        ["Host", "example.com", "Target origin hostname requested through the explicit local HTTP proxy."],
        ["Accept", "text/html", "Browser expects an HTML document."]
      ]);
      const http200Hit = buildHttpPayload("HTTP/1.1 200 OK", [
        ["Cache-Control", "public, max-age=60", "Object is fresh for 60 seconds."],
        ["Age", "18", "Object has been cached locally for 18 seconds."],
        ["X-Cache", "HIT", "Served directly from Local Web Cache on LAN—0 DNS and 0 WAN traffic!"]
      ], htmlBody);

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_CACHE,
          l4: "tcp", srcPort: 52100, dstPort: 8080, ipId: 0x6001, ttl: 64, seq: 1000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "TCP SYN", info: "52100 → 8080 [SYN] Seq=1000 (Explicit Proxy)",
          title: "Phase 1 (C–Cache TCP) · Hop 1: Client → Local Web Cache (SYN)",
          desc: "Because the browser is explicitly configured with proxy IP 192.168.1.10:8080, it skips DNS for example.com and initiates TCP directly to the Local Web Cache."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "TCP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_CACHE, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 8080, dstPort: 52100, ipId: 0x6002, ttl: 64, seq: 5000, ack: 1001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "SYN-ACK", info: "8080 → 52100 [SYN, ACK] Seq=5000 Ack=1001",
          title: "Phase 1 (C–Cache TCP) · Hop 2: Local Web Cache → Client (SYN-ACK)",
          desc: "Local Web Cache accepts the LAN TCP connection and replies with SYN-ACK."
        }),
        buildFrame({
          id: 3, phase: 0, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_CACHE,
          l4: "tcp", srcPort: 52100, dstPort: 8080, ipId: 0x6003, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "TCP ACK", info: "52100 → 8080 [ACK] Seq=1001 Ack=5001",
          title: "Phase 1 (C–Cache TCP) · Hop 3: Client → Local Web Cache (ACK)",
          desc: "TCP connection between Client and Explicit Local Web Cache is ESTABLISHED purely on the LAN."
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#2dd4bf", markerId: "arr-teal", flagClass: "flag-http", protoLabel: "HTTP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_CACHE,
          l4: "tcp", srcPort: 52100, dstPort: 8080, ipId: 0x6004, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x18,
          badgeText: "GET", pillText: "HTTP GET", info: "GET http://example.com/index.html HTTP/1.1", l7: httpProxyGet,
          title: "Phase 2 (HTTP GET) · Hop 4: Client → Local Web Cache",
          desc: "Browser sends an explicit proxy GET with the full absolute URL. Local Web Cache checks its local store → CACHE HIT (Fresh, Age: 18s)!"
        }),
        buildFrame({
          id: 5, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_CACHE, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 8080, dstPort: 52100, ipId: 0x6005, ttl: 64, seq: 5001, ack: 1001 + httpProxyGet.bytes.length, tcpFlags: 0x18,
          badgeText: "200 HIT", pillText: "200 OK · HIT", info: "HTTP/1.1 200 OK (X-Cache: HIT, Age: 18)", l7: http200Hit,
          title: "Phase 3 (200 OK · HIT) · Hop 5: Local Web Cache → Client",
          desc: "Local Web Cache immediately returns 200 OK (X-Cache: HIT) over LAN. Local DNS, Router, Internet, and Origin HTTP Server are all completely bypassed!"
        })
      ];

      return {
        id: "cache-explicit-hit",
        topology: "cache",
        cacheMode: "explicit",
        subtitle: "Explicit Proxy · 5 Hops · Cache HIT (Client Skips DNS; Zero WAN Traffic)",
        topoTitle: "Explicit Local Web Cache: Cache HIT — Client Talks Directly to Proxy (:8080), Skipping DNS & WAN",
        dimmedNodes: [2, 3, 4, 5],
        phases: [
          { label: "C–Cache TCP", startHop: 0, color: "#38bdf8" },
          { label: "HTTP GET", startHop: 3, color: "#2dd4bf" },
          { label: "200 OK · HIT", startHop: 4, color: "#34d399" }
        ],
        hops
      };
    }

    function buildCacheExplicitMissProtocol() {
      const htmlBody = "<html><body><h1>Example</h1></body></html>";
      const httpProxyGet = buildHttpPayload("GET http://example.com/index.html HTTP/1.1", [
        ["Host", "example.com", "Requested URL sent to the explicit Local Web Cache proxy."],
        ["Accept", "text/html", "Browser expects an HTML document."]
      ]);
      const dnsQuery = buildDnsPayload({ txId: 0x7701, isResponse: false, rd: true, domain: "example.com" });
      const dnsReply = buildDnsPayload({ txId: 0x7701, isResponse: true, rd: true, ra: true, domain: "example.com", answerIp: IPS.SERVER, dnsTtl: 300 });
      const httpOriginGet = buildHttpPayload("GET /index.html HTTP/1.1", [
        ["Host", "example.com", "Origin server hostname."],
        ["Via", "1.1 local-cache", "Identifies the intermediate Local Web Cache proxy."]
      ]);
      const httpOrigin200 = buildHttpPayload("HTTP/1.1 200 OK", [
        ["Cache-Control", "public, max-age=60", "Allows Local Web Cache to store the page for 60s."],
        ["ETag", "\"v1-a8f2\"", "Content version validator."]
      ], htmlBody);
      const httpClient200 = buildHttpPayload("HTTP/1.1 200 OK", [
        ["Cache-Control", "public, max-age=60", "Freshness lifetime."],
        ["X-Cache", "MISS", "Local Web Cache had to fetch this object from Origin."],
        ["Via", "1.1 local-cache", "Delivered through the explicit Local Web Cache."]
      ], htmlBody);

      const hops = [
        // Phase 0: Client <-> Local Cache TCP Handshake (Hops 1..3)
        buildFrame({
          id: 1, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_CACHE,
          l4: "tcp", srcPort: 52100, dstPort: 8080, ipId: 0x7001, ttl: 64, seq: 1000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "TCP SYN", info: "52100 → 8080 [SYN] Seq=1000 (LAN)",
          title: "Phase 1 (C–Cache TCP) · Hop 1: Client → Local Web Cache (SYN)",
          desc: "Client initiates a TCP handshake with its configured Explicit Local Web Cache (192.168.1.10:8080) on the LAN."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-synack", protoLabel: "TCP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_CACHE, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 8080, dstPort: 52100, ipId: 0x7002, ttl: 64, seq: 5000, ack: 1001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "SYN-ACK", info: "8080 → 52100 [SYN, ACK] Seq=5000 Ack=1001",
          title: "Phase 1 (C–Cache TCP) · Hop 2: Local Web Cache → Client (SYN-ACK)",
          desc: "Local Web Cache replies with SYN-ACK on the LAN."
        }),
        buildFrame({
          id: 3, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-ack", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_CACHE,
          l4: "tcp", srcPort: 52100, dstPort: 8080, ipId: 0x7003, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "TCP ACK", info: "52100 → 8080 [ACK] Seq=1001 Ack=5001",
          title: "Phase 1 (C–Cache TCP) · Hop 3: Client → Local Web Cache (ACK)",
          desc: "Client–Local Cache TCP connection is ESTABLISHED."
        }),
        // Phase 1: HTTP GET -> Cache MISS (Hop 4)
        buildFrame({
          id: 4, phase: 1, phaseColor: "#2dd4bf", markerId: "arr-teal", flagClass: "flag-http", protoLabel: "HTTP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_CACHE,
          l4: "tcp", srcPort: 52100, dstPort: 8080, ipId: 0x7004, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x18,
          badgeText: "GET MISS", pillText: "HTTP GET (MISS)", info: "GET http://example.com/index.html (Cache MISS!)", l7: httpProxyGet,
          title: "Phase 2 (HTTP MISS) · Hop 4: Client → Local Web Cache",
          desc: "Client requests http://example.com/index.html. Local Web Cache checks its local store → CACHE MISS! Now the Local Web Cache queries the Local DNS Server."
        }),
        // Phase 2: Local DNS Lookup by Local Cache on LAN (Hops 5..6)
        buildFrame({
          id: 5, phase: 2, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Local Cache → Local DNS", linkIndex: 1, dir: "fwd", fromCol: 1, toCol: 2,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.LOCAL_DNS, srcIp: IPS.LOCAL_CACHE, dstIp: IPS.LOCAL_DNS,
          l4: "udp", srcPort: 53200, dstPort: 53, ipId: 0x7101, ttl: 64,
          badgeText: "DNS Q", pillText: "CACHE DNS QUERY", info: "Standard query A example.com (Local LAN)", l7: dnsQuery,
          changedFields: [],
          title: "Phase 3 (Cache DNS Query) · Hop 5: Local Web Cache → Local DNS Server (LAN)",
          desc: "In Explicit Proxy mode, the Local Web Cache (not the Client) sends a DNS A query for example.com over LAN to the Local DNS Server (192.168.1.53:53)."
        }),
        buildFrame({
          id: 6, phase: 2, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Local DNS → Local Cache", linkIndex: 1, dir: "rev", fromCol: 2, toCol: 1,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.LOCAL_DNS, dstIp: IPS.LOCAL_CACHE,
          l4: "udp", srcPort: 53, dstPort: 53200, ipId: 0x7102, ttl: 64,
          badgeText: "DNS A", pillText: "CACHE DNS REPLY", info: "Answer A 93.184.216.34 (Local LAN)", l7: dnsReply,
          changedFields: [],
          title: "Phase 3 (Cache DNS Reply) · Hop 6: Local DNS Server → Local Web Cache (LAN)",
          desc: "Local DNS Server resolves example.com and replies directly on the LAN with Origin HTTP Server IP 93.184.216.34 (TTL 300s)."
        }),
        // Phase 3: Local Cache <-> Origin TCP Handshake (Hops 7..15)
        ...buildThreeHopTrip({
          startId: 7, direction: "out", targetNode: "server", sourceNode: "local-cache",
          phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-syn", protoLabel: "TCP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x7201, seq: 2000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "ORIGIN SYN", info: "44010 → 80 [SYN] Seq=2000",
          titlePrefix: "Phase 4 (Origin TCP SYN)", descBase: "Local Web Cache opens a TCP connection to Origin HTTP Server (93.184.216.34:80)."
        }),
        ...buildThreeHopTrip({
          startId: 10, direction: "in", targetNode: "server", sourceNode: "local-cache",
          phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "TCP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x7202, seq: 8000, ack: 2001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "ORIGIN SYN-ACK", info: "80 → 44010 [SYN, ACK] Seq=8000 Ack=2001",
          titlePrefix: "Phase 4 (Origin TCP SYN-ACK)", descBase: "Origin HTTP Server replies with SYN-ACK."
        }),
        ...buildThreeHopTrip({
          startId: 13, direction: "out", targetNode: "server", sourceNode: "local-cache",
          phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-ack", protoLabel: "TCP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x7203, seq: 2001, ack: 8001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "ORIGIN ACK", info: "44010 → 80 [ACK] Seq=2001 Ack=8001",
          titlePrefix: "Phase 4 (Origin TCP ACK)", descBase: "Local Web Cache completes the TCP handshake with Origin."
        }),
        // Phase 4: Local Cache <-> Origin HTTP Exchange (Hops 16..21)
        ...buildThreeHopTrip({
          startId: 16, direction: "out", targetNode: "server", sourceNode: "local-cache",
          phase: 4, phaseColor: "#fbbf24", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "HTTP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x7301, seq: 2001, ack: 8001, tcpFlags: 0x18,
          badgeText: "ORIGIN GET", pillText: "ORIGIN GET", info: "GET /index.html HTTP/1.1 (Via: local-cache)", l7: httpOriginGet,
          titlePrefix: "Phase 5 (Origin HTTP GET)", descBase: "Local Web Cache requests /index.html from Origin HTTP Server."
        }),
        ...buildThreeHopTrip({
          startId: 19, direction: "in", targetNode: "server", sourceNode: "local-cache",
          phase: 4, phaseColor: "#fbbf24", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "HTTP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x7302, seq: 8001, ack: 2001 + httpOriginGet.bytes.length, tcpFlags: 0x18,
          badgeText: "ORIGIN 200", pillText: "ORIGIN 200 OK", info: "HTTP/1.1 200 OK (max-age=60, ETag)", l7: httpOrigin200,
          titlePrefix: "Phase 5 (Origin HTTP 200)", descBase: "Origin returns 200 OK with HTML body. On arrival, Local Web Cache stores a copy locally (Cached: Age 0s)."
        }),
        // Phase 5: Local Cache -> Client 200 OK (Hop 22)
        buildFrame({
          id: 22, phase: 5, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_CACHE, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 8080, dstPort: 52100, ipId: 0x7401, ttl: 64, seq: 5001, ack: 1001 + httpProxyGet.bytes.length, tcpFlags: 0x18,
          badgeText: "200 MISS", pillText: "200 OK · MISS", info: "HTTP/1.1 200 OK (X-Cache: MISS, Cached!)", l7: httpClient200,
          title: "Phase 6 (200 OK → Client) · Hop 22: Local Web Cache → Client",
          desc: "Local Web Cache forwards 200 OK (X-Cache: MISS) to the browser on LAN. The object is now cached locally so the next request will be a fast Cache HIT!"
        })
      ];

      return {
        id: "cache-explicit-miss",
        topology: "cache",
        cacheMode: "explicit",
        subtitle: "Explicit Proxy · 22 Hops · Cache MISS → Cache Queries Local DNS → Origin",
        topoTitle: "Explicit Local Web Cache: Cache MISS — Proxy Queries Local DNS & Fetches from Origin",
        dimmedNodes: [],
        phases: [
          { label: "C–Cache TCP", startHop: 0, color: "#38bdf8" },
          { label: "HTTP MISS", startHop: 3, color: "#2dd4bf" },
          { label: "Cache DNS", startHop: 4, color: "#fb7185" },
          { label: "Origin TCP", startHop: 6, color: "#c084fc" },
          { label: "Origin HTTP", startHop: 15, color: "#fbbf24" },
          { label: "200 OK", startHop: 21, color: "#34d399" }
        ],
        hops
      };
    }

    function buildCacheTransparentHitProtocol() {
      const htmlBody = "<html><body><h1>Example</h1></body></html>";
      const dnsQuery = buildDnsPayload({ txId: 0x8801, isResponse: false, rd: true, domain: "example.com" });
      const dnsReply = buildDnsPayload({ txId: 0x8801, isResponse: true, rd: true, ra: true, domain: "example.com", answerIp: IPS.SERVER, dnsTtl: 300 });
      const httpDirectGet = buildHttpPayload("GET /index.html HTTP/1.1", [
        ["Host", "example.com", "Origin-form HTTP request (browser does not know a transparent proxy is intercepting)."],
        ["Accept", "text/html", "Browser expects an HTML document."]
      ]);
      const http200Hit = buildHttpPayload("HTTP/1.1 200 OK", [
        ["Cache-Control", "public, max-age=60", "Object is fresh for 60 seconds."],
        ["Age", "18", "Object has been stored in the Local Web Cache for 18 seconds."],
        ["X-Cache", "HIT", "Intercepted and served directly from Local Web Cache—0 WAN traffic!"]
      ], htmlBody);

      const hops = [
        // Phase 0: Client queries Local DNS FIRST (Hops 1..2)
        buildFrame({
          id: 1, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Client → Local DNS", linkIndex: 5, dir: "fwd", fromCol: 0, toCol: 2,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_DNS, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_DNS,
          l4: "udp", srcPort: 53100, dstPort: 53, ipId: 0x8001, ttl: 64,
          badgeText: "DNS Q", pillText: "CLIENT DNS Q", info: "Standard query A example.com (Client → Local DNS)", l7: dnsQuery,
          title: "Phase 1 (Client DNS First) · Hop 1: Client → Local DNS Server (LAN)",
          desc: "In Transparent Proxy mode, the browser has no proxy configured. It first queries the Local DNS Server (192.168.1.53:53) to resolve example.com."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Local DNS → Client", linkIndex: 5, dir: "rev", fromCol: 2, toCol: 0,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_DNS, dstIp: IPS.CLIENT,
          l4: "udp", srcPort: 53, dstPort: 53100, ipId: 0x8002, ttl: 64,
          badgeText: "DNS HIT", pillText: "DNS CACHE HIT", info: "Answer A 93.184.216.34 (Cached at Local DNS)", l7: dnsReply,
          title: "Phase 1 (Client DNS First) · Hop 2: Local DNS Server → Client (LAN DNS Hit)",
          desc: "Local DNS Server finds example.com already in its DNS cache and immediately returns 93.184.216.34 to the Client."
        }),
        // Phase 1: Client <-> Local Cache Transparent TCP Handshake (Hops 3..5)
        // Client addresses L2 frames to its Default Gateway MAC (DE:AD:BE:EF:00:01); the inline bridge / router PBR or WCCP intercepts TCP/80 transparently!
        buildFrame({
          id: 3, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x8003, ttl: 64, seq: 1000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "TCP SYN (:80)", info: "52100 → 80 [SYN] Dst 93.184.216.34 (PBR/WCCP Intercept)",
          title: "Phase 2 (Intercepted TCP) · Hop 3: Client Sends SYN to Gateway MAC → Intercepted by Cache",
          desc: "Unaware of the proxy, the Client addresses this Ethernet frame to its Default Gateway MAC (DE:AD:BE:EF:00:01) with Dst IP 93.184.216.34:80. Policy-Based Routing (PBR) / WCCP on the router — or an inline L2 transparent bridge (e.g. Linux TPROXY) — intercepts port-80 frames and redirects them to the Local Web Cache."
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "TCP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x8004, ttl: 64, seq: 5000, ack: 1001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "SYN-ACK (:80)", info: "80 → 52100 [SYN, ACK] Src 93.184.216.34 (Transparent Proxy)",
          title: "Phase 2 (Intercepted TCP) · Hop 4: Local Web Cache Replies SYN-ACK (Spoofing Origin IP)",
          desc: "Local Web Cache transparently terminates the TCP handshake on behalf of 93.184.216.34:80 (using Gateway MAC DE:AD:BE:EF:00:01 on the return L2 frame via TPROXY/inline bridge) so the Client thinks Origin answered."
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x8005, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "TCP ACK", info: "52100 → 80 [ACK] Seq=1001 Ack=5001 (Dst MAC = Gateway)",
          title: "Phase 2 (Intercepted TCP) · Hop 5: Client → Local Web Cache (ACK via Gateway MAC)",
          desc: "Client completes the handshake addressed to Default Gateway MAC (DE:AD:BE:EF:00:01), which the inline bridge / PBR policy forwards to the Local Web Cache."
        }),
        // Phase 2: HTTP GET -> Cache HIT (Hop 6)
        buildFrame({
          id: 6, phase: 2, phaseColor: "#2dd4bf", markerId: "arr-teal", flagClass: "flag-http", protoLabel: "HTTP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x8006, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x18,
          badgeText: "GET", pillText: "HTTP GET", info: `GET /index.html HTTP/1.1 (${httpDirectGet.bytes.length}B · Intercepted → HIT!)`, l7: httpDirectGet,
          title: "Phase 3 (HTTP GET) · Hop 6: Client → Local Web Cache (Intercepted Port 80)",
          desc: `Client sends a ${httpDirectGet.bytes.length}-byte origin-form GET /index.html (Seq=1001, Dst MAC = Gateway). The intercepted Local Web Cache checks the Host header and path → CACHE HIT (Fresh, Age: 18s)!`
        }),
        // Phase 3: 200 OK · HIT (Hop 7)
        buildFrame({
          id: 7, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x8007, ttl: 64, seq: 5001, ack: 1001 + httpDirectGet.bytes.length, tcpFlags: 0x18,
          badgeText: "200 HIT", pillText: "200 OK · HIT", info: `HTTP/1.1 200 OK (X-Cache: HIT · Ack=${1001 + httpDirectGet.bytes.length})`, l7: http200Hit,
          title: "Phase 4 (200 OK · HIT) · Hop 7: Local Web Cache → Client",
          desc: `Local Web Cache serves 200 OK (X-Cache: HIT, Ack=${1001 + httpDirectGet.bytes.length} = 1001 + ${httpDirectGet.bytes.length}B GET) directly on LAN. WAN Router transit, Internet, and Origin HTTP Server are completely bypassed!`
        })
      ];

      return {
        id: "cache-transparent-hit",
        topology: "cache",
        cacheMode: "transparent",
        subtitle: "Transparent Cache · 7 Hops · Client Queries Local DNS First → Intercepted Cache HIT",
        topoTitle: "Transparent Local Web Cache: Cache HIT — Client Queries Local DNS First, Traffic Intercepted on LAN",
        dimmedNodes: [3, 4, 5],
        phases: [
          { label: "Client DNS", startHop: 0, color: "#fb7185" },
          { label: "C–Cache TCP", startHop: 2, color: "#38bdf8" },
          { label: "HTTP GET", startHop: 5, color: "#2dd4bf" },
          { label: "200 OK · HIT", startHop: 6, color: "#34d399" }
        ],
        hops
      };
    }

    function buildCacheTransparentMissProtocol() {
      const htmlBody = "<html><body><h1>Example</h1></body></html>";
      const dnsQuery = buildDnsPayload({ txId: 0x9901, isResponse: false, rd: true, domain: "example.com" });
      const dnsReply = buildDnsPayload({ txId: 0x9901, isResponse: true, rd: true, ra: true, domain: "example.com", answerIp: IPS.SERVER, dnsTtl: 300 });
      const httpDirectGet = buildHttpPayload("GET /index.html HTTP/1.1", [
        ["Host", "example.com", "Origin-form HTTP request sent by the browser."],
        ["Accept", "text/html", "Browser expects an HTML document."]
      ]);
      const httpOriginGet = buildHttpPayload("GET /index.html HTTP/1.1", [
        ["Host", "example.com", "Origin server hostname."],
        ["Via", "1.1 transparent-cache", "Forwarded by the transparent Local Web Cache on Cache MISS."]
      ]);
      const httpOrigin200 = buildHttpPayload("HTTP/1.1 200 OK", [
        ["Cache-Control", "public, max-age=60", "Allows Local Web Cache to store the page for 60s."],
        ["ETag", "\"v1-a8f2\"", "Content version validator."]
      ], htmlBody);
      const httpClient200 = buildHttpPayload("HTTP/1.1 200 OK", [
        ["Cache-Control", "public, max-age=60", "Freshness lifetime."],
        ["X-Cache", "MISS", "Local Web Cache fetched this object from Origin and cached it."],
        ["Via", "1.1 transparent-cache", "Delivered transparently by the Local Web Cache."]
      ], htmlBody);

      const hops = [
        // Phase 0: Client queries Local DNS FIRST (Hops 1..2)
        buildFrame({
          id: 1, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Client → Local DNS", linkIndex: 5, dir: "fwd", fromCol: 0, toCol: 2,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_DNS, srcIp: IPS.CLIENT, dstIp: IPS.LOCAL_DNS,
          l4: "udp", srcPort: 53150, dstPort: 53, ipId: 0x9001, ttl: 64,
          badgeText: "DNS Q", pillText: "CLIENT DNS Q", info: "Standard query A example.com (Client → Local DNS)", l7: dnsQuery,
          title: "Phase 1 (Client DNS First) · Hop 1: Client → Local DNS Server (LAN)",
          desc: "Because no explicit proxy is configured, the Client first sends a DNS A query for example.com to its Local DNS Server (192.168.1.53:53)."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#fb7185", markerId: "arr-rose", flagClass: "flag-dns", protoLabel: "DNS",
          hopLabel: "Local DNS → Client", linkIndex: 5, dir: "rev", fromCol: 2, toCol: 0,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_DNS, dstIp: IPS.CLIENT,
          l4: "udp", srcPort: 53, dstPort: 53150, ipId: 0x9002, ttl: 64,
          badgeText: "DNS A", pillText: "CLIENT DNS A", info: "Answer A 93.184.216.34 (Origin IP)", l7: dnsReply,
          title: "Phase 1 (Client DNS First) · Hop 2: Local DNS Server → Client (LAN)",
          desc: "Local DNS resolves example.com (via the DNS hierarchy) and returns Origin IP 93.184.216.34 to the Client."
        }),
        // Phase 1: Client <-> Local Cache Transparent TCP Handshake (Hops 3..5)
        // Client addresses L2 frames to its Default Gateway MAC (DE:AD:BE:EF:00:01); PBR/WCCP or an inline bridge intercepts TCP/80!
        buildFrame({
          id: 3, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x9003, ttl: 64, seq: 1000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "TCP SYN (:80)", info: "52100 → 80 [SYN] Dst 93.184.216.34 (PBR/WCCP Intercept)",
          title: "Phase 2 (Intercepted TCP) · Hop 3: Client Sends SYN to Gateway MAC → Intercepted by Cache",
          desc: "Client addresses its L2 Ethernet frame to Default Gateway MAC (DE:AD:BE:EF:00:01) targeting 93.184.216.34:80. Policy-Based Routing (PBR) / WCCP on the router (or an inline L2 transparent bridge with TPROXY) intercepts TCP/80 and redirects it to the Local Web Cache."
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-synack", protoLabel: "TCP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x9004, ttl: 64, seq: 5000, ack: 1001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "SYN-ACK (:80)", info: "80 → 52100 [SYN, ACK] Src 93.184.216.34 (Transparent Proxy)",
          title: "Phase 2 (Intercepted TCP) · Hop 4: Local Web Cache Replies SYN-ACK (Spoofing Origin IP)",
          desc: "Local Web Cache replies with SYN-ACK on behalf of 93.184.216.34:80 via Gateway MAC DE:AD:BE:EF:00:01 so the Client sees a normal connection to Origin."
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-ack", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x9005, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "TCP ACK", info: "52100 → 80 [ACK] Seq=1001 Ack=5001 (Dst MAC = Gateway)",
          title: "Phase 2 (Intercepted TCP) · Hop 5: Client → Local Web Cache (ACK via Gateway MAC)",
          desc: "Intercepted Client–Local Cache TCP connection is ESTABLISHED."
        }),
        // Phase 2: HTTP GET -> Cache MISS (Hop 6)
        buildFrame({
          id: 6, phase: 2, phaseColor: "#2dd4bf", markerId: "arr-teal", flagClass: "flag-http", protoLabel: "HTTP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x9006, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x18,
          badgeText: "GET MISS", pillText: "HTTP GET (MISS)", info: `GET /index.html HTTP/1.1 (${httpDirectGet.bytes.length}B · Cache MISS!)`, l7: httpDirectGet,
          title: "Phase 3 (HTTP MISS) · Hop 6: Client → Local Web Cache (Intercepted Port 80)",
          desc: `Client sends a ${httpDirectGet.bytes.length}-byte GET /index.html addressed to Gateway MAC (DE:AD:BE:EF:00:01). Local Web Cache registers a CACHE MISS and connects upstream to Origin IP 93.184.216.34.`
        }),
        // Phase 3: Local Cache <-> Origin TCP Handshake (Hops 7..15)
        ...buildThreeHopTrip({
          startId: 7, direction: "out", targetNode: "server", sourceNode: "local-cache",
          phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-syn", protoLabel: "TCP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x9201, seq: 2000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "ORIGIN SYN", info: "44010 → 80 [SYN] Seq=2000",
          titlePrefix: "Phase 4 (Origin TCP SYN)", descBase: "Local Web Cache opens an upstream TCP connection to Origin HTTP Server (93.184.216.34:80)."
        }),
        ...buildThreeHopTrip({
          startId: 10, direction: "in", targetNode: "server", sourceNode: "local-cache",
          phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "TCP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x9202, seq: 8000, ack: 2001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "ORIGIN SYN-ACK", info: "80 → 44010 [SYN, ACK] Seq=8000 Ack=2001",
          titlePrefix: "Phase 4 (Origin TCP SYN-ACK)", descBase: "Origin HTTP Server replies with SYN-ACK."
        }),
        ...buildThreeHopTrip({
          startId: 13, direction: "out", targetNode: "server", sourceNode: "local-cache",
          phase: 3, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-ack", protoLabel: "TCP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x9203, seq: 2001, ack: 8001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "ORIGIN ACK", info: "44010 → 80 [ACK] Seq=2001 Ack=8001",
          titlePrefix: "Phase 4 (Origin TCP ACK)", descBase: "Local Web Cache completes the upstream TCP handshake with Origin."
        }),
        // Phase 4: Local Cache <-> Origin HTTP Exchange (Hops 16..21)
        ...buildThreeHopTrip({
          startId: 16, direction: "out", targetNode: "server", sourceNode: "local-cache",
          phase: 4, phaseColor: "#fbbf24", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "HTTP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x9301, seq: 2001, ack: 8001, tcpFlags: 0x18,
          badgeText: "ORIGIN GET", pillText: "ORIGIN GET", info: "GET /index.html HTTP/1.1 (Transparent Proxy)", l7: httpOriginGet,
          titlePrefix: "Phase 5 (Origin HTTP GET)", descBase: "Local Web Cache requests /index.html from Origin HTTP Server."
        }),
        ...buildThreeHopTrip({
          startId: 19, direction: "in", targetNode: "server", sourceNode: "local-cache",
          phase: 4, phaseColor: "#fbbf24", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "HTTP",
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x9302, seq: 8001, ack: 2001 + httpOriginGet.bytes.length, tcpFlags: 0x18,
          badgeText: "ORIGIN 200", pillText: "ORIGIN 200 OK", info: "HTTP/1.1 200 OK (max-age=60, ETag)", l7: httpOrigin200,
          titlePrefix: "Phase 5 (Origin HTTP 200)", descBase: "Origin returns 200 OK with HTML body. Local Web Cache stores a local copy (Cached: Age 0s)."
        }),
        // Phase 5: Local Cache -> Client 200 OK (Hop 22)
        buildFrame({
          id: 22, phase: 5, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x9401, ttl: 64, seq: 5001, ack: 1001 + httpDirectGet.bytes.length, tcpFlags: 0x18,
          badgeText: "200 MISS", pillText: "200 OK · MISS", info: `HTTP/1.1 200 OK (X-Cache: MISS · Ack=${1001 + httpDirectGet.bytes.length})`, l7: httpClient200,
          title: "Phase 6 (200 OK → Client) · Hop 22: Local Web Cache → Client",
          desc: "Local Web Cache delivers 200 OK (X-Cache: MISS) transparently to the Client on LAN. Subsequent clients will get a fast local Cache HIT!"
        })
      ];

      return {
        id: "cache-transparent-miss",
        topology: "cache",
        cacheMode: "transparent",
        subtitle: "Transparent Cache · 22 Hops · Client Queries Local DNS First → Intercepted MISS → Origin",
        topoTitle: "Transparent Local Web Cache: Cache MISS — Client Queries Local DNS First, Proxy Fetches from Origin",
        dimmedNodes: [],
        phases: [
          { label: "Client DNS", startHop: 0, color: "#fb7185" },
          { label: "C–Cache TCP", startHop: 2, color: "#38bdf8" },
          { label: "HTTP MISS", startHop: 5, color: "#2dd4bf" },
          { label: "Origin TCP", startHop: 6, color: "#c084fc" },
          { label: "Origin HTTP", startHop: 15, color: "#fbbf24" },
          { label: "200 OK", startHop: 21, color: "#34d399" }
        ],
        hops
      };
    }


    function createAllProtocols() {
      return {
        "url-journey": buildUrlJourneyProtocol(),
        "l2-arp": buildArpProtocol(),
        "l2-dhcp": buildDhcpProtocol(),
        "l2-switch-learning": buildSwitchLearningProtocol(switchConfig),
        "l3-ospf-ls": buildOspfProtocol(ospfConfig),
        "l3-rip-dv": buildRipProtocol(ripConfig),
        "l3-bgp-path": buildBgpProtocol(bgpConfig),
        "l3-ipv4-frag": buildIpv4FragProtocol(fragConfig),
        "l3-traceroute": buildTracerouteProtocol(traceConfig),
        "tcp-congestion": buildTcpCongestionProtocol(ccConfig),
        "tcp-handshake": buildTcpHandshakeProtocol(),
        "tcp-teardown": buildTcpTeardownProtocol(),
        "tcp-retransmit": buildTcpRetransmitProtocol(),
        "tls-handshake": buildTls13HandshakeProtocol(),
        "udp-exchange": buildUdpExchangeProtocol(),
        "udp-loss": buildUdpLossProtocol(),
        "udp-corrupt": buildUdpCorruptProtocol(),
        "dns-iterated": buildDnsIteratedProtocol(),
        "dns-recursive": buildDnsRecursiveProtocol(),
        "cache-explicit-hit": buildCacheExplicitHitProtocol(),
        "cache-explicit-miss": buildCacheExplicitMissProtocol(),
        "cache-transparent-hit": buildCacheTransparentHitProtocol(),
        "cache-transparent-miss": buildCacheTransparentMissProtocol()
      };
    }

    const api = {
      switchConfig, ospfConfig, ripConfig, bgpConfig, fragConfig, traceConfig, ccConfig,
      buildUrlJourneyProtocol,
      buildArpProtocol, buildDhcpProtocol, buildSwitchLearningProtocol,
      buildOspfProtocol, buildRipProtocol, buildBgpProtocol,
      buildIpv4FragProtocol, buildTracerouteProtocol,
      buildTcpCongestionProtocol, buildTcpHandshakeProtocol,
      buildTcpTeardownProtocol, buildTcpRetransmitProtocol, buildTls13HandshakeProtocol,
      buildUdpExchangeProtocol, buildUdpLossProtocol, buildUdpCorruptProtocol,
      buildDnsIteratedProtocol, buildDnsRecursiveProtocol,
      buildCacheExplicitHitProtocol, buildCacheExplicitMissProtocol,
      buildCacheTransparentHitProtocol, buildCacheTransparentMissProtocol,
      createAllProtocols
    };
    root.Scenarios = api;
    if (typeof module !== "undefined" && module.exports) {
      module.exports = api;
    }
})(typeof globalThis !== "undefined" ? globalThis : window);
