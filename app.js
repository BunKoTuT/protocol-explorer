/* =============================================================================
   Protocol Explorer — interactive, byte-accurate networking visualizer
   Sections: 1. wire builders · 2. scenarios · 3. state · 4. DOM refs
             5. device badges · 6. rendering · 7. inspector · 8. events
             9. animation loop · 10. UX layer
   ============================================================================= */
(() => {
    /* =========================================================================
       1. NETWORK CONSTANTS & WIRE-ACCURATE BINARY BUILDERS
       ========================================================================= */
    const MACS = {
      CLIENT:      [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33],
      LOCAL_CACHE: [0xaa, 0xbb, 0xcc, 0x00, 0x80, 0x80],
      LOCAL_DNS:   [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x53],
      ROUTER_LAN:  [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
      ROUTER_WAN:  [0xde, 0xad, 0xbe, 0xef, 0x00, 0x02],
      ISP:         [0x66, 0x77, 0x88, 0x99, 0xaa, 0x01],
      EDGE:        [0x66, 0x77, 0x88, 0x99, 0xaa, 0xfe],
      DNS:         [0x08, 0x08, 0x08, 0x08, 0x00, 0x53],
      SERVER:      [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e],
      // DNS Hierarchy MACs (Kurose & Ross)
      NYU_HOST:    [0x02, 0x12, 0x2a, 0x00, 0x10, 0x25],
      NYU_DNS:     [0x02, 0x12, 0x2a, 0x00, 0x01, 0x53],
      ROOT_DNS:    [0x02, 0x41, 0x00, 0x04, 0x00, 0x53],
      TLD_DNS:     [0x02, 0x05, 0x06, 0x30, 0x00, 0x53],
      AUTH_DNS:    [0x02, 0x11, 0x92, 0x40, 0x01, 0x53]
    };

    const IPS = {
      CLIENT:      [192, 168, 1, 42],
      LOCAL_CACHE: [192, 168, 1, 10],
      LOCAL_DNS:   [192, 168, 1, 53],
      ROUTER_WAN:  [203, 0, 113, 5],
      TRANSIT_RTR: [198, 51, 100, 1],
      DNS:         [8, 8, 8, 8],
      SERVER:      [93, 184, 216, 34],
      // DNS Hierarchy IPs (Kurose & Ross)
      NYU_HOST:    [128, 122, 10, 25],
      NYU_DNS:     [128, 122, 1, 53],
      ROOT_DNS:    [198, 41, 0, 4],
      TLD_DNS:     [192, 5, 6, 30],
      AUTH_DNS:    [128, 119, 240, 1],
      GAIA_IP:     [128, 119, 245, 12]
    };

    const u16Bytes = v => [(v >>> 8) & 0xff, v & 0xff];
    const u32Bytes = v => [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
    const toHex = (n, p = 2) => n.toString(16).toUpperCase().padStart(p, "0");
    const formatMac = a => a.map(b => toHex(b, 2)).join(":");
    const formatIp = a => a.join(".");

    function asciiBytes(str) {
      const out = [];
      for (let i = 0; i < str.length; i++) out.push(str.charCodeAt(i) & 0x7f);
      return out;
    }

    function encodeDnsName(domain) {
      const out = [];
      domain.split(".").forEach(lbl => {
        out.push(lbl.length);
        out.push(...asciiBytes(lbl));
      });
      out.push(0x00);
      return out;
    }

    /** RFC 1071 16-bit one's complement checksum */
    function onesComplementChecksum(bytes) {
      let sum = 0;
      for (let i = 0; i < bytes.length; i += 2) {
        const word = (bytes[i] << 8) + (bytes[i + 1] || 0);
        sum += word;
        while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
      }
      return (~sum) & 0xffff;
    }

    /**
     * Wire-Accurate RFC 1035 Binary DNS Payload Builder
     * Supports standard queries, NS + Glue A referrals, and authoritative/final A answers.
     */
    function buildDnsPayload({
      txId = 0x4a2f,
      isResponse = false,
      rd = true,
      ra = false,
      aa = false,
      domain = "example.com",
      answerIp = null,
      dnsTtl = 3600,
      authority = null,
      additional = null
    }) {
      let flags = 0x0000;
      if (isResponse) flags |= 0x8000; // QR
      if (aa) flags |= 0x0400;         // AA
      if (rd) flags |= 0x0100;         // RD
      if (ra) flags |= 0x0080;         // RA

      const anCount = answerIp ? 1 : 0;
      const nsCount = authority ? 1 : 0;
      const arCount = additional ? 1 : 0;

      const bytes = [
        ...u16Bytes(txId),
        ...u16Bytes(flags),
        ...u16Bytes(1),       // QDCOUNT = 1
        ...u16Bytes(anCount), // ANCOUNT
        ...u16Bytes(nsCount), // NSCOUNT
        ...u16Bytes(arCount)  // ARCOUNT
      ];

      const flagTags = [isResponse ? "QR=1" : "QR=0", `RD=${rd ? 1 : 0}`];
      if (aa) flagTags.push("AA=1");
      if (ra) flagTags.push("RA=1");

      const fields = [
        {
          key: "dnsTx", name: "Transaction ID", value: `0x${toHex(txId, 4)}`, relRange: [0, 1],
          desc: "16-bit identifier matching DNS replies to their corresponding queries."
        },
        {
          key: "dnsFlags", name: "DNS Flags", value: `0x${toHex(flags, 4)} [${flagTags.join(", ")}]`, relRange: [2, 3],
          desc: isResponse
            ? (aa ? "Authoritative Response (QR=1, AA=1): This server owns the authoritative zone record."
              : authority ? "Referral Response (QR=1, AN=0): Server does not have the final A record; returns NS referral."
              : "Final Answer (QR=1, RA=1): Local DNS returns resolved IP to the requesting host.")
            : (rd ? "Recursive Query (QR=0, RD=1): Asks contacted server to resolve the full name."
              : "Iterated Query (QR=0, RD=0): Asks contacted server for its best answer or next referral.")
        },
        {
          key: "dnsCounts", name: "Section Counts", value: `QD=1, AN=${anCount}, NS=${nsCount}, AR=${arCount}`, relRange: [4, 11],
          desc: "Number of records in Question (QD), Answer (AN), Authority (NS), and Additional (AR) sections."
        }
      ];

      // Question Section
      const qStart = bytes.length;
      bytes.push(...encodeDnsName(domain));
      bytes.push(0x00, 0x01, 0x00, 0x01); // QTYPE=A (1), QCLASS=IN (1)
      fields.push({
        key: "dnsQname", name: "Question QNAME", value: `${domain} (Type A, Class IN)`,
        relRange: [qStart, bytes.length - 1],
        desc: `Length-prefixed DNS labels for "${domain}" requesting an IPv4 A record.`
      });

      // Answer Section (A Record)
      if (answerIp) {
        const aStart = bytes.length;
        bytes.push(
          0xc0, 0x0c,             // Pointer to QNAME at offset 12
          0x00, 0x01,             // Type A
          0x00, 0x01,             // Class IN
          ...u32Bytes(dnsTtl),
          0x00, 0x04,             // RDLENGTH = 4
          ...answerIp
        );
        fields.push({
          key: "dnsAnswer", name: "Answer RR (A Record)", value: `${domain} → ${formatIp(answerIp)} (TTL ${dnsTtl}s)`,
          relRange: [aStart, bytes.length - 1],
          desc: `Maps ${domain} to IPv4 address ${formatIp(answerIp)} with TTL ${dnsTtl} seconds.`
        });
      }

      // Authority Section (NS Referral Record)
      if (authority) {
        const nsStart = bytes.length;
        const rdata = encodeDnsName(authority.nsHost);
        bytes.push(
          ...encodeDnsName(authority.zone),
          0x00, 0x02,             // Type NS (2)
          0x00, 0x01,             // Class IN (1)
          ...u32Bytes(authority.ttl || 172800),
          ...u16Bytes(rdata.length),
          ...rdata
        );
        fields.push({
          key: "dnsAuthority", name: "Authority RR (NS Referral)", value: `${authority.zone} NS ${authority.nsHost}`,
          relRange: [nsStart, bytes.length - 1],
          desc: `Referral: "I don't know ${domain}, but ask ${authority.nsHost} for zone .${authority.zone}."`
        });
      }

      // Additional Section (Glue A Record)
      if (additional) {
        const arStart = bytes.length;
        bytes.push(
          ...encodeDnsName(additional.host),
          0x00, 0x01,             // Type A (1)
          0x00, 0x01,             // Class IN (1)
          ...u32Bytes(additional.ttl || 172800),
          0x00, 0x04,             // RDLENGTH = 4
          ...additional.ip
        );
        fields.push({
          key: "dnsAdditional", name: "Additional RR (Glue A)", value: `${additional.host} → ${formatIp(additional.ip)}`,
          relRange: [arStart, bytes.length - 1],
          desc: `Glue A record providing the IPv4 address (${formatIp(additional.ip)}) of ${additional.host} so Local DNS can contact it immediately.`
        });
      }

      return { id: "dns", name: "Domain Name System (DNS)", cssClass: "layer-dns", bytes, fields };
    }

    /** ASCII HTTP/1.1 Payload Builder with Exact Field Offsets */
    function buildHttpPayload(startLine, headers, body = "") {
      const bytes = [];
      const fields = [];

      const pushChunk = (name, value, rawStr, desc) => {
        const start = bytes.length;
        bytes.push(...asciiBytes(rawStr));
        const end = bytes.length - 1;
        fields.push({ key: name, name, value, relRange: [start, end], desc });
      };

      pushChunk(
        startLine.startsWith("HTTP/") ? "Status Line" : "Request Line",
        startLine,
        startLine + "\r\n",
        startLine.startsWith("HTTP/")
          ? "HTTP version, numeric status code, and reason phrase."
          : "HTTP method, target resource path, and protocol version."
      );

      headers.forEach(([hName, hVal, hDesc]) => {
        pushChunk(hName, hVal, `${hName}: ${hVal}\r\n`, hDesc);
      });

      // Blank line separating headers and body
      bytes.push(0x0d, 0x0a);

      if (body.length > 0) {
        pushChunk("HTTP Body", `${body.length} bytes (${body.slice(0, 32)}...)`, body, "HTML document payload delivered to the browser.");
      }

      return { id: "http", name: "Hypertext Transfer Protocol (HTTP/1.1)", cssClass: "layer-http", bytes, fields };
    }

    /** Application Data Payload Builder (UDP / TCP) with Exact Field Offsets */
    function buildUdpAppPayload(parts, layerName = "UDP Application Payload (Data)") {
      const bytes = [];
      const fields = [];

      parts.forEach(({ name, value, raw, desc }) => {
        const start = bytes.length;
        bytes.push(...asciiBytes(raw));
        const end = bytes.length - 1;
        fields.push({ key: name, name, value, relRange: [start, end], desc });
      });

      return { id: "data", name: layerName, cssClass: "layer-data", bytes, fields };
    }

    /** Raw Binary Payload Builder (for bit-level UDP checksum demonstrations) */
    function buildBinaryPayload(parts, layerName = "UDP Binary Payload (Raw Bits)") {
      const bytes = [];
      const fields = [];

      parts.forEach(({ name, value, rawBytes, desc }) => {
        const start = bytes.length;
        bytes.push(...rawBytes);
        const end = bytes.length - 1;
        fields.push({ key: name, name, value, relRange: [start, end], desc });
      });

      return { id: "data", name: layerName, cssClass: "layer-data", bytes, fields };
    }

    /** Unified Frame Builder (Ethernet II + IPv4 + TCP/UDP + Optional L7) */
    function buildFrame({
      id, phase, phaseColor, markerId, flagClass, protoLabel, hopLabel,
      linkIndex, dir, fromCol, toCol,
      srcMac, dstMac, srcIp, dstIp, l4 = "tcp", srcPort = 0, dstPort = 0,
      ipId, ttl, dscpEcn = 0x00, dscpEcnLabel = null, dscpEcnDesc = null,
      seq = 0, ack = 0, tcpFlags = 0x18, badgeText, pillText, info,
      l7 = null, changedFields = [], dropped = false, dropReason = null,
      corrupted = false, corruptBitFlip = null, title, desc
    }) {
      const changed = new Set(changedFields);
      const l7Bytes = l7 ? [...l7.bytes] : [];
      const l4Len = l4 === "udp" ? 8 : 20;
      const ipTotalLen = 20 + l4Len + l7Bytes.length;
      const ipProtoNum = l4 === "udp" ? 17 : 6;

      // 1. Ethernet II (0..13)
      const ethBytes = [...dstMac, ...srcMac, 0x08, 0x00];

      // 2. IPv4 Header (14..33)
      const ipHeader = [
        0x45, dscpEcn,
        ...u16Bytes(ipTotalLen),
        ...u16Bytes(ipId),
        0x40, 0x00,
        ttl, ipProtoNum,
        0x00, 0x00,
        ...srcIp, ...dstIp
      ];
      const ipChecksum = onesComplementChecksum(ipHeader);
      ipHeader[10] = (ipChecksum >>> 8) & 0xff;
      ipHeader[11] = ipChecksum & 0xff;

      // 3. Layer 4 (UDP or TCP)
      let l4Bytes = [];
      let l4Layer = null;

      if (l4 === "udp") {
        const udpLen = 8 + l7Bytes.length;
        l4Bytes = [...u16Bytes(srcPort), ...u16Bytes(dstPort), ...u16Bytes(udpLen), 0x00, 0x00];
        const pseudo = [...srcIp, ...dstIp, 0x00, 17, ...u16Bytes(udpLen)];
        const udpChecksum = onesComplementChecksum([...pseudo, ...l4Bytes, ...l7Bytes]);
        l4Bytes[6] = (udpChecksum >>> 8) & 0xff;
        l4Bytes[7] = udpChecksum & 0xff;

        let chkValueText = `0x${toHex(udpChecksum, 4)} (Valid)`;
        let chkDescText = "RFC 1071 16-bit checksum over IPv4 pseudo-header + UDP header + payload. Detects bit errors; recalculated on NAT IP rewrite.";
        let chkCorrupted = false;

        if (corruptBitFlip) {
          // Flip bit(s) on the wire AFTER the sender/router computed the checksum
          l7Bytes[corruptBitFlip.l7RelIndex] ^= (corruptBitFlip.xorMask || 0x01);
          const zeroChkUdp = [...l4Bytes.slice(0, 6), 0x00, 0x00];
          const recalcChk = onesComplementChecksum([...pseudo, ...zeroChkUdp, ...l7Bytes]);
          chkValueText = `0x${toHex(udpChecksum, 4)} (INVALID! Recalc 0x${toHex(recalcChk, 4)})`;
          chkDescText = `CHECKSUM MISMATCH! Header carries 0x${toHex(udpChecksum, 4)}, but recomputing over the corrupted wire bytes yields 0x${toHex(recalcChk, 4)}. The UDP receiver detects the error and silently discards the datagram.`;
          chkCorrupted = true;
        }

        l4Layer = {
          id: "udp", cssClass: "layer-udp", name: "User Datagram Protocol (UDP)", range: [34, 41],
          fields: [
            { name: "Source Port", value: `${srcPort} (0x${toHex(srcPort, 4)})`, range: [34, 35], changed: false, desc: "Transmitting UDP port (optional in UDP; used here so the peer knows where to reply)." },
            { name: "Destination Port", value: `${dstPort} (0x${toHex(dstPort, 4)})`, range: [36, 37], changed: false, desc: dstPort === 53 ? "Receiving UDP port (53 = DNS)." : `Receiving UDP port (${dstPort}) demultiplexing the datagram to the target socket.` },
            { name: "Length", value: `${udpLen} bytes`, range: [38, 39], changed: false, desc: `Total UDP datagram length: 8-byte UDP header + ${l7Bytes.length}-byte application payload.` },
            { name: "Checksum", value: chkValueText, range: [40, 41], changed: changed.has("udpChecksum"), corrupted: chkCorrupted, desc: chkDescText }
          ]
        };
      } else {
        const tcpLen = 20 + l7Bytes.length;
        l4Bytes = [
          ...u16Bytes(srcPort), ...u16Bytes(dstPort),
          ...u32Bytes(seq), ...u32Bytes(ack),
          0x50, tcpFlags,
          ...u16Bytes(65535),
          0x00, 0x00, 0x00, 0x00
        ];
        const pseudo = [...srcIp, ...dstIp, 0x00, 6, ...u16Bytes(tcpLen)];
        const tcpChecksum = onesComplementChecksum([...pseudo, ...l4Bytes, ...l7Bytes]);
        l4Bytes[16] = (tcpChecksum >>> 8) & 0xff;
        l4Bytes[17] = tcpChecksum & 0xff;

        const flagNames = [];
        if (tcpFlags & 0x10) flagNames.push("ACK");
        if (tcpFlags & 0x08) flagNames.push("PSH");
        if (tcpFlags & 0x02) flagNames.push("SYN");
        const flagStr = flagNames.join(", ") || "NONE";

        l4Layer = {
          id: "tcp", cssClass: "layer-tcp", name: "Transmission Control Protocol (TCP)", range: [34, 53],
          fields: [
            { name: "Source Port", value: `${srcPort} (0x${toHex(srcPort, 4)})`, range: [34, 35], changed: false, desc: "Sender's TCP port." },
            { name: "Destination Port", value: `${dstPort} (0x${toHex(dstPort, 4)})`, range: [36, 37], changed: false, desc: "Receiver's TCP port (443 = HTTPS, 80 = HTTP, 8080 = Local Proxy)." },
            { name: "Sequence Number", value: `${seq} (0x${toHex(seq, 8)})`, range: [38, 41], changed: false, desc: "Byte-stream sequence number for reliable ordered delivery." },
            { name: "Acknowledgment Number", value: `${ack} (0x${toHex(ack, 8)})`, range: [42, 45], changed: false, desc: "Next sequence number expected from the peer." },
            { name: "Data Offset", value: "0x50 (20 bytes)", range: [46, 46], changed: false, desc: "Standard 20-byte TCP header." },
            { name: "Flags", value: `0x${toHex(tcpFlags, 2)} [${flagStr}]`, range: [47, 47], changed: false, desc: "TCP control bits governing connection setup and data push." },
            { name: "Window Size", value: "65535 (0xFFFF)", range: [48, 49], changed: false, desc: "Advertised receive buffer size for flow control." },
            { name: "Checksum", value: `0x${toHex(tcpChecksum, 4)} (Valid)`, range: [50, 51], changed: changed.has("tcpChecksum"), desc: "Computed over IPv4 pseudo-header + TCP header + payload. Recalculated on NAT IP rewrite." },
            { name: "Urgent Pointer", value: "0 (0x0000)", range: [52, 53], changed: false, desc: "Unused (URG=0)." }
          ]
        };
      }

      const bytes = [...ethBytes, ...ipHeader, ...l4Bytes, ...l7Bytes];

      const layers = [
        {
          id: "eth", cssClass: "layer-eth", name: "Ethernet II", range: [0, 13],
          fields: [
            { name: "Destination MAC", value: formatMac(dstMac), range: [0, 5], changed: changed.has("dstMac"), desc: "Layer 2 next-hop hardware address. Replaced at every router hop." },
            { name: "Source MAC", value: formatMac(srcMac), range: [6, 11], changed: changed.has("srcMac"), desc: "Layer 2 transmitting interface MAC address on this link." },
            { name: "EtherType", value: "0x0800 (IPv4)", range: [12, 13], changed: false, desc: "Encapsulated Layer 3 protocol (IPv4)." }
          ]
        },
        {
          id: "ip", cssClass: "layer-ip", name: "Internet Protocol Version 4 (IPv4)", range: [14, 33],
          fields: [
            { name: "Version & IHL", value: "0x45 (IPv4, 20B)", range: [14, 14], changed: false, desc: "IPv4 with 20-byte header." },
            { name: "DSCP / ECN", value: dscpEcnLabel || `0x${toHex(dscpEcn, 2)} (Best Effort)`, range: [15, 15], changed: changed.has("dscp"), desc: dscpEcnDesc || "DiffServ Code Point (6 bits) for scheduling priority + ECN (2 bits) for explicit congestion notification." },
            { name: "Total Length", value: `${ipTotalLen} bytes`, range: [16, 17], changed: false, desc: `20B IPv4 + ${l4Len}B ${l4.toUpperCase()} + ${l7Bytes.length}B payload.` },
            { name: "Identification", value: `0x${toHex(ipId, 4)}`, range: [18, 19], changed: false, desc: "IPv4 datagram identifier." },
            { name: "Flags & Frag Offset", value: "0x4000 (DF)", range: [20, 21], changed: false, desc: "Don't Fragment bit set." },
            { name: "Time to Live (TTL)", value: `${ttl} (0x${toHex(ttl, 2)})`, range: [22, 22], changed: changed.has("ttl"), desc: "Remaining hop limit. Decremented by 1 when the router forwards the packet." },
            { name: "Protocol", value: `${l4.toUpperCase()} (${ipProtoNum})`, range: [23, 23], changed: false, desc: "Layer 4 transport protocol number." },
            { name: "Header Checksum", value: `0x${toHex(ipChecksum, 4)} (Valid)`, range: [24, 25], changed: changed.has("ipChecksum"), desc: "RFC 1071 IPv4 checksum. Recalculated whenever TTL, DSCP/ECN, or NAT IPs change." },
            { name: "Source IP", value: formatIp(srcIp), range: [26, 29], changed: changed.has("srcIp"), desc: "IPv4 source address. Rewritten by NAT when leaving LAN." },
            { name: "Destination IP", value: formatIp(dstIp), range: [30, 33], changed: changed.has("dstIp"), desc: "IPv4 destination address used by Input Ports for Longest Prefix Match (LPM) lookup." }
          ]
        },
        l4Layer
      ];

      if (l7) {
        const l7Offset = 34 + l4Len;
        layers.push({
          id: l7.id,
          cssClass: l7.cssClass,
          name: l7.name,
          range: [l7Offset, bytes.length - 1],
          fields: l7.fields.map(f => {
            const isFlippedField = corruptBitFlip && f.name === corruptBitFlip.fieldName;
            return {
              name: f.name,
              value: isFlippedField ? corruptBitFlip.corruptedValue : f.value,
              range: [l7Offset + f.relRange[0], l7Offset + f.relRange[1]],
              changed: false,
              corrupted: Boolean(isFlippedField),
              desc: isFlippedField ? corruptBitFlip.corruptedDesc : f.desc
            };
          })
        });
      }

      return {
        id, phase, phaseColor, markerId, flagClass, protoLabel, hopLabel,
        linkIndex, dir, fromCol, toCol,
        srcIpStr: formatIp(srcIp), dstIpStr: formatIp(dstIp),
        ttl, badgeText, pillText: pillText || badgeText, info,
        dropped, dropReason, corrupted, title, desc, bytes, layers
      };
    }

    /** Helper: Generates 3 hops (Source -> Router -> Internet -> Target) or reverse */
    function buildThreeHopTrip({
      startId, direction, targetNode, phase, phaseColor, markerId, flagClass, protoLabel,
      l4, clientPort = 0, targetPort = 0, ipId, seq, ack, tcpFlags, badgeText, pillText, info, l7,
      titlePrefix, descBase, dropLastHop = false, corruptLastHop = null,
      sourceNode = "client" // "client" (4-node IP/TCP/UDP) or "local-cache" (6-node Local Web Cache)
    }) {
      const isProxySrc = sourceNode === "local-cache";
      const srcMac   = isProxySrc ? MACS.LOCAL_CACHE : MACS.CLIENT;
      const srcIp    = isProxySrc ? IPS.LOCAL_CACHE  : IPS.CLIENT;
      const srcName  = isProxySrc ? "Local Cache"    : "Client";
      const srcCol   = isProxySrc ? 1 : 0;
      const rtrCol   = isProxySrc ? 3 : 1;
      const inetCol  = isProxySrc ? 4 : 2;
      const lanLink  = isProxySrc ? 2 : 0;
      const wanLink  = isProxySrc ? 3 : 1;

      const targetMac  = targetNode === "dns" ? MACS.DNS : MACS.SERVER;
      const targetIp   = targetNode === "dns" ? IPS.DNS  : IPS.SERVER;
      const targetName = targetNode === "dns" ? "DNS"    : isProxySrc ? "Origin" : "Server";
      const targetCol  = isProxySrc ? 5 : 3;
      const targetLink = isProxySrc ? 4 : 2;
      const l4ChkKey   = l4 === "udp" ? "udpChecksum" : "tcpChecksum";
      const natOutChanged = ["srcMac", "dstMac", "srcIp", "ttl", "ipChecksum", l4ChkKey];
      const natInChanged  = ["srcMac", "dstMac", "dstIp", "ttl", "ipChecksum", l4ChkKey];

      if (direction === "out") {
        return [
          buildFrame({
            id: startId, phase, phaseColor, markerId, flagClass, protoLabel,
            hopLabel: `${srcName} → Router`, linkIndex: lanLink, dir: "fwd", fromCol: srcCol, toCol: rtrCol,
            srcMac, dstMac: MACS.ROUTER_LAN, srcIp, dstIp: targetIp,
            l4, srcPort: clientPort, dstPort: targetPort, ipId, ttl: 64, seq, ack, tcpFlags,
            badgeText, pillText, info, l7, changedFields: [],
            title: `${titlePrefix} · ${srcName} → Router (LAN)`,
            desc: `${descBase} ${srcName} addresses the L2 frame to the Router's LAN MAC while keeping L3 Dst IP set to ${formatIp(targetIp)}.`
          }),
          buildFrame({
            id: startId + 1, phase, phaseColor, markerId, flagClass, protoLabel,
            hopLabel: "Router → Internet", linkIndex: wanLink, dir: "fwd", fromCol: rtrCol, toCol: inetCol,
            srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: IPS.ROUTER_WAN, dstIp: targetIp,
            l4, srcPort: clientPort, dstPort: targetPort, ipId, ttl: 63, seq, ack, tcpFlags,
            badgeText, pillText, info: `${info} (NAT)`, l7,
            changedFields: natOutChanged,
            title: `${titlePrefix} · Router → Internet (LPM Route & NAT)`,
            desc: `Router looks up ${formatIp(targetIp)} via Longest Prefix Match (0.0.0.0/0 → WAN), performs Source NAT (${formatIp(srcIp)} → 203.0.113.5), decrements TTL (64 → 63), replaces MACs, and recalculates checksums.`
          }),
          buildFrame({
            id: startId + 2, phase,
            phaseColor: (dropLastHop || corruptLastHop) ? "#f43f5e" : phaseColor,
            markerId: (dropLastHop || corruptLastHop) ? "arr-red" : markerId,
            flagClass: (dropLastHop || corruptLastHop) ? "flag-drop" : flagClass, protoLabel,
            hopLabel: dropLastHop
              ? `Internet ✕ ${targetName}`
              : corruptLastHop ? `Internet → ${targetName} (Corrupt)` : `Internet → ${targetName}`,
            linkIndex: targetLink, dir: "fwd", fromCol: inetCol, toCol: targetCol,
            srcMac: MACS.EDGE, dstMac: targetMac, srcIp: IPS.ROUTER_WAN, dstIp: targetIp,
            l4, srcPort: clientPort, dstPort: targetPort, ipId, ttl: 56, seq, ack, tcpFlags,
            badgeText: dropLastHop ? "DROPPED" : corruptLastHop ? "BAD CHK" : badgeText,
            pillText: dropLastHop ? `✕ ${pillText} LOST` : corruptLastHop ? (corruptLastHop.pillText || "✕ BAD CHECKSUM") : pillText,
            info: dropLastHop
              ? `${info} [DROPPED AT CONGESTED ROUTER]`
              : corruptLastHop ? `${info} [1010 → 1001 · SILENT DISCARD]` : `${info} (TTL -7)`,
            l7, dropped: dropLastHop, corrupted: Boolean(corruptLastHop), corruptBitFlip: corruptLastHop,
            changedFields: ["srcMac", "dstMac", "ttl", "ipChecksum"],
            title: dropLastHop
              ? `${titlePrefix} · Internet ✕ ${targetName} (PACKET DROPPED!)`
              : corruptLastHop
              ? `${titlePrefix} · Internet → ${targetName} (BIT-FLIP & CHECKSUM FAIL!)`
              : `${titlePrefix} · Internet → ${targetName} (Backbone Transit)`,
            desc: dropLastHop
              ? (l4 === "tcp"
                ? `Congestion at an Internet transit router drops this TCP segment! Unlike UDP, TCP tracks Seq=1013 with a Retransmission Timeout (RTO) timer and will automatically retransmit it.`
                : `Congestion at an Internet transit router causes this UDP datagram to be silently DROPPED. Because UDP has no sequence numbers, ACKs, or retransmission timers, the packet is never resent!`)
              : corruptLastHop
              ? (corruptLastHop.hopDesc || `Line noise flipped bits in transit. When the UDP Server verifies the RFC 1071 checksum, it fails—so UDP silently discards the packet without alerting the sender!`)
              : `After 7 transit hops across the Internet backbone (TTL 63 → 56, IPv4 checksum updated), the frame arrives at ${targetName} (${formatIp(targetIp)}).`
          })
        ];
      } else {
        return [
          buildFrame({
            id: startId, phase, phaseColor, markerId, flagClass, protoLabel,
            hopLabel: `${targetName} → Internet`, linkIndex: targetLink, dir: "rev", fromCol: targetCol, toCol: inetCol,
            srcMac: targetMac, dstMac: MACS.EDGE, srcIp: targetIp, dstIp: IPS.ROUTER_WAN,
            l4, srcPort: targetPort, dstPort: clientPort, ipId, ttl: 64, seq, ack, tcpFlags,
            badgeText, pillText, info, l7, changedFields: [],
            title: `${titlePrefix} · ${targetName} → Internet`,
            desc: `${descBase} ${targetName} addresses the reply to the Router's public WAN IP (203.0.113.5${clientPort ? `:${clientPort}` : ""}).`
          }),
          buildFrame({
            id: startId + 1, phase, phaseColor, markerId, flagClass, protoLabel,
            hopLabel: "Internet → Router", linkIndex: wanLink, dir: "rev", fromCol: inetCol, toCol: rtrCol,
            srcMac: MACS.ISP, dstMac: MACS.ROUTER_WAN, srcIp: targetIp, dstIp: IPS.ROUTER_WAN,
            l4, srcPort: targetPort, dstPort: clientPort, ipId, ttl: 57, seq, ack, tcpFlags,
            badgeText, pillText, info: `${info} (TTL -7)`, l7,
            changedFields: ["srcMac", "dstMac", "ttl", "ipChecksum"],
            title: `${titlePrefix} · Internet → Router (Backbone Return)`,
            desc: `The response crosses 7 backbone hops (TTL 64 → 57, IPv4 checksum updated) and reaches the Router's WAN interface.`
          }),
          buildFrame({
            id: startId + 2, phase, phaseColor, markerId, flagClass, protoLabel,
            hopLabel: `Router → ${srcName}`, linkIndex: lanLink, dir: "rev", fromCol: rtrCol, toCol: srcCol,
            srcMac: MACS.ROUTER_LAN, dstMac: srcMac, srcIp: targetIp, dstIp: srcIp,
            l4, srcPort: targetPort, dstPort: clientPort, ipId, ttl: 56, seq, ack, tcpFlags,
            badgeText, pillText, info: `${info} (Rev NAT)`, l7,
            changedFields: natInChanged,
            title: `${titlePrefix} · Router → ${srcName} (Reverse NAT)`,
            desc: `Router restores Dst IP 203.0.113.5 → ${formatIp(srcIp)} via Reverse NAT, decrements TTL (57 → 56), recalculates checksums, and delivers on LAN.`
          })
        ];
      }
    }

    /* =========================================================================
       2. BUILD ALL 17 PROTOCOLS (ROUTER DATA PLANE, TCP, UDP, DNS, WEB CACHE)
       ========================================================================= */
    function buildRouterInputProtocol() {
      // Exact Kurose & Ross Input Port Queuing / HOL Blocking 3x3 example (Screenshot 1):
      // t: In1=[Red1, Blue2], In2=[Blue1], In3=[Red2, Green1]
      const redDst   = [200, 23, 18, 10]; // Matches 200.23.18.0/23 (LPM beats /21) -> Out 1 (Red)
      const blueDst  = [200, 23, 24, 55]; // Matches 200.23.24.0/22 -> Out 2 (Blue)
      const greenDst = [200, 23, 30, 88]; // Matches 200.23.30.0/24 -> Out 3 (Green)

      const mk = (tag, txt, desc) => buildUdpAppPayload([{ name: "3×3 Switch Pkt", value: tag, raw: txt, desc }], `Router 3×3 Payload (${tag})`);

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "IN-Q/LPM",
          hopLabel: "In 1 → Out 1 (Red)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 1, 1], dstIp: redDst,
          l4: "udp", srcPort: 40001, dstPort: 8000, ipId: 0xa101, ttl: 63,
          badgeText: "t: RED #1", pillText: "RED #1 (In1→Out1)", info: "Time t: In 1 LPM (/23 beats /21) → Red #1 wins Out 1",
          l7: mk("RED #1 (In 1 → Out 1)", "RED-1:LPM=/23", "Time t: Input 1 runs Longest Prefix Match (200.23.18.0/23 beats /21) and transfers Red #1 to Output Port 1."),
          changedFields: ["ttl", "ipChecksum"],
          title: "Time t · Step 1: In 1 Transfers Red #1 → Out 1 (Longest Prefix Match /23)",
          desc: "At time t, Input 1 holds [Red #1, Blue #2], Input 2 holds [Blue #1], and Input 3 holds [Red #2, Green #1]. Input 1's Red #1 matches 200.23.18.0/23 and wins access to Output Port 1."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "IN-Q/LPM",
          hopLabel: "In 2 → Out 2 (Blue)", linkIndex: 3, dir: "fwd", fromCol: 1, toCol: 4,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 2, 1], dstIp: blueDst,
          l4: "udp", srcPort: 40002, dstPort: 8000, ipId: 0xa102, ttl: 63,
          badgeText: "t: BLUE #1", pillText: "BLUE #1 (In2→Out2)", info: "Time t: No conflict! In 2 transfers Blue #1 → Out 2 in parallel",
          l7: mk("BLUE #1 (In 2 → Out 2)", "BLUE-1:OUT2", "Time t: Input 2's Blue #1 targets Output Port 2 with no contention, crossing the fabric in parallel with Red #1."),
          changedFields: ["ttl", "ipChecksum"],
          title: "Time t · Step 2: In 2 Transfers Blue #1 → Out 2 (No Contention)",
          desc: "Also at time t, Input 2's Blue #1 targets Output Port 2 (Blue). Because Output 2 has no contention, Blue #1 crosses the fabric smoothly."
        }),
        buildFrame({
          id: 3, phase: 1, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-drop", protoLabel: "HOL BLOCK",
          hopLabel: "In 3 ✕ Out 1 (Busy!)", linkIndex: 4, dir: "fwd", fromCol: 2, toCol: 3,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 3, 1], dstIp: redDst,
          l4: "udp", srcPort: 40003, dstPort: 8000, ipId: 0xa103, ttl: 63,
          badgeText: "t: BLOCKED", pillText: "✕ RED #2 BLOCKED", info: "Output Port 1 Contention! Lower Red #2 BLOCKED at In 3",
          l7: mk("RED #2 (BLOCKED!)", "RED-2:CONTENTION", "Output Port Contention: Only ONE Red datagram can enter Output 1 per slot. Lower Red #2 must stay queued at Input 3!"),
          dropped: true, dropReason: "OUT 1 BUSY (WAIT)",
          title: "Time t · Step 3: Output Port Contention — Lower Red #2 is BLOCKED!",
          desc: "Only ONE Red datagram can be transferred to Output 1 at time t! Input 3's Red #2 is BLOCKED and must remain at the front of Input 3's queue—trapping Green #1 right behind it!"
        }),
        buildFrame({
          id: 4, phase: 2, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "IN-Q/LPM",
          hopLabel: "In 1 → Out 2 (Blue)", linkIndex: 1, dir: "fwd", fromCol: 0, toCol: 4,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 1, 2], dstIp: blueDst,
          l4: "udp", srcPort: 40004, dstPort: 8000, ipId: 0xa104, ttl: 63,
          badgeText: "t+1: BLUE #2", pillText: "BLUE #2 (In1→Out2)", info: "Time t+1: In 1 advances! Blue #2 crosses diagonally → Out 2",
          l7: mk("BLUE #2 (In 1 → Out 2)", "BLUE-2:DIAG-OUT2", "Time t+1: Because Red #1 left Input 1, Blue #2 moves to the front and transfers diagonally to Output Port 2."),
          changedFields: ["ttl", "ipChecksum"],
          title: "Time t+1 · Step 4: One Packet Time Later — In 1 Transfers Blue #2 → Out 2",
          desc: "One packet time later (t+1): Input 1's Blue #2 has advanced to the front and crosses diagonally to Output Port 2 (Blue)."
        }),
        buildFrame({
          id: 5, phase: 2, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-drop", protoLabel: "HOL BLOCK",
          hopLabel: "In 3 → Out 1 (Green HOL!)", linkIndex: 4, dir: "fwd", fromCol: 2, toCol: 3,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 3, 1], dstIp: redDst,
          l4: "udp", srcPort: 40003, dstPort: 8000, ipId: 0xa103, ttl: 63,
          badgeText: "t+1: HOL!", pillText: "RED #2 (GREEN HOL!)", info: "HOL BLOCKING! Green #1 waits at In 3 even though Out 3 is EMPTY!",
          l7: mk("RED #2 (Causes Green HOL!)", "RED-2:HOL-GREEN", "Head-of-Line (HOL) Blocking: Red #2 occupies Input 3's front slot at t+1, forcing Green #1 to wait even though Output Port 3 is completely idle!"),
          title: "Time t+1 · Step 5: Head-of-Line (HOL) Blocking — Green #1 Stuck Behind Red #2!",
          desc: "Exact textbook HOL Blocking! At t+1, Red #2 finally transfers from Input 3 to Output 1—meaning Green #1 behind it STILL cannot move forward, even though Output Port 3 (Green) is 100% empty and idle!"
        }),
        buildFrame({
          id: 6, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "IN-Q/LPM",
          hopLabel: "In 3 → Out 3 (Green)", linkIndex: 5, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 3, 2], dstIp: greenDst,
          l4: "udp", srcPort: 40005, dstPort: 8000, ipId: 0xa105, ttl: 63,
          badgeText: "t+2: GREEN", pillText: "GREEN #1 (In3→Out3)", info: "Time t+2: Green #1 finally unblocked! (Solved in practice by VOQ)",
          l7: mk("GREEN #1 (Unblocked at t+2)", "GREEN-1:OUT3", "Time t+2: After suffering 1 slot of unnecessary HOL blocking delay, Green #1 finally crosses to Output Port 3."),
          changedFields: ["ttl", "ipChecksum"],
          title: "Time t+2 · Step 6: Green #1 Unblocked → Out 3 (Why Routers Use VOQ)",
          desc: "Only at t+2 does Green #1 finally cross to Output Port 3. Input queuing causes both HOL blocking delay and potential input buffer overflow—solved by Virtual Output Queues (VOQ) and fast switch fabrics!"
        })
      ];

      return {
        id: "router-input",
        topology: "router-3x3",
        routerMode: "input",
        subtitle: "3×3 Switch Fabric · 6 Steps · Kurose & Ross Input Port Queuing & HOL Blocking (t, t+1, t+2)",
        topoTitle: "Router Data Plane (1): Input Port Queuing — Output Contention & Head-of-Line (HOL) Blocking",
        dimmedNodes: [],
        phases: [
          { label: "1. Time t (1–2)", startHop: 0, color: "#38bdf8" },
          { label: "2. Contention (3)", startHop: 2, color: "#f43f5e" },
          { label: "3. Time t+1 · HOL (4–5)", startHop: 3, color: "#fbbf24" },
          { label: "4. Time t+2 (6)", startHop: 5, color: "#34d399" }
        ],
        hops
      };
    }

    function buildRouterSwitchingProtocol() {
      const mk = (tag, txt, desc) => buildUdpAppPayload([{ name: "Fabric Architecture", value: tag, raw: txt, desc }], `Switching Fabric Demo (${tag})`);
      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#fbbf24", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "MEMORY",
          hopLabel: "In 1 → Out 1 (Memory)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: [10, 1, 0, 1], dstIp: [198, 51, 100, 1],
          l4: "udp", srcPort: 41001, dstPort: 9000, ipId: 0xb101, ttl: 63,
          badgeText: "VIA MEM", pillText: "MEM: 2× BUS COPY", info: "1st-Gen: CPU copies pkt In→RAM→Out (Speed ≤ B/2!)",
          l7: mk("Switching via Memory", "FABRIC:MEMORY", "1st-generation routers copied packets across the system bus TWICE (Input→RAM, RAM→Output), limiting speed to half the memory bandwidth B/2."),
          title: "Architecture 1 (Switching via Memory) · Step 1: Double System-Bus Copy",
          desc: "In 1st-generation routers, an input port interrupts the routing CPU to copy the packet into RAM, then copies it out again—crossing the shared memory bus TWICE (max throughput B/2)."
        }),
        buildFrame({
          id: 2, phase: 1, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "BUS",
          hopLabel: "In 2 → Out 2 (Bus)", linkIndex: 3, dir: "fwd", fromCol: 1, toCol: 4,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.ROUTER_LAN, srcIp: [10, 2, 0, 2], dstIp: [198, 51, 100, 2],
          l4: "udp", srcPort: 41002, dstPort: 9000, ipId: 0xb102, ttl: 63,
          badgeText: "VIA BUS", pillText: "SHARED BUS (1 AT TIME)", info: "Shared Bus: No CPU needed, but only 1 pkt crosses bus at a time!",
          l7: mk("Switching via Shared Bus", "FABRIC:BUS", "Input port prepends an internal label and sends directly across a shared bus—bypassing CPU, but bus contention limits speed to 1 packet at a time."),
          title: "Architecture 2 (Switching via Shared Bus) · Step 2: Bus Contention Bottleneck",
          desc: "Switching via a shared bus eliminates the CPU copy, but all N input ports compete for one shared bus—so only 1 packet can cross at a time (good for enterprise routers, too slow for core routers)."
        }),
        buildFrame({
          id: 3, phase: 2, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "CROSSBAR",
          hopLabel: "In 1 → Out 1 (Xbar)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: [10, 1, 0, 10], dstIp: [200, 23, 18, 10],
          l4: "udp", srcPort: 41010, dstPort: 9000, ipId: 0xb103, ttl: 63,
          badgeText: "XBAR 1→1", pillText: "XBAR: In1 → Out1", info: "Crossbar (1/3 Parallel): Closes crosspoint (In 1, Out 1)",
          l7: mk("Crossbar Path (1,1)", "XBAR:1->1", "An N×N Crossbar Interconnection Network uses 2N buses so multiple non-conflicting input→output pairs cross SIMULTANEOUSLY!"),
          title: "Architecture 3 (Crossbar Network) · Step 3: Parallel Path 1 (In 1 → Out 1)",
          desc: "A Crossbar fabric overcomes single-bus limits using 2N internal buses. Closing switch point (In 1, Out 1) forwards Red at full line rate—while other buses stay free!"
        }),
        buildFrame({
          id: 4, phase: 2, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "CROSSBAR",
          hopLabel: "In 2 → Out 2 (Xbar)", linkIndex: 3, dir: "fwd", fromCol: 1, toCol: 4,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.ROUTER_LAN, srcIp: [10, 2, 0, 20], dstIp: [200, 23, 24, 20],
          l4: "udp", srcPort: 41020, dstPort: 9000, ipId: 0xb104, ttl: 63,
          badgeText: "XBAR 2→2", pillText: "XBAR: In2 → Out2", info: "Crossbar (2/3 Parallel): Simultaneously closes (In 2, Out 2)!",
          l7: mk("Crossbar Path (2,2)", "XBAR:2->2", "In the exact same clock cycle, crosspoint (In 2, Out 2) transfers Blue simultaneously with zero bus contention!"),
          title: "Architecture 3 (Crossbar Network) · Step 4: Parallel Path 2 (In 2 → Out 2)",
          desc: "In the same time slot, crosspoint (In 2, Out 2) closes to move Blue in parallel with Red—impossible on a shared bus!"
        }),
        buildFrame({
          id: 5, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "CROSSBAR",
          hopLabel: "In 3 → Out 3 (Xbar)", linkIndex: 5, dir: "fwd", fromCol: 2, toCol: 4,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.ROUTER_LAN, srcIp: [10, 3, 0, 30], dstIp: [200, 23, 30, 30],
          l4: "udp", srcPort: 41030, dstPort: 9000, ipId: 0xb105, ttl: 63,
          badgeText: "XBAR 3→3", pillText: "XBAR: In3 → Out3", info: "Crossbar (3/3 Parallel): Full 3×R_line aggregate throughput!",
          l7: mk("Crossbar Path (3,3)", "XBAR:3->3", "All 3 input ports transfer simultaneously across the 3×3 Crossbar—achieving N × R_line non-blocking throughput!"),
          title: "Architecture 3 (Crossbar Network) · Step 5: Parallel Path 3 (In 3 → Out 3)",
          desc: "All three inputs (Red, Blue, Green) cross simultaneously! When N inputs converge on the SAME output port at N × R_line, packets must be buffered at the Output Port (next scenario)."
        }),
        buildFrame({
          id: 6, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "CROSSBAR",
          hopLabel: "Out 1 → Link 1", linkIndex: 6, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: [10, 1, 0, 10], dstIp: [200, 23, 18, 10],
          l4: "udp", srcPort: 41010, dstPort: 9000, ipId: 0xb103, ttl: 63,
          badgeText: "TX OUT 1", pillText: "OUT 1 LINK TX", info: "Outgoing L2 MACs written & serialized onto 1 Gbps link",
          l7: mk("Serialized on Link 1", "XBAR:TX-OUT1", "Output Port 1 wraps the datagram in a fresh Ethernet II frame and transmits it at line rate R."),
          changedFields: ["srcMac", "dstMac"],
          title: "Architecture 3 (Crossbar Network) · Step 6: Output Port 1 Serializes onto Wire",
          desc: "Output Port 1 writes fresh next-hop L2 MAC headers and transmits the packet onto outgoing Link 1."
        })
      ];

      return {
        id: "router-switching",
        topology: "router-3x3",
        routerMode: "switching",
        subtitle: "3×3 Switch Fabric · 6 Steps · Switching via Memory (B/2), Shared Bus (1×R), & Crossbar (N×R)",
        topoTitle: "Router Data Plane (2): Switching Fabric — Memory vs. Shared Bus vs. Parallel Crossbar",
        dimmedNodes: [],
        phases: [
          { label: "1. Memory (1)", startHop: 0, color: "#fbbf24" },
          { label: "2. Bus (2)", startHop: 1, color: "#c084fc" },
          { label: "3. Parallel Crossbar (3–6)", startHop: 2, color: "#34d399" }
        ],
        hops
      };
    }

    function buildRouterOutputProtocol() {
      // Exact Kurose & Ross Output Port Queuing 3x3 example (Screenshot 2) + ECN & Tail Drop:
      // t: In1=[Red1, Green1, Blue2], In2=[Blue1], In3=[Red2, Red3]
      const redDst   = [93, 184, 216, 34];
      const blueDst  = [198, 51, 100, 20];
      const greenDst = [203, 0, 113, 88];
      const mk = (tag, txt, desc) => buildUdpAppPayload([{ name: "Output Queue Pkt", value: tag, raw: txt, desc }], `Output Port Queuing (${tag})`);

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "OUT-Q",
          hopLabel: "In 1 → Out 1 (Red #1)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 1, 1], dstIp: redDst,
          l4: "tcp", srcPort: 51001, dstPort: 443, ipId: 0xc101, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x02, dscpEcnLabel: "0x02 (ECN=10 · ECT(0) Capable)",
          badgeText: "t: RED #1", pillText: "RED #1 → OUT1 (1/3)", info: "Time t: Fabric speed N×R_line moves Red #1 into Out 1 (1/3)",
          l7: mk("RED #1 (t · Buffer 1/3)", "RED-1:SLOT1", "Time t: Input 1's Red #1 enters Output Port 1's buffer (slot 1 of 3) with ECN=10 (ECT)."),
          title: "Time t · Step 1: In 1 Moves Red #1 → Out 1 Buffer (1 / 3)",
          desc: "With a fast fabric (speedup N × R_line), BOTH Red packets at Input 1 and Input 3 can enter Output Port 1 in the SAME time slot t! Red #1 takes slot 1 of 3."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "OUT-Q",
          hopLabel: "In 3 → Out 1 (Red #2)", linkIndex: 4, dir: "fwd", fromCol: 2, toCol: 3,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 3, 1], dstIp: redDst,
          l4: "tcp", srcPort: 51002, dstPort: 443, ipId: 0xc102, ttl: 63, seq: 2001, ack: 6001, tcpFlags: 0x18,
          dscpEcn: 0x02, dscpEcnLabel: "0x02 (ECN=10 · ECT(0) Capable)",
          badgeText: "t: RED #2", pillText: "RED #2 → OUT1 (2/3)", info: "Time t: BOTH Reds enter Out 1! Arrival rate > Line R → Queuing!",
          l7: mk("RED #2 (t · Buffer 2/3)", "RED-2:SLOT2", "Output Port Queuing: Red #2 arrives at Output 1 in the same slot t, queueing behind Red #1 because outgoing link speed is only 1×R!"),
          title: "Time t · Step 2: In 3 Moves Red #2 → Out 1 Buffer (2 / 3 · Output Queuing!)",
          desc: "Just like the slide: at time t, Red #2 ALSO crosses from Input 3 into Output Port 1! Because 2 packets arrived in 1 packet time while Link 1 transmits only 1, Output Port 1 now buffers 2 Red packets!"
        }),
        buildFrame({
          id: 3, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "OUT-Q",
          hopLabel: "In 2 → Out 2 (Blue #1)", linkIndex: 3, dir: "fwd", fromCol: 1, toCol: 4,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 2, 1], dstIp: blueDst,
          l4: "udp", srcPort: 51003, dstPort: 5000, ipId: 0xc103, ttl: 63,
          badgeText: "t: BLUE #1", pillText: "BLUE #1 → OUT2", info: "Time t: In 2 moves Blue #1 into Out 2 Buffer (1/3)",
          l7: mk("BLUE #1 (t · Out 2)", "BLUE-1:OUT2", "Time t: Input 2 moves Blue #1 cleanly into Output Port 2's buffer."),
          title: "Time t · Step 3: In 2 Moves Blue #1 → Out 2 Buffer (1 / 3)",
          desc: "Simultaneously at time t, Blue #1 moves from Input 2 into Output Port 2."
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "OUT-Q",
          hopLabel: "In 1 → Out 3 (Green #1)", linkIndex: 2, dir: "fwd", fromCol: 0, toCol: 4,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 1, 2], dstIp: greenDst,
          l4: "udp", srcPort: 51004, dstPort: 5000, ipId: 0xc104, ttl: 63,
          badgeText: "t+1: GREEN", pillText: "GREEN #1 → OUT3", info: "Time t+1: No HOL! Green #1 crosses diagonally In 1 → Out 3",
          l7: mk("GREEN #1 (t+1 · Out 3)", "GREEN-1:OUT3", "One packet time later (t+1): Input 1's Green #1 crosses diagonally to Output Port 3 without any HOL blocking!"),
          title: "Time t+1 · Step 4: One Packet Time Later — Green #1 Crosses In 1 → Out 3",
          desc: "One packet time later (t+1): Because Red #1 did NOT stall at Input 1, Green #1 immediately advances and crosses diagonally to Output Port 3!"
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#a3e635", markerId: "arr-lime", flagClass: "flag-ecn", protoLabel: "ECN MARK",
          hopLabel: "In 3 → Out 1 (ECN=11)", linkIndex: 4, dir: "fwd", fromCol: 2, toCol: 3,
          srcMac: MACS.LOCAL_DNS, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 3, 2], dstIp: redDst,
          l4: "tcp", srcPort: 51005, dstPort: 443, ipId: 0xc105, ttl: 63, seq: 3001, ack: 7001, tcpFlags: 0x18,
          dscpEcn: 0x03, dscpEcnLabel: "0x03 (ECN=11 · CE Congestion Marked!)",
          dscpEcnDesc: "MARKED BY OUTPUT PORT AQM! Byte 15 ECN bits changed 10 (ECT) → 11 (CE: Congestion Experienced) when Output Port 1 hit 3/3 capacity.",
          badgeText: "t+1: ECN CE", pillText: "RED #3 (ECN=11 · 3/3)", info: "Out 1 Buffer 3/3 FULL! AQM marks ECN 10 → 11 (CE) in byte 15!",
          l7: mk("RED #3 (ECN=11 · FULL 3/3)", "RED-3:ECN=11", "Time t+1: Red #3 from Input 3 fills Output Port 1's 3rd buffer slot. AQM sets ECN=11 (CE) in byte 15 to warn endpoints!"),
          changedFields: ["dscp", "ipChecksum"],
          title: "Time t+1 · Step 5: Red #3 Fills Out 1 (3 / 3 FULL) — AQM Marks ECN=11 (CE)!",
          desc: "Inspect IPv4 byte 15! Red #3 from Input 3 fills Output Port 1's 3rd and final slot (3/3). Active Queue Management (AQM / RED) marks ECN=11 (CE) and updates the IPv4 checksum to signal congestion proactively."
        }),
        buildFrame({
          id: 6, phase: 2, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-drop", protoLabel: "TAIL DROP",
          hopLabel: "In 1 ✕ Out 1 (OVERFLOW)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.CLIENT, dstMac: MACS.ROUTER_LAN, srcIp: [10, 0, 1, 9], dstIp: redDst,
          l4: "tcp", srcPort: 51009, dstPort: 443, ipId: 0xc109, ttl: 63, seq: 4001, ack: 8001, tcpFlags: 0x18,
          dscpEcn: 0x02, dscpEcnLabel: "0x02 (ECN=10 · ECT(0) Capable)",
          badgeText: "TAIL DROP", pillText: "✕ RED #4 OVERFLOW", info: "OUTPUT BUFFER OVERFLOW! Out 1 is 3/3 FULL → Tail Drop discards Red #4",
          l7: mk("RED #4 (BUFFER OVERFLOW!)", "RED-4:DROPPED", "Queueing & Loss due to Output Port Buffer Overflow! All 3 slots at Output 1 are full, so Tail Drop discards Red #4."),
          dropped: true, dropReason: "OUT 1 FULL (DROP)",
          title: "Phase 3 (Output Buffer Overflow) · Step 6: Tail Drop Discards Red #4!",
          desc: "Loss due to output port buffer overflow! When Red #4 arrives while Output Port 1's buffer is 3/3 full, Tail Drop discards the newly arriving packet immediately."
        }),
        buildFrame({
          id: 7, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "OUT-TX",
          hopLabel: "Out 1 → Link 1 (Red #1)", linkIndex: 6, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: [10, 0, 1, 1], dstIp: redDst,
          l4: "tcp", srcPort: 51001, dstPort: 443, ipId: 0xc101, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x02, dscpEcnLabel: "0x02 (ECN=10 · ECT(0) Capable)",
          badgeText: "TX RED #1", pillText: "TX RED #1 (Link 1)", info: "FIFO Drain 1/3: Out 1 sends Red #1 onto Link 1 (Buffer 2/3)",
          l7: mk("RED #1 (Transmitted)", "RED-1:TX-OK", "Output Port 1 serializes Red #1 from the head of its FIFO queue onto Link 1 at rate R, leaving [Red #2, #3 ECN]."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 4 (FIFO Drain) · Step 7: Out 1 Transmits Red #1 on Link 1 (2 / 3)",
          desc: "Output Port 1 drains in FIFO order: Red #1 leaves the front slot onto Link 1, shifting Red #2 and #3 ECN forward (buffer drops 3/3 → 2/3)."
        }),
        buildFrame({
          id: 8, phase: 3, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "OUT-TX",
          hopLabel: "Out 1 → Link 1 (Red #2)", linkIndex: 6, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: [10, 0, 3, 1], dstIp: redDst,
          l4: "tcp", srcPort: 51002, dstPort: 443, ipId: 0xc102, ttl: 63, seq: 2001, ack: 6001, tcpFlags: 0x18,
          dscpEcn: 0x02, dscpEcnLabel: "0x02 (ECN=10 · ECT(0) Capable)",
          badgeText: "TX RED #2", pillText: "TX RED #2 (Link 1)", info: "FIFO Drain 2/3: Out 1 sends Red #2 onto Link 1 (Buffer 1/3)",
          l7: mk("RED #2 (Transmitted)", "RED-2:TX-OK", "Output Port 1 transmits Red #2 next in FIFO order, advancing ECN-marked Red #3 to the head of the queue."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 4 (FIFO Drain) · Step 8: Out 1 Transmits Red #2 on Link 1 (1 / 3)",
          desc: "Next in FIFO order, Red #2 leaves Output Port 1 onto Link 1, advancing ECN-marked Red #3 to the head slot (buffer drops 2/3 → 1/3)."
        }),
        buildFrame({
          id: 9, phase: 3, phaseColor: "#a3e635", markerId: "arr-lime", flagClass: "flag-ecn", protoLabel: "ECN TX",
          hopLabel: "Out 1 → Link 1 (ECN #3)", linkIndex: 6, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: [10, 0, 3, 2], dstIp: redDst,
          l4: "tcp", srcPort: 51005, dstPort: 443, ipId: 0xc105, ttl: 63, seq: 3001, ack: 7001, tcpFlags: 0x18,
          dscpEcn: 0x03, dscpEcnLabel: "0x03 (ECN=11 · CE Congestion Marked!)",
          badgeText: "TX ECN #3", pillText: "TX RED #3 (ECN=11)", info: "FIFO Drain 3/3: ECN=11 delivered → receiver echoes ECE to slow TCP!",
          l7: mk("RED #3 (ECN=11 Delivered)", "RED-3:ECN-TX", "Red #3 leaves Link 1 carrying ECN=11 (CE), warning the TCP endpoints to slow down before further buffer overflow occurs."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 4 (ECN Delivered) · Step 9: Out 1 Transmits ECN-Marked Red #3 (0 / 3)",
          desc: "Finally, Red #3 leaves Link 1 carrying ECN=11 (CE). Output Port 1's buffer is now empty (0/3), and the receiver will echo ECE back to throttle the TCP sender!"
        })
      ];

      return {
        id: "router-output",
        topology: "router-3x3",
        routerMode: "output",
        subtitle: "3×3 Switch Fabric · 9 Steps · Kurose & Ross Output Port Queuing, ECN Marking & Buffer Overflow",
        topoTitle: "Router Data Plane (3): Output Port Queuing — Speedup N×R, ECN Marking & Tail Drop",
        dimmedNodes: [],
        phases: [
          { label: "1. Time t (1–3)", startHop: 0, color: "#f43f5e" },
          { label: "2. t+1 & ECN (4–5)", startHop: 3, color: "#a3e635" },
          { label: "3. Overflow Drop (6)", startHop: 5, color: "#f43f5e" },
          { label: "4. FIFO Drain (7–9)", startHop: 6, color: "#34d399" }
        ],
        hops
      };
    }

    function buildRouterSchedPriorityProtocol() {
      // Exact Kurose & Ross Non-Preemptive Priority Scheduling example (Screenshot 3):
      // Arrivals: 1(Red), 2(Green), 3(Red), 4(Red while 2 in service!), 5(Green)
      // Departures: 1 -> 3 -> 2 -> 4 -> 5
      const dst = [93, 184, 216, 34];
      const src = [203, 0, 113, 5];
      const mk = (id, cls, note) => buildUdpAppPayload([
        { name: "Packet ID & Class", value: `Pkt #${id} (${cls})`, raw: `PKT-${id}:${cls}`, desc: note }
      ], `Priority Scheduling — Pkt #${id} (${cls})`);

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "PRIO",
          hopLabel: "Arrive → High Q → Link R", linkIndex: 8, dir: "fwd", fromCol: 0, toCol: 5,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 50001, dstPort: 5060, ipId: 0xe101, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (DSCP EF · High Priority Red)",
          badgeText: "ARR #1 (H)", pillText: "PKT 1 (HIGH) → LINK", info: "t=0: High-Priority Pkt 1 passes empty High Q directly into Link R",
          l7: mk(1, "HIGH-RED", "Pkt 1 (Red, High Priority, DSCP EF) arrives at idle link and passes straight through empty High Q into Link R [0..1]."),
          title: "Phase 1 (Pkt 1 in Service) · Step 1: High-Priority Pkt 1 Passes Empty High Q → Link R",
          desc: "At t=0, Link R is idle. High-Priority Pkt 1 (Red, DSCP EF 0xB8) passes through the classifier and empty High Priority Queue straight into Link R to begin transmission."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "PRIO",
          hopLabel: "Arrive → Low Q (Pkt 2)", linkIndex: 1, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 50002, dstPort: 443, ipId: 0xe102, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (DSCP BE · Low Priority Green)",
          badgeText: "ARR #2 (L)", pillText: "PKT 2 (LOW) → Q2", info: "While Pkt 1 transmits, Low-Priority Pkt 2 queues in Low Q",
          l7: mk(2, "LOW-GRN", "Pkt 2 (Green, Low Priority, DSCP BE) arrives while Pkt 1 is being transmitted; it waits in the Low Priority Queue."),
          title: "Phase 1 (Pkt 1 Busy) · Step 2: Low-Priority Pkt 2 Arrives & Waits in Low Q",
          desc: "While Pkt 1 is still in service, Low-Priority Pkt 2 (Green, DSCP 0x00) arrives. The classifier routes it to the Low Priority Queue to wait."
        }),
        buildFrame({
          id: 3, phase: 0, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "PRIO",
          hopLabel: "Arrive → High Q (Pkt 3)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 2,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 50003, dstPort: 5060, ipId: 0xe103, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (DSCP EF · High Priority Red)",
          badgeText: "ARR #3 (H)", pillText: "PKT 3 (HIGH) → Q1", info: "Pkt 3 (High) arrives while Pkt 1 finishes! (Pkt 1 departs)",
          l7: mk(3, "HIGH-RED", "Pkt 3 (Red, High Priority) arrives AFTER Pkt 2, entering the High Priority Queue right as Pkt 1 finishes."),
          title: "Phase 1 (Pkt 1 Departs) · Step 3: High-Priority Pkt 3 Arrives; Pkt 1 Departs!",
          desc: "High-Priority Pkt 3 (Red) arrives AFTER Pkt 2 and enters the High Priority Queue. Pkt 1 completes transmission and departs (Departures: [1])."
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "PRIO",
          hopLabel: "High Q → Link R (Pkt 3)", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 50003, dstPort: 5060, ipId: 0xe103, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (DSCP EF · High Priority Red)",
          badgeText: "TX #3 (H!)", pillText: "PKT 3 JUMPS AHEAD!", info: "Priority picks Pkt 3 BEFORE Pkt 2! Departures: [1, 3]",
          l7: mk(3, "HIGH-RED", "Priority Scheduler always picks from the highest non-empty queue: Pkt 3 jumps ahead of waiting Pkt 2!"),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 2 (Priority Jump!) · Step 4: Pkt 3 (High) Served AHEAD of Pkt 2 (Low)!",
          desc: "Both Pkt 3 (High Q) and Pkt 2 (Low Q) are waiting. Priority scheduling ALWAYS services the highest non-empty queue, so Pkt 3 jumps ahead of Pkt 2 and departs (Departures: [1, 3])!"
        }),
        buildFrame({
          id: 5, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "PRIO",
          hopLabel: "Low Q → Link R (Pkt 2)", linkIndex: 6, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 50002, dstPort: 443, ipId: 0xe102, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (DSCP BE · Low Priority Green)",
          badgeText: "SVC #2 (L)", pillText: "PKT 2 ENTERS LINK R", info: "High Q empty → Low-Priority Pkt 2 begins service on Link R",
          l7: mk(2, "LOW-GRN", "With the High Priority Queue empty, Pkt 2 (Green) enters service on Link R [2..3]."),
          title: "Phase 3 (Non-Preemptive!) · Step 5: High Q Empty → Pkt 2 Enters Link R",
          desc: "Now that the High Priority Queue is empty, Low-Priority Pkt 2 (Green) moves from the Low Queue into Link R and begins transmitting."
        }),
        buildFrame({
          id: 6, phase: 2, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "PRIO",
          hopLabel: "Arrive → High Q (Pkt 4)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 2,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 50004, dstPort: 5060, ipId: 0xe104, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (DSCP EF · High Priority Red)",
          badgeText: "ARR #4 (WAIT)", pillText: "PKT 4 WAITS (NON-PREEMPT)", info: "NON-PREEMPTIVE! Pkt 4 arrives while Pkt 2 transmits → MUST wait!",
          l7: mk(4, "HIGH-RED", "Non-Preemptive Priority: Pkt 4 (Red) arrives while Pkt 2 (Green) is already transmitting—Pkt 2 is NOT interrupted!"),
          title: "Phase 3 (Non-Preemptive!) · Step 6: Pkt 4 (High) Arrives — Cannot Preempt Pkt 2!",
          desc: "Key detail from the slide: High-Priority Pkt 4 arrives while Low-Priority Pkt 2 is already in service! Because router link transmission is NON-PREEMPTIVE, Pkt 4 waits in High Q until Pkt 2 finishes."
        }),
        buildFrame({
          id: 7, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "PRIO",
          hopLabel: "Link R → Depart (Pkt 2)", linkIndex: 7, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 50002, dstPort: 443, ipId: 0xe102, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (DSCP BE · Low Priority Green)",
          badgeText: "DEP #2 (L)", pillText: "PKT 2 DEPARTS!", info: "Pkt 2 finishes transmission cleanly! Departures: [1, 3, 2]",
          l7: mk(2, "LOW-GRN", "Pkt 2 finishes transmitting without preemption and departs (Departures: [1, 3, 2])."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 3 (Pkt 2 Finishes) · Step 7: Pkt 2 Completes Service & Departs",
          desc: "Pkt 2 completes its transmission and departs (Departures: [1, 3, 2]), freeing Link R for waiting Pkt 4."
        }),
        buildFrame({
          id: 8, phase: 3, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "PRIO",
          hopLabel: "High Q → Link R (Pkt 4)", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 50004, dstPort: 5060, ipId: 0xe104, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (DSCP EF · High Priority Red)",
          badgeText: "TX #4 (H)", pillText: "PKT 4 SERVED & DEPARTS", info: "Pkt 4 enters service immediately after Pkt 2 → Departures: [1,3,2,4]",
          l7: mk(4, "HIGH-RED", "Pkt 4 (Red) is served next [3..4] and departs (Departures: [1, 3, 2, 4]). Link then goes idle."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 4 (Pkt 4 & Idle) · Step 8: High-Priority Pkt 4 Served & Departs",
          desc: "Link R immediately services waiting Pkt 4 (Departures: [1, 3, 2, 4]). Both queues are now empty, leaving a brief idle gap on the link."
        }),
        buildFrame({
          id: 9, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "PRIO",
          hopLabel: "Arrive → Low Q (Pkt 5)", linkIndex: 1, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 50005, dstPort: 443, ipId: 0xe105, ttl: 63, seq: 2001, ack: 6001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (DSCP BE · Low Priority Green)",
          badgeText: "ARR #5 (L)", pillText: "PKT 5 (LOW) ARRIVES", info: "After idle gap, Low-Priority Pkt 5 arrives → Low Q",
          l7: mk(5, "LOW-GRN", "After an idle interval on the link, Pkt 5 (Green, Low Priority) arrives and is classified to Low Q."),
          title: "Phase 4 (Pkt 5 Arrives) · Step 9: Low-Priority Pkt 5 Arrives After Idle Gap",
          desc: "After the brief idle period, Low-Priority Pkt 5 (Green) arrives and is classified into the Low Priority Queue."
        }),
        buildFrame({
          id: 10, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "PRIO",
          hopLabel: "Low Q → Link R (Pkt 5)", linkIndex: 4, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 50005, dstPort: 443, ipId: 0xe105, ttl: 63, seq: 2001, ack: 6001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (DSCP BE · Low Priority Green)",
          badgeText: "TX #5 (DONE)", pillText: "PKT 5 DEPARTS!", info: "Final Departure Order: [1 → 3 → 2 → 4 → 5]!",
          l7: mk(5, "LOW-GRN", "Pkt 5 transmits on Link R and departs. Final exact textbook departure order: 1 → 3 → 2 → 4 → 5!"),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 4 (Complete!) · Step 10: Pkt 5 Departs — Final Order: 1 → 3 → 2 → 4 → 5",
          desc: "Pkt 5 transmits and departs! Arrivals were [1, 2, 3, 4, 5], and non-preemptive Priority Scheduling produced the exact departure sequence [1 → 3 → 2 → 4 → 5]!"
        })
      ];

      return {
        id: "router-sched-priority",
        topology: "router-sched",
        schedMode: "priority",
        subtitle: "Output Scheduling (1) · 10 Steps · Kurose & Ross Non-Preemptive Priority (1 → 3 → 2 → 4 → 5)",
        topoTitle: "Router Data Plane (4): Priority Scheduling — Non-Preemptive High/Low Queues (1, 3, 2, 4, 5)",
        dimmedNodes: [3], // Q3 Blue not used in 2-class Priority slide
        phases: [
          { label: "1. Pkt 1,2,3 (1–3)", startHop: 0, color: "#f43f5e" },
          { label: "2. Pkt 3 Jumps (4)", startHop: 3, color: "#fbbf24" },
          { label: "3. Non-Preempt (5–7)", startHop: 4, color: "#34d399" },
          { label: "4. Pkt 4 & 5 (8–10)", startHop: 7, color: "#38bdf8" }
        ],
        hops
      };
    }

    function buildRouterSchedRRProtocol() {
      // Exact Kurose & Ross Round Robin (RR) 3-Class Cyclic Service (Screenshot 4)
      const dst = [93, 184, 216, 34];
      const src = [203, 0, 113, 5];
      const mk = (id, cls, note) => buildUdpAppPayload([
        { name: "RR Class Packet", value: `${id} (${cls})`, raw: `RR-${id}:${cls}`, desc: note }
      ], `Round Robin — ${id} (${cls})`);

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "RR",
          hopLabel: "Classify → Red Q", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 2,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 51101, dstPort: 5060, ipId: 0xf101, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · Red Queue)",
          badgeText: "ENQ R1..R3", pillText: "RED [R1,R2,R3] → Q1", info: "Classifier places bursty Red packets [R1, R2, R3] into Class 1 Queue",
          l7: mk("R1,R2,R3", "CLASS-1-RED", "Arriving Red traffic is classified by header fields into Class 1 Queue [R1, R2, R3]."),
          title: "Phase 1 (Classify) · Step 1: Class 1 (Red) Burst [R1, R2, R3] Enqueued",
          desc: "Arriving traffic is classified into 3 class queues (Red, Green, Blue). Class 1 (Red) receives a burst of 3 packets [R1, R2, R3]."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "RR",
          hopLabel: "Classify → Green Q", linkIndex: 1, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 51102, dstPort: 5004, ipId: 0xf102, ttl: 63,
          dscpEcn: 0x88, dscpEcnLabel: "0x88 (Class 2 · Green Queue)",
          badgeText: "ENQ G1,G2", pillText: "GREEN [G1, G2] → Q2", info: "Classifier places Green packets [G1, G2] into Class 2 Queue",
          l7: mk("G1,G2", "CLASS-2-GRN", "Arriving Green traffic is classified into Class 2 Queue [G1, G2]."),
          title: "Phase 1 (Classify) · Step 2: Class 2 (Green) [G1, G2] Enqueued",
          desc: "Class 2 (Green) receives 2 packets [G1, G2] in its dedicated class queue."
        }),
        buildFrame({
          id: 3, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "RR",
          hopLabel: "Classify → Blue Q", linkIndex: 2, dir: "fwd", fromCol: 0, toCol: 4,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 51103, dstPort: 443, ipId: 0xf103, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (Class 3 · Blue Queue)",
          badgeText: "ENQ B1", pillText: "BLUE [B1] → Q3", info: "Classifier places Blue packet [B1] into Class 3 Queue",
          l7: mk("B1", "CLASS-3-BLU", "Arriving Blue traffic is classified into Class 3 Queue [B1]. All 3 queues are ready for cyclic Round Robin!"),
          title: "Phase 1 (Classify) · Step 3: Class 3 (Blue) [B1] Enqueued",
          desc: "Class 3 (Blue) receives 1 packet [B1]. Now watch the Round Robin server scan Red → Green → Blue cyclically, sending ONE complete packet from each class in turn!"
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "RR C1",
          hopLabel: "Red Q → Link R (R1)", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 51101, dstPort: 5060, ipId: 0xf101, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · Red)",
          badgeText: "C1: TX R1", pillText: "CYCLE 1 → R1", info: "Cycle 1 (Red): Sends 1 packet R1 (R2 waits for Cycle 2!)",
          l7: mk("R1", "CYCLE-1-RED", "Round Robin Cycle 1 visits Red Q and sends ONE complete packet (R1), then immediately advances to Green Q."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 2 (Cycle 1) · Step 4: Cyclic Turn 1 → Red Sends R1",
          desc: "Cycle 1 starts at Class 1 (Red) and transmits ONE complete packet (R1). Even though R2 is still waiting, Round Robin moves on to Class 2 (Green) so Red cannot monopolize the link!"
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "RR C1",
          hopLabel: "Green Q → Link R (G1)", linkIndex: 4, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 51102, dstPort: 5004, ipId: 0xf102, ttl: 63,
          dscpEcn: 0x88, dscpEcnLabel: "0x88 (Class 2 · Green)",
          badgeText: "C1: TX G1", pillText: "CYCLE 1 → G1", info: "Cycle 1 (Green): Sends 1 packet G1 → Departures: [R1, G1]",
          l7: mk("G1", "CYCLE-1-GRN", "Round Robin Cycle 1 visits Green Q and sends ONE complete packet (G1)."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 2 (Cycle 1) · Step 5: Cyclic Turn 2 → Green Sends G1",
          desc: "Next in the cycle, Class 2 (Green) transmits ONE complete packet (G1), then the pointer advances to Class 3 (Blue)."
        }),
        buildFrame({
          id: 6, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "RR C1",
          hopLabel: "Blue Q → Link R (B1)", linkIndex: 5, dir: "fwd", fromCol: 4, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 51103, dstPort: 443, ipId: 0xf103, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (Class 3 · Blue)",
          badgeText: "C1: TX B1", pillText: "CYCLE 1 → B1", info: "Cycle 1 (Blue): Sends 1 packet B1 → Departures: [R1, G1, B1]",
          l7: mk("B1", "CYCLE-1-BLU", "Round Robin Cycle 1 visits Blue Q and sends B1—zero starvation! Cycle 1 complete: [R1, G1, B1]."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 2 (Cycle 1 Complete) · Step 6: Cyclic Turn 3 → Blue Sends B1",
          desc: "Class 3 (Blue) gets its fair turn in Cycle 1 and sends B1 (Departures: [R1, G1, B1]). Unlike Strict Priority, Blue is never starved!"
        }),
        buildFrame({
          id: 7, phase: 2, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "RR C2",
          hopLabel: "Red Q → Link R (R2)", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 51101, dstPort: 5060, ipId: 0xf104, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · Red)",
          badgeText: "C2: TX R2", pillText: "CYCLE 2 → R2", info: "Cycle 2 wraps back to Red → Sends R2!",
          l7: mk("R2", "CYCLE-2-RED", "Cycle 2 wraps back to Class 1 (Red) and transmits R2."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 3 (Cycle 2) · Step 7: Cycle 2 Wraps Around → Red Sends R2",
          desc: "Cycle 2 wraps back to the top: Class 1 (Red) transmits its second packet R2."
        }),
        buildFrame({
          id: 8, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "RR C2",
          hopLabel: "Green Q → Link R (G2)", linkIndex: 4, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 51102, dstPort: 5004, ipId: 0xf105, ttl: 63,
          dscpEcn: 0x88, dscpEcnLabel: "0x88 (Class 2 · Green)",
          badgeText: "C2: TX G2", pillText: "CYCLE 2 → G2", info: "Cycle 2 (Green): Sends G2; Blue Q is empty → Skipped!",
          l7: mk("G2", "CYCLE-2-GRN", "Cycle 2 visits Green Q and sends G2. Because Blue Q is empty, work-conserving RR skips empty queues!"),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 3 (Cycle 2) · Step 8: Green Sends G2 (Empty Blue Q Skipped)",
          desc: "Class 2 (Green) sends G2. Because Round Robin is work-conserving, it skips Class 3 (Blue) since it has no packets waiting—never wasting link capacity!"
        }),
        buildFrame({
          id: 9, phase: 2, phaseColor: "#fbbf24", markerId: "arr-amber", flagClass: "flag-origin", protoLabel: "RR DONE",
          hopLabel: "Red Q → Link R (R3)", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 51101, dstPort: 5060, ipId: 0xf106, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · Red · R3)",
          badgeText: "C3: TX R3", pillText: "SKIP EMPTY → R3", info: "Work-Conserving RR: Final Order [R1, G1, B1, R2, G2, R3]",
          l7: mk("R3", "CYCLE-3-RED", "With Green & Blue empty, Round Robin skips empty queues and immediately serves Red's remaining packet R3!"),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 3 (Work-Conserving RR) · Step 9: Empty Queues Skipped → R3 Served!",
          desc: "Round Robin guarantees every active class an equal 1/N turn per cycle ([R1, G1, B1, R2, G2, R3]) and skips empty queues immediately to serve R3. Need UNEQUAL bandwidth shares? See WFQ next!"
        })
      ];

      return {
        id: "router-sched-rr",
        topology: "router-sched",
        schedMode: "rr",
        subtitle: "Output Scheduling (2) · 9 Steps · Kurose & Ross Round Robin (RR) Cyclic 3-Class Service",
        topoTitle: "Router Data Plane (5): Round Robin (RR) Scheduling — Cyclic Service Across 3 Classes",
        dimmedNodes: [],
        phases: [
          { label: "1. Classify (1–3)", startHop: 0, color: "#fbbf24" },
          { label: "2. Cycle 1 (4–6)", startHop: 3, color: "#34d399" },
          { label: "3. Cycle 2–3 (7–9)", startHop: 6, color: "#38bdf8" }
        ],
        hops
      };
    }

    function buildRouterSchedWFQProtocol() {
      // Exact Kurose & Ross Weighted Fair Queueing (WFQ) example (Screenshot 5):
      // w1=3 (Red: 3/6 = 50%), w2=2 (Green: 2/6 = 33%), w3=1 (Blue: 1/6 = 17%)
      const dst = [93, 184, 216, 34];
      const src = [203, 0, 113, 5];
      const mk = (id, wStr, note) => buildUdpAppPayload([
        { name: "WFQ Class & Weight", value: `${id} (${wStr})`, raw: `WFQ-${id}:${wStr}`, desc: note }
      ], `Weighted Fair Queueing — ${id}`);

      const hops = [
        buildFrame({
          id: 1, phase: 0, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "WFQ",
          hopLabel: "Classify → Q1 (w₁=3)", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 2,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 52101, dstPort: 5060, ipId: 0x0a01, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · w₁ = 3 → 50% share)",
          badgeText: "Q1 (w₁=3)", pillText: "RED [R1,R2,R3] w₁=3", info: "Class 1 (Red) gets weight w₁=3 → guaranteed 3/6 (50%) of R",
          l7: mk("R1..R3", "w1=3/6", "Class 1 (Red) has weight w₁=3 out of Σw=6, guaranteeing at least 50% of outgoing link bandwidth R."),
          title: "Phase 1 (Weights Assigned) · Step 1: Class 1 (Red) Queued with Weight w₁ = 3",
          desc: "Weighted Fair Queueing (WFQ) generalizes Round Robin: Class 1 (Red) is assigned weight w₁ = 3 (3/6 = 50% minimum bandwidth guarantee) and buffers [R1, R2, R3]."
        }),
        buildFrame({
          id: 2, phase: 0, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "WFQ",
          hopLabel: "Classify → Q2 (w₂=2)", linkIndex: 1, dir: "fwd", fromCol: 0, toCol: 3,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 52102, dstPort: 5004, ipId: 0x0a02, ttl: 63,
          dscpEcn: 0x88, dscpEcnLabel: "0x88 (Class 2 · w₂ = 2 → 33% share)",
          badgeText: "Q2 (w₂=2)", pillText: "GREEN [G1,G2] w₂=2", info: "Class 2 (Green) gets weight w₂=2 → guaranteed 2/6 (33%) of R",
          l7: mk("G1,G2", "w2=2/6", "Class 2 (Green) has weight w₂=2 out of Σw=6, guaranteeing at least 33% of outgoing link bandwidth R."),
          title: "Phase 1 (Weights Assigned) · Step 2: Class 2 (Green) Queued with Weight w₂ = 2",
          desc: "Class 2 (Green) is assigned weight w₂ = 2 (2/6 = 33% minimum bandwidth guarantee) and buffers [G1, G2]."
        }),
        buildFrame({
          id: 3, phase: 0, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "WFQ",
          hopLabel: "Classify → Q3 (w₃=1)", linkIndex: 2, dir: "fwd", fromCol: 0, toCol: 4,
          srcMac: MACS.ROUTER_LAN, dstMac: MACS.ROUTER_WAN, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 52103, dstPort: 443, ipId: 0x0a03, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (Class 3 · w₃ = 1 → 17% share)",
          badgeText: "Q3 (w₃=1)", pillText: "BLUE [B1] w₃=1", info: "Class 3 (Blue) gets weight w₃=1 → guaranteed 1/6 (17%) of R",
          l7: mk("B1", "w3=1/6", "Class 3 (Blue) has weight w₃=1 out of Σw=6, guaranteeing 17% of link R so it can NEVER be starved!"),
          title: "Phase 1 (Weights Assigned) · Step 3: Class 3 (Blue) Queued with Weight w₃ = 1",
          desc: "Class 3 (Blue) is assigned weight w₃ = 1 (1/6 = 17%). Total weights Σw = 3 + 2 + 1 = 6. Each WFQ cycle serves 3 Red, 2 Green, and 1 Blue!"
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "WFQ w₁",
          hopLabel: "Q1 (w₁=3) → Link R", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 52101, dstPort: 5060, ipId: 0x0a04, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · w₁ = 3 · 1 of 3)",
          badgeText: "RED 1/3", pillText: "WFQ: R1 (w₁ 1/3)", info: "WFQ Service Share w₁/Σw = 3/6: Transmits R1 (1 of 3)",
          l7: mk("R1", "w1:1/3", "Class 1 (w₁=3) receives its 1st of 3 weighted service slots in this cycle."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 2 (Red Share 3/6) · Step 4: WFQ Serves Red R1 (1 of 3)",
          desc: "Because w₁ = 3, Class 1 (Red) receives 3 weighted service slots per 6-slot cycle (50% of R). Transmitting R1 (1 of 3)."
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "WFQ w₁",
          hopLabel: "Q1 (w₁=3) → Link R", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 52101, dstPort: 5060, ipId: 0x0a05, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · w₁ = 3 · 2 of 3)",
          badgeText: "RED 2/3", pillText: "WFQ: R2 (w₁ 2/3)", info: "WFQ Service Share w₁/Σw = 3/6: Transmits R2 (2 of 3)",
          l7: mk("R2", "w1:2/3", "Class 1 (w₁=3) receives its 2nd of 3 weighted service slots in this cycle."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 2 (Red Share 3/6) · Step 5: WFQ Serves Red R2 (2 of 3)",
          desc: "Transmitting R2 (2 of 3 for Class 1). Unlike equal Round Robin, WFQ gives higher-weight classes proportionally more link time!"
        }),
        buildFrame({
          id: 6, phase: 1, phaseColor: "#f43f5e", markerId: "arr-red", flagClass: "flag-dns", protoLabel: "WFQ w₁",
          hopLabel: "Q1 (w₁=3) → Link R", linkIndex: 3, dir: "fwd", fromCol: 2, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 52101, dstPort: 5060, ipId: 0x0a06, ttl: 63,
          dscpEcn: 0xb8, dscpEcnLabel: "0xB8 (Class 1 · w₁ = 3 · 3 of 3)",
          badgeText: "RED 3/3", pillText: "WFQ: R3 (w₁ 3/3)", info: "Class 1 completes its 3/6 (50%) weighted share → R1, R2, R3",
          l7: mk("R3", "w1:3/3", "Class 1 completes its 3/6 (50%) cycle share; WFQ advances to Class 2 (Green, w₂=2)."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 2 (Red Share Complete) · Step 6: WFQ Serves Red R3 (3 of 3 = 50%)",
          desc: "Class 1 (Red) finishes its 3/6 (50%) share of the cycle. WFQ now advances to Class 2 (Green, w₂ = 2)."
        }),
        buildFrame({
          id: 7, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "WFQ w₂",
          hopLabel: "Q2 (w₂=2) → Link R", linkIndex: 4, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 52102, dstPort: 5004, ipId: 0x0a07, ttl: 63,
          dscpEcn: 0x88, dscpEcnLabel: "0x88 (Class 2 · w₂ = 2 · 1 of 2)",
          badgeText: "GRN 1/2", pillText: "WFQ: G1 (w₂ 1/2)", info: "WFQ Service Share w₂/Σw = 2/6: Transmits G1 (1 of 2)",
          l7: mk("G1", "w2:1/2", "Class 2 (w₂=2) receives its 1st of 2 weighted service slots (33% of R)."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 3 (Green Share 2/6) · Step 7: WFQ Serves Green G1 (1 of 2)",
          desc: "Class 2 (Green) receives 2 weighted slots per cycle (2/6 = 33% of R). Transmitting G1 (1 of 2)."
        }),
        buildFrame({
          id: 8, phase: 2, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "WFQ w₂",
          hopLabel: "Q2 (w₂=2) → Link R", linkIndex: 4, dir: "fwd", fromCol: 3, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "udp", srcPort: 52102, dstPort: 5004, ipId: 0x0a08, ttl: 63,
          dscpEcn: 0x88, dscpEcnLabel: "0x88 (Class 2 · w₂ = 2 · 2 of 2)",
          badgeText: "GRN 2/2", pillText: "WFQ: G2 (w₂ 2/2)", info: "Class 2 completes its 2/6 (33%) weighted share → G1, G2",
          l7: mk("G2", "w2:2/2", "Class 2 completes its 2/6 (33%) cycle share; WFQ advances to Class 3 (Blue, w₃=1)."),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 3 (Green Share Complete) · Step 8: WFQ Serves Green G2 (2 of 2 = 33%)",
          desc: "Class 2 (Green) completes its 2/6 (33%) share. WFQ now services Class 3 (Blue, w₃ = 1)."
        }),
        buildFrame({
          id: 9, phase: 3, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "WFQ w₃",
          hopLabel: "Q3 (w₃=1) → Link R", linkIndex: 5, dir: "fwd", fromCol: 4, toCol: 5,
          srcMac: MACS.ROUTER_WAN, dstMac: MACS.ISP, srcIp: src, dstIp: dst,
          l4: "tcp", srcPort: 52103, dstPort: 443, ipId: 0x0a09, ttl: 63, seq: 1001, ack: 5001, tcpFlags: 0x18,
          dscpEcn: 0x00, dscpEcnLabel: "0x00 (Class 3 · w₃ = 1 · 1 of 1)",
          badgeText: "BLU 1/1", pillText: "WFQ: B1 (w₃ 1/1 = 17%)", info: "Cycle Complete! Shares: Red 50% (3/6), Grn 33% (2/6), Blu 17% (1/6)",
          l7: mk("B1", "w3:1/1", "Class 3 (Blue) receives its guaranteed 1/6 (17%) minimum bandwidth share—combining priority weighting with zero starvation!"),
          changedFields: ["srcMac", "dstMac"],
          title: "Phase 4 (Blue Guaranteed Share) · Step 9: WFQ Serves Blue B1 (1 of 1 = 17%)",
          desc: "WFQ cycle complete: [R1, R2, R3, G1, G2, B1]! Each class i receives minimum bandwidth R · wᵢ / Σwⱼ — preventing starvation while giving critical classes higher throughput!"
        })
      ];

      return {
        id: "router-sched-wfq",
        topology: "router-sched",
        schedMode: "wfq",
        subtitle: "Output Scheduling (3) · 9 Steps · Kurose & Ross Weighted Fair Queueing (w₁=3, w₂=2, w₃=1)",
        topoTitle: "Router Data Plane (6): Weighted Fair Queueing (WFQ) — Minimum Bandwidth Share wᵢ / Σwⱼ",
        dimmedNodes: [],
        phases: [
          { label: "1. Weights (1–3)", startHop: 0, color: "#fbbf24" },
          { label: "2. Red 50% (4–6)", startHop: 3, color: "#f43f5e" },
          { label: "3. Grn 33% (7–8)", startHop: 6, color: "#34d399" },
          { label: "4. Blu 17% (9)", startHop: 8, color: "#38bdf8" }
        ],
        hops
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
          title: "Step 2: Local DNS → Root DNS (Burden Shifted to Root!)",
          desc: "Local DNS forwards a recursive query (RD=1) to Root DNS. Root must now track state and resolve the name itself—putting heavy load at the top of the hierarchy."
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
        subtitle: "5-Node DNS Hierarchy · 8 Steps · Recursive Queries (Heavy Load on Upper Tiers)",
        topoTitle: "DNS Name Resolution: (2) Recursive Query — Burden Placed on Contacted Servers",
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
          l4: "tcp", srcPort: 8080, dstPort: 52100, ipId: 0x6005, ttl: 64, seq: 5001, ack: 1082, tcpFlags: 0x18,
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
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x7302, seq: 8001, ack: 2070, tcpFlags: 0x18,
          badgeText: "ORIGIN 200", pillText: "ORIGIN 200 OK", info: "HTTP/1.1 200 OK (max-age=60, ETag)", l7: httpOrigin200,
          titlePrefix: "Phase 5 (Origin HTTP 200)", descBase: "Origin returns 200 OK with HTML body. On arrival, Local Web Cache stores a copy locally (Cached: Age 0s)."
        }),
        // Phase 5: Local Cache -> Client 200 OK (Hop 22)
        buildFrame({
          id: 22, phase: 5, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.LOCAL_CACHE, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 8080, dstPort: 52100, ipId: 0x7401, ttl: 64, seq: 5001, ack: 1082, tcpFlags: 0x18,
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
        buildFrame({
          id: 3, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x8003, ttl: 64, seq: 1000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "TCP SYN (:80)", info: "52100 → 80 [SYN] Dst 93.184.216.34 (Intercepted)",
          title: "Phase 2 (Intercepted TCP) · Hop 3: Client → Local Web Cache (SYN to :80)",
          desc: "Client sends TCP SYN addressed to Origin IP 93.184.216.34:80. The LAN transparently intercepts port-80 traffic and directs it to the Local Web Cache."
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#c084fc", markerId: "arr-purple", flagClass: "flag-synack", protoLabel: "TCP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x8004, ttl: 64, seq: 5000, ack: 1001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "SYN-ACK (:80)", info: "80 → 52100 [SYN, ACK] Src 93.184.216.34 (Proxy)",
          title: "Phase 2 (Intercepted TCP) · Hop 4: Local Web Cache → Client (SYN-ACK)",
          desc: "Local Web Cache transparently terminates the TCP handshake on behalf of 93.184.216.34:80 and replies with SYN-ACK on LAN."
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x8005, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "TCP ACK", info: "52100 → 80 [ACK] Seq=1001 Ack=5001",
          title: "Phase 2 (Intercepted TCP) · Hop 5: Client → Local Web Cache (ACK)",
          desc: "Client believes its TCP connection to 93.184.216.34:80 is ESTABLISHED, while actually connected to the Local Web Cache."
        }),
        // Phase 2: HTTP GET -> Cache HIT (Hop 6)
        buildFrame({
          id: 6, phase: 2, phaseColor: "#2dd4bf", markerId: "arr-teal", flagClass: "flag-http", protoLabel: "HTTP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x8006, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x18,
          badgeText: "GET", pillText: "HTTP GET", info: "GET /index.html HTTP/1.1 (Intercepted → HIT!)", l7: httpDirectGet,
          title: "Phase 3 (HTTP GET) · Hop 6: Client → Local Web Cache",
          desc: "Client sends a standard origin-form GET /index.html. Local Web Cache inspects the Host header and path → CACHE HIT (Fresh, Age: 18s)!"
        }),
        // Phase 3: 200 OK · HIT (Hop 7)
        buildFrame({
          id: 7, phase: 3, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x8007, ttl: 64, seq: 5001, ack: 1068, tcpFlags: 0x18,
          badgeText: "200 HIT", pillText: "200 OK · HIT", info: "HTTP/1.1 200 OK (X-Cache: HIT, Age: 18)", l7: http200Hit,
          title: "Phase 4 (200 OK · HIT) · Hop 7: Local Web Cache → Client",
          desc: "Local Web Cache serves 200 OK (X-Cache: HIT) directly over LAN. Router, Internet, and Origin HTTP Server are completely bypassed!"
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
        buildFrame({
          id: 3, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-syn", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x9003, ttl: 64, seq: 1000, ack: 0, tcpFlags: 0x02,
          badgeText: "SYN", pillText: "TCP SYN (:80)", info: "52100 → 80 [SYN] Dst 93.184.216.34 (Intercepted)",
          title: "Phase 2 (Intercepted TCP) · Hop 3: Client → Local Web Cache (SYN to :80)",
          desc: "Client initiates TCP toward 93.184.216.34:80, which is transparently intercepted on the LAN by the Local Web Cache."
        }),
        buildFrame({
          id: 4, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-synack", protoLabel: "TCP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x9004, ttl: 64, seq: 5000, ack: 1001, tcpFlags: 0x12,
          badgeText: "SYN, ACK", pillText: "SYN-ACK (:80)", info: "80 → 52100 [SYN, ACK] Src 93.184.216.34 (Proxy)",
          title: "Phase 2 (Intercepted TCP) · Hop 4: Local Web Cache → Client (SYN-ACK)",
          desc: "Local Web Cache replies with SYN-ACK on behalf of 93.184.216.34:80."
        }),
        buildFrame({
          id: 5, phase: 1, phaseColor: "#38bdf8", markerId: "arr-blue", flagClass: "flag-ack", protoLabel: "TCP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x9005, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x10,
          badgeText: "ACK", pillText: "TCP ACK", info: "52100 → 80 [ACK] Seq=1001 Ack=5001",
          title: "Phase 2 (Intercepted TCP) · Hop 5: Client → Local Web Cache (ACK)",
          desc: "Intercepted Client–Local Cache TCP connection is ESTABLISHED."
        }),
        // Phase 2: HTTP GET -> Cache MISS (Hop 6)
        buildFrame({
          id: 6, phase: 2, phaseColor: "#2dd4bf", markerId: "arr-teal", flagClass: "flag-http", protoLabel: "HTTP",
          hopLabel: "Client → Local Cache", linkIndex: 0, dir: "fwd", fromCol: 0, toCol: 1,
          srcMac: MACS.CLIENT, dstMac: MACS.LOCAL_CACHE, srcIp: IPS.CLIENT, dstIp: IPS.SERVER,
          l4: "tcp", srcPort: 52100, dstPort: 80, ipId: 0x9006, ttl: 64, seq: 1001, ack: 5001, tcpFlags: 0x18,
          badgeText: "GET MISS", pillText: "HTTP GET (MISS)", info: "GET /index.html HTTP/1.1 (Cache MISS!)", l7: httpDirectGet,
          title: "Phase 3 (HTTP MISS) · Hop 6: Client → Local Web Cache",
          desc: "Client sends GET /index.html. Local Web Cache registers a CACHE MISS! Because it already knows Origin IP 93.184.216.34 from the intercepted packet, it connects directly to Origin."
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
          l4: "tcp", clientPort: 44010, targetPort: 80, ipId: 0x9302, seq: 8001, ack: 2076, tcpFlags: 0x18,
          badgeText: "ORIGIN 200", pillText: "ORIGIN 200 OK", info: "HTTP/1.1 200 OK (max-age=60, ETag)", l7: httpOrigin200,
          titlePrefix: "Phase 5 (Origin HTTP 200)", descBase: "Origin returns 200 OK with HTML body. Local Web Cache stores a local copy (Cached: Age 0s)."
        }),
        // Phase 5: Local Cache -> Client 200 OK (Hop 22)
        buildFrame({
          id: 22, phase: 5, phaseColor: "#34d399", markerId: "arr-green", flagClass: "flag-ack", protoLabel: "HTTP",
          hopLabel: "Local Cache → Client", linkIndex: 0, dir: "rev", fromCol: 1, toCol: 0,
          srcMac: MACS.LOCAL_CACHE, dstMac: MACS.CLIENT, srcIp: IPS.SERVER, dstIp: IPS.CLIENT,
          l4: "tcp", srcPort: 80, dstPort: 52100, ipId: 0x9401, ttl: 64, seq: 5001, ack: 1068, tcpFlags: 0x18,
          badgeText: "200 MISS", pillText: "200 OK · MISS", info: "HTTP/1.1 200 OK (X-Cache: MISS, Cached!)", l7: httpClient200,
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

    const PROTOCOLS = {
      "router-input": buildRouterInputProtocol(),
      "router-switching": buildRouterSwitchingProtocol(),
      "router-output": buildRouterOutputProtocol(),
      "router-sched-priority": buildRouterSchedPriorityProtocol(),
      "router-sched-rr": buildRouterSchedRRProtocol(),
      "router-sched-wfq": buildRouterSchedWFQProtocol(),
      "tcp-handshake": buildTcpHandshakeProtocol(),
      "tcp-retransmit": buildTcpRetransmitProtocol(),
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

    /* =========================================================================
       3. CENTRAL DETERMINISTIC STATE STORE
       ========================================================================= */
    const HOP_DURATION_MS = 1450;

    const state = {
      protocolId: "router-input",
      hopIndex: 0,
      progress: 0,
      isPlaying: false,
      speed: 1,
      selectedHopIndex: 0,
      lockedRange: null,
      hoveredRange: null,
      collapsedLayers: {}
    };

    const getProto = () => PROTOCOLS[state.protocolId];
    const getHops = () => getProto().hops;

    /* =========================================================================
       4. DOM REFERENCES
       ========================================================================= */
    const el = {
      brandSub: document.getElementById("brand-sub"),
      protocolSelect: document.getElementById("protocol-select"),
      btnPlay: document.getElementById("btn-play"),
      btnPrev: document.getElementById("btn-prev"),
      btnNext: document.getElementById("btn-next"),
      btnReset: document.getElementById("btn-reset"),
      phasePills: document.getElementById("phase-pills"),
      speedBtns: document.querySelectorAll(".speed-btn"),

      timelineTrack: document.getElementById("timeline-track"),
      timelineFill: document.getElementById("timeline-fill"),
      timelineThumb: document.getElementById("timeline-thumb"),
      timelineDividers: document.getElementById("timeline-dividers"),
      timelineMarkers: document.getElementById("timeline-markers"),
      timelineStepLabel: document.getElementById("timeline-step-label"),
      timelinePctLabel: document.getElementById("timeline-pct-label"),

      topologyTitle: document.getElementById("topology-title"),
      topologyHopBadge: document.getElementById("topology-hop-badge"),
      topo4Node: document.getElementById("topo-4node"),
      t4ClientIpTxt: document.getElementById("t4-client-ip-txt"),
      t4ServerNameTxt: document.getElementById("t4-server-name-txt"),
      t4ServerIpTxt: document.getElementById("t4-server-ip-txt"),
      topoDns: document.getElementById("topo-dns"),
      topoCache: document.getElementById("topo-cache"),
      topoRouter3x3: document.getElementById("topo-router-3x3"),
      topoRouterSched: document.getElementById("topo-router-sched"),
      r3TimePill: document.getElementById("r3-time-pill"),
      r3FabricBadge: document.getElementById("r3-fabric-badge"),
      r3HolNote: document.getElementById("r3-hol-note"),
      rsFormulaPill: document.getElementById("rs-formula-pill"),
      rsCyclicArc: document.getElementById("rs-cyclic-arc"),
      rsServerTxt: document.getElementById("rs-server-txt"),
      rsDepartTxt: document.getElementById("rs-depart-txt"),
      rsTlSlots: document.getElementById("rs-tl-slots"),
      tcExplicitDnsLink: document.getElementById("tc-explicit-dns-link"),
      tcTransparentDnsLink: document.getElementById("tc-transparent-dns-link"),
      tcLink0Label: document.getElementById("tc-link-0-label"),
      tcCacheIpLabel: document.getElementById("tc-cache-ip-label"),
      dnsInfoPillText: document.getElementById("dns-info-pill-text"),
      tdIterLinks: document.getElementById("td-iter-links"),
      tdRecurLinks: document.getElementById("td-recur-links"),
      tdLbl1Rev: document.getElementById("td-lbl-1-rev"),
      packetSprite: document.getElementById("packet-sprite"),
      packetPillBg: document.getElementById("packet-pill-bg"),
      packetPillText: document.getElementById("packet-pill-text"),
      dropMarker: document.getElementById("drop-marker"),
      dropMarkerText: document.getElementById("drop-marker-text"),

      narrativePill: document.getElementById("narrative-step-pill"),
      narrativeTitle: document.getElementById("narrative-title"),
      narrativeDesc: document.getElementById("narrative-desc"),

      seqPanelTitle: document.getElementById("seq-panel-title"),
      seqWrap: document.getElementById("seq-wrap"),
      seqSvg: document.getElementById("seq-svg"),
      seqLifelines: document.getElementById("seq-lifelines"),
      seqArrows: document.getElementById("seq-arrows"),

      capturePanelTitle: document.getElementById("capture-panel-title"),
      captureWrap: document.getElementById("capture-wrap"),
      captureTbody: document.getElementById("capture-tbody"),

      inspectorFrameBadge: document.getElementById("inspector-frame-badge"),
      explainerTag: document.getElementById("explainer-tag"),
      explainerText: document.getElementById("explainer-text"),
      decodePane: document.getElementById("decode-pane"),
      hexLegend: document.getElementById("hex-legend"),
      hexGrid: document.getElementById("hex-grid")
    };

    const TOPO_LINKS = {
      "4node": [
        { fwd: document.getElementById("t4-link-0-fwd"), rev: document.getElementById("t4-link-0-rev"), label: "LAN / Ethernet", nodes: [0, 1] },
        { fwd: document.getElementById("t4-link-1-fwd"), rev: document.getElementById("t4-link-1-rev"), label: "WAN / ISP", nodes: [1, 2] },
        { fwd: document.getElementById("t4-link-2-fwd"), rev: document.getElementById("t4-link-2-rev"), label: "Backbone / DC Edge", nodes: [2, 3] }
      ],
      "dns": [
        { fwd: document.getElementById("td-link-0-fwd"), rev: document.getElementById("td-link-0-rev"), label: "Host ↔ Local DNS (UDP/53)", nodes: [0, 1] },
        { fwd: document.getElementById("td-link-1-fwd"), rev: document.getElementById("td-link-1-rev"), label: "Local DNS ↔ Root DNS", nodes: [1, 2] },
        { fwd: document.getElementById("td-link-2-fwd"), rev: document.getElementById("td-link-2-rev"), label: "Local DNS ↔ TLD DNS", nodes: [1, 3] },
        { fwd: document.getElementById("td-link-3-fwd"), rev: document.getElementById("td-link-3-rev"), label: "Local DNS ↔ Auth DNS", nodes: [1, 4] },
        { fwd: document.getElementById("td-link-4-fwd"), rev: document.getElementById("td-link-4-rev"), label: "Root DNS ↔ TLD DNS", nodes: [2, 3] },
        { fwd: document.getElementById("td-link-5-fwd"), rev: document.getElementById("td-link-5-rev"), label: "TLD DNS ↔ Auth DNS", nodes: [3, 4] }
      ],
      "cache": [
        { fwd: document.getElementById("tc-link-0-fwd"), rev: document.getElementById("tc-link-0-rev"), label: "LAN / Local Proxy", nodes: [0, 1] },
        { fwd: document.getElementById("tc-link-1-fwd"), rev: document.getElementById("tc-link-1-rev"), label: "Cache → Local DNS (UDP/53)", nodes: [1, 2] },
        { fwd: document.getElementById("tc-link-2-fwd"), rev: document.getElementById("tc-link-2-rev"), label: "LAN / Gateway", nodes: [1, 3] },
        { fwd: document.getElementById("tc-link-3-fwd"), rev: document.getElementById("tc-link-3-rev"), label: "WAN / ISP", nodes: [3, 4] },
        { fwd: document.getElementById("tc-link-4-fwd"), rev: document.getElementById("tc-link-4-rev"), label: "Origin Backbone (TCP/80)", nodes: [4, 5] },
        { fwd: document.getElementById("tc-link-5-fwd"), rev: document.getElementById("tc-link-5-rev"), label: "Client → Local DNS (UDP/53)", nodes: [0, 2] }
      ],
      "router-3x3": [
        { fwd: document.getElementById("r3-link-0-fwd"), rev: document.getElementById("r3-link-0-rev"), label: "In 1 → Out 1 (Red)", nodes: [0, 3] },
        { fwd: document.getElementById("r3-link-1-fwd"), rev: document.getElementById("r3-link-1-rev"), label: "In 1 → Out 2 (Blue)", nodes: [0, 4] },
        { fwd: document.getElementById("r3-link-2-fwd"), rev: document.getElementById("r3-link-2-rev"), label: "In 1 → Out 3 (Green)", nodes: [0, 5] },
        { fwd: document.getElementById("r3-link-3-fwd"), rev: document.getElementById("r3-link-3-rev"), label: "In 2 → Out 2 (Blue)", nodes: [1, 4] },
        { fwd: document.getElementById("r3-link-4-fwd"), rev: document.getElementById("r3-link-4-rev"), label: "In 3 → Out 1 (Red Contention)", nodes: [2, 3] },
        { fwd: document.getElementById("r3-link-5-fwd"), rev: document.getElementById("r3-link-5-rev"), label: "In 3 → Out 3 (Green)", nodes: [2, 5] },
        { fwd: document.getElementById("r3-link-6-fwd"), rev: document.getElementById("r3-link-6-rev"), label: "Out 1 Buffer → Link 1", nodes: [3] },
        { fwd: document.getElementById("r3-link-7-fwd"), rev: document.getElementById("r3-link-7-rev"), label: "Out 2 Buffer → Link 2", nodes: [4] },
        { fwd: document.getElementById("r3-link-8-fwd"), rev: document.getElementById("r3-link-8-rev"), label: "Out 3 Buffer → Link 3", nodes: [5] }
      ],
      "router-sched": [
        { fwd: document.getElementById("rs-link-0-fwd"), rev: document.getElementById("rs-link-0-rev"), label: "Classifier → Q1 (Red)", nodes: [0, 1] },
        { fwd: document.getElementById("rs-link-1-fwd"), rev: document.getElementById("rs-link-1-rev"), label: "Classifier → Q2 (Green)", nodes: [0, 2] },
        { fwd: document.getElementById("rs-link-2-fwd"), rev: document.getElementById("rs-link-2-rev"), label: "Classifier → Q3 (Blue)", nodes: [0, 3] },
        { fwd: document.getElementById("rs-link-3-fwd"), rev: document.getElementById("rs-link-3-rev"), label: "Q1 (Red) → Link R → Depart", nodes: [1, 4, 5] },
        { fwd: document.getElementById("rs-link-4-fwd"), rev: document.getElementById("rs-link-4-rev"), label: "Q2 (Green) → Link R → Depart", nodes: [2, 4, 5] },
        { fwd: document.getElementById("rs-link-5-fwd"), rev: document.getElementById("rs-link-5-rev"), label: "Q3 (Blue) → Link R → Depart", nodes: [3, 4, 5] },
        { fwd: document.getElementById("rs-link-6-fwd"), rev: document.getElementById("rs-link-6-rev"), label: "Q2 (Green) → Link R (In Service)", nodes: [2, 4] },
        { fwd: document.getElementById("rs-link-7-fwd"), rev: document.getElementById("rs-link-7-rev"), label: "Link R → Departures", nodes: [4, 5] },
        { fwd: document.getElementById("rs-link-8-fwd"), rev: document.getElementById("rs-link-8-rev"), label: "Arrivals → Empty Q1 → Link R", nodes: [0, 1, 4] }
      ]
    };

    /* =========================================================================
       5. BADGE STYLING & LIVE DEVICE STATES
       ========================================================================= */
    const SLOT_PALETTE = {
      empty:  { fill: "#1e293b", stroke: "#334155", text: "#64748b" },
      red:    { fill: "rgba(244,63,94,0.28)", stroke: "#f43f5e", text: "#fecdd3" },
      blue:   { fill: "rgba(56,189,248,0.24)", stroke: "#38bdf8", text: "#bae6fd" },
      green:  { fill: "rgba(52,211,153,0.24)", stroke: "#34d399", text: "#a7f3d0" },
      amber:  { fill: "rgba(251,191,36,0.24)", stroke: "#fbbf24", text: "#fde68a" },
      purple: { fill: "rgba(192,132,252,0.24)", stroke: "#c084fc", text: "#e9d5ff" },
      lime:   { fill: "rgba(163,230,53,0.26)", stroke: "#a3e635", text: "#d9f99d" }
    };

    function paintSlot(rectId, txtId, item, emptyLbl = "—") {
      const r = document.getElementById(rectId);
      const t = document.getElementById(txtId);
      if (!r || !t) return;
      const p = item ? (SLOT_PALETTE[item.c] || SLOT_PALETTE.blue) : SLOT_PALETTE.empty;
      r.setAttribute("fill", p.fill);
      r.setAttribute("stroke", p.stroke);
      t.textContent = item ? item.t : emptyLbl;
      t.setAttribute("fill", p.text);
    }

    function render3x3Queues(inQueues, outQueues, inLabels, outLabels, holNote = "") {
      for (let q = 0; q < 3; q++) {
        const lblIn = document.getElementById(`r3-in-lbl-${q}`);
        if (lblIn) lblIn.textContent = inLabels[q] || "";
        const lblOut = document.getElementById(`r3-out-lbl-${q}`);
        if (lblOut) lblOut.textContent = outLabels[q] || "";
        for (let s = 0; s < 3; s++) {
          paintSlot(`r3-inq-${q}-${s}`, `r3-int-${q}-${s}`, (inQueues[q] || [])[s], "—");
          paintSlot(`r3-outq-${q}-${s}`, `r3-outt-${q}-${s}`, (outQueues[q] || [])[s], "EMPTY");
        }
      }
      el.r3HolNote.textContent = holNote;
    }

    function renderSchedQueues(queues, serverTxt, departList, timelineItems, serverTheme = "empty") {
      for (let q = 0; q < 3; q++) {
        for (let s = 0; s < 3; s++) {
          paintSlot(`rs-qslot-${q}-${s}`, `rs-qtxt-${q}-${s}`, (queues[q] || [])[s], "—");
        }
      }
      el.rsServerTxt.textContent = serverTxt;
      const srvRing = document.getElementById("rs-ring-4");
      const srvPal = SLOT_PALETTE[serverTheme] || SLOT_PALETTE.empty;
      if (srvRing) {
        srvRing.setAttribute("fill", serverTheme === "empty" ? "#0f172a" : srvPal.fill);
        srvRing.setAttribute("stroke", serverTheme === "empty" ? "#2dd4bf" : srvPal.stroke);
      }
      el.rsServerTxt.setAttribute("fill", serverTheme === "empty" ? "#f1f5f9" : srvPal.text);
      el.rsDepartTxt.textContent = departList.length ? `[${departList.join(", ")}]` : "[ ]";

      // Render bottom 6-slot Service Timeline Strip
      const slotW = 172;
      let tlHtml = "";
      for (let i = 0; i < 6; i++) {
        const item = timelineItems[i];
        const x = 6 + i * (slotW + 5);
        const pal = item ? (SLOT_PALETTE[item.c] || SLOT_PALETTE.empty) : SLOT_PALETTE.empty;
        tlHtml += `
          <rect x="${x}" y="22" width="${slotW}" height="24" rx="4" fill="${pal.fill}" stroke="${pal.stroke}" stroke-width="1.2" />
          <text x="${x + slotW / 2}" y="38" text-anchor="middle" fill="${pal.text}" font-size="9.5" font-weight="700" font-family="monospace">
            ${item ? item.t : `Slot ${i + 1}`}
          </text>
        `;
      }
      el.rsTlSlots.innerHTML = tlHtml;
    }

    function styleSvgBadge(prefix, idx, label, theme) {
      const bg = document.getElementById(`${prefix}-badge-${idx}-bg`);
      const txt = document.getElementById(`${prefix}-badge-${idx}-txt`);
      if (!bg || !txt) return;
      txt.textContent = label;
      const themes = {
        idle:    { fill: "#1e293b", stroke: "#475569", text: "#94a3b8" },
        blue:    { fill: "rgba(56,189,248,0.16)", stroke: "#38bdf8", text: "#38bdf8" },
        purple:  { fill: "rgba(192,132,252,0.16)", stroke: "#c084fc", text: "#c084fc" },
        emerald: { fill: "rgba(52,211,153,0.18)", stroke: "#34d399", text: "#34d399" },
        amber:   { fill: "rgba(245,158,11,0.16)", stroke: "#f59e0b", text: "#fbbf24" },
        indigo:  { fill: "rgba(129,140,248,0.18)", stroke: "#818cf8", text: "#a5b4fc" },
        rose:    { fill: "rgba(251,113,133,0.18)", stroke: "#fb7185", text: "#fda4af" },
        teal:    { fill: "rgba(45,212,191,0.18)", stroke: "#2dd4bf", text: "#5eead4" }
      };
      const t = themes[theme] || themes.idle;
      bg.setAttribute("fill", t.fill);
      bg.setAttribute("stroke", t.stroke);
      txt.setAttribute("fill", t.text);
    }

    function updateDeviceBadges() {
      const proto = getProto();
      const h = state.hopIndex;
      const p = state.progress;

      if (proto.topology === "router-3x3") {
        const R = t => ({ t, c: "red" }), B = t => ({ t, c: "blue" }), G = t => ({ t, c: "green" }), E = t => ({ t, c: "lime" });
        const tx0 = document.getElementById("r3-tx-lbl-0");
        const tx1 = document.getElementById("r3-tx-lbl-1");
        const tx2 = document.getElementById("r3-tx-lbl-2");
        if (tx0) tx0.textContent = "Link 1 (R)";
        if (tx1) tx1.textContent = "Link 2 (R)";
        if (tx2) tx2.textContent = "Link 3 (R)";

        if (proto.id === "router-input") {
          // Exact Screenshot 1 states across t, t+1, t+2 (leaves InQ at p>=0.12, lands in OutQ at p>=0.82)
          el.r3TimePill.textContent = h < 3 ? "Time Slot: t · Output Port Contention (1 × R)" : h < 5 ? "Time Slot: t+1 · Green Suffers HOL Blocking!" : "Time Slot: t+2 · Green Finally Unblocked";
          el.r3FabricBadge.textContent = "Fabric: 1 Pkt / Output";

          const inQ = [
            h === 0 ? (p < 0.12 ? [R("RED #1"), B("BLUE #2")] : [B("BLUE #2")]) : h < 3 ? [B("BLUE #2")] : (h === 3 && p < 0.12) ? [B("BLUE #2")] : [],
            h < 1 ? [B("BLUE #1")] : (h === 1 && p < 0.12) ? [B("BLUE #1")] : [],
            h < 4 ? [R("RED #2"), G("GRN #1")] : (h === 4 && p < 0.12) ? [R("RED #2"), G("GRN #1")] : (h === 4 || (h === 5 && p < 0.12)) ? [G("GRN #1")] : []
          ];
          const outQ = [
            h === 0 && p < 0.82 ? [] : h < 4 ? [R("RED #1")] : (h === 4 && p < 0.82) ? [R("RED #1")] : [R("RED #1"), R("RED #2")],
            h < 1 || (h === 1 && p < 0.82) ? [] : h < 3 || (h === 3 && p < 0.82) ? [B("BLUE #1")] : [B("BLUE #1"), B("BLUE #2")],
            (h === 5 && p >= 0.82) ? [G("GRN #1")] : []
          ];
          const holMsg = h === 2 ? "✕ RED #2 BLOCKED → TRAPS GREEN #1!" : h === 4 ? "⚠ HOL BLOCKING: GREEN #1 WAITS WHILE OUT 3 IS EMPTY!" : "";
          render3x3Queues(
            inQ, outQ,
            [`In 1 (${inQ[0].length})`, `In 2 (${inQ[1].length})`, h === 2 ? "BLOCKED!" : h === 4 ? "HOL BLOCK!" : `In 3 (${inQ[2].length})`],
            [`Out 1: ${outQ[0].length}/3`, `Out 2: ${outQ[1].length}/3`, outQ[2].length === 0 && h >= 2 ? "EMPTY & IDLE!" : `Out 3: ${outQ[2].length}/3`],
            holMsg
          );
        } else if (proto.id === "router-switching") {
          el.r3TimePill.textContent = h === 0 ? "1st-Gen: Switching via Memory (≤ B/2)" : h === 1 ? "2nd-Gen: Shared Bus (1 Pkt at a Time)" : "3rd-Gen: Crossbar Matrix (3 × R_line Parallel!)";
          el.r3FabricBadge.textContent = h === 0 ? "Via CPU & RAM" : h === 1 ? "Single Shared Bus" : "2N Crossbar Buses";
          const inQ = [
            (h === 0 && p < 0.12) ? [R("MEM")] : (h === 2 && p < 0.12) ? [R("XBAR 1")] : [],
            (h === 1 && p < 0.12) ? [B("BUS")] : (h === 2 || (h === 3 && p < 0.12)) ? [B("XBAR 2")] : [],
            (h === 2 || h === 3 || (h === 4 && p < 0.12)) ? [G("XBAR 3")] : []
          ];
          const outQ = [
            (h === 0 && p >= 0.82) || h === 1 ? [R("MEM")]
              : (h === 2 && p >= 0.82) || h === 3 || h === 4 || (h === 5 && p < 0.15) ? [R("XBAR 1")] : [],
            (h === 1 && p >= 0.82) ? [B("BUS")]
              : (h === 3 && p >= 0.82) || h === 4 || h === 5 ? [B("XBAR 2")] : [],
            (h === 4 && p >= 0.82) || h === 5 ? [G("XBAR 3")] : []
          ];
          if (tx0 && h === 5 && p >= 0.82) tx0.textContent = "Link 1: Tx XBAR 1 ✓";
          render3x3Queues(inQ, outQ, [`In 1 (${inQ[0].length})`, `In 2 (${inQ[1].length})`, `In 3 (${inQ[2].length})`], [`Out 1: ${outQ[0].length}/3`, `Out 2: ${outQ[1].length}/3`, `Out 3: ${outQ[2].length}/3`], "");
        } else {
          // router-output (9 steps: Exact Screenshot 2 + ECN + Tail Drop + True FIFO Drain Red#1 -> Red#2 -> #3 ECN)
          el.r3TimePill.textContent = h < 3 ? "Time Slot: t · Fabric Speed N × R_line" : h < 5 ? "Time Slot: t+1 · Output Buffer Queuing & ECN" : h === 5 ? "BUFFER OVERFLOW! Tail Drop at Out 1" : "Time Slot: t+2 · Link 1 Drains Out 1 (FIFO)";
          el.r3FabricBadge.textContent = "Speedup: N × R_line";
          const inQ = [
            (h === 0 && p < 0.12) ? [R("RED #1"), G("GRN #1"), B("BLU #2")]
              : h < 3 || (h === 3 && p < 0.12) ? [G("GRN #1"), B("BLU #2")]
              : (h === 5 && p < 0.12) ? [R("RED #4"), B("BLU #2")] : [B("BLU #2")],
            h < 2 || (h === 2 && p < 0.12) ? [B("BLU #1")] : [],
            h < 1 || (h === 1 && p < 0.12) ? [R("RED #2"), R("RED #3")] : h < 4 || (h === 4 && p < 0.12) ? [R("RED #3")] : []
          ];
          let out0 = [];
          if (h === 0) out0 = p >= 0.82 ? [R("RED #1")] : [];
          else if (h === 1) out0 = p >= 0.82 ? [R("RED #1"), R("RED #2")] : [R("RED #1")];
          else if (h < 4) out0 = [R("RED #1"), R("RED #2")];
          else if (h === 4) out0 = p >= 0.82 ? [R("RED #1"), R("RED #2"), E("#3 ECN")] : [R("RED #1"), R("RED #2")];
          else if (h === 5) out0 = [R("RED #1"), R("RED #2"), E("#3 ECN")];
          else if (h === 6) out0 = p < 0.15 ? [R("RED #1"), R("RED #2"), E("#3 ECN")] : [R("RED #2"), E("#3 ECN")];
          else if (h === 7) out0 = p < 0.15 ? [R("RED #2"), E("#3 ECN")] : [E("#3 ECN")];
          else out0 = p < 0.15 ? [E("#3 ECN")] : [];

          const outQ = [
            out0,
            h > 2 || (h === 2 && p >= 0.82) ? [B("BLU #1")] : [],
            h > 3 || (h === 3 && p >= 0.82) ? [G("GRN #1")] : []
          ];
          if (tx0) {
            if (h === 6 && p >= 0.82) tx0.textContent = "Tx: [#1]";
            else if (h === 7) tx0.textContent = p >= 0.82 ? "Tx: [#1, #2]" : "Tx: [#1]";
            else if (h === 8) tx0.textContent = p >= 0.82 ? "Tx: [#1, #2, #3 ECN]" : "Tx: [#1, #2]";
          }
          const note = h === 5 ? "✕ OUT 1 BUFFER 3/3 FULL → TAIL DROP DISCARDS RED #4!" : h === 4 ? "⚡ AQM SETS ECN=11 (CE) ON RED #3 IN IPv4 BYTE 15!" : "";
          render3x3Queues(
            inQ, outQ,
            [`In 1 (${inQ[0].length})`, `In 2 (${inQ[1].length})`, `In 3 (${inQ[2].length})`],
            [h === 5 ? "FULL 3/3 (DROP!)" : h === 4 ? "3/3 (ECN MARK!)" : `Out 1: ${outQ[0].length}/3`, `Out 2: ${outQ[1].length}/3`, `Out 3: ${outQ[2].length}/3`],
            note
          );
        }
      } else if (proto.topology === "router-sched") {
        const R = t => ({ t, c: "red" }), G = t => ({ t, c: "green" }), B = t => ({ t, c: "blue" }), I = t => ({ t, c: "empty" });

        if (proto.id === "router-sched-priority") {
          // Exact Screenshot 3: 1(R), 2(G), 3(R), 4(R while 2 busy), 5(G) -> Service [1][3][2][4][IDLE][5]
          // Packets land in queue at p>=0.82 and leave queue at p>=0.12 so they never vanish or pop in early!
          let qHigh = [];
          if (h === 2) qHigh = p >= 0.82 ? [R("PKT 3")] : [];
          else if (h === 3) qHigh = p < 0.12 ? [R("PKT 3")] : [];
          else if (h === 5) qHigh = p >= 0.82 ? [R("PKT 4")] : [];
          else if (h === 6) qHigh = [R("PKT 4")];
          else if (h === 7) qHigh = p < 0.12 ? [R("PKT 4")] : [];

          let qLow = [];
          if (h === 1) qLow = p >= 0.82 ? [G("PKT 2")] : [];
          else if (h === 2 || h === 3) qLow = [G("PKT 2")];
          else if (h === 4) qLow = p < 0.12 ? [G("PKT 2")] : [];
          else if (h === 8) qLow = p >= 0.82 ? [G("PKT 5")] : [];
          else if (h === 9) qLow = p < 0.12 ? [G("PKT 5")] : [];

          let srv = "IDLE", srvTheme = "empty";
          if (h === 0) { if (p >= 0.82) { srv = "PKT 1 (H)"; srvTheme = "red"; } }
          else if (h === 1) { srv = "PKT 1 (H)"; srvTheme = "red"; }
          else if (h === 2) { if (p < 0.85) { srv = "PKT 1 (H)"; srvTheme = "red"; } }
          else if (h === 3) { if (p >= 0.32 && p < 0.85) { srv = "PKT 3 (H)"; srvTheme = "red"; } }
          else if (h === 4) { if (p >= 0.82) { srv = "PKT 2 (L)"; srvTheme = "green"; } }
          else if (h === 5) { srv = "PKT 2 (L)"; srvTheme = "green"; }
          else if (h === 6) { if (p < 0.25) { srv = "PKT 2 (L)"; srvTheme = "green"; } }
          else if (h === 7) { if (p >= 0.32 && p < 0.85) { srv = "PKT 4 (H)"; srvTheme = "red"; } }
          else if (h === 9) { if (p >= 0.32 && p < 0.85) { srv = "PKT 5 (L)"; srvTheme = "green"; } }

          const deps =
            h < 2 ? []
            : h === 2 ? (p >= 0.85 ? ["1"] : [])
            : h === 3 ? (p >= 0.85 ? ["1", "3"] : ["1"])
            : h < 6 ? ["1", "3"]
            : h === 6 ? (p >= 0.85 ? ["1", "3", "2"] : ["1", "3"])
            : h === 7 ? (p >= 0.85 ? ["1", "3", "2", "4"] : ["1", "3", "2"])
            : h === 8 ? ["1", "3", "2", "4"]
            : (p >= 0.85 ? ["1", "3", "2", "4", "5"] : ["1", "3", "2", "4"]);

          const tl = [
            (h > 0 || p >= 0.82) ? R("t0–1: PKT 1 (H)") : null,
            (h > 3 || (h === 3 && p >= 0.32)) ? R("t1–2: PKT 3 (H)") : null,
            (h > 4 || (h === 4 && p >= 0.82)) ? G("t2–3: PKT 2 (L)") : null,
            (h > 7 || (h === 7 && p >= 0.32)) ? R("t3–4: PKT 4 (H)") : null,
            h >= 8 ? I("t4–5: IDLE") : null,
            (h === 9 && p >= 0.32) ? G("t5–6: PKT 5 (L)") : null
          ];
          renderSchedQueues([qHigh, qLow, []], srv, deps, tl, srvTheme);
        } else if (proto.id === "router-sched-rr") {
          // Exact Screenshot 4: Round Robin Cyclic [R1, G1, B1, R2, G2, R3]
          let qR = [];
          if (h === 0) qR = p >= 0.82 ? [R("R1"), R("R2"), R("R3")] : [];
          else if (h === 1 || h === 2) qR = [R("R1"), R("R2"), R("R3")];
          else if (h === 3) qR = p < 0.12 ? [R("R1"), R("R2"), R("R3")] : [R("R2"), R("R3")];
          else if (h === 4 || h === 5) qR = [R("R2"), R("R3")];
          else if (h === 6) qR = p < 0.12 ? [R("R2"), R("R3")] : [R("R3")];
          else if (h === 7) qR = [R("R3")];
          else if (h === 8) qR = p < 0.12 ? [R("R3")] : [];

          let qG = [];
          if (h === 1) qG = p >= 0.82 ? [G("G1"), G("G2")] : [];
          else if (h === 2 || h === 3) qG = [G("G1"), G("G2")];
          else if (h === 4) qG = p < 0.12 ? [G("G1"), G("G2")] : [G("G2")];
          else if (h === 5 || h === 6) qG = [G("G2")];
          else if (h === 7) qG = p < 0.12 ? [G("G2")] : [];

          let qB = [];
          if (h === 2) qB = p >= 0.82 ? [B("B1")] : [];
          else if (h === 3 || h === 4) qB = [B("B1")];
          else if (h === 5) qB = p < 0.12 ? [B("B1")] : [];

          const srvList = [
            { t: "C1: R1", c: "red" }, { t: "C1: G1", c: "green" }, { t: "C1: B1", c: "blue" },
            { t: "C2: R2", c: "red" }, { t: "C2: G2", c: "green" }, { t: "C3: R3", c: "red" }
          ];
          let srv = h < 3 ? "IDLE" : "IDLE", srvTheme = "empty";
          if (h >= 3 && p >= 0.32 && p < 0.85) {
            srv = srvList[h - 3].t;
            srvTheme = srvList[h - 3].c;
          }

          const allDeps = ["R1", "G1", "B1", "R2", "G2", "R3"];
          const depCount = h < 3 ? 0 : (h - 3) + (p >= 0.85 ? 1 : 0);
          const tl = [
            (h > 3 || (h === 3 && p >= 0.32)) ? R("C1: R1 (Red)") : null,
            (h > 4 || (h === 4 && p >= 0.32)) ? G("C1: G1 (Grn)") : null,
            (h > 5 || (h === 5 && p >= 0.32)) ? B("C1: B1 (Blu)") : null,
            (h > 6 || (h === 6 && p >= 0.32)) ? R("C2: R2 (Red)") : null,
            (h > 7 || (h === 7 && p >= 0.32)) ? G("C2: G2 (Grn)") : null,
            (h === 8 && p >= 0.32) ? R("C3: R3 (Skip)") : null
          ];
          renderSchedQueues([qR, qG, qB], srv, allDeps.slice(0, depCount), tl, srvTheme);
        } else {
          // router-sched-wfq (Screenshot 5: w1=3, w2=2, w3=1 -> [R1, R2, R3, G1, G2, B1])
          let qR = [];
          if (h === 0) qR = p >= 0.82 ? [R("R1"), R("R2"), R("R3")] : [];
          else if (h === 1 || h === 2) qR = [R("R1"), R("R2"), R("R3")];
          else if (h === 3) qR = p < 0.12 ? [R("R1"), R("R2"), R("R3")] : [R("R2"), R("R3")];
          else if (h === 4) qR = p < 0.12 ? [R("R2"), R("R3")] : [R("R3")];
          else if (h === 5) qR = p < 0.12 ? [R("R3")] : [];

          let qG = [];
          if (h === 1) qG = p >= 0.82 ? [G("G1"), G("G2")] : [];
          else if (h >= 2 && h <= 5) qG = [G("G1"), G("G2")];
          else if (h === 6) qG = p < 0.12 ? [G("G1"), G("G2")] : [G("G2")];
          else if (h === 7) qG = p < 0.12 ? [G("G2")] : [];

          let qB = [];
          if (h === 2) qB = p >= 0.82 ? [B("B1")] : [];
          else if (h >= 3 && h <= 7) qB = [B("B1")];
          else if (h === 8) qB = p < 0.12 ? [B("B1")] : [];

          const srvList = [
            { t: "w₁: R1", c: "red" }, { t: "w₁: R2", c: "red" }, { t: "w₁: R3", c: "red" },
            { t: "w₂: G1", c: "green" }, { t: "w₂: G2", c: "green" }, { t: "w₃: B1", c: "blue" }
          ];
          let srv = "IDLE", srvTheme = "empty";
          if (h >= 3 && p >= 0.32 && p < 0.85) {
            srv = srvList[h - 3].t;
            srvTheme = srvList[h - 3].c;
          }

          const allDeps = ["R1", "R2", "R3", "G1", "G2", "B1"];
          const depCount = h < 3 ? 0 : (h - 3) + (p >= 0.85 ? 1 : 0);
          const tl = [
            (h > 3 || (h === 3 && p >= 0.32)) ? R("w₁ 1/3: R1") : null,
            (h > 4 || (h === 4 && p >= 0.32)) ? R("w₁ 2/3: R2") : null,
            (h > 5 || (h === 5 && p >= 0.32)) ? R("w₁ 3/3: R3") : null,
            (h > 6 || (h === 6 && p >= 0.32)) ? G("w₂ 1/2: G1") : null,
            (h > 7 || (h === 7 && p >= 0.32)) ? G("w₂ 2/2: G2") : null,
            (h === 8 && p >= 0.32) ? B("w₃ 1/1: B1") : null
          ];
          renderSchedQueues([qR, qG, qB], srv, allDeps.slice(0, depCount), tl, srvTheme);
        }
      } else if (proto.topology === "4node") {
        if (proto.id === "tcp-handshake") {
          let cState = "CLOSED", sState = "LISTEN";
          if (h === 0) cState = p > 0.03 ? "SYN_SENT" : "CLOSED";
          else if (h <= 4) cState = "SYN_SENT";
          else if (h === 5) cState = p >= 0.95 ? "ESTABLISHED" : "SYN_SENT";
          else cState = "ESTABLISHED";

          if (h < 2) sState = "LISTEN";
          else if (h === 2) sState = p >= 0.95 ? "SYN_RCVD" : "LISTEN";
          else if (h <= 7) sState = "SYN_RCVD";
          else sState = p >= 0.95 ? "ESTABLISHED" : "SYN_RCVD";

          const stTheme = s => s === "ESTABLISHED" ? "emerald" : s === "SYN_SENT" ? "blue" : s === "SYN_RCVD" ? "purple" : "idle";
          const natActive = h > 0 || p >= 0.92;
          const inetActive = (h === 2 || h === 4 || h === 8);

          styleSvgBadge("t4", 0, cState, stTheme(cState));
          styleSvgBadge("t4", 1, natActive ? "NAT: 192.168.1.42:51234 ↔ 203.0.113.5:51234" : "NAT: Idle", natActive ? "amber" : "idle");
          styleSvgBadge("t4", 2, inetActive ? "TTL -7 hops (Active)" : "Transit: 7 hops", inetActive ? "indigo" : "idle");
          styleSvgBadge("t4", 3, sState, stTheme(sState));
        } else if (proto.id === "tcp-retransmit") {
          const natActive = true;
          const isDropHop = h === 8;
          const inetActive = (h === 2 || h === 4 || h === 8 || h === 11 || h === 13);
          let cTxt = "ESTABLISHED (Tx #1)", cTheme = "blue";
          let sTxt = "ESTABLISHED (Exp 1001)", sTheme = "idle";

          if (h < 3) {
            cTxt = "Tx #1 (RTO Armed)"; cTheme = "blue";
            sTxt = (h === 2 && p >= 0.95) ? "Rx #1 (1001..1012)" : "ESTABLISHED (Exp 1001)";
            sTheme = (h === 2 && p >= 0.95) ? "emerald" : "idle";
          } else if (h < 6) {
            cTxt = (h === 5 && p >= 0.95) ? "Ack=1013 OK!" : "Waiting Ack=1013";
            cTheme = (h === 5 && p >= 0.95) ? "emerald" : "blue";
            sTxt = "Tx: Ack=1013"; sTheme = "emerald";
          } else if (h < 9) {
            cTxt = "Tx #2 (RTO Armed)"; cTheme = "purple";
            sTxt = "Waiting Seq=1013"; sTheme = "idle";
          } else if (h < 12) {
            cTxt = "RTO EXPIRED → RETRY"; cTheme = "amber";
            sTxt = (h === 11 && p >= 0.95) ? "Rx #2 Retrans OK!" : "Waiting Seq=1013";
            sTheme = (h === 11 && p >= 0.95) ? "emerald" : "idle";
          } else {
            cTxt = (h === 14 && p >= 0.95) ? "ALL ACKED (1025)" : "Waiting Ack=1025";
            cTheme = (h === 14 && p >= 0.95) ? "emerald" : "amber";
            sTxt = "Tx: Ack=1025 (Done)"; sTheme = "emerald";
          }

          styleSvgBadge("t4", 0, cTxt, cTheme);
          styleSvgBadge("t4", 1, natActive ? "NAT: 192.168.1.42:51234 ↔ 203.0.113.5:51234" : "NAT: Idle", "amber");
          styleSvgBadge("t4", 2, isDropHop ? "CONGESTION: DROP #2!" : inetActive ? "TTL -7 hops (Active)" : "Transit: 7 hops", isDropHop ? "rose" : inetActive ? "indigo" : "idle");
          styleSvgBadge("t4", 3, sTxt, sTheme);
        } else if (proto.id === "udp-exchange") {
          const natActive = h > 0 || p >= 0.92;
          const inetActive = (h === 2 || h === 4);
          const gotReply = h === 5 && p >= 0.95;
          const srvGotReq = h > 2 || (h === 2 && p >= 0.95);

          styleSvgBadge("t4", 0, gotReply ? "STATELESS (Rx Reply)" : "STATELESS (Tx Req)", gotReply ? "emerald" : "purple");
          styleSvgBadge("t4", 1, natActive ? "UDP NAT: 192.168.1.42:54321 ↔ WAN:54321" : "UDP NAT: Idle", natActive ? "amber" : "idle");
          styleSvgBadge("t4", 2, inetActive ? "TTL -7 hops (Active)" : "Transit: 7 hops", inetActive ? "indigo" : "idle");
          styleSvgBadge("t4", 3, srvGotReq ? "STATELESS (Replied)" : "STATELESS (Port 5000)", srvGotReq ? "emerald" : "idle");
        } else if (proto.id === "udp-corrupt") {
          const natActive = h > 0 || p >= 0.92;
          const isFlipHop = h === 5;
          const inetActive = (h === 2 || h === 5);
          const got1 = h > 2 || (h === 2 && p >= 0.95);
          const chkFailed = h === 5 && p >= 0.85;

          styleSvgBadge("t4", 0, h < 3 ? "STATELESS (Tx 1010)" : isFlipHop ? "STATELESS (Unaware!)" : "STATELESS (Tx 1010)", h < 3 ? "purple" : "amber");
          styleSvgBadge("t4", 1, natActive ? "UDP NAT: 192.168.1.42:54321 ↔ WAN:54321" : "UDP NAT: Idle", natActive ? "amber" : "idle");
          styleSvgBadge("t4", 2, isFlipHop ? "NOISE: 1010 → 1001!" : inetActive ? "TTL -7 hops (Active)" : "Transit: 7 hops", isFlipHop ? "rose" : inetActive ? "indigo" : "idle");
          styleSvgBadge("t4", 3, chkFailed ? "1001 ≠ CHK → DROP!" : isFlipHop ? "Verifying Checksum..." : got1 ? "Chk OK → Rx 1010" : "STATELESS (Port 5000)", chkFailed ? "rose" : got1 ? "emerald" : "idle");
        } else {
          // udp-loss (9 hops: #1 OK, #2 Dropped at hop 5 (idx 5), #3 OK)
          const natActive = h > 0 || p >= 0.92;
          const isDropHop = h === 5;
          const inetActive = (h === 2 || h === 5 || h === 8);
          const got1 = h > 2 || (h === 2 && p >= 0.95);
          const got3 = h === 8 && p >= 0.95;
          const clientTxt = h < 3 ? "Tx: DGRAM #1" : h < 6 ? "Tx: DGRAM #2 (No ACK)" : "Tx: DGRAM #3 (No Retry)";
          const srvTxt = got3 ? "Rx: [#1, #3] (#2 Lost)" : got1 ? "Rx: [#1] (Waiting)" : "STATELESS (Port 5000)";

          styleSvgBadge("t4", 0, clientTxt, h < 3 ? "purple" : h < 6 ? "amber" : "emerald");
          styleSvgBadge("t4", 1, natActive ? "UDP NAT: 192.168.1.42:54321 ↔ WAN:54321" : "UDP NAT: Idle", natActive ? "amber" : "idle");
          styleSvgBadge("t4", 2, isDropHop ? "CONGESTION: DROP #2!" : inetActive ? "TTL -7 hops (Active)" : "Transit: 7 hops", isDropHop ? "rose" : inetActive ? "indigo" : "idle");
          styleSvgBadge("t4", 3, srvTxt, got3 ? "amber" : got1 ? "emerald" : "idle");
        }
      } else if (proto.topology === "dns") {
        if (proto.dnsMode === "iterated") {
          styleSvgBadge("td", 0, h === 7 && p >= 0.9 ? "Resolved: 128.119.245.12" : "Waiting for Local DNS", h === 7 && p >= 0.9 ? "emerald" : "blue");
          styleSvgBadge("td", 1, h >= 6 ? "Cached: 128.119.245.12" : h >= 1 ? "Iterating Queries..." : "Cache: Empty", h >= 6 ? "emerald" : h >= 1 ? "rose" : "idle");
          styleSvgBadge("td", 2, h === 1 || h === 2 ? "Referring → .edu TLD" : "Ready (Stateless)", h === 1 || h === 2 ? "amber" : "idle");
          styleSvgBadge("td", 3, h === 3 || h === 4 ? "Referring → cs.umass.edu" : "Ready (Stateless)", h === 3 || h === 4 ? "purple" : "idle");
          styleSvgBadge("td", 4, h === 5 || h === 6 ? "Serving AA=1 Record" : "Zone: cs.umass.edu", h === 5 || h === 6 ? "emerald" : "idle");
        } else {
          styleSvgBadge("td", 0, h === 7 && p >= 0.9 ? "Resolved: 128.119.245.12" : "Waiting for Local DNS", h === 7 && p >= 0.9 ? "emerald" : "blue");
          styleSvgBadge("td", 1, h >= 6 ? "Cached: 128.119.245.12" : h >= 1 ? "Waiting on Root..." : "Cache: Empty", h >= 6 ? "emerald" : h >= 1 ? "rose" : "idle");
          styleSvgBadge("td", 2, h >= 2 && h <= 5 ? "Waiting (Heavy Load!)" : h === 1 || h === 6 ? "Active (Recursive)" : "Ready", h >= 2 && h <= 5 ? "amber" : h === 1 || h === 6 ? "rose" : "idle");
          styleSvgBadge("td", 3, h >= 3 && h <= 4 ? "Waiting (Heavy Load!)" : h === 2 || h === 5 ? "Active (Recursive)" : "Ready", h >= 3 && h <= 4 ? "amber" : h === 2 || h === 5 ? "purple" : "idle");
          styleSvgBadge("td", 4, h === 3 || h === 4 ? "Serving AA=1 Record" : "Zone: cs.umass.edu", h === 3 || h === 4 ? "emerald" : "idle");
        }
      } else {
        // 6-Node Local Web Cache + Local DNS (Explicit & Transparent Modes)
        if (proto.id === "cache-explicit-hit") {
          styleSvgBadge("tc", 0, h === 4 && p >= 0.9 ? "Rendered 200 HIT" : h < 3 ? "LAN TCP Handshake" : "HTTP GET (Proxy)", h === 4 && p >= 0.9 ? "emerald" : "blue");
          styleSvgBadge("tc", 1, h >= 3 ? "CACHE HIT (Age: 18s)" : "Warm Cache (Age: 18s)", "emerald");
          styleSvgBadge("tc", 2, "Skipped (Explicit)", "idle");
          styleSvgBadge("tc", 3, "Bypassed (LAN Only)", "idle");
          styleSvgBadge("tc", 4, "0 WAN Traffic", "idle");
          styleSvgBadge("tc", 5, "0 Origin Requests", "idle");
        } else if (proto.id === "cache-explicit-miss") {
          const hop = getHops()[h];
          const natActive = h >= 6 && h <= 20;
          const inetActive = hop.fromCol === 4 || hop.toCol === 4;
          const isCachedNow = h >= 21 || (h === 20 && p >= 0.9);
          styleSvgBadge("tc", 0, h === 21 && p >= 0.9 ? "Rendered 200 OK" : h < 3 ? "LAN TCP Handshake" : "Waiting on Proxy", h === 21 && p >= 0.9 ? "emerald" : "blue");
          const cacheTxt = h < 3 ? "Proxy: Empty" : isCachedNow ? "Cached: Age 0s" : "CACHE MISS (Fetching)";
          styleSvgBadge("tc", 1, cacheTxt, isCachedNow ? "emerald" : h >= 3 ? "amber" : "idle");
          styleSvgBadge("tc", 2, h === 4 || h === 5 ? "Serving A (LAN)" : h > 5 ? "Resolved (LAN)" : "Ready (LAN)", h === 4 || h === 5 ? "rose" : "idle");
          styleSvgBadge("tc", 3, natActive ? "NAT: 192.168.1.10 ↔ WAN" : "NAT: Idle", natActive ? "amber" : "idle");
          styleSvgBadge("tc", 4, inetActive ? "TTL -7 (Active)" : "Transit: 7 hops", inetActive ? "indigo" : "idle");
          styleSvgBadge("tc", 5, h >= 8 && h <= 20 ? "Serving Origin" : "Idle", h >= 8 && h <= 20 ? "amber" : "idle");
        } else if (proto.id === "cache-transparent-hit") {
          styleSvgBadge("tc", 0, h < 2 ? "DNS Lookup (LAN)" : h < 5 ? "TCP → 93.184.216.34" : (h === 6 && p >= 0.9 ? "Rendered 200 HIT" : "HTTP GET /index.html"), h === 6 && p >= 0.9 ? "emerald" : h < 2 ? "rose" : "blue");
          styleSvgBadge("tc", 1, h >= 5 ? "CACHE HIT (Age: 18s)" : h >= 2 ? "Intercepting TCP/80" : "Warm Cache (Age: 18s)", h >= 5 ? "emerald" : h >= 2 ? "teal" : "emerald");
          styleSvgBadge("tc", 2, h < 2 ? "DNS Cache HIT (LAN)" : "Resolved (Cached)", h < 2 ? "rose" : "emerald");
          styleSvgBadge("tc", 3, "Bypassed (LAN Only)", "idle");
          styleSvgBadge("tc", 4, "0 WAN Traffic", "idle");
          styleSvgBadge("tc", 5, "0 Origin Requests", "idle");
        } else {
          // cache-transparent-miss (22 hops)
          const hop = getHops()[h];
          const natActive = h >= 6 && h <= 20;
          const inetActive = hop.fromCol === 4 || hop.toCol === 4;
          const isCachedNow = h >= 21 || (h === 20 && p >= 0.9);
          styleSvgBadge("tc", 0, h < 2 ? "DNS Lookup (LAN)" : h < 5 ? "TCP → 93.184.216.34" : (h === 21 && p >= 0.9 ? "Rendered 200 OK" : "Waiting on Response"), h === 21 && p >= 0.9 ? "emerald" : h < 2 ? "rose" : "blue");
          const cacheTxt = h < 2 ? "Proxy: Empty" : h < 5 ? "Intercepting TCP/80" : isCachedNow ? "Cached: Age 0s" : "CACHE MISS (Fetching)";
          styleSvgBadge("tc", 1, cacheTxt, isCachedNow ? "emerald" : h >= 5 ? "amber" : h >= 2 ? "teal" : "idle");
          styleSvgBadge("tc", 2, h < 2 ? "Serving A (LAN)" : "Resolved (LAN)", h < 2 ? "rose" : "idle");
          styleSvgBadge("tc", 3, natActive ? "NAT: 192.168.1.10 ↔ WAN" : "NAT: Idle", natActive ? "amber" : "idle");
          styleSvgBadge("tc", 4, inetActive ? "TTL -7 (Active)" : "Transit: 7 hops", inetActive ? "indigo" : "idle");
          styleSvgBadge("tc", 5, h >= 8 && h <= 20 ? "Serving Origin" : "Idle", h >= 8 && h <= 20 ? "amber" : "idle");
        }
      }
    }

    /* =========================================================================
       6. RENDERING: PROTOCOL CHROME, TOPOLOGY, SEQUENCE, CAPTURE, INSPECTOR
       ========================================================================= */
    function renderProtocolChrome() {
      const proto = getProto();
      const hops = proto.hops;

      el.brandSub.textContent = proto.subtitle;
      el.topologyTitle.textContent = proto.topoTitle;
      el.seqPanelTitle.textContent =
        proto.topology === "4node" ? "4-Column Sequence Diagram"
        : proto.topology === "dns" ? "5-Column Sequence Diagram"
        : "6-Column Sequence Diagram";
      const isStepUnit = proto.topology === "dns" || proto.topology === "router-3x3" || proto.topology === "router-sched";
      el.capturePanelTitle.textContent = `Packet Capture Table (${hops.length} ${isStepUnit ? "Steps" : "Hops"})`;

      el.topo4Node.style.display       = proto.topology === "4node"        ? "block" : "none";
      el.topoDns.style.display         = proto.topology === "dns"          ? "block" : "none";
      el.topoCache.style.display       = proto.topology === "cache"        ? "block" : "none";
      el.topoRouter3x3.style.display   = proto.topology === "router-3x3"   ? "block" : "none";
      el.topoRouterSched.style.display = proto.topology === "router-sched" ? "block" : "none";

      if (proto.topology === "router-sched") {
        const isPrio = proto.schedMode === "priority";
        const isRR   = proto.schedMode === "rr";
        el.rsCyclicArc.style.display = isPrio ? "none" : "block";
        el.rsFormulaPill.textContent = isPrio
          ? "Non-Preemptive Priority · Highest Non-Empty Queue First (FCFS Within Class)"
          : isRR
          ? "Round Robin (RR) · Cyclic Scan Sending 1 Complete Packet Per Class"
          : "Weighted Fair Queueing (WFQ) · Min Bandwidth Share = wᵢ / Σwⱼ · (3 : 2 : 1)";
        document.getElementById("rs-q-title-0").textContent  = isPrio ? "High Priority Queue (Red)" : "Class 1 Queue (Red)";
        document.getElementById("rs-q-title-1").textContent  = isPrio ? "Low Priority Queue (Green)" : "Class 2 Queue (Green)";
        document.getElementById("rs-q-title-2").textContent  = "Class 3 Queue (Blue)";
        document.getElementById("rs-q-weight-0").textContent = isPrio ? "Priority: HIGH" : isRR ? "Turn: 1st" : "w₁ = 3 (50%)";
        document.getElementById("rs-q-weight-1").textContent = isPrio ? "Priority: LOW"  : isRR ? "Turn: 2nd" : "w₂ = 2 (33%)";
        document.getElementById("rs-q-weight-2").textContent = isPrio ? "Unused"         : isRR ? "Turn: 3rd" : "w₃ = 1 (17%)";
      }

      if (proto.topology === "4node") {
        const isUdp = proto.transportMode === "udp";
        el.t4ClientIpTxt.textContent = isUdp ? "192.168.1.42:54321" : "192.168.1.42:51234";
        el.t4ServerNameTxt.textContent = isUdp ? "UDP Server" : "HTTPS Server";
        el.t4ServerIpTxt.textContent = isUdp ? "93.184.216.34:5000" : "93.184.216.34:443";
      }

      if (proto.topology === "dns") {
        const isIter = proto.dnsMode === "iterated";
        el.tdIterLinks.style.display = isIter ? "block" : "none";
        el.tdRecurLinks.style.display = isIter ? "none" : "block";
        el.tdLbl1Rev.textContent = isIter ? "3" : "7";
        el.dnsInfoPillText.textContent = isIter
          ? "Example: engineering.nyu.edu resolves gaia.cs.umass.edu → 128.119.245.12 (Iterated: Referrals)"
          : "Example: engineering.nyu.edu resolves gaia.cs.umass.edu → 128.119.245.12 (Recursive: Heavy Load)";
      }

      if (proto.topology === "cache") {
        const isExplicit = proto.cacheMode === "explicit";
        el.tcExplicitDnsLink.style.display = isExplicit ? "block" : "none";
        el.tcTransparentDnsLink.style.display = isExplicit ? "none" : "block";
        el.tcLink0Label.textContent = isExplicit ? "LAN / Local Proxy (:8080)" : "LAN / Intercepted (:80)";
        el.tcCacheIpLabel.textContent = isExplicit ? "192.168.1.10:8080" : "192.168.1.10 (Intercept)";
        TOPO_LINKS.cache[0].label = isExplicit ? "LAN / Local Proxy (:8080)" : "LAN / Intercepted (:80)";
      }

      // Dim skipped nodes in Local Web Cache & Scheduler topologies
      for (let i = 0; i < 6; i++) {
        const nCache = document.getElementById(`tc-node-${i}`);
        if (nCache) nCache.classList.toggle("dimmed", proto.topology === "cache" && proto.dimmedNodes.includes(i));
        const nSched = document.getElementById(`rs-node-${i}`);
        if (nSched) nSched.classList.toggle("dimmed", proto.topology === "router-sched" && proto.dimmedNodes.includes(i));
      }

      // Build Quick Phase Jump Pills
      el.phasePills.innerHTML = proto.phases.map((ph, idx) => `
        <button class="phase-btn" data-phase="${idx}" data-start="${ph.startHop}" style="--ph-col:${ph.color}">
          ${ph.label}
        </button>
      `).join("");

      // Build Timeline Phase Dividers & Markers
      el.timelineDividers.innerHTML = proto.phases.slice(1).map(ph => {
        const pct = (ph.startHop / hops.length) * 100;
        return `<div class="timeline-divider" style="left:${pct.toFixed(2)}%;"></div>`;
      }).join("");

      el.timelineMarkers.innerHTML = proto.phases.map(ph => `<span>${ph.label}</span>`).join("");
    }

    function renderSimulationViews() {
      const proto = getProto();
      const hops = proto.hops;
      const hop = hops[state.hopIndex];
      const links = TOPO_LINKS[proto.topology];
      const linkObj = links[hop.linkIndex];
      const activePath = hop.dir === "fwd" ? linkObj.fwd : linkObj.rev;
      const prefix = proto.topology === "4node" ? "t4" : proto.topology === "dns" ? "td" : proto.topology === "router-3x3" ? "r3" : proto.topology === "router-sched" ? "rs" : "tc";
      const nodeCount = proto.topology === "4node" ? 4 : proto.topology === "dns" ? 5 : 6;
      const unitLbl = (proto.topology === "dns" || proto.topology === "router-3x3" || proto.topology === "router-sched") ? "Step" : "Hop";

      // 1. Highlight active link
      links.forEach((l, idx) => {
        [l.fwd, l.rev].forEach(p => {
          p.setAttribute("stroke", "#2a3852");
          p.setAttribute("stroke-width", "2.5");
        });
        if (idx === hop.linkIndex) {
          activePath.setAttribute("stroke", hop.phaseColor);
          activePath.setAttribute("stroke-width", "3.8");
        }
      });

      // 2. Highlight active endpoint node rings
      for (let i = 0; i < nodeCount; i++) {
        const ring = document.getElementById(`${prefix}-ring-${i}`);
        if (!ring) continue;
        const isActive = linkObj.nodes.includes(i);
        ring.setAttribute("stroke-width", isActive ? "3" : "1.8");
        ring.setAttribute("filter", isActive ? "url(#glow-active)" : "");
      }

      // 3. Move traveling packet pill (stops mid-link if dropped, or fails checksum at server if corrupted)
      const totalLen = activePath.getTotalLength();
      const travelP = hop.dropped ? Math.min(state.progress, 0.55) : hop.corrupted ? Math.min(state.progress, 0.9) : state.progress;
      const pt = activePath.getPointAtLength(totalLen * travelP);
      el.packetSprite.setAttribute("transform", `translate(${pt.x.toFixed(2)}, ${pt.y.toFixed(2)})`);
      el.packetPillBg.setAttribute("fill", hop.phaseColor);
      el.packetPillText.textContent = hop.pillText;
      const pillW = Math.max(76, hop.pillText.length * 6.9 + 20);
      el.packetPillBg.setAttribute("x", (-pillW / 2).toFixed(1));
      el.packetPillBg.setAttribute("width", pillW.toFixed(1));

      if (hop.dropped && state.progress >= 0.52) {
        const dropPt = activePath.getPointAtLength(totalLen * 0.55);
        el.dropMarker.setAttribute("transform", `translate(${dropPt.x.toFixed(2)}, ${dropPt.y.toFixed(2)})`);
        el.dropMarkerText.textContent = hop.dropReason || "DROPPED (LOST)";
        el.dropMarker.style.display = "block";
        el.packetSprite.style.opacity = "0.28";
      } else if (hop.corrupted && state.progress >= 0.85) {
        const failPt = activePath.getPointAtLength(totalLen * 0.9);
        el.dropMarker.setAttribute("transform", `translate(${failPt.x.toFixed(2)}, ${failPt.y.toFixed(2)})`);
        el.dropMarkerText.textContent = "CHECKSUM FAIL";
        el.dropMarker.style.display = "block";
        el.packetSprite.style.opacity = "0.28";
      } else {
        el.dropMarker.style.display = "none";
        el.packetSprite.style.opacity = "1";
      }

      el.topologyHopBadge.textContent = `${linkObj.label} · ${unitLbl} ${hop.id} of ${hops.length}`;

      // 4. Update Device Badges
      updateDeviceBadges();

      // 5. Update Narrative Banner
      el.narrativePill.textContent = `${unitLbl.toUpperCase()} ${hop.id} / ${hops.length}`;
      el.narrativePill.style.background = `${hop.phaseColor}22`;
      el.narrativePill.style.color = hop.phaseColor;
      el.narrativePill.style.border = `1px solid ${hop.phaseColor}55`;
      el.narrativeTitle.textContent = hop.title;
      el.narrativeDesc.textContent = hop.desc;
      document.getElementById("narrative").style.setProperty("--ph", hop.phaseColor);

      // 6. Update Timeline & Controls
      const globalProgress = (state.hopIndex + state.progress) / hops.length;
      el.timelineFill.style.width = `${globalProgress * 100}%`;
      el.timelineThumb.style.left = `${globalProgress * 100}%`;
      el.timelineStepLabel.textContent = `${unitLbl} ${hop.id} / ${hops.length} · ${hop.badgeText} (${hop.hopLabel})`;
      el.timelinePctLabel.textContent = `${Math.round(globalProgress * 100)}%`;

      syncPlayButton();
      el.btnPrev.disabled = state.hopIndex === 0 && state.progress === 0;
      el.btnNext.disabled = state.hopIndex === hops.length - 1 && state.progress >= 1;

      el.phasePills.querySelectorAll(".phase-btn").forEach(btn => {
        const isActive = parseInt(btn.dataset.phase, 10) === hop.phase;
        btn.classList.toggle("active", isActive);
        btn.style.background = isActive ? `${proto.phases[hop.phase].color}28` : "transparent";
        btn.style.color = isActive ? proto.phases[hop.phase].color : "";
      });

      // 7. Sequence Diagram & Capture Table
      renderSequenceDiagram();
      renderCaptureTable();
    }

    function renderSequenceDiagram() {
      const proto = getProto();
      const hops = proto.hops;

      const cols = proto.topology === "4node"
        ? [
            { label: "Client", x: 70, color: "#38bdf8" },
            { label: "Router (NAT)", x: 215, color: "#f59e0b" },
            { label: "Internet", x: 360, color: "#818cf8" },
            { label: proto.transportMode === "udp" ? "UDP Server" : "HTTPS Server", x: 505, color: "#34d399" }
          ]
        : proto.topology === "dns"
        ? [
            { label: "Host", x: 60, color: "#38bdf8" },
            { label: "Local DNS", x: 176, color: "#fb7185" },
            { label: "Root DNS", x: 292, color: "#f59e0b" },
            { label: "TLD DNS", x: 408, color: "#a78bfa" },
            { label: "Auth DNS", x: 524, color: "#34d399" }
          ]
        : proto.topology === "router-3x3"
        ? [
            { label: "In 1", x: 52, color: "#38bdf8" },
            { label: "In 2", x: 148, color: "#60a5fa" },
            { label: "In 3", x: 244, color: "#fb7185" },
            { label: "Out 1 (R)", x: 340, color: "#f43f5e" },
            { label: "Out 2/3", x: 436, color: "#34d399" },
            { label: "Out Link", x: 532, color: "#fbbf24" }
          ]
        : proto.topology === "router-sched"
        ? [
            { label: "Arrivals", x: 52, color: "#38bdf8" },
            { label: "Classify", x: 148, color: "#2dd4bf" },
            { label: "Q1 (Red)", x: 244, color: "#f43f5e" },
            { label: "Q2 (Grn)", x: 340, color: "#34d399" },
            { label: "Q3 (Blu)", x: 436, color: "#38bdf8" },
            { label: "Link R", x: 532, color: "#fbbf24" }
          ]
        : [
            { label: "Client", x: 52, color: "#38bdf8" },
            { label: "Local Cache", x: 148, color: "#2dd4bf" },
            { label: "Local DNS", x: 244, color: "#fb7185" },
            { label: "Router", x: 340, color: "#f59e0b" },
            { label: "Internet", x: 436, color: "#818cf8" },
            { label: "Origin", x: 532, color: "#fbbf24" }
          ];

      const colW = proto.topology === "4node" ? 104 : proto.topology === "dns" ? 90 : 78;
      const rowH = 26;
      const svgH = Math.max(270, 52 + hops.length * rowH);
      el.seqSvg.setAttribute("viewBox", `0 0 584 ${svgH}`);
      el.seqSvg.style.height = `${svgH}px`;

      el.seqLifelines.innerHTML = cols.map((c, idx) => {
        const dim = proto.dimmedNodes.includes(idx) ? 0.35 : 1;
        return `
          <g opacity="${dim}">
            <rect x="${c.x - colW / 2}" y="6" width="${colW}" height="22" rx="5" fill="#151e31" stroke="${c.color}" stroke-width="1" />
            <text x="${c.x}" y="21" text-anchor="middle" fill="#e2e8f0" font-size="${proto.topology === "4node" ? 10.5 : 9.6}" font-family="monospace">${c.label}</text>
            <line x1="${c.x}" y1="28" x2="${c.x}" y2="${svgH - 8}" stroke="#2a3750" stroke-width="2" stroke-dasharray="4 4" />
          </g>
        `;
      }).join("");

      let arrowsHtml = "";
      hops.forEach((hop, idx) => {
        if (idx > state.hopIndex) return;
        const p = idx < state.hopIndex ? 1 : Math.max(0.08, state.progress);
        const y = 48 + idx * rowH;
        const x1 = cols[hop.fromCol].x + (hop.toCol > hop.fromCol ? 4 : -4);
        const x2Full = cols[hop.toCol].x + (hop.toCol > hop.fromCol ? -6 : 6);
        const targetRatio = hop.dropped ? 0.55 : 1;
        const x2 = x1 + (x2Full - x1) * Math.min(p, targetRatio);
        const midX = hop.dropped ? (x1 + (x1 + (x2Full - x1) * 0.55)) / 2 : (cols[hop.fromCol].x + cols[hop.toCol].x) / 2;

        const isSel = idx === state.selectedHopIndex;
        const showCross = (hop.dropped && p >= 0.52) || (hop.corrupted && p >= 0.85);
        const dropCross = showCross
          ? `<line x1="${(x2 - 4.5).toFixed(1)}" y1="${y - 4.5}" x2="${(x2 + 4.5).toFixed(1)}" y2="${y + 4.5}" stroke="#f43f5e" stroke-width="2.4" stroke-linecap="round" />
             <line x1="${(x2 + 4.5).toFixed(1)}" y1="${y - 4.5}" x2="${(x2 - 4.5).toFixed(1)}" y2="${y + 4.5}" stroke="#f43f5e" stroke-width="2.4" stroke-linecap="round" />`
          : "";

        arrowsHtml += `
          <g class="seq-arrow-group" data-hop="${idx}" opacity="${isSel ? 1 : 0.68}">
            <line x1="${x1}" y1="${y}" x2="${x2.toFixed(1)}" y2="${y}"
                  stroke="${hop.phaseColor}" stroke-width="${isSel ? 2.6 : 1.7}"
                  ${hop.dropped ? `stroke-dasharray="4 3"` : `marker-end="url(#${hop.markerId})"`} />
            ${dropCross}
            <text x="${midX.toFixed(1)}" y="${showCross ? y - 7 : y - 5}" text-anchor="middle" fill="${hop.phaseColor}"
                  font-size="9.2" font-family="monospace" font-weight="${isSel ? 700 : 600}">
              ${hop.id}. ${hop.badgeText}${(hop.dropped || hop.corrupted) ? " ✕" : ` (TTL ${hop.ttl})`}
            </text>
          </g>
        `;
      });
      el.seqArrows.innerHTML = arrowsHtml;
    }

    let lastCaptureKey = null;
    function renderCaptureTable() {
      const hops = getHops();
      const key = `${state.protocolId}|${state.hopIndex}|${state.selectedHopIndex}`;
      if (key === lastCaptureKey) return;
      lastCaptureKey = key;
      el.captureTbody.innerHTML = hops.map((hop, idx) => `
        <tr class="capture-row ${idx === state.selectedHopIndex ? "selected" : ""} ${idx > state.hopIndex ? "future" : ""}" data-hop="${idx}">
          <td>${hop.id}</td>
          <td>${hop.hopLabel}</td>
          <td>${hop.protoLabel}</td>
          <td>${hop.srcIpStr}</td>
          <td>${hop.dstIpStr}</td>
          <td>${hop.ttl}</td>
          <td><span class="flag-pill ${hop.flagClass}">${hop.badgeText}</span></td>
          <td>${hop.info}</td>
        </tr>
      `).join("");
    }

    function scrollChildIntoContainer(container, child, topPad = 0) {
      if (!container || !child || container.offsetParent === null) return;
      const c = container.getBoundingClientRect();
      const r = child.getBoundingClientRect();
      if (r.top < c.top + topPad) container.scrollBy({ top: r.top - c.top - topPad - 4, behavior: "smooth" });
      else if (r.bottom > c.bottom) container.scrollBy({ top: r.bottom - c.bottom + 4, behavior: "smooth" });
    }

    function autoScrollActiveItems() {
      // Scroll only inside the panels — never the page itself.
      const row = el.captureTbody.querySelector(`.capture-row[data-hop="${state.selectedHopIndex}"]`);
      const head = el.captureWrap.querySelector("thead");
      scrollChildIntoContainer(el.captureWrap, row, head ? head.offsetHeight : 0);

      const wrap = el.seqWrap;
      if (wrap.offsetParent === null) return;
      const scale = wrap.querySelector("svg").getBoundingClientRect().width / 584 || 1;
      const activeY = (48 + state.selectedHopIndex * 26) * scale;
      if (activeY < wrap.scrollTop + 40 || activeY > wrap.scrollTop + wrap.clientHeight - 40) {
        wrap.scrollTo({ top: Math.max(0, activeY - wrap.clientHeight / 2), behavior: "smooth" });
      }
    }

    /* =========================================================================
       7. BIDIRECTIONAL BYTE-LEVEL PACKET INSPECTOR
       ========================================================================= */
    function getLayerForByte(hop, byteIndex) {
      for (const layer of hop.layers) {
        if (byteIndex >= layer.range[0] && byteIndex <= layer.range[1]) return layer.id;
      }
      return "eth";
    }

    function findFieldByByte(hop, byteIndex) {
      for (const layer of hop.layers) {
        for (const field of layer.fields) {
          if (byteIndex >= field.range[0] && byteIndex <= field.range[1]) {
            return { layer, field };
          }
        }
      }
      return null;
    }

    function renderInspector() {
      const hop = getHops()[state.selectedHopIndex];
      el.inspectorFrameBadge.textContent = `Frame #${hop.id} · ${hop.hopLabel} · ${hop.badgeText} · ${hop.bytes.length} bytes`;

      // Dynamic Layer Legend
      const layerColors = {
        eth: "var(--layer-eth)", ip: "var(--layer-ip)", tcp: "var(--layer-tcp)",
        udp: "var(--layer-udp)", dns: "var(--layer-dns)", http: "var(--layer-http)",
        data: "var(--layer-data)"
      };
      el.hexLegend.innerHTML = hop.layers.map(l => `
        <span><i class="legend-dot" style="background:${layerColors[l.id]};"></i>${l.id.toUpperCase()} (${l.range[0]}–${l.range[1]})</span>
      `).join("");

      // 1. Decode Tree
      el.decodePane.innerHTML = hop.layers.map(layer => {
        const isCollapsed = !!state.collapsedLayers[layer.id];
        return `
          <div class="layer-card ${layer.cssClass} ${isCollapsed ? "collapsed" : ""}" data-layer="${layer.id}">
            <div class="layer-header" data-toggle-layer="${layer.id}">
              <div><span class="layer-chevron">▼</span>${layer.name}</div>
              <span class="layer-meta">bytes ${layer.range[0]}–${layer.range[1]}</span>
            </div>
            <div class="layer-fields">
              ${layer.fields.map(f => `
                <div class="field-row" data-layer="${layer.id}" data-start="${f.range[0]}" data-end="${f.range[1]}">
                  <div class="field-left">
                    <span class="field-name">${f.name}:</span>
                    <span class="field-val">${f.value}</span>
                    ${f.changed ? `<span class="changed-pill">Changed</span>` : ""}
                    ${f.corrupted ? `<span class="corrupt-pill">Corrupted</span>` : ""}
                  </div>
                  <span class="field-offset">${f.range[0] === f.range[1] ? `byte ${f.range[0]}` : `bytes ${f.range[0]}–${f.range[1]}`}</span>
                </div>
              `).join("")}
            </div>
          </div>
        `;
      }).join("");

      // 2. 16-Byte Hex + ASCII Dump
      let hexHtml = "";
      for (let rowStart = 0; rowStart < hop.bytes.length; rowStart += 16) {
        const addr = toHex(rowStart, 4);
        let bytesCells = "";
        let asciiCells = "";
        for (let col = 0; col < 16; col++) {
          const idx = rowStart + col;
          if (idx < hop.bytes.length) {
            const b = hop.bytes[idx];
            const layerId = getLayerForByte(hop, idx);
            const ch = (b >= 32 && b <= 126) ? String.fromCharCode(b) : ".";
            const safeCh = ch === "<" ? "&lt;" : ch === ">" ? "&gt;" : ch === "&" ? "&amp;" : ch;
            bytesCells += `<span class="hex-byte layer-${layerId}" data-byte="${idx}">${toHex(b, 2)}</span>`;
            asciiCells += `<span class="ascii-char" data-byte="${idx}">${safeCh}</span>`;
          } else {
            bytesCells += `<span></span>`;
            asciiCells += `<span></span>`;
          }
        }
        hexHtml += `
          <div class="hex-row">
            <span class="hex-addr">${addr}</span>
            <div class="hex-bytes">${bytesCells}</div>
            <div class="hex-ascii">${asciiCells}</div>
          </div>
        `;
      }
      el.hexGrid.innerHTML = hexHtml;
      applyByteHighlight(false);
    }

    function applyByteHighlight(shouldScrollTree = false) {
      const activeRange = state.hoveredRange || state.lockedRange;
      const hop = getHops()[state.selectedHopIndex];

      el.decodePane.querySelectorAll(".field-row.highlighted").forEach(n => n.classList.remove("highlighted"));
      el.hexGrid.querySelectorAll(".hex-byte, .ascii-char").forEach(n => {
        n.classList.remove("active-eth", "active-ip", "active-tcp", "active-udp", "active-dns", "active-http", "active-data");
      });

      if (!activeRange) {
        el.explainerTag.textContent = "INSPECTOR";
        el.explainerText.innerHTML = "Hover or click any field in the decode tree or any byte in the hex dump to see its exact wire mapping and hop-by-hop changes.";
        return;
      }

      const match = findFieldByByte(hop, activeRange[0]);
      if (!match) return;
      const { layer, field } = match;
      const activeClass = `active-${layer.id}`;

      const layerCard = el.decodePane.querySelector(`.layer-card[data-layer="${layer.id}"]`);
      if (layerCard && layerCard.classList.contains("collapsed")) {
        layerCard.classList.remove("collapsed");
        state.collapsedLayers[layer.id] = false;
      }

      const fieldRow = el.decodePane.querySelector(`.field-row[data-start="${field.range[0]}"][data-end="${field.range[1]}"]`);
      if (fieldRow) {
        fieldRow.classList.add("highlighted");
        if (shouldScrollTree) fieldRow.scrollIntoView({ block: "nearest", behavior: "smooth" });
      }

      for (let i = field.range[0]; i <= field.range[1]; i++) {
        const bEl = el.hexGrid.querySelector(`.hex-byte[data-byte="${i}"]`);
        const aEl = el.hexGrid.querySelector(`.ascii-char[data-byte="${i}"]`);
        if (bEl) bEl.classList.add(activeClass);
        if (aEl) aEl.classList.add(activeClass);
      }

      const changedNote = field.changed ? " [MODIFIED AT THIS HOP]" : "";
      const corruptNote = field.corrupted ? " [BIT-FLIP / CHECKSUM MISMATCH]" : "";
      el.explainerTag.textContent = `${layer.id.toUpperCase()} · bytes ${field.range[0]}–${field.range[1]}`;
      el.explainerText.innerHTML = `<strong>${field.name} (${field.value})${changedNote}${corruptNote}:</strong> ${field.desc}`;
    }

    /* =========================================================================
       8. INTERACTIONS & EVENT LISTENERS
       ========================================================================= */
    function switchProtocol(protocolId) {
      state.protocolId = protocolId;
      state.isPlaying = false;
      state.hopIndex = 0;
      state.progress = 0;
      state.selectedHopIndex = 0;
      state.lockedRange = null;
      state.hoveredRange = null;
      state.collapsedLayers = {};
      el.protocolSelect.blur();
      renderProtocolChrome();
      renderSimulationViews();
      renderInspector();
      el.seqWrap.scrollTop = 0;
      el.captureWrap.scrollTop = 0;
      onProtocolSwitched();
    }

    el.protocolSelect.addEventListener("change", e => switchProtocol(e.target.value));

    function selectHopAndPause(hopIdx, progressVal = 1) {
      state.isPlaying = false;
      state.hopIndex = hopIdx;
      state.progress = progressVal;
      state.selectedHopIndex = hopIdx;
      state.lockedRange = null;
      renderSimulationViews();
      renderInspector();
      autoScrollActiveItems();
    }

    el.btnPlay.addEventListener("click", () => {
      const hops = getHops();
      if (state.hopIndex === hops.length - 1 && state.progress >= 1) {
        state.hopIndex = 0;
        state.progress = 0;
        state.selectedHopIndex = 0;
        renderInspector();
      }
      state.isPlaying = !state.isPlaying;
      renderSimulationViews();
    });

    el.btnPrev.addEventListener("click", () => {
      state.isPlaying = false;
      if (state.progress > 0.15) state.progress = 0;
      else if (state.hopIndex > 0) { state.hopIndex--; state.progress = 0; }
      state.selectedHopIndex = state.hopIndex;
      state.lockedRange = null;
      renderSimulationViews();
      renderInspector();
      autoScrollActiveItems();
    });

    el.btnNext.addEventListener("click", () => {
      const hops = getHops();
      state.isPlaying = false;
      if (state.hopIndex < hops.length - 1) { state.hopIndex++; state.progress = 0; }
      else state.progress = 1;
      state.selectedHopIndex = state.hopIndex;
      state.lockedRange = null;
      renderSimulationViews();
      renderInspector();
      autoScrollActiveItems();
    });

    el.btnReset.addEventListener("click", () => {
      state.isPlaying = false;
      state.hopIndex = 0;
      state.progress = 0;
      state.selectedHopIndex = 0;
      state.lockedRange = null;
      state.hoveredRange = null;
      renderSimulationViews();
      renderInspector();
      el.seqWrap.scrollTop = 0;
      el.captureWrap.scrollTop = 0;
    });

    el.phasePills.addEventListener("click", e => {
      const btn = e.target.closest(".phase-btn");
      if (!btn) return;
      selectHopAndPause(parseInt(btn.dataset.start, 10), 0);
    });

    el.speedBtns.forEach(btn => {
      btn.addEventListener("click", () => {
        state.speed = parseFloat(btn.dataset.speed);
        el.speedBtns.forEach(b => b.classList.toggle("active", b === btn));
      });
    });

    window.addEventListener("keydown", e => {
      if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA" || e.target.tagName === "SELECT") return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (ux.modal && !ux.modal.hidden) return;
      if (e.code === "Space") { e.preventDefault(); el.btnPlay.click(); }
      else if (e.code === "ArrowRight") { e.preventDefault(); el.btnNext.click(); }
      else if (e.code === "ArrowLeft") { e.preventDefault(); el.btnPrev.click(); }
      else if (e.key === "r" || e.key === "R") { e.preventDefault(); el.btnReset.click(); }
    });

    // Scrubbable Timeline
    let isScrubbing = false;
    function scrubToClientX(clientX) {
      const hops = getHops();
      const rect = el.timelineTrack.getBoundingClientRect();
      const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
      const total = ratio * hops.length;
      const newHop = Math.min(hops.length - 1, Math.floor(total));
      const newProg = newHop === hops.length - 1 && ratio >= 1 ? 1 : total - newHop;

      const hopChanged = newHop !== state.hopIndex;
      state.hopIndex = newHop;
      state.progress = newProg;
      if (hopChanged) {
        state.selectedHopIndex = newHop;
        state.lockedRange = null;
        renderInspector();
        autoScrollActiveItems();
      }
      renderSimulationViews();
    }

    el.timelineTrack.addEventListener("pointerdown", e => {
      isScrubbing = true;
      state.isPlaying = false;
      el.timelineTrack.setPointerCapture(e.pointerId);
      scrubToClientX(e.clientX);
    });
    el.timelineTrack.addEventListener("pointermove", e => { if (isScrubbing) scrubToClientX(e.clientX); });
    el.timelineTrack.addEventListener("pointerup", () => { isScrubbing = false; });

    el.seqArrows.addEventListener("click", e => {
      const g = e.target.closest(".seq-arrow-group");
      if (g) selectHopAndPause(parseInt(g.dataset.hop, 10), 1);
    });

    el.captureTbody.addEventListener("click", e => {
      const row = e.target.closest(".capture-row");
      if (row) selectHopAndPause(parseInt(row.dataset.hop, 10), 1);
    });

    el.decodePane.addEventListener("click", e => {
      const header = e.target.closest("[data-toggle-layer]");
      if (header) {
        const layerId = header.dataset.toggleLayer;
        state.collapsedLayers[layerId] = !state.collapsedLayers[layerId];
        header.parentElement.classList.toggle("collapsed");
        return;
      }
      const row = e.target.closest(".field-row");
      if (row) {
        state.lockedRange = [parseInt(row.dataset.start, 10), parseInt(row.dataset.end, 10)];
        applyByteHighlight(false);
      }
    });

    el.decodePane.addEventListener("mouseover", e => {
      const row = e.target.closest(".field-row");
      if (!row) return;
      state.hoveredRange = [parseInt(row.dataset.start, 10), parseInt(row.dataset.end, 10)];
      applyByteHighlight(false);
    });

    el.decodePane.addEventListener("mouseleave", () => {
      state.hoveredRange = null;
      applyByteHighlight(false);
    });

    el.hexGrid.addEventListener("mouseover", e => {
      const cell = e.target.closest("[data-byte]");
      if (!cell) return;
      const match = findFieldByByte(getHops()[state.selectedHopIndex], parseInt(cell.dataset.byte, 10));
      if (match) {
        state.hoveredRange = match.field.range;
        applyByteHighlight(false);
      }
    });

    el.hexGrid.addEventListener("mouseleave", () => {
      state.hoveredRange = null;
      applyByteHighlight(false);
    });

    el.hexGrid.addEventListener("click", e => {
      const cell = e.target.closest("[data-byte]");
      if (!cell) return;
      const match = findFieldByByte(getHops()[state.selectedHopIndex], parseInt(cell.dataset.byte, 10));
      if (match) {
        state.lockedRange = match.field.range;
        applyByteHighlight(true);
      }
    });

    /* =========================================================================
       9. DETERMINISTIC ANIMATION LOOP (requestAnimationFrame)
       ========================================================================= */
    let lastTimestamp = null;
    function tick(timestamp) {
      if (lastTimestamp !== null && state.isPlaying) {
        const hops = getHops();
        const deltaMs = timestamp - lastTimestamp;
        state.progress += (deltaMs / HOP_DURATION_MS) * state.speed;

        if (state.progress >= 1) {
          if (state.hopIndex < hops.length - 1) {
            state.hopIndex++;
            state.progress = 0;
            state.selectedHopIndex = state.hopIndex;
            state.lockedRange = null;
            renderInspector();
            autoScrollActiveItems();
          } else {
            state.progress = 1;
            state.isPlaying = false;
          }
        }
        renderSimulationViews();
      }
      lastTimestamp = timestamp;
      requestAnimationFrame(tick);
    }

    /* =========================================================================
       10. UX LAYER — sidebar navigator, deep links, tabs, guide, shortcuts
       ========================================================================= */
    const ICONS = {
      play: '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor"><path d="M7 4.5v15a1 1 0 0 0 1.5.86l12-7.5a1 1 0 0 0 0-1.72l-12-7.5A1 1 0 0 0 7 4.5Z"/></svg>',
      pause: '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor"><rect x="6" y="4.5" width="4" height="15" rx="1.2"/><rect x="14" y="4.5" width="4" height="15" rx="1.2"/></svg>',
      replay: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/></svg>'
    };

    function syncPlayButton() {
      const hops = getHops();
      const finished = state.hopIndex === hops.length - 1 && state.progress >= 1;
      const mode = state.isPlaying ? "pause" : finished ? "replay" : "play";
      if (el.btnPlay.dataset.mode === mode) return;
      el.btnPlay.dataset.mode = mode;
      el.btnPlay.dataset.state = mode === "pause" ? "pause" : "play";
      const label = mode === "pause" ? "Pause" : mode === "replay" ? "Replay" : "Play";
      el.btnPlay.innerHTML = `${ICONS[mode]}<span>${label}</span>`;
    }

    // Order matters: cache groups mention "DNS" too, so match them first.
    const GROUP_META = [
      { match: /Data Plane/i,    short: "Router Data Plane",       tag: "L3", tone: "amber" },
      { match: /Control Plane/i, short: "Routing (Control Plane)", tag: "L3", tone: "slate" },
      { match: /Transport/i,     short: "Transport · TCP & UDP",   tag: "L4", tone: "emerald" },
      { match: /Transparent/i,   short: "Web Cache · Transparent", tag: "L7", tone: "teal" },
      { match: /Explicit/i,      short: "Web Cache · Explicit",    tag: "L7", tone: "teal" },
      { match: /DNS/i,           short: "DNS Resolution",          tag: "L7", tone: "rose" }
    ];

    const SCENARIOS = [];      // flat list: { id, title, meta, disabled, group }
    const ux = { groups: [] };

    function parseOptionText(text) {
      let title = text.replace(/^\s*\d+\.\s*/, "").trim();
      let meta = "";
      const m = title.match(/\s*\(([^()]*)\)\s*$/);
      if (m) { meta = m[1]; title = title.slice(0, m.index).trim(); }
      return { title, meta };
    }

    function buildScenarioIndex() {
      el.protocolSelect.querySelectorAll("optgroup").forEach(og => {
        const g = GROUP_META.find(x => x.match.test(og.label)) || { short: og.label, tag: "L?", tone: "slate" };
        const group = { ...g, items: [] };
        og.querySelectorAll("option").forEach(opt => {
          const { title, meta } = parseOptionText(opt.textContent);
          const item = { id: opt.value, title, meta, disabled: opt.disabled, group };
          group.items.push(item);
          SCENARIOS.push(item);
        });
        ux.groups.push(group);
      });
    }

    function buildSidebar() {
      ux.nav = document.getElementById("scenario-nav");
      ux.nav.replaceChildren();
      ux.groups.forEach(group => {
        const section = document.createElement("section");
        section.className = "nav-group";

        const head = document.createElement("div");
        head.className = "nav-group-head";
        const chip = document.createElement("span");
        chip.className = `layer-chip tone-${group.tone}`;
        chip.textContent = group.tag;
        const label = document.createElement("span");
        label.textContent = group.short;
        head.append(chip, label);
        section.appendChild(head);

        group.items.forEach(item => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "nav-item";
          btn.dataset.id = item.id;
          btn.disabled = item.disabled;
          btn.dataset.search = `${item.title} ${item.meta} ${group.short} ${group.tag}`.toLowerCase();

          const t = document.createElement("span");
          t.className = "nav-item-title";
          t.textContent = item.title;
          const meta = document.createElement("span");
          meta.className = "nav-item-meta";
          if (item.disabled) {
            const soon = document.createElement("span");
            soon.className = "soon-badge";
            soon.textContent = "Soon";
            meta.append(soon, document.createTextNode(item.meta.replace(/\s*—\s*Coming Next/i, "")));
          } else {
            meta.textContent = item.meta;
          }
          btn.append(t, meta);
          btn.addEventListener("click", () => {
            btn.blur();               // keep Space for play/pause
            if (item.id !== state.protocolId) switchProtocol(item.id);
          });
          section.appendChild(btn);
        });
        ux.nav.appendChild(section);
      });

      ux.empty = document.createElement("div");
      ux.empty.className = "nav-empty";
      ux.empty.textContent = "No scenarios match your search.";
      ux.empty.hidden = true;
      ux.nav.appendChild(ux.empty);
    }

    function filterSidebar(query) {
      const q = query.trim().toLowerCase();
      let visibleTotal = 0;
      ux.nav.querySelectorAll(".nav-group").forEach(section => {
        let visible = 0;
        section.querySelectorAll(".nav-item").forEach(btn => {
          const show = !q || q.split(/\s+/).every(w => btn.dataset.search.includes(w));
          btn.hidden = !show;
          if (show) visible++;
        });
        section.hidden = visible === 0;
        visibleTotal += visible;
      });
      ux.empty.hidden = visibleTotal > 0;
    }

    function onProtocolSwitched() {
      const id = state.protocolId;
      const item = SCENARIOS.find(s => s.id === id);
      el.protocolSelect.value = id;

      ux.nav.querySelectorAll(".nav-item").forEach(btn => {
        const active = btn.dataset.id === id;
        btn.classList.toggle("active", active);
        if (active) btn.setAttribute("aria-current", "true"); else btn.removeAttribute("aria-current");
      });
      const activeBtn = ux.nav.querySelector(".nav-item.active");
      if (activeBtn && ux.nav.offsetParent !== null) activeBtn.scrollIntoView({ block: "nearest" });

      if (item) {
        const titleEl = document.getElementById("scenario-title");
        const chip = document.getElementById("scenario-layer");
        titleEl.textContent = item.title;
        titleEl.title = item.title;
        chip.textContent = item.group.tag;
        chip.className = `layer-chip tone-${item.group.tone}`;
        chip.title = item.group.short;
        document.title = `${item.title} · Protocol Explorer`;
      }
      if (location.hash.slice(1) !== id) history.replaceState(null, "", `#${id}`);
      syncPlayButton();
    }

    function cycleScenario(delta) {
      const enabled = SCENARIOS.filter(s => !s.disabled);
      if (!enabled.length) return;
      const idx = enabled.findIndex(s => s.id === state.protocolId);
      const next = enabled[(idx + delta + enabled.length) % enabled.length];
      switchProtocol(next.id);
    }

    function setTab(name) {
      document.querySelectorAll(".tab-btn").forEach(b => {
        const on = b.dataset.tab === name;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", String(on));
      });
      document.getElementById("tab-seq").hidden = name !== "seq";
      document.getElementById("tab-capture").hidden = name !== "capture";
      try { localStorage.setItem("pe-tab", name); } catch (_) {}
      requestAnimationFrame(autoScrollActiveItems);
    }

    function openHelp() { ux.modal.hidden = false; document.getElementById("help-start").focus(); }
    function closeHelp() {
      if (ux.modal.hidden) return;
      ux.modal.hidden = true;
      try { localStorage.setItem("pe-onboarded", "1"); } catch (_) {}
    }
    function toggleHelp() { ux.modal.hidden ? openHelp() : closeHelp(); }

    function toggleFullscreen() {
      const stage = document.getElementById("stage-card");
      const fsEl = document.fullscreenElement || document.webkitFullscreenElement;
      if (fsEl) (document.exitFullscreen || document.webkitExitFullscreen).call(document);
      else (stage.requestFullscreen || stage.webkitRequestFullscreen)?.call(stage);
    }

    function initUX() {
      buildScenarioIndex();
      buildSidebar();

      ux.search = document.getElementById("scenario-search");
      ux.search.addEventListener("input", e => filterSidebar(e.target.value));
      ux.search.addEventListener("keydown", e => {
        if (e.key === "Enter") {
          const first = ux.nav.querySelector(".nav-item:not([hidden]):not(:disabled)");
          if (first) { first.click(); ux.search.blur(); }
        }
      });

      document.querySelectorAll(".tab-btn").forEach(b => b.addEventListener("click", () => setTab(b.dataset.tab)));
      let savedTab = "seq";
      try { savedTab = localStorage.getItem("pe-tab") || "seq"; } catch (_) {}
      setTab(savedTab === "capture" ? "capture" : "seq");

      ux.modal = document.getElementById("help-modal");
      document.getElementById("btn-help").addEventListener("click", openHelp);
      document.getElementById("btn-help-top").addEventListener("click", openHelp);
      document.getElementById("help-close").addEventListener("click", closeHelp);
      document.getElementById("help-start").addEventListener("click", closeHelp);
      ux.modal.addEventListener("click", e => { if (e.target === ux.modal) closeHelp(); });

      document.getElementById("btn-fullscreen").addEventListener("click", toggleFullscreen);

      window.addEventListener("hashchange", () => {
        const id = decodeURIComponent(location.hash.slice(1));
        if (PROTOCOLS[id] && id !== state.protocolId) switchProtocol(id);
      });

      window.addEventListener("keydown", e => {
        const tag = e.target.tagName;
        if (e.key === "Escape") {
          closeHelp();
          if (tag === "INPUT") e.target.blur();
          return;
        }
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
        if (e.metaKey || e.ctrlKey || e.altKey) return;
        if (e.key === "?") { e.preventDefault(); toggleHelp(); }
        else if (!ux.modal.hidden) return;
        else if (e.key === "/") { e.preventDefault(); ux.search.focus(); ux.search.select(); }
        else if (e.key === "]") { e.preventDefault(); cycleScenario(1); }
        else if (e.key === "[") { e.preventDefault(); cycleScenario(-1); }
        else if (e.key === "f" || e.key === "F") { e.preventDefault(); toggleFullscreen(); }
      });

      let onboarded = false;
      try { onboarded = localStorage.getItem("pe-onboarded") === "1"; } catch (_) {}
      if (!onboarded) openHelp();
    }

    window.onload = () => {
      const fromHash = decodeURIComponent(location.hash.slice(1));
      if (PROTOCOLS[fromHash]) state.protocolId = fromHash;
      el.protocolSelect.value = state.protocolId;
      initUX();
      renderProtocolChrome();
      renderSimulationViews();
      renderInspector();
      onProtocolSwitched();
      requestAnimationFrame(tick);
    };
})();
