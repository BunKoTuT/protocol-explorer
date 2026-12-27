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
        ], `OSPF Link-State Control Message — Step ${i + 1}`);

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
        subtitle: `L3 Control Plane · OSPF Dijkstra SPF from Router ${sim.source} · ${sim.graph.label}`,
        topoTitle: `Link-State Routing (OSPF / Dijkstra) — Source Router ${sim.source} (${sim.graph.label})`,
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
        ], `RIP Distance-Vector (UDP/520) — Step ${i + 1}`);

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
        ], `BGP-4 UPDATE (TCP/179) — Step ${i + 1}`);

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
        ], `TCP Congestion Lab — RTT ${r} (cwnd=${cwnd} MSS)`);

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
      // Remap phase indices on hops so phase pill highlighting stays 1:1
      rounds.forEach(h => {
        const mapped = phases.findIndex(p => p.phaseId === h.phase);
        h.phase = mapped >= 0 ? mapped : 0;
      });

      return {
        id: "tcp-congestion",
        topology: "tcp-cc",
        subtitle: `Interactive Lab · ${cfg.algo === "reno" ? "TCP Reno" : "TCP Tahoe"} · Init ssthresh=${cfg.initSsthresh} · ${cfg.totalRounds} RTTs`,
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
      "l3-ospf-ls": buildOspfProtocol(ospfConfig),
      "l3-rip-dv": buildRipProtocol(ripConfig),
      "l3-bgp-path": buildBgpProtocol(bgpConfig),
      "tcp-congestion": buildTcpCongestionProtocol(ccConfig),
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
      protocolId: "l3-ospf-ls",
      hopIndex: 0,
      progress: 0,
      isPlaying: false,
      speed: 1,
      selectedHopIndex: 0,
      lockedRange: null,
      hoveredRange: null,
      collapsedLayers: {},
      bitFlipMode: false,
      flippedBytes: {}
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
      labControls: document.getElementById("lab-controls"),
      labCcBar: document.getElementById("lab-cc-bar"),
      labOspfBar: document.getElementById("lab-ospf-bar"),
      labRipBar: document.getElementById("lab-rip-bar"),
      labBgpBar: document.getElementById("lab-bgp-bar"),
      ospfSrcSelect: document.getElementById("ospf-src-select"),
      ospfPresetClassic: document.getElementById("ospf-preset-classic"),
      ospfPresetCongested: document.getElementById("ospf-preset-congested"),
      ospfPresetFail: document.getElementById("ospf-preset-fail"),
      ripModeStd: document.getElementById("rip-mode-std"),
      ripModePr: document.getElementById("rip-mode-pr"),
      bgpPolicyShortest: document.getElementById("bgp-policy-shortest"),
      bgpPolicyLp: document.getElementById("bgp-policy-lp"),
      topoL3Routing: document.getElementById("topo-l3-routing"),
      rtCanvasTitle: document.getElementById("rt-canvas-title"),
      rtCanvasSub: document.getElementById("rt-canvas-sub"),
      rtEdges: document.getElementById("rt-edges"),
      rtNodes: document.getElementById("rt-nodes"),
      rtExtra: document.getElementById("rt-extra"),
      rtTableTitle: document.getElementById("rt-table-title"),
      rtTableBadge: document.getElementById("rt-table-badge"),
      rtTableBody: document.getElementById("rt-table-body"),
      topoTcpCc: document.getElementById("topo-tcp-cc"),
      ccChartGrid: document.getElementById("cc-chart-grid"),
      ccSsthreshPath: document.getElementById("cc-ssthresh-path"),
      ccCwndSegments: document.getElementById("cc-cwnd-segments"),
      ccLossMarkers: document.getElementById("cc-loss-markers"),
      ccRoundDots: document.getElementById("cc-round-dots"),
      ccAlgoBadge: document.getElementById("cc-algo-badge"),
      ccStatCwnd: document.getElementById("cc-stat-cwnd"),
      ccStatBytes: document.getElementById("cc-stat-bytes"),
      ccStatSsthresh: document.getElementById("cc-stat-ssthresh"),
      ccStatState: document.getElementById("cc-stat-state"),
      ccStatRule: document.getElementById("cc-stat-rule"),
      ccAlgoReno: document.getElementById("cc-algo-reno"),
      ccAlgoTahoe: document.getElementById("cc-algo-tahoe"),
      ccSsthreshSlider: document.getElementById("cc-ssthresh-slider"),
      ccSsthreshVal: document.getElementById("cc-ssthresh-val"),
      ccDupSelect: document.getElementById("cc-dup-select"),
      ccRtoSelect: document.getElementById("cc-rto-select"),
      btnBitflip: document.getElementById("btn-bitflip"),
      btnBitflipReset: document.getElementById("btn-bitflip-reset"),
      checksumLiveBadge: document.getElementById("checksum-live-badge"),
      btnExportPcap: document.getElementById("btn-export-pcap"),
      btnCopyHex: document.getElementById("btn-copy-hex"),
      toast: document.getElementById("toast"),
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
      "tcp-cc": [
        { fwd: document.getElementById("cc-link-0-fwd"), rev: document.getElementById("cc-link-0-rev"), label: "TCP Sender ↔ Receiver", nodes: [0, 1] }
      ],
      "l3-routing": [
        { fwd: document.getElementById("rt-link-0-fwd"), rev: document.getElementById("rt-link-0-rev"), label: "L3 Control Plane", nodes: [] }
      ]
    };

    /* =========================================================================
       5. BADGE STYLING & LIVE DEVICE STATES
       ========================================================================= */
    function renderL3RoutingStage() {
      const proto = getProto();
      const hop = proto.hops[state.hopIndex];
      const st = hop.rtStep;
      const mode = proto.rtMode;
      const data = proto.rtData;

      // Update dynamic animated path between hop's source & target router coordinates
      const pA = hop.rtFromPt, pB = hop.rtToPt;
      const mx = (pA.x + pB.x) / 2, my = (pA.y + pB.y) / 2;
      const dx = pB.x - pA.x, dy = pB.y - pA.y;
      const dist = Math.hypot(dx, dy) || 1;
      const bend = mode === "rip" ? 26 : 16;
      const cx = mx - (dy / dist) * bend;
      const cy = my + (dx / dist) * bend;
      const pathD = `M ${pA.x} ${pA.y} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${pB.x} ${pB.y}`;
      TOPO_LINKS["l3-routing"][0].fwd.setAttribute("d", pathD);
      TOPO_LINKS["l3-routing"][0].rev.setAttribute("d", pathD);

      if (mode === "ospf") {
        const nodes = data.graph.nodes;
        const edges = data.graph.edges;
        const nodeById = Object.fromEntries(nodes.map(n => [n.id, n]));
        const sptSet = new Set(st.sptEdges);
        const visSet = new Set(st.visited);

        el.rtCanvasTitle.textContent = `OSPF LINK-STATE TOPOLOGY · SOURCE: ${data.source.toUpperCase()}`;
        el.rtCanvasSub.textContent = `N' = { ${st.visited.join(", ") || "∅"} }`;

        el.rtEdges.innerHTML = edges.map(e => {
          const a = nodeById[e.u], b = nodeById[e.v];
          const k = RoutingEngine.edgeKey(e.u, e.v);
          const isInspect = k === st.inspectEdge;
          const isSpt = sptSet.has(k);
          const col = isInspect ? "#fbbf24" : isSpt ? "#34d399" : "#334155";
          const sw = isInspect || isSpt ? 3.2 : 1.8;
          const emx = (a.x + b.x) / 2, emy = (a.y + b.y) / 2;
          return `
            <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${col}" stroke-width="${sw}" ${isInspect ? 'filter="url(#glow-active)"' : ""} />
            <rect x="${(emx - 13).toFixed(1)}" y="${(emy - 9).toFixed(1)}" width="26" height="18" rx="5" fill="${isSpt ? "#064e3b" : "#0f172a"}" stroke="${col}" stroke-width="1.2" />
            <text x="${emx.toFixed(1)}" y="${(emy + 3.5).toFixed(1)}" text-anchor="middle" fill="${isSpt ? "#a7f3d0" : "#cbd5e1"}" font-size="10" font-weight="700" font-family="monospace">${e.w}</text>
          `;
        }).join("");

        el.rtNodes.innerHTML = nodes.map(n => {
          const isCur = n.id === st.current;
          const isVis = visSet.has(n.id);
          const isSrc = n.id === data.source;
          const dVal = st.dist[n.id] === Infinity ? "∞" : String(st.dist[n.id]);
          const fill = isCur ? "#f59e0b" : isVis ? "#0ea5e9" : "#0f172a";
          const stroke = isCur ? "#fef3c7" : isSrc ? "#34d399" : isVis ? "#7dd3fc" : "#475569";
          const txtCol = isCur || isVis ? "#020617" : "#f1f5f9";
          return `
            <g transform="translate(${n.x}, ${n.y})">
              <circle r="21" fill="${fill}" stroke="${stroke}" stroke-width="${isCur || isSrc ? 2.8 : 1.8}" ${isCur ? 'filter="url(#glow-active)"' : ""} />
              <text y="5" text-anchor="middle" fill="${txtCol}" font-size="13.5" font-weight="800" font-family="monospace">${n.id}</text>
              <rect x="-22" y="-39" width="44" height="15" rx="4" fill="#0d1526" stroke="${isCur ? "#fbbf24" : "#24314a"}" stroke-width="1" />
              <text y="-28.5" text-anchor="middle" fill="${isCur ? "#fbbf24" : "#38bdf8"}" font-size="9.5" font-weight="700" font-family="monospace">d=${dVal}</text>
            </g>
          `;
        }).join("");
        el.rtExtra.innerHTML = "";

        // Right Panel: Forwarding Table for Source Router
        el.rtTableTitle.textContent = `FORWARDING TABLE (ROUTER ${data.source.toUpperCase()})`;
        el.rtTableBadge.textContent = `N': ${st.visited.length}/${nodes.length}`;
        let tbl = `
          <rect x="758" y="42" width="334" height="22" rx="5" fill="#151e31" />
          <text x="774" y="57" fill="#64748b" font-size="9.5" font-weight="700" font-family="monospace">DEST</text>
          <text x="868" y="57" fill="#64748b" font-size="9.5" font-weight="700" font-family="monospace">NEXT HOP</text>
          <text x="1076" y="57" text-anchor="end" fill="#64748b" font-size="9.5" font-weight="700" font-family="monospace">MIN COST</text>
        `;
        st.tableRows.forEach((row, idx) => {
          const y = 72 + idx * 30;
          const isCur = row.dest === st.current;
          const isLocked = visSet.has(row.dest);
          const costStr = row.cost === Infinity ? "∞" : String(row.cost);
          tbl += `
            <rect x="758" y="${y}" width="334" height="25" rx="6" fill="${isCur ? "rgba(251,191,36,0.16)" : isLocked ? "rgba(52,211,153,0.08)" : "rgba(15,23,42,0.55)"}" stroke="${isCur ? "#fbbf24" : isLocked ? "rgba(52,211,153,0.3)" : "#1e293b"}" stroke-width="1" />
            <text x="774" y="${y + 16}" fill="#f1f5f9" font-size="11" font-weight="700" font-family="monospace">Router ${row.dest}</text>
            <text x="868" y="${y + 16}" fill="${row.nextHop === "Local" ? "#34d399" : row.nextHop === "—" ? "#64748b" : "#38bdf8"}" font-size="11" font-weight="700" font-family="monospace">${row.nextHop === "Local" ? "Local" : row.nextHop === "—" ? "—" : `→ ${row.nextHop}`}</text>
            <text x="1076" y="${y + 16}" text-anchor="end" fill="${isCur ? "#fbbf24" : isLocked ? "#34d399" : "#94a3b8"}" font-size="11" font-weight="800" font-family="monospace">${costStr}</text>
          `;
        });
        el.rtTableBody.innerHTML = tbl;
      } else if (mode === "rip") {
        const nodes = data.nodes;
        const nodeById = Object.fromEntries(nodes.map(n => [n.id, n]));
        el.rtCanvasTitle.textContent = data.poisoned ? "RIP DISTANCE-VECTOR · POISONED REVERSE" : "RIP DISTANCE-VECTOR · STANDARD (NO POISONING)";
        el.rtCanvasSub.textContent = st.loopWarn ? "⚠ COUNT-TO-INFINITY LOOP!" : "Target Destination: Router x";

        el.rtEdges.innerHTML = st.edges.map(e => {
          const a = nodeById[e.u], b = nodeById[e.v];
          const isBad = e.highlight;
          const col = isBad ? "#f43f5e" : "#475569";
          const emx = (a.x + b.x) / 2, emy = (a.y + b.y) / 2;
          return `
            <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${col}" stroke-width="${isBad ? 3.2 : 2.2}" ${isBad ? 'stroke-dasharray="6 4"' : ""} />
            <rect x="${(emx - 22).toFixed(1)}" y="${(emy - 11).toFixed(1)}" width="44" height="22" rx="6" fill="${isBad ? "#4c0519" : "#0f172a"}" stroke="${col}" stroke-width="1.3" />
            <text x="${emx.toFixed(1)}" y="${(emy + 4).toFixed(1)}" text-anchor="middle" fill="${isBad ? "#fda4af" : "#e2e8f0"}" font-size="11" font-weight="800" font-family="monospace">${isBad ? "60!" : e.w}</text>
          `;
        }).join("");

        el.rtNodes.innerHTML = nodes.map(n => {
          const dv = st.dv[n.id];
          const isSender = n.id === st.from;
          const stroke = n.id === "x" ? "#34d399" : isSender ? hop.phaseColor : "#38bdf8";
          return `
            <g transform="translate(${n.x}, ${n.y})">
              <circle r="24" fill="#0f172a" stroke="${stroke}" stroke-width="${isSender ? 3 : 2}" ${isSender ? 'filter="url(#glow-active)"' : ""} />
              <text y="5" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="800" font-family="monospace">${n.id}</text>
              <rect x="-46" y="30" width="92" height="19" rx="5" fill="#0d1526" stroke="${stroke}" stroke-width="1" />
              <text y="43" text-anchor="middle" fill="#e2e8f0" font-size="9.5" font-weight="700" font-family="monospace">D(x)=${dv.cost} (${dv.nh})</text>
            </g>
          `;
        }).join("");

        el.rtExtra.innerHTML = st.loopWarn
          ? `<rect x="28" y="232" width="380" height="24" rx="6" fill="rgba(244,63,94,0.18)" stroke="#f43f5e" stroke-width="1.2" />
             <text x="218" y="248" text-anchor="middle" fill="#fda4af" font-size="10" font-weight="800" font-family="monospace">⚠ ROUTING LOOP: y → z → y (COUNTING TO INFINITY!)</text>`
          : data.poisoned
          ? `<rect x="28" y="232" width="360" height="24" rx="6" fill="rgba(192,132,252,0.16)" stroke="#c084fc" stroke-width="1.2" />
             <text x="208" y="248" text-anchor="middle" fill="#e9d5ff" font-size="10" font-weight="800" font-family="monospace">✓ POISONED REVERSE: ADVERTISE ∞ BACK TO NEXT HOP</text>`
          : "";

        // Right Panel: Distance Vector Table for all 3 routers
        el.rtTableTitle.textContent = "DISTANCE VECTOR TABLES (TO x)";
        el.rtTableBadge.textContent = data.poisoned ? "POISONED REV" : "STANDARD RIP";
        const rows = [
          { r: "x", cost: st.dv.x.cost, nh: st.dv.x.nh, note: "Destination (Local)" },
          { r: "y", cost: st.dv.y.cost, nh: st.dv.y.nh, note: st.dv.y.poisonedToZ ? "Tells z: D_y(x) = ∞" : `Via ${st.dv.y.nh}` },
          { r: "z", cost: st.dv.z.cost, nh: st.dv.z.nh, note: st.dv.z.poisonedToY ? "Tells y: D_z(x) = ∞" : `Via ${st.dv.z.nh}` }
        ];
        let tbl = `
          <rect x="758" y="42" width="334" height="22" rx="5" fill="#151e31" />
          <text x="772" y="57" fill="#64748b" font-size="9.5" font-weight="700" font-family="monospace">ROUTER</text>
          <text x="844" y="57" fill="#64748b" font-size="9.5" font-weight="700" font-family="monospace">D(x)</text>
          <text x="904" y="57" fill="#64748b" font-size="9.5" font-weight="700" font-family="monospace">NEXT HOP</text>
          <text x="1080" y="57" text-anchor="end" fill="#64748b" font-size="9.5" font-weight="700" font-family="monospace">STATUS</text>
        `;
        rows.forEach((row, idx) => {
          const y = 74 + idx * 42;
          const isHot = row.r === st.from;
          const col = st.loopWarn && row.r !== "x" ? "#f43f5e" : isHot ? hop.phaseColor : "#334155";
          tbl += `
            <rect x="758" y="${y}" width="334" height="34" rx="7" fill="${isHot ? "rgba(56,189,248,0.12)" : "rgba(15,23,42,0.55)"}" stroke="${col}" stroke-width="1.2" />
            <text x="772" y="${y + 21}" fill="#f8fafc" font-size="11.5" font-weight="800" font-family="monospace">Rtr ${row.r}</text>
            <text x="844" y="${y + 21}" fill="${st.loopWarn && row.r !== "x" ? "#fda4af" : "#34d399"}" font-size="12" font-weight="800" font-family="monospace">${row.cost}</text>
            <text x="904" y="${y + 21}" fill="#38bdf8" font-size="11" font-weight="700" font-family="monospace">${row.nh}</text>
            <text x="1080" y="${y + 21}" text-anchor="end" fill="#94a3b8" font-size="9.5" font-family="monospace">${row.note}</text>
          `;
        });
        tbl += `
          <rect x="758" y="208" width="334" height="46" rx="7" fill="#0d1526" stroke="#24314a" stroke-width="1" />
          <text x="772" y="226" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">ACTIVE RIPv2 MESSAGE (UDP PORT 520)</text>
          <text x="772" y="244" fill="${hop.phaseColor}" font-size="11" font-weight="800" font-family="monospace">${st.advText}</text>
        `;
        el.rtTableBody.innerHTML = tbl;
      } else {
        // BGP Path-Vector across 5 Autonomous Systems
        const nodes = data.nodes;
        const nodeById = Object.fromEntries(nodes.map(n => [n.id, n]));
        const isFinal = state.hopIndex === proto.hops.length - 1;
        const winEdges = new Set(
          data.winner === "AS2"
            ? ["AS1-AS2", "AS2-AS5", "AS4-AS5"]
            : ["AS1-AS3", "AS3-AS4"]
        );

        el.rtCanvasTitle.textContent = `BGP-4 INTER-AS ROUTING · PREFIX ${data.prefix}`;
        el.rtCanvasSub.textContent = `Policy: ${data.policy === "localpref" ? "High LocalPref (AS2=200)" : "Shortest AS-Path"}`;

        el.rtEdges.innerHTML = data.edges.map(e => {
          const a = nodeById[e.u], b = nodeById[e.v];
          const k = RoutingEngine.edgeKey(e.u, e.v);
          const isWin = isFinal && winEdges.has(k);
          const col = isWin ? "#34d399" : "#334155";
          return `
            <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${col}" stroke-width="${isWin ? 3.5 : 2}" stroke-dasharray="${isWin ? "" : "5 4"}" ${isWin ? 'filter="url(#glow-active)"' : ""} />
          `;
        }).join("");

        el.rtNodes.innerHTML = nodes.map(n => {
          const isHot = n.id === st.from || n.id === st.to;
          const isOrig = n.id === "AS4";
          const isWinner = isFinal && n.id === data.winner;
          const stroke = isWinner ? "#34d399" : isOrig ? "#34d399" : n.id === "AS1" ? "#38bdf8" : n.id === "AS2" ? "#c084fc" : n.id === "AS3" ? "#fbbf24" : "#2dd4bf";
          return `
            <g transform="translate(${n.x}, ${n.y})">
              <rect x="-34" y="-22" width="68" height="44" rx="14" fill="#0f172a" stroke="${stroke}" stroke-width="${isHot || isWinner ? 3 : 1.8}" ${isHot || isWinner ? 'filter="url(#glow-active)"' : ""} />
              <text y="3" text-anchor="middle" fill="#f8fafc" font-size="12.5" font-weight="800" font-family="monospace">${n.id}</text>
              <text y="16" text-anchor="middle" fill="#94a3b8" font-size="8.2" font-family="monospace">${isOrig ? "Origin" : n.id === "AS1" ? "Chooser" : "Transit"}</text>
            </g>
          `;
        }).join("");

        el.rtExtra.innerHTML = `
          <rect x="524" y="230" width="192" height="22" rx="6" fill="rgba(52,211,153,0.12)" stroke="#34d399" stroke-width="1" />
          <text x="620" y="245" text-anchor="middle" fill="#a7f3d0" font-size="9.5" font-weight="700" font-family="monospace">NLRI: ${data.prefix}</text>
        `;

        // Right Panel: AS1 BGP RIB Table
        el.rtTableTitle.textContent = `AS1 BGP RIB (${data.prefix})`;
        el.rtTableBadge.textContent = isFinal ? `★ BEST: ${data.winner}` : "RECEIVING";
        let tbl = `
          <rect x="758" y="42" width="334" height="22" rx="5" fill="#151e31" />
          <text x="770" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">VIA</text>
          <text x="814" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">AS-PATH</text>
          <text x="974" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">LP</text>
          <text x="1082" y="57" text-anchor="end" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">STATUS</text>
        `;
        st.rib.forEach((row, idx) => {
          const y = 74 + idx * 46;
          const col = row.selected ? "#34d399" : "#334155";
          tbl += `
            <rect x="758" y="${y}" width="334" height="38" rx="7" fill="${row.selected ? "rgba(52,211,153,0.12)" : "rgba(15,23,42,0.55)"}" stroke="${col}" stroke-width="1.2" />
            <text x="770" y="${y + 23}" fill="#f8fafc" font-size="11" font-weight="800" font-family="monospace">${row.via}</text>
            <text x="814" y="${y + 23}" fill="#e2e8f0" font-size="10.2" font-weight="600" font-family="monospace">${row.path}</text>
            <text x="974" y="${y + 23}" fill="${row.lp > 100 ? "#fbbf24" : "#94a3b8"}" font-size="11" font-weight="800" font-family="monospace">${row.lp}</text>
            <text x="1082" y="${y + 23}" text-anchor="end" fill="${row.selected ? "#34d399" : "#64748b"}" font-size="10" font-weight="800" font-family="monospace">${row.status}</text>
          `;
        });
        tbl += `
          <rect x="758" y="182" width="334" height="72" rx="7" fill="#0d1526" stroke="#24314a" stroke-width="1" />
          <text x="772" y="200" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">BGP DECISION PRIORITY (RFC 4271)</text>
          <text x="772" y="218" fill="#fbbf24" font-size="10" font-weight="700" font-family="monospace">1. Highest LOCAL-PREF (Policy)</text>
          <text x="772" y="234" fill="#38bdf8" font-size="10" font-weight="700" font-family="monospace">2. Shortest AS-PATH Length</text>
          <text x="772" y="248" fill="#94a3b8" font-size="9.5" font-family="monospace">3. Closest NEXT-HOP (Hot-Potato)</text>
        `;
        el.rtTableBody.innerHTML = tbl;
      }
    }

    function renderTcpCcChart() {
      const proto = getProto();
      const hops = proto.hops;
      const curIdx = state.hopIndex;
      const curHop = hops[curIdx];
      const meta = curHop.ccMeta;

      const x0 = 58, x1 = 736, y0 = 46, y1 = 236;
      const maxVal = Math.max(16, ...hops.map(h => Math.max(h.ccMeta.cwnd, h.ccMeta.ssthresh)));
      const yMax = Math.ceil((maxVal + 2) / 4) * 4;
      const xOf = idx => x0 + (idx / Math.max(1, hops.length - 1)) * (x1 - x0);
      const yOf = val => y1 - (val / yMax) * (y1 - y0);

      // 1. Grid & axes
      let gridHtml = "";
      const step = yMax > 20 ? 8 : 4;
      for (let v = 0; v <= yMax; v += step) {
        const y = yOf(v).toFixed(1);
        gridHtml += `<line x1="${x0}" y1="${y}" x2="${x1}" y2="${y}" stroke="#1e293b" stroke-width="1" />`;
        gridHtml += `<text x="${x0 - 8}" y="${(Number(y) + 3.5).toFixed(1)}" text-anchor="end" fill="#64748b" font-size="9.5" font-family="monospace">${v}</text>`;
      }
      gridHtml += `<line x1="${x0}" y1="${y0}" x2="${x0}" y2="${y1}" stroke="#334155" stroke-width="1.3" />`;
      gridHtml += `<line x1="${x0}" y1="${y1}" x2="${x1}" y2="${y1}" stroke="#334155" stroke-width="1.3" />`;
      gridHtml += `<text x="20" y="${((y0 + y1) / 2).toFixed(1)}" text-anchor="middle" fill="#64748b" font-size="9.5" font-family="monospace" transform="rotate(-90 20 ${((y0 + y1) / 2).toFixed(1)})">cwnd (MSS)</text>`;

      hops.forEach((h, i) => {
        const x = xOf(i).toFixed(1);
        gridHtml += `<text x="${x}" y="${y1 + 16}" text-anchor="middle" fill="${i === curIdx ? "#f8fafc" : "#64748b"}" font-size="9.5" font-weight="${i === curIdx ? 700 : 500}" font-family="monospace">${h.ccMeta.round}</text>`;
      });
      el.ccChartGrid.innerHTML = gridHtml;

      // 2. ssthresh dashed step-line across all rounds
      let ssthD = "";
      hops.forEach((h, i) => {
        const x = xOf(i).toFixed(1);
        const y = yOf(h.ccMeta.ssthresh).toFixed(1);
        if (i === 0) ssthD = `M ${x} ${y}`;
        else {
          const prevY = yOf(hops[i - 1].ccMeta.ssthresh).toFixed(1);
          ssthD += ` L ${x} ${prevY} L ${x} ${y}`;
        }
      });
      el.ccSsthreshPath.setAttribute("d", ssthD);

      // 3. Faint preview path for future rounds + glowing solid segments up to current round
      let segHtml = "";
      if (hops.length > 1) {
        const fullD = hops.map((h, i) => `${i === 0 ? "M" : "L"} ${xOf(i).toFixed(1)} ${yOf(h.ccMeta.cwnd).toFixed(1)}`).join(" ");
        segHtml += `<path d="${fullD}" fill="none" stroke="#334155" stroke-width="2" stroke-dasharray="4 4" opacity="0.65" />`;
      }
      for (let i = 0; i < curIdx; i++) {
        const a = hops[i], b = hops[i + 1];
        const xA = xOf(i).toFixed(1), yA = yOf(a.ccMeta.cwnd).toFixed(1);
        const xB = xOf(i + 1).toFixed(1), yB = yOf(b.ccMeta.cwnd).toFixed(1);
        const col = a.ccMeta.eventType === "rto" ? "#f43f5e" : a.ccMeta.eventType === "dup" ? "#c084fc" : a.phaseColor;
        segHtml += `<line x1="${xA}" y1="${yA}" x2="${xB}" y2="${yB}" stroke="${col}" stroke-width="3" stroke-linecap="round" />`;
      }
      // Animated partial segment from curIdx -> curIdx + 1 while playing
      if (curIdx < hops.length - 1 && state.progress > 0.05) {
        const a = hops[curIdx], b = hops[curIdx + 1];
        const xA = xOf(curIdx), yA = yOf(a.ccMeta.cwnd);
        const xB = xOf(curIdx + 1), yB = yOf(b.ccMeta.cwnd);
        const p = Math.min(1, state.progress);
        const col = a.ccMeta.eventType === "rto" ? "#f43f5e" : a.ccMeta.eventType === "dup" ? "#c084fc" : a.phaseColor;
        segHtml += `<line x1="${xA.toFixed(1)}" y1="${yA.toFixed(1)}" x2="${(xA + (xB - xA) * p).toFixed(1)}" y2="${(yA + (yB - yA) * p).toFixed(1)}" stroke="${col}" stroke-width="3" stroke-linecap="round" />`;
      }
      el.ccCwndSegments.innerHTML = segHtml;

      // 4. Loss callout markers
      let lossHtml = "";
      hops.forEach((h, i) => {
        if (h.ccMeta.eventType !== "dup" && h.ccMeta.eventType !== "rto") return;
        const x = xOf(i), y = yOf(h.ccMeta.cwnd);
        const isRto = h.ccMeta.eventType === "rto";
        const col = isRto ? "#f43f5e" : "#c084fc";
        const lbl = isRto ? "RTO" : "3 DUP";
        const tagY = Math.max(y0 + 8, y - 16);
        lossHtml += `
          <rect x="${(x - 24).toFixed(1)}" y="${(tagY - 10).toFixed(1)}" width="48" height="15" rx="4" fill="#0f172a" stroke="${col}" stroke-width="1" opacity="${i <= curIdx ? 1 : 0.45}" />
          <text x="${x.toFixed(1)}" y="${(tagY + 0.5).toFixed(1)}" text-anchor="middle" fill="${col}" font-size="8.5" font-weight="800" font-family="monospace" opacity="${i <= curIdx ? 1 : 0.45}">${lbl}</text>
        `;
      });
      el.ccLossMarkers.innerHTML = lossHtml;

      // 5. Clickable round dots
      el.ccRoundDots.innerHTML = hops.map((h, i) => {
        const x = xOf(i).toFixed(1), y = yOf(h.ccMeta.cwnd).toFixed(1);
        const isCur = i === curIdx;
        const isPast = i <= curIdx;
        const r = isCur ? 6.5 : 4.2;
        return `
          <circle class="cc-round-dot" data-cc-round="${i}" cx="${x}" cy="${y}" r="${r}"
                  fill="${isPast ? h.phaseColor : "#1e293b"}" stroke="${isCur ? "#f8fafc" : h.phaseColor}"
                  stroke-width="${isCur ? 2.2 : 1.4}" opacity="${isPast ? 1 : 0.55}"
                  ${isCur ? 'filter="url(#glow-active)"' : ""}>
            <title>RTT ${h.ccMeta.round}: cwnd=${h.ccMeta.cwnd} MSS, ssthresh=${h.ccMeta.ssthresh} MSS (Click to jump)</title>
          </circle>
        `;
      }).join("");

      // 6. Telemetry readout cards
      el.ccAlgoBadge.textContent = meta.algo === "reno" ? "TCP RENO" : "TCP TAHOE";
      el.ccStatCwnd.textContent = `${meta.cwnd} MSS`;
      el.ccStatCwnd.setAttribute("fill", curHop.phaseColor);
      el.ccStatBytes.textContent = `${(meta.cwnd * 1460).toLocaleString()} B`;
      el.ccStatSsthresh.textContent = `${meta.ssthresh} MSS`;
      el.ccStatState.textContent = meta.stateLabel;
      el.ccStatState.setAttribute("fill", curHop.phaseColor);
      el.ccStatRule.textContent = meta.ruleText;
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

      if (proto.topology === "l3-routing") {
        // Already rendered prior to packet-sprite path interpolation
      } else if (proto.topology === "tcp-cc") {
        renderTcpCcChart();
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
        proto.topology === "l3-routing" ? `${proto.seqCols.length}-Column Routing Diagram`
        : proto.topology === "tcp-cc" ? "2-Column RTT Diagram"
        : proto.topology === "4node" ? "4-Column Sequence Diagram"
        : proto.topology === "dns" ? "5-Column Sequence Diagram"
        : "6-Column Sequence Diagram";
      const unitPlural = proto.topology === "tcp-cc" ? "RTTs" : (proto.topology === "dns" || proto.topology === "l3-routing") ? "Steps" : "Hops";
      el.capturePanelTitle.textContent = `Packet Capture Table (${hops.length} ${unitPlural})`;

      const hasLab = proto.topology === "tcp-cc" || proto.topology === "l3-routing";
      el.labControls.hidden = !hasLab;
      el.labCcBar.hidden    = proto.id !== "tcp-congestion";
      el.labOspfBar.hidden  = proto.id !== "l3-ospf-ls";
      el.labRipBar.hidden   = proto.id !== "l3-rip-dv";
      el.labBgpBar.hidden   = proto.id !== "l3-bgp-path";

      el.topoL3Routing.style.display = proto.topology === "l3-routing" ? "block" : "none";
      el.topoTcpCc.style.display     = proto.topology === "tcp-cc"     ? "block" : "none";
      el.topo4Node.style.display     = proto.topology === "4node"      ? "block" : "none";
      el.topoDns.style.display       = proto.topology === "dns"        ? "block" : "none";
      el.topoCache.style.display     = proto.topology === "cache"      ? "block" : "none";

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

      // Dim skipped nodes in Local Web Cache topology
      for (let i = 0; i < 6; i++) {
        const nCache = document.getElementById(`tc-node-${i}`);
        if (nCache) nCache.classList.toggle("dimmed", proto.topology === "cache" && proto.dimmedNodes.includes(i));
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
      const prefix = proto.topology === "l3-routing" ? "rt" : proto.topology === "tcp-cc" ? "cc" : proto.topology === "4node" ? "t4" : proto.topology === "dns" ? "td" : "tc";
      const nodeCount = proto.topology === "l3-routing" ? 0 : proto.topology === "tcp-cc" ? 2 : proto.topology === "4node" ? 4 : proto.topology === "dns" ? 5 : 6;
      const unitLbl = proto.topology === "tcp-cc" ? "RTT" : (proto.topology === "dns" || proto.topology === "l3-routing") ? "Step" : "Hop";
      if (proto.topology === "l3-routing") renderL3RoutingStage();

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

      const cols = proto.topology === "l3-routing"
        ? proto.seqCols
        : proto.topology === "tcp-cc"
        ? [
            { label: "TCP Sender", x: 150, color: "#38bdf8" },
            { label: "TCP Receiver", x: 434, color: "#34d399" }
          ]
        : proto.topology === "4node"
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
        : [
            { label: "Client", x: 52, color: "#38bdf8" },
            { label: "Local Cache", x: 148, color: "#2dd4bf" },
            { label: "Local DNS", x: 244, color: "#fb7185" },
            { label: "Router", x: 340, color: "#f59e0b" },
            { label: "Internet", x: 436, color: "#818cf8" },
            { label: "Origin", x: 532, color: "#fbbf24" }
          ];

      const colW = proto.topology === "l3-routing" ? (proto.seqCols.length <= 3 ? 114 : proto.seqCols.length === 5 ? 86 : 74) : proto.topology === "tcp-cc" ? 124 : proto.topology === "4node" ? 104 : proto.topology === "dns" ? 90 : 78;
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

    function evaluateLiveFrame(hop) {
      const bytes = [...hop.bytes];
      const flippedKeys = Object.keys(state.flippedBytes);
      flippedKeys.forEach(k => {
        const idx = parseInt(k, 10);
        if (idx >= 0 && idx < bytes.length) bytes[idx] ^= state.flippedBytes[k];
      });
      const anyFlipped = flippedKeys.length > 0;

      // Recompute IPv4 header checksum (bytes 14..33, stored at 24..25)
      const ipHdr = bytes.slice(14, 34);
      const ipStored = (ipHdr[10] << 8) | ipHdr[11];
      ipHdr[10] = 0; ipHdr[11] = 0;
      const ipRecalc = onesComplementChecksum(ipHdr);
      const ipValid = ipStored === ipRecalc;

      // Recompute L4 (UDP or TCP) RFC 1071 checksum using live wire bytes
      const protoNum = bytes[23];
      const l4Proto = protoNum === 17 ? "UDP" : "TCP";
      const l4Slice = bytes.slice(34);
      const pseudo = [...bytes.slice(26, 34), 0x00, protoNum, ...u16Bytes(l4Slice.length)];
      const chkPos = protoNum === 17 ? 6 : 16;
      const l4Stored = (l4Slice[chkPos] << 8) | l4Slice[chkPos + 1];
      const l4Zero = [...l4Slice];
      l4Zero[chkPos] = 0; l4Zero[chkPos + 1] = 0;
      const l4Recalc = onesComplementChecksum([...pseudo, ...l4Zero]);
      const l4Valid = l4Stored === l4Recalc;

      return { bytes, anyFlipped, ipValid, ipStored, ipRecalc, l4Proto, l4Valid, l4Stored, l4Recalc };
    }

    function renderInspector() {
      const hop = getHops()[state.selectedHopIndex];
      const live = evaluateLiveFrame(hop);
      const allValid = live.ipValid && live.l4Valid;

      el.inspectorFrameBadge.textContent = `Frame #${hop.id} · ${hop.hopLabel} · ${hop.badgeText} · ${live.bytes.length} bytes`;

      // Live Bit-Flip Lab UI state
      const hexPane = el.hexGrid.closest(".hex-pane");
      if (hexPane) hexPane.classList.toggle("bitflip-armed", state.bitFlipMode);
      el.btnBitflip.classList.toggle("active", state.bitFlipMode);
      el.btnBitflipReset.hidden = !live.anyFlipped;

      const showBadge = state.bitFlipMode || live.anyFlipped || !allValid;
      el.checksumLiveBadge.hidden = !showBadge;
      if (showBadge) {
        el.checksumLiveBadge.className = `panel-badge ${allValid ? "badge-ok" : "badge-err"}`;
        el.checksumLiveBadge.textContent = allValid
          ? `✓ ${live.l4Proto} Checksum Valid`
          : `✕ ${!live.ipValid ? "IPv4" : live.l4Proto} Checksum MISMATCH`;
      }

      // Dynamic Layer Legend
      const layerColors = {
        eth: "var(--layer-eth)", ip: "var(--layer-ip)", tcp: "var(--layer-tcp)",
        udp: "var(--layer-udp)", dns: "var(--layer-dns)", http: "var(--layer-http)",
        data: "var(--layer-data)"
      };
      el.hexLegend.innerHTML = hop.layers.map(l => `
        <span><i class="legend-dot" style="background:${layerColors[l.id]};"></i>${l.id.toUpperCase()} (${l.range[0]}–${l.range[1]})</span>
      `).join("") + (state.bitFlipMode ? `<span style="color:#fda4af;margin-left:auto;">Click any hex byte to flip LSB (Shift+Click for MSB)</span>` : "");

      // 1. Decode Tree (reflecting live checksum failures if bytes were flipped)
      el.decodePane.innerHTML = hop.layers.map(layer => {
        const isCollapsed = !!state.collapsedLayers[layer.id];
        return `
          <div class="layer-card ${layer.cssClass} ${isCollapsed ? "collapsed" : ""}" data-layer="${layer.id}">
            <div class="layer-header" data-toggle-layer="${layer.id}">
              <div><span class="layer-chevron">▼</span>${layer.name}</div>
              <span class="layer-meta">bytes ${layer.range[0]}–${layer.range[1]}</span>
            </div>
            <div class="layer-fields">
              ${layer.fields.map(f => {
                let displayVal = f.value;
                let isCorrupt = !!f.corrupted;
                if (live.anyFlipped) {
                  if (layer.id === "ip" && f.name === "Header Checksum" && !live.ipValid) {
                    displayVal = `0x${toHex(live.ipStored, 4)} (INVALID! Recalc 0x${toHex(live.ipRecalc, 4)})`;
                    isCorrupt = true;
                  } else if ((layer.id === "udp" || layer.id === "tcp") && f.name === "Checksum" && !live.l4Valid) {
                    displayVal = `0x${toHex(live.l4Stored, 4)} (INVALID! Recalc 0x${toHex(live.l4Recalc, 4)})`;
                    isCorrupt = true;
                  } else {
                    for (let i = f.range[0]; i <= f.range[1]; i++) {
                      if (state.flippedBytes[i]) { isCorrupt = true; break; }
                    }
                  }
                }
                return `
                  <div class="field-row" data-layer="${layer.id}" data-start="${f.range[0]}" data-end="${f.range[1]}">
                    <div class="field-left">
                      <span class="field-name">${f.name}:</span>
                      <span class="field-val">${displayVal}</span>
                      ${f.changed ? `<span class="changed-pill">Changed</span>` : ""}
                      ${isCorrupt ? `<span class="corrupt-pill">Corrupted</span>` : ""}
                    </div>
                    <span class="field-offset">${f.range[0] === f.range[1] ? `byte ${f.range[0]}` : `bytes ${f.range[0]}–${f.range[1]}`}</span>
                  </div>
                `;
              }).join("")}
            </div>
          </div>
        `;
      }).join("");

      // 2. 16-Byte Hex + ASCII Dump
      let hexHtml = "";
      for (let rowStart = 0; rowStart < live.bytes.length; rowStart += 16) {
        const addr = toHex(rowStart, 4);
        let bytesCells = "";
        let asciiCells = "";
        for (let col = 0; col < 16; col++) {
          const idx = rowStart + col;
          if (idx < live.bytes.length) {
            const b = live.bytes[idx];
            const layerId = getLayerForByte(hop, idx);
            const ch = (b >= 32 && b <= 126) ? String.fromCharCode(b) : ".";
            const safeCh = ch === "<" ? "&lt;" : ch === ">" ? "&gt;" : ch === "&" ? "&amp;" : ch;
            const flipCls = state.flippedBytes[idx] ? " flipped" : "";
            bytesCells += `<span class="hex-byte layer-${layerId}${flipCls}" data-byte="${idx}">${toHex(b, 2)}</span>`;
            asciiCells += `<span class="ascii-char${flipCls}" data-byte="${idx}">${safeCh}</span>`;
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
        const live = evaluateLiveFrame(hop);
        if (live.anyFlipped) {
          const idxs = Object.keys(state.flippedBytes).map(Number).sort((a, b) => a - b);
          const first = idxs[0];
          const origBin = hop.bytes[first].toString(2).padStart(8, "0");
          const curBin = live.bytes[first].toString(2).padStart(8, "0");
          const chkMsg = !live.ipValid
            ? `IPv4 Header Checksum FAILS (Header 0x${toHex(live.ipStored, 4)} ≠ Recalc 0x${toHex(live.ipRecalc, 4)}) → Router drops packet!`
            : !live.l4Valid
            ? `${live.l4Proto} Checksum FAILS (Header 0x${toHex(live.l4Stored, 4)} ≠ Recalc 0x${toHex(live.l4Recalc, 4)}) → Receiver silently discards!`
            : `Ethernet L2 bytes aren't covered by IPv4/${live.l4Proto} checksum (handled by L2 FCS). Try flipping bytes ≥ 14!`;
          el.explainerTag.textContent = `BIT-FLIP · ${idxs.length} byte${idxs.length > 1 ? "s" : ""}`;
          el.explainerText.innerHTML = `<strong>Byte ${first}: ${origBin} (0x${toHex(hop.bytes[first], 2)}) → ${curBin} (0x${toHex(live.bytes[first], 2)}):</strong> ${chkMsg}`;
        } else if (state.bitFlipMode) {
          el.explainerTag.textContent = "BIT-FLIP LAB";
          el.explainerText.innerHTML = "<strong>Armed!</strong> Click any hex byte (bytes 14+) to flip a bit in transit and watch RFC 1071 checksum verification react live.";
        } else {
          el.explainerTag.textContent = "INSPECTOR";
          el.explainerText.innerHTML = "Hover or click any field in the decode tree or any byte in the hex dump to see its exact wire mapping — or enable <strong>⚡ Bit-Flip Lab</strong> to test checksums.";
        }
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
      state.flippedBytes = {};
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
      state.flippedBytes = {};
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
      state.flippedBytes = {};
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
      state.flippedBytes = {};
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
      state.flippedBytes = {};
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
        state.flippedBytes = {};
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
      const byteIdx = parseInt(cell.dataset.byte, 10);
      if (state.bitFlipMode) {
        const mask = e.shiftKey ? 0x80 : 0x01;
        const nextMask = (state.flippedBytes[byteIdx] || 0) ^ mask;
        if (nextMask === 0) delete state.flippedBytes[byteIdx];
        else state.flippedBytes[byteIdx] = nextMask;
        state.lockedRange = null;
        state.hoveredRange = null;
        renderInspector();
        return;
      }
      const match = findFieldByByte(getHops()[state.selectedHopIndex], byteIdx);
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
            state.flippedBytes = {};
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
      { match: /Control Plane/i, short: "Routing (Control Plane)", tag: "L3", tone: "amber" },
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
          if (/Interactive/i.test(item.meta)) {
            const badge = document.createElement("span");
            badge.className = "lab-badge";
            badge.textContent = "Lab";
            meta.append(badge, document.createTextNode(item.meta.replace(/Interactive\s*·?\s*/i, "")));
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


    function rebuildTcpCongestion() {
      PROTOCOLS["tcp-congestion"] = buildTcpCongestionProtocol(ccConfig);
      if (state.protocolId !== "tcp-congestion") return;
      const hops = getHops();
      state.hopIndex = Math.min(state.hopIndex, hops.length - 1);
      state.selectedHopIndex = state.hopIndex;
      state.lockedRange = null;
      state.flippedBytes = {};
      lastCaptureKey = null;
      renderProtocolChrome();
      renderSimulationViews();
      renderInspector();
    }

    function syncCcControlInputs() {
      el.ccAlgoReno.classList.toggle("active", ccConfig.algo === "reno");
      el.ccAlgoTahoe.classList.toggle("active", ccConfig.algo === "tahoe");
      el.ccSsthreshSlider.value = String(ccConfig.initSsthresh);
      el.ccSsthreshVal.textContent = `${ccConfig.initSsthresh} MSS`;
      el.ccDupSelect.value = String(ccConfig.dupRound);
      el.ccRtoSelect.value = String(ccConfig.rtoRound);
    }

    function initInteractiveLabs() {
      syncCcControlInputs();

      [el.ccAlgoReno, el.ccAlgoTahoe].forEach(btn => {
        btn.addEventListener("click", () => {
          ccConfig.algo = btn.dataset.ccAlgo;
          syncCcControlInputs();
          rebuildTcpCongestion();
        });
      });

      el.ccSsthreshSlider.addEventListener("input", () => {
        ccConfig.initSsthresh = parseInt(el.ccSsthreshSlider.value, 10);
        el.ccSsthreshVal.textContent = `${ccConfig.initSsthresh} MSS`;
        rebuildTcpCongestion();
      });

      el.ccDupSelect.addEventListener("change", () => {
        ccConfig.dupRound = parseInt(el.ccDupSelect.value, 10);
        if (ccConfig.dupRound > 0 && ccConfig.dupRound === ccConfig.rtoRound) {
          ccConfig.rtoRound = 0;
          el.ccRtoSelect.value = "0";
        }
        rebuildTcpCongestion();
      });

      el.ccRtoSelect.addEventListener("change", () => {
        ccConfig.rtoRound = parseInt(el.ccRtoSelect.value, 10);
        if (ccConfig.rtoRound > 0 && ccConfig.rtoRound === ccConfig.dupRound) {
          ccConfig.dupRound = 0;
          el.ccDupSelect.value = "0";
        }
        rebuildTcpCongestion();
      });

      el.labControls.addEventListener("click", e => {
        const presetBtn = e.target.closest("[data-cc-preset]");
        if (!presetBtn) return;
        const p = presetBtn.dataset.ccPreset;
        if (p === "reno") Object.assign(ccConfig, { algo: "reno", initSsthresh: 8, dupRound: 8, rtoRound: 12 });
        else if (p === "tahoe") Object.assign(ccConfig, { algo: "tahoe", initSsthresh: 8, dupRound: 7, rtoRound: 0 });
        else if (p === "clean") Object.assign(ccConfig, { algo: "reno", initSsthresh: 8, dupRound: 0, rtoRound: 0 });
        syncCcControlInputs();
        state.hopIndex = 0;
        state.progress = 0;
        rebuildTcpCongestion();
      });

      // Click any round dot on the cwnd chart to jump directly to that RTT
      el.ccRoundDots.addEventListener("click", e => {
        const dot = e.target.closest("[data-cc-round]");
        if (dot) selectHopAndPause(parseInt(dot.dataset.ccRound, 10), 1);
      });


      // L3 Control Plane Interactive Lab Controls (OSPF, RIP, BGP)
      function rebuildL3Protocol(id) {
        if (id === "l3-ospf-ls") PROTOCOLS[id] = buildOspfProtocol(ospfConfig);
        else if (id === "l3-rip-dv") PROTOCOLS[id] = buildRipProtocol(ripConfig);
        else if (id === "l3-bgp-path") PROTOCOLS[id] = buildBgpProtocol(bgpConfig);
        if (state.protocolId !== id) return;
        const hops = getHops();
        state.hopIndex = Math.min(state.hopIndex, hops.length - 1);
        state.selectedHopIndex = state.hopIndex;
        state.lockedRange = null;
        state.flippedBytes = {};
        lastCaptureKey = null;
        renderProtocolChrome();
        renderSimulationViews();
        renderInspector();
      }

      el.ospfSrcSelect.addEventListener("change", () => {
        ospfConfig.source = el.ospfSrcSelect.value;
        state.hopIndex = 0; state.progress = 0;
        rebuildL3Protocol("l3-ospf-ls");
      });

      [el.ospfPresetClassic, el.ospfPresetCongested, el.ospfPresetFail].forEach(btn => {
        btn.addEventListener("click", () => {
          ospfConfig.preset = btn.dataset.ospfPreset;
          [el.ospfPresetClassic, el.ospfPresetCongested, el.ospfPresetFail].forEach(b => b.classList.toggle("active", b === btn));
          state.hopIndex = 0; state.progress = 0;
          rebuildL3Protocol("l3-ospf-ls");
        });
      });

      [el.ripModeStd, el.ripModePr].forEach(btn => {
        btn.addEventListener("click", () => {
          ripConfig.poisonedReverse = btn.dataset.ripMode === "pr";
          el.ripModeStd.classList.toggle("active", !ripConfig.poisonedReverse);
          el.ripModePr.classList.toggle("active", ripConfig.poisonedReverse);
          state.hopIndex = 0; state.progress = 0;
          rebuildL3Protocol("l3-rip-dv");
        });
      });

      [el.bgpPolicyShortest, el.bgpPolicyLp].forEach(btn => {
        btn.addEventListener("click", () => {
          bgpConfig.policy = btn.dataset.bgpPolicy;
          el.bgpPolicyShortest.classList.toggle("active", bgpConfig.policy === "shortest");
          el.bgpPolicyLp.classList.toggle("active", bgpConfig.policy === "localpref");
          state.hopIndex = 0; state.progress = 0;
          rebuildL3Protocol("l3-bgp-path");
        });
      });

      // Live Hex Bit-Flip Checksum Lab toggle & reset
      el.btnBitflip.addEventListener("click", () => {
        state.bitFlipMode = !state.bitFlipMode;
        if (!state.bitFlipMode) state.flippedBytes = {};
        state.lockedRange = null;
        state.hoveredRange = null;
        renderInspector();
      });

      el.btnBitflipReset.addEventListener("click", () => {
        state.flippedBytes = {};
        state.lockedRange = null;
        state.hoveredRange = null;
        renderInspector();
      });

      // Toast helper
      let toastTimer = null;
      function showToast(msg) {
        if (!el.toast) return;
        el.toast.textContent = msg;
        el.toast.hidden = false;
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(() => { el.toast.hidden = true; }, 3200);
      }

      // One-Click Wireshark .pcap Export (includes any live bit-flips on the selected frame!)
      function exportCurrentScenarioPcap() {
        if (typeof buildPcapBytes !== "function") return;
        const proto = getProto();
        const frames = proto.hops.map((hop, idx) =>
          idx === state.selectedHopIndex ? evaluateLiveFrame(hop).bytes : hop.bytes
        );
        const pcapBytes = buildPcapBytes(frames);
        const blob = new Blob([pcapBytes], { type: "application/vnd.tcpdump.pcap" });
        const suffix = proto.id === "tcp-congestion" ? `-${ccConfig.algo}` : "";
        const filename = `${proto.id}${suffix}.pcap`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        const anyMutated = Object.keys(state.flippedBytes).length > 0;
        showToast(`✓ Exported ${frames.length} packets → ${filename}${anyMutated ? " (with bit-flip!)" : " · Open in Wireshark"}`);
      }

      el.btnExportPcap.addEventListener("click", exportCurrentScenarioPcap);
      ux.exportPcap = exportCurrentScenarioPcap;

      // Copy live frame hex bytes to clipboard
      el.btnCopyHex.addEventListener("click", () => {
        const hop = getHops()[state.selectedHopIndex];
        const live = evaluateLiveFrame(hop);
        const hexStr = live.bytes.map(b => toHex(b, 2)).join(" ");
        const done = () => {
          el.btnCopyHex.textContent = "✓ Copied";
          showToast(`✓ Copied ${live.bytes.length} hex bytes from Frame #${hop.id}`);
          setTimeout(() => { el.btnCopyHex.textContent = "Copy Hex"; }, 1600);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(hexStr).then(done).catch(() => showToast("Copy failed — clipboard blocked"));
        } else {
          const ta = document.createElement("textarea");
          ta.value = hexStr;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
          done();
        }
      });
    }

    function initUX() {
      buildScenarioIndex();
      buildSidebar();
      initInteractiveLabs();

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
        else if (e.key === "e" || e.key === "E") { e.preventDefault(); if (ux.exportPcap) ux.exportPcap(); }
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
