/* =============================================================================
   Protocol Explorer — Wire-Format Binary Encoders & RFC 1071 Checksums
   Builds byte-accurate Ethernet II, ARP, IPv4, ICMP, TCP, UDP, DNS, and HTTP
   frames (plus clearly labeled simulated payloads for TLS 1.3 & control-plane labs).
   ============================================================================= */
(function (root) {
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
      AUTH_DNS:    [0x02, 0x11, 0x92, 0x40, 0x01, 0x53],
      // Layer 2 LAN MACs
      BROADCAST:   [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      ZERO:        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
      HOST_B:      [0xaa, 0xbb, 0xcc, 0x22, 0x33, 0x44],
      HOST_C:      [0xaa, 0xbb, 0xcc, 0x33, 0x44, 0x55]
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
      GAIA_IP:     [128, 119, 245, 12],
      // Layer 2 LAN & DHCP IPs
      GATEWAY:     [192, 168, 1, 1],
      HOST_B:      [192, 168, 1, 20],
      HOST_C:      [192, 168, 1, 30],
      ZERO:        [0, 0, 0, 0],
      BROADCAST:   [255, 255, 255, 255]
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
    function buildUdpAppPayload(parts, layerName = "UDP Application Payload (Data)", opts = {}) {
      const bytes = [];
      const fields = [];

      parts.forEach(({ name, value, raw, desc }) => {
        const start = bytes.length;
        bytes.push(...asciiBytes(raw));
        const end = bytes.length - 1;
        fields.push({ key: name, name, value, relRange: [start, end], desc });
      });

      return {
        id: "data",
        name: layerName,
        cssClass: "layer-data",
        simulated: Boolean(opts.simulated),
        badgeLabel: opts.badgeLabel || (opts.simulated ? "Simulated Payload" : null),
        simulatedNote: opts.simulatedNote || null,
        bytes,
        fields
      };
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

    /** Unified Frame Builder (Ethernet II + IPv4 + TCP/UDP/ICMP or Raw IPv4 Fragment + Optional L7) */
    function buildFrame({
      id, phase, phaseColor, markerId, flagClass, protoLabel, hopLabel,
      linkIndex, dir, fromCol, toCol,
      srcMac, dstMac, srcIp, dstIp, l4 = "tcp", srcPort = 0, dstPort = 0,
      ipId, ttl, dscpEcn = 0x00, dscpEcnLabel = null, dscpEcnDesc = null,
      fragFlagsOffset = 0x4000, fragFlagsLabel = null, fragFlagsDesc = null, logicalIpLen = null,
      rawIpPayload = null, rawIpProto = null,
      icmpType = 11, icmpCode = 0, icmpRest = [0, 0, 0, 0], icmpTypeName = null, icmpCodeName = null,
      seq = 0, ack = 0, tcpFlags = 0x18, badgeText, pillText, info,
      l7 = null, changedFields = [], dropped = false, dropReason = null,
      corrupted = false, corruptBitFlip = null, title, desc
    }) {
      const changed = new Set(changedFields);
      const isRawIp = Boolean(rawIpPayload);
      const l7Bytes = isRawIp ? [] : (l7 ? [...l7.bytes] : []);
      const l4Len = isRawIp ? 0 : ((l4 === "udp" || l4 === "icmp") ? 8 : 20);
      const ipPayloadLen = isRawIp ? rawIpPayload.bytes.length : (l4Len + l7Bytes.length);
      const ipTotalLen = 20 + ipPayloadLen;
      const ipProtoNum = isRawIp ? (rawIpProto || 17) : (l4 === "udp" ? 17 : l4 === "icmp" ? 1 : 6);

      // 1. Ethernet II (0..13)
      const ethBytes = [...dstMac, ...srcMac, 0x08, 0x00];

      // 2. IPv4 Header (14..33)
      const ipHeader = [
        0x45, dscpEcn,
        ...u16Bytes(ipTotalLen),
        ...u16Bytes(ipId),
        ...u16Bytes(fragFlagsOffset),
        ttl, ipProtoNum,
        0x00, 0x00,
        ...srcIp, ...dstIp
      ];
      const ipChecksum = onesComplementChecksum(ipHeader);
      ipHeader[10] = (ipChecksum >>> 8) & 0xff;
      ipHeader[11] = ipChecksum & 0xff;

      // 3. Layer 4 (Raw IPv4 Fragment Payload, UDP, ICMP, or TCP)
      let l4Bytes = [];
      let l4Layer = null;

      if (isRawIp) {
        l4Bytes = [...rawIpPayload.bytes];
      } else if (l4 === "icmp") {
        l4Bytes = [icmpType & 0xff, icmpCode & 0xff, 0x00, 0x00, ...icmpRest.slice(0, 4)];
        // RFC 792: ICMP checksum covers ICMP header + ICMP data only (NO IPv4 pseudo-header)
        const icmpChecksum = onesComplementChecksum([...l4Bytes, ...l7Bytes]);
        l4Bytes[2] = (icmpChecksum >>> 8) & 0xff;
        l4Bytes[3] = icmpChecksum & 0xff;

        const typeLabel = icmpTypeName || (icmpType === 11 ? "Time Exceeded" : icmpType === 3 ? "Destination Unreachable" : icmpType === 8 ? "Echo Request" : "Echo Reply");
        const codeLabel = icmpCodeName || (icmpType === 11 && icmpCode === 0 ? "TTL Expired in Transit" : icmpType === 3 && icmpCode === 3 ? "Port Unreachable" : `Code ${icmpCode}`);
        const restHex = icmpRest.slice(0, 4).map(b => toHex(b, 2)).join("");

        l4Layer = {
          id: "icmp", cssClass: "layer-icmp", name: "Internet Control Message Protocol (ICMP)", range: [34, 41],
          fields: [
            { name: "Type", value: `${icmpType} (${typeLabel})`, range: [34, 34], changed: false, desc: "RFC 792 ICMP message type (11 = Time Exceeded when a router decrements TTL to 0; 3 = Destination Unreachable)." },
            { name: "Code", value: `${icmpCode} (${codeLabel})`, range: [35, 35], changed: false, desc: "ICMP subtype clarifying the exact error condition (Code 0 = TTL expired; Code 3 = target UDP port closed)." },
            { name: "Checksum", value: `0x${toHex(icmpChecksum, 4)} (Valid)`, range: [36, 37], changed: changed.has("icmpChecksum"), desc: "RFC 1071 16-bit one's complement checksum over the ICMP header + ICMP payload (no IPv4 pseudo-header)." },
            { name: "Rest of Header", value: `0x${restHex} (Unused · RFC 792)`, range: [38, 41], changed: false, desc: "4-byte field unused (zeroed) for ICMP Time Exceeded and Port Unreachable error messages." }
          ]
        };
      } else if (l4 === "udp") {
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
        if (tcpFlags & 0x04) flagNames.push("RST");
        if (tcpFlags & 0x02) flagNames.push("SYN");
        if (tcpFlags & 0x01) flagNames.push("FIN");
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
            { name: "Total Length", value: logicalIpLen ? `${ipTotalLen}B wire (Logical ${logicalIpLen}B datagram)` : `${ipTotalLen} bytes`, range: [16, 17], changed: changed.has("totalLen"), desc: logicalIpLen ? `Logical RFC 791 fragment/datagram size is ${logicalIpLen} bytes (${logicalIpLen - 20}B payload + 20B IPv4 header). Encoded compactly as ${ipTotalLen}B on the wire for clean inspection & PCAP export.` : isRawIp ? `20B IPv4 header + ${ipPayloadLen}B fragment payload (exact RFC 791 wire length).` : `20B IPv4 + ${l4Len}B ${l4.toUpperCase()} + ${l7Bytes.length}B payload.` },
            { name: "Identification", value: `0x${toHex(ipId, 4)}`, range: [18, 19], changed: false, desc: "16-bit IPv4 datagram ID. All fragments of the same original datagram share the exact same Identification value so the destination can reassemble them." },
            { name: "Flags & Frag Offset", value: fragFlagsLabel || `0x${toHex(fragFlagsOffset, 4)} (DF)`, range: [20, 21], changed: changed.has("fragFlags"), desc: fragFlagsDesc || "Don't Fragment bit set." },
            { name: "Time to Live (TTL)", value: `${ttl} (0x${toHex(ttl, 2)})`, range: [22, 22], changed: changed.has("ttl"), desc: "Remaining hop limit. Decremented by 1 when the router forwards the packet." },
            { name: "Protocol", value: `${ipProtoNum === 17 ? "UDP" : ipProtoNum === 1 ? "ICMP" : "TCP"} (${ipProtoNum})`, range: [23, 23], changed: false, desc: ipProtoNum === 1 ? "Encapsulated Layer 3/4 control protocol: ICMP (1)." : "Layer 4 transport protocol number." },
            { name: "Header Checksum", value: `0x${toHex(ipChecksum, 4)} (Valid)`, range: [24, 25], changed: changed.has("ipChecksum"), desc: "RFC 1071 IPv4 checksum. Recalculated whenever TTL, DSCP/ECN, or NAT IPs change." },
            { name: "Source IP", value: formatIp(srcIp), range: [26, 29], changed: changed.has("srcIp"), desc: "IPv4 source address. Rewritten by NAT when leaving LAN." },
            { name: "Destination IP", value: formatIp(dstIp), range: [30, 33], changed: changed.has("dstIp"), desc: "IPv4 destination address used by Input Ports for Longest Prefix Match (LPM) lookup." }
          ]
        }
      ];

      if (isRawIp && Array.isArray(rawIpPayload.layers)) {
        rawIpPayload.layers.forEach(rl => layers.push(rl));
      } else if (l4Layer) {
        layers.push(l4Layer);
      }

      if (!isRawIp && l7) {
        const l7Offset = 34 + l4Len;
        layers.push({
          id: l7.id,
          cssClass: l7.cssClass,
          name: l7.name,
          simulated: Boolean(l7.simulated),
          badgeLabel: l7.badgeLabel || (l7.simulated ? "Simulated Payload" : null),
          simulatedNote: l7.simulatedNote || null,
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


    /** RFC 826 Wire-Accurate Ethernet II + ARP Frame Builder (42 bytes, EtherType 0x0806) */
    function buildArpFrame({
      id, phase, phaseColor, markerId, flagClass, hopLabel,
      linkIndex = 0, dir = "fwd", fromCol, toCol,
      ethSrcMac, ethDstMac, opcode = 1,
      senderMac, senderIp, targetMac, targetIp,
      badgeText, pillText, info, title, desc
    }) {
      const ethBytes = [...ethDstMac, ...ethSrcMac, 0x08, 0x06]; // EtherType 0x0806 = ARP
      const arpBytes = [
        0x00, 0x01,           // HTYPE: Ethernet (1)
        0x08, 0x00,           // PTYPE: IPv4 (0x0800)
        0x06, 0x04,           // HLEN=6, PLEN=4
        ...u16Bytes(opcode),  // OPER: 1=Request, 2=Reply
        ...senderMac,
        ...senderIp,
        ...targetMac,
        ...targetIp
      ];
      const bytes = [...ethBytes, ...arpBytes];
      const isReq = opcode === 1;

      const layers = [
        {
          id: "eth", cssClass: "layer-eth", name: "Ethernet II", range: [0, 13],
          fields: [
            { name: "Destination MAC", value: `${formatMac(ethDstMac)}${formatMac(ethDstMac) === "FF:FF:FF:FF:FF:FF" ? " (Broadcast)" : ""}`, range: [0, 5], changed: false, desc: isReq ? "Broadcast MAC FF:FF:FF:FF:FF:FF tells the L2 Switch to flood this ARP Request to every port in the LAN." : "Unicast MAC addressing the original requesting host directly." },
            { name: "Source MAC", value: formatMac(ethSrcMac), range: [6, 11], changed: false, desc: "Transmitting NIC's 48-bit hardware MAC address." },
            { name: "EtherType", value: "0x0806 (ARP)", range: [12, 13], changed: false, desc: "Identifies payload as Address Resolution Protocol (RFC 826) rather than IPv4 (0x0800)." }
          ]
        },
        {
          id: "arp", cssClass: "layer-arp", name: "Address Resolution Protocol (ARP · RFC 826)", range: [14, 41],
          fields: [
            { name: "Hardware & Protocol", value: "Ethernet (1) / IPv4 (0x0800)", range: [14, 17], changed: false, desc: "Maps 32-bit IPv4 addresses to 48-bit Ethernet MAC addresses." },
            { name: "Addr Lengths", value: "HLEN=6B, PLEN=4B", range: [18, 19], changed: false, desc: "6-byte MAC address and 4-byte IPv4 address lengths." },
            { name: "Opcode", value: isReq ? "1 (ARP Request)" : "2 (ARP Reply)", range: [20, 21], changed: false, desc: isReq ? "Request: 'Who has Target IP? Tell Sender IP!'" : "Reply: 'Sender IP is at Sender MAC!'" },
            { name: "Sender MAC", value: formatMac(senderMac), range: [22, 27], changed: false, desc: "Hardware address of the ARP sender (receivers cache this mapping!)." },
            { name: "Sender IP", value: formatIp(senderIp), range: [28, 31], changed: false, desc: "IPv4 address of the ARP sender." },
            { name: "Target MAC", value: `${formatMac(targetMac)}${isReq ? " (Unknown)" : ""}`, range: [32, 37], changed: false, desc: isReq ? "All zeros (00:00:00:00:00:00) because the sender is trying to discover this MAC." : "Hardware address of the host that sent the original ARP Request." },
            { name: "Target IP", value: formatIp(targetIp), range: [38, 41], changed: false, desc: "IPv4 address being resolved." }
          ]
        }
      ];

      return {
        id, phase, phaseColor, markerId, flagClass, protoLabel: "ARP", hopLabel,
        linkIndex, dir, fromCol, toCol,
        srcIpStr: formatIp(senderIp), dstIpStr: formatIp(targetIp),
        ttl: null, badgeText, pillText: pillText || badgeText, info,
        dropped: false, dropReason: null, corrupted: false,
        title, desc, bytes, layers
      };
    }

    const api = {
      MACS, IPS,
      u16Bytes, u32Bytes, toHex, formatMac, formatIp, asciiBytes, encodeDnsName,
      onesComplementChecksum,
      buildDnsPayload, buildHttpPayload, buildUdpAppPayload, buildBinaryPayload,
      buildFrame, buildArpFrame, buildThreeHopTrip
    };
    root.Wire = api;
    if (typeof module !== "undefined" && module.exports) {
      module.exports = api;
    }
})(typeof globalThis !== "undefined" ? globalThis : window);
