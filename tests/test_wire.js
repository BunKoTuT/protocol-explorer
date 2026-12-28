/* =============================================================================
   Unit Tests for Wire Encoders (js/wire.js) & All 23 Scenarios (js/scenarios.js)
   Runs under both Node.js (`node tests/test_wire.js`) and macOS JSC (`jsc tests/test_wire.js`)
   ============================================================================= */
if (typeof load === "function") {
  load("js/wire.js");
  load("js/routing.js");
  load("js/scenarios.js");
} else if (typeof require === "function") {
  globalThis.Wire = require("../js/wire.js");
  globalThis.RoutingEngine = require("../js/routing.js");
  globalThis.Scenarios = require("../js/scenarios.js");
}

let passed = 0;
function assert(cond, msg) {
  if (!cond) throw new Error("Assertion failed: " + msg);
  passed++;
}

function verifyIpv4Checksum(bytes) {
  const ipHdr = bytes.slice(14, 34);
  const stored = (ipHdr[10] << 8) | ipHdr[11];
  ipHdr[10] = 0; ipHdr[11] = 0;
  return stored === Wire.onesComplementChecksum(ipHdr);
}

function verifyL4Checksum(bytes) {
  // RFC 791 IPv4 fragments (MF=1 or Fragment Offset > 0) carry only a slice of L4;
  // L4 checksum validates on the reassembled datagram, not an individual fragment.
  const fragWord = (bytes[20] << 8) | bytes[21];
  if ((fragWord & 0x3fff) !== 0) return true;
  const protoNum = bytes[23];
  const l4 = bytes.slice(34);
  if (protoNum === 1) {
    // RFC 792 ICMP checksum covers ICMP header + ICMP payload only (no IPv4 pseudo-header)
    const stored = (l4[2] << 8) | l4[3];
    const zeroed = [...l4];
    zeroed[2] = 0; zeroed[3] = 0;
    return stored === Wire.onesComplementChecksum(zeroed);
  }
  const pseudo = [...bytes.slice(26, 34), 0x00, protoNum, ...Wire.u16Bytes(l4.length)];
  const chkPos = protoNum === 17 ? 6 : 16;
  const stored = (l4[chkPos] << 8) | l4[chkPos + 1];
  const zeroed = [...l4];
  zeroed[chkPos] = 0; zeroed[chkPos + 1] = 0;
  return stored === Wire.onesComplementChecksum([...pseudo, ...zeroed]);
}

// 1. DNS label encoding (length-prefixed RFC 1035 QNAME)
{
  const encoded = Wire.encodeDnsName("gaia.cs.umass.edu");
  assert(encoded[0] === 4, "First label 'gaia' length must be 4");
  assert(encoded[5] === 2, "Second label 'cs' length must be 2");
  assert(encoded[8] === 5, "Third label 'umass' length must be 5");
  assert(encoded[14] === 3, "Fourth label 'edu' length must be 3");
  assert(encoded[encoded.length - 1] === 0x00, "DNS QNAME must terminate with 0x00");
}

// 2. TCP Handshake NAT rewrite & Checksum recalculation
{
  const hs = Scenarios.buildTcpHandshakeProtocol();
  assert(hs.hops.length === 9, "TCP 3-way handshake must have 9 hops");
  const hop1 = hs.hops[0]; // Client -> Router (LAN)
  const hop2 = hs.hops[1]; // Router -> Internet (NAT)
  assert(hop1.srcIpStr === "192.168.1.42" && hop1.ttl === 64, "Hop 1 uses LAN private IP & TTL 64");
  assert(hop2.srcIpStr === "203.0.113.5" && hop2.ttl === 63, "Hop 2 rewrites Src IP via NAT & decrements TTL to 63");
  assert(verifyIpv4Checksum(hop1.bytes) && verifyIpv4Checksum(hop2.bytes), "Both pre-NAT and post-NAT IPv4 checksums valid");
  assert(verifyL4Checksum(hop1.bytes) && verifyL4Checksum(hop2.bytes), "Both pre-NAT and post-NAT TCP checksums valid");
  const chk1 = (hop1.bytes[50] << 8) | hop1.bytes[51];
  const chk2 = (hop2.bytes[50] << 8) | hop2.bytes[51];
  assert(chk1 !== chk2, "TCP checksum must change after NAT rewrites pseudo-header Src IP");
}

// 3. UDP Bit-Flip Checksum Error intentionally fails RFC 1071 verification
{
  const uc = Scenarios.buildUdpCorruptProtocol();
  const validHop = uc.hops[2];
  const corruptHop = uc.hops[5];
  assert(verifyL4Checksum(validHop.bytes) === true, "Valid UDP datagram #1 must pass checksum");
  assert(corruptHop.corrupted === true, "Hop 6 must be marked corrupted");
  assert(verifyL4Checksum(corruptHop.bytes) === false, "Bit-flipped UDP datagram #2 (1010 -> 1001) MUST fail RFC 1071 checksum");
  assert(verifyIpv4Checksum(corruptHop.bytes) === true, "IPv4 header checksum stays valid when only UDP payload bit flipped");
}

// 4. New Scenario: TCP 4-Way Teardown (FIN/ACK + TIME_WAIT)
{
  const td = Scenarios.buildTcpTeardownProtocol();
  assert(td.hops.length === 12, "TCP 4-way teardown has 4 flights x 3 hops = 12 hops");
  assert(td.hops[0].bytes[47] === 0x11, "Client FIN segment has TCP flags 0x11 (FIN, ACK)");
  assert(td.hops[6].bytes[47] === 0x11, "Server FIN segment has TCP flags 0x11 (FIN, ACK)");
  assert(td.hops[9].bytes[47] === 0x10, "Final ACK segment has TCP flags 0x10 (ACK)");
  const tcpFlagsField = td.hops[0].layers[2].fields.find(f => f.name === "Flags");
  assert(tcpFlagsField.value.includes("FIN"), "TCP Flags field must decode FIN bit");
}

// 5. New Scenario: TLS 1.3 1-RTT Handshake
{
  const tls = Scenarios.buildTls13HandshakeProtocol();
  assert(tls.hops.length === 9, "TLS 1.3 1-RTT handshake has 3 flights x 3 hops = 9 hops");
  assert(tls.hops[0].protoLabel === "TLS 1.3", "TLS 1.3 hops labeled TLS 1.3");
  assert(tls.hops.every(h => verifyIpv4Checksum(h.bytes) && verifyL4Checksum(h.bytes)), "All TLS 1.3 frames have valid IPv4 & TCP checksums");
}

// 6. Layer 2 Protocols: ARP (RFC 826 EtherType 0x0806), DHCP DORA (UDP 68<->67), Switch Self-Learning
{
  const arp = Scenarios.buildArpProtocol();
  assert(arp.hops.length === 3, "ARP scenario has 3 clean steps (no triple broadcast)");
  const req = arp.hops[0];
  const rep = arp.hops[1];
  const icmp = arp.hops[2];
  assert(req.bytes.length === 42, "RFC 826 ARP Ethernet frame must be 42 bytes (14 Eth + 28 ARP)");
  assert(req.bytes[12] === 0x08 && req.bytes[13] === 0x06, "ARP Request EtherType must be 0x0806");
  assert(req.bytes[0] === 0xff && req.bytes[5] === 0xff, "ARP Request Dst MAC must be FF:FF:FF:FF:FF:FF broadcast");
  assert(((req.bytes[20] << 8) | req.bytes[21]) === 1, "ARP Request opcode must be 1");
  assert(((rep.bytes[20] << 8) | rep.bytes[21]) === 2, "ARP Reply opcode must be 2");
  assert(icmp.bytes[12] === 0x08 && icmp.bytes[13] === 0x00, "Step 3 queued packet uses EtherType 0x0800");
  assert(icmp.bytes[23] === 1 && icmp.bytes[34] === 8 && icmp.bytes[35] === 0, "Step 3 queued packet is valid RFC 792 ICMP Echo Request (not UDP/53)");
  assert(verifyIpv4Checksum(icmp.bytes) && verifyL4Checksum(icmp.bytes), "Step 3 ICMP Echo Request checksums must be valid");

  const dhcp = Scenarios.buildDhcpProtocol();
  assert(dhcp.hops.length === 4, "DHCP DORA has 4 steps (Discover, Offer, Request, ACK)");
  assert(dhcp.hops[0].srcIpStr === "0.0.0.0" && dhcp.hops[0].dstIpStr === "255.255.255.255", "DHCP Discover uses 0.0.0.0 -> 255.255.255.255");
  assert(dhcp.hops[3].dstIpStr === "192.168.1.42", "DHCP ACK binds 192.168.1.42");

  const swCold = Scenarios.buildSwitchLearningProtocol({ prelearned: false });
  const swWarm = Scenarios.buildSwitchLearningProtocol({ prelearned: true });
  assert(swCold.hops.length === 5 && swWarm.hops.length === 4, "Switch Cold Start has 5 steps (with flood), Warm Table has 4 steps (no flood)");
}

// 7. Full-Stack Interview Classic: "What Happens When You Type a URL?"
{
  const uj = Scenarios.buildUrlJourneyProtocol();
  assert(uj.hops.length === 12, "URL Journey has 12 end-to-end steps");
  assert(uj.hops[0].bytes[12] === 0x08 && uj.hops[0].bytes[13] === 0x06, "Step 1 starts with L2 ARP (0x0806)");
  assert(uj.hops[2].protoLabel === "DNS" && uj.hops[3].protoLabel === "DNS", "Steps 3-4 resolve DNS over UDP/53");
  assert(uj.hops[5].srcIpStr === "203.0.113.5", "Step 6 performs Source NAT before Internet transit");
  assert(uj.hops[8].protoLabel === "TLS 1.3" && uj.hops[9].protoLabel === "TLS 1.3", "Steps 9-10 perform 1-RTT TLS 1.3 handshake");
  assert(uj.hops[11].protoLabel === "HTTPS", "Step 12 delivers encrypted HTTPS 200 OK");
}

// 8. Interactive L3 Labs: IPv4 Fragmentation (RFC 791 Full-Size Reassembly) & ICMP Traceroute (RFC 792)
{
  function verifyIpv4Reassembly(fragScenario, expectedOrigSize, mtu) {
    const frags = fragScenario.hops.slice(1);
    const reassembled = [];
    for (const h of frags) {
      const ipLen = (h.bytes[16] << 8) | h.bytes[17];
      assert(ipLen === h.bytes.length - 14, `Fragment #${h.id} IPv4 Total Length (${ipLen}) must equal actual wire IP length (${h.bytes.length - 14})`);
      assert(ipLen <= mtu, `Fragment #${h.id} IPv4 Total Length (${ipLen}) must be <= MTU (${mtu})`);
      assert(verifyIpv4Checksum(h.bytes), `Fragment #${h.id} IPv4 checksum must be valid`);
      const fragWord = (h.bytes[20] << 8) | h.bytes[21];
      const offBytes = (fragWord & 0x1fff) * 8;
      assert(offBytes === reassembled.length, `Fragment #${h.id} offset (${offBytes}) must match contiguous reassembled length (${reassembled.length})`);
      const payload = h.bytes.slice(34);
      for (let i = 0; i < payload.length; i++) reassembled.push(payload[i]);
    }
    assert(reassembled.length === expectedOrigSize - 20, `Reassembled IP payload (${reassembled.length}B) must equal ${expectedOrigSize - 20}B`);
    // Verify reassembled UDP header length & RFC 1071 checksum!
    const udpLen = (reassembled[4] << 8) | reassembled[5];
    assert(udpLen === expectedOrigSize - 20, `Reassembled UDP Length (${udpLen}) must equal ${expectedOrigSize - 20}`);
    const first = frags[0].bytes;
    const pseudo = [...first.slice(26, 34), 0x00, 17, ...Wire.u16Bytes(reassembled.length)];
    const storedUdpChk = (reassembled[6] << 8) | reassembled[7];
    const zeroUdp = [...reassembled];
    zeroUdp[6] = 0; zeroUdp[7] = 0;
    assert(storedUdpChk === Wire.onesComplementChecksum([...pseudo, ...zeroUdp]), "Reassembled UDP RFC 1071 checksum MUST be valid!");
  }

  const frag1500 = Scenarios.buildIpv4FragProtocol({ origSize: 4000, mtu: 1500 });
  assert(frag1500.hops.length === 4, "4000B / MTU 1500 produces 1 orig + 3 fragments = 4 steps");
  const f1Word = (frag1500.hops[1].bytes[20] << 8) | frag1500.hops[1].bytes[21];
  const f2Word = (frag1500.hops[2].bytes[20] << 8) | frag1500.hops[2].bytes[21];
  const f3Word = (frag1500.hops[3].bytes[20] << 8) | frag1500.hops[3].bytes[21];
  assert(f1Word === 0x2000, "Frag #1 must have MF=1, Offset=0 (0x2000)");
  assert(f2Word === 0x20b9, "Frag #2 must have MF=1, Offset=185 (0x20B9)");
  assert(f3Word === 0x0172, "Frag #3 must have MF=0, Offset=370 (0x0172)");
  verifyIpv4Reassembly(frag1500, 4000, 1500);

  const frag1000 = Scenarios.buildIpv4FragProtocol({ origSize: 2400, mtu: 1000 });
  verifyIpv4Reassembly(frag1000, 2400, 1000);

  const frag576 = Scenarios.buildIpv4FragProtocol({ origSize: 4000, mtu: 576 });
  assert(frag576.l2Data.maxData === 552, "MTU 576 max 8-byte aligned data must be 552B");
  assert(frag576.hops.length === 9, "4000B / MTU 576 produces 1 orig + 8 fragments = 9 steps");
  verifyIpv4Reassembly(frag576, 4000, 576);

  const fragNoSplit = Scenarios.buildIpv4FragProtocol({ origSize: 1500, mtu: 1500 });
  assert(fragNoSplit.hops.length === 2, "1500B / MTU 1500 requires no fragmentation (2 steps)");
  assert(fragNoSplit.hops.every(h => h.phase >= 0 && h.phase < fragNoSplit.phases.length), "1500B / MTU 1500 hop phase indices must stay within phases array");
  verifyIpv4Reassembly(fragNoSplit, 1500, 1500);

  const ccRtoFirst = Scenarios.buildTcpCongestionProtocol({ algo: "reno", initSsthresh: 8, dupRound: 10, rtoRound: 5, totalRounds: 14 });
  for (let i = 1; i < ccRtoFirst.phases.length; i++) {
    assert(ccRtoFirst.phases[i].startHop >= ccRtoFirst.phases[i - 1].startHop, "TCP CC phases must remain chronologically sorted even when RTO precedes 3 Dup ACKs");
  }

  const trNorm = Scenarios.buildTracerouteProtocol({ firewallHop2: false });
  assert(trNorm.hops.length === 8, "Traceroute normal path has 8 steps (4 probe/reply pairs)");
  assert(trNorm.hops[0].ttl === 1 && trNorm.hops[2].ttl === 2 && trNorm.hops[4].ttl === 3 && trNorm.hops[6].ttl === 4, "Traceroute probes increment TTL 1..4");
  assert(trNorm.hops[1].bytes[23] === 1 && trNorm.hops[1].bytes[34] === 11 && trNorm.hops[1].bytes[35] === 0, "Hop 1 reply is ICMP Type 11 Code 0 (Time Exceeded)");
  assert(trNorm.hops[7].bytes[23] === 1 && trNorm.hops[7].bytes[34] === 3 && trNorm.hops[7].bytes[35] === 3, "Final target reply is ICMP Type 3 Code 3 (Port Unreachable)");
  assert(verifyL4Checksum(trNorm.hops[1].bytes) && verifyL4Checksum(trNorm.hops[7].bytes), "RFC 792 ICMP checksums must be valid");
  assert(trNorm.hops[1].bytes.length === 70, "ICMP Time Exceeded frame is 70 bytes (14 Eth + 20 IP + 8 ICMP + 28 quoted IPv4/UDP)");

  const trFw = Scenarios.buildTracerouteProtocol({ firewallHop2: true });
  assert(trFw.hops[3].dropped === true, "Firewall mode drops Hop 2 ICMP reply (* * *)");
  assert(trFw.hops[5].dropped === false && trFw.hops[7].dropped === false, "Hop 3 and Target replies still succeed past Hop 2 firewall");
}

// 9. Sweep ALL 23 scenarios: validate Ethernet EtherType (0x0800 or 0x0806) & Checksums on every frame!
{
  const all = Scenarios.createAllProtocols();
  const ids = Object.keys(all);
  assert(ids.length === 23, "Expected 23 total scenarios, got " + ids.length);
  let totalFrames = 0;
  for (const id of ids) {
    const proto = all[id];
    assert(Array.isArray(proto.hops) && proto.hops.length > 0, `${id} must have >= 1 hop`);
    for (const hop of proto.hops) {
      totalFrames++;
      assert(hop.phase >= 0 && hop.phase < proto.phases.length, `${id}#${hop.id} phase ${hop.phase} must be within 0..${proto.phases.length - 1}`);
      const et = (hop.bytes[12] << 8) | hop.bytes[13];
      assert(et === 0x0800 || et === 0x0806, `${id}#${hop.id} EtherType must be 0x0800 (IPv4) or 0x0806 (ARP)`);
      if (et === 0x0800) {
        assert(hop.bytes[14] === 0x45, `${id}#${hop.id} IPv4 Version/IHL must be 0x45`);
        assert(((hop.bytes[16] << 8) | hop.bytes[17]) === hop.bytes.length - 14, `${id}#${hop.id} IPv4 Total Length must match frame wire length`);
        assert(verifyIpv4Checksum(hop.bytes), `${id}#${hop.id} IPv4 checksum must be valid`);
        if (!hop.corrupted) {
          assert(verifyL4Checksum(hop.bytes), `${id}#${hop.id} L4 checksum must be valid`);
        }
      } else {
        assert(hop.bytes.length === 42, `${id}#${hop.id} ARP frame must be 42 bytes`);
      }
    }
  }
  assert(totalFrames >= 197, "Swept at least 197 wire-accurate frames across 23 scenarios");
}

// 10. TCP Sequence & Acknowledgment Byte-Stream Invariant across ALL non-CC TCP scenarios
{
  const all = Scenarios.createAllProtocols();
  for (const [id, proto] of Object.entries(all)) {
    if (id === "tcp-congestion") continue;
    const flows = {};
    for (const h of proto.hops) {
      const et = (h.bytes[12] << 8) | h.bytes[13];
      if (et !== 0x0800 || h.bytes[23] !== 6) continue;
      const sp = (h.bytes[34] << 8) | h.bytes[35];
      const dp = (h.bytes[36] << 8) | h.bytes[37];
      const seq = ((h.bytes[38] << 24) | (h.bytes[39] << 16) | (h.bytes[40] << 8) | h.bytes[41]) >>> 0;
      const ack = ((h.bytes[42] << 24) | (h.bytes[43] << 16) | (h.bytes[44] << 8) | h.bytes[45]) >>> 0;
      const flags = h.bytes[47];
      const payloadLen = h.bytes.length - 54;
      const synFin = ((flags & 0x02) ? 1 : 0) + ((flags & 0x01) ? 1 : 0);
      const nextSeq = seq + payloadLen + synFin;
      const pairKey = [sp, dp].sort((a, b) => a - b).join("-");
      if (!flows[pairKey]) flows[pairKey] = {};
      if ((flags & 0x10) && flows[pairKey][String(dp)] !== undefined) {
        assert(
          ack === flows[pairKey][String(dp)],
          `${id}#${h.id} (${h.badgeText}): TCP ack=${ack} must equal peer nextSeq=${flows[pairKey][String(dp)]}`
        );
      }
      if (!h.dropped && (flows[pairKey][String(sp)] === undefined || nextSeq > flows[pairKey][String(sp)])) {
        flows[pairKey][String(sp)] = nextSeq;
      }
    }
  }
  // Explicit transparent proxy assertions: Gateway MAC (DE:AD:BE:EF:00:01) & exact Ack=1067 (1001 + 66B GET)
  const th = all["cache-transparent-hit"];
  assert(th.hops[2].bytes.slice(0, 6).every((b, i) => b === Wire.MACS.ROUTER_LAN[i]), "Transparent Cache HIT Hop 3 Dst MAC must be Default Gateway MAC");
  const thAck = ((th.hops[6].bytes[42] << 24) | (th.hops[6].bytes[43] << 16) | (th.hops[6].bytes[44] << 8) | th.hops[6].bytes[45]) >>> 0;
  assert(thAck === 1067, "Transparent Cache HIT Hop 7 200 OK Ack must be 1067 (1001 + 66B GET), got " + thAck);

  // Explicit ARP TTL & simulated/representative payload labeling assertions
  assert(all["url-journey"].hops[0].ttl === null && all["url-journey"].hops[1].ttl === null, "ARP frames have no IPv4 TTL (ttl === null)");
  assert(all["l2-arp"].hops[0].ttl === null && all["l2-arp"].hops[1].ttl === null, "L2 ARP scenario frames have ttl === null");
  for (const idx of [8, 9, 10, 11]) {
    const l7 = all["url-journey"].hops[idx].layers.find(l => l.id === "data");
    assert(l7 && l7.simulated === true && l7.name.includes("Simulated Payload"), `url-journey Hop #${idx + 1} TLS/HTTPS layer must be labeled Simulated Payload`);
  }
  for (const simId of ["tls-handshake", "l2-dhcp", "l3-ospf-ls", "l3-rip-dv", "l3-bgp-path"]) {
    for (const h of all[simId].hops) {
      const l7 = h.layers.find(l => l.id === "data");
      assert(l7 && l7.simulated === true && l7.name.includes("Simulated Payload"), `${simId} Hop #${h.id} must be labeled Simulated Payload`);
    }
  }
  for (const h of all["tcp-congestion"].hops) {
    const l7 = h.layers.find(l => l.id === "data");
    assert(l7 && l7.simulated === true && l7.badgeLabel === "Representative Sample", `tcp-congestion RTT #${h.id} must be labeled Representative Sample`);
  }
}

if (typeof print === "function") {
  print("All " + passed + " Wire & Scenario assertions passed!");
} else {
  console.log("All " + passed + " Wire & Scenario assertions passed!");
}
