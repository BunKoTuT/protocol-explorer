/* =============================================================================
   Unit Tests for Wire Encoders (js/wire.js) & All 17 Scenarios (js/scenarios.js)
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
  const protoNum = bytes[23];
  const l4 = bytes.slice(34);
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

// 6. Sweep ALL 17 scenarios: validate Ethernet EtherType, IPv4 IHL, and Checksums on every frame!
{
  const all = Scenarios.createAllProtocols();
  const ids = Object.keys(all);
  assert(ids.length === 17, "Expected 17 total scenarios, got " + ids.length);
  let totalFrames = 0;
  for (const id of ids) {
    const proto = all[id];
    assert(Array.isArray(proto.hops) && proto.hops.length > 0, `${id} must have >= 1 hop`);
    for (const hop of proto.hops) {
      totalFrames++;
      assert(hop.bytes[12] === 0x08 && hop.bytes[13] === 0x00, `${id}#${hop.id} EtherType must be 0x0800`);
      assert(hop.bytes[14] === 0x45, `${id}#${hop.id} IPv4 Version/IHL must be 0x45`);
      assert(verifyIpv4Checksum(hop.bytes), `${id}#${hop.id} IPv4 checksum must be valid`);
      if (!hop.corrupted) {
        assert(verifyL4Checksum(hop.bytes), `${id}#${hop.id} L4 checksum must be valid`);
      }
    }
  }
  assert(totalFrames >= 160, "Swept at least 160 wire-accurate frames across 17 scenarios");
}

if (typeof print === "function") {
  print("All " + passed + " Wire & Scenario assertions passed!");
} else {
  console.log("All " + passed + " Wire & Scenario assertions passed!");
}
