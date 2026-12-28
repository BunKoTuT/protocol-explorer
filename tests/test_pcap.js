/* =============================================================================
   Unit Tests for Protocol Explorer PCAP Binary Encoder (js/pcap.js)
   Runs under both Node.js (`node tests/test_pcap.js`) and macOS JSC (`jsc tests/test_pcap.js`)
   ============================================================================= */
if (typeof load === "function") {
  load("js/pcap.js");
  load("js/wire.js");
  load("js/routing.js");
  load("js/scenarios.js");
} else if (typeof require === "function") {
  const pcapMod = require("../js/pcap.js");
  globalThis.buildPcapBytes = pcapMod.buildPcapBytes;
  globalThis.selectPcapFrames = pcapMod.selectPcapFrames;
  globalThis.Wire = require("../js/wire.js");
  globalThis.RoutingEngine = require("../js/routing.js");
  globalThis.Scenarios = require("../js/scenarios.js");
}

let passed = 0;
function assert(cond, msg) {
  if (!cond) throw new Error("Assertion failed: " + msg);
  passed++;
}

// Test 1: Empty capture produces valid 24-byte global header
{
  const bytes = buildPcapBytes([], { startSec: 1700000000 });
  const dv = new DataView(bytes.buffer);
  assert(bytes.length === 24, "Empty PCAP should be exactly 24 bytes");
  assert(dv.getUint32(0, true) === 0xa1b2c3d4, "Magic number must be 0xa1b2c3d4 (LE)");
  assert(dv.getUint16(4, true) === 2, "Version major must be 2");
  assert(dv.getUint16(6, true) === 4, "Version minor must be 4");
  assert(dv.getUint32(16, true) === 65535, "Snaplen must be 65535");
  assert(dv.getUint32(20, true) === 1, "Link type must be 1 (LINKTYPE_ETHERNET)");
}

// Test 2: Multi-frame capture preserves exact bytes, lengths, and microsecond rollover
{
  const f1 = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33, 0x08, 0x00]);
  const f2 = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xfe, 0x08, 0x00, 0x45, 0x00];
  const bytes = buildPcapBytes([f1, f2], { startSec: 1700000000, stepUsec: 1250000 });
  const dv = new DataView(bytes.buffer);

  assert(bytes.length === 24 + (16 + f1.length) + (16 + f2.length), "Total PCAP byte length must match headers + payloads");
  assert(dv.getUint32(24, true) === 1700000000, "Frame 1 ts_sec");
  assert(dv.getUint32(28, true) === 0, "Frame 1 ts_usec");
  assert(dv.getUint32(32, true) === f1.length, "Frame 1 incl_len");
  assert(dv.getUint32(36, true) === f1.length, "Frame 1 orig_len");
  assert(bytes[40] === 0xde && bytes[40 + 12] === 0x08 && bytes[40 + 13] === 0x00, "Frame 1 Ethernet header preserved");

  const off2 = 24 + 16 + f1.length;
  assert(dv.getUint32(off2, true) === 1700000001, "Frame 2 ts_sec should roll over");
  assert(dv.getUint32(off2 + 4, true) === 250000, "Frame 2 ts_usec should be 250000");
  assert(dv.getUint32(off2 + 8, true) === f2.length, "Frame 2 incl_len");
  assert(dv.getUint32(off2 + 12, true) === f2.length, "Frame 2 orig_len");
  assert(bytes[off2 + 16 + 14] === 0x45, "Frame 2 IPv4 byte preserved");
}

// Test 3: End-to-end single-capture-point PCAP export (no repeated multi-hop frames in Wireshark!)
{
  const all = Scenarios.createAllProtocols();
  const hs = all["tcp-handshake"];
  const hsSel = selectPcapFrames(hs);
  assert(hsSel.frames.length === 3, "TCP Handshake PCAP exports 3 unique Client NIC frames (SYN, SYN-ACK, ACK)");
  const pcap = buildPcapBytes(hsSel.frames, { startSec: 1700000000 });
  const expectedLen = 24 + hsSel.frames.reduce((acc, f) => acc + 16 + f.length, 0);
  assert(pcap.length === expectedLen, "End-to-end TCP Handshake PCAP length matches all 3 Client NIC frames");

  assert(selectPcapFrames(all["tcp-teardown"]).frames.length === 4, "TCP Teardown PCAP exports 4 unique Client NIC frames");
  assert(selectPcapFrames(all["tcp-retransmit"]).frames.length === 5, "TCP Retransmit PCAP exports 5 Client NIC frames (1 real retransmit, 0 multi-hop duplicates)");
  assert(selectPcapFrames(all["tls-handshake"]).frames.length === 3, "TLS 1.3 PCAP exports 3 unique Client NIC frames");
  assert(selectPcapFrames(all["udp-exchange"]).frames.length === 2, "UDP Exchange PCAP exports 2 unique Client NIC frames");
  assert(selectPcapFrames(all["udp-loss"]).frames.length === 3, "UDP Loss PCAP exports 3 unique Client NIC frames");

  const ucSel = selectPcapFrames(all["udp-corrupt"]);
  assert(ucSel.frames.length === 2 && ucSel.capturePoint === "Server NIC", "UDP Corrupt PCAP exports 2 unique Server NIC frames (1 valid, 1 bad checksum)");
  assert(selectPcapFrames(all["cache-explicit-miss"]).frames.length === 5, "Explicit Cache MISS exports 5 Client NIC frames (zero duplicate WAN hops)");
  assert(selectPcapFrames(all["cache-transparent-miss"]).frames.length === 7, "Transparent Cache MISS exports 7 Client NIC frames (zero duplicate WAN hops)");
  assert(selectPcapFrames(all["l3-ipv4-frag"]).frames.length === 3, "IPv4 Fragmentation (4000B/MTU 1500) exports 3 Receiver NIC fragments ready for Wireshark reassembly");
  assert(selectPcapFrames(all["l2-arp"]).frames.length === 3, "ARP exports 3 unique frames (1 broadcast, 1 reply, 1 ICMP Echo)");
}

if (typeof print === "function") {
  print("All " + passed + " PCAP assertions passed!");
} else {
  console.log("All " + passed + " PCAP assertions passed!");
}
