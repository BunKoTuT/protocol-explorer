/* =============================================================================
   Protocol Explorer — Standard Libpcap (.pcap) Binary Encoder
   Produces Wireshark-compatible PCAP files (magic 0xa1b2c3d4, v2.4, LINKTYPE_ETHERNET=1)
   from raw Ethernet II byte arrays.
   ============================================================================= */
(function (root) {
  const PCAP_MAGIC = 0xa1b2c3d4;
  const PCAP_VERSION_MAJOR = 2;
  const PCAP_VERSION_MINOR = 4;
  const PCAP_SNAPLEN = 65535;
  const LINKTYPE_ETHERNET = 1;

  /**
   * Assemble a complete libpcap binary buffer from an array of frame byte arrays.
   * @param {Array<Array<number>|Uint8Array>} frames - Raw Ethernet II frame byte arrays.
   * @param {Object} [options]
   * @param {number} [options.startSec] - Initial Unix timestamp in seconds.
   * @param {number} [options.stepUsec=12500] - Microseconds added between consecutive packets.
   * @returns {Uint8Array} Valid .pcap binary bytes ready for Blob download or disk write.
   */
  function buildPcapBytes(frames, options) {
    const opts = options || {};
    const list = Array.isArray(frames) ? frames : [];
    const startSec = typeof opts.startSec === "number"
      ? Math.floor(opts.startSec)
      : Math.floor(Date.now() / 1000);
    const stepUsec = typeof opts.stepUsec === "number" ? opts.stepUsec : 12500;

    let payloadTotal = 0;
    for (let i = 0; i < list.length; i++) {
      payloadTotal += 16 + list[i].length;
    }

    const buf = new ArrayBuffer(24 + payloadTotal);
    const view = new DataView(buf);
    const out = new Uint8Array(buf);

    // 24-byte Global Header (Little-Endian)
    view.setUint32(0, PCAP_MAGIC, true);
    view.setUint16(4, PCAP_VERSION_MAJOR, true);
    view.setUint16(6, PCAP_VERSION_MINOR, true);
    view.setInt32(8, 0, true);               // thiszone (GMT)
    view.setUint32(12, 0, true);             // sigfigs
    view.setUint32(16, PCAP_SNAPLEN, true);  // snaplen
    view.setUint32(20, LINKTYPE_ETHERNET, true);

    // 16-byte Packet Header + raw Ethernet bytes per frame
    let offset = 24;
    for (let i = 0; i < list.length; i++) {
      const frame = list[i];
      const totalUsec = i * stepUsec;
      const tsSec = startSec + Math.floor(totalUsec / 1000000);
      const tsUsec = totalUsec % 1000000;
      const len = frame.length;

      view.setUint32(offset, tsSec >>> 0, true);
      view.setUint32(offset + 4, tsUsec >>> 0, true);
      view.setUint32(offset + 8, len >>> 0, true);
      view.setUint32(offset + 12, len >>> 0, true);
      offset += 16;

      for (let b = 0; b < len; b++) {
        out[offset + b] = frame[b] & 0xff;
      }
      offset += len;
    }

    return out;
  }

  /**
   * Select frames from a single capture point so multi-hop visual animations do not
   * emit duplicate copies of the same packet into Wireshark (which would trigger
   * false [TCP Retransmission] / [TCP Dup ACK] warnings).
   *
   * @param {Object} proto - Scenario object ({ id, topology, hops }).
   * @param {Object} [opts]
   * @param {number} [opts.mutatedIndex] - Optional hop index with live bit-flips.
   * @param {Array<number>} [opts.mutatedBytes] - Live mutated bytes for mutatedIndex.
   * @returns {{ indices: number[], frames: Array<Array<number>>, capturePoint: string }}
   */
  function selectPcapFrames(proto, opts) {
    const hops = (proto && Array.isArray(proto.hops)) ? proto.hops : [];
    const options = opts || {};
    const id = proto ? proto.id : "";
    const topo = proto ? proto.topology : "";

    let indices = [];
    let capturePoint = "Single Capture Point";

    if (id === "udp-corrupt") {
      // Server NIC sees both Packet #1 (valid) and Packet #2 (corrupted in transit) once each
      indices = hops.map((h, i) => (h.fromCol === 3 || h.toCol === 3) ? i : -1).filter(i => i >= 0);
      capturePoint = "Server NIC";
    } else if (topo === "4node") {
      // Client NIC sees every sent & received segment once (zero multi-hop duplicates)
      indices = hops.map((h, i) => (h.fromCol === 0 || h.toCol === 0) ? i : -1).filter(i => i >= 0);
      capturePoint = "Client NIC";
    } else if (topo === "cache") {
      // Client NIC sees Client↔DNS and Client↔Proxy cleanly without repeated multi-hop WAN copies
      indices = hops.map((h, i) => (h.fromCol === 0 || h.toCol === 0) ? i : -1).filter(i => i >= 0);
      capturePoint = "Client NIC";
    } else if (id === "l3-ipv4-frag") {
      // Receiver NIC receives the post-router fragments so Wireshark reassembles them cleanly
      indices = hops.map((h, i) => (h.toCol === 2) ? i : -1).filter(i => i >= 0);
      capturePoint = "Receiver NIC (Fragments)";
    } else if (id === "l2-switch-learning") {
      // Host A NIC avoids exporting duplicate switch flood copies across ports
      indices = hops.map((h, i) => (h.fromCol === 0 || h.toCol === 0) ? i : -1).filter(i => i >= 0);
      capturePoint = "Host A NIC";
    } else if (id === "l3-traceroute") {
      // Host NIC sees every probe sent + every ICMP reply that wasn't dropped by a firewall
      indices = hops.map((h, i) => (!h.dropped) ? i : -1).filter(i => i >= 0);
      capturePoint = "Client NIC";
    } else if (id === "tcp-congestion") {
      indices = hops.map((_, i) => i);
      capturePoint = "Representative Samples";
    } else {
      indices = hops.map((_, i) => i);
      capturePoint = "Capture";
    }

    // If the user applied a live bit-flip on a hop outside the default capture point,
    // include its mutated bytes so their live Bit-Flip Lab experiment always appears in Wireshark.
    const hasMutation = typeof options.mutatedIndex === "number" && Array.isArray(options.mutatedBytes);
    if (hasMutation && !indices.includes(options.mutatedIndex) && options.mutatedIndex >= 0 && options.mutatedIndex < hops.length) {
      indices = [...indices, options.mutatedIndex].sort((a, b) => a - b);
    }

    const frames = indices.map(idx =>
      (hasMutation && idx === options.mutatedIndex) ? options.mutatedBytes : hops[idx].bytes
    );

    return { indices, frames, capturePoint };
  }

  root.buildPcapBytes = buildPcapBytes;
  root.selectPcapFrames = selectPcapFrames;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { buildPcapBytes, selectPcapFrames };
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
