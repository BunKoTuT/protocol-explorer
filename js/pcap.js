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

  root.buildPcapBytes = buildPcapBytes;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { buildPcapBytes };
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
