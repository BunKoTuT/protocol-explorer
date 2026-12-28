/* =============================================================================
   Protocol Explorer — UI Controller, SVG Renderers & Interactive Labs
   Modular stack:
     js/wire.js      -> Ethernet/IPv4/TCP/UDP/DNS/HTTP binary builders & RFC 1071 checksums
     js/pcap.js      -> Wireshark-compatible libpcap (.pcap) binary encoder
     js/routing.js   -> L3 Control Plane algorithms (OSPF Dijkstra, RIP, BGP)
     js/scenarios.js -> All 17 protocol scenarios & interactive lab builders
     app.js          -> State store, SVG renderers, Bit-Flip Inspector & UX layer
   ============================================================================= */
(() => {
    const { u16Bytes, toHex, onesComplementChecksum } = Wire;
    const {
      switchConfig, ospfConfig, ripConfig, bgpConfig, fragConfig, traceConfig, ccConfig,
      buildSwitchLearningProtocol, buildOspfProtocol, buildRipProtocol, buildBgpProtocol,
      buildIpv4FragProtocol, buildTracerouteProtocol, buildTcpCongestionProtocol,
      createAllProtocols
    } = Scenarios;

    const PROTOCOLS = createAllProtocols();
    /* =========================================================================
       3. CENTRAL DETERMINISTIC STATE STORE
       ========================================================================= */
    const HOP_DURATION_MS = 2200;
    const TRAVEL_END = 0.86; // Packet completes 100% arrival at 86%, then briefly settles at destination before advancing

    function getHopDurationMs(proto, hop) {
      if (!proto || !hop) return HOP_DURATION_MS;
      let segCount = 1;
      if (proto.topology === "l2-lan" && proto.l2Data && hop.l2Step) {
        const path = computeBfsPath(proto.l2Data.nodes, proto.l2Data.edges, hop.l2Step.from, hop.l2Step.to);
        segCount = Math.max(1, path.length - 1);
      }
      // Keep per-link speed consistent on multi-hop flights (e.g. URL Journey 3-link or Traceroute 4-link)
      return HOP_DURATION_MS * (1 + (segCount - 1) * 0.42);
    }

    const state = {
      protocolId: "url-journey",
      hopIndex: 0,
      progress: 0,
      isPlaying: false,
      speed: 1,
      selectedHopIndex: 0,
      lockedRange: null,
      hoveredRange: null,
      collapsedLayers: {},
      bitFlipMode: false,
      flippedBytes: {},
      predictAnswers: {},
      viewMode: "3d"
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
      viewModeSeg: document.getElementById("view-mode-seg"),
      btnView3d: document.getElementById("btn-view-3d"),
      btnView2d: document.getElementById("btn-view-2d"),
      stage3dWrap: document.getElementById("stage-3d-wrap"),
      stage3dViewport: document.getElementById("stage-3d-viewport"),
      stage3dLabels: document.getElementById("stage-3d-labels"),
      stage3dPill: document.getElementById("stage-3d-pill"),
      stage3dLinkHud: document.getElementById("stage-3d-link-hud"),
      stage3dStatus: document.getElementById("stage-3d-status"),
      stage3dSide: document.getElementById("stage-3d-side"),
      stage3dSideSvg: document.getElementById("stage-3d-side-svg"),
      stageScrollCue: document.getElementById("stage-scroll-cue"),
      camZoomOut: document.getElementById("cam-zoom-out"),
      camZoomIn: document.getElementById("cam-zoom-in"),
      camRotLeft: document.getElementById("cam-rot-left"),
      camRotRight: document.getElementById("cam-rot-right"),
      camReset: document.getElementById("cam-reset"),
      camLabels: document.getElementById("cam-labels"),
      btnLabGuide: document.getElementById("btn-lab-guide"),
      labGuidePanel: document.getElementById("lab-guide-panel"),
      btnGuideClose: document.getElementById("btn-guide-close"),
      guideWhatText: document.getElementById("guide-what-text"),
      guideTakeaway: document.getElementById("guide-takeaway"),
      guideStepsList: document.getElementById("guide-steps-list"),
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
      labSwitchBar: document.getElementById("lab-switch-bar"),
      swModeCold: document.getElementById("sw-mode-cold"),
      swModeWarm: document.getElementById("sw-mode-warm"),
      labFragBar: document.getElementById("lab-frag-bar"),
      fragSizeSelect: document.getElementById("frag-size-select"),
      fragMtu1500: document.getElementById("frag-mtu-1500"),
      fragMtu1000: document.getElementById("frag-mtu-1000"),
      fragMtu576: document.getElementById("frag-mtu-576"),
      labTraceBar: document.getElementById("lab-trace-bar"),
      traceModeNormal: document.getElementById("trace-mode-normal"),
      traceModeFw: document.getElementById("trace-mode-fw"),
      ospfSrcSelect: document.getElementById("ospf-src-select"),
      ospfPresetClassic: document.getElementById("ospf-preset-classic"),
      ospfPresetCongested: document.getElementById("ospf-preset-congested"),
      ospfPresetFail: document.getElementById("ospf-preset-fail"),
      ripModeStd: document.getElementById("rip-mode-std"),
      ripModePr: document.getElementById("rip-mode-pr"),
      bgpPolicyShortest: document.getElementById("bgp-policy-shortest"),
      bgpPolicyLp: document.getElementById("bgp-policy-lp"),
      topoL3Routing: document.getElementById("topo-l3-routing"),
      networkSvg: document.getElementById("network-svg"),
      svgBgRect: document.getElementById("svg-bg-rect"),
      rtLeftBg: document.getElementById("rt-left-bg"),
      rtRightPanel: document.getElementById("rt-right-panel"),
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
      packetAnchorDot: document.getElementById("packet-anchor-dot"),
      packetStem: document.getElementById("packet-stem"),
      packetPillGroup: document.getElementById("packet-pill-group"),
      packetPillBg: document.getElementById("packet-pill-bg"),
      packetPillText: document.getElementById("packet-pill-text"),
      dropMarker: document.getElementById("drop-marker"),
      dropMarkerText: document.getElementById("drop-marker-text"),

      narrativePill: document.getElementById("narrative-step-pill"),
      narrativeTitle: document.getElementById("narrative-title"),
      narrativeDesc: document.getElementById("narrative-desc"),
      predictBox: document.getElementById("predict-box"),
      predictQuestion: document.getElementById("predict-question"),
      predictOptions: document.getElementById("predict-options"),
      predictFeedback: document.getElementById("predict-feedback"),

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
      ],
      "l2-lan": [
        { fwd: document.getElementById("rt-link-0-fwd"), rev: document.getElementById("rt-link-0-rev"), label: "L2 Ethernet LAN", nodes: [] }
      ]
    };

    /* =========================================================================
       5. RESPONSIVE PORTRAIT LAYOUT, 3D DIORAMA BRIDGE & LIVE DEVICE STATES
       ========================================================================= */
    const mobileMQ = window.matchMedia ? window.matchMedia("(max-width: 760px)") : { matches: false };
    const isMobileStage = () => !!mobileMQ.matches;

    let stage3dInstance = null;
    let stage3dAvailable = typeof Stage3D !== "undefined" && typeof Stage3D.createStage3D === "function";

    function supports3D(proto) {
      return stage3dAvailable && proto && proto.topology !== "tcp-cc";
    }

    function is3DActive(proto = getProto()) {
      return state.viewMode === "3d" && supports3D(proto);
    }

    function infer3DKind(id, role, isSwitch) {
      if (isSwitch || /switch/i.test(id)) return "switch";
      if (/browser|client|host|mac|sender|new host/i.test(id)) return "laptop";
      if (/internet|backbone/i.test(id)) return "cloud";
      if (/router|gateway|nat|^r[1-9]|^[uvwxyz]$/i.test(id)) return "router";
      return "server";
    }

    function computeBfsPath(nodes, edges, fromId, toId) {
      const adj = {};
      nodes.forEach(n => { adj[n.id] = []; });
      edges.forEach(e => {
        if (adj[e.u]) adj[e.u].push(e.v);
        if (adj[e.v]) adj[e.v].push(e.u);
      });
      const q = [[fromId]];
      const seen = new Set([fromId]);
      while (q.length) {
        const cur = q.shift();
        const last = cur[cur.length - 1];
        if (last === toId) return cur;
        for (const nxt of (adj[last] || [])) {
          if (!seen.has(nxt)) { seen.add(nxt); q.push([...cur, nxt]); }
        }
      }
      return [fromId, toId];
    }

    function readSvgBadge(prefix, idx) {
      const txtEl = document.getElementById(`${prefix}-badge-${idx}-txt`);
      const bgEl  = document.getElementById(`${prefix}-badge-${idx}-bg`);
      if (!txtEl) return null;
      const stroke = bgEl ? (bgEl.getAttribute("stroke") || "") : "";
      const theme = stroke.includes("34d399") ? "emerald"
        : stroke.includes("f59e0b") ? "amber"
        : stroke.includes("fb7185") || stroke.includes("f43f5e") ? "rose"
        : stroke.includes("c084fc") ? "purple"
        : stroke.includes("2dd4bf") ? "teal"
        : stroke.includes("475569") ? "idle" : "blue";
      return { text: txtEl.textContent, theme };
    }

    function build3DSceneDescriptor(proto, hop) {
      const base = {
        activeColor: hop.phaseColor,
        progress: state.progress,
        pillText: hop.pillText,
        dropped: !!hop.dropped,
        dropAt: hop.dropAt || 0.55,
        dropReason: hop.dropReason || "DROPPED",
        corrupted: !!hop.corrupted,
        hasSidePanel: false,
        sptPairs: [],
        nodeBadges: {}
      };

      if (proto.topology === "4node") {
        const isUdp = proto.transportMode === "udp";
        const nodes = [
          { id: "0", label: "Client", sub: isUdp ? "192.168.1.42:54321" : "192.168.1.42:51234", kind: "laptop", color: "#38bdf8", x: -5.4, z: 0.7 },
          { id: "1", label: "Router (NAT)", sub: "203.0.113.5", kind: "router", color: "#fbbf24", x: -1.8, z: -0.7 },
          { id: "2", label: "Internet", sub: "Transit ASNs", kind: "cloud", color: "#818cf8", x: 1.8, z: 0.7 },
          { id: "3", label: isUdp ? "UDP Server" : "HTTPS Server", sub: isUdp ? "93.184.216.34:5000" : "93.184.216.34:443", kind: "server", color: "#34d399", x: 5.4, z: -0.7 }
        ];
        const edges = [{ u: "0", v: "1" }, { u: "1", v: "2" }, { u: "2", v: "3" }];
        const nodeBadges = {};
        for (let i = 0; i < 4; i++) {
          const b = readSvgBadge("t4", i);
          if (b) nodeBadges[String(i)] = b;
        }
        return { ...base, sceneKey: `4node:${isUdp ? "udp" : "tcp"}`, nodes, edges, routeNodeIds: [String(hop.fromCol), String(hop.toCol)], nodeBadges };
      }

      if (proto.topology === "dns") {
        const isIter = proto.dnsMode === "iterated";
        const nodes = [
          { id: "0", label: "Host", sub: "128.122.10.25", kind: "laptop", color: "#38bdf8", x: -5.6, z: 0.4 },
          { id: "1", label: "Local DNS", sub: "128.122.1.53", kind: "server", color: "#fb7185", x: -1.6, z: 0.4 },
          { id: "2", label: "Root DNS", sub: "198.41.0.4", kind: "server", color: "#f59e0b", x: 2.6, z: -2.5 },
          { id: "3", label: ".edu TLD DNS", sub: "192.5.6.30", kind: "server", color: "#c084fc", x: 5.4, z: 0.2 },
          { id: "4", label: "Auth DNS", sub: "128.119.240.1", kind: "server", color: "#34d399", x: 2.6, z: 2.7 }
        ];
        const edges = isIter
          ? [{ u: "0", v: "1" }, { u: "1", v: "2" }, { u: "1", v: "3" }, { u: "1", v: "4" }]
          : [{ u: "0", v: "1" }, { u: "1", v: "2" }, { u: "2", v: "3" }, { u: "3", v: "4" }];
        const nodeBadges = {};
        for (let i = 0; i < 5; i++) {
          const b = readSvgBadge("td", i);
          if (b) nodeBadges[String(i)] = b;
        }
        return { ...base, sceneKey: `dns:${proto.dnsMode}`, nodes, edges, routeNodeIds: [String(hop.fromCol), String(hop.toCol)], nodeBadges };
      }

      if (proto.topology === "cache") {
        const dimSet = new Set(proto.dimmedNodes || []);
        const isExp = proto.cacheMode === "explicit";
        const nodes = [
          { id: "0", label: "Client", sub: "192.168.1.42", kind: "laptop", color: "#38bdf8", x: -6.8, z: 0.6, labelPos: "below", dimmed: dimSet.has(0) },
          { id: "1", label: "Local Cache", sub: isExp ? "192.168.1.10:8080" : "192.168.1.10", kind: "server", color: "#2dd4bf", x: -3.2, z: -1.8, labelPos: "above", dimmed: dimSet.has(1) },
          { id: "2", label: "Local DNS", sub: "192.168.1.53", kind: "server", color: "#fb7185", x: -3.2, z: 2.5, labelPos: "below", dimmed: dimSet.has(2) },
          { id: "3", label: "Router (NAT)", sub: "203.0.113.5", kind: "router", color: "#f59e0b", x: 0.4, z: 0.5, labelPos: "below", dimmed: dimSet.has(3) },
          { id: "4", label: "Internet", sub: "Transit ASNs", kind: "cloud", color: "#818cf8", x: 3.6, z: -1.6, labelPos: "above", dimmed: dimSet.has(4) },
          { id: "5", label: "Origin", sub: "93.184.216.34:80", kind: "server", color: "#fbbf24", x: 6.8, z: 0.6, labelPos: "below", dimmed: dimSet.has(5) }
        ];
        const edges = [
          { u: "0", v: "1" },
          isExp ? { u: "1", v: "2" } : { u: "0", v: "2" },
          { u: "1", v: "3" }, { u: "3", v: "4" }, { u: "4", v: "5" }
        ];
        const nodeBadges = {};
        for (let i = 0; i < 6; i++) {
          const b = readSvgBadge("tc", i);
          if (b) nodeBadges[String(i)] = b;
        }
        return { ...base, sceneKey: `cache:${proto.id}`, nodes, edges, routeNodeIds: [String(hop.fromCol), String(hop.toCol)], nodeBadges };
      }

      if (proto.topology === "l2-lan") {
        const data = proto.l2Data;
        const st = hop.l2Step;
        const nodes = data.nodes.map(n => ({
          id: n.id,
          label: n.id,
          sub: n.role,
          kind: infer3DKind(n.id, n.role, n.isSwitch),
          color: n.color,
          x: Number(((n.x - 365) / 50).toFixed(2)),
          z: Number(((n.y - 132) / 28).toFixed(2))
        }));
        const edges = data.edges.map(e => ({ u: e.u, v: e.v }));
        const routeNodeIds = computeBfsPath(nodes, edges, st.from, st.to);
        return { ...base, sceneKey: `l2:${proto.id}:${proto.subtitle}`, nodes, edges, routeNodeIds, hasSidePanel: true };
      }

      // l3-routing (OSPF / RIP / BGP)
      const data = proto.rtData;
      const st = hop.rtStep;
      const rawNodes = proto.rtMode === "ospf" ? data.graph.nodes : data.nodes;
      const rawEdges = proto.rtMode === "ospf" ? data.graph.edges : proto.rtMode === "rip" ? st.edges : data.edges;
      const nodes = rawNodes.map(n => ({
        id: n.id,
        label: proto.rtMode === "bgp" ? n.id : `Router ${n.id}`,
        sub: proto.rtMode === "bgp" ? (n.id === "AS4" ? "Origin AS" : n.id === "AS1" ? "Chooser AS" : "Transit AS") : n.ip.join("."),
        kind: proto.rtMode === "bgp" ? (n.id === "AS4" ? "server" : "cloud") : "router",
        color: proto.rtMode === "ospf" ? (n.id === data.source ? "#34d399" : "#38bdf8")
          : proto.rtMode === "rip" ? (n.id === "x" ? "#34d399" : "#38bdf8")
          : (n.id === "AS4" ? "#34d399" : n.id === "AS2" ? "#c084fc" : n.id === "AS3" ? "#fbbf24" : "#38bdf8"),
        x: Number(((n.x - 370) / 55).toFixed(2)),
        z: Number(((n.y - 150) / 33).toFixed(2))
      }));
      const edges = rawEdges.map(e => ({ u: e.u, v: e.v }));
      const sptPairs = proto.rtMode === "ospf"
        ? (st.sptEdges || []).map(k => k.replace("-", "|"))
        : proto.rtMode === "bgp" && state.hopIndex === proto.hops.length - 1
        ? (data.winner === "AS2" ? ["AS1|AS2", "AS2|AS5", "AS4|AS5"] : ["AS1|AS3", "AS3|AS4"])
        : [];
      const nodeBadges = {};
      if (proto.rtMode === "ospf") {
        rawNodes.forEach(n => {
          const d = st.dist[n.id] === Infinity ? "∞" : String(st.dist[n.id]);
          const isCur = n.id === st.current;
          const isVis = st.visited.includes(n.id);
          nodeBadges[n.id] = { text: `d = ${d}`, theme: isCur ? "amber" : isVis ? "emerald" : "idle" };
        });
      } else if (proto.rtMode === "rip") {
        rawNodes.forEach(n => {
          const dv = st.dv[n.id];
          nodeBadges[n.id] = { text: `D(x)=${dv.cost} (${dv.nh})`, theme: st.loopWarn && n.id !== "x" ? "rose" : n.id === "x" ? "emerald" : "blue" };
        });
      }
      return { ...base, sceneKey: `l3:${proto.id}:${proto.subtitle}`, nodes, edges, routeNodeIds: [st.from, st.to], sptPairs, nodeBadges, hasSidePanel: true };
    }

    function syncStageModeVisibility(proto = getProto()) {
      const can3D = supports3D(proto);
      const use3D = is3DActive(proto);
      if (el.viewModeSeg) el.viewModeSeg.hidden = !can3D;
      if (el.btnView3d) el.btnView3d.classList.toggle("active", use3D);
      if (el.btnView2d) el.btnView2d.classList.toggle("active", !use3D);
      if (el.stage3dWrap) {
        el.stage3dWrap.hidden = !use3D;
        el.stage3dWrap.style.display = use3D ? "" : "none";
      }
      // Note: SVGSVGElement does not map .hidden -> [hidden] attribute in Safari, so set display explicitly!
      if (el.networkSvg) {
        el.networkSvg.style.display = use3D ? "none" : "block";
      }
      if (el.stageScrollCue) {
        const isWide2dOnPhone = isMobileStage() && !use3D && proto.topology !== "l2-lan" && proto.topology !== "l3-routing";
        el.stageScrollCue.hidden = !isWide2dOnPhone;
      }
    }

    function setViewMode(mode, persist = true) {
      state.viewMode = mode === "3d" ? "3d" : "2d";
      if (persist) {
        try { localStorage.setItem("pe-view-mode", state.viewMode); } catch (_) {}
      }
      syncStageModeVisibility();
      renderSimulationViews();
      if (state.viewMode === "3d" && stage3dInstance) {
        requestAnimationFrame(() => stage3dInstance.resize());
      }
    }

    function ensureStage3DInstance() {
      if (stage3dInstance || !stage3dAvailable || !el.stage3dViewport) return stage3dInstance;
      stage3dInstance = Stage3D.createStage3D({
        viewportEl: el.stage3dViewport,
        labelsEl: el.stage3dLabels,
        stagePillEl: el.stage3dPill,
        linkHudEl: el.stage3dLinkHud,
        statusEl: el.stage3dStatus,
        onFallback: () => {
          stage3dAvailable = false;
          setViewMode("2d", false);
        }
      });
      return stage3dInstance;
    }

    function sync3DStage(proto, hop) {
      syncStageModeVisibility(proto);
      if (!is3DActive(proto)) return;
      const inst = ensureStage3DInstance();
      if (!inst) return;
      const desc = build3DSceneDescriptor(proto, hop);
      const prevFull = el.stage3dWrap.classList.contains("full-width");
      el.stage3dWrap.classList.toggle("full-width", !desc.hasSidePanel);
      el.stage3dSide.hidden = !desc.hasSidePanel;
      el.stage3dSide.style.display = desc.hasSidePanel ? "" : "none";
      if (desc.hasSidePanel && el.rtRightPanel && el.stage3dSideSvg) {
        el.stage3dSideSvg.innerHTML = el.rtRightPanel.innerHTML.replace(/\sid="[^"]+"/g, "");
      }
      inst.render(desc);
      if (prevFull !== !desc.hasSidePanel) {
        requestAnimationFrame(() => inst.resize());
      }
    }

    function getMobileNodePositions(nodes, modeKey) {
      const presets = {
        "url-journey": {
          "Browser":     { x: 195, y: 60 },
          "Local DNS":   { x: 96,  y: 144 },
          "Gateway NAT": { x: 294, y: 144 },
          "Internet":    { x: 195, y: 214 },
          "example.com": { x: 195, y: 280 }
        },
        "arp": {
          "Host A":    { x: 195, y: 68 },
          "L2 Switch": { x: 195, y: 152 },
          "Host B":    { x: 96,  y: 252 },
          "Gateway":   { x: 294, y: 252 }
        },
        "switch": {
          "Host A":    { x: 195, y: 68 },
          "L2 Switch": { x: 195, y: 152 },
          "Host B":    { x: 96,  y: 252 },
          "Host C":    { x: 294, y: 252 }
        },
        "dhcp": {
          "New Client":  { x: 195, y: 70 },
          "L2 Switch":   { x: 195, y: 164 },
          "DHCP Server": { x: 195, y: 262 }
        },
        "ipv4-frag": {
          "Sender":    { x: 195, y: 70 },
          "Router R1": { x: 195, y: 164 },
          "Receiver":  { x: 195, y: 262 }
        },
        "traceroute": {
          "Your Mac": { x: 102, y: 68 },
          "R1 Home":  { x: 288, y: 118 },
          "R2 ISP":   { x: 102, y: 170 },
          "R3 Core":  { x: 288, y: 220 },
          "Target":   { x: 195, y: 274 }
        },
        "ospf": {
          "u": { x: 195, y: 78 },
          "v": { x: 98,  y: 142 },
          "x": { x: 292, y: 142 },
          "w": { x: 98,  y: 222 },
          "y": { x: 292, y: 222 },
          "z": { x: 195, y: 286 }
        },
        "rip": {
          "x": { x: 195, y: 80 },
          "y": { x: 96,  y: 214 },
          "z": { x: 294, y: 214 }
        },
        "bgp": {
          "AS1": { x: 195, y: 70 },
          "AS2": { x: 98,  y: 138 },
          "AS3": { x: 292, y: 176 },
          "AS5": { x: 98,  y: 218 },
          "AS4": { x: 195, y: 278 }
        }
      };
      const map = presets[modeKey];
      return nodes.map(n => (map && map[n.id]) ? { ...n, x: map[n.id].x, y: map[n.id].y } : n);
    }

    function applyResponsiveSvgLayout(proto) {
      const mobile = isMobileStage();
      const isDynamic = proto.topology === "l2-lan" || proto.topology === "l3-routing";
      if (mobile && isDynamic) {
        el.networkSvg.setAttribute("viewBox", "0 0 390 622");
        el.networkSvg.classList.add("mobile-portrait");
        el.networkSvg.classList.remove("mobile-scroll");
        el.svgBgRect.setAttribute("width", "390");
        el.svgBgRect.setAttribute("height", "622");
        el.rtLeftBg.setAttribute("x", "8");
        el.rtLeftBg.setAttribute("y", "8");
        el.rtLeftBg.setAttribute("width", "374");
        el.rtLeftBg.setAttribute("height", "332");
        el.rtCanvasTitle.setAttribute("x", "20");
        el.rtCanvasTitle.setAttribute("y", "26");
        el.rtCanvasSub.setAttribute("x", "370");
        el.rtCanvasSub.setAttribute("y", "26");
        el.rtRightPanel.setAttribute("transform", "translate(-730, 342)");
      } else {
        el.networkSvg.setAttribute("viewBox", "0 0 1120 280");
        el.networkSvg.classList.remove("mobile-portrait");
        el.networkSvg.classList.toggle("mobile-scroll", mobile && !isDynamic);
        el.svgBgRect.setAttribute("width", "1120");
        el.svgBgRect.setAttribute("height", "280");
        el.rtLeftBg.setAttribute("x", "14");
        el.rtLeftBg.setAttribute("y", "10");
        el.rtLeftBg.setAttribute("width", "716");
        el.rtLeftBg.setAttribute("height", "260");
        el.rtCanvasTitle.setAttribute("x", "30");
        el.rtCanvasTitle.setAttribute("y", "30");
        el.rtCanvasSub.setAttribute("x", "714");
        el.rtCanvasSub.setAttribute("y", "30");
        el.rtRightPanel.setAttribute("transform", "");
      }
    }

    function renderL2LanStage() {
      const proto = getProto();
      const hop = proto.hops[state.hopIndex];
      const st = hop.l2Step;
      const mode = proto.l2Mode;
      const data = proto.l2Data;
      const mobile = isMobileStage();
      const dispNodes = mobile ? getMobileNodePositions(data.nodes, mode) : data.nodes;
      state.activeStageNodes = dispNodes.map(n => ({
        x: n.x, y: n.y, hw: n.isSwitch ? 48 : 58, hh: n.isSwitch ? 23 : 26
      }));
      const byId = Object.fromEntries(dispNodes.map(n => [n.id, n]));
      const bannerX = mobile ? 18 : 26;
      const bannerY = mobile ? 309 : 240;
      const bannerW = mobile ? 354 : 692;
      const bannerCx = bannerX + bannerW / 2;

      // Find exact multi-hop topology path from st.from -> st.to via BFS over data.edges
      const adj = {};
      dispNodes.forEach(n => { adj[n.id] = []; });
      data.edges.forEach(e => { adj[e.u].push(e.v); adj[e.v].push(e.u); });
      const queue = [[st.from]];
      const seen = new Set([st.from]);
      let routeNodes = [st.from, st.to];
      while (queue.length) {
        const curPath = queue.shift();
        const last = curPath[curPath.length - 1];
        if (last === st.to) { routeNodes = curPath; break; }
        for (const nxt of (adj[last] || [])) {
          if (!seen.has(nxt)) { seen.add(nxt); queue.push([...curPath, nxt]); }
        }
      }

      // Build polyline path along exact graph edges (or gentle arc for single-hop)
      let pathD = "";
      if (routeNodes.length === 2) {
        const pA = byId[routeNodes[0]], pB = byId[routeNodes[1]];
        const mx = (pA.x + pB.x) / 2, my = (pA.y + pB.y) / 2;
        const dx = pB.x - pA.x, dy = pB.y - pA.y;
        const dist = Math.hypot(dx, dy) || 1;
        const bend = pA.y === pB.y ? -14 : 0;
        const cx = mx - (dy / dist) * bend;
        const cy = my + (dx / dist) * bend;
        pathD = bend === 0
          ? `M ${pA.x} ${pA.y} L ${pB.x} ${pB.y}`
          : `M ${pA.x} ${pA.y} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${pB.x} ${pB.y}`;
      } else {
        pathD = routeNodes.map((id, i) => `${i === 0 ? "M" : "L"} ${byId[id].x} ${byId[id].y}`).join(" ");
      }
      TOPO_LINKS["l2-lan"][0].fwd.setAttribute("d", pathD);
      TOPO_LINKS["l2-lan"][0].rev.setAttribute("d", "");

      // Highlight every physical link traversed along routeNodes
      const activePairs = new Set();
      for (let i = 0; i < routeNodes.length - 1; i++) {
        activePairs.add(`${routeNodes[i]}|${routeNodes[i + 1]}`);
        activePairs.add(`${routeNodes[i + 1]}|${routeNodes[i]}`);
      }
      const routeNodeSet = new Set(routeNodes);

      // Draw LAN / End-to-End links
      el.rtEdges.innerHTML = data.edges.map(e => {
        const a = byId[e.u], b = byId[e.v];
        const emx = (a.x + b.x) / 2, emy = (a.y + b.y) / 2;
        const isActive = activePairs.has(`${e.u}|${e.v}`);
        const col = isActive ? hop.phaseColor : "#475569";
        return `
          <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${col}" stroke-width="${isActive ? 3.2 : 2}" stroke-dasharray="${isActive ? "" : "5 4"}" />
          <rect x="${(emx - 24).toFixed(1)}" y="${(emy - 9.5).toFixed(1)}" width="48" height="18" rx="4" fill="#0f172a" stroke="${col}" stroke-width="1" />
          <text x="${emx.toFixed(1)}" y="${(emy + 3.5).toFixed(1)}" text-anchor="middle" fill="${isActive ? hop.phaseColor : "#cbd5e1"}" font-size="9.2" font-weight="700" font-family="monospace">${e.port}</text>
        `;
      }).join("");

      // Draw LAN hosts & intermediate nodes
      el.rtNodes.innerHTML = dispNodes.map(n => {
        const isEndpoint = n.id === st.from || n.id === st.to;
        const isOnPath = routeNodeSet.has(n.id);
        if (n.isSwitch) {
          return `
            <g transform="translate(${n.x}, ${n.y})">
              <rect x="-48" y="-23" width="96" height="46" rx="10" fill="#0f172a" stroke="${isOnPath ? hop.phaseColor : n.color}" stroke-width="${isEndpoint ? 2.8 : isOnPath ? 2.4 : 1.8}" ${isEndpoint ? 'filter="url(#glow-active)"' : ""} />
              <text y="-2" text-anchor="middle" fill="#f8fafc" font-size="11.5" font-weight="800" font-family="monospace">${n.id}</text>
              <text y="13" text-anchor="middle" fill="#d8b4fe" font-size="9.5" font-weight="600" font-family="monospace">${n.role}</text>
            </g>
          `;
        }
        return `
          <g transform="translate(${n.x}, ${n.y})">
            <rect x="-58" y="-26" width="116" height="52" rx="11" fill="#0f172a" stroke="${isEndpoint ? hop.phaseColor : isOnPath ? n.color : n.color}" stroke-width="${isEndpoint ? 2.8 : isOnPath ? 2.3 : 1.8}" ${isEndpoint ? 'filter="url(#glow-active)"' : ""} />
            <text y="-7" text-anchor="middle" fill="#f8fafc" font-size="11.8" font-weight="800" font-family="monospace">${n.id}</text>
            <text y="6.5" text-anchor="middle" fill="${n.color}" font-size="9.8" font-weight="700" font-family="monospace">${n.role}</text>
            <text y="19" text-anchor="middle" fill="#94a3b8" font-size="8.8" font-weight="600" font-family="monospace">${n.mac}</text>
          </g>
        `;
      }).join("");

      if (mode === "url-journey") {
        el.rtCanvasTitle.textContent = mobile ? "https://example.com/ (L2→L7)" : "WHAT HAPPENS WHEN YOU TYPE https://example.com/?";
        el.rtCanvasSub.textContent = mobile ? `Step ${hop.id}/${proto.hops.length}` : `Step ${hop.id} of ${proto.hops.length} · Cold-Cache L2 → L7`;
        const stageNames = ["1. L2 ARP (0x0806)", "2. L7 DNS (UDP/53)", "3. L4 TCP + L3 NAT", "4. TLS 1.3 (1-RTT)", "5. HTTPS 200 OK"];
        const stageCols  = ["#f472b6", "#fb7185", "#38bdf8", "#c084fc", "#34d399"];
        const stageVals  = [st.summary.arp, st.summary.dns, st.summary.tcp, st.summary.tls, st.summary.http];
        el.rtExtra.innerHTML = `
          <rect x="${bannerX}" y="${bannerY}" width="${bannerW}" height="22" rx="6" fill="rgba(56,189,248,0.12)" stroke="${hop.phaseColor}" stroke-width="1" />
          <text x="${bannerCx}" y="${bannerY + 14.5}" text-anchor="middle" fill="#f1f5f9" font-size="9.8" font-weight="700" font-family="monospace">ACTIVE: ${stageNames[st.stage]} · ${hop.badgeText}</text>
        `;
        el.rtTableTitle.textContent = "FULL-STACK JOURNEY CHECKLIST";
        el.rtTableBadge.textContent = `STAGE ${st.stage + 1} / 5`;
        el.rtTableBody.innerHTML = stageNames.map((name, idx) => {
          const y = 44 + idx * 43;
          const done = idx < st.stage || (idx === 4 && hop.id === proto.hops.length);
          const active = idx === st.stage && !done;
          const borderCol = done ? "#34d399" : active ? stageCols[idx] : "#475569";
          const titleCol = done ? "#34d399" : active ? stageCols[idx] : "#cbd5e1";
          const valCol = done ? "#a7f3d0" : active ? "#ffffff" : "#94a3b8";
          const icon = done ? "✓" : active ? "▶" : "○";
          return `
            <rect x="758" y="${y}" width="334" height="35" rx="7" fill="${active ? "rgba(56,189,248,0.16)" : done ? "rgba(52,211,153,0.10)" : "rgba(15,23,42,0.72)"}" stroke="${borderCol}" stroke-width="${active ? 1.8 : 1.1}" />
            <text x="772" y="${y + 21.5}" fill="${titleCol}" font-size="11.5" font-weight="800" font-family="monospace">${icon} ${name}</text>
            <text x="1082" y="${y + 21.5}" text-anchor="end" fill="${valCol}" font-size="10" font-weight="700" font-family="monospace">${stageVals[idx]}</text>
          `;
        }).join("");
      } else if (mode === "arp") {
        el.rtCanvasTitle.textContent = mobile ? "L2 ARP (0x0806)" : "LAYER 2 LAN · ARP (RFC 826 · ETHERTYPE 0x0806)";
        el.rtCanvasSub.textContent = mobile ? `Step ${hop.id}/${proto.hops.length}` : "Broadcast FF:FF:FF:FF:FF:FF → Unicast Reply";
        el.rtExtra.innerHTML = `
          <rect x="${bannerX}" y="${bannerY}" width="${bannerW}" height="22" rx="6" fill="rgba(244,114,182,0.14)" stroke="#f472b6" stroke-width="1" />
          <text x="${bannerCx}" y="${bannerY + 14.5}" text-anchor="middle" fill="#fbcfe8" font-size="9.6" font-weight="700" font-family="monospace">${st.banner}</text>
        `;
        el.rtTableTitle.textContent = "ARP CACHE TABLE (IP → MAC)";
        el.rtTableBadge.textContent = `${st.arpTable.length} ENTRY`;
        let tbl = `
          <rect x="758" y="42" width="334" height="22" rx="5" fill="#151e31" />
          <text x="770" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">IP ADDRESS</text>
          <text x="872" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">MAC ADDRESS</text>
          <text x="1082" y="57" text-anchor="end" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">STATE</text>
        `;
        if (!st.arpTable.length) {
          tbl += `
            <rect x="758" y="76" width="334" height="44" rx="8" fill="rgba(15,23,42,0.55)" stroke="#334155" stroke-dasharray="4 3" />
            <text x="925" y="102" text-anchor="middle" fill="#64748b" font-size="10.5" font-family="monospace">(Host A ARP Cache Empty — Cache Miss!)</text>
          `;
        } else {
          st.arpTable.forEach((row, idx) => {
            const y = 74 + idx * 42;
            tbl += `
              <rect x="758" y="${y}" width="334" height="34" rx="7" fill="rgba(52,211,153,0.12)" stroke="#34d399" stroke-width="1.2" />
              <text x="770" y="${y + 21}" fill="#f8fafc" font-size="10.5" font-weight="700" font-family="monospace">${row.ip}</text>
              <text x="872" y="${y + 21}" fill="#38bdf8" font-size="9.8" font-weight="700" font-family="monospace">${row.mac}</text>
              <text x="1082" y="${y + 21}" text-anchor="end" fill="#34d399" font-size="9.5" font-weight="800" font-family="monospace">${row.state}</text>
            `;
          });
        }
        tbl += `
          <rect x="758" y="180" width="334" height="74" rx="7" fill="#0d1526" stroke="#24314a" stroke-width="1" />
          <text x="772" y="198" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">WHY ARP MATTERS (L2 ↔ L3 BRIDGE)</text>
          <text x="772" y="216" fill="#f9a8d4" font-size="9.8" font-weight="700" font-family="monospace">• EtherType 0x0806 (42B total frame)</text>
          <text x="772" y="232" fill="#94a3b8" font-size="9.5" font-family="monospace">• Request = Broadcast, Reply = Unicast</text>
          <text x="772" y="246" fill="#94a3b8" font-size="9.5" font-family="monospace">• Scope: Single LAN broadcast domain only</text>
        `;
        el.rtTableBody.innerHTML = tbl;
      } else if (mode === "dhcp") {
        const l = st.lease;
        el.rtCanvasTitle.textContent = mobile ? "DHCP DORA (UDP 68↔67)" : "DHCP DORA BOOTSTRAPPING · UDP PORTS 68 ↔ 67";
        el.rtCanvasSub.textContent = `State: ${l.state}`;
        el.rtExtra.innerHTML = `
          <rect x="${bannerX}" y="${bannerY}" width="${bannerW}" height="22" rx="6" fill="rgba(56,189,248,0.12)" stroke="${hop.phaseColor}" stroke-width="1" />
          <text x="${bannerCx}" y="${bannerY + 14.5}" text-anchor="middle" fill="#f1f5f9" font-size="9.5" font-weight="700" font-family="monospace">DORA: Discover → Offer → Request → ACK</text>
        `;
        el.rtTableTitle.textContent = "CLIENT INTERFACE & DHCP LEASE";
        el.rtTableBadge.textContent = l.state;
        const fields = [
          { k: "Lease State", v: l.state, c: hop.phaseColor },
          { k: "Assigned IP", v: l.ip, c: "#38bdf8" },
          { k: "Subnet Mask", v: l.mask, c: "#cbd5e1" },
          { k: "Default Gateway", v: l.gw, c: "#fbbf24" },
          { k: "Local DNS", v: l.dns, c: "#fb7185" },
          { k: "Lease TTL", v: l.ttl, c: "#34d399" }
        ];
        el.rtTableBody.innerHTML = fields.map((f, idx) => {
          const y = 44 + idx * 35;
          return `
            <rect x="758" y="${y}" width="334" height="29" rx="6" fill="rgba(15,23,42,0.65)" stroke="#1e293b" stroke-width="1" />
            <text x="772" y="${y + 18}" fill="#64748b" font-size="9.8" font-weight="700" font-family="monospace">${f.k}</text>
            <text x="1080" y="${y + 18}" text-anchor="end" fill="${f.c}" font-size="10.8" font-weight="800" font-family="monospace">${f.v}</text>
          `;
        }).join("");
      } else if (mode === "ipv4-frag") {
        el.rtCanvasTitle.textContent = mobile ? "IPv4 FRAGMENTATION (RFC 791)" : "IPv4 FRAGMENTATION & REASSEMBLY · RFC 791";
        el.rtCanvasSub.textContent = mobile ? `${st.origSize}B → MTU ${st.mtu}B` : `Orig ${st.origSize}B → Out MTU ${st.mtu}B (Max Data ${st.maxData}B/frag)`;
        const bannerText = st.currentFragIdx < 0
          ? `Orig ${st.origSize}B (ID=0x7777, DF=0) → Check MTU ${st.mtu}B`
          : st.fragments.length === 1
          ? `No Split Needed (${st.origSize}B ≤ MTU ${st.mtu}B) · Forwarded ✓`
          : st.reassembled
          ? `Frag #${st.fragments.length}/${st.fragments.length} (MF=0) → Reassembled ${st.origSize}B ✓`
          : `Frag #${st.currentFragIdx + 1}/${st.fragments.length}: ${st.fragments[st.currentFragIdx].totalLen}B · MF=1 · Off=${st.fragments[st.currentFragIdx].offsetUnits}`;
        el.rtExtra.innerHTML = `
          <rect x="${bannerX}" y="${bannerY}" width="${bannerW}" height="22" rx="6" fill="rgba(56,189,248,0.12)" stroke="${hop.phaseColor}" stroke-width="1" />
          <text x="${bannerCx}" y="${bannerY + 14.5}" text-anchor="middle" fill="#f1f5f9" font-size="9.4" font-weight="700" font-family="monospace">${bannerText}</text>
        `;
        el.rtTableTitle.textContent = "RFC 791 FRAGMENTATION TABLE (ID=0x7777)";
        el.rtTableBadge.textContent = `${st.fragments.length} FRAG${st.fragments.length > 1 ? "S" : ""}`;
        const rowH = st.fragments.length > 5 ? 19 : 26;
        let tbl = `
          <rect x="758" y="42" width="334" height="20" rx="5" fill="#151e31" />
          <text x="768" y="55.5" fill="#64748b" font-size="8.6" font-weight="700" font-family="monospace">#</text>
          <text x="794" y="55.5" fill="#64748b" font-size="8.6" font-weight="700" font-family="monospace">LEN</text>
          <text x="844" y="55.5" fill="#64748b" font-size="8.6" font-weight="700" font-family="monospace">DATA</text>
          <text x="900" y="55.5" fill="#64748b" font-size="8.6" font-weight="700" font-family="monospace">MF</text>
          <text x="936" y="55.5" fill="#64748b" font-size="8.6" font-weight="700" font-family="monospace">OFFSET</text>
          <text x="1084" y="55.5" text-anchor="end" fill="#64748b" font-size="8.6" font-weight="700" font-family="monospace">HEX 20-21</text>
        `;
        st.fragments.forEach((f, idx) => {
          const y = 66 + idx * rowH;
          const isCur = idx === st.currentFragIdx;
          const isDone = idx < st.currentFragIdx;
          const bg = isCur ? "rgba(251,191,36,0.18)" : isDone ? "rgba(52,211,153,0.10)" : "rgba(15,23,42,0.55)";
          const stroke = isCur ? hop.phaseColor : isDone ? "#34d399" : "#1e293b";
          const txtY = y + (rowH > 22 ? 15.5 : 12.5);
          const fSize = rowH > 22 ? 9.6 : 8.8;
          tbl += `
            <rect x="758" y="${y}" width="334" height="${rowH - 3}" rx="5" fill="${bg}" stroke="${stroke}" stroke-width="${isCur ? 1.4 : 0.9}" />
            <text x="768" y="${txtY}" fill="${isCur ? "#fbbf24" : "#cbd5e1"}" font-size="${fSize}" font-weight="800" font-family="monospace">${f.index}</text>
            <text x="794" y="${txtY}" fill="#f8fafc" font-size="${fSize}" font-weight="700" font-family="monospace">${f.totalLen}B</text>
            <text x="844" y="${txtY}" fill="#94a3b8" font-size="${fSize}" font-family="monospace">${f.dataLen}B</text>
            <text x="904" y="${txtY}" fill="${f.mf ? "#fbbf24" : "#34d399"}" font-size="${fSize}" font-weight="800" font-family="monospace">${f.mf}</text>
            <text x="936" y="${txtY}" fill="#38bdf8" font-size="${fSize}" font-weight="700" font-family="monospace">${f.offsetUnits} (${f.offsetBytes}B)</text>
            <text x="1084" y="${txtY}" text-anchor="end" fill="${isCur ? "#fde68a" : "#c084fc"}" font-size="${fSize}" font-weight="700" font-family="monospace">0x${toHex(f.flagsOffset, 4)}</text>
          `;
        });
        const pct = Math.min(1, st.receivedBytes / Math.max(1, st.origPayload));
        const barW = Math.round(330 * pct);
        tbl += `
          <rect x="758" y="230" width="334" height="24" rx="6" fill="#0d1526" stroke="${st.reassembled ? "#34d399" : "#24314a"}" stroke-width="1.2" />
          ${barW > 0 ? `<rect x="760" y="232" width="${barW}" height="20" rx="5" fill="${st.reassembled ? "rgba(52,211,153,0.28)" : "rgba(56,189,248,0.24)"}" />` : ""}
          <text x="925" y="245.5" text-anchor="middle" fill="${st.reassembled ? "#6ee7b7" : "#e2e8f0"}" font-size="9.4" font-weight="800" font-family="monospace">REASSEMBLY: ${st.receivedBytes} / ${st.origPayload} B${st.reassembled ? " · COMPLETE ✓" : ""}</text>
        `;
        el.rtTableBody.innerHTML = tbl;
      } else if (mode === "traceroute") {
        el.rtCanvasTitle.textContent = mobile ? "ICMP TRACEROUTE (TTL 1..4)" : "ICMP TRACEROUTE · TTL=1, 2, 3, 4 HOP DISCOVERY";
        el.rtCanvasSub.textContent = mobile ? `TTL=${st.probeTtl}` : `RFC 792 · ${data.firewallHop2 ? "Hop 2 Firewall (* * *)" : "Normal 4-Hop Internet Path"}`;
        el.rtExtra.innerHTML = `
          <rect x="${bannerX}" y="${bannerY}" width="${bannerW}" height="22" rx="6" fill="rgba(163,230,53,0.12)" stroke="${hop.phaseColor}" stroke-width="1" />
          <text x="${bannerCx}" y="${bannerY + 14.5}" text-anchor="middle" fill="#f1f5f9" font-size="9.2" font-weight="700" font-family="monospace">${st.statusBanner}</text>
        `;
        el.rtTableTitle.textContent = "TERMINAL · traceroute -n example.com";
        el.rtTableBadge.textContent = `TTL ${st.probeTtl} / 4`;
        let tbl = `
          <rect x="758" y="42" width="334" height="22" rx="5" fill="#070c18" stroke="#1e293b" stroke-width="1" />
          <text x="768" y="56.5" fill="#a3e635" font-size="9.2" font-weight="700" font-family="monospace">$ traceroute -n 93.184.216.34</text>
        `;
        for (let idx = 0; idx < 4; idx++) {
          const y = 70 + idx * 34;
          const row = st.hopRows[idx];
          if (!row) {
            tbl += `
              <rect x="758" y="${y}" width="334" height="28" rx="6" fill="rgba(15,23,42,0.4)" stroke="#1e293b" stroke-dasharray="3 3" />
              <text x="770" y="${y + 18}" fill="#475569" font-size="10" font-family="monospace">${idx + 1}   (pending TTL=${idx + 1} probe...)</text>
            `;
          } else {
            const isCur = idx === st.hopRows.length - 1;
            const col = row.state === "timeout" ? "#fb7185" : row.state === "done" ? "#34d399" : row.state === "probing" ? "#38bdf8" : "#a3e635";
            const bg = row.state === "timeout" ? "rgba(244,63,94,0.14)" : row.state === "done" ? "rgba(52,211,153,0.14)" : isCur ? "rgba(56,189,248,0.12)" : "rgba(15,23,42,0.68)";
            tbl += `
              <rect x="758" y="${y}" width="334" height="28" rx="6" fill="${bg}" stroke="${isCur ? col : "#24314a"}" stroke-width="${isCur ? 1.4 : 1}" />
              <text x="768" y="${y + 18}" fill="${col}" font-size="10.2" font-weight="800" font-family="monospace">${row.hop}</text>
              <text x="788" y="${y + 18}" fill="${row.state === "timeout" ? "#fda4af" : "#f8fafc"}" font-size="10" font-weight="700" font-family="monospace">${row.ip}</text>
              <text x="932" y="${y + 18}" fill="${col}" font-size="9.5" font-weight="700" font-family="monospace">${row.rtt}</text>
              <text x="1084" y="${y + 18}" text-anchor="end" fill="#94a3b8" font-size="8.8" font-weight="700" font-family="monospace">${row.note}</text>
            `;
          }
        }
        tbl += `
          <rect x="758" y="210" width="334" height="46" rx="7" fill="#0d1526" stroke="#24314a" stroke-width="1" />
          <text x="770" y="227" fill="#a3e635" font-size="9.1" font-weight="700" font-family="monospace">• Type 11 / Code 0 → Router TTL expired (1→0)</text>
          <text x="770" y="244" fill="#34d399" font-size="9.1" font-weight="700" font-family="monospace">• Type 3  / Code 3 → Target UDP port closed (Stop!)</text>
        `;
        el.rtTableBody.innerHTML = tbl;
      } else {
        // Switch Self-Learning MAC Forwarding Table
        el.rtCanvasTitle.textContent = mobile ? "L2 SWITCH MAC LEARNING" : "ETHERNET L2 SWITCH · SELF-LEARNING MAC TABLE";
        el.rtCanvasSub.textContent = data.warm ? "Warm Table (0 Floods)" : "Cold Start";
        el.rtExtra.innerHTML = `
          <rect x="${bannerX}" y="${bannerY}" width="${bannerW}" height="22" rx="6" fill="rgba(192,132,252,0.14)" stroke="${hop.phaseColor}" stroke-width="1" />
          <text x="${bannerCx}" y="${bannerY + 14.5}" text-anchor="middle" fill="#f1f5f9" font-size="9.4" font-weight="700" font-family="monospace">${st.action}</text>
        `;
        el.rtTableTitle.textContent = "SWITCH MAC FORWARDING TABLE";
        el.rtTableBadge.textContent = `${st.macTable.length} / 3 LEARNED`;
        let tbl = `
          <rect x="758" y="42" width="334" height="22" rx="5" fill="#151e31" />
          <text x="770" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">MAC ADDRESS</text>
          <text x="920" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">HOST</text>
          <text x="1008" y="57" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">PORT</text>
          <text x="1082" y="57" text-anchor="end" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">TTL</text>
        `;
        st.macTable.forEach((row, idx) => {
          const y = 74 + idx * 40;
          tbl += `
            <rect x="758" y="${y}" width="334" height="32" rx="7" fill="${row.isNew ? "rgba(52,211,153,0.16)" : "rgba(56,189,248,0.08)"}" stroke="${row.isNew ? "#34d399" : "#334155"}" stroke-width="1.2" />
            <text x="770" y="${y + 20}" fill="#e2e8f0" font-size="9.6" font-weight="700" font-family="monospace">${row.mac}</text>
            <text x="920" y="${y + 20}" fill="#94a3b8" font-size="10" font-weight="600" font-family="monospace">${row.host}</text>
            <text x="1008" y="${y + 20}" fill="#34d399" font-size="10.2" font-weight="800" font-family="monospace">${row.port}</text>
            <text x="1082" y="${y + 20}" text-anchor="end" fill="#64748b" font-size="9.5" font-family="monospace">${row.ttl}</text>
          `;
        });
        tbl += `
          <rect x="758" y="186" width="334" height="68" rx="7" fill="#0d1526" stroke="#24314a" stroke-width="1" />
          <text x="772" y="204" fill="#64748b" font-size="9" font-weight="700" font-family="monospace">TWO GOLDEN SWITCH RULES</text>
          <text x="772" y="222" fill="#38bdf8" font-size="9.8" font-weight="700" font-family="monospace">1. LEARN: Save (Src MAC → Ingress Port)</text>
          <text x="772" y="239" fill="#34d399" font-size="9.8" font-weight="700" font-family="monospace">2. FWD: Dst in table → Unicast; else Flood</text>
        `;
        el.rtTableBody.innerHTML = tbl;
      }
    }

    function renderL3RoutingStage() {
      const proto = getProto();
      const hop = proto.hops[state.hopIndex];
      const st = hop.rtStep;
      const mode = proto.rtMode;
      const data = proto.rtData;
      const mobile = isMobileStage();
      const rawNodes = mode === "ospf" ? data.graph.nodes : data.nodes;
      const dispNodes = mobile ? getMobileNodePositions(rawNodes, mode) : rawNodes;
      state.activeStageNodes = dispNodes.map(n => ({
        x: n.x, y: n.y, hw: mode === "bgp" ? 36 : 26, hh: mode === "ospf" ? 34 : 26
      }));
      const dispById = Object.fromEntries(dispNodes.map(n => [n.id, n]));

      // Update dynamic animated path between hop's source & target router coordinates
      const pA = dispById[st.from] || hop.rtFromPt;
      const pB = dispById[st.to] || hop.rtToPt;
      const mx = (pA.x + pB.x) / 2, my = (pA.y + pB.y) / 2;
      const dx = pB.x - pA.x, dy = pB.y - pA.y;
      const dist = Math.hypot(dx, dy) || 1;
      const bend = mode === "rip" ? 26 : 16;
      const cx = mx - (dy / dist) * bend;
      const cy = my + (dx / dist) * bend;
      const pathD = `M ${pA.x} ${pA.y} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${pB.x} ${pB.y}`;
      TOPO_LINKS["l3-routing"][0].fwd.setAttribute("d", pathD);
      TOPO_LINKS["l3-routing"][0].rev.setAttribute("d", "");

      if (mode === "ospf") {
        const nodes = dispNodes;
        const edges = data.graph.edges;
        const nodeById = dispById;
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
        const nodes = dispNodes;
        const nodeById = dispById;
        el.rtCanvasTitle.textContent = mobile ? (data.poisoned ? "RIP · POISONED REV" : "RIP · STANDARD") : (data.poisoned ? "RIP DISTANCE-VECTOR · POISONED REVERSE" : "RIP DISTANCE-VECTOR · STANDARD (NO POISONING)");
        el.rtCanvasSub.textContent = st.loopWarn ? "⚠ LOOP!" : "Dest: Router x";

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
          ? `<rect x="${mobile ? 18 : 26}" y="${mobile ? 309 : 238}" width="${mobile ? 354 : 692}" height="24" rx="6" fill="rgba(244,63,94,0.18)" stroke="#f43f5e" stroke-width="1.2" />
             <text x="${mobile ? 195 : 372}" y="${mobile ? 324.5 : 254}" text-anchor="middle" fill="#fda4af" font-size="9.6" font-weight="800" font-family="monospace">⚠ ROUTING LOOP: y → z → y (COUNTING TO INFINITY!)</text>`
          : data.poisoned
          ? `<rect x="${mobile ? 18 : 26}" y="${mobile ? 309 : 238}" width="${mobile ? 354 : 692}" height="24" rx="6" fill="rgba(192,132,252,0.16)" stroke="#c084fc" stroke-width="1.2" />
             <text x="${mobile ? 195 : 372}" y="${mobile ? 324.5 : 254}" text-anchor="middle" fill="#e9d5ff" font-size="9.6" font-weight="800" font-family="monospace">✓ POISONED REVERSE: ADVERTISE ∞ BACK TO NEXT HOP</text>`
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
        const nodes = dispNodes;
        const nodeById = dispById;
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
          <rect x="${mobile ? 18 : 26}" y="${mobile ? 309 : 238}" width="${mobile ? 354 : 692}" height="22" rx="6" fill="rgba(52,211,153,0.12)" stroke="#34d399" stroke-width="1" />
          <text x="${mobile ? 195 : 372}" y="${mobile ? 323.5 : 252.5}" text-anchor="middle" fill="#a7f3d0" font-size="9.5" font-weight="700" font-family="monospace">BGP NLRI PREFIX: ${data.prefix} · ACTIVE POLICY: ${data.policy === "localpref" ? "HIGH LOCAL-PREF (PREFER AS2)" : "SHORTEST AS-PATH (PREFER AS3)"}</text>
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

      if (proto.topology === "l3-routing" || proto.topology === "l2-lan") {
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
        } else if (proto.id === "tcp-teardown") {
          let cState = "ESTABLISHED", sState = "ESTABLISHED";
          if (h === 0) cState = p > 0.05 ? "FIN_WAIT_1" : "ESTABLISHED";
          else if (h <= 4) cState = "FIN_WAIT_1";
          else if (h === 5) cState = p >= 0.92 ? "FIN_WAIT_2" : "FIN_WAIT_1";
          else if (h <= 7) cState = "FIN_WAIT_2";
          else if (h === 8) cState = p >= 0.92 ? "TIME_WAIT (2MSL)" : "FIN_WAIT_2";
          else cState = "TIME_WAIT (2MSL)";

          if (h < 2) sState = "ESTABLISHED";
          else if (h === 2) sState = p >= 0.92 ? "CLOSE_WAIT" : "ESTABLISHED";
          else if (h <= 5) sState = "CLOSE_WAIT";
          else if (h <= 10) sState = "LAST_ACK";
          else sState = p >= 0.92 ? "CLOSED" : "LAST_ACK";

          const stTheme = s => s === "CLOSED" || s.startsWith("TIME_WAIT") ? "emerald" : s.startsWith("FIN_WAIT") ? "blue" : s === "CLOSE_WAIT" ? "purple" : s === "LAST_ACK" ? "amber" : "idle";
          const inetActive = (h === 2 || h === 4 || h === 7 || h === 11);
          styleSvgBadge("t4", 0, cState, stTheme(cState));
          styleSvgBadge("t4", 1, "NAT: 192.168.1.42:51234 ↔ 203.0.113.5:51234", "amber");
          styleSvgBadge("t4", 2, inetActive ? "TTL -7 hops (Active)" : "Transit: 7 hops", inetActive ? "indigo" : "idle");
          styleSvgBadge("t4", 3, sState, stTheme(sState));
        } else if (proto.id === "tls-handshake") {
          const cTxt = h < 3 ? "ClientHello (X25519)" : h < 5 ? "Awaiting ServerHello" : (h === 5 && p < 0.92) ? "Deriving Keys..." : "TLS 1.3 AEAD Ready";
          const sTxt = h < 2 ? "TLS 1.3 Ready" : h < 6 ? "Derived ECDHE Keys" : (h === 8 && p >= 0.92) ? "Decrypted GET / ✓" : "Awaiting Finished";
          const inetActive = (h === 2 || h === 4 || h === 8);
          styleSvgBadge("t4", 0, cTxt, h >= 6 ? "emerald" : "blue");
          styleSvgBadge("t4", 1, "NAT: 192.168.1.42:51234 ↔ 203.0.113.5:51234", "amber");
          styleSvgBadge("t4", 2, inetActive ? "Encrypted Transit" : "Transit: 7 hops", inetActive ? "indigo" : "idle");
          styleSvgBadge("t4", 3, sTxt, (h === 8 && p >= 0.92) ? "emerald" : h >= 2 ? "purple" : "idle");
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
        proto.topology === "l2-lan"
          ? `${proto.seqCols.length}-Column ${(proto.l2Mode === "ipv4-frag" || proto.l2Mode === "traceroute") ? "L3" : proto.l2Mode === "url-journey" ? "Full-Stack" : "LAN"} Diagram`
        : proto.topology === "l3-routing" ? `${proto.seqCols.length}-Column Routing Diagram`
        : proto.topology === "tcp-cc" ? "2-Column RTT Diagram"
        : proto.topology === "4node" ? "4-Column Sequence Diagram"
        : proto.topology === "dns" ? "5-Column Sequence Diagram"
        : "6-Column Sequence Diagram";
      if (proto.topology === "l2-lan") {
        TOPO_LINKS["l2-lan"][0].label =
          proto.l2Mode === "ipv4-frag" ? "L3 IPv4 Fragmentation"
          : proto.l2Mode === "traceroute" ? "L3 ICMP Traceroute"
          : proto.l2Mode === "url-journey" ? "Full-Stack L2 → L7"
          : "L2 Ethernet LAN";
      }
      const unitPlural = proto.topology === "tcp-cc" ? "RTTs" : (proto.topology === "dns" || proto.topology === "l3-routing" || proto.topology === "l2-lan") ? "Steps" : "Hops";
      el.capturePanelTitle.textContent = `Packet Capture Table (${hops.length} ${unitPlural})`;

      const hasLab = proto.topology === "tcp-cc" || proto.topology === "l3-routing"
        || proto.id === "l2-switch-learning" || proto.id === "l3-ipv4-frag" || proto.id === "l3-traceroute";
      el.labControls.hidden = !hasLab;
      el.labCcBar.hidden    = proto.id !== "tcp-congestion";
      el.labOspfBar.hidden  = proto.id !== "l3-ospf-ls";
      el.labRipBar.hidden   = proto.id !== "l3-rip-dv";
      el.labBgpBar.hidden   = proto.id !== "l3-bgp-path";
      el.labSwitchBar.hidden = proto.id !== "l2-switch-learning";
      el.labFragBar.hidden  = proto.id !== "l3-ipv4-frag";
      el.labTraceBar.hidden = proto.id !== "l3-traceroute";

      el.topoL3Routing.style.display = (proto.topology === "l3-routing" || proto.topology === "l2-lan") ? "block" : "none";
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

      // Render contextual per-scenario Lab Guide
      renderLabGuide(proto.id);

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
      const prefix = (proto.topology === "l3-routing" || proto.topology === "l2-lan") ? "rt" : proto.topology === "tcp-cc" ? "cc" : proto.topology === "4node" ? "t4" : proto.topology === "dns" ? "td" : "tc";
      const nodeCount = (proto.topology === "l3-routing" || proto.topology === "l2-lan") ? 0 : proto.topology === "tcp-cc" ? 2 : proto.topology === "4node" ? 4 : proto.topology === "dns" ? 5 : 6;
      const unitLbl = proto.topology === "tcp-cc" ? "RTT" : (proto.topology === "dns" || proto.topology === "l3-routing" || proto.topology === "l2-lan") ? "Step" : "Hop";
      applyResponsiveSvgLayout(proto);
      if (proto.topology === "l3-routing") renderL3RoutingStage();
      else if (proto.topology === "l2-lan") renderL2LanStage();

      // 1. Highlight active link (keep dynamic L2/L3 reverse helper invisible so no ghost line draws over the route)
      const isDynamicRoute = proto.topology === "l3-routing" || proto.topology === "l2-lan";
      links.forEach((l, idx) => {
        [l.fwd, l.rev].forEach(p => {
          p.setAttribute("stroke", isDynamicRoute ? "none" : "#2a3852");
          p.setAttribute("stroke-width", "2.5");
        });
        if (idx === hop.linkIndex) {
          activePath.setAttribute("stroke", isDynamicRoute && proto.topology === "l2-lan" ? "none" : hop.phaseColor);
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

      // 3. Move traveling packet pill (arrives cleanly at destination border with brief arrival dwell!)
      const totalLen = activePath.getTotalLength();
      const dropAt = hop.dropAt || 0.55;
      const arriveNorm = Math.max(0, Math.min(1, state.progress / TRAVEL_END));
      const easedArrive = arriveNorm * arriveNorm * (3 - 2 * arriveNorm);
      const rawTravelP = hop.dropped
        ? Math.min(state.progress / TRAVEL_END, dropAt)
        : hop.corrupted
        ? Math.min(easedArrive, 0.92)
        : easedArrive;
      let travelP = rawTravelP;
      if (isDynamicRoute && totalLen > 1) {
        const edgeInset = proto.topology === "l3-routing"
          ? (proto.rtMode === "bgp" ? 28 : 24)
          : 28;
        const minT = Math.min(0.18, edgeInset / totalLen);
        const maxT = Math.max(0.82, 1 - edgeInset / totalLen);
        travelP = hop.dropped
          ? Math.min(minT + (state.progress / TRAVEL_END) * Math.max(0.05, dropAt - minT), dropAt)
          : minT + rawTravelP * (maxT - minT);
      } else if (!hop.dropped && !hop.corrupted) {
        travelP = 0.02 + rawTravelP * 0.96;
      }
      const pt = activePath.getPointAtLength(totalLen * travelP);
      el.packetSprite.setAttribute("transform", `translate(${pt.x.toFixed(2)}, ${pt.y.toFixed(2)})`);
      el.packetPillBg.setAttribute("fill", hop.phaseColor);
      const compactPillTxt = isDynamicRoute && hop.pillText.length > 16 ? hop.badgeText : hop.pillText;
      el.packetPillText.textContent = compactPillTxt;
      const pillW = Math.max(66, compactPillTxt.length * 6.3 + 16);
      const pillH = 22;
      el.packetPillBg.setAttribute("x", (-pillW / 2).toFixed(1));
      el.packetPillBg.setAttribute("width", pillW.toFixed(1));
      el.packetPillBg.setAttribute("y", (-pillH / 2).toFixed(1));
      el.packetPillBg.setAttribute("height", pillH);
      el.packetPillBg.setAttribute("rx", "11");
      el.packetPillText.setAttribute("font-size", "9.8");
      el.packetPillText.setAttribute("y", "3.5");

      if (isDynamicRoute) {
        const mobile = isMobileStage();
        const bounds = mobile
          ? { minX: 14, maxX: 376, minY: 36, maxY: 304 }
          : { minX: 20, maxX: 724, minY: 38, maxY: 236 };
        const boxes = state.activeStageNodes || [];
        // Keep pill vertically centered on the packet dot (above, below, or on-line) so it never drifts sideways off the orb!
        const candidates = [[0, -21], [0, 21], [0, 0], [0, -34], [0, 34]];
        let best = { dx: 0, dy: -21, score: Infinity };
        for (const [cdx, cdy] of candidates) {
          const cx = Math.max(bounds.minX + pillW / 2, Math.min(bounds.maxX - pillW / 2, pt.x + cdx));
          const cy = Math.max(bounds.minY + pillH / 2, Math.min(bounds.maxY - pillH / 2, pt.y + cdy));
          const x1 = cx - pillW / 2, x2 = cx + pillW / 2;
          const y1 = cy - pillH / 2, y2 = cy + pillH / 2;
          let overlap = 0;
          for (const b of boxes) {
            const ox = Math.max(0, Math.min(x2, b.x + b.hw + 3) - Math.max(x1, b.x - b.hw - 3));
            const oy = Math.max(0, Math.min(y2, b.y + b.hh + 3) - Math.max(y1, b.y - b.hh - 3));
            overlap += ox * oy;
          }
          const score = overlap * 100 + Math.hypot(cx - pt.x, cy - pt.y) * 0.2;
          if (score < best.score) best = { dx: cx - pt.x, dy: cy - pt.y, score };
          if (overlap === 0) break;
        }
        el.packetAnchorDot.setAttribute("fill", hop.phaseColor);
        el.packetAnchorDot.style.display = "block";
        const showStem = Math.hypot(best.dx, best.dy) > 13;
        el.packetStem.style.display = showStem ? "block" : "none";
        if (showStem) {
          el.packetStem.setAttribute("x1", "0");
          el.packetStem.setAttribute("y1", "0");
          el.packetStem.setAttribute("x2", best.dx.toFixed(1));
          el.packetStem.setAttribute("y2", best.dy.toFixed(1));
        }
        el.packetPillGroup.setAttribute("transform", `translate(${best.dx.toFixed(1)}, ${best.dy.toFixed(1)})`);
      } else {
        el.packetAnchorDot.style.display = "none";
        el.packetStem.style.display = "none";
        el.packetPillGroup.setAttribute("transform", "");
      }

      if (hop.dropped && arriveNorm >= Math.max(0.18, dropAt - 0.03)) {
        const dropPt = activePath.getPointAtLength(totalLen * dropAt);
        el.dropMarker.setAttribute("transform", `translate(${dropPt.x.toFixed(2)}, ${dropPt.y.toFixed(2)})`);
        el.dropMarkerText.textContent = hop.dropReason || "DROPPED (LOST)";
        el.dropMarker.style.display = "block";
        el.packetSprite.style.opacity = "0.28";
      } else if (hop.corrupted && arriveNorm >= 0.85) {
        const failPt = activePath.getPointAtLength(totalLen * 0.92);
        el.dropMarker.setAttribute("transform", `translate(${failPt.x.toFixed(2)}, ${failPt.y.toFixed(2)})`);
        el.dropMarkerText.textContent = "CHECKSUM FAIL";
        el.dropMarker.style.display = "block";
        el.packetSprite.style.opacity = "0.28";
      } else {
        el.dropMarker.style.display = "none";
        el.packetSprite.style.opacity = "1";
      }

      el.topologyHopBadge.textContent = `${linkObj.label} · ${unitLbl} ${hop.id} of ${hops.length}`;

      // 4. Update Device Badges & Sync Interactive 3D Stage (when active)
      updateDeviceBadges();
      sync3DStage(proto, hop);

      // 5. Update Narrative Banner & Predict-Before-Reveal Checkpoint
      el.narrativePill.textContent = `${unitLbl.toUpperCase()} ${hop.id} / ${hops.length}`;
      el.narrativePill.style.background = `${hop.phaseColor}22`;
      el.narrativePill.style.color = hop.phaseColor;
      el.narrativePill.style.border = `1px solid ${hop.phaseColor}55`;
      el.narrativeTitle.textContent = hop.title;
      el.narrativeDesc.textContent = hop.desc;
      document.getElementById("narrative").style.setProperty("--ph", hop.phaseColor);
      renderPredictBox(proto.id, hop.id);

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

      const cols = (proto.topology === "l3-routing" || proto.topology === "l2-lan")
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

      const colW = (proto.topology === "l3-routing" || proto.topology === "l2-lan") ? (proto.seqCols.length <= 3 ? 114 : proto.seqCols.length === 4 ? 100 : proto.seqCols.length === 5 ? 86 : 74) : proto.topology === "tcp-cc" ? 124 : proto.topology === "4node" ? 104 : proto.topology === "dns" ? 90 : 78;
      const rowH = 26;
      const svgH = Math.max(270, 52 + hops.length * rowH);
      el.seqSvg.setAttribute("viewBox", `0 0 584 ${svgH}`);
      el.seqSvg.style.height = "auto";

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
        const dropAt = hop.dropAt || 0.55;
        const targetRatio = hop.dropped ? dropAt : 1;
        const x2 = x1 + (x2Full - x1) * Math.min(p, targetRatio);
        const midX = hop.dropped ? (x1 + (x1 + (x2Full - x1) * dropAt)) / 2 : (cols[hop.fromCol].x + cols[hop.toCol].x) / 2;

        const isSel = idx === state.selectedHopIndex;
        const showCross = (hop.dropped && p >= Math.max(0.18, dropAt - 0.03)) || (hop.corrupted && p >= 0.85);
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
              ${hop.id}. ${hop.badgeText}${(hop.dropped || hop.corrupted) ? " ✕" : (typeof hop.ttl === "number" ? ` (TTL ${hop.ttl})` : "")}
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
          <td>${typeof hop.ttl === "number" ? hop.ttl : "—"}</td>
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
      const etherType = (bytes[12] << 8) | bytes[13];

      // Non-IPv4 Layer 2 frames (e.g., ARP EtherType 0x0806) do not carry IPv4/L4 checksums
      if (etherType !== 0x0800) {
        return { bytes, anyFlipped, isL2Only: true, ipValid: true, l4Proto: "ARP (L2)", l4Valid: true };
      }

      // Recompute IPv4 header checksum (bytes 14..33, stored at 24..25)
      const ipHdr = bytes.slice(14, 34);
      const ipStored = (ipHdr[10] << 8) | ipHdr[11];
      ipHdr[10] = 0; ipHdr[11] = 0;
      const ipRecalc = onesComplementChecksum(ipHdr);
      const ipValid = ipStored === ipRecalc;

      // RFC 791 IPv4 fragments (MF=1 or Fragment Offset > 0) only carry a slice of L4;
      // L4 checksum applies to the reassembled datagram, while IPv4 header checksum is checked per fragment.
      const fragWord = (bytes[20] << 8) | bytes[21];
      if ((fragWord & 0x3fff) !== 0) {
        return { bytes, anyFlipped, isIpv4Fragment: true, ipValid, ipStored, ipRecalc, l4Proto: "IPv4 Header", l4Valid: true };
      }

      // Recompute L4 (UDP, ICMP, or TCP) RFC 1071 checksum using live wire bytes
      const protoNum = bytes[23];
      const l4Proto = protoNum === 17 ? "UDP" : protoNum === 1 ? "ICMP" : "TCP";
      const l4Slice = bytes.slice(34);
      const pseudo = [...bytes.slice(26, 34), 0x00, protoNum, ...u16Bytes(l4Slice.length)];
      const chkPos = protoNum === 17 ? 6 : protoNum === 1 ? 2 : 16;
      const l4Stored = (l4Slice[chkPos] << 8) | l4Slice[chkPos + 1];
      const l4Zero = [...l4Slice];
      l4Zero[chkPos] = 0; l4Zero[chkPos + 1] = 0;
      // RFC 792: ICMP checksum covers ICMP header + payload only (no IPv4 pseudo-header)
      const l4Recalc = protoNum === 1
        ? onesComplementChecksum(l4Zero)
        : onesComplementChecksum([...pseudo, ...l4Zero]);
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
        el.checksumLiveBadge.textContent = live.isL2Only
          ? `✓ L2 ARP (Protected by Eth FCS)`
          : allValid
          ? `✓ ${live.l4Proto} Checksum Valid`
          : `✕ ${!live.ipValid ? "IPv4" : live.l4Proto} Checksum MISMATCH`;
      }

      // Dynamic Layer Legend
      const layerColors = {
        eth: "var(--layer-eth)", arp: "var(--layer-arp)", ip: "var(--layer-ip)", icmp: "var(--layer-icmp)",
        tcp: "var(--layer-tcp)", udp: "var(--layer-udp)", dns: "var(--layer-dns)", http: "var(--layer-http)",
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
              <div><span class="layer-chevron">▼</span>${layer.name}${layer.simulated ? `<span class="sim-badge">${layer.badgeLabel || "Simulated Payload"}</span>` : ""}</div>
              <span class="layer-meta">bytes ${layer.range[0]}–${layer.range[1]}</span>
            </div>
            <div class="layer-fields">
              ${layer.simulatedNote ? `<div class="layer-sim-note">${layer.simulatedNote}</div>` : ""}
              ${layer.fields.map(f => {
                let displayVal = f.value;
                let isCorrupt = !!f.corrupted;
                if (live.anyFlipped) {
                  if (layer.id === "ip" && f.name === "Header Checksum" && !live.ipValid) {
                    displayVal = `0x${toHex(live.ipStored, 4)} (INVALID! Recalc 0x${toHex(live.ipRecalc, 4)})`;
                    isCorrupt = true;
                  } else if ((layer.id === "udp" || layer.id === "tcp" || layer.id === "icmp") && f.name === "Checksum" && !live.l4Valid) {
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

      // 2. 16-Byte Hex + ASCII Dump (for large RFC 791 fragments > 512B, show first 256B with 1-click full expand)
      const HEX_PREVIEW_LIMIT = 256;
      const isTruncatedHex = live.bytes.length > 512 && !state.hexExpanded;
      const renderLen = isTruncatedHex ? HEX_PREVIEW_LIMIT : live.bytes.length;
      let hexHtml = "";
      for (let rowStart = 0; rowStart < renderLen; rowStart += 16) {
        const addr = toHex(rowStart, 4);
        let bytesCells = "";
        let asciiCells = "";
        for (let col = 0; col < 16; col++) {
          const idx = rowStart + col;
          if (idx < renderLen) {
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
      if (isTruncatedHex) {
        hexHtml += `
          <div class="hex-expand-row">
            <span>⋯ ${(live.bytes.length - renderLen).toLocaleString()} payload bytes collapsed in preview (full ${live.bytes.length.toLocaleString()}B included in .pcap &amp; Copy Hex)</span>
            <button type="button" class="hex-expand-btn" data-hex-expand="1">Show all ${live.bytes.length.toLocaleString()} bytes</button>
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
        n.classList.remove("active-eth", "active-arp", "active-ip", "active-icmp", "active-tcp", "active-udp", "active-dns", "active-http", "active-data");
      });

      if (!activeRange) {
        const live = evaluateLiveFrame(hop);
        if (live.anyFlipped) {
          const idxs = Object.keys(state.flippedBytes).map(Number).sort((a, b) => a - b);
          const first = idxs[0];
          const origBin = hop.bytes[first].toString(2).padStart(8, "0");
          const curBin = live.bytes[first].toString(2).padStart(8, "0");
          const chkMsg = live.isL2Only
            ? `ARP (EtherType 0x0806) is a pure Layer 2 frame with no IPv4/TCP/UDP checksum — bit errors are caught by the 4-byte Ethernet FCS trailer at the NIC!`
            : !live.ipValid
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
          el.explainerText.innerHTML = "Hover or click any field in the decode tree or any byte in the hex dump to see its exact wire mapping — or enable <strong>Bit-Flip</strong> to test checksums.";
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
        if (shouldScrollTree) scrollChildIntoContainer(el.decodePane, fieldRow, 0);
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
      state.hexExpanded = false;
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
      state.hexExpanded = false;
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
        state.lockedRange = null;
        state.flippedBytes = {};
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
      state.hexExpanded = false;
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
      state.hexExpanded = false;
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
      if (e.target.closest("[data-hex-expand]")) {
        state.hexExpanded = true;
        renderInspector();
        return;
      }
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
        const proto = getProto();
        const hops = proto.hops;
        const deltaMs = Math.min(60, Math.max(0, timestamp - lastTimestamp));
        const hopDur = getHopDurationMs(proto, hops[state.hopIndex]);
        state.progress += (deltaMs / hopDur) * state.speed;

        if (state.progress >= 1) {
          if (state.hopIndex < hops.length - 1) {
            state.hopIndex++;
            state.progress = 0;
            state.selectedHopIndex = state.hopIndex;
            state.lockedRange = null;
            state.flippedBytes = {};
            state.hexExpanded = false;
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
      { match: /Full Stack/i,    short: "Full Stack · End-to-End", tag: "ALL", tone: "full" },
      { match: /Link Layer/i,    short: "Link Layer · LAN (L2)",   tag: "L2", tone: "purple" },
      { match: /Network Layer|Control Plane/i, short: "Network · Routing & IPv4", tag: "L3", tone: "amber" },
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

    const SCENARIO_GUIDES = {
      "url-journey": {
        what: "Cold-cache baseline (HTTP/2 over TCP + TLS 1.3) for typing https://example.com/: L2 ARP → L7 DNS → L3 NAT + L4 TCP → TLS 1.3 → HTTPS 200 OK. (Warm caches often skip ARP/DNS, and HTTP/3 replaces TCP with QUIC.)",
        steps: [
          "Press <strong>▶ Play</strong> (or <code>→</code>) and watch the <strong>5-Stage Checklist</strong> tick off each layer across all 12 steps.",
          "Click <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"5\">↗ Step 6 (NAT + SYN)</button> (inside Stage 3) and inspect IPv4 <code>Source IP</code> &amp; <code>TCP Checksum</code> — notice how Source NAT forces checksum recalculation.",
          "Click <strong>⬇ .pcap</strong> (or press <code>E</code>) to download the full 12-frame capture and inspect every layer in Wireshark."
        ],
        takeaway: "Key insight: On a cold cache over TCP, ARP → DNS → NAT/TCP → TLS 1.3 → HTTP/2 run in order — while warm caches skip ARP/DNS and HTTP/3 swaps TCP for QUIC (UDP)."
      },
      "l2-arp": {
        what: "Demonstrates RFC 826 ARP (EtherType 0x0806) bridging L3 IP addresses to L2 Ethernet MAC addresses on a local LAN.",
        steps: [
          "Compare <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"0\">↗ Step 1 (Broadcast)</button> with <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"1\">↗ Step 2 (Unicast Reply)</button> to see <code>FF:FF:FF:FF:FF:FF</code> vs direct MAC reply.",
          "Check the <strong>Packet Inspector</strong> on Step 1: notice the frame is exactly 42 bytes with <code>EtherType 0x0806</code> (no IPv4 header or TTL!).",
          "Jump to <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"2\">↗ Step 3 (ICMP Echo Sent)</button> to see the cached Gateway MAC unlock the queued RFC 792 ICMP ping (<code>0x0800</code>)."
        ],
        takeaway: "Key insight: ARP Request is broadcast once to the LAN (Host B ignores, Gateway matches), while ARP Reply is unicast directly back to the requester."
      },
      "l2-dhcp": {
        what: "Walks through the 4-step DHCP DORA lease process (Discover → Offer → Request → ACK) over byte-accurate Ethernet/IPv4/UDP (68↔67) headers with simulated readable DHCP payloads.",
        steps: [
          "Open <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"0\">↗ Step 1 (Discover)</button> and check IPv4 addresses: <code>0.0.0.0 → 255.255.255.255</code> because the client has no IP yet.",
          "Watch the right-hand <strong>Client Interface Lease Table</strong> fill in IP, Subnet Mask, Gateway, DNS, and TTL by <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"3\">↗ Step 4 (ACK)</button>.",
          "Inspect the Packet Inspector: Ethernet/IPv4/UDP headers are real wire format, while the DHCP options layer is clearly marked <code>Simulated Payload</code>."
        ],
        takeaway: "Key insight: DHCP uses UDP broadcast bootstrapping (68↔67) so a brand-new host can configure its entire L3 stack automatically."
      },
      "l2-switch-learning": {
        what: "Interactive Ethernet Switch lab showing how a switch self-learns MAC addresses from incoming frames and avoids unnecessary flooding.",
        steps: [
          "Start in <strong>Cold Start</strong> mode: watch Step 1 learn Host A on Port 1 and <strong>flood</strong> the unknown destination out Ports 2 &amp; 3.",
          "Now toggle <strong>Warm MAC Table</strong> in the lab bar above — notice flooding disappears completely (0 floods, direct unicast!).",
          "Watch the live <strong>Switch MAC Forwarding Table</strong> on the right highlight newly learned entries in green."
        ],
        takeaway: "Key insight: Switches learn from the <em>Source MAC</em> and forward using the <em>Destination MAC</em>."
      },
      "l3-ospf-ls": {
        what: "Interactive Link-State Routing lab running real Dijkstra's Shortest Path First (SPF) algorithm. Note: real OSPF runs directly over IPv4 Protocol 89 (no UDP/TCP header); wrapped in UDP here as a simulated payload.",
        steps: [
          "Change <strong>Source Router (u..z)</strong> in the control bar to recompute the entire Shortest Path Tree from a different router's perspective.",
          "Toggle <strong>(x,y) Congested (12)</strong> or <strong>Link (u,x) Down</strong> to see OSPF immediately reroute around congestion or link failure.",
          "Step through <code>N'</code> growth on the left while watching the <strong>Forwarding Table</strong> (Next Hop &amp; Cost) finalize on the right."
        ],
        takeaway: "Key insight: Real OSPF rides directly on IP Protocol 89 — every router floods Link-State Advertisements (LSAs) to share the full map, then runs Dijkstra locally."
      },
      "l3-rip-dv": {
        what: "Interactive Distance-Vector (Bellman-Ford) lab illustrating the famous Count-to-Infinity routing loop and how Poisoned Reverse fixes it. Ethernet/IPv4/UDP (520) headers are wire-accurate; RIP vectors use simulated readable payloads.",
        steps: [
          "Start in <strong>Standard RIP</strong> mode and step through when link <code>(x,y)</code> spikes from 4 → 60: watch <code>y</code> and <code>z</code> bounce stale routes back and forth!",
          "Switch to <strong>Poisoned Reverse</strong> in the lab bar above — watch <code>z</code> advertise <code>∞</code> back to <code>y</code>, breaking the loop in 3 steps.",
          "Inspect the <strong>UDP/520</strong> simulated payload in the Packet Inspector to see the exact advertised distance vectors."
        ],
        takeaway: "Key insight: Good news travels fast in Distance-Vector routing, but bad news travels slowly unless Poisoned Reverse is enabled."
      },
      "l3-bgp-path": {
        what: "Interactive Inter-AS BGP-4 lab (eBGP over TCP/179) comparing Shortest AS-Path selection against LocalPref policy overrides.",
        steps: [
          "Start with <strong>Tie LocalPref → Shortest AS-Path</strong>: AS1 chooses the shorter 2-hop path via <code>AS3 → AS4</code>.",
          "Toggle <strong>High LocalPref=200 → Prefer AS2</strong> in the lab bar to see business policy override hop count (picking the 3-hop path via AS2).",
          "Watch the right-hand <strong>AS1 BGP RIB</strong> update its winning route (<code>★ BEST</code>) live."
        ],
        takeaway: "Key insight: BGP is policy-driven — LocalPref outranks AS-Path length, so business agreements beat shortest hop count."
      },
      "l3-ipv4-frag": {
        what: "Interactive RFC 791 IPv4 Fragmentation & Reassembly lab generating full-size, Wireshark-reassemblable fragments along 8-byte boundaries.",
        steps: [
          "Change <strong>Original Datagram</strong> (1500–4000 B) and <strong>Bottleneck MTU</strong> (<code>1500 / 1000 / 576 B</code>) to see full-size fragments recalculate live.",
          "Notice that only <strong>Fragment #1 (Offset 0)</strong> carries the 8B UDP header, while continuation fragments carry raw IP payload slices with matching <code>Total Length</code>.",
          "Press <strong>⬇ .pcap</strong> (<code>E</code>) and open in Wireshark — Wireshark reassembles the full 4000B UDP datagram and validates its RFC 1071 UDP checksum!"
        ],
        takeaway: "Key insight: Every fragment shares the same IPv4 ID, carries full 8-byte-aligned payload slices, and only the destination host reassembles them."
      },
      "l3-traceroute": {
        what: "Interactive RFC 792 ICMP Traceroute lab demonstrating how incrementing IPv4 TTL (1, 2, 3, 4) discovers every router hop along an Internet path.",
        steps: [
          "Step through <strong>TTL=1 → TTL=4</strong> and watch routers return <strong>ICMP Type 11 Code 0 (Time Exceeded)</strong> while the final target returns <strong>Type 3 Code 3 (Port Unreachable)</strong>.",
          "Toggle <strong>Silent Firewall at Hop 2 (* * *)</strong> in the lab bar — notice Hop 2 times out in the terminal table, yet Hop 3 and Target still succeed!",
          "Select any ICMP reply, enable <strong>Bit-Flip</strong>, and click a byte in the ICMP layer to test live RFC 1071 ICMP checksum verification."
        ],
        takeaway: "Key insight: A '* * *' hop usually means a router blocks ICMP replies, NOT that traffic is dropped — packets still transit normally."
      },
      "tcp-congestion": {
        what: "Interactive TCP Congestion Control lab plotting real-time cwnd vs. ssthresh curves (Reno vs Tahoe). Each RTT round uses 1 representative sample frame to summarize that round's cwnd burst.",
        steps: [
          "Switch between <strong>TCP Reno</strong> and <strong>TCP Tahoe</strong> (or click the quick presets) to compare how <code>cwnd</code> reacts to <strong>3 Dup ACKs</strong> vs <strong>RTO Timeout</strong>.",
          "Drag the <strong>Init ssthresh</strong> slider or move the <strong>3 Dup ACKs / RTO</strong> dropdowns — the sawtooth graph recalculates instantly.",
          "Click any <strong>round dot</strong> on the SVG chart to jump to that RTT's <code>Representative Sample</code> frame (note: Seq jumps by <code>cwnd × MSS</code> between rounds)."
        ],
        takeaway: "Key insight: Reno halves cwnd on 3 Dup ACKs (Fast Recovery), while Tahoe drops cwnd all the way back to 1 MSS on every loss."
      },
      "tcp-handshake": {
        what: "Byte-accurate TCP 3-Way Handshake (SYN → SYN-ACK → ACK) across a NAT Router and Internet transit hops.",
        steps: [
          "Compare <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"0\">↗ Hop 1 (LAN)</button> vs <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"1\">↗ Hop 2 (NAT WAN)</button> in the Packet Inspector to see NAT rewrite <code>Src IP</code>, decrement <code>TTL</code>, and update both checksums.",
          "Watch the Client &amp; Server state badges transition: <code>CLOSED → SYN_SENT → ESTABLISHED</code> and <code>LISTEN → SYN_RCVD → ESTABLISHED</code>.",
          "Turn on <strong>Bit-Flip</strong> and click any byte ≥ 14 to see IPv4 or TCP checksum validation fail immediately."
        ],
        takeaway: "Key insight: SYN and SYN-ACK each consume 1 sequence number to synchronize initial sequence numbers (ISN) in both directions."
      },
      "tcp-teardown": {
        what: "Demonstrates graceful 4-Way TCP Connection Teardown (FIN/ACK in both directions) and the client's 2MSL TIME_WAIT state.",
        steps: [
          "Step through all 4 flights and inspect TCP <strong>Flags (byte 47)</strong> to see <code>0x11 [ACK, FIN]</code> vs <code>0x10 [ACK]</code>.",
          "Watch the state badges move through <code>FIN_WAIT_1 → FIN_WAIT_2 → TIME_WAIT</code> on the client and <code>CLOSE_WAIT → LAST_ACK → CLOSED</code> on the server.",
          "Notice why TCP needs 4 segments instead of 3: each direction closes independently (half-close)."
        ],
        takeaway: "Key insight: TIME_WAIT (2MSL) protects against delayed duplicate packets and lets the client re-ACK if the final ACK is lost."
      },
      "tcp-retransmit": {
        what: "Shows TCP reliable delivery when a data segment is lost due to network congestion and recovered via RTO retransmission.",
        steps: [
          "Jump to <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"8\">↗ Hop 9 (Packet #2 Lost)</button> to see the congestion drop mid-transit on the Internet backbone.",
          "Advance to <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"9\">↗ Hop 10 (RTO Retransmit)</button>: notice the exact same <code>Seq=1013</code> is resent after timeout.",
          "Inspect the final <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"14\">↗ Hop 15 (Ack=1025)</button> to confirm cumulative acknowledgment of all delivered bytes."
        ],
        takeaway: "Key insight: TCP guarantees ordered, lossless byte delivery by pairing sequence numbers, cumulative ACKs, and retransmission timers."
      },
      "tls-handshake": {
        what: "Visualizes a modern TLS 1.3 (RFC 8446) 1-RTT HTTPS handshake using ephemeral X25519 ECDHE key exchange. Ethernet/IPv4/TCP headers are wire-accurate; TLS record contents are clearly labeled simulated payloads.",
        steps: [
          "Step through <strong>Flight 1 (ClientHello + KeyShare)</strong> and <strong>Flight 2 (ServerHello + Encrypted Cert/Finished)</strong>.",
          "Notice that by <strong>Flight 3</strong>, the browser sends <code>{Client Finished}</code> and encrypted <code>GET /</code> together in 1 RTT!",
          "Inspect the Packet Inspector: Ethernet, IPv4, and TCP bytes/checksums are real wire format, while TLS records use readable simulated payloads."
        ],
        takeaway: "Key insight: Sending the X25519 key share inside ClientHello lets TLS 1.3 cut handshake latency in half (1 RTT)."
      },
      "udp-exchange": {
        what: "Shows connectionless UDP datagram exchange with zero handshake overhead and an 8-byte transport header.",
        steps: [
          "Inspect the <strong>UDP layer (bytes 34–41)</strong> and compare its compact 8-byte header against TCP's 20-byte header.",
          "Step across the NAT Router (Hop 2) to verify that NAT still tracks ephemeral UDP ports and recalculates the UDP checksum.",
          "Notice both endpoints stay <code>STATELESS</code> throughout the entire exchange."
        ],
        takeaway: "Key insight: UDP trades connection setup and reliability for minimal 8-byte header overhead and low latency."
      },
      "udp-loss": {
        what: "Demonstrates UDP's best-effort delivery model when a datagram is dropped in transit with no ACKs or retransmissions.",
        steps: [
          "Play all 9 hops and watch <strong>DGRAM #2</strong> get dropped mid-link while the sender immediately keeps streaming <strong>DGRAM #3</strong>.",
          "Check the server badge at Hop 9: <code>Rx: [#1, #3] (#2 Lost)</code> — no stall, no retry!",
          "Compare this with <strong>TCP Loss &amp; Retransmission</strong> to see why real-time video/gaming often prefers UDP."
        ],
        takeaway: "Key insight: UDP never stalls the stream for lost packets — if reliability is needed, the application layer handles it."
      },
      "udp-corrupt": {
        what: "Interactive Bit-Flip Checksum lab showing how a 1-bit wire flip (1010₂ → 1001₂) breaks the RFC 1071 UDP checksum and causes silent discard.",
        steps: [
          "Jump to <button type=\"button\" class=\"guide-jump\" data-jump-hop=\"5\">↗ Hop 6 (Flip 1010→1001)</button> and inspect the red <code>Corrupted</code> pills in both UDP Checksum and Binary Word #2.",
          "Click <strong>Bit-Flip</strong> in the Packet Inspector and flip any byte yourself — watch the live checksum badge switch between Valid and MISMATCH!",
          "Export <strong>⬇ .pcap</strong> with your live bit-flip active and open it in Wireshark to see Wireshark flag <code>[BAD CHECKSUM]</code>."
        ],
        takeaway: "Key insight: The RFC 1071 checksum detects corruption in transit, and UDP silently drops corrupted datagrams without asking for a retry."
      },
      "dns-iterated": {
        what: "Traces Iterated DNS Resolution (Host → Local DNS → Root → .edu TLD → Authoritative) where the Local DNS does all the referral legwork.",
        steps: [
          "Step from <strong>Step 2 → Step 7</strong> and check the DNS flag <code>RD=0</code> on Root, TLD, and Authoritative queries.",
          "Notice Root (Step 3) and TLD (Step 5) return <strong>NS Referrals</strong> instead of doing the lookup themselves.",
          "Compare the load on Root DNS here vs. the <strong>DNS Recursive Query</strong> scenario."
        ],
        takeaway: "Key insight: Real-world Internet DNS uses iterated queries from Local DNS upward so Root & TLD servers stay stateless and fast."
      },
      "dns-recursive": {
        what: "Textbook comparison model of pure Recursive DNS Resolution where Root & TLD servers recurse upward. Note: in the real Internet, Root & TLD servers disable recursion (RA=0) and only return iterative referrals — only Stub → Local Resolver is recursive in practice.",
        steps: [
          "Play Steps 1–4 and watch the request chain climb <code>Local → Root → TLD → Auth</code> while upper servers wait.",
          "Check the <strong>Root &amp; TLD badges</strong> (<code>Waiting (Heavy Load!)</code>) during Steps 2–5 to see why real Root/TLD servers refuse recursion.",
          "Compare the Sequence Diagram against <strong>DNS Iterated Query</strong> to see how the real Internet avoids overloading upper tiers."
        ],
        takeaway: "Key insight: Pure recursion up to Root is a textbook contrast model — real Root & TLD servers refuse recursive queries so they stay stateless and fast."
      },
      "cache-explicit-hit": {
        what: "Shows an Explicit Local Web Cache HIT: the browser connects directly to the LAN proxy (:8080) and gets a cached 200 OK with zero WAN traffic.",
        steps: [
          "Notice the dimmed <strong>DNS, Router, Internet, and Origin</strong> nodes — none of them are touched!",
          "Inspect <strong>Hop 4 (HTTP GET)</strong>: explicit proxies receive the full absolute URI (<code>GET http://example.com/index.html</code>).",
          "Check <strong>Hop 5</strong> for <code>X-Cache: HIT</code> and <code>Age: 18</code>."
        ],
        takeaway: "Key insight: A local cache HIT eliminates DNS lookup, WAN latency, and Origin load all at once."
      },
      "cache-explicit-miss": {
        what: "Traces an Explicit Local Web Cache MISS: the proxy resolves DNS, opens its own upstream TCP/HTTP connection to Origin, caches the page, and serves the client.",
        steps: [
          "Use the <strong>Phase Jump Pills</strong> below the timeline to hop between <code>Proxy DNS</code>, <code>Origin TCP</code>, and <code>Origin HTTP</code>.",
          "Notice there are <strong>two separate TCP connections</strong>: Client↔Proxy (LAN) and Proxy↔Origin (WAN).",
          "Watch the Cache badge flip from <code>CACHE MISS</code> to <code>Cached: Age 0s</code> on Hop 21."
        ],
        takeaway: "Key insight: On an explicit cache MISS, the proxy acts as both an HTTP server (to the client) and an HTTP client (to the origin)."
      },
      "cache-transparent-hit": {
        what: "Demonstrates a Transparent (Intercepting) Web Cache HIT: the client resolves DNS and sends TCP/80 frames to its Default Gateway MAC, unaware that Policy-Based Routing (PBR) / WCCP or an inline L2 bridge (TPROXY) redirects port 80 to the LAN proxy.",
        steps: [
          "Compare with Explicit HIT: here <strong>Steps 1–2</strong> perform a real Client → Local DNS lookup first.",
          "Inspect <strong>Hop 3 (TCP SYN)</strong>: Destination IP is Origin (<code>93.184.216.34:80</code>) and Destination MAC is the Default Gateway (<code>DE:AD:BE:EF:00:01</code>), yet PBR/WCCP or an inline bridge redirects port 80 to the cache!",
          "Check <strong>Hop 7 (200 OK · HIT)</strong>: notice TCP <code>Ack = 1067</code> (= Seq <code>1001</code> + <code>66B</code> GET payload) and zero WAN hops!"
        ],
        takeaway: "Key insight: Transparent proxies require zero browser config because the router (PBR/WCCP) or an inline L2 bridge (TPROXY) intercepts port 80 on the wire."
      },
      "cache-transparent-miss": {
        what: "Full 22-hop Transparent Web Cache MISS showing client DNS first, TCP/80 interception via router PBR/WCCP or inline L2 bridge (TPROXY) on Default Gateway MAC frames, upstream Origin fetch, and caching for future hits.",
        steps: [
          "Compare <strong>Steps 1–2 (Client DNS)</strong> here with <strong>Explicit MISS</strong> (where the Proxy did DNS instead).",
          "Inspect <strong>Hop 3 &amp; Hop 6</strong>: frames carry Default Gateway MAC (<code>DE:AD:BE:EF:00:01</code>) and relative HTTP URI (<code>GET /index.html</code>) because the client is unaware of the proxy.",
          "Watch the proxy fetch from Origin (Hops 7–21) and deliver <code>X-Cache: MISS</code> (<code>Ack = 1067</code>) while warming the cache."
        ],
        takeaway: "Key insight: Transparent proxies intercept traffic in the network (PBR / WCCP / TPROXY), whereas explicit proxies require configuring the client."
      }
    };

    const PREDICT_QUESTIONS = {
      "url-journey:1": {
        q: "Why does the Browser broadcast ARP to FF:FF:FF:FF:FF:FF instead of sending directly to example.com?",
        options: [
          "Ethernet frames cannot carry IPv4 packets without DNS",
          "ARP resolves only the local Gateway's MAC on the same LAN",
          "example.com doesn't have an IP address yet"
        ],
        answer: 1,
        explain: "L2 Ethernet frames can only deliver to a MAC address on the local LAN, so the Browser must first learn its Default Gateway's MAC via ARP."
      },
      "url-journey:5": {
        q: "At the next step (Step 6 · Gateway NAT), which addresses will change in the packet header?",
        options: [
          "Destination IP (example.com) + Destination Port (443)",
          "Only Ethernet MAC addresses (IPv4 stays untouched)",
          "Source IP (private → public) + L2 Src/Dst MACs"
        ],
        answer: 2,
        explain: "Source NAT rewrites Source IP (192.168.1.42 → 203.0.113.5), swaps L2 MACs for the WAN link, decrements TTL, and recalculates both IPv4 & TCP checksums!"
      },
      "l2-arp:1": {
        q: "Who replies to this broadcast ARP Request, and how is the reply addressed?",
        options: [
          "Only Gateway (192.168.1.1), using a Unicast reply to Host A's MAC",
          "Every host on the LAN broadcasts its MAC back",
          "The L2 Switch intercepts it and replies with its own MAC"
        ],
        answer: 0,
        explain: "All hosts hear the broadcast, Host B ignores it, and only the matching IP (Gateway) sends back a direct Unicast ARP Reply (Opcode=2)."
      },
      "l2-switch-learning:1": {
        q: "With an empty MAC table, what two actions does the Switch take when Host A's frame arrives on Port 1?",
        options: [
          "Drop the frame until Host B sends an ARP request",
          "Learn (Host A → Port 1) and Flood out Ports 2 & 3",
          "Learn Host B's MAC and send unicast only to Port 2"
        ],
        answer: 1,
        explain: "Switches always LEARN from Source MAC (Host A → Port 1) and FLOOD unknown Destination MACs out all other ports!"
      },
      "l3-ospf-ls:1": {
        q: "Before running Dijkstra SPF locally, how does Router u learn the weights of remote links?",
        options: [
          "Neighbors only share their distance vectors (like RIP)",
          "BGP sends the internal link costs over TCP port 179",
          "Every router floods Link-State Advertisements (LSAs) across the AS"
        ],
        answer: 2,
        explain: "OSPF routers flood LSAs so every router holds an identical Link-State Database (full topology map) before running Dijkstra locally."
      },
      "l3-rip-dv:1": {
        q: "Link (x,y) is about to jump from cost 4 to 60. Without Poisoned Reverse, what will Router y do next?",
        options: [
          "Immediately switch to its direct cost 60 link to x",
          "Pick z's stale route (cost 1+5=6), creating a y ↔ z loop!",
          "Drop all packets until z's timer expires"
        ],
        answer: 1,
        explain: "Router y doesn't realize z's advertised cost 5 actually went through y itself — triggering the classic Count-to-Infinity routing loop!"
      },
      "l3-bgp-path:5": {
        q: "AS1 now has a 3-hop path via AS2 and a 2-hop path via AS3. Which attribute does BGP evaluate FIRST?",
        options: [
          "Shortest AS-PATH length always wins unconditionally",
          "Lowest IPv4 address of the next-hop router",
          "Highest LOCAL-PREF (local policy) before AS-PATH length"
        ],
        answer: 2,
        explain: "RFC 4271 checks LOCAL-PREF #1! Policy beats hop count — toggle 'High LocalPref=200' above to see AS2 (3 hops) beat AS3 (2 hops)."
      },
      "l3-ipv4-frag:1": {
        q: "When Router R1 splits this datagram across a smaller MTU, what MUST be true about every non-final fragment's data length?",
        options: [
          "It must be a multiple of 8 bytes (and set MF = 1)",
          "It can be any byte count up to MTU − 20",
          "It must include a fresh copy of the TCP/UDP header"
        ],
        answer: 0,
        explain: "RFC 791 measures Fragment Offset in 8-byte units (13 bits), so every non-final fragment carries floor((MTU−20)/8)×8 payload bytes with MF=1."
      },
      "l3-traceroute:3": {
        q: "If Hop 2 has a firewall dropping ICMP replies (* * *), what happens to the TTL=3 probe aimed past Hop 2?",
        options: [
          "Traceroute stops immediately because Hop 2 dropped all traffic",
          "Hop 2 still forwards it normally — Hop 3 & Target still reply!",
          "The TTL=3 probe bounces back from Hop 1 instead"
        ],
        answer: 1,
        explain: "A '* * *' firewall only blocks outbound ICMP error generation; normal transit packets with TTL > 1 are decremented and forwarded cleanly!"
      },
      "tcp-congestion:8": {
        q: "On 3 Duplicate ACKs, how does TCP Reno's new cwnd differ from TCP Tahoe?",
        options: [
          "Both Reno and Tahoe reset cwnd all the way to 1 MSS",
          "Reno keeps growing cwnd linearly without changing ssthresh",
          "Reno halves cwnd (Fast Recovery); Tahoe resets cwnd to 1 MSS"
        ],
        answer: 2,
        explain: "3 Dup ACKs signal mild loss (packets are still getting through), so Reno cuts cwnd in half instead of collapsing to 1 MSS like Tahoe."
      },
      "udp-corrupt:5": {
        q: "Line noise is about to flip 1 bit on the next hop. What will the UDP receiver do when the RFC 1071 checksum fails?",
        options: [
          "Send a TCP-style NACK asking the client to resend",
          "Silently discard the datagram (no ACK, no retransmit request)",
          "Repair the flipped bit automatically using the checksum"
        ],
        answer: 1,
        explain: "The 16-bit RFC 1071 checksum detects errors but cannot correct them — and stateless UDP simply discards corrupted datagrams silently."
      }
    };

    let lastPredictKey = null;
    function renderPredictBox(protocolId, hopId) {
      const key = `${protocolId}:${hopId}`;
      const q = PREDICT_QUESTIONS[key];
      if (!q || !el.predictBox) {
        if (el.predictBox) el.predictBox.hidden = true;
        lastPredictKey = null;
        return;
      }
      const chosen = state.predictAnswers[key];
      const renderKey = `${key}|${chosen === undefined ? "none" : chosen}`;
      if (renderKey === lastPredictKey) return;
      lastPredictKey = renderKey;

      el.predictBox.hidden = false;
      el.predictQuestion.textContent = q.q;
      el.predictOptions.innerHTML = q.options.map((opt, idx) => {
        let cls = "predict-opt";
        if (chosen !== undefined) {
          if (idx === q.answer) cls += " correct";
          else if (idx === chosen) cls += " wrong";
        }
        return `<button type="button" class="${cls}" data-predict-key="${key}" data-predict-idx="${idx}">${opt}</button>`;
      }).join("");

      if (chosen !== undefined) {
        const ok = chosen === q.answer;
        el.predictFeedback.hidden = false;
        el.predictFeedback.className = `predict-feedback ${ok ? "ok" : "no"}`;
        el.predictFeedback.textContent = `${ok ? "✓ Spot on! " : "✕ Not quite — "}${q.explain}`;
      } else {
        el.predictFeedback.hidden = true;
      }
    }

    function renderLabGuide(protocolId) {
      const g = SCENARIO_GUIDES[protocolId];
      if (!g || !el.labGuidePanel) return;
      el.guideWhatText.textContent = g.what;
      el.guideTakeaway.textContent = g.takeaway;
      el.guideStepsList.innerHTML = g.steps.map(s => `<li><span>${s}</span></li>`).join("");
    }

    function setLabGuideOpen(open, persist = true) {
      if (!el.labGuidePanel || !el.btnLabGuide) return;
      el.labGuidePanel.hidden = !open;
      el.btnLabGuide.classList.toggle("active", open);
      el.btnLabGuide.setAttribute("aria-expanded", String(open));
      if (persist) {
        try { localStorage.setItem("pe-guide-open", open ? "1" : "0"); } catch (_) {}
      }
    }

    function toggleLabGuide() {
      if (!el.labGuidePanel) return;
      setLabGuideOpen(el.labGuidePanel.hidden, true);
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


      // L3 Interactive Lab Controls (OSPF, RIP, BGP, IPv4 Fragmentation, ICMP Traceroute)
      function rebuildL3Protocol(id) {
        if (id === "l3-ospf-ls") PROTOCOLS[id] = buildOspfProtocol(ospfConfig);
        else if (id === "l3-rip-dv") PROTOCOLS[id] = buildRipProtocol(ripConfig);
        else if (id === "l3-bgp-path") PROTOCOLS[id] = buildBgpProtocol(bgpConfig);
        else if (id === "l3-ipv4-frag") PROTOCOLS[id] = buildIpv4FragProtocol(fragConfig);
        else if (id === "l3-traceroute") PROTOCOLS[id] = buildTracerouteProtocol(traceConfig);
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

      // IPv4 Fragmentation & Reassembly Lab Controls
      el.fragSizeSelect.addEventListener("change", () => {
        fragConfig.origSize = parseInt(el.fragSizeSelect.value, 10);
        state.hopIndex = 0; state.progress = 0;
        rebuildL3Protocol("l3-ipv4-frag");
      });

      [el.fragMtu1500, el.fragMtu1000, el.fragMtu576].forEach(btn => {
        btn.addEventListener("click", () => {
          fragConfig.mtu = parseInt(btn.dataset.fragMtu, 10);
          [el.fragMtu1500, el.fragMtu1000, el.fragMtu576].forEach(b => b.classList.toggle("active", b === btn));
          state.hopIndex = 0; state.progress = 0;
          rebuildL3Protocol("l3-ipv4-frag");
        });
      });

      // ICMP Traceroute Lab Controls
      [el.traceModeNormal, el.traceModeFw].forEach(btn => {
        btn.addEventListener("click", () => {
          traceConfig.firewallHop2 = btn.dataset.traceMode === "fw";
          el.traceModeNormal.classList.toggle("active", !traceConfig.firewallHop2);
          el.traceModeFw.classList.toggle("active", traceConfig.firewallHop2);
          state.hopIndex = 0; state.progress = 0;
          rebuildL3Protocol("l3-traceroute");
        });
      });

      // L2 Switch Self-Learning Interactive Controls
      [el.swModeCold, el.swModeWarm].forEach(btn => {
        btn.addEventListener("click", () => {
          switchConfig.prelearned = btn.dataset.swMode === "warm";
          el.swModeCold.classList.toggle("active", !switchConfig.prelearned);
          el.swModeWarm.classList.toggle("active", switchConfig.prelearned);
          PROTOCOLS["l2-switch-learning"] = buildSwitchLearningProtocol(switchConfig);
          if (state.protocolId === "l2-switch-learning") {
            state.hopIndex = 0; state.progress = 0;
            state.selectedHopIndex = 0; state.lockedRange = null; state.flippedBytes = {};
            lastCaptureKey = null;
            renderProtocolChrome(); renderSimulationViews(); renderInspector();
          }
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

      // One-Click Wireshark .pcap Export (single capture point — zero duplicate multi-hop frames!)
      function exportCurrentScenarioPcap() {
        if (typeof buildPcapBytes !== "function") return;
        const proto = getProto();
        const anyMutated = Object.keys(state.flippedBytes).length > 0;
        const selected = (typeof selectPcapFrames === "function")
          ? selectPcapFrames(proto, {
              mutatedIndex: anyMutated ? state.selectedHopIndex : undefined,
              mutatedBytes: anyMutated ? evaluateLiveFrame(proto.hops[state.selectedHopIndex]).bytes : undefined
            })
          : {
              frames: proto.hops.map((hop, idx) =>
                idx === state.selectedHopIndex ? evaluateLiveFrame(hop).bytes : hop.bytes
              ),
              capturePoint: "Capture"
            };
        const pcapBytes = buildPcapBytes(selected.frames);
        const blob = new Blob([pcapBytes], { type: "application/vnd.tcpdump.pcap" });
        const suffix = proto.id === "tcp-congestion" ? `-${ccConfig.algo}`
          : proto.id === "l3-ipv4-frag" ? `-mtu${fragConfig.mtu}`
          : proto.id === "l3-traceroute" && traceConfig.firewallHop2 ? "-fw" : "";
        const filename = `${proto.id}${suffix}.pcap`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast(`✓ Exported ${selected.frames.length} packets (${selected.capturePoint}) → ${filename}${anyMutated ? " (with bit-flip!)" : " · Open in Wireshark"}`);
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

      // Default to 3D diorama on desktop, crisp portrait 2D on narrow phones (user toggleable anytime)
      let savedView = null;
      try { savedView = localStorage.getItem("pe-view-mode"); } catch (_) {}
      state.viewMode = (savedView === "2d" || savedView === "3d") ? savedView : (isMobileStage() ? "2d" : "3d");
      syncStageModeVisibility();

      [el.btnView3d, el.btnView2d].forEach(btn => {
        btn.addEventListener("click", () => setViewMode(btn.dataset.view, true));
      });
      el.camZoomOut.addEventListener("click", () => stage3dInstance && stage3dInstance.zoomOut());
      el.camZoomIn.addEventListener("click", () => stage3dInstance && stage3dInstance.zoomIn());
      el.camRotLeft.addEventListener("click", () => stage3dInstance && stage3dInstance.rotateLeft());
      el.camRotRight.addEventListener("click", () => stage3dInstance && stage3dInstance.rotateRight());
      el.camReset.addEventListener("click", () => stage3dInstance && stage3dInstance.resetView());
      el.camLabels.addEventListener("click", () => {
        if (!stage3dInstance) return;
        const on = stage3dInstance.toggleLabels();
        el.camLabels.classList.toggle("active", on);
      });

      // Default Lab Guide to collapsed so first-time visitors see the live animation immediately above the fold
      let guideOpen = false;
      try { guideOpen = localStorage.getItem("pe-guide-open") === "1"; } catch (_) {}
      setLabGuideOpen(guideOpen, false);
      el.btnLabGuide.addEventListener("click", toggleLabGuide);
      el.btnGuideClose.addEventListener("click", () => setLabGuideOpen(false, true));
      el.predictOptions.addEventListener("click", e => {
        const btn = e.target.closest("[data-predict-idx]");
        if (!btn) return;
        const key = btn.dataset.predictKey;
        state.predictAnswers[key] = parseInt(btn.dataset.predictIdx, 10);
        const hop = getHops()[state.hopIndex];
        renderPredictBox(state.protocolId, hop.id);
      });
      if (mobileMQ && mobileMQ.addEventListener) {
        mobileMQ.addEventListener("change", () => { syncStageModeVisibility(); renderSimulationViews(); });
      } else if (mobileMQ && mobileMQ.addListener) {
        mobileMQ.addListener(() => { syncStageModeVisibility(); renderSimulationViews(); });
      }
      el.guideStepsList.addEventListener("click", e => {
        const jumpBtn = e.target.closest("[data-jump-hop]");
        if (!jumpBtn) return;
        const hops = getHops();
        const idx = Math.max(0, Math.min(hops.length - 1, parseInt(jumpBtn.dataset.jumpHop, 10) || 0));
        selectHopAndPause(idx, 1);
      });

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
        else if (e.key === "v" || e.key === "V") {
          if (supports3D(getProto())) { e.preventDefault(); setViewMode(state.viewMode === "3d" ? "2d" : "3d", true); }
        }
        else if (e.key === "g" || e.key === "G") { e.preventDefault(); toggleLabGuide(); }
        else if (e.key === "e" || e.key === "E") { e.preventDefault(); if (ux.exportPcap) ux.exportPcap(); }
      });

      // Do not block first-time visitors with a popup modal — they can open Guide & shortcuts (?) anytime.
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
