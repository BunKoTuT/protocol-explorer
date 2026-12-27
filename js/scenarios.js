/* =============================================================================
   Protocol Explorer — Scenario Builders (L3 Routing, L4 TCP/UDP/TLS, L7 DNS/Cache)
   Depends on Wire (js/wire.js) and RoutingEngine (js/routing.js).
   ============================================================================= */
(function (root) {
  const Wire = root.Wire || (typeof require === "function" ? require("./wire.js") : null);
  const RoutingEngine = root.RoutingEngine || (typeof require === "function" ? require("./routing.js") : null);
  const {
    MACS, IPS,
    buildDnsPayload, buildHttpPayload, buildUdpAppPayload, buildBinaryPayload,
    buildFrame, buildThreeHopTrip
  } = Wire;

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
      const clientHello = buildUdpAppPayload([
        { name: "TLS Record", value: "Handshake (0x16) · TLS 1.3 (0x0304)", raw: "TLS1.3:ClientHello ", desc: "TLS 1.3 ClientHello sent immediately after TCP handshake — includes cipher suites and key share in the very first flight." },
        { name: "Key Share (ECDHE)", value: "X25519 Ephemeral PubKey (32B)", raw: "KeyShare=X25519_PUB_C", desc: "By guessing X25519 up front, TLS 1.3 eliminates an entire round trip compared to TLS 1.2 (1-RTT total!)." }
      ], "TLS 1.3 Record — ClientHello");

      const serverHello = buildUdpAppPayload([
        { name: "TLS Record", value: "ServerHello + EncryptedExtensions", raw: "TLS1.3:ServerHello ", desc: "Server selects TLS_AES_128_GCM_SHA256, returns its X25519 KeyShare, and immediately derives handshake keys!" },
        { name: "Encrypted Auth", value: "{Certificate, CertVerify, Finished}", raw: "ENC[Cert+Verify+Fin]", desc: "Unlike TLS 1.2, the server's Certificate and Finished MAC are already encrypted inside the same 1-RTT flight!" }
      ], "TLS 1.3 Record — ServerHello + Encrypted Flight");

      const clientFinished = buildUdpAppPayload([
        { name: "Handshake Finish", value: "{Client Finished MAC}", raw: "TLS1.3:ClientFin ", desc: "Client verifies server certificate, derives traffic keys, and sends encrypted Finished MAC." },
        { name: "Encrypted App Data", value: "AEAD(GET /index.html HTTP/2)", raw: "AEAD_GCM[GET /]", desc: "Client piggybacks its first encrypted HTTPS request right behind Finished — achieving true 1-RTT HTTPS!" }
      ], "TLS 1.3 Record — Finished + Application Data");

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
          ipId: 0x7e01, seq: 5001, ack: 1041, tcpFlags: 0x18, badgeText: "ServerHello+", pillText: "ServerHello + {Cert,Fin}",
          info: "ServerHello (X25519) + Encrypted {Cert, Verify, Finished}", l7: serverHello,
          titlePrefix: "Phase 2 (ServerHello + Encrypted Auth)",
          descBase: "Server computes the ECDHE shared secret, sends ServerHello + its X25519 share, and encrypts its Certificate + Finished in the same flight!"
        }),
        ...buildThreeHopTrip({
          startId: 7, direction: "out", targetNode: "server", phase: 2, phaseColor: "#34d399", markerId: "arr-green",
          flagClass: "flag-ack", protoLabel: "TLS 1.3", l4: "tcp", clientPort: 51234, targetPort: 443,
          ipId: 0x1e02, seq: 1041, ack: 5041, tcpFlags: 0x18, badgeText: "Fin + AppData", pillText: "{Finished + GET /}",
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


    function createAllProtocols() {
      return {
        "l3-ospf-ls": buildOspfProtocol(ospfConfig),
        "l3-rip-dv": buildRipProtocol(ripConfig),
        "l3-bgp-path": buildBgpProtocol(bgpConfig),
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
      ospfConfig, ripConfig, bgpConfig, ccConfig,
      buildOspfProtocol, buildRipProtocol, buildBgpProtocol,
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
