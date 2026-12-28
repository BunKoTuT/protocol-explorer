/* =============================================================================
   Protocol Explorer — L3 Control Plane Algorithms
   1. OSPF Link-State (Dijkstra Shortest-Path First)
   2. RIP Distance-Vector (Bellman-Ford: Count-to-Infinity vs Poisoned Reverse)
   3. BGP Path-Vector (eBGP UPDATE, AS-PATH & LOCAL-PREF Route Selection)
   ============================================================================= */
(function (root) {
  const OSPF_GRAPHS = {
    classic: {
      label: "Classic 6-Router AS",
      nodes: [
        { id: "u", x: 105, y: 154, ip: [10, 0, 1, 1] },
        { id: "v", x: 265, y: 84,  ip: [10, 0, 2, 1] },
        { id: "x", x: 265, y: 226, ip: [10, 0, 3, 1] },
        { id: "w", x: 465, y: 84,  ip: [10, 0, 4, 1] },
        { id: "y", x: 465, y: 226, ip: [10, 0, 5, 1] },
        { id: "z", x: 635, y: 154, ip: [10, 0, 6, 1] }
      ],
      edges: [
        { u: "u", v: "v", w: 2 },
        { u: "u", v: "w", w: 5 },
        { u: "u", v: "x", w: 1 },
        { u: "v", v: "w", w: 3 },
        { u: "v", v: "x", w: 2 },
        { u: "x", v: "w", w: 3 },
        { u: "x", v: "y", w: 1 },
        { u: "w", v: "y", w: 1 },
        { u: "w", v: "z", w: 5 },
        { u: "y", v: "z", w: 2 }
      ]
    },
    congested: {
      label: "Link (x,y) Congested (w=12)",
      nodes: [
        { id: "u", x: 105, y: 154, ip: [10, 0, 1, 1] },
        { id: "v", x: 265, y: 84,  ip: [10, 0, 2, 1] },
        { id: "x", x: 265, y: 226, ip: [10, 0, 3, 1] },
        { id: "w", x: 465, y: 84,  ip: [10, 0, 4, 1] },
        { id: "y", x: 465, y: 226, ip: [10, 0, 5, 1] },
        { id: "z", x: 635, y: 154, ip: [10, 0, 6, 1] }
      ],
      edges: [
        { u: "u", v: "v", w: 2 },
        { u: "u", v: "w", w: 5 },
        { u: "u", v: "x", w: 1 },
        { u: "v", v: "w", w: 3 },
        { u: "v", v: "x", w: 2 },
        { u: "x", v: "w", w: 3 },
        { u: "x", v: "y", w: 12 },
        { u: "w", v: "y", w: 1 },
        { u: "w", v: "z", w: 5 },
        { u: "y", v: "z", w: 2 }
      ]
    },
    fail_ux: {
      label: "Link (u,x) Failed",
      nodes: [
        { id: "u", x: 105, y: 154, ip: [10, 0, 1, 1] },
        { id: "v", x: 265, y: 84,  ip: [10, 0, 2, 1] },
        { id: "x", x: 265, y: 226, ip: [10, 0, 3, 1] },
        { id: "w", x: 465, y: 84,  ip: [10, 0, 4, 1] },
        { id: "y", x: 465, y: 226, ip: [10, 0, 5, 1] },
        { id: "z", x: 635, y: 154, ip: [10, 0, 6, 1] }
      ],
      edges: [
        { u: "u", v: "v", w: 2 },
        { u: "u", v: "w", w: 5 },
        { u: "v", v: "w", w: 3 },
        { u: "v", v: "x", w: 2 },
        { u: "x", v: "w", w: 3 },
        { u: "x", v: "y", w: 1 },
        { u: "w", v: "y", w: 1 },
        { u: "w", v: "z", w: 5 },
        { u: "y", v: "z", w: 2 }
      ]
    }
  };

  function edgeKey(a, b) {
    return a < b ? `${a}-${b}` : `${b}-${a}`;
  }

  function nextHopOf(src, dest, prev) {
    if (dest === src) return "Local";
    if (!prev[dest]) return "—";
    let cur = dest;
    let guard = 0;
    while (prev[cur] && prev[cur] !== src && guard < 20) {
      cur = prev[cur];
      guard++;
    }
    return prev[cur] === src ? cur : "—";
  }

  /**
   * Run Dijkstra SPF on the chosen OSPF graph from `source` and return step-by-step snapshots.
   */
  function computeOspfSteps(cfg) {
    const presetKey = (cfg && OSPF_GRAPHS[cfg.preset]) ? cfg.preset : "classic";
    const graph = OSPF_GRAPHS[presetKey];
    const source = (cfg && graph.nodes.some(n => n.id === cfg.source)) ? cfg.source : "u";

    const adj = {};
    graph.nodes.forEach(n => { adj[n.id] = []; });
    graph.edges.forEach(e => {
      adj[e.u].push({ to: e.v, w: e.w });
      adj[e.v].push({ to: e.u, w: e.w });
    });

    const dist = {};
    const prev = {};
    graph.nodes.forEach(n => { dist[n.id] = n.id === source ? 0 : Infinity; prev[n.id] = null; });

    const visited = new Set();
    const sptEdges = [];
    const steps = [];

    // Step 1: OSPF LSA Flooding (LSDB Sync)
    const firstNeighbor = adj[source][0] ? adj[source][0].to : graph.nodes[1].id;
    steps.push({
      kind: "lsa",
      from: source,
      to: firstNeighbor,
      current: source,
      visited: [],
      sptEdges: [],
      inspectEdge: null,
      dist: { ...dist },
      prev: { ...prev },
      tableRows: graph.nodes.map(n => ({
        dest: n.id, nextHop: n.id === source ? "Local" : "—", cost: n.id === source ? 0 : Infinity
      })),
      badge: "LSA FLOOD",
      pill: `LSA (${source} → AS)`,
      color: "#fbbf24",
      title: `Phase 1 (LSA Flooding) · Routers Sync Link-State Database (${graph.label})`,
      desc: `Every router floods its OSPF Link-State Advertisement (LSA) across the AS so router ${source} builds a complete topology map (${graph.nodes.length} routers, ${graph.edges.length} links) before running Dijkstra SPF.`
    });

    // Steps 2..N+1: Dijkstra SPF iterations
    for (let iter = 1; iter <= graph.nodes.length; iter++) {
      // Pick unvisited node with smallest dist
      let u = null;
      let best = Infinity;
      for (const n of graph.nodes) {
        if (!visited.has(n.id) && dist[n.id] < best) {
          best = dist[n.id];
          u = n.id;
        }
      }
      if (!u) break;

      visited.add(u);
      let addedEdge = null;
      if (prev[u]) {
        addedEdge = edgeKey(prev[u], u);
        sptEdges.push(addedEdge);
      }

      const relaxed = [];
      for (const { to, w } of adj[u]) {
        if (visited.has(to)) continue;
        const cand = dist[u] + w;
        if (cand < dist[to]) {
          const old = dist[to];
          dist[to] = cand;
          prev[to] = u;
          relaxed.push(`${to}: ${old === Infinity ? "∞" : old}→${cand}`);
        }
      }

      const fromNode = prev[u] || source;
      const toNode = u === source ? (adj[source][0] ? adj[source][0].to : u) : u;
      const isLast = visited.size === graph.nodes.length;

      steps.push({
        kind: isLast ? "done" : "spf",
        from: fromNode,
        to: toNode,
        current: u,
        visited: [...visited],
        sptEdges: [...sptEdges],
        inspectEdge: addedEdge,
        dist: { ...dist },
        prev: { ...prev },
        tableRows: graph.nodes.map(n => ({
          dest: n.id,
          nextHop: nextHopOf(source, n.id, prev),
          cost: dist[n.id]
        })),
        badge: isLast ? `SPF DONE (${u})` : `ADD ${u} (d=${dist[u]})`,
        pill: `N' += ${u} (d=${dist[u]})`,
        color: isLast ? "#34d399" : "#38bdf8",
        title: isLast
          ? `SPF Complete · Router ${u} Added (d=${dist[u]}) — Forwarding Table Converged!`
          : `Dijkstra Step ${iter} · Lock Router ${u} (d=${dist[u]}) into N'`,
        desc: relaxed.length
          ? `Select min-cost unvisited router ${u} (cost ${dist[u]}${prev[u] ? ` via ${prev[u]}` : ""}), lock into N' = {${[...visited].join(",")}}, and relax neighbors: ${relaxed.join(", ")}.`
          : `Select min-cost unvisited router ${u} (cost ${dist[u]}${prev[u] ? ` via ${prev[u]}` : ""}) and lock into N' = {${[...visited].join(",")}}. No shorter neighbor paths found.`
      });
    }

    return { graph, source, presetKey, steps };
  }

  /**
   * Classic Kurose & Ross Distance-Vector (RIP) Bad-News / Poisoned Reverse Simulation:
   * Triangle x -- y -- z with c(x,y)=4 -> 60, c(y,z)=1, c(x,z)=50.
   * Demonstrates Count-to-Infinity (standard) vs Instant Loop Break (poisonedReverse=true).
   */
  function computeRipSteps(cfg) {
    const poisoned = !!(cfg && cfg.poisonedReverse);
    const nodes = [
      { id: "x", x: 135, y: 150, ip: [10, 1, 0, 1] },
      { id: "y", x: 375, y: 74,  ip: [10, 1, 0, 2] },
      { id: "z", x: 605, y: 164, ip: [10, 1, 0, 3] }
    ];

    const INF = 16; // Used for display when poisoned; numeric infinity for comparison
    const makeEdges = (xyCost) => [
      { u: "x", v: "y", w: xyCost, highlight: xyCost > 4 },
      { u: "y", v: "z", w: 1 },
      { u: "x", v: "z", w: 50 }
    ];

    const steps = [];
    // Initial converged state before link (x,y) jumps 4 -> 60:
    // y reaches x directly (cost 4, nextHop x); z reaches x via y (cost 5, nextHop y).
    let dy = 4, ny = "x";
    let dz = 5, nz = "y";

    steps.push({
      from: "y", to: "z",
      edges: makeEdges(4),
      dv: { x: { cost: 0, nh: "Local" }, y: { cost: dy, nh: ny }, z: { cost: dz, nh: nz } },
      advText: "D_y(x) = 4",
      badge: "CONVERGED",
      pill: "t0: D_y(x)=4, D_z(x)=5",
      color: "#34d399",
      loopWarn: false,
      title: "t0 (Converged) · Normal State Before Link Failure: c(x,y) = 4",
      desc: "Initially, router y reaches x directly (cost 4) and router z reaches x via y (cost 1 + 4 = 5) instead of its expensive direct link c(x,z) = 50."
    });

    if (!poisoned) {
      // Standard Distance-Vector: c(x,y) jumps 4 -> 60 -> Count-to-Infinity loop!
      // t1: y detects c(x,y)=60, sees z's stale D_z(x)=5 -> sets D_y(x) = min(60, 1+5) = 6 via z!
      dy = 6; ny = "z";
      steps.push({
        from: "y", to: "z",
        edges: makeEdges(60),
        dv: { x: { cost: 0, nh: "Local" }, y: { cost: dy, nh: ny }, z: { cost: dz, nh: nz } },
        advText: "RIP UPDATE: D_y(x) = 6",
        badge: "LOOP! D_y=6",
        pill: "y → z: D_y(x)=6!",
        color: "#f43f5e",
        loopWarn: true,
        title: "t1 (Link Cost 4 → 60!) · y Picks Stale Route Through z → Routing Loop!",
        desc: "c(x,y) jumps from 4 to 60! Router y checks its neighbor table: z still advertises D_z(x) = 5 (which actually went through y!). y sets D_y(x) = 1 + 5 = 6 via z — creating a y ↔ z routing loop!"
      });

      // Bouncing loop steps (t2..t7) showing monotonic Count-to-Infinity
      const bounces = [
        { who: "z", to: "y", dy: 6, ny: "z", dz: 7, nz: "y", t: "t2" },
        { who: "y", to: "z", dy: 8, ny: "z", dz: 7, nz: "y", t: "t3" },
        { who: "z", to: "y", dy: 8, ny: "z", dz: 9, nz: "y", t: "t4" },
        { who: "y", to: "z", dy: 10, ny: "z", dz: 9, nz: "y", t: "t5" },
        { who: "z", to: "y", dy: 10, ny: "z", dz: 11, nz: "y", t: "t6" }
      ];
      bounces.forEach(b => {
        const val = b.who === "y" ? b.dy : b.dz;
        steps.push({
          from: b.who, to: b.to,
          edges: makeEdges(60),
          dv: { x: { cost: 0, nh: "Local" }, y: { cost: b.dy, nh: b.ny }, z: { cost: b.dz, nh: b.nz } },
          advText: `RIP UPDATE: D_${b.who}(x) = ${val}`,
          badge: `BOUNCE ${b.who}→${b.to}`,
          pill: `D_${b.who}(x)=${val} (LOOP)`,
          color: "#fb7185",
          loopWarn: true,
          title: `${b.t} (Count-to-Infinity!) · ${b.who} Updates D_${b.who}(x) = ${val} and Advertises to ${b.to}`,
          desc: `Because ${b.who} routes to x via ${b.to}, every update increments the cost by +1 (${val - 1} → ${val})! This takes 44 message exchanges before finally exceeding c(x,z) = 50.`
        });
      });

      // Final convergence note after 44 iterations
      steps.push({
        from: "z", to: "y",
        edges: makeEdges(60),
        dv: { x: { cost: 0, nh: "Local" }, y: { cost: 51, nh: "z" }, z: { cost: 50, nh: "x" } },
        advText: "After 44 rounds: D_z(x) = 50",
        badge: "t44: DONE",
        pill: "t44: D_z=50, D_y=51",
        color: "#fbbf24",
        loopWarn: false,
        title: "t44 (Eventually Converges) · 44 Iterations Wasted! Switch to Poisoned Reverse Above",
        desc: "Only after 44 wasted RIP rounds does D_z(x) finally reach 50 (choosing direct link z → x) and D_y(x) settle at 51. Toggle 'Poisoned Reverse' above to see this solved in 3 steps!"
      });
    } else {
      // Poisoned Reverse: z lies to y that D_z(x) = ∞ because z routes to x through y!
      steps.push({
        from: "z", to: "y",
        edges: makeEdges(4),
        dv: { x: { cost: 0, nh: "Local" }, y: { cost: 4, nh: "x" }, z: { cost: 5, nh: "y", poisonedToY: true } },
        advText: "POISONED: D_z(x) = ∞ → y",
        badge: "POISON ∞",
        pill: "z → y: D_z(x)=∞",
        color: "#c084fc",
        loopWarn: false,
        title: "t0b (Poisoned Reverse Rule) · z Advertises D_z(x) = ∞ Back to y",
        desc: "Because z routes to x THROUGH y, Poisoned Reverse makes z tell y a white lie: 'My cost to x is ∞!' That guarantees y will never try to route to x through z."
      });

      // t1: c(x,y) jumps 4 -> 60; y sees D_z(x)=∞ so y picks direct cost 60 immediately!
      steps.push({
        from: "y", to: "z",
        edges: makeEdges(60),
        dv: { x: { cost: 0, nh: "Local" }, y: { cost: 60, nh: "x" }, z: { cost: 5, nh: "y", poisonedToY: true } },
        advText: "RIP UPDATE: D_y(x) = 60",
        badge: "NO LOOP!",
        pill: "y → z: D_y(x)=60",
        color: "#38bdf8",
        loopWarn: false,
        title: "t1 (Link Cost 4 → 60) · y Sees D_z(x) = ∞ → Picks Direct Cost 60 (No Loop!)",
        desc: "c(x,y) jumps from 4 to 60! Because z poisoned its advertisement (D_z(x) = ∞), y rejects z and immediately sets D_y(x) = min(60, 1 + ∞) = 60, then informs z."
      });

      // t2: z receives D_y(x)=60, immediately switches to direct link c(x,z)=50, and tells y!
      steps.push({
        from: "z", to: "y",
        edges: makeEdges(60),
        dv: { x: { cost: 0, nh: "Local" }, y: { cost: 60, nh: "x" }, z: { cost: 50, nh: "x" } },
        advText: "RIP UPDATE: D_z(x) = 50",
        badge: "z → x (50)",
        pill: "z → y: D_z(x)=50",
        color: "#2dd4bf",
        loopWarn: false,
        title: "t2 (Fast Switch) · z Switches to Direct Link c(x,z) = 50 & Updates y",
        desc: "Receiving D_y(x) = 60, router z computes min(50, 1 + 60) = 50 via direct link x. Because z no longer routes through y, it now advertises its true cost D_z(x) = 50 to y!"
      });

      // t3: y updates D_y(x) = min(60, 1 + 50) = 51 via z -> CONVERGED!
      steps.push({
        from: "y", to: "z",
        edges: makeEdges(60),
        dv: { x: { cost: 0, nh: "Local" }, y: { cost: 51, nh: "z", poisonedToZ: true }, z: { cost: 50, nh: "x" } },
        advText: "POISONED: D_y(x) = ∞ → z",
        badge: "CONVERGED!",
        pill: "CONVERGED (3 STEPS!)",
        color: "#34d399",
        loopWarn: false,
        title: "t3 (Converged in 3 Steps!) · y Sets D_y(x) = 51 via z & Poisons Back",
        desc: "Router y computes min(60, 1 + 50) = 51 via z (and poisons D_y(x) = ∞ back to z). Zero loops, converged in just 3 steps instead of 44!"
      });
    }

    return { nodes, poisoned, steps };
  }

  /**
   * Inter-AS BGP Path-Vector Simulation across 4 Autonomous Systems (AS1..AS4).
   * Prefix 198.51.100.0/24 is originated by AS4.
   * Policy toggle: "shortest" (AS3 wins 2 hops) vs "localpref" (AS2 wins via LocalPref=200).
   */
  function computeBgpSteps(cfg) {
    const policy = (cfg && cfg.policy === "localpref") ? "localpref" : "shortest";
    const prefix = "198.51.100.0/24";
    const nodes = [
      { id: "AS1", x: 115, y: 142, ip: [198, 51, 1, 1] },
      { id: "AS2", x: 350, y: 74,  ip: [198, 51, 2, 1] },
      { id: "AS3", x: 350, y: 200, ip: [198, 51, 3, 1] },
      { id: "AS5", x: 520, y: 74,  ip: [198, 51, 5, 1] },
      { id: "AS4", x: 635, y: 142, ip: [198, 51, 100, 1] }
    ];
    const edges = [
      { u: "AS1", v: "AS2", w: "eBGP" },
      { u: "AS1", v: "AS3", w: "eBGP" },
      { u: "AS2", v: "AS5", w: "eBGP" },
      { u: "AS5", v: "AS4", w: "eBGP" },
      { u: "AS3", v: "AS4", w: "eBGP" }
    ];

    const lpAS2 = policy === "localpref" ? 200 : 100;
    const lpAS3 = 100;
    const winner = policy === "localpref" ? "AS2" : "AS3";

    const steps = [
      {
        from: "AS4", to: "AS5",
        rib: [
          { via: "AS5", path: "[AS4]", lp: 100, selected: false, status: "In transit" }
        ],
        asPath: "AS4", nextHop: "198.51.100.1", localPref: 100,
        badge: "eBGP UPD 1",
        pill: "AS4 → AS5 [AS4]",
        color: "#38bdf8",
        title: `Step 1 (Originate) · AS4 Advertises ${prefix} to AS5`,
        desc: `AS4 originates prefix ${prefix} and sends a BGP UPDATE over TCP port 179 to peer AS5 with AS-PATH = [AS4] and NEXT-HOP = 198.51.100.1.`
      },
      {
        from: "AS5", to: "AS2",
        rib: [
          { via: "AS2", path: "[AS5, AS4]", lp: lpAS2, selected: false, status: "In transit" }
        ],
        asPath: "AS5, AS4", nextHop: "198.51.5.1", localPref: lpAS2,
        badge: "eBGP UPD 2",
        pill: "AS5 → AS2 [AS5,AS4]",
        color: "#38bdf8",
        title: `Step 2 (Prepend AS5) · AS5 Relays Route to AS2 (AS-PATH = [AS5, AS4])`,
        desc: `AS5 prepends its own ASN and forwards the BGP UPDATE to AS2 with AS-PATH = [AS5, AS4]. Prepending also enables loop detection: any AS seeing its own ASN drops the update.`
      },
      {
        from: "AS2", to: "AS1",
        rib: [
          { via: "AS2", path: "[AS2, AS5, AS4]", lp: lpAS2, selected: true, status: "Candidate 1" }
        ],
        asPath: "AS2, AS5, AS4", nextHop: "198.51.2.1", localPref: lpAS2,
        badge: "UPD → AS1",
        pill: `AS2 → AS1 (LP=${lpAS2})`,
        color: "#c084fc",
        title: `Step 3 (Upper Path) · AS2 Advertises 3-Hop Path to AS1 (LOCAL-PREF = ${lpAS2})`,
        desc: `AS1 receives Candidate 1 from AS2: AS-PATH = [AS2, AS5, AS4] (length 3). AS1's import policy tags this route with LOCAL-PREF = ${lpAS2}.`
      },
      {
        from: "AS4", to: "AS3",
        rib: [
          { via: "AS2", path: "[AS2, AS5, AS4]", lp: lpAS2, selected: true, status: "Candidate 1" },
          { via: "AS3", path: "[AS4]", lp: lpAS3, selected: false, status: "In transit" }
        ],
        asPath: "AS4", nextHop: "198.51.100.1", localPref: lpAS3,
        badge: "eBGP UPD 4",
        pill: "AS4 → AS3 [AS4]",
        color: "#fbbf24",
        title: `Step 4 (Lower Path) · AS4 Advertises ${prefix} Directly to AS3`,
        desc: `Simultaneously, AS4 advertises ${prefix} directly over its lower eBGP peering link to AS3 with AS-PATH = [AS4].`
      },
      {
        from: "AS3", to: "AS1",
        rib: [
          { via: "AS2", path: "[AS2, AS5, AS4]", lp: lpAS2, selected: winner === "AS2", status: winner === "AS2" ? "★ BEST" : "Backup" },
          { via: "AS3", path: "[AS3, AS4]", lp: lpAS3, selected: winner === "AS3", status: winner === "AS3" ? "★ BEST" : "Backup" }
        ],
        asPath: "AS3, AS4", nextHop: "198.51.3.1", localPref: lpAS3,
        badge: "UPD → AS1",
        pill: `AS3 → AS1 (2 Hops)`,
        color: "#fbbf24",
        title: `Step 5 (Shorter Path Arrives) · AS3 Advertises 2-Hop Path [AS3, AS4] to AS1`,
        desc: `AS1 receives Candidate 2 from AS3: AS-PATH = [AS3, AS4] (length 2, LOCAL-PREF = 100). Now AS1 runs the BGP Decision Process!`
      },
      {
        from: "AS1", to: winner,
        rib: [
          { via: "AS2", path: "[AS2, AS5, AS4]", lp: lpAS2, selected: winner === "AS2", status: winner === "AS2" ? "★ BEST" : "Backup" },
          { via: "AS3", path: "[AS3, AS4]", lp: lpAS3, selected: winner === "AS3", status: winner === "AS3" ? "★ BEST" : "Backup" }
        ],
        asPath: winner === "AS2" ? "AS2, AS5, AS4" : "AS3, AS4",
        nextHop: winner === "AS2" ? "198.51.2.1" : "198.51.3.1",
        localPref: winner === "AS2" ? lpAS2 : lpAS3,
        badge: `BEST: ${winner}`,
        pill: `★ SELECT ${winner}`,
        color: "#34d399",
        title: winner === "AS2"
          ? `Step 6 (Policy Wins!) · AS1 Selects AS2 (LOCAL-PREF 200 Beats Shorter AS-Path!)`
          : `Step 6 (Shortest AS-Path!) · AS1 Selects AS3 ([AS3, AS4] = 2 Hops < 3 Hops)`,
        desc: winner === "AS2"
          ? `BGP checks LOCAL-PREF BEFORE AS-PATH length! Because AS2 has LOCAL-PREF 200 > 100 (e.g. a cheaper peering partner), AS1 installs via AS2 even though its AS-PATH is longer (3 hops vs 2)!`
          : `Both candidates tie on LOCAL-PREF (100 = 100), so BGP breaks the tie using shortest AS-PATH: [AS3, AS4] (2 hops) beats [AS2, AS5, AS4] (3 hops). Toggle 'High LocalPref' above to override!`
      }
    ];

    return { nodes, edges, prefix, policy, winner, steps };
  }

  const api = { OSPF_GRAPHS, computeOspfSteps, computeRipSteps, computeBgpSteps, edgeKey };
  root.RoutingEngine = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
