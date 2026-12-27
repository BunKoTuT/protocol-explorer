/* =============================================================================
   Unit Tests for Protocol Explorer L3 Control Plane Algorithms (OSPF, RIP, BGP)
   Runs under both Node.js (`node test_routing.js`) and macOS JSC (`jsc test_routing.js`)
   ============================================================================= */
if (typeof load === "function") {
  load("routing.js");
} else if (typeof require === "function") {
  globalThis.RoutingEngine = require("./routing.js");
}

let passed = 0;
function assert(cond, msg) {
  if (!cond) throw new Error("Assertion failed: " + msg);
  passed++;
}

// 1. OSPF Dijkstra SPF on Classic 6-router Kurose & Ross graph from source 'u'
{
  const res = RoutingEngine.computeOspfSteps({ source: "u", preset: "classic" });
  const finalStep = res.steps[res.steps.length - 1];
  assert(res.steps.length === 7, "1 LSA step + 6 SPF iterations = 7 steps");
  assert(finalStep.dist.u === 0, "D(u) = 0");
  assert(finalStep.dist.x === 1, "D(x) = 1");
  assert(finalStep.dist.v === 2, "D(v) = 2");
  assert(finalStep.dist.y === 2, "D(y) = 2 via x");
  assert(finalStep.dist.w === 3, "D(w) = 3 via x->y");
  assert(finalStep.dist.z === 4, "D(z) = 4 via x->y->z");
  const zRow = finalStep.tableRows.find(r => r.dest === "z");
  assert(zRow.nextHop === "x" && zRow.cost === 4, "u reaches z via next-hop x with cost 4");
}

// 2. OSPF Link Congestion shifts optimal path to z through v->w->y->z
{
  const res = RoutingEngine.computeOspfSteps({ source: "u", preset: "congested" });
  const finalStep = res.steps[res.steps.length - 1];
  assert(finalStep.dist.w === 4, "With (x,y)=12, D(w) = 4 via u->x->w");
  assert(finalStep.dist.y === 5, "With (x,y)=12, D(y) = 5 via u->x->w->y");
  assert(finalStep.dist.z === 7, "With (x,y)=12, D(z) = 7 via u->x->w->y->z");
}

// 3. RIP Standard vs Poisoned Reverse
{
  const loopRes = RoutingEngine.computeRipSteps({ poisonedReverse: false });
  assert(loopRes.steps.some(s => s.loopWarn), "Standard RIP must demonstrate routing loop");
  assert(loopRes.steps[1].dv.y.cost === 6 && loopRes.steps[1].dv.y.nh === "z", "t1 standard RIP y bounces to cost 6 via z");

  const prRes = RoutingEngine.computeRipSteps({ poisonedReverse: true });
  assert(prRes.steps.every(s => !s.loopWarn), "Poisoned Reverse must avoid routing loop");
  const last = prRes.steps[prRes.steps.length - 1];
  assert(last.dv.z.cost === 50 && last.dv.z.nh === "x", "Poisoned Reverse converges z -> x (50)");
  assert(last.dv.y.cost === 51 && last.dv.y.nh === "z", "Poisoned Reverse converges y -> z (51)");
}

// 4. BGP Shortest AS-Path vs LocalPref Policy Override
{
  const shortRes = RoutingEngine.computeBgpSteps({ policy: "shortest" });
  assert(shortRes.winner === "AS3", "Tie on LocalPref selects shorter AS-Path (AS3)");

  const lpRes = RoutingEngine.computeBgpSteps({ policy: "localpref" });
  assert(lpRes.winner === "AS2", "Higher LocalPref (200 > 100) overrides shorter AS-Path (AS2)");
}

if (typeof print === "function") {
  print("All " + passed + " L3 Routing assertions passed!");
} else {
  console.log("All " + passed + " L3 Routing assertions passed!");
}
