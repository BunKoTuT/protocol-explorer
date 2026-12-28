/* =============================================================================
   Protocol Explorer — Interactive 3D Diorama Stage (Three.js Procedural Meshes)
   Features:
   - Stylized 3D Laptop, Dual-Antenna Router, L2 Switch, Fluffy Cloud & Server Racks
   - Parabolic hop-by-hop 3D Packet Envelope flight with banking tilt
   - Progressive neon cable energy beam gliding along curved floor cables (setDrawRange)
   - Subtle device arrival/departure bounce & halo ring pulse
   - Stationary top-left Packet Pill + live sub-link indicator (zero node overlap!)
   - Smooth damped 360° orbit / pan / zoom camera + graceful 2D fallback
   ============================================================================= */
(function (root) {
  const THREE_CDNS = [
    "https://cdn.jsdelivr.net/npm/three@0.169.0/build/three.module.js",
    "https://unpkg.com/three@0.169.0/build/three.module.js"
  ];

  let THREE = null;
  let loadPromise = null;
  let loadFailed = false;

  async function ensureThree() {
    if (THREE) return THREE;
    if (loadFailed) return null;
    if (loadPromise) return loadPromise;
    loadPromise = (async () => {
      for (const url of THREE_CDNS) {
        try {
          const mod = await import(url);
          if (mod && mod.WebGLRenderer) {
            THREE = mod;
            return THREE;
          }
        } catch (_) {
          // Try next CDN
        }
      }
      loadFailed = true;
      return null;
    })();
    return loadPromise;
  }

  function hexToInt(hex, fallback = 0x38bdf8) {
    if (typeof hex !== "string") return fallback;
    const clean = hex.trim().replace(/^#/, "");
    if (!/^[0-9a-fA-F]{6}$/.test(clean)) return fallback;
    return parseInt(clean, 16);
  }

  function smoothStep01(t) {
    const x = Math.max(0, Math.min(1, t));
    return x * x * (3 - 2 * x);
  }

  function createStage3D({ viewportEl, labelsEl, statusEl, stagePillEl, linkHudEl, onFallback }) {
    let renderer = null;
    let scene = null;
    let camera = null;
    let floorGroup = null;
    let worldGroup = null;
    let trailGroup = null;

    // 3D Packet Envelope + Cable Pulse Head + Drop X
    let packetGroup = null;
    let packetBodyMat = null;
    let packetAccentMat = null;
    let cablePulseDot = null;
    let cablePulseRing = null;
    let dropGroup = null;
    let dropPillEl = null;

    let initialized = false;
    let initializing = false;
    let destroyed = false;

    // Scene state
    let currentSceneKey = null;
    let lastDesc = null;
    let showLabels = true;
    let nodeEntries = [];   // [{ id, label, group, modelGroup, ring, ringMat, baseAccent, dimmed, pos, el, badgeEl }]
    let edgeEntries = [];   // [{ u, v, curve, mesh, mat }]

    // Active multi-hop route segments: [{ u, v, uLabel, vLabel, curve, trailMesh, trailGeom, trailMat, indexCount }]
    let routeSegments = [];
    let activeRouteKey = "";

    // Spherical camera state (smooth damped orbit)
    const camDefault = { theta: 0.0, phi: 0.86, radius: 14.5, targetX: 0, targetZ: 0.75 };
    const camTarget = { ...camDefault };
    const camCur    = { ...camDefault };
    let isDragging = false;
    let dragMode = "orbit";
    let lastPointer = { x: 0, y: 0 };
    let rafId = null;
    let pulseClock = 0;

    // Shared ink outline material cache
    const inkMatCache = new Map();
    function getInkMat(color = 0x09101d, opacity = 0.68) {
      const k = `${color}_${opacity}`;
      if (!inkMatCache.has(k)) {
        inkMatCache.set(k, new THREE.LineBasicMaterial({ color, transparent: opacity < 1, opacity }));
      }
      return inkMatCache.get(k);
    }

    function addPart(parent, geom, mat, pos = [0, 0, 0], rot = [0, 0, 0], outline = true) {
      const mesh = new THREE.Mesh(geom, mat);
      mesh.position.set(pos[0], pos[1], pos[2]);
      mesh.rotation.set(rot[0], rot[1], rot[2]);
      mesh.castShadow = true;
      mesh.receiveShadow = true;
      if (outline) {
        const edges = new THREE.EdgesGeometry(geom, 24);
        const line = new THREE.LineSegments(edges, getInkMat(0x09101d, 0.62));
        mesh.add(line);
      }
      parent.add(mesh);
      return mesh;
    }

    function matStd(color, roughness = 0.55, metalness = 0.12, emissive = 0x000000, emissiveIntensity = 0) {
      return new THREE.MeshStandardMaterial({ color, roughness, metalness, emissive, emissiveIntensity });
    }

    /* -----------------------------------------------------------------------
       Procedural Stylized 3D Hardware Models
       ----------------------------------------------------------------------- */
    function buildLaptopMesh(accentInt) {
      const g = new THREE.Group();
      const bodyMat = matStd(0xe2e8dc, 0.48, 0.12);
      const darkMat = matStd(0x182234, 0.62, 0.18);
      const screenBg = matStd(0x0d1b2a, 0.35, 0.1, accentInt, 0.18);
      const glowBar = matStd(accentInt, 0.2, 0.1, accentInt, 0.85);

      addPart(g, new THREE.BoxGeometry(1.16, 0.09, 0.82), bodyMat, [0, 0.045, 0.06]);
      addPart(g, new THREE.BoxGeometry(0.96, 0.02, 0.42), darkMat, [0, 0.095, -0.04], [0, 0, 0], false);
      addPart(g, new THREE.BoxGeometry(0.32, 0.015, 0.18), matStd(0xbcc6bc, 0.5, 0.1), [0, 0.095, 0.28], [0, 0, 0], false);

      const lid = new THREE.Group();
      lid.position.set(0, 0.09, -0.34);
      lid.rotation.x = -0.22;
      addPart(lid, new THREE.BoxGeometry(1.16, 0.78, 0.07), bodyMat, [0, 0.39, 0]);
      addPart(lid, new THREE.BoxGeometry(1.02, 0.64, 0.02), screenBg, [0, 0.40, 0.036], [0, 0, 0], false);
      addPart(lid, new THREE.BoxGeometry(0.62, 0.035, 0.015), glowBar, [-0.14, 0.56, 0.048], [0, 0, 0], false);
      addPart(lid, new THREE.BoxGeometry(0.46, 0.03, 0.015), matStd(0x94a3b8, 0.4, 0.1, 0x94a3b8, 0.3), [-0.22, 0.47, 0.048], [0, 0, 0], false);
      addPart(lid, new THREE.BoxGeometry(0.72, 0.03, 0.015), matStd(0x34d399, 0.3, 0.1, 0x34d399, 0.65), [-0.09, 0.38, 0.048], [0, 0, 0], false);
      addPart(lid, new THREE.BoxGeometry(0.36, 0.03, 0.015), glowBar, [-0.27, 0.29, 0.048], [0, 0, 0], false);
      g.add(lid);
      return { group: g, height: 1.05 };
    }

    function buildRouterMesh(accentInt) {
      const g = new THREE.Group();
      const creamMat = matStd(0xe6eadf, 0.46, 0.08);
      const trimMat  = matStd(0x273549, 0.55, 0.22);
      const antMat   = matStd(0x1f2937, 0.5, 0.25);
      const ledOn    = matStd(0x34d399, 0.2, 0.1, 0x34d399, 1.1);
      const ledAcc   = matStd(accentInt, 0.2, 0.1, accentInt, 1.1);

      addPart(g, new THREE.BoxGeometry(1.12, 0.08, 0.78), trimMat, [0, 0.04, 0]);
      addPart(g, new THREE.BoxGeometry(1.08, 0.24, 0.74), creamMat, [0, 0.20, 0]);
      addPart(g, new THREE.BoxGeometry(0.92, 0.025, 0.12), ledAcc, [0, 0.325, -0.18], [0, 0, 0], false);
      [-0.32, -0.14, 0.04, 0.22].forEach((lx, i) => {
        addPart(g, new THREE.BoxGeometry(0.08, 0.05, 0.03), i === 0 ? ledAcc : ledOn, [lx, 0.20, 0.375], [0, 0, 0], false);
      });
      [-0.36, 0.36].forEach((ax, i) => {
        const tilt = i === 0 ? 0.16 : -0.16;
        addPart(g, new THREE.CylinderGeometry(0.038, 0.05, 0.78, 10), antMat, [ax, 0.62, -0.26], [-0.14, 0, tilt]);
        addPart(g, new THREE.SphereGeometry(0.046, 10, 10), ledAcc, [ax - Math.sin(tilt) * 0.38, 0.99, -0.32], [0, 0, 0], false);
      });
      return { group: g, height: 1.12 };
    }

    function buildSwitchMesh(accentInt) {
      const g = new THREE.Group();
      const bodyMat = matStd(0xdce4e8, 0.45, 0.18);
      const faceMat = matStd(0x162033, 0.55, 0.22);
      const topMat  = matStd(accentInt, 0.42, 0.14, accentInt, 0.18);
      const portLed = matStd(0x34d399, 0.2, 0.1, 0x34d399, 1.0);

      addPart(g, new THREE.BoxGeometry(1.34, 0.28, 0.76), bodyMat, [0, 0.14, 0]);
      addPart(g, new THREE.BoxGeometry(1.26, 0.05, 0.68), topMat, [0, 0.295, 0]);
      addPart(g, new THREE.BoxGeometry(1.22, 0.18, 0.04), faceMat, [0, 0.14, 0.38], [0, 0, 0], false);
      for (let i = 0; i < 6; i++) {
        const px = -0.45 + i * 0.18;
        addPart(g, new THREE.BoxGeometry(0.11, 0.09, 0.03), matStd(0x0a0f1c, 0.7, 0.2), [px, 0.12, 0.40], [0, 0, 0], false);
        addPart(g, new THREE.BoxGeometry(0.05, 0.03, 0.03), portLed, [px, 0.19, 0.40], [0, 0, 0], false);
      }
      return { group: g, height: 0.75 };
    }

    function buildCloudMesh(accentInt) {
      const g = new THREE.Group();
      const cloudMat = matStd(0xe8efe8, 0.55, 0.05);
      const puffs = [
        [0.0,  0.42, 0.0,  0.44],
        [-0.44, 0.34, 0.08, 0.34],
        [0.44,  0.34, 0.06, 0.34],
        [-0.22, 0.56, -0.08, 0.33],
        [0.24,  0.54, -0.06, 0.31],
        [0.0,   0.32, 0.24, 0.30]
      ];
      puffs.forEach(([x, y, z, r]) => {
        const m = new THREE.Mesh(new THREE.SphereGeometry(r, 18, 14), cloudMat);
        m.position.set(x, y, z);
        m.scale.set(1.06, 0.88, 0.94);
        m.castShadow = true;
        m.receiveShadow = true;
        g.add(m);
      });
      const globe = new THREE.Mesh(
        new THREE.SphereGeometry(0.24, 16, 12),
        matStd(0x0f766e, 0.35, 0.15, accentInt, 0.35)
      );
      globe.position.set(0, 0.68, 0);
      const wire = new THREE.LineSegments(
        new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(0.255, 1)),
        getInkMat(0xa7f3d0, 0.85)
      );
      globe.add(wire);
      g.add(globe);
      return { group: g, height: 1.05 };
    }

    function buildServerMesh(accentInt) {
      const g = new THREE.Group();
      const chassisMat = matStd(0xe4e8df, 0.46, 0.12);
      const capMat     = matStd(accentInt, 0.42, 0.14, accentInt, 0.22);
      const bayMat     = matStd(0x1e293b, 0.6, 0.2);
      const ledGreen   = matStd(0x34d399, 0.2, 0.1, 0x34d399, 1.1);
      const ledAcc     = matStd(accentInt, 0.2, 0.1, accentInt, 1.1);

      addPart(g, new THREE.BoxGeometry(0.86, 1.12, 0.78), chassisMat, [0, 0.56, 0]);
      addPart(g, new THREE.BoxGeometry(0.90, 0.14, 0.82), capMat, [0, 1.16, 0]);
      [0.24, 0.54, 0.84].forEach((by, i) => {
        addPart(g, new THREE.BoxGeometry(0.68, 0.18, 0.04), bayMat, [0, by, 0.39], [0, 0, 0], false);
        addPart(g, new THREE.BoxGeometry(0.32, 0.035, 0.03), matStd(0x94a3b8, 0.4, 0.1), [-0.12, by, 0.415], [0, 0, 0], false);
        addPart(g, new THREE.BoxGeometry(0.06, 0.06, 0.03), i === 2 ? ledAcc : ledGreen, [0.22, by, 0.415], [0, 0, 0], false);
      });
      return { group: g, height: 1.32 };
    }

    function buildDeviceModel(kind, accentInt) {
      if (kind === "laptop") return buildLaptopMesh(accentInt);
      if (kind === "router") return buildRouterMesh(accentInt);
      if (kind === "switch") return buildSwitchMesh(accentInt);
      if (kind === "cloud")  return buildCloudMesh(accentInt);
      return buildServerMesh(accentInt);
    }

    /** Stylized 3D Packet Envelope (flies in a parabolic arc above the glowing cable!) */
    function buildPacketEnvelope() {
      const g = new THREE.Group();
      packetBodyMat = new THREE.MeshStandardMaterial({
        color: 0x38bdf8, emissive: 0x38bdf8, emissiveIntensity: 0.45, roughness: 0.28, metalness: 0.1
      });
      packetAccentMat = new THREE.MeshStandardMaterial({
        color: 0xf8fafc, emissive: 0x38bdf8, emissiveIntensity: 0.25, roughness: 0.3, metalness: 0.05
      });

      // Envelope body (rounded-feel crisp datagram block)
      addPart(g, new THREE.BoxGeometry(0.48, 0.30, 0.14), packetBodyMat, [0, 0, 0], [0, 0, 0], true);
      // White address stripe / top flap accent on both front & back faces
      addPart(g, new THREE.BoxGeometry(0.42, 0.04, 0.155), packetAccentMat, [0, 0.09, 0], [0, 0, 0], false);
      // Crisp V-flap chevron lines on front & back of the envelope
      const flapPts = [
        new THREE.Vector3(-0.22, 0.13, 0.075),
        new THREE.Vector3(0.0,  -0.02, 0.075),
        new THREE.Vector3(0.22,  0.13, 0.075)
      ];
      const flapFront = new THREE.Line(new THREE.BufferGeometry().setFromPoints(flapPts), getInkMat(0xffffff, 0.92));
      const flapBack = flapFront.clone();
      flapBack.position.z = -0.15;
      g.add(flapFront, flapBack);

      return g;
    }

    /* -----------------------------------------------------------------------
       Floor Grid, Lighting & Persistent Packet / Trail / Drop Actors
       ----------------------------------------------------------------------- */
    function initWebGL() {
      const w = Math.max(320, viewportEl.clientWidth || 720);
      const h = Math.max(280, viewportEl.clientHeight || 390);

      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false, powerPreference: "high-performance" });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setSize(w, h, false);
      renderer.shadowMap.enabled = true;
      renderer.shadowMap.type = THREE.PCFSoftShadowMap;
      renderer.toneMapping = THREE.ACESFilmicToneMapping;
      renderer.toneMappingExposure = 1.08;
      renderer.domElement.className = "stage-3d-canvas";
      viewportEl.prepend(renderer.domElement);

      scene = new THREE.Scene();
      scene.background = new THREE.Color(0x0d1118);
      scene.fog = new THREE.FogExp2(0x0d1118, 0.02);

      camera = new THREE.PerspectiveCamera(34, w / h, 0.1, 100);

      const hemi = new THREE.HemisphereLight(0xdbeafe, 0x0b1726, 1.18);
      scene.add(hemi);

      const keyLight = new THREE.DirectionalLight(0xfffbeb, 1.45);
      keyLight.position.set(7, 13, 8);
      keyLight.castShadow = true;
      keyLight.shadow.mapSize.set(1024, 1024);
      keyLight.shadow.camera.near = 2;
      keyLight.shadow.camera.far = 38;
      keyLight.shadow.camera.left = -10;
      keyLight.shadow.camera.right = 10;
      keyLight.shadow.camera.top = 8;
      keyLight.shadow.camera.bottom = -8;
      keyLight.shadow.bias = -0.0008;
      scene.add(keyLight);

      const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.55);
      rimLight.position.set(-8, 6, -7);
      scene.add(rimLight);

      // Perspective grid floor
      floorGroup = new THREE.Group();
      const plane = new THREE.Mesh(
        new THREE.PlaneGeometry(52, 52),
        new THREE.MeshStandardMaterial({ color: 0x0a1622, roughness: 0.92, metalness: 0.05 })
      );
      plane.rotation.x = -Math.PI / 2;
      plane.position.y = -0.01;
      plane.receiveShadow = true;
      floorGroup.add(plane);

      const grid = new THREE.GridHelper(40, 40, 0x222b3a, 0x151b26);
      grid.position.y = 0.002;
      if (Array.isArray(grid.material)) {
        grid.material.forEach(m => { m.transparent = true; m.opacity = 0.72; });
      } else {
        grid.material.transparent = true;
        grid.material.opacity = 0.72;
      }
      floorGroup.add(grid);
      scene.add(floorGroup);

      worldGroup = new THREE.Group();
      scene.add(worldGroup);

      trailGroup = new THREE.Group();
      scene.add(trailGroup);

      // 3D Flying Packet Envelope
      packetGroup = buildPacketEnvelope();
      packetGroup.visible = false;
      scene.add(packetGroup);

      // Glowing Energy Pulse Head gliding right along the floor cable underneath the packet!
      cablePulseDot = new THREE.Mesh(
        new THREE.SphereGeometry(0.11, 14, 12),
        new THREE.MeshBasicMaterial({ color: 0xffffff })
      );
      cablePulseDot.visible = false;
      scene.add(cablePulseDot);

      cablePulseRing = new THREE.Mesh(
        new THREE.RingGeometry(0.14, 0.22, 24),
        new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.85, side: THREE.DoubleSide })
      );
      cablePulseRing.rotation.x = -Math.PI / 2;
      cablePulseRing.visible = false;
      scene.add(cablePulseRing);

      // Red 3D X Drop Marker
      dropGroup = new THREE.Group();
      const xMat = new THREE.MeshStandardMaterial({ color: 0xf43f5e, emissive: 0xf43f5e, emissiveIntensity: 0.9, roughness: 0.3 });
      const bar1 = new THREE.Mesh(new THREE.BoxGeometry(0.56, 0.11, 0.11), xMat);
      bar1.rotation.z = Math.PI / 4;
      const bar2 = new THREE.Mesh(new THREE.BoxGeometry(0.56, 0.11, 0.11), xMat);
      bar2.rotation.z = -Math.PI / 4;
      dropGroup.add(bar1, bar2);
      dropGroup.visible = false;
      scene.add(dropGroup);

      // Compact drop-only floating callout (normal packets use the clean stationary top-left pill!)
      dropPillEl = document.createElement("div");
      dropPillEl.className = "s3d-drop-pill";
      dropPillEl.hidden = true;
      labelsEl.appendChild(dropPillEl);

      bindPointerControls(renderer.domElement);
      if (typeof ResizeObserver === "function") {
        const ro = new ResizeObserver(() => resize());
        ro.observe(viewportEl);
      }
      window.addEventListener("resize", resize);

      initialized = true;
      startRenderLoop();
    }

    function bindPointerControls(domEl) {
      domEl.addEventListener("pointerdown", e => {
        isDragging = true;
        dragMode = (e.button === 2 || e.shiftKey) ? "pan" : "orbit";
        lastPointer = { x: e.clientX, y: e.clientY };
        domEl.setPointerCapture(e.pointerId);
      });
      domEl.addEventListener("pointermove", e => {
        if (!isDragging) return;
        const dx = e.clientX - lastPointer.x;
        const dy = e.clientY - lastPointer.y;
        lastPointer = { x: e.clientX, y: e.clientY };
        if (dragMode === "orbit") {
          camTarget.theta -= dx * 0.008;
          camTarget.phi = Math.max(0.35, Math.min(1.38, camTarget.phi - dy * 0.006));
        } else {
          camTarget.targetX = Math.max(-5, Math.min(5, camTarget.targetX - dx * 0.014));
          camTarget.targetZ = Math.max(-4, Math.min(4, camTarget.targetZ - dy * 0.014));
        }
      });
      const stopDrag = () => { isDragging = false; };
      domEl.addEventListener("pointerup", stopDrag);
      domEl.addEventListener("pointercancel", stopDrag);
      domEl.addEventListener("contextmenu", e => e.preventDefault());
      domEl.addEventListener("wheel", e => {
        e.preventDefault();
        camTarget.radius = Math.max(6.5, Math.min(24, camTarget.radius + e.deltaY * 0.012));
      }, { passive: false });
    }

    function resize() {
      if (!renderer || !camera || !viewportEl) return;
      const w = viewportEl.clientWidth;
      const h = viewportEl.clientHeight;
      if (w < 40 || h < 40) return;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    }

    /* -----------------------------------------------------------------------
       Build / Rebuild 3D Topology Diorama & Progressive Active Route Trails
       ----------------------------------------------------------------------- */
    function clearTrails() {
      while (trailGroup.children.length > 0) {
        const obj = trailGroup.children[0];
        if (obj.geometry) obj.geometry.dispose();
        if (obj.material) obj.material.dispose();
        trailGroup.remove(obj);
      }
      routeSegments = [];
      activeRouteKey = "";
    }

    function clearWorld() {
      clearTrails();
      while (worldGroup.children.length > 0) {
        worldGroup.remove(worldGroup.children[0]);
      }
      nodeEntries.forEach(n => n.el.remove());
      nodeEntries = [];
      edgeEntries = [];
    }

    function makeCableCurve(pA, pB, idx) {
      const dir = new THREE.Vector3().subVectors(pB, pA);
      const len = dir.length();
      const unit = len > 0.001 ? dir.clone().divideScalar(len) : new THREE.Vector3(1, 0, 0);
      const inset = Math.min(0.56, len * 0.24);
      const sA = new THREE.Vector3(pA.x + unit.x * inset, 0.06, pA.z + unit.z * inset);
      const sB = new THREE.Vector3(pB.x - unit.x * inset, 0.06, pB.z - unit.z * inset);
      const mid = new THREE.Vector3().addVectors(sA, sB).multiplyScalar(0.5);
      const perp = new THREE.Vector3(-unit.z, 0, unit.x);
      const sway = (idx % 2 === 0 ? 1 : -1) * Math.min(0.38, len * 0.09);
      const c1 = new THREE.Vector3().lerpVectors(sA, sB, 0.33).addScaledVector(perp, sway * 0.8);
      const c2 = new THREE.Vector3().lerpVectors(sA, sB, 0.67).addScaledVector(perp, -sway * 0.45);
      c1.y = 0.055;
      mid.y = 0.055;
      c2.y = 0.055;
      return new THREE.CatmullRomCurve3([sA, c1, mid, c2, sB]);
    }

    function rebuildTopology(desc) {
      clearWorld();
      currentSceneKey = desc.sceneKey;
      const byId = {};

      const xs = desc.nodes.map(n => n.x);
      const zs = desc.nodes.map(n => n.z);
      const minZ = Math.min(...zs);
      const maxZ = Math.max(...zs);
      const rawSpanZ = maxZ - minZ;
      const spanX = Math.max(4, Math.max(...xs) - Math.min(...xs));
      const spanZ = Math.max(2, rawSpanZ);
      const cx = (Math.max(...xs) + Math.min(...xs)) / 2;
      const cz = (maxZ + minZ) / 2;
      const aspect = Math.max(1.2, (viewportEl.clientWidth || 800) / Math.max(240, viewportEl.clientHeight || 390));
      const vFovRad = (camera.fov * Math.PI) / 180;
      const hFovRad = 2 * Math.atan(Math.tan(vFovRad / 2) * aspect);
      const distForX = ((spanX + 4.4) / 2) / Math.tan(hFovRad / 2);
      const distForZ = ((spanZ + 7.6) / 2) / Math.tan(vFovRad / 2);
      camDefault.targetX = cx;
      camDefault.targetZ = cz + (rawSpanZ > 1.1 ? 0.15 : 0.65);
      camDefault.radius = Math.max(12.2, Math.min(23.5, Math.max(distForX, distForZ) * 1.12));
      Object.assign(camTarget, camDefault);
      Object.assign(camCur, camDefault);

      // 1. Build 3D Device Nodes + Ground Halo Rings + Crisp HTML Labels
      desc.nodes.forEach(n => {
        const accentInt = hexToInt(n.color, 0x38bdf8);
        const holder = new THREE.Group();
        holder.position.set(n.x, 0, n.z);

        const built = buildDeviceModel(n.kind, accentInt);
        if (n.dimmed) {
          built.group.traverse(ch => {
            if (ch.material && ch.material.clone) {
              ch.material = ch.material.clone();
              ch.material.transparent = true;
              ch.material.opacity = 0.32;
            }
          });
        }
        holder.add(built.group);

        const ringMat = new THREE.MeshBasicMaterial({
          color: accentInt, transparent: true, opacity: n.dimmed ? 0.14 : 0.42, side: THREE.DoubleSide
        });
        const ring = new THREE.Mesh(new THREE.RingGeometry(0.72, 0.80, 36), ringMat);
        ring.rotation.x = -Math.PI / 2;
        ring.position.y = 0.012;
        holder.add(ring);

        worldGroup.add(holder);

        const lbl = document.createElement("div");
        lbl.className = `s3d-node-label${n.dimmed ? " dimmed" : ""}`;
        lbl.style.setProperty("--node-col", n.color || "#38bdf8");
        lbl.innerHTML = `
          <div class="s3d-node-name">${n.label}</div>
          ${n.sub ? `<div class="s3d-node-sub">${n.sub}</div>` : ""}
          <div class="s3d-node-badge" hidden></div>
        `;
        labelsEl.appendChild(lbl);

        const labelAbove = n.labelPos === "above"
          ? true
          : n.labelPos === "below"
          ? false
          : (rawSpanZ > 1.1 && n.z < cz - 0.25);

        const entry = {
          id: n.id,
          label: n.label,
          group: holder,
          modelGroup: built.group,
          ring,
          ringMat,
          baseAccent: accentInt,
          dimmed: !!n.dimmed,
          labelAbove,
          height: built.height,
          pos: new THREE.Vector3(n.x, 0, n.z),
          el: lbl,
          badgeEl: lbl.querySelector(".s3d-node-badge")
        };
        nodeEntries.push(entry);
        byId[n.id] = entry;
      });

      // 2. Build Neutral Cream 3D Floor Cables
      desc.edges.forEach((e, idx) => {
        const a = byId[e.u], b = byId[e.v];
        if (!a || !b) return;
        const curve = makeCableCurve(a.pos, b.pos, idx);
        const tubeGeom = new THREE.TubeGeometry(curve, 32, 0.048, 8, false);
        const tubeMat = new THREE.MeshStandardMaterial({
          color: 0xd0d8c8,
          emissive: 0x000000,
          emissiveIntensity: 0.0,
          roughness: 0.58,
          metalness: 0.06,
          transparent: true,
          opacity: (a.dimmed || b.dimmed) ? 0.28 : 0.82
        });
        const mesh = new THREE.Mesh(tubeGeom, tubeMat);
        mesh.castShadow = true;
        mesh.receiveShadow = true;
        worldGroup.add(mesh);
        edgeEntries.push({ u: e.u, v: e.v, curve, mesh, mat: tubeMat });
      });
    }

    function rebuildRouteSegments(routeIds, activeInt) {
      clearTrails();
      if (!routeIds || routeIds.length < 2) return;
      const byId = Object.fromEntries(nodeEntries.map(n => [n.id, n]));
      activeRouteKey = routeIds.join(">");

      for (let i = 0; i < routeIds.length - 1; i++) {
        const u = routeIds[i], v = routeIds[i + 1];
        const nU = byId[u], nV = byId[v];
        if (!nU || !nV) continue;

        const edge = edgeEntries.find(e => (e.u === u && e.v === v) || (e.u === v && e.v === u));
        let segCurve;
        if (edge) {
          const pts = edge.curve.getPoints(28);
          if (edge.u !== u) pts.reverse();
          segCurve = new THREE.CatmullRomCurve3(pts.map(p => new THREE.Vector3(p.x, p.y + 0.012, p.z)));
        } else {
          segCurve = makeCableCurve(nU.pos, nV.pos, i);
        }

        const tubularSegs = 40;
        const radialSegs = 8;
        const trailGeom = new THREE.TubeGeometry(segCurve, tubularSegs, 0.066, radialSegs, false);
        const indexCount = trailGeom.index ? trailGeom.index.count : 0;
        trailGeom.setDrawRange(0, 0);

        const trailMat = new THREE.MeshStandardMaterial({
          color: activeInt,
          emissive: activeInt,
          emissiveIntensity: 0.95,
          roughness: 0.25,
          metalness: 0.1
        });
        const trailMesh = new THREE.Mesh(trailGeom, trailMat);
        trailGroup.add(trailMesh);

        routeSegments.push({
          u, v,
          uLabel: nU.label,
          vLabel: nV.label,
          curve: segCurve,
          trailMesh,
          trailGeom,
          trailMat,
          indexCount,
          radialSegs
        });
      }
    }

    function applyState(desc) {
      if (!initialized || !desc) return;
      if (desc.sceneKey !== currentSceneKey) {
        rebuildTopology(desc);
      }

      const activeInt = hexToInt(desc.activeColor, 0x38bdf8);
      const routeIds = desc.routeNodeIds || [];
      const rKey = routeIds.join(">");
      if (rKey !== activeRouteKey) {
        rebuildRouteSegments(routeIds, activeInt);
      }

      // 1. Update Stationary Top-Left Packet Status Pill (just like reference!)
      if (stagePillEl) {
        stagePillEl.textContent = desc.pillText || "";
        stagePillEl.style.background = desc.activeColor || "#38bdf8";
        stagePillEl.style.color = "#06101c";
        stagePillEl.hidden = !desc.pillText;
      }

      // 2. Highlight OSPF/BGP SPT static edges softly; base cables stay clean cream so neon beam pops!
      const sptPairs = new Set(desc.sptPairs || []);
      edgeEntries.forEach(e => {
        const isSpt = sptPairs.has(`${e.u}|${e.v}`) || sptPairs.has(`${e.v}|${e.u}`);
        if (isSpt) {
          e.mat.color.setHex(0x34d399);
          e.mat.emissive.setHex(0x34d399);
          e.mat.emissiveIntensity = 0.35;
          e.mat.opacity = 0.95;
        } else {
          e.mat.color.setHex(0xd0d8c8);
          e.mat.emissive.setHex(0x000000);
          e.mat.emissiveIntensity = 0.0;
          e.mat.opacity = 0.78;
        }
      });

      // 3. Compute Hop-by-Hop Parabolic Arc Position & Progressive Cable Beam
      // Map flight across 0..0.86 so packet reaches 100% arrival & briefly settles before advancing
      const TRAVEL_END = 0.86;
      const segCount = routeSegments.length;
      const dropAt = desc.dropAt || 0.55;
      const travelNorm = Math.max(0, Math.min(1, desc.progress / TRAVEL_END));
      const rawP = desc.dropped ? Math.min(travelNorm, dropAt) : desc.corrupted ? Math.min(travelNorm, 0.92) : travelNorm;
      const clampedP = Math.max(0, Math.min(1, rawP));
      const isDroppedNow = desc.dropped && travelNorm >= Math.max(0.18, dropAt - 0.03);
      const isCorruptNow = desc.corrupted && travelNorm >= 0.85;

      let activeNodeIdA = routeIds[0];
      let activeNodeIdB = routeIds[routeIds.length - 1];
      let curSegIdx = 0;
      let curSegT = 0;

      if (segCount > 0) {
        const scaled = clampedP * segCount;
        curSegIdx = Math.min(segCount - 1, Math.floor(scaled));
        curSegT = clampedP >= 1 ? 1 : (scaled - curSegIdx);
        const easedT = smoothStep01(curSegT);
        const seg = routeSegments[curSegIdx];
        activeNodeIdA = seg.u;
        activeNodeIdB = seg.v;

        // Progressive glowing cable beam: past segments fully lit, current segment grows smoothly to easedT!
        routeSegments.forEach((s, idx) => {
          s.trailMat.color.setHex(activeInt);
          s.trailMat.emissive.setHex(activeInt);
          if (idx < curSegIdx) {
            s.trailGeom.setDrawRange(0, s.indexCount);
            s.trailMat.emissiveIntensity = 0.55;
          } else if (idx === curSegIdx) {
            const rings = Math.floor(easedT * 40);
            const tris = rings * s.radialSegs * 6;
            s.trailGeom.setDrawRange(0, Math.min(s.indexCount, tris));
            s.trailMat.emissiveIntensity = 1.1;
          } else {
            s.trailGeom.setDrawRange(0, 0);
          }
        });

        // Position cable pulse dot & flying 3D packet envelope in a smooth parabolic arc!
        const cablePt = seg.curve.getPoint(easedT);
        const tangent = seg.curve.getTangent(easedT).normalize();
        const arcH = Math.sin(easedT * Math.PI) * 0.78;

        cablePulseDot.position.set(cablePt.x, cablePt.y + 0.04, cablePt.z);
        cablePulseRing.position.set(cablePt.x, cablePt.y + 0.02, cablePt.z);
        cablePulseRing.material.color.setHex(activeInt);

        if (isDroppedNow || isCorruptNow) {
          dropGroup.position.set(cablePt.x, cablePt.y + 0.42, cablePt.z);
          dropGroup.visible = true;
          packetGroup.visible = false;
          cablePulseDot.visible = false;
          cablePulseRing.visible = false;
          dropPillEl.textContent = isDroppedNow ? `✕ ${desc.dropReason || "DROPPED"}` : "✕ CHECKSUM FAIL";
          dropPillEl.hidden = false;
        } else {
          dropGroup.visible = false;
          dropPillEl.hidden = true;
          packetBodyMat.color.setHex(activeInt);
          packetBodyMat.emissive.setHex(activeInt);
          packetAccentMat.emissive.setHex(activeInt);

          packetGroup.position.set(cablePt.x, 0.36 + arcH, cablePt.z);
          // Orient envelope gracefully along flight direction with gentle climb/dive pitch
          const yaw = Math.atan2(tangent.x, tangent.z);
          const pitch = Math.cos(easedT * Math.PI) * 0.28;
          packetGroup.rotation.set(pitch, yaw + Math.PI / 2, 0);
          packetGroup.visible = true;
          cablePulseDot.visible = easedT > 0.02 && easedT < 0.98;
          cablePulseRing.visible = cablePulseDot.visible;
        }

        // Update sleek bottom-left sub-link HUD (`Link 2/3 · Router → Internet · 62%`)
        if (linkHudEl) {
          const pct = Math.round(clampedP * 100);
          const statusTxt = isDroppedNow ? "Dropped" : isCorruptNow ? "Checksum Fail" : clampedP >= 0.98 ? `${seg.vLabel} · Delivered` : `${seg.uLabel} → ${seg.vLabel}`;
          linkHudEl.innerHTML = `<span class="s3d-hud-link">Link ${curSegIdx + 1}/${segCount}</span> <span>${statusTxt}</span> <span class="s3d-hud-pct">${pct}%</span>`;
          linkHudEl.hidden = false;
        }
      } else {
        packetGroup.visible = false;
        cablePulseDot.visible = false;
        cablePulseRing.visible = false;
        dropGroup.visible = false;
        dropPillEl.hidden = true;
        if (linkHudEl) linkHudEl.hidden = true;
      }

      // 4. Update Node Halo Rings, Subtle Arrival/Departure Bounce, and Live Badges
      const badges = desc.nodeBadges || {};
      const routeNodeSet = new Set(routeIds);
      nodeEntries.forEach(n => {
        const isCurSrc = n.id === activeNodeIdA;
        const isCurDst = n.id === activeNodeIdB;
        const isEndpoint = n.id === routeIds[0] || n.id === routeIds[routeIds.length - 1];
        const onPath = routeNodeSet.has(n.id);

        // Tactile micro-bounce on departure (curSegT < 0.22) and arrival (curSegT > 0.78)
        let pop = 0;
        if (segCount > 0 && !isDroppedNow) {
          if (isCurSrc && curSegT < 0.22) pop = Math.sin((curSegT / 0.22) * Math.PI);
          else if (isCurDst && curSegT > 0.78) pop = Math.sin(((curSegT - 0.78) / 0.22) * Math.PI);
        }
        n.modelGroup.position.y = pop * 0.11;
        n.modelGroup.scale.setScalar(1 + pop * 0.05);

        n.ringMat.color.setHex((isCurSrc || isCurDst || isEndpoint) ? activeInt : n.baseAccent);
        n.ringMat.opacity = n.dimmed ? 0.14 : pop > 0.05 ? 1.0 : (isCurSrc || isCurDst) ? 0.9 : onPath ? 0.6 : 0.34;
        n.ring.scale.setScalar(1 + pop * 0.22 + ((isCurSrc || isCurDst) ? 0.08 : 0));
        n.el.classList.toggle("active", isCurSrc || isCurDst || isEndpoint);

        const b = badges[n.id];
        if (b && b.text) {
          n.badgeEl.hidden = false;
          n.badgeEl.textContent = b.text;
          n.badgeEl.dataset.theme = b.theme || "blue";
        } else {
          n.badgeEl.hidden = true;
        }
      });
    }

    function projectToViewport(worldVec, w, h) {
      const v = worldVec.clone().project(camera);
      return {
        x: (v.x * 0.5 + 0.5) * w,
        y: (-v.y * 0.5 + 0.5) * h,
        visible: v.z >= -1 && v.z <= 1
      };
    }

    function updateOverlays() {
      const w = viewportEl.clientWidth;
      const h = viewportEl.clientHeight;
      if (w < 40 || h < 40) return;

      nodeEntries.forEach(n => {
        if (!showLabels) {
          n.el.style.display = "none";
          return;
        }
        // Back-row nodes float their label ABOVE their 3D model so the central cable/packet corridor stays 100% clear!
        const anchor = n.labelAbove
          ? new THREE.Vector3(n.pos.x, (n.height || 1.0) + 0.24, n.pos.z - 0.12)
          : new THREE.Vector3(n.pos.x, -0.02, n.pos.z + 0.88);
        const scr = projectToViewport(anchor, w, h);
        if (!scr.visible) {
          n.el.style.display = "none";
        } else {
          n.el.style.display = "flex";
          const lw = n.el.offsetWidth || 110;
          const lh = n.el.offsetHeight || 40;
          const cx = Math.max(lw / 2 + 8, Math.min(w - lw / 2 - 8, scr.x));
          if (n.labelAbove) {
            const cy = Math.max(lh + 46, Math.min(h - 32, scr.y));
            n.el.style.transform = `translate(${cx.toFixed(1)}px, ${cy.toFixed(1)}px) translate(-50%, -100%)`;
          } else {
            const cy = Math.max(50, Math.min(h - lh - 26, scr.y));
            n.el.style.transform = `translate(${cx.toFixed(1)}px, ${cy.toFixed(1)}px) translate(-50%, 0%)`;
          }
        }
      });

      if (dropPillEl && !dropPillEl.hidden && dropGroup.visible) {
        const anchor = new THREE.Vector3(dropGroup.position.x, dropGroup.position.y + 0.42, dropGroup.position.z);
        const scr = projectToViewport(anchor, w, h);
        if (!scr.visible) {
          dropPillEl.style.display = "none";
        } else {
          const pw = dropPillEl.offsetWidth || 110;
          const cx = Math.max(pw / 2 + 10, Math.min(w - pw / 2 - 10, scr.x));
          const cy = Math.max(52, Math.min(h - 28, scr.y));
          dropPillEl.style.display = "inline-flex";
          dropPillEl.style.transform = `translate(${cx.toFixed(1)}px, ${cy.toFixed(1)}px) translate(-50%, -100%)`;
        }
      }
    }

    function startRenderLoop() {
      function frame() {
        if (destroyed) return;
        rafId = requestAnimationFrame(frame);
        if (viewportEl.offsetParent === null) return;
        const cw = viewportEl.clientWidth, ch = viewportEl.clientHeight;
        if (cw > 40 && ch > 40 && (Math.abs(cw - renderer.domElement.width / renderer.getPixelRatio()) > 4 || Math.abs(ch - renderer.domElement.height / renderer.getPixelRatio()) > 4)) {
          resize();
        }

        const ease = 0.14;
        camCur.theta   += (camTarget.theta   - camCur.theta)   * ease;
        camCur.phi     += (camTarget.phi     - camCur.phi)     * ease;
        camCur.radius  += (camTarget.radius  - camCur.radius)  * ease;
        camCur.targetX += (camTarget.targetX - camCur.targetX) * ease;
        camCur.targetZ += (camTarget.targetZ - camCur.targetZ) * ease;

        const sinP = Math.sin(camCur.phi);
        camera.position.set(
          camCur.targetX + camCur.radius * sinP * Math.sin(camCur.theta),
          camCur.radius * Math.cos(camCur.phi),
          camCur.targetZ + camCur.radius * sinP * Math.cos(camCur.theta)
        );
        camera.lookAt(camCur.targetX, 0.32, camCur.targetZ);

        pulseClock += 0.06;
        if (cablePulseRing && cablePulseRing.visible) {
          const s = 1 + Math.sin(pulseClock * 2.6) * 0.22;
          cablePulseRing.scale.setScalar(s);
        }
        if (dropGroup && dropGroup.visible) {
          dropGroup.rotation.y = pulseClock * 0.9;
        }

        renderer.render(scene, camera);
        updateOverlays();
      }
      frame();
    }

    async function render(desc) {
      lastDesc = desc;
      if (initialized) {
        applyState(desc);
        return true;
      }
      if (initializing) return false;
      initializing = true;
      if (statusEl) {
        statusEl.textContent = "Loading 3D Engine…";
        statusEl.hidden = false;
      }
      const mod = await ensureThree();
      initializing = false;
      if (!mod) {
        if (statusEl) statusEl.hidden = true;
        if (typeof onFallback === "function") onFallback();
        return false;
      }
      try {
        initWebGL();
        if (statusEl) statusEl.hidden = true;
        if (lastDesc) applyState(lastDesc);
        return true;
      } catch (_) {
        loadFailed = true;
        if (statusEl) statusEl.hidden = true;
        if (typeof onFallback === "function") onFallback();
        return false;
      }
    }

    return {
      render,
      resize,
      zoomIn:      () => { camTarget.radius = Math.max(6.5, camTarget.radius - 1.8); },
      zoomOut:     () => { camTarget.radius = Math.min(24,  camTarget.radius + 1.8); },
      rotateLeft:  () => { camTarget.theta -= Math.PI / 6; },
      rotateRight: () => { camTarget.theta += Math.PI / 6; },
      resetView:   () => { Object.assign(camTarget, camDefault); },
      toggleLabels: () => { showLabels = !showLabels; return showLabels; },
      isReady:     () => initialized
    };
  }

  const api = { createStage3D };
  root.Stage3D = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
