/* =============================================================================
   Protocol Explorer — Interactive 3D Diorama Stage (Three.js Procedural Meshes)
   Loads Three.js lazily via ESM CDN (zero build step) with graceful 2D fallback.
   Features stylized 3D Laptop, Dual-Antenna Router, L2 Switch, Cloud, Server Rack,
   curved floor cables, animated 3D packet orbs, orbit/zoom controls & crisp labels.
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

  function createStage3D({ viewportEl, labelsEl, statusEl, onFallback }) {
    let renderer = null;
    let scene = null;
    let camera = null;
    let floorGroup = null;
    let worldGroup = null;
    let packetGroup = null;
    let packetCore = null;
    let packetRing = null;
    let dropGroup = null;
    let initialized = false;
    let initializing = false;
    let destroyed = false;

    // Scene state
    let currentSceneKey = null;
    let lastDesc = null;
    let showLabels = true;
    let nodeEntries = [];   // [{ id, group, ring, anchorY, el, badgeEl, pos }]
    let edgeEntries = [];   // [{ u, v, mesh, curve, mat }]
    let activeRouteCurve = null;
    let activeRouteKey = "";
    let packetPillEl = null;

    // Spherical camera state (smooth damped orbit; slightly steeper phi so staggered rows separate cleanly!)
    const camDefault = { theta: 0.0, phi: 0.86, radius: 14.2, targetX: 0, targetZ: 0.35 };
    const camTarget = { ...camDefault };
    const camCur    = { ...camDefault };
    let isDragging = false;
    let dragMode = "orbit";
    let lastPointer = { x: 0, y: 0 };
    let rafId = null;
    let pulseClock = 0;

    // Shared ink outline helper (gives the tactile illustrated diorama look!)
    const inkMatCache = new Map();
    function getInkMat(color = 0x0b1220, opacity = 0.72) {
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

      // Base keyboard deck
      addPart(g, new THREE.BoxGeometry(1.16, 0.09, 0.82), bodyMat, [0, 0.045, 0.06]);
      // Keyboard inset & trackpad
      addPart(g, new THREE.BoxGeometry(0.96, 0.02, 0.42), darkMat, [0, 0.095, -0.04], [0, 0, 0], false);
      addPart(g, new THREE.BoxGeometry(0.32, 0.015, 0.18), matStd(0xbcc6bc, 0.5, 0.1), [0, 0.095, 0.28], [0, 0, 0], false);

      // Hinged display lid
      const lid = new THREE.Group();
      lid.position.set(0, 0.09, -0.34);
      lid.rotation.x = -0.22;
      addPart(lid, new THREE.BoxGeometry(1.16, 0.78, 0.07), bodyMat, [0, 0.39, 0]);
      addPart(lid, new THREE.BoxGeometry(1.02, 0.64, 0.02), screenBg, [0, 0.40, 0.036], [0, 0, 0], false);
      // Tiny glowing terminal code lines on the screen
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

      // Main chamfered-feel router body + dark bottom plinth
      addPart(g, new THREE.BoxGeometry(1.12, 0.08, 0.78), trimMat, [0, 0.04, 0]);
      addPart(g, new THREE.BoxGeometry(1.08, 0.24, 0.74), creamMat, [0, 0.20, 0]);
      // Colored accent stripe along top bezel
      addPart(g, new THREE.BoxGeometry(0.92, 0.025, 0.12), ledAcc, [0, 0.325, -0.18], [0, 0, 0], false);
      // Front LED strip (4 glowing micro-lights)
      [-0.32, -0.14, 0.04, 0.22].forEach((lx, i) => {
        addPart(g, new THREE.BoxGeometry(0.08, 0.05, 0.03), i === 0 ? ledAcc : ledOn, [lx, 0.20, 0.375], [0, 0, 0], false);
      });
      // Twin angled Wi-Fi antennas with glowing tips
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
      // 6 RJ-45 Ethernet ports with glowing green link LEDs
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
      // Mini stylized glowing network globe peeking out top of cloud (like reference!)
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

      // Vertical mini server rack tower
      addPart(g, new THREE.BoxGeometry(0.86, 1.12, 0.78), chassisMat, [0, 0.56, 0]);
      // Color-coded slanted/beveled top cap (blue for DNS, emerald for Web Server, teal for Cache)
      addPart(g, new THREE.BoxGeometry(0.90, 0.14, 0.82), capMat, [0, 1.16, 0]);
      // 3 Horizontal server blade bays + blinking LEDs on front face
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

    /* -----------------------------------------------------------------------
       Floor Grid, Lighting & Persistent Packet / Drop Actors
       ----------------------------------------------------------------------- */
    function initWebGL() {
      const w = Math.max(320, viewportEl.clientWidth || 720);
      const h = Math.max(280, viewportEl.clientHeight || 380);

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
      scene.background = new THREE.Color(0x09131d);
      scene.fog = new THREE.FogExp2(0x09131d, 0.024);

      camera = new THREE.PerspectiveCamera(34, w / h, 0.1, 100);

      // Soft studio + warm key + cool rim lighting
      const hemi = new THREE.HemisphereLight(0xdbeafe, 0x0b1726, 1.15);
      scene.add(hemi);

      const keyLight = new THREE.DirectionalLight(0xfffbeb, 1.45);
      keyLight.position.set(7, 13, 8);
      keyLight.castShadow = true;
      keyLight.shadow.mapSize.set(1024, 1024);
      keyLight.shadow.camera.near = 2;
      keyLight.shadow.camera.far = 36;
      keyLight.shadow.camera.left = -9;
      keyLight.shadow.camera.right = 9;
      keyLight.shadow.camera.top = 7;
      keyLight.shadow.camera.bottom = -7;
      keyLight.shadow.bias = -0.0008;
      scene.add(keyLight);

      const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.55);
      rimLight.position.set(-8, 6, -7);
      scene.add(rimLight);

      // Perspective grid floor (dark teal-navy studio tabletop like reference!)
      floorGroup = new THREE.Group();
      const plane = new THREE.Mesh(
        new THREE.PlaneGeometry(46, 46),
        new THREE.MeshStandardMaterial({ color: 0x0a1622, roughness: 0.92, metalness: 0.05 })
      );
      plane.rotation.x = -Math.PI / 2;
      plane.position.y = -0.01;
      plane.receiveShadow = true;
      floorGroup.add(plane);

      const grid = new THREE.GridHelper(36, 36, 0x1e3a4c, 0x132838);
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

      // Glowing 3D packet orb + outer halo ring
      packetGroup = new THREE.Group();
      packetCore = new THREE.Mesh(
        new THREE.SphereGeometry(0.22, 18, 14),
        new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x38bdf8, emissiveIntensity: 0.95, roughness: 0.2, metalness: 0.1 })
      );
      packetCore.castShadow = true;
      packetGroup.add(packetCore);

      packetRing = new THREE.Mesh(
        new THREE.TorusGeometry(0.32, 0.032, 10, 28),
        new THREE.MeshBasicMaterial({ color: 0xf8fafc, transparent: true, opacity: 0.88 })
      );
      packetRing.rotation.x = Math.PI / 2;
      packetGroup.add(packetRing);
      packetGroup.visible = false;
      scene.add(packetGroup);

      // Red 3D X Drop Marker
      dropGroup = new THREE.Group();
      const xMat = new THREE.MeshStandardMaterial({ color: 0xf43f5e, emissive: 0xf43f5e, emissiveIntensity: 0.85, roughness: 0.3 });
      const bar1 = new THREE.Mesh(new THREE.BoxGeometry(0.56, 0.11, 0.11), xMat);
      bar1.rotation.z = Math.PI / 4;
      const bar2 = new THREE.Mesh(new THREE.BoxGeometry(0.56, 0.11, 0.11), xMat);
      bar2.rotation.z = -Math.PI / 4;
      dropGroup.add(bar1, bar2);
      dropGroup.visible = false;
      scene.add(dropGroup);

      // Floating HTML packet tag pill
      packetPillEl = document.createElement("div");
      packetPillEl.className = "s3d-packet-pill";
      packetPillEl.hidden = true;
      labelsEl.appendChild(packetPillEl);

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
        camTarget.radius = Math.max(6.5, Math.min(22, camTarget.radius + e.deltaY * 0.012));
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
       Build / Rebuild 3D Topology Diorama when Scenario Changes
       ----------------------------------------------------------------------- */
    function clearWorld() {
      while (worldGroup.children.length > 0) {
        const obj = worldGroup.children[0];
        worldGroup.remove(obj);
      }
      nodeEntries.forEach(n => n.el.remove());
      nodeEntries = [];
      edgeEntries = [];
      activeRouteCurve = null;
      activeRouteKey = "";
    }

    function makeCableCurve(pA, pB, idx) {
      const dir = new THREE.Vector3().subVectors(pB, pA);
      const len = dir.length();
      const unit = len > 0.001 ? dir.clone().divideScalar(len) : new THREE.Vector3(1, 0, 0);
      // Plug cable cleanly into the outer rim of each 3D hardware chassis instead of piercing the keyboard/center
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

      // Fit camera distance generously so front-row nodes AND their full label cards never clip at the bottom edge!
      const xs = desc.nodes.map(n => n.x);
      const zs = desc.nodes.map(n => n.z);
      const spanX = Math.max(4, Math.max(...xs) - Math.min(...xs));
      const spanZ = Math.max(2, Math.max(...zs) - Math.min(...zs));
      const cx = (Math.max(...xs) + Math.min(...xs)) / 2;
      const cz = (Math.max(...zs) + Math.min(...zs)) / 2;
      const aspect = Math.max(1.2, (viewportEl.clientWidth || 800) / Math.max(240, viewportEl.clientHeight || 390));
      const vFovRad = (camera.fov * Math.PI) / 180;
      const hFovRad = 2 * Math.atan(Math.tan(vFovRad / 2) * aspect);
      const distForX = ((spanX + 4.2) / 2) / Math.tan(hFovRad / 2);
      const distForZ = ((spanZ + 6.8) / 2) / Math.tan(vFovRad / 2);
      camDefault.targetX = cx;
      camDefault.targetZ = cz + 0.78;
      camDefault.radius = Math.max(11.8, Math.min(22.5, Math.max(distForX, distForZ) * 1.1));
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

        // Soft glowing base halo ring under each device (just like reference!)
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

        const entry = {
          id: n.id,
          group: holder,
          ring,
          ringMat,
          baseAccent: accentInt,
          dimmed: !!n.dimmed,
          height: built.height,
          pos: new THREE.Vector3(n.x, 0, n.z),
          el: lbl,
          badgeEl: lbl.querySelector(".s3d-node-badge")
        };
        nodeEntries.push(entry);
        byId[n.id] = entry;
      });

      // 2. Build 3D Curved Floor Cables
      desc.edges.forEach((e, idx) => {
        const a = byId[e.u], b = byId[e.v];
        if (!a || !b) return;
        const curve = makeCableCurve(a.pos, b.pos, idx);
        const tubeGeom = new THREE.TubeGeometry(curve, 32, 0.052, 8, false);
        const tubeMat = new THREE.MeshStandardMaterial({
          color: 0xcbd5c0,
          emissive: 0x000000,
          emissiveIntensity: 0.0,
          roughness: 0.6,
          metalness: 0.08,
          transparent: true,
          opacity: (a.dimmed || b.dimmed) ? 0.28 : 0.85
        });
        const mesh = new THREE.Mesh(tubeGeom, tubeMat);
        mesh.castShadow = true;
        mesh.receiveShadow = true;
        worldGroup.add(mesh);
        edgeEntries.push({ u: e.u, v: e.v, key: `${e.u}|${e.v}`, curve, mesh, mat: tubeMat, isSpt: !!e.isSpt });
      });
    }

    function buildActiveRouteCurve(routeIds) {
      if (!routeIds || routeIds.length < 2) return null;
      const byId = Object.fromEntries(nodeEntries.map(n => [n.id, n]));
      const pts = [];
      for (let i = 0; i < routeIds.length - 1; i++) {
        const u = routeIds[i], v = routeIds[i + 1];
        const edge = edgeEntries.find(e => (e.u === u && e.v === v) || (e.u === v && e.v === u));
        if (edge) {
          const segPts = edge.curve.getPoints(16);
          if (edge.u !== u) segPts.reverse();
          segPts.forEach((p, idx) => {
            if (i > 0 && idx === 0) return;
            pts.push(new THREE.Vector3(p.x, 0.24, p.z));
          });
        } else if (byId[u] && byId[v]) {
          if (i === 0) pts.push(new THREE.Vector3(byId[u].pos.x, 0.24, byId[u].pos.z));
          pts.push(new THREE.Vector3(byId[v].pos.x, 0.24, byId[v].pos.z));
        }
      }
      if (pts.length < 2) return null;
      return new THREE.CatmullRomCurve3(pts);
    }

    function applyState(desc) {
      if (!initialized || !desc) return;
      if (desc.sceneKey !== currentSceneKey) {
        rebuildTopology(desc);
      }

      const activeInt = hexToInt(desc.activeColor, 0x38bdf8);
      const routeIds = desc.routeNodeIds || [];
      const activePairs = new Set();
      for (let i = 0; i < routeIds.length - 1; i++) {
        activePairs.add(`${routeIds[i]}|${routeIds[i + 1]}`);
        activePairs.add(`${routeIds[i + 1]}|${routeIds[i]}`);
      }
      const sptPairs = new Set(desc.sptPairs || []);
      const routeNodeSet = new Set(routeIds);
      const endA = routeIds[0], endB = routeIds[routeIds.length - 1];

      // Update cable highlights
      edgeEntries.forEach(e => {
        const isAct = activePairs.has(`${e.u}|${e.v}`);
        const isSpt = sptPairs.has(`${e.u}|${e.v}`) || sptPairs.has(`${e.v}|${e.u}`);
        if (isAct) {
          e.mat.color.setHex(activeInt);
          e.mat.emissive.setHex(activeInt);
          e.mat.emissiveIntensity = 0.72;
          e.mat.opacity = 1.0;
        } else if (isSpt) {
          e.mat.color.setHex(0x34d399);
          e.mat.emissive.setHex(0x34d399);
          e.mat.emissiveIntensity = 0.35;
          e.mat.opacity = 0.95;
        } else {
          e.mat.color.setHex(0xcbd5c0);
          e.mat.emissive.setHex(0x000000);
          e.mat.emissiveIntensity = 0.0;
          e.mat.opacity = 0.72;
        }
      });

      // Update node rings & dynamic badges
      const badges = desc.nodeBadges || {};
      nodeEntries.forEach(n => {
        const isEnd = n.id === endA || n.id === endB;
        const onPath = routeNodeSet.has(n.id);
        n.ringMat.color.setHex(isEnd ? activeInt : n.baseAccent);
        n.ringMat.opacity = n.dimmed ? 0.14 : isEnd ? 0.95 : onPath ? 0.65 : 0.36;
        n.ring.scale.setScalar(isEnd ? 1.14 : 1.0);
        n.el.classList.toggle("active", isEnd);

        const b = badges[n.id];
        if (b && b.text) {
          n.badgeEl.hidden = false;
          n.badgeEl.textContent = b.text;
          n.badgeEl.dataset.theme = b.theme || "blue";
        } else {
          n.badgeEl.hidden = true;
        }
      });

      // Update 3D packet orb along active route curve
      const rKey = routeIds.join(">");
      if (rKey !== activeRouteKey) {
        activeRouteKey = rKey;
        activeRouteCurve = buildActiveRouteCurve(routeIds);
      }

      if (activeRouteCurve) {
        const dropAt = desc.dropAt || 0.55;
        const tRaw = desc.dropped ? Math.min(desc.progress, dropAt) : desc.corrupted ? Math.min(desc.progress, 0.9) : desc.progress;
        const t = desc.dropped
          ? Math.min(0.16 + desc.progress * Math.max(0.05, dropAt - 0.16), dropAt)
          : 0.22 + tRaw * 0.56;
        const pt = activeRouteCurve.getPoint(Math.max(0, Math.min(1, t)));
        packetGroup.position.set(pt.x, pt.y + 0.12, pt.z);
        packetGroup.visible = true;
        packetCore.material.color.setHex(activeInt);
        packetCore.material.emissive.setHex(activeInt);

        const isDroppedNow = desc.dropped && desc.progress >= Math.max(0.18, dropAt - 0.03);
        const isCorruptNow = desc.corrupted && desc.progress >= 0.85;
        if (isDroppedNow || isCorruptNow) {
          const dp = activeRouteCurve.getPoint(isDroppedNow ? dropAt : 0.9);
          dropGroup.position.set(dp.x, dp.y + 0.25, dp.z);
          dropGroup.visible = true;
          packetGroup.visible = false;
          packetPillEl.textContent = isDroppedNow ? `✕ ${desc.dropReason || "DROPPED"}` : "✕ CHECKSUM FAIL";
          packetPillEl.style.background = "#f43f5e";
          packetPillEl.style.color = "#ffffff";
        } else {
          dropGroup.visible = false;
          packetPillEl.textContent = desc.pillText || "";
          packetPillEl.style.background = desc.activeColor || "#38bdf8";
          packetPillEl.style.color = "#06101c";
        }
        packetPillEl.hidden = !desc.pillText;
      } else {
        packetGroup.visible = false;
        dropGroup.visible = false;
        packetPillEl.hidden = true;
      }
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
        const anchor = new THREE.Vector3(n.pos.x, -0.02, n.pos.z + 0.92);
        const scr = projectToViewport(anchor, w, h);
        if (!scr.visible) {
          n.el.style.display = "none";
        } else {
          n.el.style.display = "flex";
          const lw = n.el.offsetWidth || 110;
          const lh = n.el.offsetHeight || 42;
          const cx = Math.max(lw / 2 + 8, Math.min(w - lw / 2 - 8, scr.x));
          const cy = Math.max(50, Math.min(h - lh - 10, scr.y));
          n.el.style.transform = `translate(${cx.toFixed(1)}px, ${cy.toFixed(1)}px) translate(-50%, 0%)`;
        }
      });

      if (packetPillEl && !packetPillEl.hidden) {
        const srcPos = dropGroup.visible ? dropGroup.position : packetGroup.position;
        const anchor = new THREE.Vector3(srcPos.x, srcPos.y + 0.34, srcPos.z);
        const scr = projectToViewport(anchor, w, h);
        if (!scr.visible) {
          packetPillEl.style.display = "none";
        } else {
          const pw = packetPillEl.offsetWidth || 120;
          const cx = Math.max(pw / 2 + 10, Math.min(w - pw / 2 - 10, scr.x));
          const cy = Math.max(52, Math.min(h - 24, scr.y));
          packetPillEl.style.display = "inline-flex";
          packetPillEl.style.transform = `translate(${cx.toFixed(1)}px, ${cy.toFixed(1)}px) translate(-50%, -100%)`;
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

        // Smooth camera damping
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
        camera.lookAt(camCur.targetX, 0.35, camCur.targetZ);

        // Subtle life pulse on packet ring & drop X
        pulseClock += 0.05;
        if (packetGroup && packetGroup.visible) {
          const s = 1 + Math.sin(pulseClock * 2.2) * 0.12;
          packetRing.scale.setScalar(s);
          packetCore.position.y = Math.sin(pulseClock * 2.5) * 0.04;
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
      zoomOut:     () => { camTarget.radius = Math.min(22,  camTarget.radius + 1.8); },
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
