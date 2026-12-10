"use client";

import { useEffect, useRef } from "react";
import * as THREE from "three";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";

interface StageMaterials {
  darkInk: THREE.MeshStandardMaterial;
  brushedSteel: THREE.MeshStandardMaterial;
  slateBlue: THREE.MeshStandardMaterial;
  peachMetal: THREE.MeshStandardMaterial;
  ivory: THREE.MeshStandardMaterial;
  stone: THREE.MeshStandardMaterial;
  glass: THREE.MeshPhysicalMaterial;
}

function createStageMaterials(disposables: { dispose: () => void }[]): StageMaterials {
  const darkInk = new THREE.MeshStandardMaterial({
    color: 0x181f2a,
    metalness: 0.45,
    roughness: 0.28,
  });
  const brushedSteel = new THREE.MeshStandardMaterial({
    color: 0xd4d9e0,
    metalness: 0.85,
    roughness: 0.22,
  });
  const slateBlue = new THREE.MeshStandardMaterial({
    color: 0x2c5e8a,
    metalness: 0.55,
    roughness: 0.24,
  });
  const peachMetal = new THREE.MeshStandardMaterial({
    color: 0xe39566,
    metalness: 0.65,
    roughness: 0.24,
  });
  const ivory = new THREE.MeshStandardMaterial({
    color: 0xffffff,
    metalness: 0.08,
    roughness: 0.22,
  });
  const stone = new THREE.MeshStandardMaterial({
    color: 0xb0a79a,
    metalness: 0.12,
    roughness: 0.52,
  });
  const glass = new THREE.MeshPhysicalMaterial({
    color: 0xe8f1fa,
    metalness: 0.05,
    roughness: 0.08,
    clearcoat: 1.0,
    clearcoatRoughness: 0.08,
    transparent: true,
    opacity: 0.4,
  });

  disposables.push(
    darkInk,
    brushedSteel,
    slateBlue,
    peachMetal,
    ivory,
    stone,
    glass
  );
  return {
    darkInk,
    brushedSteel,
    slateBlue,
    peachMetal,
    ivory,
    stone,
    glass,
  };
}

function createRoundedRectShape(w: number, h: number, r: number): THREE.Shape {
  const shape = new THREE.Shape();
  const x = -w / 2;
  const y = -h / 2;
  shape.moveTo(x + r, y);
  shape.lineTo(x + w - r, y);
  shape.quadraticCurveTo(x + w, y, x + w, y + r);
  shape.lineTo(x + w, y + h - r);
  shape.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  shape.lineTo(x + r, y + h);
  shape.quadraticCurveTo(x, y + h, x, y + h - r);
  shape.lineTo(x, y + r);
  shape.quadraticCurveTo(x, y, x + r, y);
  return shape;
}

/**
 * Builds a precision sculpted metallic key (bow with cutout grip + grooved shaft + 4-step bitting teeth)
 * aligned vertically with the tip pointing downward (-Y) along its rotation axis.
 */
function createSculptedKeyMesh(
  mats: StageMaterials,
  disposables: { dispose: () => void }[]
): THREE.Group {
  const keyGroup = new THREE.Group();

  // 1. Sculpted Bow (architectural faceted octagon handle with precision cutout hole)
  const bowOuter = new THREE.Shape();
  const r = 0.52;
  for (let i = 0; i < 8; i++) {
    const angle = (i * Math.PI) / 4 + Math.PI / 8;
    const px = Math.cos(angle) * r;
    const py = Math.sin(angle) * r;
    if (i === 0) bowOuter.moveTo(px, py);
    else bowOuter.lineTo(px, py);
  }
  bowOuter.closePath();

  const bowHole = new THREE.Path();
  const hr = 0.24;
  for (let i = 0; i < 8; i++) {
    const angle = (i * Math.PI) / 4 + Math.PI / 8;
    const px = Math.cos(angle) * hr;
    const py = Math.sin(angle) * hr;
    if (i === 0) bowHole.moveTo(px, py);
    else bowHole.lineTo(px, py);
  }
  bowHole.closePath();
  bowOuter.holes.push(bowHole);

  const bowGeo = new THREE.ExtrudeGeometry(bowOuter, {
    depth: 0.1,
    bevelEnabled: true,
    bevelThickness: 0.03,
    bevelSize: 0.028,
    bevelSegments: 3,
  });
  bowGeo.center();
  const bowMesh = new THREE.Mesh(bowGeo, mats.brushedSteel);
  bowMesh.position.set(0, 0.72, 0);
  keyGroup.add(bowMesh);

  // Decorative slate-blue inlaid collar around bow neck
  const collarGeo = new RoundedBoxGeometry(0.36, 0.16, 0.19, 3, 0.04);
  const collarMesh = new THREE.Mesh(collarGeo, mats.slateBlue);
  collarMesh.position.set(0, 0.2, 0);
  keyGroup.add(collarMesh);

  // Warm peach accent ring embedded in the bow
  const bowAccentGeo = new THREE.TorusGeometry(0.36, 0.022, 12, 48);
  const bowAccentMesh = new THREE.Mesh(bowAccentGeo, mats.peachMetal);
  bowAccentMesh.position.set(0, 0.72, 0.07);
  const bowAccentBack = bowAccentMesh.clone();
  bowAccentBack.position.z = -0.07;
  keyGroup.add(bowAccentMesh, bowAccentBack);

  // 2. Precision Profiled Key Blade with Multi-Step Bitting Teeth
  const bladeShape = new THREE.Shape();
  // Shaft centered around x = 0, extending down to y = -1.25
  bladeShape.moveTo(-0.085, 0.15);
  bladeShape.lineTo(0.085, 0.15);
  bladeShape.lineTo(0.085, -1.14);
  bladeShape.lineTo(0.0, -1.28); // beveled tip
  bladeShape.lineTo(-0.085, -1.16);
  // Multi-step precision bitting teeth along the left edge
  bladeShape.lineTo(-0.085, -0.96);
  bladeShape.lineTo(-0.26, -0.96);
  bladeShape.lineTo(-0.26, -0.82);
  bladeShape.lineTo(-0.15, -0.82);
  bladeShape.lineTo(-0.15, -0.68);
  bladeShape.lineTo(-0.31, -0.68);
  bladeShape.lineTo(-0.31, -0.52);
  bladeShape.lineTo(-0.14, -0.52);
  bladeShape.lineTo(-0.14, -0.38);
  bladeShape.lineTo(-0.24, -0.38);
  bladeShape.lineTo(-0.24, -0.22);
  bladeShape.lineTo(-0.085, -0.22);
  bladeShape.closePath();

  const bladeGeo = new THREE.ExtrudeGeometry(bladeShape, {
    depth: 0.06,
    bevelEnabled: true,
    bevelThickness: 0.015,
    bevelSize: 0.012,
    bevelSegments: 2,
  });
  bladeGeo.translate(0, 0, -0.03);
  const bladeMesh = new THREE.Mesh(bladeGeo, mats.brushedSteel);
  keyGroup.add(bladeMesh);

  // Recessed dark groove milled down the center of the blade
  const grooveGeo = new THREE.BoxGeometry(0.045, 1.05, 0.098);
  const grooveMesh = new THREE.Mesh(grooveGeo, mats.darkInk);
  grooveMesh.position.set(0.02, -0.46, 0);
  keyGroup.add(grooveMesh);

  // Subtle brass/peach bitting tip marker
  const tipGeo = new RoundedBoxGeometry(0.18, 0.1, 0.095, 2, 0.02);
  const tipMesh = new THREE.Mesh(tipGeo, mats.peachMetal);
  tipMesh.position.set(-0.17, -0.6, 0);
  keyGroup.add(tipMesh);

  disposables.push(bowGeo, collarGeo, bowAccentGeo, bladeGeo, grooveGeo, tipGeo);
  return keyGroup;
}

function clamp01(v: number): number {
  return Math.max(0, Math.min(1, v));
}

function smoothstep(edge0: number, edge1: number, x: number): number {
  const t = clamp01((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

function setGroupOpacity(group: THREE.Object3D, opacity: number) {
  const clamped = clamp01(opacity);
  group.visible = clamped > 0.015;
  if (!group.visible) return;

  group.traverse((child) => {
    if ((child as THREE.Mesh).isMesh || (child as THREE.Line).isLine) {
      const mat = (child as THREE.Mesh).material;
      const mats = Array.isArray(mat) ? mat : [mat];
      mats.forEach((m) => {
        if (!m) return;
        if (m.userData.baseOpacity === undefined) {
          m.userData.baseOpacity = m.opacity ?? 1;
        }
        const targetOp = m.userData.baseOpacity * clamped;
        m.transparent = targetOp < 0.99;
        m.opacity = targetOp;
        m.depthWrite = targetOp > 0.88;
      });
    }
  });
}

export function SentinelWaterScene3D({
  scrollProgressRef,
}: {
  scrollProgressRef?: React.MutableRefObject<number>;
}) {
  const mountRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const prefersReducedMotion = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    const getSize = () => ({
      w: window.innerWidth || 1280,
      h: window.innerHeight || 800,
    });

    const { w, h } = getSize();
    const scene = new THREE.Scene();

    const camera = new THREE.PerspectiveCamera(40, w / h, 0.1, 100);
    camera.position.set(0, 0.15, 8.6);

    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: "high-performance",
    });
    renderer.setSize(w, h);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setClearColor(0x000000, 0);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.06;
    container.appendChild(renderer.domElement);

    // Real studio reflection environment so metallic & glass materials gleam naturally
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const roomEnv = new RoomEnvironment();
    const envTarget = pmremGenerator.fromScene(roomEnv, 0.04);
    scene.environment = envTarget.texture;
    roomEnv.dispose();

    const ambient = new THREE.AmbientLight(0xfffbf5, 0.65);
    scene.add(ambient);

    const sunLight = new THREE.DirectionalLight(0xfff5e8, 1.5);
    sunLight.position.set(5, 7, 6);
    scene.add(sunLight);

    const skyRim = new THREE.DirectionalLight(0x4b83b5, 1.2);
    skyRim.position.set(-6, 3, 4);
    scene.add(skyRim);

    const warmGlow = new THREE.PointLight(0xe89d71, 1.8, 22);
    warmGlow.position.set(2.5, -2.0, 5);
    scene.add(warmGlow);

    const disposables: { dispose: () => void }[] = [envTarget, pmremGenerator];

    // =========================================================================
    // CUSTOM GLSL LIQUID WATER RIPPLE SURFACE (Flows across bottom horizon)
    // =========================================================================
    const waterUniforms = {
      uTime: { value: 0 },
      uFocusX: { value: 1.55 },
      uIntensity: { value: 1.0 },
    };

    const waterGeo = new THREE.PlaneGeometry(18, 11, 96, 72);
    waterGeo.rotateX(-Math.PI / 2.25);
    const waterMat = new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      uniforms: waterUniforms,
      vertexShader: `
        uniform float uTime;
        uniform float uFocusX;
        varying vec2 vUv;
        varying float vWave;
        varying float vDist;

        void main() {
          vUv = uv;
          vec3 pos = position;

          float dist = length(vec2(pos.x - uFocusX, pos.z));
          vDist = dist;

          float ripple = sin(dist * 3.4 - uTime * 2.1) * exp(-dist * 0.28) * 0.11;
          float swell = sin(pos.x * 0.8 + uTime * 0.9) * cos(pos.z * 0.9 - uTime * 0.7) * 0.055;
          pos.y += ripple + swell;

          vWave = ripple + swell;
          gl_Position = projectionMatrix * modelViewMatrix * vec4(pos, 1.0);
        }
      `,
      fragmentShader: `
        uniform float uIntensity;
        varying vec2 vUv;
        varying float vWave;
        varying float vDist;

        void main() {
          // Soft radial fade out at edges so there is zero seam against #FAF8F5
          float edgeFade = smoothstep(0.0, 0.28, vUv.x) * (1.0 - smoothstep(0.72, 1.0, vUv.x))
                         * smoothstep(0.0, 0.28, vUv.y) * (1.0 - smoothstep(0.72, 1.0, vUv.y));

          vec3 slate = vec3(0.173, 0.369, 0.541); // #2C5E8A
          vec3 peach = vec3(0.910, 0.616, 0.443); // #E89D71

          float crest = smoothstep(-0.02, 0.09, vWave);
          vec3 col = mix(slate, peach, crest * 0.65);

          float ringHighlight = smoothstep(0.03, 0.11, abs(vWave)) * 0.24;
          float radialSoft = exp(-vDist * 0.18) * 0.16;

          float alpha = (ringHighlight + radialSoft) * edgeFade * uIntensity;
          gl_FragColor = vec4(col, clamp(alpha, 0.0, 0.38));
        }
      `,
    });
    const waterMesh = new THREE.Mesh(waterGeo, waterMat);
    waterMesh.position.set(0, -1.8, -0.5);
    scene.add(waterMesh);
    disposables.push(waterGeo, waterMat);

    // =========================================================================
    // STAGE 0 (HERO): 3D TRIAGE CONSOLE + STREAMING ALERT PACKETS
    // =========================================================================
    const m0 = createStageMaterials(disposables);
    const streamGroup = new THREE.Group();
    scene.add(streamGroup);

    const curves = [
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(-4.5, 2.75, -2.6),
        new THREE.Vector3(-1.4, 1.45, -0.4),
        new THREE.Vector3(0.45, 0.25, 0.7),
        new THREE.Vector3(1.55, -0.05, 0.3),
        new THREE.Vector3(2.85, -1.35, -1.1),
      ]),
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(-3.9, 2.05, -3.0),
        new THREE.Vector3(-1.0, 0.85, -0.7),
        new THREE.Vector3(0.65, -0.15, 0.5),
        new THREE.Vector3(1.75, -0.45, 0.2),
        new THREE.Vector3(3.15, -1.85, -1.4),
      ]),
      new THREE.CatmullRomCurve3([
        new THREE.Vector3(-4.2, 1.15, -3.2),
        new THREE.Vector3(-1.2, 0.2, -0.8),
        new THREE.Vector3(0.55, -0.55, 0.35),
        new THREE.Vector3(1.6, -0.8, 0.1),
        new THREE.Vector3(2.95, -2.15, -1.6),
      ]),
    ];

    const ribbonColors = [0x2c5e8a, 0xe89d71, 0x7b98b6];
    curves.forEach((curve, idx) => {
      const tGeo = new THREE.TubeGeometry(curve, 96, idx === 0 ? 0.026 : 0.017, 10, false);
      const tMat = new THREE.MeshBasicMaterial({
        color: ribbonColors[idx],
        transparent: true,
        opacity: idx === 0 ? 0.45 : 0.34,
      });
      streamGroup.add(new THREE.Mesh(tGeo, tMat));
      disposables.push(tGeo, tMat);
    });

    const packetGeo = new RoundedBoxGeometry(0.4, 0.25, 0.085, 3, 0.03);
    const packetBadgeGeo = new RoundedBoxGeometry(0.09, 0.13, 0.025, 2, 0.01);
    disposables.push(packetGeo, packetBadgeGeo);

    const packets: {
      mesh: THREE.Group;
      curve: THREE.CatmullRomCurve3;
      offset: number;
      speed: number;
      drift: number;
    }[] = [];

    for (let i = 0; i < 18; i++) {
      const pGroup = new THREE.Group();
      const isAlert = i % 3 === 0;
      const body = new THREE.Mesh(
        packetGeo,
        isAlert ? m0.peachMetal : i % 2 === 0 ? m0.slateBlue : m0.ivory
      );
      const dot = new THREE.Mesh(
        packetBadgeGeo,
        isAlert ? m0.ivory : m0.peachMetal
      );
      dot.position.set(-0.1, 0, 0.05);
      pGroup.add(body, dot);
      pGroup.scale.setScalar(isAlert ? 1.08 : 0.88);
      streamGroup.add(pGroup);

      packets.push({
        mesh: pGroup,
        curve: curves[i % curves.length],
        offset: i / 18,
        speed: 0.075 + (i % 3) * 0.012,
        drift: i * 0.45,
      });
    }

    // Hero Console with chamfered RoundedBoxGeometry
    const consoleGroup = new THREE.Group();
    consoleGroup.position.set(1.55, -0.02, 0.15);
    consoleGroup.rotation.set(0.14, -0.38, -0.04);
    streamGroup.add(consoleGroup);

    const frameGeo = new RoundedBoxGeometry(2.2, 2.6, 0.2, 4, 0.12);
    consoleGroup.add(new THREE.Mesh(frameGeo, m0.darkInk));

    const screenGeo = new RoundedBoxGeometry(1.94, 2.34, 0.06, 3, 0.08);
    const consoleScreen = new THREE.Mesh(screenGeo, m0.ivory);
    consoleScreen.position.z = 0.09;
    consoleGroup.add(consoleScreen);

    const headerBarGeo = new RoundedBoxGeometry(1.52, 0.14, 0.05, 2, 0.03);
    const headerBar = new THREE.Mesh(headerBarGeo, m0.slateBlue);
    headerBar.position.set(-0.08, 0.88, 0.135);
    consoleGroup.add(headerBar);

    const dotGeo = new THREE.SphereGeometry(0.06, 18, 18);
    const headerDot = new THREE.Mesh(dotGeo, m0.peachMetal);
    headerDot.position.set(0.75, 0.88, 0.14);
    consoleGroup.add(headerDot);

    const rowCardGeo = new RoundedBoxGeometry(1.66, 0.35, 0.06, 3, 0.04);
    const sevStripGeo = new RoundedBoxGeometry(0.12, 0.22, 0.04, 2, 0.02);
    const titleBarGeo = new RoundedBoxGeometry(0.88, 0.075, 0.03, 2, 0.015);
    const subBarGeo = new RoundedBoxGeometry(0.56, 0.055, 0.03, 2, 0.01);

    const rowCards: THREE.Group[] = [];
    for (let r = 0; r < 4; r++) {
      const rGroup = new THREE.Group();
      const cardMesh = new THREE.Mesh(rowCardGeo, m0.brushedSteel);
      const isCrit = r === 0 || r === 2;
      const sevMesh = new THREE.Mesh(sevStripGeo, isCrit ? m0.peachMetal : m0.slateBlue);
      sevMesh.position.set(-0.68, 0, 0.035);
      const titleMesh = new THREE.Mesh(titleBarGeo, m0.darkInk);
      titleMesh.position.set(-0.05, 0.06, 0.035);
      const subMesh = new THREE.Mesh(subBarGeo, m0.slateBlue);
      subMesh.position.set(-0.21, -0.06, 0.035);

      rGroup.add(cardMesh, sevMesh, titleMesh, subMesh);
      rGroup.position.set(0, 0.48 - r * 0.44, 0.145);
      consoleGroup.add(rGroup);
      rowCards.push(rGroup);
    }

    const glassCoverGeo = new RoundedBoxGeometry(2.28, 2.68, 0.04, 3, 0.12);
    const glassCover = new THREE.Mesh(glassCoverGeo, m0.glass);
    glassCover.position.z = 0.24;
    consoleGroup.add(glassCover);

    disposables.push(
      frameGeo,
      screenGeo,
      headerBarGeo,
      dotGeo,
      rowCardGeo,
      sevStripGeo,
      titleBarGeo,
      subBarGeo,
      glassCoverGeo
    );

    // =========================================================================
    // STAGE 1: LOCKED ORIGINAL VAULT + READABLE SUMMARY CARD
    // =========================================================================
    const m1 = createStageMaterials(disposables);
    const vaultGroup = new THREE.Group();
    scene.add(vaultGroup);

    const vaultSlabGeo = new RoundedBoxGeometry(2.28, 2.78, 0.26, 4, 0.12);
    const lockedOriginalSlab = new THREE.Mesh(vaultSlabGeo, m1.darkInk);
    vaultGroup.add(lockedOriginalSlab);

    const longBarGeo = new RoundedBoxGeometry(1.45, 0.085, 0.05, 2, 0.02);
    const shortBarGeo = new RoundedBoxGeometry(0.95, 0.085, 0.05, 2, 0.02);
    for (let r = 0; r < 6; r++) {
      const isWarm = r === 1 || r === 4;
      const bar = new THREE.Mesh(
        r % 2 === 0 ? longBarGeo : shortBarGeo,
        isWarm ? m1.peachMetal : m1.slateBlue
      );
      bar.position.set(r % 2 === 0 ? 0 : -0.25, 0.85 - r * 0.34, 0.14);
      lockedOriginalSlab.add(bar);
    }

    // Brushed metallic padlock badge on vault corner
    const lockGroup = new THREE.Group();
    lockGroup.position.set(-0.78, 1.05, 0.28);
    const lockBodyGeo = new RoundedBoxGeometry(0.44, 0.38, 0.16, 3, 0.04);
    const lockBody = new THREE.Mesh(lockBodyGeo, m1.peachMetal);
    const lockShackleGeo = new THREE.TorusGeometry(0.14, 0.04, 14, 28, Math.PI);
    const lockShackle = new THREE.Mesh(lockShackleGeo, m1.brushedSteel);
    lockShackle.position.set(0, 0.19, 0);
    lockGroup.add(lockBody, lockShackle);
    lockedOriginalSlab.add(lockGroup);

    const cageGeo = new RoundedBoxGeometry(2.62, 3.12, 0.54, 4, 0.14);
    const cageGlass = new THREE.Mesh(cageGeo, m1.glass);
    const cageEdges = new THREE.EdgesGeometry(cageGeo);
    const cageLineMat = new THREE.LineBasicMaterial({
      color: 0x2c5e8a,
      transparent: true,
      opacity: 0.45,
    });
    cageGlass.add(new THREE.LineSegments(cageEdges, cageLineMat));
    vaultGroup.add(cageGlass);

    const summaryGeo = new RoundedBoxGeometry(1.88, 1.38, 0.12, 4, 0.1);
    const summaryCard = new THREE.Mesh(summaryGeo, m1.ivory);
    summaryCard.position.set(0.95, -0.35, 0.82);

    const stripGeo = new RoundedBoxGeometry(1.12, 0.11, 0.04, 2, 0.02);
    const strip1 = new THREE.Mesh(stripGeo, m1.slateBlue);
    strip1.position.set(-0.15, 0.28, 0.07);
    const strip2 = new THREE.Mesh(stripGeo, m1.peachMetal);
    strip2.scale.set(0.7, 0.8, 1);
    strip2.position.set(-0.31, 0.02, 0.07);
    const strip3 = new THREE.Mesh(stripGeo, m1.stone);
    strip3.scale.set(0.85, 0.65, 1);
    strip3.position.set(-0.23, -0.22, 0.07);
    summaryCard.add(strip1, strip2, strip3);
    vaultGroup.add(summaryCard);

    disposables.push(
      vaultSlabGeo,
      longBarGeo,
      shortBarGeo,
      lockBodyGeo,
      lockShackleGeo,
      cageGeo,
      cageEdges,
      cageLineMat,
      summaryGeo,
      stripGeo
    );

    // =========================================================================
    // STAGE 2: CONNECTED LAPTOP, SERVER RACK, HUB + FILTERED NOISE
    // =========================================================================
    const m2 = createStageMaterials(disposables);
    const networkGroup = new THREE.Group();
    scene.add(networkGroup);

    const laptopGroup = new THREE.Group();
    laptopGroup.position.set(-1.4, -0.58, 0.5);
    const lapBaseGeo = new RoundedBoxGeometry(1.08, 0.07, 0.74, 3, 0.02);
    const lapBase = new THREE.Mesh(lapBaseGeo, m2.darkInk);
    const lapKeysGeo = new RoundedBoxGeometry(0.86, 0.02, 0.44, 2, 0.01);
    const lapKeys = new THREE.Mesh(lapKeysGeo, m2.brushedSteel);
    lapKeys.position.set(0, 0.04, 0.02);

    const lapLidGroup = new THREE.Group();
    lapLidGroup.position.set(0, 0.035, -0.34);
    lapLidGroup.rotation.x = -0.32;
    const lapLidGeo = new RoundedBoxGeometry(1.08, 0.72, 0.05, 3, 0.02);
    const lapLid = new THREE.Mesh(lapLidGeo, m2.darkInk);
    lapLid.position.set(0, 0.36, 0);
    const lapScreenGeo = new THREE.PlaneGeometry(0.92, 0.58);
    const lapScreenMat = new THREE.MeshBasicMaterial({
      color: 0x2c5e8a,
      transparent: true,
      opacity: 0.92,
    });
    const lapScreen = new THREE.Mesh(lapScreenGeo, lapScreenMat);
    lapScreen.position.set(0, 0.36, 0.028);
    const lapAlertBarGeo = new THREE.PlaneGeometry(0.58, 0.09);
    const lapAlertBar = new THREE.Mesh(lapAlertBarGeo, m2.peachMetal);
    lapAlertBar.position.set(-0.08, 0.44, 0.032);
    lapLidGroup.add(lapLid, lapScreen, lapAlertBar);
    laptopGroup.add(lapBase, lapKeys, lapLidGroup);
    networkGroup.add(laptopGroup);

    const serverGroup = new THREE.Group();
    serverGroup.position.set(1.38, 0.58, -0.32);
    const serverBodyGeo = new RoundedBoxGeometry(0.88, 1.68, 0.78, 4, 0.06);
    serverGroup.add(new THREE.Mesh(serverBodyGeo, m2.darkInk));

    const bladeGeo = new RoundedBoxGeometry(0.68, 0.16, 0.06, 2, 0.02);
    const ledGeo = new RoundedBoxGeometry(0.14, 0.06, 0.07, 2, 0.015);
    for (let b = 0; b < 5; b++) {
      const blade = new THREE.Mesh(bladeGeo, m2.slateBlue);
      blade.position.set(0, 0.54 - b * 0.27, 0.38);
      serverGroup.add(blade);
      const led = new THREE.Mesh(ledGeo, b === 1 || b === 3 ? m2.peachMetal : m2.ivory);
      led.position.set(0.24, 0.54 - b * 0.27, 0.395);
      serverGroup.add(led);
    }
    networkGroup.add(serverGroup);

    const hubGroup = new THREE.Group();
    hubGroup.position.set(0.05, 0.22, 0.18);
    const hubGeo = new THREE.CylinderGeometry(0.5, 0.56, 0.26, 6);
    const hubMesh = new THREE.Mesh(hubGeo, m2.peachMetal);
    const hubCapGeo = new THREE.CylinderGeometry(0.32, 0.32, 0.28, 6);
    const hubCap = new THREE.Mesh(hubCapGeo, m2.brushedSteel);
    const hubRingGeo = new THREE.TorusGeometry(0.74, 0.024, 12, 56);
    const hubRing = new THREE.Mesh(hubRingGeo, m2.slateBlue);
    hubRing.rotation.x = Math.PI / 2;
    hubGroup.add(hubMesh, hubCap, hubRing);
    networkGroup.add(hubGroup);

    const linkCurves = [
      new THREE.CatmullRomCurve3([
        laptopGroup.position.clone().add(new THREE.Vector3(0, 0.36, 0)),
        new THREE.Vector3(-0.65, 0.52, 0.55),
        hubGroup.position.clone(),
      ]),
      new THREE.CatmullRomCurve3([
        hubGroup.position.clone(),
        new THREE.Vector3(0.75, 0.68, 0.02),
        serverGroup.position.clone(),
      ]),
      new THREE.CatmullRomCurve3([
        laptopGroup.position.clone().add(new THREE.Vector3(0.25, 0.12, 0)),
        new THREE.Vector3(0.05, -0.62, 0.32),
        serverGroup.position.clone().add(new THREE.Vector3(0, -0.5, 0)),
      ]),
    ];

    const linkMatBlue = new THREE.MeshBasicMaterial({
      color: 0x2c5e8a,
      transparent: true,
      opacity: 0.72,
    });
    const linkMatWarm = new THREE.MeshBasicMaterial({
      color: 0xe89d71,
      transparent: true,
      opacity: 0.62,
    });
    const beadGeo = new THREE.SphereGeometry(0.075, 16, 16);
    const linkBeads: {
      mesh: THREE.Mesh;
      curve: THREE.CatmullRomCurve3;
      offset: number;
    }[] = [];

    linkCurves.forEach((curve, idx) => {
      const lg = new THREE.TubeGeometry(curve, 44, idx === 2 ? 0.018 : 0.026, 10, false);
      networkGroup.add(new THREE.Mesh(lg, idx === 2 ? linkMatWarm : linkMatBlue));
      disposables.push(lg);
      for (let k = 0; k < 2; k++) {
        const bead = new THREE.Mesh(beadGeo, idx === 2 ? m2.peachMetal : m2.slateBlue);
        networkGroup.add(bead);
        linkBeads.push({ mesh: bead, curve, offset: k * 0.5 + idx * 0.22 });
      }
    });

    const noiseGeo = new THREE.DodecahedronGeometry(0.12, 0);
    const noiseNodes: { mesh: THREE.Mesh; base: THREE.Vector3; phase: number }[] = [];
    [
      new THREE.Vector3(-2.05, 1.35, -0.95),
      new THREE.Vector3(2.0, -1.1, -0.75),
      new THREE.Vector3(-0.35, 1.85, -1.15),
      new THREE.Vector3(0.75, -1.52, -0.85),
      new THREE.Vector3(-1.65, -1.4, -0.65),
    ].forEach((pos, idx) => {
      const m = new THREE.Mesh(noiseGeo, m2.stone);
      m.position.copy(pos);
      networkGroup.add(m);
      noiseNodes.push({ mesh: m, base: pos, phase: idx * 1.15 });
    });

    disposables.push(
      lapBaseGeo,
      lapKeysGeo,
      lapLidGeo,
      lapScreenGeo,
      lapScreenMat,
      lapAlertBarGeo,
      serverBodyGeo,
      bladeGeo,
      ledGeo,
      hubGeo,
      hubCapGeo,
      hubRingGeo,
      linkMatBlue,
      linkMatWarm,
      beadGeo,
      noiseGeo
    );

    // =========================================================================
    // STAGE 3: SCULPTED METALLIC KEY + MECHANICAL LOCK CYLINDER CHOREOGRAPHY
    // =========================================================================
    const m3 = createStageMaterials(disposables);
    const accessGroup = new THREE.Group();
    scene.add(accessGroup);

    // Tilted mechanical lock housing waiting to receive the key
    const lockAssembly = new THREE.Group();
    lockAssembly.position.set(0, -0.85, 0);
    accessGroup.add(lockAssembly);

    // Outer anodized dark lock cylinder housing
    const housingGeo = new THREE.CylinderGeometry(0.95, 1.08, 0.42, 48);
    const housingMesh = new THREE.Mesh(housingGeo, m3.darkInk);
    lockAssembly.add(housingMesh);

    // Brushed steel recessed top faceplate with keyhole slot
    const plateShape = new THREE.Shape();
    plateShape.absarc(0, 0, 0.72, 0, Math.PI * 2, false);
    const keyhole = new THREE.Path();
    keyhole.moveTo(-0.075, -0.22);
    keyhole.lineTo(0.075, -0.22);
    keyhole.lineTo(0.075, 0.22);
    keyhole.lineTo(-0.075, 0.22);
    keyhole.closePath();
    plateShape.holes.push(keyhole);

    const plateGeo = new THREE.ExtrudeGeometry(plateShape, {
      depth: 0.08,
      bevelEnabled: true,
      bevelThickness: 0.02,
      bevelSize: 0.02,
      bevelSegments: 2,
    });
    plateGeo.rotateX(Math.PI / 2);
    const plateMesh = new THREE.Mesh(plateGeo, m3.brushedSteel);
    plateMesh.position.y = 0.24;
    lockAssembly.add(plateMesh);

    // Two counter-rotating mechanical tumbler rings around the lock cylinder
    const tumblerOuterGeo = new THREE.TorusGeometry(1.26, 0.045, 14, 64, Math.PI * 1.65);
    const tumblerOuter = new THREE.Mesh(tumblerOuterGeo, m3.slateBlue);
    tumblerOuter.rotation.x = Math.PI / 2;
    tumblerOuter.position.y = 0.02;

    const tumblerInnerGeo = new THREE.TorusGeometry(1.12, 0.032, 12, 56, Math.PI * 1.45);
    const tumblerInner = new THREE.Mesh(tumblerInnerGeo, m3.peachMetal);
    tumblerInner.rotation.x = Math.PI / 2;
    tumblerInner.position.y = 0.14;
    lockAssembly.add(tumblerOuter, tumblerInner);

    // Sculpted Key sliding down into the lock cylinder and turning to unlock
    const keyAssembly = createSculptedKeyMesh(m3, disposables);
    accessGroup.add(keyAssembly);

    disposables.push(housingGeo, plateGeo, tumblerOuterGeo, tumblerInnerGeo);

    // =========================================================================
    // CONTINUOUS WATER-LIKE SCROLL & POINTER INTERPOLATION
    // =========================================================================
    let targetScroll = 0;
    let smoothScroll = 0;
    let pointerX = 0;
    let pointerY = 0;
    let smoothPointerX = 0;
    let smoothPointerY = 0;

    const updateTargetScroll = () => {
      if (scrollProgressRef) {
        targetScroll = clamp01(scrollProgressRef.current);
        return;
      }
      const docHeight =
        document.documentElement.scrollHeight - window.innerHeight;
      targetScroll = docHeight > 0 ? clamp01(window.scrollY / docHeight) : 0;
    };

    const handlePointerMove = (e: PointerEvent) => {
      const vw = window.innerWidth || 1280;
      const vh = window.innerHeight || 800;
      pointerX = clamp01(e.clientX / vw) * 2 - 1;
      pointerY = clamp01(e.clientY / vh) * 2 - 1;
    };

    const handleResize = () => {
      const size = getSize();
      camera.aspect = size.w / size.h;
      camera.updateProjectionMatrix();
      renderer.setSize(size.w, size.h);
    };

    window.addEventListener("scroll", updateTargetScroll, { passive: true });
    window.addEventListener("pointermove", handlePointerMove, { passive: true });
    window.addEventListener("resize", handleResize);
    updateTargetScroll();

    let frameId = 0;
    const clock = new THREE.Clock();

    const animate = () => {
      const t = prefersReducedMotion ? 0 : clock.getElapsedTime();
      const isNarrow = (window.innerWidth || 1280) < 1024;

      if (scrollProgressRef) {
        targetScroll = clamp01(scrollProgressRef.current);
      }

      smoothScroll += (targetScroll - smoothScroll) * 0.08;
      smoothPointerX += (pointerX - smoothPointerX) * 0.055;
      smoothPointerY += (pointerY - smoothPointerY) * 0.055;

      camera.position.x = smoothPointerX * 0.34;
      camera.position.y = 0.15 - smoothPointerY * 0.22;
      camera.lookAt(0, 0, 0);

      // Update GLSL liquid surface focal center based on active stage
      waterUniforms.uTime.value = t;
      const targetFocusX =
        isNarrow
          ? 0
          : smoothScroll < 0.25
          ? 1.55
          : smoothScroll < 0.55
          ? -1.75
          : 1.75;
      waterUniforms.uFocusX.value += (targetFocusX - waterUniforms.uFocusX.value) * 0.05;
      waterUniforms.uIntensity.value = isNarrow ? 0.5 : 1.0;

      // Overlapping smooth stage curves
      const wStream = 1 - smoothstep(0.14, 0.34, smoothScroll);
      const wVault =
        smoothstep(0.12, 0.28, smoothScroll) *
        (1 - smoothstep(0.48, 0.64, smoothScroll));
      const wNetwork =
        smoothstep(0.46, 0.62, smoothScroll) *
        (1 - smoothstep(0.76, 0.9, smoothScroll));
      const wAccess = smoothstep(0.74, 0.88, smoothScroll);

      // Stage 0: Hero Console + Flowing Stream
      setGroupOpacity(streamGroup, isNarrow ? wStream * 0.38 : wStream);
      if (streamGroup.visible) {
        streamGroup.position.set(
          isNarrow ? 0 : 0.28 - smoothScroll * 2.8,
          Math.sin(t * 0.7) * 0.06,
          0
        );
        streamGroup.scale.setScalar(0.88 + 0.12 * wStream);
        streamGroup.rotation.y = smoothPointerX * 0.15 - smoothScroll * 0.45;
        streamGroup.rotation.x = smoothPointerY * 0.09;

        packets.forEach((p) => {
          const u = (p.offset + t * p.speed) % 1;
          const pos = p.curve.getPointAt(u);
          const nextPos = p.curve.getPointAt(Math.min(0.999, u + 0.01));
          p.mesh.position.copy(pos);
          p.mesh.position.y += Math.sin(t * 1.4 + p.drift) * 0.04;
          p.mesh.lookAt(nextPos);
        });

        consoleGroup.rotation.y =
          -0.38 + Math.sin(t * 0.55) * 0.1 + smoothPointerX * 0.16;
        consoleGroup.rotation.x = 0.14 + smoothPointerY * 0.08;
        rowCards.forEach((rc, idx) => {
          rc.position.z = 0.145 + Math.sin(t * 1.5 - idx * 0.7) * 0.025;
        });
      }

      // Stage 1: Immutable Original Vault + Summary Card
      setGroupOpacity(vaultGroup, isNarrow ? wVault * 0.36 : wVault);
      if (vaultGroup.visible) {
        vaultGroup.position.set(
          isNarrow ? 0 : -1.75,
          (1 - wVault) * -0.75 + Math.sin(t * 0.8) * 0.07,
          0
        );
        vaultGroup.scale.setScalar(0.86 + 0.14 * wVault);
        vaultGroup.rotation.y =
          0.36 + smoothPointerX * 0.22 + (smoothScroll - 0.33) * 0.85;
        vaultGroup.rotation.x = 0.08 + smoothPointerY * 0.12;

        summaryCard.position.x = 0.95 + Math.sin(t * 0.9) * 0.07;
        summaryCard.position.y = -0.35 + Math.cos(t * 0.8) * 0.06;
      }

      // Stage 2: Connected Laptop + Server + Hub
      setGroupOpacity(networkGroup, isNarrow ? wNetwork * 0.38 : wNetwork);
      if (networkGroup.visible) {
        networkGroup.position.set(
          isNarrow ? 0 : 1.72,
          (1 - wNetwork) * -0.65 + Math.sin(t * 0.75) * 0.07,
          0
        );
        networkGroup.scale.setScalar(0.86 + 0.14 * wNetwork);
        networkGroup.rotation.y =
          -0.28 + smoothPointerX * 0.25 + (smoothScroll - 0.65) * 0.95;
        networkGroup.rotation.x = 0.15 + smoothPointerY * 0.12;

        hubRing.rotation.z = t * 0.75;
        linkBeads.forEach((b) => {
          const u = (b.offset + t * 0.28) % 1;
          b.mesh.position.copy(b.curve.getPointAt(u));
        });
        noiseNodes.forEach((n) => {
          n.mesh.position.y = n.base.y + Math.sin(t * 1.1 + n.phase) * 0.09;
          n.mesh.rotation.x = t * 0.4;
          n.mesh.rotation.y = t * 0.35;
        });
      }

      // Stage 3: Mechanical Key Glides Into Lock Cylinder & Turns to Unlock
      setGroupOpacity(accessGroup, wAccess * (isNarrow ? 0.38 : 0.98));
      if (accessGroup.visible) {
        const localStage3 = clamp01((smoothScroll - 0.76) / 0.24);
        const insertProgress = smoothstep(0.05, 0.55, localStage3);
        const turnProgress = smoothstep(0.55, 0.95, localStage3);

        accessGroup.position.set(isNarrow ? 0 : 1.85, -0.05, 0.15);
        accessGroup.scale.setScalar(0.88 + 0.12 * wAccess);

        // Tilt assembly slightly toward the viewer so both lock top & key profile read cleanly
        accessGroup.rotation.x = 0.28 + smoothPointerY * 0.14;
        accessGroup.rotation.y = -0.25 + smoothPointerX * 0.28;

        // Key descends smoothly into the keyhole as user scrolls to bottom, then turns 90 deg
        const keyHoverY = 1.48 - insertProgress * 1.24 + (1 - turnProgress) * Math.sin(t * 1.3) * 0.05;
        keyAssembly.position.set(0, keyHoverY, 0);
        keyAssembly.rotation.y = turnProgress * (Math.PI / 2) + (1 - insertProgress) * 0.35;

        // Lock cylinder & tumbler rings counter-rotate when key turns
        tumblerOuter.rotation.z = turnProgress * 1.35 + t * 0.12;
        tumblerInner.rotation.z = -turnProgress * 1.65 - t * 0.16;
        plateMesh.rotation.y = turnProgress * (Math.PI / 2);
      }

      renderer.render(scene, camera);
      frameId = requestAnimationFrame(animate);
    };

    animate();

    return () => {
      cancelAnimationFrame(frameId);
      window.removeEventListener("scroll", updateTargetScroll);
      window.removeEventListener("pointermove", handlePointerMove);
      window.removeEventListener("resize", handleResize);

      disposables.forEach((d) => d.dispose());
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [scrollProgressRef]);

  return (
    <div
      ref={mountRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden"
    />
  );
}
