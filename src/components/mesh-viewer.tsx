"use client";

// ----------------------------------------------------------------------------
// MeshViewer - UE StaticMesh/SkeletalMesh WebGL 3D onizleme (D-4 faz 3 + faz
// 3b; FModel/Snooper web karsiligi). Three.js tabanli: orbit kontrol,
// wireframe, bolum gorunurlugu, Z-up -> Y-up donusumu, otomatik cerceveleme.
// faz 3b: iskelet bind-poz ustu cizim (SkeletonHelper) + bone listesi + skin
// agirlik ozetleri. View payload: /api/uploads/[id]/mesh JSON yanitindaki
// base64 typed-array alanlari.
// ----------------------------------------------------------------------------

import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";

export interface MeshViewPayload {
  lodIndex: number;
  vertexCount: number;
  triangleCount: number;
  truncated: boolean;
  indices32: boolean;
  sections: {
    materialIndex: number;
    firstIndex: number;
    numTriangles: number;
    minVertexIndex: number;
    maxVertexIndex: number;
    bEnableCollision: boolean;
    bCastShadow: boolean;
    bForceOpaque?: boolean;
    bVisibleInRayTracing?: boolean;
    boneMap?: number[];
    baseVertexIndex?: number;
    numSectionVertices?: number;
    maxBoneInfluences?: number;
    bDisabled?: boolean;
  }[];
  positionsB64: string;
  normalsB64: string | null;
  uvsB64: string | null;
  colorsB64: string | null;
  indicesB64: string;
  // faz 3b (SkeletalMesh): ref-skeleton + bind pozlari + skin agirliklari
  bones?: { name: string; parentIndex: number }[];
  bonePosesB64?: string | null; // kemik basina 10 f32: quat xyzw + trans xyz + scale xyz
  influencesB64?: { jointsB64: string; weightsB64: string } | null;
}

function b64ToTypedArray(b64: string, kind: "f32" | "u32" | "u8"): Float32Array | Uint32Array | Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  if (kind === "f32") {
    const copy = new Uint8Array(bytes);
    return new Float32Array(copy.buffer);
  }
  if (kind === "u32") {
    const copy = new Uint8Array(bytes);
    return new Uint32Array(copy.buffer);
  }
  return bytes;
}

const SECTION_PALETTE = [0x34d399, 0xfbbf24, 0xf87171, 0x2dd4bf, 0xa78bfa, 0xf472b6, 0x60a5fa, 0xfacc15];

export default function MeshViewer({ view }: { view: MeshViewPayload }) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [wireframe, setWireframe] = useState(false);
  const [showSkeleton, setShowSkeleton] = useState(true);
  const [hiddenSections, setHiddenSections] = useState<Set<number>>(new Set());

  const geometryMemo = useMemo<{ g: THREE.BufferGeometry | null; err: string | null }>(() => {
    try {
      const positions = b64ToTypedArray(view.positionsB64, "f32") as Float32Array;
      if (positions.length < 3) return { g: null, err: "pozisyon verisi bos" };
      const g = new THREE.BufferGeometry();
      g.setAttribute("position", new THREE.BufferAttribute(positions, 3));
      if (view.normalsB64) {
        const normals = b64ToTypedArray(view.normalsB64, "f32") as Float32Array;
        if (normals.length === positions.length) {
          g.setAttribute("normal", new THREE.BufferAttribute(normals, 3));
        }
      }
      if (view.uvsB64) {
        const uvs = b64ToTypedArray(view.uvsB64, "f32") as Float32Array;
        g.setAttribute("uv", new THREE.BufferAttribute(uvs, 2));
      }
      const indices = b64ToTypedArray(view.indicesB64, "u32") as Uint32Array;
      g.setIndex(new THREE.BufferAttribute(indices, 1));
      // UE Z-up -> three.js Y-up
      g.rotateX(-Math.PI / 2);
      g.computeBoundingBox();
      g.computeBoundingSphere();
      return { g, err: null };
    } catch (e) {
      return { g: null, err: e instanceof Error ? e.message : String(e) };
    }
  }, [view]);
  const geometry = geometryMemo.g;
  const geometryError = geometryMemo.err;

  const materials = useMemo(() => {
    if (!geometry) return [];
    const list: THREE.MeshStandardMaterial[] = [];
    const count = Math.max(1, view.sections.length);
    for (let i = 0; i < count; i++) {
      list.push(
        new THREE.MeshStandardMaterial({
          color: SECTION_PALETTE[i % SECTION_PALETTE.length],
          roughness: 0.72,
          metalness: 0.12,
          side: THREE.DoubleSide,
          wireframe,
          flatShading: false,
        }),
      );
    }
    return list;
  }, [geometry, view.sections.length, wireframe]);

  // faz 3b: bind pozlar -> Bone hiyerarsisi (mesh ile ayni Z-up->Y-up donusumu)
  const skeletonRoot = useMemo<{ root: THREE.Object3D | null; count: number }>(() => {
    const bones = view.bones;
    const posesB64 = view.bonePosesB64;
    if (!bones || !posesB64 || bones.length === 0) return { root: null, count: 0 };
    try {
      const floats = b64ToTypedArray(posesB64, "f32") as Float32Array;
      if (floats.length < bones.length * 10) return { root: null, count: 0 };
      const threeBones: THREE.Bone[] = [];
      for (let i = 0; i < bones.length; i++) {
        const b = new THREE.Bone();
        b.name = bones[i].name || `Bone_${i}`;
        const o = i * 10;
        b.position.set(floats[o + 4], floats[o + 5], floats[o + 6]);
        b.quaternion.set(floats[o], floats[o + 1], floats[o + 2], floats[o + 3]);
        b.scale.set(floats[o + 7] || 1, floats[o + 8] || 1, floats[o + 9] || 1);
        threeBones.push(b);
      }
      let root: THREE.Bone | null = null;
      for (let i = 0; i < bones.length; i++) {
        const p = bones[i].parentIndex;
        if (p >= 0 && p < bones.length && p !== i) threeBones[p].add(threeBones[i]);
        else if (!root) root = threeBones[i];
      }
      if (!root) return { root: null, count: 0 };
      const holder = new THREE.Object3D();
      holder.add(root);
      // UE Z-up -> three.js Y-up (geometri ile ayni donusum)
      holder.rotateX(-Math.PI / 2);
      holder.updateMatrixWorld(true);
      return { root: holder, count: bones.length };
    } catch {
      return { root: null, count: 0 };
    }
  }, [view.bones, view.bonePosesB64]);

  const skinSummary = useMemo<{ maxInfluences: number; weighted: number } | null>(() => {
    const inf = view.influencesB64;
    if (!inf) return null;
    try {
      const weights = b64ToTypedArray(inf.weightsB64, "f32") as Float32Array;
      let maxInfluences = 0;
      let weighted = 0;
      for (let i = 0; i < view.vertexCount; i++) {
        let n = 0;
        for (let s = 0; s < 4; s++) {
          if (weights[i * 4 + s] > 0.0001) n++;
        }
        if (n > maxInfluences) maxInfluences = n;
        if (n > 1) weighted++;
      }
      return { maxInfluences, weighted };
    } catch {
      return null;
    }
  }, [view.influencesB64, view.vertexCount]);

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount || !geometry || materials.length === 0) return;

    const width = mount.clientWidth || 640;
    const height = mount.clientHeight || 420;

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(width, height);
    mount.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x0c0c10);

    const camera = new THREE.PerspectiveCamera(50, width / height, 0.01, 100000);
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;

    // isiklar
    const hemi = new THREE.HemisphereLight(0xcfd8dc, 0x1a1a1f, 0.85);
    scene.add(hemi);
    const dir = new THREE.DirectionalLight(0xffffff, 1.05);
    dir.position.set(1.4, 2.2, 1.1);
    scene.add(dir);
    const dir2 = new THREE.DirectionalLight(0x9ca3af, 0.4);
    dir2.position.set(-1.6, -0.8, -1.2);
    scene.add(dir2);

    // grid + eksenler
    const sphere = geometry.boundingSphere;
    const radius = sphere && sphere.radius > 0 ? sphere.radius : 1;
    const grid = new THREE.GridHelper(radius * 4, 16, 0x3f3f46, 0x27272a);
    scene.add(grid);
    const axes = new THREE.AxesHelper(radius * 0.6);
    scene.add(axes);

    // bolum mesh'leri: bolum basina geometri klonu + drawRange (index araligi)
    const meshes: THREE.Mesh[] = [];
    const totalIndexCount = geometry.getIndex()?.count ?? 0;
    const secList = view.sections.length > 0 ? view.sections : [{ materialIndex: 0, firstIndex: 0, numTriangles: Math.floor(totalIndexCount / 3), minVertexIndex: 0, maxVertexIndex: view.vertexCount - 1, bEnableCollision: true, bCastShadow: true }];
    for (let i = 0; i < secList.length; i++) {
      const sec = secList[i];
      const secGeo = geometry.clone();
      const start = sec.firstIndex;
      const count = sec.numTriangles * 3;
      if (start >= 0 && count > 0 && start + count <= totalIndexCount) {
        secGeo.setDrawRange(start, count);
      } else {
        secGeo.setDrawRange(0, totalIndexCount);
      }
      const part = new THREE.Mesh(secGeo, materials[Math.min(i, materials.length - 1)]);
      part.userData.sectionIndex = i;
      part.visible = !hiddenSections.has(i);
      scene.add(part);
      meshes.push(part);
    }

    // faz 3b: iskelet bind-poz ustu (SkeletonHelper - kemikler arasi cizgiler)
    let skelHelper: THREE.SkeletonHelper | null = null;
    if (skeletonRoot.root && showSkeleton) {
      skelHelper = new THREE.SkeletonHelper(skeletonRoot.root);
      scene.add(skelHelper);
      scene.add(skeletonRoot.root);
    }

    // otomatik cerceveleme
    const center = sphere?.center ?? new THREE.Vector3();
    controls.target.copy(center);
    const dist = radius / Math.sin((camera.fov * Math.PI) / 360) * 1.15;
    camera.position.set(center.x + dist * 0.72, center.y + dist * 0.52, center.z + dist * 0.72);
    camera.near = radius / 1000;
    camera.far = radius * 100;
    camera.updateProjectionMatrix();
    controls.update();

    let raf = 0;
    const animate = () => {
      raf = requestAnimationFrame(animate);
      controls.update();
      renderer.render(scene, camera);
    };
    animate();

    const ro = new ResizeObserver(() => {
      const w = mount.clientWidth || width;
      const h = mount.clientHeight || height;
      renderer.setSize(w, h);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    });
    ro.observe(mount);

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      controls.dispose();
      for (const m of meshes) m.geometry.dispose();
      if (skelHelper) skelHelper.dispose();
      renderer.dispose();
      if (renderer.domElement.parentElement === mount) mount.removeChild(renderer.domElement);
    };
  }, [geometry, materials, hiddenSections, skeletonRoot, showSkeleton]);

  const toggleSection = (i: number) => {
    setHiddenSections((prev) => {
      const next = new Set(prev);
      if (next.has(i)) next.delete(i);
      else next.add(i);
      return next;
    });
  };

  if (!geometry) {
    return (
      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300">
        Mesh geometrisi kurulamadi{geometryError ? `: ${geometryError}` : ""}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="relative h-[420px] overflow-hidden rounded-lg border border-zinc-800">
        <div ref={mountRef} className="h-full w-full" data-testid="mesh-canvas" />
        <div className="absolute bottom-2 left-2 flex gap-2">
          <button
            type="button"
            onClick={() => setWireframe((w) => !w)}
            className={`rounded border px-2 py-1 text-[10px] transition ${
              wireframe
                ? "border-emerald-500/60 bg-emerald-600/20 text-emerald-300"
                : "border-zinc-700 bg-zinc-900/80 text-zinc-300 hover:bg-zinc-800"
            }`}
          >
            Wireframe
          </button>
          {skeletonRoot.root && (
            <button
              type="button"
              onClick={() => setShowSkeleton((s) => !s)}
              className={`rounded border px-2 py-1 text-[10px] transition ${
                showSkeleton
                  ? "border-amber-500/60 bg-amber-600/20 text-amber-300"
                  : "border-zinc-700 bg-zinc-900/80 text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              Iskelet ({skeletonRoot.count})
            </button>
          )}
          <span className="rounded border border-zinc-700 bg-zinc-900/80 px-2 py-1 text-[10px] text-zinc-400">
            Surukle: dondur · Tekerlek: zum · Sag tik: kaydir
          </span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {view.sections.length > 0 &&
          view.sections.map((sec, i) => (
            <button
              key={i}
              type="button"
              onClick={() => toggleSection(i)}
              className={`flex items-center gap-1.5 rounded border px-2 py-1 text-[10px] transition ${
                hiddenSections.has(i)
                  ? "border-zinc-800 bg-zinc-950 text-zinc-600 line-through"
                  : "border-zinc-700 bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              <span
                className="inline-block h-2.5 w-2.5 rounded-sm"
                style={{ backgroundColor: `#${SECTION_PALETTE[i % SECTION_PALETTE.length].toString(16).padStart(6, "0")}` }}
              />
              Bolum {i} (mat {sec.materialIndex}, {sec.numTriangles} ucgen
              {sec.numSectionVertices !== undefined ? `, ${sec.numSectionVertices}v` : ""}
              {sec.bDisabled ? ", devre-disi" : ""})
            </button>
          ))}
      </div>

      {view.bones && view.bones.length > 0 && (
        <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3">
          <div className="mb-2 flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
            <span className="font-medium text-zinc-300">Ref-skeleton</span>
            <span>{view.bones.length} kemik</span>
            {skinSummary && (
              <>
                <span>·</span>
                <span>
                  skin: maks {skinSummary.maxInfluences} influens/vertex, {skinSummary.weighted.toLocaleString("tr-TR")} cok-influenslu
                </span>
              </>
            )}
          </div>
          <div className="max-h-40 space-y-1 overflow-y-auto pr-1 text-[10px] leading-relaxed text-zinc-400 [scrollbar-color:#52525b_transparent] [scrollbar-width:thin]">
            {view.bones.map((b, i) => (
              <div key={i} className="flex items-baseline gap-2">
                <span className="w-8 shrink-0 text-right text-zinc-600">{i}</span>
                <span className="text-zinc-300">{b.name}</span>
                {b.parentIndex >= 0 && view.bones && view.bones[b.parentIndex] && (
                  <span className="text-zinc-600">&larr; {view.bones[b.parentIndex].name}</span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
