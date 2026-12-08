"use client";

// ----------------------------------------------------------------------------
// MeshViewer - UE StaticMesh WebGL 3D onizleme (D-4 faz 3; FModel/Snooper web
// karsiligi). Three.js tabanli: orbit kontrol, wireframe, bolum görünürlügü,
// Z-up -> Y-up donusumu, otomatik cerceveleme. View payload:
// /api/uploads/[id]/mesh JSON yanitindaki base64 typed-array alanlari.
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
  }[];
  positionsB64: string;
  normalsB64: string | null;
  uvsB64: string | null;
  colorsB64: string | null;
  indicesB64: string;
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
      renderer.dispose();
      if (renderer.domElement.parentElement === mount) mount.removeChild(renderer.domElement);
    };
  }, [geometry, materials, hiddenSections]);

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
              Bolum {i} (mat {sec.materialIndex}, {sec.numTriangles} ucgen)
            </button>
          ))}
      </div>
    </div>
  );
}
