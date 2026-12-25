import * as THREE from 'three';
import { RoundedBoxGeometry } from 'three/examples/jsm/geometries/RoundedBoxGeometry.js';
import { added, links, thing, things, type Kind } from './account';

export interface Theme {
  sea: string;
  plate: string;
  zone: string;
  subnet: string;
  body: string;
  ink: string;
  track: string;
  route: string;
  night: boolean;
}

export const tints: Record<Kind, string> = {
  internet: '#f0666a',
  'load balancer': '#f7a35c',
  instance: '#f7d154',
  container: '#f7d154',
  function: '#f7d154',
  role: '#a994ee',
  agent: '#f27fb2',
  gateway: '#f27fb2',
  tool: '#5fbfe3',
  database: '#62c48c',
  secret: '#62c48c',
  bucket: '#62c48c',
};

type Paint = 'tint' | 'body' | 'dark';

/** One thing on the board: its parts, how it is painted, and how high its label sits. */
export interface Piece {
  id: string;
  group: THREE.Group;
  top: number;
  paint: Record<Paint, THREE.MeshStandardMaterial>;
  /** 1 when it is in colour, 0 when it has faded into the board. */
  lit: number;
}

export interface Route {
  mesh: THREE.Mesh<THREE.BufferGeometry, THREE.ShaderMaterial>;
  /** How much of it is lit, from its start. */
  fill: number;
  shown: number;
}

const FLOOR = 0.2;

const box = (w: number, h: number, d: number, r = 0.08) => new RoundedBoxGeometry(w, h, d, 3, Math.min(r, h / 2.1, w / 2.1, d / 2.1));
const drum = (top: number, bottom: number, h: number, sides = 40, open = false) => new THREE.CylinderGeometry(top, bottom, h, sides, 1, open);

type Add = (geometry: THREE.BufferGeometry, paint: Paint, x: number, y: number, z: number, turn?: [number, number, number]) => void;

/** What each kind looks like, standing on the floor. It returns its height. */
const shapes: Record<Kind, (add: Add) => number> = {
  internet: (add) => {
    add(new THREE.SphereGeometry(1.25, 48, 32), 'tint', 0, 1.45, 0);
    for (const lift of [-0.62, 0, 0.62]) add(new THREE.TorusGeometry(Math.sqrt(1.27 ** 2 - lift ** 2), 0.03, 8, 72), 'body', 0, 1.45 + lift, 0, [Math.PI / 2, 0, 0]);
    for (const turn of [0, Math.PI / 3, (2 * Math.PI) / 3]) add(new THREE.TorusGeometry(1.27, 0.03, 8, 72), 'body', 0, 1.45, 0, [0, turn, 0]);
    add(drum(0.55, 0.8, 0.22), 'dark', 0, 0.11, 0);
    return 3;
  },
  'load balancer': (add) => {
    add(box(1.2, 0.34, 1.5), 'body', 0, 0.17, 0);
    for (const z of [-0.45, 0, 0.45]) add(box(1.05, 0.55, 0.22), 'tint', 0, 0.6, z);
    return 1.1;
  },
  instance: (add) => {
    for (const i of [0, 1, 2]) {
      add(box(1.35, 0.44, 1.35), 'tint', 0, 0.24 + i * 0.52, 0);
      add(box(0.06, 0.1, 0.5, 0.02), 'dark', -0.67, 0.24 + i * 0.52, 0.2);
      add(box(0.5, 0.1, 0.06, 0.02), 'dark', 0.2, 0.24 + i * 0.52, 0.67);
      if (i) add(box(1.1, 0.1, 1.1), 'body', 0, i * 0.52 - 0.02, 0);
    }
    return 1.7;
  },
  container: (add) => {
    for (const [x, y, z] of [[-0.36, 0, -0.36], [0.36, 0, -0.36], [-0.36, 0, 0.36], [0.36, 0, 0.36], [-0.36, 0.68, -0.36]]) add(box(0.62, 0.62, 0.62), 'tint', x, 0.31 + y, z);
    return 1.4;
  },
  function: (add) => {
    add(drum(0.72, 0.72, 0.5, 6), 'tint', 0, 0.25, 0);
    add(drum(0.42, 0.42, 0.24, 6), 'body', 0, 0.62, 0);
    return 0.9;
  },
  role: (add) => {
    // A key, standing on its teeth.
    add(drum(0.5, 0.58, 0.16), 'body', 0, 0.08, 0);
    add(new THREE.TorusGeometry(0.34, 0.12, 16, 40), 'tint', 0, 1.36, 0, [0, -0.5, 0]);
    add(drum(0.1, 0.1, 0.9), 'tint', 0, 0.6, 0);
    add(box(0.32, 0.13, 0.14, 0.03), 'tint', 0.2, 0.36, -0.1, [0, 0.5, 0]);
    add(box(0.24, 0.13, 0.14, 0.03), 'tint', 0.17, 0.6, -0.08, [0, 0.5, 0]);
    return 1.85;
  },
  agent: (add) => {
    add(box(1.3, 1, 1.1, 0.28), 'tint', 0, 0.62, 0);
    add(box(0.9, 0.42, 0.1, 0.05), 'dark', 0, 0.68, 0.53);
    for (const x of [-0.22, 0.22]) add(new THREE.SphereGeometry(0.085, 16, 12), 'body', x, 0.68, 0.59);
    add(drum(0.035, 0.035, 0.32), 'dark', 0, 1.26, 0);
    add(new THREE.SphereGeometry(0.11, 16, 12), 'body', 0, 1.45, 0);
    return 1.65;
  },
  gateway: (add) => {
    for (const z of [-0.52, 0.52]) add(box(0.36, 1, 0.3), 'tint', 0, 0.5, z);
    add(box(0.46, 0.28, 1.5), 'tint', 0, 1.1, 0);
    return 1.35;
  },
  tool: (add) => {
    add(box(1.2, 0.62, 0.76), 'tint', 0, 0.31, 0);
    add(box(1.24, 0.1, 0.8, 0.03), 'body', 0, 0.5, 0);
    add(new THREE.TorusGeometry(0.24, 0.06, 10, 24, Math.PI), 'dark', 0, 0.62, 0);
    return 1.05;
  },
  database: (add) => {
    for (const i of [0, 1, 2]) {
      add(drum(0.8, 0.8, 0.42), 'tint', 0, 0.21 + i * 0.52, 0);
      if (i) add(drum(0.68, 0.68, 0.12), 'body', 0, i * 0.52 - 0.05, 0);
    }
    return 1.6;
  },
  secret: (add) => {
    add(box(0.95, 0.74, 0.5), 'tint', 0, 0.37, 0);
    add(new THREE.TorusGeometry(0.27, 0.075, 12, 28, Math.PI), 'body', 0, 0.72, 0);
    add(drum(0.09, 0.09, 0.06), 'dark', 0, 0.38, 0.26, [Math.PI / 2, 0, 0]);
    return 1.2;
  },
  bucket: (add) => {
    add(drum(0.8, 0.56, 1.05, 40, true), 'tint', 0, 0.53, 0);
    add(drum(0.56, 0.56, 0.06), 'tint', 0, 0.03, 0);
    add(new THREE.TorusGeometry(0.8, 0.07, 12, 48), 'body', 0, 1.05, 0, [Math.PI / 2, 0, 0]);
    add(drum(0.74, 0.7, 0.04), 'dark', 0, 0.86, 0);
    return 1.3;
  },
};

/** The points of a route: straight lines with rounded corners. */
function wayThrough(corners: [number, number][]): THREE.Vector2[] {
  const points = corners.map(([x, z]) => new THREE.Vector2(x, z));
  const out = [points[0]];
  for (let i = 1; i < points.length - 1; i++) {
    const before = points[i - 1].clone().sub(points[i]);
    const after = points[i + 1].clone().sub(points[i]);
    const r = Math.min(0.7, before.length() / 2, after.length() / 2);
    const curve = new THREE.QuadraticBezierCurve(
      points[i].clone().add(before.setLength(r)),
      points[i],
      points[i].clone().add(after.setLength(r)),
    );
    out.push(...curve.getPoints(12));
  }
  out.push(points[points.length - 1]);
  return out;
}

function ribbon(points: THREE.Vector2[], half: number) {
  const position: number[] = [];
  const along: number[] = [];
  const index: number[] = [];
  let length = 0;
  points.forEach((p, i) => {
    if (i) length += p.distanceTo(points[i - 1]);
    const d = points[Math.min(i + 1, points.length - 1)].clone().sub(points[Math.max(i - 1, 0)]).normalize();
    for (const side of [-1, 1]) {
      position.push(p.x - d.y * half * side, 0, p.y + d.x * half * side);
      along.push(length, side);
    }
    if (i) index.push(2 * i - 2, 2 * i - 1, 2 * i, 2 * i - 1, 2 * i + 1, 2 * i);
  });
  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute('position', new THREE.Float32BufferAttribute(position, 3));
  geometry.setAttribute('along', new THREE.Float32BufferAttribute(along, 2));
  geometry.setIndex(index);
  return { geometry, length };
}

const routeMaterial = (length: number) =>
  new THREE.ShaderMaterial({
    side: THREE.DoubleSide,
    transparent: true,
    depthWrite: false,
    uniforms: {
      size: { value: length },
      fill: { value: 0 },
      shown: { value: 1 },
      time: { value: 0 },
      track: { value: new THREE.Color() },
      hot: { value: new THREE.Color() },
      edge: { value: new THREE.Color() },
    },
    vertexShader: `
      attribute vec2 along;
      varying vec2 at;
      void main() {
        at = along;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }`,
    fragmentShader: `
      uniform float size, fill, shown, time;
      uniform vec3 track, hot, edge;
      varying vec2 at;
      void main() {
        float across = abs(at.y);
        float soft = fwidth(across);
        float quiet = 1.0 - smoothstep(0.34 - soft, 0.34 + soft, across);
        float wide = 1.0 - smoothstep(1.0 - 2.0 * soft, 1.0, across);
        float inner = 1.0 - smoothstep(0.7 - soft, 0.7 + soft, across);
        float reached = fill * size;
        float step1 = max(fwidth(at.x), 1e-4);
        float lit = fill <= 0.0 ? 0.0 : 1.0 - smoothstep(reached - step1, reached + step1, at.x);
        // Chevrons run along the lit part, the way an attacker would go.
        float beat = fract((at.x + across * 0.28 - time * 1.8) / 1.1);
        float mark = smoothstep(0.0, 0.08, beat) * (1.0 - smoothstep(0.3, 0.38, beat)) * (1.0 - smoothstep(0.42, 0.5, across));
        vec3 busy = mix(edge, mix(hot, vec3(1.0), mark), inner);
        gl_FragColor = vec4(mix(track, busy, lit), mix(quiet, wide, lit) * shown);
        #include <colorspace_fragment>
      }`,
  });

export function build() {
  const scene = new THREE.Scene();
  const sky = new THREE.HemisphereLight('#ffffff', '#8fa9bd', 2);
  const sun = new THREE.DirectionalLight('#ffffff', 2.2);
  sun.position.set(-9, 17, 7);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  sun.shadow.radius = 5;
  sun.shadow.normalBias = 0.04;
  Object.assign(sun.shadow.camera, { left: -17, right: 14, top: 13, bottom: -13, near: 1, far: 45 });
  scene.add(sky, sun);

  // The board: the account, with the network and its two subnets, and a place each for agents, identities and data.
  const boards = { plate: new THREE.MeshStandardMaterial(), zone: new THREE.MeshStandardMaterial(), subnet: new THREE.MeshStandardMaterial() };
  const slab = (paint: keyof typeof boards, x: number, z: number, w: number, d: number, bottom: number, top: number) => {
    const mesh = new THREE.Mesh(new RoundedBoxGeometry(w, top - bottom, d, 4, (top - bottom) / 2.2), boards[paint]);
    mesh.position.set(x, (top + bottom) / 2, z);
    mesh.receiveShadow = true;
    mesh.castShadow = paint === 'plate';
    scene.add(mesh);
  };
  slab('plate', 0.5, 1.8, 18.4, 13.4, -0.55, 0);
  slab('zone', -4.05, -0.8, 8.3, 7.1, -0.02, 0.1);
  slab('subnet', -6, -0.8, 3.4, 6.3, 0.05, FLOOR);
  slab('subnet', -2.1, -0.8, 3.4, 6.3, 0.05, FLOOR);
  slab('subnet', -4.05, 5.8, 8.3, 4.2, -0.02, FLOOR);
  slab('subnet', 2.2, 1.8, 2.6, 12.2, -0.02, FLOOR);
  slab('subnet', 7, 1.8, 3.4, 12.2, -0.02, FLOOR);

  const pieces = new Map<string, Piece>();
  for (const t of things) {
    const group = new THREE.Group();
    group.position.set(t.x, t.kind === 'internet' ? -0.55 : FLOOR, t.z);
    const material = () => new THREE.MeshStandardMaterial({ roughness: 0.62, side: t.kind === 'bucket' ? THREE.DoubleSide : THREE.FrontSide });
    const paint = { tint: material(), body: material(), dark: material() };
    const top = shapes[t.kind]((geometry, colour, x, y, z, turn) => {
      const mesh = new THREE.Mesh(geometry, paint[colour]);
      mesh.position.set(x, y, z);
      if (turn) mesh.rotation.set(...turn);
      mesh.castShadow = true;
      mesh.receiveShadow = true;
      mesh.userData.id = t.id;
      group.add(mesh);
    });
    scene.add(group);
    pieces.set(t.id, { id: t.id, group, top, paint, lit: 1 });
  }

  const routes: Route[] = links.map((l, i) => {
    const from = thing(l.from);
    const to = thing(l.to);
    const turn = l.turn ?? (from.x + to.x) / 2;
    const corners: [number, number][] = from.z === to.z ? [[from.x, from.z], [to.x, to.z]] : [[from.x, from.z], [turn, from.z], [turn, to.z], [to.x, to.z]];
    const { geometry, length } = ribbon(wayThrough(corners), 0.24);
    const mesh = new THREE.Mesh(geometry, routeMaterial(length));
    mesh.position.y = FLOOR + 0.03 + i * 0.002;
    scene.add(mesh);
    return { mesh, fill: 0, shown: l.from === added || l.to === added ? 0 : 1 };
  });

  let theme: Theme;
  const faded = new THREE.Color();
  /** Paints a piece in its own colours, or part of the way to the board's. */
  const paint = (piece: Piece) => {
    const { tint, body, dark } = piece.paint;
    const fade = (1 - piece.lit) * 0.8;
    faded.set(theme.subnet);
    tint.color.set(tints[thing(piece.id).kind]).lerp(faded, fade);
    body.color.set(theme.body).lerp(faded, fade);
    dark.color.set(theme.night ? '#0a1424' : theme.ink).lerp(faded, fade);
  };
  const dress = (next: Theme) => {
    theme = next;
    boards.plate.color.set(next.plate);
    boards.zone.color.set(next.zone);
    boards.subnet.color.set(next.subnet);
    sky.intensity = next.night ? 1.5 : 1.55;
    sky.groundColor.set(next.night ? '#1b3050' : '#9db8c9');
    sun.intensity = next.night ? 1.9 : 1.85;
    pieces.forEach(paint);
    for (const { mesh } of routes) {
      const u = mesh.material.uniforms;
      u.track.value.set(next.track);
      u.hot.value.set('#e5484d');
      u.edge.value.set(next.night ? '#ffffff' : next.ink);
    }
  };
  const dispose = () =>
    scene.traverse((o) => {
      if (o instanceof THREE.Mesh) {
        o.geometry.dispose();
        o.material.dispose();
      }
    });
  return { scene, pieces, routes, paint, dress, dispose };
}
