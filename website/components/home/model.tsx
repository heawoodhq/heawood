'use client';

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { added, links, pathLength, thing, things, trace, type Link } from './account';

/** Where the camera looks at each stop: the middle of the view, how much of the board fits across it, and from where. */
interface View {
  x: number;
  z: number;
  size: number;
  turn: number;
  tilt: number;
  /** How many links of the story's path are lit. */
  path: number;
}

const views: View[] = [
  { x: -0.85, z: 1.7, size: 26, turn: -0.36, tilt: 0.88, path: 0 },
  { x: -8.9, z: 0.9, size: 11, turn: -0.3, tilt: 0.5, path: 1 },
  { x: -2, z: 1.6, size: 12, turn: -0.42, tilt: 0.52, path: 2 },
  { x: 4.4, z: 1.6, size: 10.5, turn: -0.55, tilt: 0.52, path: 3 },
  { x: -1.2, z: 1.7, size: 25, turn: -0.3, tilt: 0.82, path: 3 },
];

// Until the visitor picks something, the model shows these in turn.
const tour = ['internet', 'agent', 'customers', 'api'];

const mix = (a: number, b: number, t: number) => a + (b - a) * t;
const ease = (t: number) => t * t * (3 - 2 * t);
const clamp = (n: number, low: number, high: number) => Math.max(low, Math.min(high, n));

// A role often has the name of what runs as it.
const called = (id: string) => (thing(id).kind === 'role' ? `${thing(id).name} role` : thing(id).name);

function Path({ path }: { path: Link[] }) {
  return (
    <li>
      {called(path[0].from)}
      {path.map((l) => (
        <span key={l.to}>
          {' '}
          <em>{l.verb}</em> {called(l.to)}
        </span>
      ))}
    </li>
  );
}

/**
 * A scale model of a cloud account, in view while its children scroll past.
 * Each child is a stop on one attack path, and the camera goes there. At the
 * top of the page, choosing anything in the model shows what it can reach.
 */
export function Model({ children }: { children: ReactNode }) {
  const root = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const answer = useRef<HTMLDivElement>(null);
  const labels = useRef<Record<string, HTMLButtonElement | null>>({});
  const [chosen, setChosen] = useState<string | null>(tour[0]);
  const [touring, setTouring] = useState(true);
  const current = useRef<{ id: string | null; touring: boolean }>({ id: tour[0], touring: true });
  const paths = chosen ? trace(chosen) : [];

  const choose = (id: string | null) => {
    setTouring(false);
    setChosen(id);
  };
  const pick = useRef(choose);

  useEffect(() => {
    current.current = { id: chosen, touring };
    pick.current = choose;
  });

  useEffect(() => {
    if (!touring || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const next = setInterval(() => {
      if (scrollY < innerHeight / 4) setChosen((id) => tour[(tour.indexOf(id ?? '') + 1) % tour.length]);
    }, 5500);
    return () => clearInterval(next);
  }, [touring]);

  useEffect(() => {
    let stop = () => {};
    let gone = false;
    // The model is drawn by a library of its own, which the text doesn't wait for.
    Promise.all([import('three'), import('./scene')])
      .then(([THREE, { build }]) => {
        if (!gone) stop = start(THREE, build);
      })
      .catch((error) => console.warn('The model could not be drawn:', error));

    function start(THREE: typeof import('three'), build: typeof import('./scene').build) {
      const host = root.current!;
      const view = canvas.current!;
      const renderer = new THREE.WebGLRenderer({ canvas: view, antialias: true, alpha: true });
      renderer.shadowMap.enabled = true;
      renderer.shadowMap.type = THREE.PCFShadowMap;
      renderer.shadowMap.autoUpdate = false;
      const { scene, pieces, routes, paint, dress, dispose } = build();
      const camera = new THREE.PerspectiveCamera(24, 1, 1, 200);
      const still = matchMedia('(prefers-reduced-motion: reduce)');
      const stops = [...host.querySelectorAll<HTMLElement>('[data-stop]')];

      let width = 0;
      let height = 0;
      let wide = true;
      // On a phone, where the first text ends and how much is left for the board above the answer.
      let below = 0;
      let free = 0;
      let sizes: Record<string, [number, number]> = {};
      const measure = () => {
        sizes = Object.fromEntries(things.map((t) => [t.id, [labels.current[t.id]!.offsetWidth, labels.current[t.id]!.offsetHeight]]));
        below = stops[0].firstElementChild!.clientHeight - 24;
        free = Math.max(120, height - below - answer.current!.offsetHeight - 16);
      };
      const resize = () => {
        width = view.clientWidth;
        height = view.clientHeight;
        wide = width >= 900;
        renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
        renderer.setSize(width, height, false);
        measure();
      };
      const colours = () => {
        const style = getComputedStyle(host);
        const token = (name: string) => style.getPropertyValue(`--${name}`).trim();
        dress({
          sea: token('sea'),
          plate: token('plate'),
          zone: token('zone'),
          subnet: token('subnet'),
          body: token('body'),
          ink: token('ink'),
          track: token('track'),
          route: token('route'),
          night: document.documentElement.classList.contains('dark'),
        });
        renderer.shadowMap.needsUpdate = true;
      };

      /** How far through the story the page is: 0 at the top, then one for each stop. */
      const position = () => {
        let place = 0;
        for (let i = 1; i < stops.length; i++) {
          const box = stops[i].getBoundingClientRect();
          place += clamp((innerHeight - box.top) / Math.min(box.height, innerHeight), 0, 1);
        }
        return place;
      };

      // The first path is there from the start, so that the model never looks like a plain picture.
      const first = new Set(trace(tour[0]).flat());
      links.forEach((link, i) => {
        if (first.has(link)) routes[i].fill = 1;
      });

      let turned: [number, number] = [0, 0];
      let held: { x: number; y: number; moved: number } | null = null;
      let place = still.matches ? Math.round(position()) : position();
      let arrived = place > 0.5 ? 1 : 0;
      let frame = 0;
      let last = performance.now();
      const spot = new THREE.Vector3();

      const draw = (now: number) => {
        const passed = Math.min(now - last, 50) / 1000;
        last = now;
        const near = (rate: number) => (still.matches ? 1 : 1 - Math.exp(-passed * rate));
        place = still.matches ? Math.round(position()) : mix(place, position(), near(9));
        const from = Math.min(Math.floor(place), views.length - 1);
        const to = Math.min(from + 1, views.length - 1);
        const t = ease(clamp((place - from) * 1.5 - 0.25, 0, 1));
        const at = (key: keyof View) => mix(views[from][key], views[to][key], t);
        const story = clamp(place * 2, 0, 1);

        // A slow sway keeps the depth visible, and stops for the story.
        const sway = still.matches ? 0 : Math.sin(now / 5200) * 0.07 * (1 - story);
        if (!held && story > 0) turned = [mix(turned[0], 0, near(4)), mix(turned[1], 0, near(4))];
        const turn = at('turn') + turned[0] + sway;
        const tilt = clamp(at('tilt') + turned[1], 0.2, 1.35);

        // The board fits right of the text on a wide page, and above or below it on a phone.
        const room = wide ? Math.min(width * 0.6, height * mix(1.15, 1.3, story)) : mix(Math.min(width * 1.02, free * 1.6), Math.min(width * 1.02, height * 0.62), story);
        const across = (at('size') * width) / room;
        const away = across / (2 * Math.tan((camera.fov * Math.PI) / 360) * (width / height));
        const middle = wide ? [0.7, mix(0.47, 0.51, story)] : [0.5, mix((below + free / 2) / height, 0.27, story)];
        camera.aspect = width / height;
        camera.position.set(at('x') + Math.sin(turn) * Math.cos(tilt) * away, Math.sin(tilt) * away, at('z') + Math.cos(turn) * Math.cos(tilt) * away);
        camera.lookAt(at('x'), 0.4, at('z'));
        camera.setViewOffset(width, height, (0.5 - middle[0]) * width, (0.5 - middle[1]) * height, width, height);
        camera.updateMatrixWorld();

        // The machine that the plan adds is set down as its part of the story starts.
        const web = pieces.get(added)!;
        const before = arrived;
        arrived = still.matches ? (place > 0.5 ? 1 : 0) : clamp(arrived + (place > 0.45 ? passed : -passed) * 1.7, 0, 1);
        if (arrived !== before || frame === 1) renderer.shadowMap.needsUpdate = true;
        web.group.visible = arrived > 0;
        web.group.position.y = 0.2 + (1 - arrived) ** 2 * 5;

        // Light the links in order, so that a path is seen to be followed.
        const picked = place < 0.4 ? current.current.id : null;
        const steps = picked ? trace(picked) : [];
        const wanted = new Set(place < 0.4 ? steps.flat() : links.slice(0, pathLength));
        // The tour only quiets the rest of the account. A choice leaves nothing but what it reaches.
        const all = place < 0.4 && (!picked || current.current.touring);
        const rest = !all ? 0 : picked ? 0.45 : 1;
        const goal = at('path');
        const busy = new Set<string>(picked ? [picked] : []);
        links.forEach((link, i) => {
          const route = routes[i];
          let target = 0;
          if (place >= 0.4) target = i < pathLength ? clamp(goal - i, 0, 1) * (i === 0 ? clamp(arrived * 3 - 2, 0, 1) : 1) : 0;
          else if (wanted.has(link)) target = links.every((l, j) => !wanted.has(l) || l.to !== link.from || routes[j].fill > 0.98) ? 1 : 0;
          if (still.matches || place >= 0.4 || target < route.fill) route.fill = still.matches ? target : mix(route.fill, target, near(target < route.fill ? 14 : 10));
          else route.fill = Math.min(target, route.fill + passed * 2.6);
          if (route.fill < 0.002) route.fill = 0;
          if (route.fill > 0.998) route.fill = 1;
          const fresh = link.from === added || link.to === added;
          const quiet = 0.45 + 0.55 * rest;
          route.shown = mix(route.shown, (fresh ? arrived : 1) * (route.fill > 0 ? 1 : quiet), near(8));
          if (route.fill > 0) busy.add(link.from);
          if (route.fill > 0.9) busy.add(link.to);
          const u = route.mesh.material.uniforms;
          u.fill.value = route.fill;
          u.shown.value = route.shown;
          u.time.value = still.matches ? 0 : now / 1000;
          route.mesh.visible = route.shown > 0.01;
        });

        pieces.forEach((piece) => {
          const lit = busy.has(piece.id) ? 1 : rest;
          if (piece.lit === lit) return;
          piece.lit = mix(piece.lit, lit, near(9));
          if (Math.abs(piece.lit - lit) < 0.01) piece.lit = lit;
          paint(piece);
        });
        renderer.render(scene, camera);

        // Labels, the important ones first; one that would cover another waits until there is room.
        const taken: [number, number, number, number][] = [];
        const order = [...things].sort((a, b) => Number(busy.has(b.id)) - Number(busy.has(a.id)) || Number(b.id === 'internet') - Number(a.id === 'internet'));
        for (const { id } of order) {
          const label = labels.current[id];
          const piece = pieces.get(id)!;
          if (!label) continue;
          spot.copy(piece.group.position);
          spot.y += piece.top + 0.15;
          spot.project(camera);
          const middleX = (spot.x + 1) * 0.5 * width;
          const y = (1 - spot.y) * 0.5 * height;
          const [w, h] = sizes[id];
          const x = middleX > width ? middleX : clamp(middleX, w / 2 + 12, width - w / 2 - 24);
          const box: [number, number, number, number] = [x - w / 2 - 3, y - h - 2, x + w / 2 + 3, y + 2];
          const clear = taken.every((o) => box[2] < o[0] || box[0] > o[2] || box[3] < o[1] || box[1] > o[3]);
          const show = piece.group.visible && (all || busy.has(id)) && clear && x > (wide && story > 0 ? width * 0.42 : 0) && box[0] > 0 && box[2] < width && (id !== added || arrived > 0.9);
          if (show) taken.push(box);
          label.toggleAttribute('data-shown', show);
          label.toggleAttribute('data-busy', busy.has(id));
          label.style.transform = `translate(-50%, -100%) translate(${x.toFixed(1)}px, ${y.toFixed(1)}px)`;
        }
        host.toggleAttribute('data-story', place >= 0.4);
        frame = requestAnimationFrame(draw);
      };

      const ray = new THREE.Raycaster();
      const under = (e: PointerEvent) => {
        const box = view.getBoundingClientRect();
        ray.setFromCamera(new THREE.Vector2(((e.clientX - box.left) / width) * 2 - 1, 1 - ((e.clientY - box.top) / height) * 2), camera);
        const hit = ray.intersectObjects([...pieces.values()].filter((p) => p.group.visible).map((p) => p.group))[0];
        return (hit?.object.userData.id as string | undefined) ?? null;
      };
      const down = (e: PointerEvent) => {
        held = { x: e.clientX, y: e.clientY, moved: 0 };
        view.setPointerCapture(e.pointerId);
      };
      const move = (e: PointerEvent) => {
        if (!held) {
          view.style.cursor = place < 0.4 && under(e) ? 'pointer' : 'grab';
          return;
        }
        const x = e.clientX - held.x;
        const y = e.clientY - held.y;
        held = { x: e.clientX, y: e.clientY, moved: held.moved + Math.abs(x) + Math.abs(y) };
        turned = [turned[0] - x * 0.005, clamp(turned[1] + y * 0.004, -0.4, 0.7)];
        view.style.cursor = 'grabbing';
      };
      const up = (e: PointerEvent) => {
        if (held && held.moved < 6 && place < 0.4) pick.current(under(e));
        held = null;
        view.style.cursor = 'grab';
      };
      const cancel = () => {
        held = null;
      };
      view.addEventListener('pointerdown', down);
      view.addEventListener('pointermove', move);
      view.addEventListener('pointerup', up);
      view.addEventListener('pointercancel', cancel);

      resize();
      colours();
      document.fonts.ready.then(measure);
      const size = new ResizeObserver(resize);
      size.observe(view);
      const theme = new MutationObserver(colours);
      theme.observe(document.documentElement, { attributeFilter: ['class'] });
      // Draw only while the model is on the screen.
      const seen = new IntersectionObserver(([entry]) => {
        cancelAnimationFrame(frame);
        if (entry.isIntersecting) {
          last = performance.now();
          frame = requestAnimationFrame(draw);
        }
      });
      seen.observe(view);
      host.dataset.ready = 'true';

      return () => {
        cancelAnimationFrame(frame);
        size.disconnect();
        theme.disconnect();
        seen.disconnect();
        view.removeEventListener('pointerdown', down);
        view.removeEventListener('pointermove', move);
        view.removeEventListener('pointerup', up);
        view.removeEventListener('pointercancel', cancel);
        dispose();
        renderer.dispose();
      };
    }

    return () => {
      gone = true;
      stop();
    };
  }, []);

  return (
    <div ref={root} className="model">
      <div className="model-stage">
        <canvas ref={canvas} aria-hidden="true" />
        {things.map((t) => (
          <button
            key={t.id}
            type="button"
            className="model-label"
            aria-label={`${t.name}, ${t.kind}`}
            aria-pressed={!touring && chosen === t.id}
            ref={(element) => {
              labels.current[t.id] = element;
            }}
            onClick={() => choose(!touring && chosen === t.id ? null : t.id)}
          >
            {t.name}
            {t.kind !== 'internet' && <small> {t.kind}</small>}
          </button>
        ))}
        <div ref={answer} className="model-answer" data-touring={touring || undefined} aria-live={touring ? 'off' : 'polite'}>
          {touring || !chosen ? (
            <p className="model-hint">Pick anything to trace its paths</p>
          ) : (
            <button type="button" className="model-hint" onClick={() => choose(null)}>
              Show everything
            </button>
          )}
          <ul>
            {paths.map((p) => (
              <Path key={p.map((l) => l.from + l.to).join()} path={p} />
            ))}
          </ul>
        </div>
      </div>
      <div className="model-story">{children}</div>
    </div>
  );
}
