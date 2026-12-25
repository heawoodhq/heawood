(() => {
  "use strict";
  const all = (selector, root = document) => [...root.querySelectorAll(selector)];
  const articles = all("article[data-nodes]");
  const nodes = all(".node");
  const edges = all(".edge");
  const bars = all(".bar");
  const note = document.getElementById("selection");
  const svg = document.getElementById("graph");
  let selected = null; // {kind: "node" | "area", value}

  const ids = (article) => JSON.parse(article.dataset.nodes);

  // Everything upstream and downstream of a node: the paths that go through it.
  function through(id) {
    const found = new Set([id]);
    for (const [near, far] of [["from", "to"], ["to", "from"]]) {
      const queue = [id];
      const seen = new Set([id]);
      while (queue.length) {
        const current = queue.pop();
        for (const edge of edges) {
          const next = edge.dataset[far];
          if (edge.dataset[near] === current && !seen.has(next)) {
            seen.add(next);
            found.add(next);
            queue.push(next);
          }
        }
      }
    }
    return found;
  }

  function highlight(set) {
    if (!svg) return;
    svg.classList.toggle("focused", !!set);
    for (const n of nodes) n.classList.toggle("lit", !!set && set.has(n.dataset.id));
    for (const e of edges) e.classList.toggle("lit", !!set && set.has(e.dataset.from) && set.has(e.dataset.to));
  }

  function apply() {
    let set = null;
    if (selected && selected.kind === "node") set = through(selected.value);
    highlight(set);
    for (const a of articles) {
      const hide = selected && (selected.kind === "node" ? !ids(a).includes(selected.value) : a.dataset.area !== selected.value);
      a.classList.toggle("off", !!hide);
    }
    for (const b of bars) b.setAttribute("aria-pressed", String(!!selected && selected.kind === "area" && b.dataset.area === selected.value));
    note.hidden = !selected;
    if (selected) {
      const name = selected.kind === "node" ? nodes.find((n) => n.dataset.id === selected.value).dataset.name : selected.value;
      note.querySelector("span").textContent = "Showing findings for " + name;
    }
  }

  function select(kind, value) {
    selected = selected && selected.kind === kind && selected.value === value ? null : { kind, value };
    apply();
  }

  for (const b of bars) b.addEventListener("click", () => select("area", b.dataset.area));
  note.querySelector("button").addEventListener("click", () => { selected = null; apply(); });

  for (const n of nodes) {
    n.addEventListener("click", () => select("node", n.dataset.id));
    n.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select("node", n.dataset.id); }
    });
    n.addEventListener("pointerenter", () => highlight(through(n.dataset.id)));
    n.addEventListener("pointerleave", apply);
  }

  for (const a of articles) {
    const button = a.querySelector(".locate");
    if (!button) continue;
    button.hidden = false;
    button.addEventListener("click", () => {
      highlight(new Set(ids(a)));
      svg.closest("section").scrollIntoView({ behavior: "smooth" });
    });
  }

  if (!svg) return;

  // Drag to move, buttons or Ctrl and the wheel to zoom.
  const [, , width, height] = svg.getAttribute("viewBox").split(" ").map(Number);
  let view = { x: 0, y: 0, w: width, h: height };
  const show = () => svg.setAttribute("viewBox", [view.x, view.y, view.w, view.h].join(" "));
  const zoom = (factor) => {
    const w = Math.min(width * 2, Math.max(width / 6, view.w * factor));
    const h = view.h * (w / view.w);
    view = { x: view.x + (view.w - w) / 2, y: view.y + (view.h - h) / 2, w, h };
    show();
  };
  for (const b of all("[data-zoom]")) {
    b.hidden = false;
    b.addEventListener("click", () => {
      if (b.dataset.zoom === "reset") { view = { x: 0, y: 0, w: width, h: height }; show(); }
      else zoom(b.dataset.zoom === "in" ? 0.8 : 1.25);
    });
  }
  svg.addEventListener("wheel", (event) => {
    if (!event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    zoom(event.deltaY > 0 ? 1.1 : 0.9);
  }, { passive: false });
  let drag = null;
  svg.addEventListener("pointerdown", (event) => {
    if (!event.target.closest(".node")) { drag = { x: event.clientX, y: event.clientY }; svg.setPointerCapture(event.pointerId); }
  });
  svg.addEventListener("pointermove", (event) => {
    if (!drag) return;
    const scale = 1 / svg.getScreenCTM().a;
    view.x -= (event.clientX - drag.x) * scale;
    view.y -= (event.clientY - drag.y) * scale;
    drag = { x: event.clientX, y: event.clientY };
    show();
  });
  svg.addEventListener("pointerup", () => { drag = null; });
})();
