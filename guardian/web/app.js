"use strict";
// Attackers write much of what is shown here, so text is only ever added as text, never as HTML.
const $ = (id) => document.getElementById(id);
const NAMES = {
  sqli: "SQL injection", nosqli: "NoSQL injection", xss: "Script injection", rce: "Command injection", lfi: "File access",
  ssrf: "Request forgery", xxe: "XML attack", probe: "Probing", scanner: "Attack tools", scan: "Page scanning",
  bruteforce: "Password guesses", flood: "Flooding", trap: "Trap touched", network: "Network attack", crowdsec: "CrowdSec",
  "slow-guess": "Slow password guesses", stuffing: "Stolen passwords", "guessed-login": "Guessed login",
  "db-guess": "Database guesses", "db-copy": "Database copying", "slow-connections": "Slow connections", walking: "Record hopping",
  "account-theft": "Account theft", "admin-login": "Admin login",
  login: "SSH login", protocol: "Broken requests", session: "Session attack", compromise: "Break-in",
};
const LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const GOT_IN = { no: "No", unlikely: "Unlikely", possible: "Possibly", likely: "Likely" };
let key = sessionStorage.getItem("guardian") || "";
if (location.hash.length > 20) {
  key = location.hash.slice(1);
  sessionStorage.setItem("guardian", key);
  history.replaceState(null, "", "/");
}
addEventListener("hashchange", () => location.reload()); // the link was opened again in this tab
const EVERY = 10000; // how often the page asks the server for news
const calm = matchMedia("(prefers-reduced-motion: reduce)");
let hours = 24, last = null, open = 0, limit = 15;
const wanted = new Set(), unfolded = new Set(); // severities to show, and groups of incidents that are opened
let before = new Map(); // how many events each incident had at the previous look

const present = (list) => list.filter((c) => c !== null && c !== undefined && c !== false && c !== 0);
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value);
  }
  node.append(...present(children));
  return node;
}
function svg(tag, props = {}, text = "") {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(props)) node.setAttribute(name, value);
  node.textContent = text;
  return node;
}
const number = (n) => Math.round(n).toLocaleString("en");
const short = (n) => (n >= 1e6 ? +(n / 1e6).toFixed(1) + "M" : n >= 1e4 ? +(n / 1e3).toFixed(1) + "K" : number(n));
const date = (ts, options) => new Date(ts * 1000).toLocaleString([], options);
const day = (ts) => date(ts, { day: "numeric", month: "short" });
const hour = (ts) => date(ts, { hour: "2-digit", minute: "2-digit" });
const clock = (ts) => `${day(ts)}, ${hour(ts)}`;
const kindName = (k) => NAMES[k] || k.replace(/[-_]/g, " ");
const plural = (n, one, many = one + "s") => `${number(n)} ${n === 1 ? one : many}`;
const PERIOD = { 24: "the last 24 hours", 168: "the last 7 days", 720: "the last 30 days" };
const dot = (name) => el("i", { class: "dot " + name, "aria-hidden": "true" });
const severity = (s) => el("span", { class: "sev" }, dot(s), LABEL[s] || s);

async function api(path, body) {
  const reply = await fetch(path, {
    method: body ? "POST" : "GET", headers: { Authorization: "Bearer " + key }, body: body ? JSON.stringify(body) : undefined,
  });
  const data = await reply.json().catch(() => ({}));
  if (!reply.ok) throw Object.assign(new Error(data.error || "Error " + reply.status), { status: reply.status });
  return data;
}

// --- tooltip ---
function tip(x, y, value, label) {
  const box = $("tip");
  box.replaceChildren(el("b", {}, value), el("span", {}, label));
  box.hidden = false;
  box.style.left = Math.max(8, Math.min(x + 14, innerWidth - box.offsetWidth - 8)) + "px";
  box.style.top = Math.max(8, y - box.offsetHeight - 12) + "px";
}
const untip = () => { $("tip").hidden = true; };
addEventListener("scroll", untip, { passive: true });

// --- charts ---
function ceiling(max) {
  if (max <= 4) return 4;
  const size = 10 ** Math.floor(Math.log10(max));
  return [1, 2, 4, 8, 10].map((m) => m * size).find((v) => v >= max);
}
function frame(holder, data) {
  const width = Math.max(280, holder.clientWidth), height = 230, left = 46, right = 10, top = 14, bottom = 26;
  const max = ceiling(Math.max(...data.map((d) => d[1])));
  const y = (v) => top + (height - top - bottom) * (1 - v / max);
  const root = svg("svg", { viewBox: `0 0 ${width} ${height}` });
  for (const part of [0, 0.25, 0.5, 0.75, 1]) {
    if (max * part % 1) continue; // half an attack does not exist
    root.append(svg("line", { x1: left, x2: width - right, y1: y(max * part), y2: y(max * part), class: part ? "gridline" : "axis" }),
      svg("text", { x: left - 8, y: y(max * part) + 4, "text-anchor": "end" }, short(max * part)));
  }
  const band = (width - left - right) / data.length;
  const every = Math.ceil(data.length / Math.max(2, Math.floor((width - left) / 80)));
  data.forEach((d, i) => {
    if (i % every === 0) root.append(svg("text", { x: left + band * (i + 0.5), y: height - 6, "text-anchor": "middle" }, last.hours === 24 ? hour(d[0]) : day(d[0])));
  });
  return { root, y, band, left, width, right, top };
}
const span = (ts) => (last.hours === 24 ? `${clock(ts)}, one hour` : last.hours === 168 ? `${clock(ts)}, 6 hours` : day(ts));

function columns(holder, data, unit) {
  const f = frame(holder, data), thick = Math.min(24, Math.max(2, f.band - 2)), base = f.y(0);
  data.forEach((d, i) => {
    const x = f.left + f.band * i + (f.band - thick) / 2, h = base - f.y(d[1]), r = Math.min(4, h, thick / 2);
    const bar = svg("path", { class: "bar", d: h > 0 ? `M${x},${base}v${r - h}q0,${-r} ${r},${-r}h${thick - 2 * r}q${r},0 ${r},${r}V${base}Z` : "" });
    const hit = svg("rect", { class: "hit", x: f.left + f.band * i, y: f.top, width: f.band, height: base - f.top,
      tabindex: d[1] ? 0 : -1, role: "img", "aria-label": `${number(d[1])} ${unit}, ${span(d[0])}` });
    const show = () => {
      const box = hit.getBoundingClientRect();
      bar.classList.add("on");
      tip(box.left + box.width / 2, box.bottom - h, `${number(d[1])} ${unit}`, span(d[0]));
    };
    for (const name of ["pointermove", "focus"]) hit.addEventListener(name, show);
    for (const name of ["pointerleave", "blur"]) hit.addEventListener(name, () => { bar.classList.remove("on"); untip(); });
    f.root.append(bar, hit);
  });
  holder.replaceChildren(f.root);
}
function line(holder, data, unit) {
  const f = frame(holder, data), x = (i) => f.left + f.band * (i + 0.5), end = data.length - 1;
  const path = data.map((d, i) => `${i ? "L" : "M"}${x(i)},${f.y(d[1])}`).join("");
  const cross = svg("line", { class: "cross", y1: f.top, y2: f.y(0), visibility: "hidden" });
  const mark = svg("circle", { class: "end", r: 5, cx: x(end), cy: f.y(data[end][1]) });
  const hit = svg("rect", { class: "hit", x: f.left, y: f.top, width: f.width - f.left - f.right, height: f.y(0) - f.top,
    tabindex: 0, role: "img", "aria-label": `Number of ${unit} over time. Use the arrow keys to read it.` });
  let at = end;
  const move = (i) => {
    at = Math.max(0, Math.min(end, i));
    for (const name of ["x1", "x2"]) cross.setAttribute(name, x(at));
    cross.setAttribute("visibility", "visible");
    mark.setAttribute("cx", x(at)); mark.setAttribute("cy", f.y(data[at][1]));
    const box = f.root.getBoundingClientRect(), scale = box.width / f.width;
    tip(box.left + x(at) * scale, box.top + f.y(data[at][1]) * scale, `${number(data[at][1])} ${unit}`, span(data[at][0]));
  };
  hit.addEventListener("pointermove", (e) => {
    const box = f.root.getBoundingClientRect();
    move(Math.floor(((e.clientX - box.left) / (box.width / f.width) - f.left) / f.band));
  });
  hit.addEventListener("focus", () => move(at));
  hit.addEventListener("keydown", (e) => { if (e.key === "ArrowLeft") move(at - 1); if (e.key === "ArrowRight") move(at + 1); });
  for (const name of ["pointerleave", "blur"]) hit.addEventListener(name, () => {
    cross.setAttribute("visibility", "hidden");
    mark.setAttribute("cx", x(end)); mark.setAttribute("cy", f.y(data[end][1]));
    untip();
  });
  f.root.append(svg("path", { class: "area", d: `${path}L${x(end)},${f.y(0)}L${x(0)},${f.y(0)}Z` }), svg("path", { class: "line", d: path }), cross, mark, hit);
  holder.replaceChildren(f.root);
}
function ranked(holder, items) {
  if (!items.length) return holder.replaceChildren(el("p", { class: "empty" }, "No attacks in this period."));
  const shown = items.slice(0, 7), rest = items.slice(7).reduce((sum, i) => sum + i[1], 0);
  if (rest) shown.push(["other", rest]);
  const max = Math.max(...shown.map((i) => i[1]));
  holder.replaceChildren(...shown.map(([kind, count]) => {
    const fill = el("div", { class: "fill" });
    fill.style.width = `${(count / max) * 78}%`;
    return el("div", { class: "hbar" }, el("span", {}, kind === "other" ? "Other" : kindName(kind)), el("div", { class: "track" }, fill, el("b", {}, short(count))));
  }));
}

// --- the wall ---
// The server is in the middle. Around it stands a wall with one plate per guard. Every attacker is a dot: outside when
// blocked, inside when it can still connect. Its angle comes from its address, so it keeps its place.
const CORE = 64, WALL = [200, 231], FAR = 308, MAX_FOES = 150;
const foes = new Map();
let plates = "", seen = new Map(); // seen: how many events each attacker had at the previous look
const at = (radius, angle) => [Math.cos(angle) * radius, Math.sin(angle) * radius];
const spot = (radius, angle) => at(radius, angle).map((v) => v.toFixed(1)).join(",");
function spread(text) { // the same text always gives the same number from 0 to 1, and similar texts very different ones
  let h = 2166136261;
  for (const c of text) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b); h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
  return ((h ^ (h >>> 16)) >>> 0) / 2 ** 32;
}
function build(guards, layers) {
  const step = (2 * Math.PI) / guards.length, gap = 0.022, [inner, outer] = WALL;
  layers.wall.replaceChildren(...guards.flatMap((g, n) => {
    const from = -Math.PI / 2 + step * (n - 0.5) + gap, to = from + step - 2 * gap, middle = (from + to) / 2, wide = to - from > Math.PI ? 1 : 0;
    const arc = (radius, a, b) => `M${spot(radius, a)}A${radius},${radius} 0 ${wide} ${b > a ? 1 : 0} ${spot(radius, b)}`;
    const upside = Math.sin(middle) > 0.05, line = (inner + outer) / 2 + (upside ? 4.5 : -4.5); // names in the lower half run the other way
    const name = svg("text", { class: "plate-name", "text-anchor": "middle" }), along = svg("textPath", { href: "#plate" + n, startOffset: "50%" }, g.name);
    name.append(along);
    const hit = svg("path", { class: "plate-hit", d: `${arc(outer, from, to)}L${spot(inner, to)}A${inner},${inner} 0 ${wide} 0 ${spot(inner, from)}Z` });
    hit.addEventListener("pointermove", (e) => tip(e.clientX, e.clientY, g.name, g.more));
    hit.addEventListener("pointerleave", untip);
    return [svg("path", { class: "plate " + g.mark, d: hit.getAttribute("d") }), svg("path", { class: "plate lip " + g.mark, d: arc(outer, from, to) }),
      svg("path", { id: "plate" + n, fill: "none", d: upside ? arc(line, to, from) : arc(line, from, to) }), name, hit];
  }));
}
function place(ip, outside, size) {
  const [low, high] = outside ? [WALL[1] + 16 + size, FAR - 10 - size] : [CORE + 14 + size, WALL[0] - 10 - size];
  let best;
  for (let n = 0; n < 60; n++) { // the first free spot; the first try is the address's own angle
    const angle = spread(ip) * 2 * Math.PI + n * 2.39996, radius = low + (high - low) * spread(ip + "/" + n), [x, y] = at(radius, angle);
    best = { x, y, angle, radius };
    if (![...foes.values()].some((f) => f.ip !== ip && Math.hypot(f.x - x, f.y - y) < f.size + size + 5)) break;
  }
  return best;
}
function shoot(foe) { // new events since the last look: something really flew at the server
  if (calm.matches) return;
  const shot = svg("circle", { class: "shot", r: 3 }), end = foe.out ? WALL[1] + 2 : CORE + 2;
  $("ring").append(shot);
  const move = (radius) => `translate(${at(radius, foe.angle).map((v) => v + "px").join(",")})`;
  shot.animate([{ transform: move(FAR + 10), opacity: 0 }, { opacity: 1, offset: 0.2 }, { transform: move(end), opacity: 1, offset: 0.9 }, { transform: move(end), opacity: 0 }],
    { duration: 900, delay: Math.random() * 1500, easing: "ease-in", fill: "both" }).onfinish = () => shot.remove();
}
let layers;
function wall(s, guards) {
  const root = $("ring");
  if (!layers) {
    layers = { wall: svg("g", { class: "wall" }), foes: svg("g"), core: svg("circle", { class: "core", r: CORE }), name: svg("text", { class: "core-name", "text-anchor": "middle", y: -2 }),
      state: svg("text", { class: "core-state", "text-anchor": "middle", y: 19 }) };
    root.replaceChildren(svg("circle", { class: "guide far", r: FAR }), svg("circle", { class: "guide", r: (WALL[1] + FAR) / 2 }), svg("circle", { class: "guide", r: (CORE + WALL[0]) / 2 }),
      layers.wall, layers.foes, layers.core, layers.name, layers.state);
  }
  const look = JSON.stringify(guards);
  if (look !== plates) { plates = look; build(guards, layers); }
  layers.core.setAttribute("class", s.running ? "core" : "core bad");
  layers.name.textContent = s.host.length > 14 ? s.host.slice(0, 13) + "\u2026" : s.host;
  layers.state.textContent = !s.running ? "stopped" : s.lockdown_until > s.now ? "locked down" : s.auto_block ? "guarded" : "only watched";

  const known = new Set(s.sources.map((a) => a.key));
  const shown = [...s.sources.map((a) => ({ ip: a.ip, count: a.count, severity: a.severity, what: a.what, id: a.id, out: a.blocked, grew: seen.size > 0 && a.count > (seen.get(a.ip) || 0) })),
    ...s.blocks.filter((b) => !known.has(b.key)).map((b) => ({ ip: b.key, count: 0, severity: "low", what: b.reason, id: 0, out: true, grew: false }))].slice(0, MAX_FOES);
  seen = new Map(s.sources.map((a) => [a.ip, a.count]));
  const keep = new Set(shown.map((f) => f.ip));
  for (const [ip, f] of foes) if (!keep.has(ip)) { f.node.remove(); foes.delete(ip); }
  for (const f of shown) {
    const old = foes.get(f.ip), size = 4 + Math.min(11, Math.log2(f.count + 1) * 1.25);
    const where = old && old.out === f.out ? old : place(f.ip, f.out, size), node = old ? old.node : svg("g");
    const foe = { ...f, x: where.x, y: where.y, angle: where.angle, radius: where.radius, size, node };
    foes.set(f.ip, foe);
    const stop = foe.radius - (f.out ? WALL[1] + 2 : CORE + 2); // the line runs from the dot to where the attacker is stopped
    node.setAttribute("class", `foe ${f.severity}${f.out ? " out" : ""}`);
    const [x1, y1] = at(-size, foe.angle), [x2, y2] = at(-stop, foe.angle);
    node.replaceChildren(svg("line", { class: "path", x1, y1, x2, y2 }), svg("circle", { class: "body", r: size }), svg("circle", { class: "reach", r: size + 7 }));
    node.style.transform = `translate(${foe.x}px,${foe.y}px)`;
    if (!old) {
      layers.foes.append(node);
      node.addEventListener("pointermove", (e) => {
        const now = foes.get(f.ip);
        tip(e.clientX, e.clientY, now.ip, `${now.what}. ${now.count ? plural(now.count, "event") + ". " : ""}${now.out ? "Blocked." : "Can still connect."}`);
      });
      node.addEventListener("pointerleave", untip);
      node.addEventListener("click", () => { const now = foes.get(f.ip); if (now.id) detail(now.id); });
    }
    if (f.grew) shoot(foe);
  }
  const out = shown.filter((f) => f.out).length, inside = shown.length - out;
  const rest = s.source_total - s.sources.length;
  $("ring-note").textContent = shown.length ? `Each dot is an address that attacked in ${PERIOD[s.hours]}${rest ? ` (the ${s.sources.length} most active of ${number(s.source_total)})` : ""}; a bigger dot did more. `
    + `Outside the wall: ${number(out)} blocked. Inside: ${number(inside)} that can still connect${inside ? ", for example because their block has ended" : ""}.` : `Nobody attacked in ${PERIOD[s.hours]}.`;
  root.setAttribute("aria-label", `${plural(guards.length, "guard")} around the server. ${$("ring-note").textContent} The same facts are in the lists below.`);
}

// --- page ---
function rows(id, list, make, empty) {
  const wide = $(id).tHead.rows[0].cells.length;
  $(id).tBodies[0].replaceChildren(...(list.length ? list.map(make) : [el("tr", {}, el("td", { colspan: wide, class: "empty" }, empty))]));
}
function guardsOf(s) {
  const web = Object.keys(s.sensors).filter((name) => name.startsWith("web firewall")).length;
  const tidy = (name) => { if (name === "crowdsec") return "CrowdSec"; const plain = web === 1 ? name.replace(/^(web firewall) \(.*\)$/, "$1") : name; return plain[0].toUpperCase() + plain.slice(1); };
  const guards = [
    ...Object.entries(s.sensors).map(([name, state]) => ({ name: tidy(name), mark: state === "active" ? "good" : "critical", more: state === "active" ? "working" : state })),
    { name: "Traps", mark: s.traps.length ? "good" : "low", more: s.traps.length ? "fake services on ports " + s.traps.join(", ") : "none open" },
    { name: "Ransomware guard", mark: s.files ? "good" : "critical", more: s.files ? (s.files.length ? "watching " + s.files.join(", ") : "no folder to watch yet") : "not running" },
    { name: s.team ? "AI defenders" : "AI analyst", mark: s.ai === "ready" ? "good" : "low", more: s.ai === "ready" ? s.ai_name + " is ready" : s.ai },
    ...(s.second_machine ? [{ name: "Second machine", mark: s.second_machine === "ok" ? "good" : "high", more: s.second_machine === "ok" ? "has a copy of everything" : s.second_machine }] : []),
  ];
  if (s.running) return guards;
  const own = Object.keys(s.sensors).length; // the sensors are programs of their own; everything after them is part of Guardian
  return guards.map((g, n) => ({ ...g, mark: n < own ? "low" : "critical", more: n < own ? "unknown while Guardian is stopped" : "off while Guardian is stopped" }));
}
function headline(s, serious, broken) {
  const locked = s.lockdown_until > s.now, period = PERIOD[s.hours];
  if (!s.running) return ["Guardian has stopped.", "On the server, run: sudo systemctl restart guardian", true];
  if (locked) return [`Locked down until ${hour(s.lockdown_until)}.`, "Visitors cannot connect. It ends by itself.", false];
  if (serious) return [`${plural(serious, "serious incident")}.`, `${s.severity.critical} critical and ${s.severity.high} high in ${period}.${broken.map((g) => ` ${g.name} is not working.`).join("")}`, false];
  if (broken.length) return [`${broken[0].name} is not working.`, `The other guards carry on. ${broken[0].name}: ${broken[0].more}.`, true];
  return ["All quiet.", `Nothing critical or high in ${period}.`, false];
}
// Many incidents about the server itself can share one title. They take one line, which opens.
function grouped(list) {
  const groups = new Map();
  for (const i of list) {
    const name = i.ip ? "#" + i.id : i.severity + i.title;
    groups.set(name, [...(groups.get(name) || []), i]);
  }
  return [...groups].map(([name, items]) => ({ name, items }));
}
function incidentRow(i, group) {
  const many = group && group.items.length > 1, items = many ? group.items : [i], sum = items.reduce((n, x) => n + x.count, 0);
  const go = () => {
    if (!many) return detail(i.id);
    if (!unfolded.delete(group.name)) unfolded.add(group.name);
    incidents(last);
  };
  const guess = many ? null : i.got_in, row = el("tr", { tabindex: 0, class: (group ? "" : "child ") + (before.size && items.some((x) => x.count > (before.get(x.id) || 0)) ? "fresh" : ""),
    onclick: go, onkeydown: (e) => { if (e.key === "Enter") go(); } },
    el("td", {}, severity(i.severity)), el("td", {}, i.title, many && el("span", { class: "many" }, plural(items.length, "incident"))),
    el("td", { class: "ip" }, i.ip || "this server", i.blocked && el("span", { class: "shut" }, " blocked")), el("td", { class: guess || "" }, guess ? GOT_IN[guess] : "-"),
    el("td", { class: "n" }, number(sum)), el("td", { class: "n nowrap" }, clock(Math.max(...items.map((x) => x.last)))));
  if (many) row.setAttribute("aria-expanded", String(unfolded.has(group.name)));
  return row;
}
function incidents(s) {
  const words = $("search").value.trim().toLowerCase();
  const fits = s.incidents.filter((i) => (!wanted.size || wanted.has(i.severity)) && (!words || `${i.title} ${i.ip || "this server"}`.toLowerCase().includes(words)));
  const groups = grouped(fits), shown = groups.slice(0, limit);
  $("severities").replaceChildren(...Object.keys(LABEL).map((name) => el("button", { "aria-pressed": String(wanted.has(name)), onclick: () => {
    if (!wanted.delete(name)) wanted.add(name);
    incidents(last);
    [...$("severities").children][Object.keys(LABEL).indexOf(name)].focus(); // the buttons were just made anew
  } }, dot(name), LABEL[name], el("b", {}, number(s.severity[name])))));
  rows("incidents", shown, (g) => incidentRow(g.items[0], g), s.incidents.length ? "No incident matches." : "Nothing happened in this period.");
  const body = $("incidents").tBodies[0];
  shown.forEach((g, n) => { if (unfolded.has(g.name) && g.items.length > 1) g.row = body.rows[n]; });
  for (const g of shown) if (g.row) g.row.after(...g.items.map((i) => incidentRow(i)));
  $("incidents-sub").textContent = (s.incident_total > s.incidents.length ? `The newest ${s.incidents.length} of ${number(s.incident_total)} incidents. ` : "") + "Select one for details. \u201cGot in?\u201d is the AI\u2019s opinion.";
  $("more").hidden = groups.length <= limit;
  $("more").textContent = `Show ${groups.length - limit} more`;
}
function draw(s) {
  last = s;
  $("host").textContent = s.host;
  $("health").replaceChildren(dot(!s.running ? "critical" : s.auto_block ? "good" : "medium"), s.running
    ? (s.auto_block ? "Live, blocking attackers by itself" : "Live, but automatic blocking is off") : "Not running");
  const locked = s.lockdown_until > s.now, guards = guardsOf(s), serious = s.severity.critical + s.severity.high, total = (list) => list.reduce((sum, d) => sum + d[1], 0);
  $("lock").hidden = $("range").hidden = false;
  $("lock").textContent = locked ? "End lockdown" : "Lock down server";
  $("lock").className = locked ? "" : "danger";
  const [title, lead, bad] = headline(s, serious, guards.filter((g) => g.mark === "critical"));
  $("headline").textContent = title;
  $("headline").className = bad ? "bad" : "";
  $("lead").textContent = lead;
  $("see").hidden = !serious;
  $("see").textContent = s.running && !locked ? "Show them" : `Show ${plural(serious, "serious incident")}`;
  $("figures").replaceChildren(...[
    ["Attack events", short(total(s.attacks)), `from ${plural(s.source_total, "address", "addresses")}`],
    ["Blocked now", number(s.blocked_total), s.blocked_total ? "kept out by the firewall" : "no address is blocked"],
    ["Website visits", short(total(s.visits)), "seen in the web logs"],
  ].map(([label, value, more]) => el("div", {}, el("dt", {}, label), el("dd", { class: "value" }, value), el("dd", { class: "more" }, more))));
  wall(s, guards);
  const check = (g) => el("li", {}, dot(g.mark), el("span", {}, g.name), g.button, el("small", {}, g.more));
  const port = (wish, n, text) => el("button", { class: "small", onclick: () => (wish === "close_port"
    ? sure(`Close port ${n} to the outside? Programs on this server can still use it.`, `Close port ${n}`, { do: wish, port: n }) : act({ do: wish, port: n })) }, text);
  $("guards").replaceChildren(...guards.map(check),
    ...(s.exposed.length ? s.exposed.map((n) => check({ mark: "high", name: "Database", more: `open to the internet on port ${n}`, button: port("close_port", n, "Close") })) : [check({ mark: "good", name: "Databases", more: "none open to the internet" })]),
    ...s.closed_ports.map((n) => check({ mark: "good", name: "Port " + n, more: "closed to the outside", button: port("open_port", n, "Open") })));
  const results = Object.entries((s.scans || {}).results || {});
  $("checks").replaceChildren(...(results.length ? results.map(([name, result]) => check({ name: name[0].toUpperCase() + name.slice(1), more: result,
    mark: /^[1-9]\d* (infected|secret|suspicious|dangerous)/.test(result) ? "critical" : /^(failed|[1-9])/.test(result) ? "medium" : /^(not|no )/.test(result) ? "low" : "good" }))
    : [check({ mark: "low", name: "Not run yet", more: "they run once a day" })]));
  $("question").disabled = $("send").disabled = s.ai !== "ready" || busy;
  $("ideas").hidden = s.ai !== "ready";
  $("talk-note").textContent = s.ai === "ready" ? `${s.ai_name} writes every word the Commander says. It can only read on the server. Parts of your logs are sent to ${s.ai_name}. The voice is made by your own computer.` : `The AI is not available: ${s.ai}.`;
  $("attacks-sub").textContent = $("visits-sub").textContent = { 24: "Per hour", 168: "Per 6 hours", 720: "Per day" }[s.hours];
  columns($("attacks"), s.attacks, "events");
  line($("visits"), s.visits, "visits");
  ranked($("kinds"), s.kinds);
  incidents(s);
  rows("sources", s.sources.slice(0, 10), (a) => el("tr", {}, el("td", { class: "ip" }, a.ip), el("td", {}, a.what), el("td", { class: "n" }, number(a.count))), "No attackers in this period.");
  $("blocks-sub").textContent = s.blocked_total > s.blocks.length ? `Newest ${s.blocks.length} of ${number(s.blocked_total)}` : "Blocks end by themselves";
  rows("blocks", s.blocks, (b) => el("tr", {}, el("td", { class: "ip" }, b.key), el("td", { class: "nowrap" }, clock(b.expires)), el("td", {}, b.reason),
    el("td", { class: "n" }, el("button", { class: "small", onclick: () => act({ do: "unblock", ip: b.key }) }, "Unblock"))), "No address is blocked.");
  before = new Map(s.incidents.map((i) => [i.id, i.count]));
  drawTeam(s.team);
  if (!s.team) drawCommander(null);
}

function value(v) {
  if (Array.isArray(v)) return el("dd", {}, ...v.map((x) => el("div", {}, String(x))));
  return el("dd", {}, v === null ? "-" : typeof v === "object" ? JSON.stringify(v) : String(v));
}
async function detail(id) {
  let i;
  try { i = await api("/api/incident?id=" + id); } catch (error) { return toast(error.message); }
  open = id;
  const a = i.analysis, buttons = present([
    ...i.actions.map((name, n) => el("button", { class: "danger", onclick: () => sure(`${name}?`, name, { do: "offered", incident: id, number: n }) }, name)),
    i.is_blocked_now && el("button", { onclick: () => act({ do: "unblock", ip: i.ip }) }, "Unblock"),
    i.can_block && !i.is_blocked_now && !i.actions.includes("Block 30 days") && el("button", { onclick: () => act({ do: "block", ip: i.ip }) }, "Block 30 days"),
    !i.ip && !i.muted && el("button", { onclick: () => act({ do: "mute", incident: id }) }, "Ignore from now on")]);
  $("detail-body").replaceChildren(...present([el("h2", {}, i.title),
    el("p", { class: "note" }, severity(i.severity), ` \u00b7 ${i.ip || "this server"}${i.is_blocked_now ? ", blocked" : i.blocked ? ", was blocked" : ""} \u00b7 ${plural(i.count, "event")} \u00b7 ${clock(i.first)} to ${clock(i.last)}`),
    a && el("div", { class: "analysis" }, el("h3", {}, "Did they get in? " + GOT_IN[a.got_in]), el("p", {}, a.summary),
      a.next_steps.length && el("ol", {}, ...a.next_steps.map((s) => el("li", {}, s))),
      a.team && el("button", { onclick: () => { $("detail").close(); pick(a.team, true); } }, "See how the AI team worked it out")),
    buttons.length && el("div", { class: "row" }, ...buttons),
    el("ul", { class: "events" }, ...i.events.map((e) => el("li", { class: "event" }, el("strong", {}, e.title), ` \u00b7 ${clock(e.ts)} \u00b7 ${e.source}`,
      el("dl", {}, ...Object.entries(e.detail).flatMap(([k, v]) => [el("dt", {}, k === "timeline" ? "timeline (server time)" : k.replace(/_/g, " ")), value(v)])))))]));
  if (!$("detail").open) $("detail").showModal();
}
$("detail").addEventListener("close", () => { open = 0; });

function sure(text, yes, wish) {
  $("ask-text").textContent = text;
  $("ask-yes").textContent = yes;
  $("ask-yes").onclick = () => { $("ask").close(); act(wish); };
  $("ask-no").onclick = () => $("ask").close();
  $("ask").showModal();
}
async function act(wish) {
  try {
    toast((await api("/api/act", wish)).result);
    if (wish.do === "block") $("block-ip").value = "";
  } catch (error) { toast(error.message); }
  scolding = 0;
  if (picked) pickedCase = await api("/api/case?id=" + picked).catch(() => pickedCase);
  await load();
  if (open) detail(open);
}
let toastTimer;
function toast(text) {
  ($("detail").open ? $("detail") : document.body).append($("toast")); // an open dialog covers the page
  $("toast").textContent = text;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("toast").hidden = true; }, 7000);
}
$("lock").addEventListener("click", () => (last.lockdown_until > last.now ? act({ do: "unlock" })
  : sure(`Nobody can open a new connection for ${last.lockdown_minutes} minutes, except addresses on your never-block list. Your website will be offline to visitors. It ends by itself.`, "Lock down now", { do: "lockdown" })));
for (const button of document.querySelectorAll("[data-hours]")) button.addEventListener("click", () => {
  hours = Number(button.dataset.hours);
  for (const other of document.querySelectorAll("[data-hours]")) other.setAttribute("aria-pressed", String(other === button));
  $("main").classList.add("stale");
  before = new Map();
  seen = new Map();
  load();
});
function door(title, text, command) {
  $("door").hidden = false;
  $("door-title").textContent = title;
  $("door-text").textContent = text;
  $("door-command").hidden = !command;
  $("door-command").textContent = command || "";
  $("health").replaceChildren(dot("low"), "Not connected");
}
async function load() {
  const period = hours;
  let s;
  try { s = await api("/api/state?hours=" + period); } catch (error) {
    if (error.status === 401) {
      $("main").hidden = $("range").hidden = $("lock").hidden = true;
      return door("This page needs its key.", "Run this on the server, then open the link it prints:", "sudo guardian dashboard");
    }
    const answered = error.status !== undefined; // an answer with an error means that the connection is fine
    if (last) { // keep the last picture, but make clear that it is old
      $("main").classList.add("stale");
      $("health").replaceChildren(dot("critical"), answered ? error.message : "Connection lost. Is the SSH tunnel still open?");
    } else if (answered) door("Guardian has a problem.", error.message + " To see why, run this on the server:", "sudo journalctl -u guardian -n 50");
    else door("Cannot reach Guardian.", "Check that the SSH tunnel is still open. This page keeps trying.");
    return;
  }
  if (period !== hours) return;
  $("main").hidden = false;
  $("door").hidden = true;
  draw(s);
  $("main").classList.remove("stale");
  if (!calm.matches) {
    for (const turn of $("sweep").getAnimations()) turn.cancel();
    $("sweep").animate([{ transform: "rotate(0deg)" }, { transform: "rotate(360deg)" }], EVERY);
  }
}
$("see").addEventListener("click", () => {
  wanted.clear(); wanted.add("critical").add("high");
  incidents(last);
  $("incidents-part").scrollIntoView();
});
$("search").addEventListener("input", () => last && incidents(last));
$("more").addEventListener("click", () => { limit += 25; incidents(last); });
$("block").addEventListener("submit", (e) => {
  e.preventDefault();
  const ip = $("block-ip").value.trim();
  if (ip) sure(`Block ${ip} for 30 days? It can no longer reach this server.`, "Block it", { do: "block", ip });
});
let resizing;
addEventListener("resize", () => { clearTimeout(resizing); resizing = setTimeout(() => last && draw(last), 150); });
setupTeam();
setupCommander();
load();
setInterval(() => { if (!document.hidden) load(); }, EVERY);
document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); });
