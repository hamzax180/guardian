"use strict";
// The AI team: who looked at what, what they found and what was decided. Everything drawn here really happened on the server.
// This file only defines things. app.js has the helpers and calls setupTeam and drawTeam.
const SIGNS = { none: ["good", "No sign of a break-in"], weak: ["medium", "Something is odd"], strong: ["high", "Strong sign of a break-in"] };
const PHASES = { start: "getting started", look: "looking around", doubt: "the critic checks the findings", answer: "answering the critic", decide: "the commander decides", done: "finishing" };
const ENDED = { no: "They did not get in.", unlikely: "They probably did not get in.", possible: "They may have got in.", likely: "They probably got in." };
const CREW = ["web", "inside", "network", "history"];
let team = null, picked = 0, pickedCase = null, board = "", scolding = 0, teamTimer;
const told = new Map(), unfoldedMembers = new Set(); // steps that were shown before, and members whose work is opened

const crewOf = (c) => (c && c.kind === "hunt" ? ["hunter"] : c ? CREW.filter((n) => n in (c.members || {})) : CREW);
const signsOf = (m) => (m && m.report && m.report.break_in_signs) || "none";
const waited = (ts) => { const s = Math.max(0, Math.round(Date.now() / 1000 - ts)); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`; };
const refocus = () => { board = ""; drawBoard(); };

function outcome(c, inTable) {
  const verdict = inTable ? c.verdict : c.result && c.result.verdict, got = inTable ? c.got_in : c.result && c.result.got_in;
  if (c.state === "queued") return "Waiting";
  if (c.state === "running") return "Working on it";
  if (c.state === "failed") return "Could not finish";
  if (c.found === false) return "Nothing found";
  if (got === "possible" || got === "likely") return ENDED[got];
  if (c.kind === "hunt") return "Found something";
  return verdict === "false_alarm" ? "A false alarm." : verdict === "unclear" ? "Not clear yet." : `An attack. ${ENDED[got]}`;
}

// --- the cards ---
function memberCard(c, name) {
  const info = team.members[name], m = c && (c.members || {})[name], state = m ? m.state : "waiting", report = (m && m.report) || {}, steps = m ? m.steps : [];
  const id = `${c ? c.id : 0}/${name}`, opened = unfoldedMembers.has(id), old = told.get(id) || 0, finished = c && c.state !== "running" && c.state !== "queued";
  told.set(id, steps.length);
  const label = state === "working" ? el("small", { "data-since": m.began }, waited(m.began)) : el("small", {}, state === "done" ? (steps.length ? plural(steps.length, "look-up") : "") : state === "failed" ? "no answer" : !c ? "ready" : finished ? "not needed" : "waiting");
  const card = el("article", { class: `member ${state} ${state === "done" ? signsOf(m) : ""}`, "data-member": name }, el("h3", {}, info.name, label));
  const step = (s) => el("li", {}, `${s.what}: ${s.result}`);
  if (state === "waiting") card.append(el("p", { class: "soft" }, info.does[0].toUpperCase() + info.does.slice(1) + "."));
  if (state === "failed") card.append(el("p", { class: "soft" }, `Did not finish: ${m.problem}.`));
  if (state === "working") {
    card.append(el("p", { class: "now" }, steps.length ? steps[steps.length - 1].what : "Reading the evidence"));
    if (steps.length > 1) card.append(el("ul", {}, ...steps.slice(-4, -1).map(step)));
    if (steps.length > old && !calm.matches) card.querySelector(".now").animate([{ opacity: 0, transform: "translateY(6px)" }, { opacity: 1, transform: "none" }], 350);
  }
  if (state !== "done") return card;
  if (name === "critic") {
    const n = (report.objections || []).length;
    card.append(...present([el("p", {}, report.conclusion), el("p", { class: "soft" }, n ? `Raised ${plural(n, "objection")}.` : "Raised no objection."),
      report.misled && el("p", { class: "objection" }, "Noticed that a colleague believed something the attacker wrote."),
      report.harmless_explanation && el("p", { class: "soft" }, "Best harmless explanation: " + report.harmless_explanation)]));
  } else {
    const [mark, words] = SIGNS[signsOf(m)], against = ((((c.members || {}).critic || {}).report || {}).objections || []).filter((o) => o.about === name);
    card.append(...present([el("p", { class: "sign" }, dot(mark), words), el("p", {}, report.answer),
      ...against.map((o) => el("p", { class: "objection" }, "Critic: " + o.problem)),
      report.answered && el("p", { class: "soft" }, report.answered === "changed" ? "Checked again and changed its report." : "Checked again and kept to it."),
      report.objection_not_answered && el("p", { class: "soft" }, "This objection was not answered.")]));
  }
  if (opened) {
    card.append(...present([(report.evidence || []).length && el("ul", {}, ...report.evidence.map((f) => el("li", {}, el("b", {}, f.fact), f.look_up === "incident" ? " (from the alarm)" : ""))),
      steps.length && el("p", { class: "soft" }, "Looked at:"), steps.length && el("ol", {}, ...steps.map(step)),
      report.not_checked && el("p", { class: "soft" }, "Not checked: " + report.not_checked),
      report.dropped && el("p", { class: "soft" }, `Guardian threw away ${plural(report.dropped, "claim")} that had no proof.`)]));
  }
  if (steps.length || (report.evidence || []).length) card.append(el("button", { class: "small", "aria-expanded": String(opened), "data-focus": id, onclick: () => {
    if (!unfoldedMembers.delete(id)) unfoldedMembers.add(id);
    refocus();
    const again = [...document.querySelectorAll("[data-focus]")].find((b) => b.dataset.focus === id); // the card was just made anew
    if (again) again.focus();
  } }, opened ? "Show less" : "How they know"));
  return card;
}
function offer(c, a) {
  const go = () => sure(`${a.what}?`, a.what.split(":")[0], { do: "recommended", case: c.id, id: a.id });
  return el("div", { class: "offer" }, el("span", {}, a.what), el("small", {}, a.done || a.why), a.done ? el("span", { class: "shut" }, "Done") : el("button", { onclick: go }, "Do it"));
}
function patternBox(c, p) {
  const test = p.good ? `Tested on ${plural(p.requests, "visit")} in your logs: it matches ${plural(p.attackers, "attacker")} and nobody else.`
    : p.innocent ? `It would also hit ${plural(p.innocent, "normal visitor")}, so it is not used.` : "It matches no attacker in your logs, so it is not used.";
  return el("div", { class: "offer" }, el("span", {}, `New attack pattern: ${p.name}`), el("small", {}, test, el("br"), el("code", {}, p.contains.join("  +  "))),
    p.in_use ? el("span", { class: "shut" }, "In use") : p.good && el("button", { onclick: () => act({ do: "learn", case: c.id }) }, "Use it"));
}
function opinionBox(c) {
  if (c.opinion) return el("div", { class: "right" }, `You said this was ${c.opinion.right ? "right" : "wrong"}${c.opinion.note ? ": " + c.opinion.note : "."}`);
  if (scolding !== c.id) return el("div", { class: "right" }, "Was the team right?", el("button", { class: "small", onclick: () => act({ do: "opinion", case: c.id, right: true }) }, "Yes"),
    el("button", { class: "small", onclick: () => { scolding = c.id; refocus(); $("wrong").focus(); } }, "No"));
  const send = (e) => { e.preventDefault(); act({ do: "opinion", case: c.id, right: false, note: $("wrong").value.trim() }); };
  return el("form", { class: "right", onsubmit: send }, el("label", { for: "wrong" }, "What was wrong?"), el("input", { id: "wrong", maxlength: 300, autocomplete: "off", placeholder: "That is my own backup job" }), el("button", { class: "small" }, "Send"));
}
function decisionCard(c) {
  const info = team.members.commander, m = c && (c.members || {}).commander, r = c && c.result;
  const box = el("article", { class: `member verdict ${m ? m.state : "waiting"}`, "data-member": "commander" });
  const say = (title, text, kind = "") => box.append(el("p", { class: "big " + kind }, title), el("p", {}, text));
  const working = m && m.state === "working";
  box.append(el("h3", {}, info.name, working ? el("small", { "data-since": m.began }, waited(m.began)) : ""));
  if (!c) say(team.problem ? "Not available." : "Nothing to decide yet.", team.problem ? `The AI team cannot work: ${team.problem}.` : "The team starts by itself when a serious incident comes in. You can also let the hunter search now.");
  else if (c.state === "failed") say("No decision.", `The team could not finish: ${c.problem}.`);
  else if (c.found === false) say("Nothing found.", "The hunter saw nothing that you should worry about.");
  else if (!r) say(working ? "Weighing the reports" : "Waiting for the reports", `Then it decides about: ${c.title}.`);
  else {
    box.append(...present([c.bait && el("p", { class: "warned" }, "The attacker left text that tries to give orders to your AI. The team was told not to trust it.")]));
    say(outcome(c), r.summary, r.got_in);
    box.append(...present([el("p", { class: "soft" }, `How sure: ${r.sure}. ${LABEL[r.severity]} severity.${(c.missing || []).length ? ` No report from: ${c.missing.join(", ")}.` : ""}`),
      c.raised && el("p", { class: "soft" }, "The commander was less worried, but a detective found a strong sign. Guardian does not let that be talked away."),
      r.timeline.length && el("ol", { class: "story" }, ...r.timeline.map((t) => el("li", {}, el("span", {}, t.when), t.what))),
      r.next_steps.length && el("ol", { class: "steps" }, ...r.next_steps.map((s) => el("li", {}, s))),
      (c.blocked || []).length && el("p", {}, `The team blocked for one day: ${c.blocked.join(", ")}.`),
      ...r.actions.map((a) => offer(c, a)), r.pattern && patternBox(c, r.pattern)]));
  }
  if (c && c.state === "done") box.append(opinionBox(c));
  return box;
}

// --- the lines between them ---
function wires(c) {
  const root = $("wires"), box = $("board").getBoundingClientRect(), phase = c && c.state === "running" ? c.phase : "";
  const card = (name) => $("board").querySelector(`[data-member="${name}"]`).getBoundingClientRect();
  const join = (from, to, kind) => {
    const a = card(from), b = card(to), stacked = b.left < a.right; // on middle-sized screens the commander stands below the critic
    const [x1, y1, x2, y2] = stacked ? [a.left + a.width / 2, a.bottom, b.left + b.width / 2, b.top] : [a.right, a.top + a.height / 2, b.left, b.top + b.height / 2];
    const p = [x1 - box.left, y1 - box.top, x2 - box.left, y2 - box.top], half = stacked ? (p[3] - p[1]) / 2 : (p[2] - p[0]) / 2;
    return svg("path", { class: "wire " + kind, d: stacked ? `M${p[0]},${p[1]}C${p[0]},${p[1] + half} ${p[2]},${p[3] - half} ${p[2]},${p[3]}` : `M${p[0]},${p[1]}C${p[0] + half},${p[1]} ${p[2] - half},${p[3]} ${p[2]},${p[3]}` });
  };
  const members = (c && c.members) || {};
  let worst = "none";
  const lines = crewOf(c).map((name) => {
    const m = members[name], ready = m && m.report, signs = signsOf(m);
    if (ready && Object.keys(SIGNS).indexOf(signs) > Object.keys(SIGNS).indexOf(worst)) worst = signs;
    const again = phase === "answer" && m && m.state === "working";
    return join(name, "critic", `${ready ? "lit " + signs : ""} ${again ? "flow back" : phase === "doubt" && ready ? "flow" : ""}`);
  });
  const heard = members.critic && members.critic.report;
  lines.push(join("critic", "commander", `${heard ? "lit " + worst : ""} ${phase === "decide" ? "flow" : ""}`));
  root.replaceChildren(...lines);
}

// --- in the big ring: the defenders stand around the server and lock on to whoever they investigate ---
function defenders(c) {
  if (!layers) return;
  if (!layers.agents) { layers.agents = svg("g"); $("ring").append(layers.agents); }
  const live = c && c.state === "running" ? c : null, names = [...crewOf(live), "critic", "commander"], target = live && live.ip && foes.get(live.ip);
  const nodes = [];
  if (target) nodes.push(svg("circle", { class: "lock beam", cx: target.x, cy: target.y, r: target.size + 9 }));
  names.forEach((name, n) => {
    const m = live && (live.members || {})[name], state = m ? m.state : "", [x, y] = at(CORE, -Math.PI / 2 + (n + 0.5) * 2 * Math.PI / names.length);
    if (target && state === "working") nodes.push(svg("line", { class: "beam", x1: x, y1: y, x2: target.x, y2: target.y }));
    const spot = svg("circle", { class: "agent " + state, cx: x, cy: y, r: 6 });
    spot.addEventListener("pointermove", (e) => tip(e.clientX, e.clientY, team.members[name].name, state === "working" ? (m.steps.length ? m.steps[m.steps.length - 1].what : "Reading the evidence") : team.members[name].does));
    spot.addEventListener("pointerleave", untip);
    nodes.push(spot);
  });
  layers.agents.replaceChildren(...nodes);
}

// --- putting it together ---
const current = () => (picked && pickedCase ? pickedCase : team.case);
function drawBoard() {
  const c = current(), look = JSON.stringify([c, team.problem]);
  if (look !== board) {
    board = look;
    $("crew").replaceChildren(...crewOf(c).map((name) => memberCard(c, name)));
    $("critic").replaceChildren(memberCard(c, "critic"));
    $("decision").replaceChildren(decisionCard(c));
  }
  wires(c);
}
async function pick(id, go) {
  if (id === (team.case && team.case.id)) picked = 0;
  else {
    try { pickedCase = await api("/api/case?id=" + id); } catch (error) { return toast(error.message); }
    picked = id;
  }
  drawTeam(team);
  if (go) $("team").scrollIntoView();
}
function drawTeam(t) {
  team = t;
  $("team").hidden = !t;
  if (!t) return;
  const live = t.cases.find((c) => c.state === "running"), waiting = t.cases.filter((c) => c.state === "queued").length;
  $("team-now").replaceChildren(dot(t.problem ? "low" : "good"), t.problem ? `Not available: ${t.problem}` : live ? `Working on \u201c${live.title}\u201d: ${PHASES[t.case.phase] || ""}${waiting ? `. ${waiting} more waiting` : ""}`
    : waiting ? `${plural(waiting, "case")} waiting` : `Ready. ${t.next_hunt ? `The hunter searches by itself, next on ${clock(t.next_hunt)}.` : "The hunter only searches when you ask."}`);
  const topics = $("hunt-topic");
  if (!topics.options.length) topics.append(...t.hunts.map((h) => el("option", { value: h.id }, h.title)));
  topics.disabled = $("hunt-go").disabled = Boolean(t.problem) || t.cases.some((c) => c.kind === "hunt" && (c.state === "running" || c.state === "queued"));
  drawBoard();
  drawCommander(t);
  defenders(t.case);
  const shown = current();
  rows("cases", t.cases.slice(0, 9), (c) => {
    const go = () => pick(c.id, true), risky = c.got_in === "possible" || c.got_in === "likely";
    return el("tr", { tabindex: 0, onclick: go, onkeydown: (e) => { if (e.key === "Enter") go(); }, "aria-current": String(Boolean(shown) && shown.id === c.id) },
      el("td", { class: "nowrap" }, clock(c.created)), el("td", {}, (c.kind === "hunt" ? "Search: " : "") + c.title), el("td", { class: risky ? "possible" : "" }, outcome(c, true), c.opinion && el("small", { class: "note" }, c.opinion.right ? " You agreed." : " You disagreed.")));
  }, "No case yet.");
  $("learned").replaceChildren(...(t.learned.length ? t.learned.map((k) => el("div", { class: "offer" }, el("span", {}, k.name), el("small", {}, el("code", {}, k.contains.join("  +  "))),
    el("button", { class: "small", onclick: () => act({ do: "forget", number: k.id }) }, "Forget")))
    : [el("p", { class: "empty" }, "Nothing yet. When the team finds a new attack pattern, Guardian tests it on your own logs, and you decide whether to use it.")]));
  const used = t.tokens.read + t.tokens.again + t.tokens.written, bar = el("div", {});
  bar.style.width = Math.min(100, (used / Math.max(1, t.token_limit)) * 100) + "%";
  $("spent").replaceChildren(el("div", { class: "meter" }, bar), el("p", { class: "note" }, `${short(used)} of ${short(t.token_limit)} tokens, and ${t.cases_today} of ${t.case_limit} cases in 24 hours. The AI stops at the limit, so attackers cannot run up your bill.`));
  clearTimeout(teamTimer);
  if (live || waiting) teamTimer = setTimeout(watchTeam, 2000); // while they work, look more often
}
async function watchTeam() {
  if (document.hidden) { teamTimer = setTimeout(watchTeam, 2000); return; }
  const was = team.cases.some((c) => c.state === "running");
  try { drawTeam(await api("/api/team")); } catch { return; } // the regular look at the server says what is wrong
  if (was && !team.cases.some((c) => c.state === "running")) load(); // they finished, so the incidents changed too
}
function setupTeam() {
  $("hunt").addEventListener("submit", (e) => { e.preventDefault(); picked = 0; act({ do: "hunt", topic: $("hunt-topic").value }); });
  setInterval(() => { for (const n of document.querySelectorAll("[data-since]")) n.textContent = waited(Number(n.dataset.since)); }, 1000);
}
