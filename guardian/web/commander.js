"use strict";
// The Commander: what the robot says, how it moves and when. Its words always come from the AI on the server: the answer to
// your question, or the decision that the team really made. The voice is made by this computer, so nothing you hear is sent out.
// This file only defines things. app.js calls setupCommander, drawCommander and question.
const COLD = [0.22, 0.62, 1], WARM = [1, 0.36, 0.1], DONE = [0.2, 0.85, 0.8];
const MOUTH = { a: 1, e: 0.62, i: 0.45, o: 0.85, u: 0.55, y: 0.45, m: 0, b: 0, p: 0, f: 0.12, v: 0.14, w: 0.3, l: 0.34, r: 0.32, " ": 0.08, ",": 0, ".": 0 };
const QUIET_SPEED = 30, SPOKEN_SPEED = 14.5; // letters per second, without and with the voice
let robot = null, awake = false, speech = null, busy = false, steps = [], announced = null, voices = [], sound = null;
let loud = false, pointer = { x: 0, y: 0, at: -1e9 }, wander = { x: 0, y: 0, until: 0 };
const waitingToSpeak = [], spokenNow = new Set(); // Chrome forgets a voice in the middle of a sentence if nothing holds on to it

const plain = (text) => text.replace(/\*\*|__|`+/g, "").replace(/^#+\s*/gm, "").trim();
const risky = (c) => Boolean(c && c.result && (c.result.got_in === "possible" || c.result.got_in === "likely"));

// --- the conversation ---
function entry(who, text, extra) {
  const words = el("p", { class: "words" });
  const marks = text.split(/(\s+)/).filter(Boolean).map((piece) => (piece.trim() ? el("span", {}, piece) : piece));
  words.append(...marks);
  const box = el("article", { class: who }, words, extra);
  $("said").append(box);
  while ($("said").children.length > 12) $("said").firstChild.remove();
  $("said").scrollTop = $("said").scrollHeight;
  let at = 0;
  return { box, text, words: marks.map((m) => { const from = at; at += (typeof m === "string" ? m : m.textContent).length; return typeof m === "string" ? null : { from, node: m }; }).filter(Boolean) };
}
function commanderSays(text, { c = null, aloud = true, head = "" } = {}) {
  text = plain(text);
  const buttons = el("div", { class: "row" });
  const said = entry("it", text, buttons);
  if (head) said.box.prepend(el("p", { class: "soft" }, head));
  if (voices.length) buttons.append(el("button", { type: "button", class: "small", onclick: () => { setVoice(true); say(said, risky(c)); } }, "Say it"));
  if (c) buttons.append(el("button", { type: "button", class: "small", onclick: () => pick(c.id, true) }, "See the case"));
  if (aloud) say(said, risky(c));
  return said;
}

// --- speaking: with the voice the words follow the sound, without it they light up at reading speed ---
function say(said, warm = false) {
  hush();
  speech = { ...said, warm, from: 0, to: said.text.length, began: performance.now(), speed: QUIET_SPEED, voice: false, sentence: -1 };
  for (const w of said.words) w.node.className = "later";
  if (loud && voices.length) {
    blip();
    aloud(speech);
  }
}
const sentences = (text) => [...text.matchAll(/.+?(?:[.!?]+(?=\s|$)|\n+|$)/gs)].filter((m) => m[0].trim()); // an address keeps its dots
function aloud(mine) {
  mine.voice = true;
  mine.to = 0; // nothing sounds yet
  const voice = voices.find((v) => v.voiceURI === $("voices").value) || voices[0];
  const parts = sentences(mine.text); // whole texts are cut off after a while
  parts.forEach((part, i) => {
    const u = new SpeechSynthesisUtterance(part[0]);
    Object.assign(u, { voice, lang: voice.lang, rate: 1.02, pitch: 0.78 });
    const place = (from) => { if (speech === mine) Object.assign(mine, { from, to: part.index + part[0].length, began: performance.now(), speed: SPOKEN_SPEED }); };
    u.onstart = () => { place(part.index); if (robot) robot.nod(0.6); };
    u.onboundary = (e) => { if (e.name !== "sentence") place(part.index + e.charIndex); };
    u.onend = () => { spokenNow.delete(u); if (speech === mine && i === parts.length - 1) finished(); };
    u.onerror = (e) => {
      spokenNow.delete(u);
      if (speech !== mine || e.error === "interrupted" || e.error === "canceled") return;
      speechSynthesis.cancel(); // for example because the browser wants a click first: go on without sound
      Object.assign(mine, { voice: false, from: Math.max(mine.from, 0), to: mine.text.length, began: performance.now(), speed: QUIET_SPEED });
    };
    spokenNow.add(u);
    speechSynthesis.speak(u);
  });
}
function finished() {
  for (const w of speech.words) w.node.className = "";
  speech = null;
}
function hush() {
  if (speech) finished();
  spokenNow.clear();
  if (window.speechSynthesis) speechSynthesis.cancel();
}
function blip() { // two soft tones, like a radio that opens
  try {
    sound = sound || new AudioContext();
    if (sound.state !== "running") return void sound.resume();
    [660, 990].forEach((pitch, i) => {
      const tone = sound.createOscillator(), level = sound.createGain(), at = sound.currentTime + i * 0.09;
      tone.frequency.value = pitch;
      level.gain.setValueAtTime(0, at); level.gain.linearRampToValueAtTime(0.035, at + 0.015); level.gain.exponentialRampToValueAtTime(0.0001, at + 0.16);
      tone.connect(level).connect(sound.destination);
      tone.start(at); tone.stop(at + 0.18);
    });
  } catch { /* no sound device */ }
}
function setVoice(on) {
  loud = on && voices.length > 0;
  if (voices.length) localStorage.setItem("guardian-voice", loud ? "on" : "off");
  $("voice").textContent = loud ? "Voice is on" : "Turn on voice";
  $("voice").setAttribute("aria-pressed", String(loud));
  $("voices").hidden = !loud || voices.length < 2;
  if (!loud && speech && speech.voice) hush();
}
function findVoices() {
  // only voices that live on this computer; the others would send the text to a company
  const all = window.speechSynthesis ? speechSynthesis.getVoices().filter((v) => v.localService) : [], here = (navigator.language || "en").slice(0, 2);
  const worth = (v) => (v.lang.startsWith("en") ? 4 : v.lang.startsWith(here) ? 2 : 0) + (/\b(guy|david|mark|daniel|george|james|ryan|alex|fred|male)\b/i.test(v.name) ? 1 : 0);
  voices = all.sort((a, b) => worth(b) - worth(a));
  const kept = localStorage.getItem("guardian-voice-name");
  $("voices").replaceChildren(...voices.map((v) => el("option", { value: v.voiceURI }, v.name.replace(/^Microsoft | - .*$/g, ""))));
  if (voices.some((v) => v.voiceURI === kept)) $("voices").value = kept;
  $("voice").hidden = !voices.length;
  setVoice(localStorage.getItem("guardian-voice") === "on");
}

// --- one picture of the robot's life, many times a second ---
function mouth(now) {
  if (!speech) return 0;
  const at = speech.from + ((now - speech.began) / 1000) * speech.speed, done = speech.voice ? Math.min(at, speech.to) : at;
  for (const w of speech.words) w.node.className = w.from <= done ? (done < w.from + w.node.textContent.length + 1 ? "now" : "") : "later";
  const current = speech.words.findLast((w) => w.from <= done);
  if (current && $("said").scrollHeight > $("said").clientHeight) {
    const box = $("said"), low = current.node.offsetTop - box.offsetTop - box.clientHeight + 60;
    if (speech.box === box.lastChild && low > box.scrollTop) box.scrollTop = low;
  }
  if (!speech.voice && at >= speech.text.length) { finished(); return 0; }
  if (at > speech.to) return 0; // a breath between two sentences
  if (speech.voice && current && /\d/.test(current.node.textContent) && at > current.from + 3) return 0.35 + 0.35 * Math.sin(now / 65); // numbers take longer than they look
  const letter = (speech.text[Math.floor(at)] || " ").toLowerCase();
  if (!speech.voice && /[.!?]/.test(letter) && robot && speech.sentence !== Math.floor(at)) { speech.sentence = Math.floor(at); robot.nod(0.6); }
  return letter in MOUTH ? MOUTH[letter] : /\d/.test(letter) ? 0.6 : 0.22;
}
function live(now) {
  requestAnimationFrame(live);
  const open = mouth(now);
  if (!robot || !awake) return;
  const w = robot.want, typing = document.activeElement === $("question"), box = $("robot").getBoundingClientRect();
  w.voice = calm.matches ? 0 : open;
  w.think = busy ? 1 : team && team.case && team.case.state === "running" ? 0.35 : 0;
  if (calm.matches) w.look = [0, 0];
  else if (busy) w.look = [0.25, 0.45];
  else if (speech) w.look = [Math.sin(now / 1900) * 0.12, 0];
  else if (typing) w.look = [0.75, -0.25];
  else if (now - pointer.at < 6000) {
    const reach = (v, all) => Math.max(-1, Math.min(1, v / (all * 0.5)));
    w.look = [reach(pointer.x - box.left - box.width / 2, innerWidth), -reach(pointer.y - box.top - box.height * 0.35, innerHeight)];
  } else {
    if (now > wander.until) wander = { x: (Math.random() - 0.5) * 1.1, y: (Math.random() - 0.5) * 0.4, until: now + 2500 + Math.random() * 4500 };
    w.look = [wander.x, wander.y];
  }
}
function moodText() {
  const c = team && team.case;
  if (!team || team.problem) return "Asleep";
  if (busy) return steps.length ? steps[steps.length - 1] : "Looking around on the server";
  if (speech) return "Speaking";
  if (c && c.state === "running") return `My team works on \u201c${c.title}\u201d: ${PHASES[c.phase] || ""}`;
  return "On watch";
}
function drawMood() {
  const text = moodText();
  if ($("mood").textContent !== text) $("mood").textContent = text;
  $("hush").hidden = !speech;
  if (!robot) return;
  const c = team && team.case, on = Boolean(team && !team.problem), members = (c && c.state === "running" && c.members) || {};
  const strong = Object.values(members).some((m) => signsOf(m) === "strong");
  // a possible break-in keeps it warm for a day, or until you have said whether the team was right
  const open = on && team.cases.some((x) => x.state === "done" && !x.opinion && (x.got_in === "possible" || x.got_in === "likely") && Date.now() / 1000 - x.finished < 86400);
  robot.want.power = on ? 1 : 0;
  robot.want.mood = strong || open || (speech && speech.warm) ? WARM : COLD;
  robot.want.agents = !on ? [] : [...crewOf(c && c.state === "running" ? c : null), "critic"].slice(0, 6).map((name) => {
    const m = members[name];
    return { busy: m && m.state === "working" ? 1 : 0, color: signsOf(m) === "strong" ? WARM : m && m.state === "done" ? DONE : COLD };
  });
}

// --- what the team decided ---
function decisionText(c) {
  if (c.result) return `${outcome(c).replace(/\.?$/, ".")} ${c.result.summary}${c.result.next_steps.length ? ` Do this first: ${c.result.next_steps[0].replace(/[.\s]+$/, "")}.` : ""}`;
  const found = c.members && c.members.hunter && c.members.hunter.report;
  return `Nothing found. ${(found && found.answer) || ""}`;
}
async function drawCommander(t) {
  const done = t ? t.cases.filter((c) => c.state === "done") : [], first = announced === null;
  if (first) announced = new Set(done.map((c) => c.id));
  const fresh = done.filter((c) => !announced.has(c.id));
  for (const c of fresh) announced.add(c.id);
  drawMood();
  const about = first ? done[0] : fresh[0];
  if (!about) {
    if (first) entry("it soft", t && !t.problem ? "No decision yet. Ask me something, or let me report." : "I need an AI to think with. Set it up on the server with: sudo guardian setup");
    return;
  }
  try {
    const c = await api("/api/case?id=" + about.id);
    const head = `${first ? "Last decision" : "New decision"}, ${clock(c.finished)}: ${c.title}`;
    if (first) commanderSays(decisionText(c), { c, head, aloud: false });
    else waitingToSpeak.push(() => commanderSays(decisionText(c), { c, head }));
  } catch { /* the regular look at the server says what is wrong */ }
}

// --- your questions ---
async function question(text) {
  if (busy || !text.trim()) return;
  hush();
  busy = true;
  steps = [];
  $("question").value = "";
  $("question").disabled = $("send").disabled = true;
  entry("you", text);
  const wait = entry("it soft wait", "Looking around on the server. This can take a minute.");
  const list = el("ol", { class: "looked" });
  wait.box.append(list);
  drawMood();
  const watch = setInterval(async () => {
    try { steps = (await api("/api/asked")).steps; } catch { return; }
    if (!busy || list.children.length === steps.length) return;
    list.replaceChildren(...steps.map((s) => el("li", {}, s)));
    $("said").scrollTop = $("said").scrollHeight;
    if (robot) robot.nod(0.5);
    drawMood();
  }, 900);
  let reply;
  try { reply = await api("/api/ask", { question: text }); } catch (error) { reply = { answer: error.message }; }
  clearInterval(watch);
  busy = false;
  if (list.children.length) wait.box.replaceChildren(el("details", {}, el("summary", {}, `Looked at ${plural(list.children.length, "thing")}`), list)); else wait.box.remove();
  if (reply.answered) commanderSays(reply.answer); else entry("it soft", reply.answer); // a message about a limit or a fault is not the AI speaking
  $("question").disabled = $("send").disabled = last.ai !== "ready";
  $("question").focus({ preventScroll: true });
  drawMood();
}
function setupCommander() {
  $("talk").addEventListener("submit", (e) => { e.preventDefault(); question($("question").value); });
  for (const idea of $("ideas").children) idea.addEventListener("click", () => question(idea.dataset.ask || idea.textContent));
  $("voice").addEventListener("click", () => {
    setVoice(!loud);
    if (loud) say(entry("it soft", "Voice check. You can hear me now."));
  });
  $("voices").addEventListener("change", () => { localStorage.setItem("guardian-voice-name", $("voices").value); say(entry("it soft", "This is my new voice.")); });
  $("hush").addEventListener("click", () => { waitingToSpeak.length = 0; hush(); drawMood(); });
  addEventListener("pointermove", (e) => { pointer = { x: e.clientX, y: e.clientY, at: performance.now() }; }, { passive: true });
  addEventListener("pagehide", hush);
  findVoices();
  if (window.speechSynthesis) speechSynthesis.addEventListener("voiceschanged", findVoices); // the list comes later than the page
  const flat = () => { robot = null; $("commander").classList.add("flat"); };
  try { robot = makeRobot($("robot"), (works) => { awake = works; if (!works) flat(); }); } catch (error) { console.warn(error); }
  if (!robot) flat();
  $("robot").addEventListener("click", () => robot && robot.nod(1.4));
  setInterval(() => { if (!busy && !speech && waitingToSpeak.length) waitingToSpeak.shift()(); drawMood(); }, 300);
  requestAnimationFrame(live);
}
