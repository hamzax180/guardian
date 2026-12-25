"use strict";
// Copy buttons, "are you sure" questions, and pages that keep themselves up to date.
document.addEventListener("click", async (e) => {
  const button = e.target.closest("[data-copy]");
  if (!button) return;
  const line = document.getElementById(button.dataset.copy);
  try { await navigator.clipboard.writeText(line.textContent); button.textContent = "Copied"; } catch {
    getSelection().selectAllChildren(line); button.textContent = "Selected"; // copying is not allowed here, so make it one key press
  }
  setTimeout(() => { button.textContent = "Copy"; }, 2500);
});
document.addEventListener("submit", (e) => {
  const form = e.target, text = form.dataset.sure, button = e.submitter;
  if (!text || form.sure) return;
  e.preventDefault();
  const box = document.createElement("dialog"), words = document.createElement("p"), row = document.createElement("div"), no = document.createElement("button"), yes = document.createElement("button");
  words.textContent = text; no.textContent = "Cancel"; yes.textContent = button.textContent; yes.className = "danger"; row.className = "row";
  no.onclick = () => box.close();
  yes.onclick = () => { form.sure = true; box.close(); form.requestSubmit(button); };
  box.addEventListener("close", () => box.remove());
  row.append(no, yes); box.append(words, row); document.body.append(box);
  box.showModal();
});
const wait = document.getElementById("wait"), live = document.getElementById("live"), fleet = document.getElementById("fleet");
if (wait) {
  const ask = async () => {
    const answer = await fetch(wait.dataset.ask).then((r) => r.json()).catch(() => ({}));
    if (answer.at) return location.assign(answer.at);
    if (answer.expired) { wait.lastElementChild.textContent = "The hour is over. Go back and get a new line."; return; }
    setTimeout(ask, 3000);
  };
  ask();
}
async function refresh(holder, from, pick) {
  if (document.hidden || document.querySelector("dialog") || holder.contains(document.activeElement)) return; // never pull a button away from under someone
  const reply = await fetch(from).catch(() => null);
  if (!reply || !reply.ok || reply.redirected) return;
  const page = new DOMParser().parseFromString(await reply.text(), "text/html"), fresh = pick(page);
  if (fresh) holder.replaceChildren(...fresh.childNodes);
}
if (live) setInterval(() => refresh(live, live.dataset.from, (page) => page.body), 5000);
if (fleet) setInterval(() => refresh(fleet, location.pathname, (page) => page.getElementById("fleet")), 10000);
