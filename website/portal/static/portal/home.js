"use strict";
// The "Attack it" panel. The lines are examples; the answers are what Guardian really does.
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const ATTACKS = {
  sqli: { sees: "GET /item?id=1 UNION SELECT user,pass FROM users   from 203.0.113.66",
    does: "Blocks the address at once, for 1 hour. Longer each time it comes back.",
    told: "SQL injection from 203.0.113.66. It was blocked." },
  guess: { sees: "Failed password for root from 203.0.113.66   again and again",
    does: "Counts the wrong passwords and blocks the address after a few.",
    told: "SSH password guessing from 203.0.113.66. It was blocked." },
  shell: { sees: "bash -i   connected to 203.0.113.66:4444",
    does: "Ends the shell and blocks the address. It looks every 3 seconds.",
    told: "Someone had remote control. The shell was ended. Find out how they got in." },
  ransom: { sees: "invoice.pdf  photo.jpg  customers.sql   made unreadable by one program",
    does: "Freezes the program after about 10 files. Nothing else is touched.",
    told: "A program is making your files unreadable. It is frozen. Stop it, or let it continue?" },
};
const stage = { danger: 0 }; // stage.js reads this to move the robot
let turn = 0;
function play(name) {
  const attack = ATTACKS[name], mine = ++turn, box = document.getElementById("readout");
  for (const button of document.querySelectorAll("[data-attack]")) button.setAttribute("aria-pressed", String(button.dataset.attack === name));
  document.getElementById("sees").textContent = attack.sees;
  document.getElementById("does").textContent = "...";
  document.getElementById("told").textContent = "...";
  box.className = "readout under-attack";
  stage.danger = performance.now();
  const later = (wait, work) => setTimeout(() => { if (mine === turn) work(); }, calm.matches ? 0 : wait);
  later(1100, () => { document.getElementById("does").textContent = attack.does; box.className = "readout answered"; stage.danger = 0; });
  later(1900, () => { document.getElementById("told").textContent = attack.told; });
}
for (const button of document.querySelectorAll("[data-attack]")) button.addEventListener("click", () => play(button.dataset.attack));
