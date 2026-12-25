"use strict";
// Shows the Commander on the homepage: the same robot as on every client's own dashboard.
(() => {
  const hero = document.getElementById("hero"), canvas = document.getElementById("robot");
  const COLD = [0.22, 0.62, 1], WARM = [1, 0.36, 0.10];
  let robot = null, look = [0, 0], before = 0;
  const flat = () => { robot = null; hero.classList.add("flat"); };
  try { robot = makeRobot(canvas, (works) => { if (works) hero.classList.add("awake"); else flat(); }); } catch (error) { console.warn(error); }
  if (!robot) return flat();
  addEventListener("pointermove", (e) => {
    const box = canvas.getBoundingClientRect(), limit = (v) => Math.max(-1, Math.min(1, v));
    look = [limit((e.clientX - box.left - box.width / 2) / (innerWidth / 2)), limit(-(e.clientY - box.top - box.height * 0.42) / (innerHeight / 2))];
  }, { passive: true });
  setInterval(() => {
    if (!robot) return;
    robot.want.mood = stage.danger ? WARM : COLD;
    robot.want.think = stage.danger ? 1 : 0;
    robot.want.look = calm.matches ? [0, 0] : look;
    if (before && !stage.danger) robot.nod(1.2);
    before = stage.danger;
  }, 60);
})();
