"use strict";
// The Commander's body. There is no model file and no video: shapes.js holds the armour as formulas, and the graphics card works
// out light, shadow, smoke and reflections for every picture, so it can move freely. commander.js decides what it does and says.
// How it stays fast: the armour is measured once into 3D blocks, and every picture is made from few points at slightly different
// places. The pictures of the last half second are laid over each other, which gives sharp edges and soft shadows.
const vec = (v) => `vec3(${v.map((n) => n.toFixed(5)).join(",")})`;
for (const s of Object.values(SHAPES)) {
  s.count = s.from.map((from, i) => Math.ceil((s.to[i] - from) / s.cell) + 1);
  s.end = s.from.map((from, i) => from + (s.count[i] - 1) * s.cell);
}
const LENS = "3.75", BUDGET = 15; // milliseconds for one picture
const ROBOT_WORLD = `#version 300 es
precision highp float; precision highp int; precision highp sampler3D;
uniform sampler3D uHeadV, uJawV, uBodyV, uDroneV, uHeadN, uJawN, uBodyN, uSmoke;   // V: a distance for every material, N: only the nearest one
uniform sampler2D uWear, uBump, uMarks, uMove;
uniform vec2 uSize, uJitter, uLook;
uniform float uTime, uFrame, uJaw, uVoice, uBlink, uBreath, uBreathWas, uThink, uPower, uAlarm;
uniform mat3 uHead, uHeadWas, uView, uViewWas;   // the columns of a view: right, up, ahead
uniform vec3 uEye, uEyeWas, uMood;
uniform vec4 uAgents[6], uAgentsWas[6], uGlow[6]; // where each member of the team hovers and its size; its light and how hard it works
const vec3 NECK = vec3(0., .02, -.04), SKULL = vec3(0., .425, .065);

// --- the shapes ---
vec4 block(sampler3D v, vec3 p, vec3 a, vec3 b) {
  vec3 q = clamp(p, a, b); float far = length(p - q);
  if (far > .04) return vec4(far);
  vec3 n = vec3(textureSize(v, 0));
  return textureLod(v, ((q - a) / (b - a) * (n - 1.) + .5) / n, 0.) + far;
}
float thin(sampler3D v, vec3 p, vec3 a, vec3 b) {
  vec3 q = clamp(p, a, b); float far = length(p - q);
  if (far > .04) return far;
  vec3 n = vec3(textureSize(v, 0));
  return textureLod(v, ((q - a) / (b - a) * (n - 1.) + .5) / n, 0.).r + far;
}
float rod(vec3 p, vec3 a, vec3 b, float r) { vec3 d = b - a; return length(p - a - d * clamp(dot(p - a, d) / dot(d, d), 0., 1.)) - r; }
vec3 toHead(vec3 p) { return uHead * (p - NECK) - SKULL; }
float microphone(vec3 h) { return min(rod(h, vec3(.415, -.07, -.03), vec3(.300, -.235, .300), .0085), min(rod(h, vec3(.300, -.235, .300), vec3(.165, -.215, .430), .0085), rod(h, vec3(.165, -.215, .430), vec3(.130, -.212, .440), .021))); }
float antenna(vec3 q) { return min(rod(q, vec3(-.30, -.12, -.50), vec3(-.42 + .012 * sin(uTime * 1.3), 1.05, -.62), .0075), rod(q, vec3(-.30, -.12, -.50), vec3(-.314, .02, -.514), .022)); }
vec3 jawPlace(vec3 m) { return m + vec3(0., uJaw * .042, uJaw * .010); }
vec4 headAt(vec3 h) {
  vec3 m = vec3(abs(h.x), h.yz);
  vec4 d = min(block(uHeadV, m, ${vec(SHAPES.head.from)}, ${vec(SHAPES.head.end)}), block(uJawV, jawPlace(m), ${vec(SHAPES.jaw.from)}, ${vec(SHAPES.jaw.end)})); d.z = min(d.z, microphone(h)); return d;
}
vec4 bodyAt(vec3 p) {
  vec3 q = p - vec3(0., uBreath, 0.); vec4 d = block(uBodyV, vec3(abs(q.x), q.yz), ${vec(SHAPES.body.from)}, ${vec(SHAPES.body.end)}); d.z = min(d.z, antenna(q)); return d;
}
float headNear(vec3 h) { vec3 m = vec3(abs(h.x), h.yz); return min(min(thin(uHeadN, m, ${vec(SHAPES.head.from)}, ${vec(SHAPES.head.end)}), thin(uJawN, jawPlace(m), ${vec(SHAPES.jaw.from)}, ${vec(SHAPES.jaw.end)})), microphone(h)); }
float bodyNear(vec3 p) { vec3 q = p - vec3(0., uBreath, 0.); return min(thin(uBodyN, vec3(abs(q.x), q.yz), ${vec(SHAPES.body.from)}, ${vec(SHAPES.body.end)}), antenna(q)); }
float near(vec3 p) { return min(headNear(toHead(p)), bodyNear(p)); }
float least(vec4 d) { return min(min(d.x, d.y), min(d.z, d.w)); }
vec3 toDrone(vec3 p, int i) { vec3 q = p - uAgents[i].xyz; float a = uAgents[i].x * .55, c = cos(a), s = sin(a); q.xz = vec2(c * q.x + s * q.z, -s * q.x + c * q.z); return q / uAgents[i].w; }
vec4 droneAt(vec3 d) { return block(uDroneV, vec3(abs(d.x), d.yz), ${vec(SHAPES.drone.from)}, ${vec(SHAPES.drone.end)}); }

const vec3 LAMP_R = vec3(1.75, 1.75, -2.9), LAMP_L = vec3(-1.95, 1.55, -2.7);
// --- light ---
float grain(vec2 p) { return fract(52.9829189 * fract(dot(p + 5.588238 * mod(uFrame, 64.), vec2(.06711056, .00583715)))); }
float shade(vec3 p, vec3 l, float start, float reach, float soft, int steps) {
  float lit = 1., t = start;
  for (int i = 0; i < steps; i++) { float d = near(p + l * t); lit = min(lit, soft * d / t + .02); t += clamp(d, .022, .20); if (lit < .03 || t > reach) break; }
  return smoothstep(.0, 1., clamp(lit, 0., 1.));
}
float panel(vec3 d, vec3 n, vec2 size, float blur) {
  float z = dot(d, n); if (z <= .02) return 0.;
  vec3 u = normalize(cross(n, vec3(0., 1., .001))), v = cross(u, n); vec2 q = abs(vec2(dot(d, u), dot(d, v)) / z) - size;
  return smoothstep(blur, -blur, max(q.x, q.y)) * (min(1., .02 + size.x / (size.x + blur)));
}
const vec3 KEY = vec3(-.7071, .5521, .4420), RIGHT = vec3(.8390, .3610, -.4071), LEFT = vec3(-.8760, .3000, -.3776);
vec3 cold() { return mix(vec3(.30, .54, 1.), uMood, uAlarm * .15); }
vec3 beacon() { return mix(vec3(.26, .52, 1.) * 1.1, vec3(1., .20, .035) * (.35 + 1.5 * pow(.5 + .5 * sin(uTime * 2.4), 2.)), uAlarm); }   // turns into an alarm light
vec3 hall(vec3 d, float rough) {                      // what the metal reflects: a dark hall with lamps
  float b = .03 + rough * .9;
  vec3 c = mix(vec3(.010, .012, .016), vec3(.030, .040, .058), smoothstep(-.5, .9, d.y));
  c += vec3(1., .95, .88) * 5. * panel(d, KEY, vec2(.34, .26), b);
  c += beacon() * 8. * panel(d, RIGHT, vec2(.14, .85), b) + cold() * 6.5 * panel(d, LEFT, vec2(.12, .85), b);
  c += vec3(.72, .84, 1.) * 1.8 * panel(d, normalize(vec3(.18, .93, .20)), vec2(.90, .07), b);
  c += vec3(.60, .76, 1.) * .9 * (panel(d, normalize(vec3(.50, .16, .85)), vec2(.30, .016), b) + panel(d, normalize(vec3(.46, .30, .83)), vec2(.26, .014), b));
  return c;
}
float eyes(vec2 q, float blur) {                      // two narrow, angry lights; blinking closes them
  q -= uLook * vec2(.030, .016);
  vec2 e = vec2(abs(q.x) - .160, q.y - .043); e.y -= e.x * (.30 - .16 * uThink);
  float open = mix(.002, .0165 + .003 * uVoice, uBlink) * (1. - .25 * uThink);
  return smoothstep(blur, -blur * .35, max(abs(e.x) - .078 + e.y * .6, abs(e.y) - open * (1. - .35 * smoothstep(.02, .08, -e.x))));
}

vec3 ray(vec2 px) { return normalize(uView * vec3((2. * (px + uJitter) - uSize) / uSize.y, ${LENS})); }
`;
const ROBOT_SCENE = ROBOT_WORLD + `
layout(location = 0) out vec4 o; layout(location = 1) out vec4 oMove;
// --- what the surfaces are made of ---
vec3 side; float fade;
vec4 worn(vec3 q, float s) { float l = fade + log2(s); return textureLod(uWear, q.zy * s, l) * side.x + textureLod(uWear, q.xz * s + .37, l) * side.y + textureLod(uWear, q.xy * s + .71, l) * side.z; }
vec3 dents(vec3 q, float s) {
  float l = fade + log2(s); vec2 a = textureLod(uBump, q.zy * s, l).xy - .5, b = textureLod(uBump, q.xz * s + .37, l).xy - .5, c = textureLod(uBump, q.xy * s + .71, l).xy - .5;
  return vec3(0., a.y, a.x) * side.x + vec3(b.x, 0., b.y) * side.y + vec3(c, 0.) * side.z;
}
float mark(vec2 q, vec2 middle, vec2 size, vec4 cut) { vec2 u = (q - middle) / size + .5; if (min(u.x, u.y) < 0. || max(u.x, u.y) > 1.) return 0.; return textureLod(uMarks, mix(cut.xy, cut.zw, vec2(u.x, 1. - u.y)), clamp(fade - 1.5, 0., 4.)).r; }

vec3 paint(vec3 p, vec3 rd, float t, vec4 d, int obj, int who, vec2 px) {
  float low = least(d); vec4 mask = vec4(equal(d, vec4(low))); if (mask.x > .5) mask = vec4(1, 0, 0, 0); else if (mask.y > .5) mask = vec4(0, 1, 0, 0); else if (mask.z > .5) mask = vec4(0, 0, 1, 0);
  float size = obj == 3 ? uAgents[who].w : 1., e = obj == 3 ? .026 : obj == 1 ? .0066 : .0090, sum = 0.;
  vec3 at = obj == 3 ? toDrone(p, who) : p, n = vec3(0.);
  for (int i = 0; i < 6; i++) {                        // the slope gives the direction, the bend shows where edges wear off
    vec3 k = vec3(i / 2 == 0, i / 2 == 1, i / 2 == 2) * (i % 2 == 0 ? 1. : -1.);
    float f = dot(obj == 3 ? droneAt(at + k * e) : obj == 1 ? headAt(toHead(at + k * e)) : bodyAt(at + k * e), mask); n += k * f; sum += f;
  }
  n = normalize(n); float bend = (sum - 6. * low) / e;
  vec3 q = obj == 0 ? p - vec3(0., uBreath, 0.) : obj == 1 ? toHead(p) : at, m = obj == 1 ? uHead * n : n;   // the place and direction on the part itself
  side = pow(abs(m), vec3(5.)); side /= side.x + side.y + side.z; if (obj == 3) q *= .12;
  fade = log2(max(t * 2. / (${LENS} * uSize.y) * 1024., 1e-4));
  vec4 fine = worn(q, 3.1), wide = worn(q, .9);
  vec3 b = q; float up = n.y;
  // light that cannot get into corners
  float ao = 1.;
  if (obj != 3) { float w = 1., s = 0., j = .75 + .5 * grain(px + 17.); for (int i = 0; i < 5; i++) { float r = (.014 + .058 * float(i)) * j; s += max(r - near(p + n * r), 0.) * w; w *= .74; } ao = clamp(1. - 2.5 * s, 0., 1.); ao *= ao * .35 + .65; }

  vec3 albedo, emit = vec3(0.); float metal = 0., rough = .5, bump = .35;
  if (mask.x > .5) {                                   // painted armour: scratched, chipped at the edges, dusty in the corners
    float patch_ = smoothstep(.50, .56, textureLod(uSmoke, q * .55 + .2, 0.).r + (fine.a - .5) * .10);
    albedo = mix(vec3(.118, .128, .118), vec3(.050, .056, .056), patch_ * .85); rough = .50 + (wide.g - .5) * .35; bump = .30;
    float ink = 0.;
    if (obj == 0 && m.z > .3) {
      ink = mark(b.xy, vec2(0., -.8955), vec2(.36, .046), vec4(0., 0., 1., .25)) + mark(b.xy, vec2(-.212, -.560), vec2(.100, .062), vec4(.5, .25, 1., .5)) + mark(b.xy, vec2(.214, -.600), vec2(.084, .10), vec4(0., .5, .25, 1.));
    } else if (obj == 0 && abs(m.x) > .3) ink = 0.;
    if (obj == 0 && abs(b.x) > .62) ink += mark(vec2((abs(b.x) - .80) * sign(b.x), b.y), vec2(-.010, -.392), vec2(.120, .120), vec4(0., .25, .25, .5)) * step(.2, m.z);
    if (obj == 1) ink += mark(vec2(-b.z * sign(b.x), b.y), vec2(.245 * sign(b.x), .315), vec2(.150, .066), vec4(.5, .25, 1., .5)) * step(.35, abs(m.x)) + mark(b.xy, vec2(0., .435), vec2(.070, .070), vec4(.25, .5, .5, 1.)) * step(.2, m.z);
    albedo = mix(albedo, vec3(.46, .48, .48), min(ink, 1.) * smoothstep(.28, .42, fine.a + wide.g * .3) * .82);
    float hurt = 0.; vec4 hit = vec4(.75, .5, 1., 1.);
    if (obj == 1) hurt = mark(vec2(b.x - .5 * b.z, b.y), vec2(-.235, .325), vec2(.26, .34), hit) * step(-.1, m.z) + mark(b.xy, vec2(.215, -.05), vec2(.13, -.19), hit) * step(.2, m.z);
    if (obj == 0) hurt = (mark(b.xy, vec2(.215, -.690), vec2(.19, .27), hit) + mark(b.xy, vec2(-.830, -.520), vec2(-.20, .28), hit)) * step(.2, m.z);
    float edge = clamp(bend * (obj == 3 ? .3 : 1.25) - .08, 0., 1.);
    float chip = smoothstep(.50, .58, edge * 1.05 + (fine.a - .5) * .95 + (wide.a - .5) * .5) * step(.03, edge), scar = smoothstep(.35, .75, fine.r) * smoothstep(.34, .56, wide.g);
    float primer = smoothstep(.40, .47, edge * 1.05 + (fine.a - .5) * .95 + (wide.a - .5) * .5) * step(.02, edge);
    albedo = mix(albedo, vec3(.155, .150, .140), primer * .7);
    albedo = mix(albedo, vec3(.50, .51, .52), max(chip, scar * .85)); albedo = mix(albedo, vec3(.72, .72, .70), smoothstep(.45, .8, hurt)); albedo *= 1. - .92 * smoothstep(.10, .25, hurt) * smoothstep(.55, .35, hurt); metal = max(max(chip, scar * .7), smoothstep(.6, .9, hurt)); rough = mix(rough, .34, metal);
    float dust = smoothstep(.35, .95, (1. - ao) * .9 + wide.g * .55) * .55 + smoothstep(.45, 1., up) * smoothstep(.45, .75, wide.g) * .28;
    albedo = mix(albedo, vec3(.120, .108, .092), dust); rough = mix(rough, .92, dust); metal *= 1. - dust;
    albedo *= .80 + .40 * wide.g; albedo *= 1. - .45 * smoothstep(.40, .75, textureLod(uWear, vec2(q.x * 2.3 + q.z * 1.7, q.y * .22), 3.).g) * step(up, .5);   // rain has left streaks
  } else if (mask.y > .5) {                            // bare gunmetal, oily and rubbed bright at the edges
    albedo = mix(vec3(.115, .122, .134), vec3(.30, .31, .325), smoothstep(.15, .75, clamp(bend, 0., 1.) + (fine.a - .5) * .7)) * (.72 + .5 * wide.g); metal = 1.;
    rough = .30 + (wide.g - .3) * .42 + fine.r * .10; bump = .22;
    float oil = smoothstep(.45, .20, ao + wide.g * .3); albedo *= 1. - .6 * oil; rough = mix(rough, .24, oil * .5);
  } else if (mask.z > .5) {                            // cloth on the chest, rubber everywhere else
    bool cloth = obj == 0 && !(length(b.xz + vec2(0., .055)) < .17 && b.y > -.30) && b.y < -.14 && abs(b.x) < .70;
    albedo = vec3(.030, .032, .034); rough = .62 + wide.g * .2; bump = .25;
    if (cloth) {
      float l = max(fade - .5, 0.); vec2 u = m.z > .5 ? b.xy : b.zy; vec2 w = textureLod(uBump, u * 1.55, l).zw - .5;
      albedo = mix(vec3(.082, .080, .066), vec3(.050, .052, .046), wide.g) * (.80 + .5 * fine.b);
      vec3 weave = m.z > .5 ? vec3(w, 0.) : vec3(0., w.y, w.x);
      float row = b.y / .0505, belt = abs(fract(row) - .5);                                                                // rows of webbing, sewn down every few centimetres
      if (m.z > .45 && b.y > -1.24 && b.y < -.50 && abs(b.x) < .432) {
        weave.y += (smoothstep(.30, .22, belt) - smoothstep(.22, .14, belt)) * sign(fract(row) - .5) * 1.5; albedo *= mix(1.22, .55, smoothstep(.22, .32, belt));
        float sewn = abs(fract(b.x / .076) - .5); albedo *= 1. - .45 * smoothstep(.06, .02, sewn) * step(belt, .24);
      }
      m = normalize(m + weave * .55); rough = .88; bump = .12;
    }
    float dust = smoothstep(.4, .9, (1. - ao) * .7 + wide.g * .5) * .5; albedo = mix(albedo, vec3(.105, .095, .080), dust);
  } else {                                             // glass: the eyes, the voice, the core, lenses
    albedo = vec3(.004, .005, .007); rough = .05 + wide.g * .05 + fine.r * .10; bump = .04;
    if (obj == 1 && b.y > -.10 && b.y < .20) {
      vec3 inside = b + uHead * refract(rd, n, .70) * .040; vec2 s = inside.xy;
      float core = eyes(s, .0060), halo = eyes(s, .060) * .20 + eyes(s, .20) * .05, bars = .75 + .25 * sin(s.x * 620.);
      float scan = uThink * (exp(-pow((s.x - .33 * sin(uTime * 2.6)) / .013, 2.)) * 1.3 + .05);
      float hex = smoothstep(.42, .16, length(fract(s * 64.) - .5)) * .020;
      emit = (uMood * (core * 6.5 * bars + halo * 1.6 + scan * 2.0 + hex) + core * 1.1) * uPower;
    } else if (obj == 1 && b.y < -.10) {
      float cell = floor(b.x * 88.), wave = uVoice * (.35 + .65 * textureLod(uWear, vec2(cell * .137, uTime * .9), 0.).b * 1.5) + .06;
      emit = uMood * uPower * (smoothstep(.012, .0, abs(b.y + uJaw * .042 + .260) - .034 * wave) * (3. + 8. * uVoice) + .10);
    } else if (obj == 0) {
      vec2 c = b.xy - vec2(0., -.665); float r = length(c), a = atan(c.y, c.x), beat = .75 + .15 * sin(uTime * 1.7) + 1.1 * uVoice;
      float blades = smoothstep(.02, .14, abs(fract(a / 6.2832 * 9. + uTime * (.05 + .30 * uThink)) - .5) - .10);
      emit = uMood * uPower * beat * (smoothstep(.011, .003, abs(r - .058)) * 5. * blades + smoothstep(.030, .004, r) * 7. + .25 * smoothstep(.08, .0, r));
    } else if (obj == 3) {
      float r = length(at.xy + vec2(0., .02)); emit = uGlow[who].rgb * (smoothstep(.10, .02, r) * (1. + 9. * uGlow[who].a) + smoothstep(.03, .01, abs(r - .115)) * (.6 + 3. * uGlow[who].a));
    } else rough = .04;
  }
  if (obj == 1 && mask.y > .5) { float r = length(b.yz + vec2(.020, .075)); if (abs(b.x) > .40) emit += uMood * uPower * smoothstep(.0055, .002, abs(r - .0305)) * (2. + 3. * uVoice); }
  if (mask.x > .5 && obj == 3) emit += uGlow[who].rgb * smoothstep(.03, .01, abs(at.y + .02)) * step(.36, abs(at.z)) * (.2 + 2.2 * uGlow[who].a);
  m = normalize(m + dents(q, 3.1) * bump + dents(q, 9.) * bump * .5); n = obj == 1 ? m * uHead : m;   // back from the part to the room

  // the lamps, with real shadows
  vec3 v = -rd, f0 = mix(vec3(.042), albedo, metal), sumLight = vec3(0.); float nv = clamp(dot(n, v), .03, 1.), j = grain(px);
  for (int i = 0; i < 3; i++) {
    vec3 l = i == 0 ? KEY : i == 1 ? RIGHT : LEFT; float nl = dot(n, l); if (nl <= 0.) continue;
    vec3 shake = normalize(l + (vec3(j, fract(j * 7.13 + .3), fract(j * 13.7 + .7)) - .5) * (i == 0 ? .16 : .10));
    float lit = shade(p + n * .010, shake, obj == 3 ? .3 : .012, 1.5, 9., i == 0 ? 10 : 7); if (lit <= 0.) continue;
    vec3 colour = i == 0 ? vec3(1., .92, .82) * 2.7 : i == 1 ? beacon() * 10. : cold() * 8.;
    float a = clamp(rough * rough + (i == 0 ? .05 : .03), .012, 1.), a2 = a * a; vec3 h = normalize(l + v); float nh = max(dot(n, h), 0.), g = nh * nh * (a2 - 1.) + 1.;
    vec3 f = f0 + (1. - f0) * pow(1. - max(dot(h, v), 0.), 5.);
    sumLight += colour * lit * nl * (albedo * (1. - metal) * (1. - f) * .85 + f * min(a2 / (3.1416 * g * g), 40.) * .5 / mix(2. * nl * nv, nl + nv, a) * .9);
  }
  // its own lights shine on the armour around them
  vec3 near = vec3(0.);
  for (int i = 0; i < 4; i++) {
    vec3 s = i == 0 ? vec3(0., -.665 + uBreath, .46) : (i == 3 ? vec3(0., -.262, .47) : vec3(i == 1 ? -.16 : .16, .045, .44)); if (i > 0) s = (s + SKULL) * uHead + NECK;
    vec3 l = s - p; float r2 = dot(l, l) + .0025; near += (i == 0 ? .030 : i == 3 ? .030 * uVoice : .016 * uBlink) * max(dot(n, l) / sqrt(r2), 0.) / r2 * mix(1., ao, .5);
  }
  vec3 mirror = reflect(-v, n); float open = 1.;
  if (rough < .55 && obj != 3) open = shade(p + n * .012, mirror, .03, 1.0, 5., 6);
  vec4 r = rough * vec4(-1., -.0275, -.572, .022) + vec4(1., .0425, 1.04, -.04); vec2 ab = vec2(-1.04, 1.04) * (min(r.x * r.x, exp2(-9.28 * nv)) * r.x + r.y) + r.zw;
  vec3 gloss = hall(mirror, rough) * (f0 * ab.x + ab.y) * mix(ao * ao, 1., .15) * open;
  vec3 round_ = (vec3(.012, .015, .022) + vec3(.020, .029, .048) * (n.y * .5 + .5)) * 1.4 * ao;
  return sumLight * mix(1., ao, .45) + albedo * (1. - metal) * round_ + gloss + near * uMood * uPower * (albedo * (1. - metal) + f0 * .5) + emit;
}

// --- the room ---
vec3 room(vec3 rd) {                                   // far behind and out of focus: a dark command hall
  vec2 q = rd.xy / -rd.z * 9.; vec3 c = vec3(.0040, .0056, .0090) * (1.3 - .3 * abs(q.y));
  for (int i = 0; i < 4; i++) { float x = float(i) < 2. ? -3.1 + float(i) * 1.15 : 2.05 + float(i - 2) * 1.2; c += mix(vec3(.35, .60, 1.), vec3(.9, .95, 1.), .3) * smoothstep(.16, .0, abs(q.x - x)) * smoothstep(1.9, 1.3, abs(q.y - .9)) * (i % 2 == 0 ? .085 : .05); }
  for (int i = 0; i < 9; i++) {                        // screens and lamps, turned into discs by the lens
    float f = float(i); vec2 at = vec2(fract(f * .618 + .13) * 8.4 - 4.2, -1.25 + fract(f * .377) * 1.5); float r = .13 + .09 * fract(f * .71), dd = length(q - at);
    vec3 tint = i % 4 == 3 ? mix(vec3(.6, .8, 1.), vec3(1., .25, .06), uAlarm) : mix(vec3(.25, .55, 1.), uMood, .4);
    c += tint * smoothstep(r, r * .86, dd) * (.55 + .45 * smoothstep(r * .5, r, dd)) * (.030 + .035 * fract(f * .29)) * (.8 + .2 * sin(uTime * (.6 + f * .13) + f));
  }
  c *= .35 + .65 * uPower;
  for (int i = 0; i < 2; i++) { vec3 l = (i == 0 ? LAMP_R : LAMP_L) - uEye; float a = max(dot(rd, normalize(l)), 0.); c += (i == 0 ? beacon() : cold()) * (pow(a, 6000.) * 4. + pow(a, 500.) * .16 + pow(a, 70.) * .016); }
  return c;
}
vec2 onScreen(vec3 p, vec3 eye, mat3 view) { vec3 d = (p - eye) * view; return d.xy / d.z * ${LENS} * uSize.y / (2. * uSize) + .5; }

void main() {
  vec2 px = gl_FragCoord.xy; vec3 rd = ray(px);
  float t = 2.9, s = 1.; vec4 d = vec4(1.); int obj = -1, who = 0; bool hit = false;
  for (int i = 0; i < 80; i++) { s = near(uEye + rd * t); if (s < .00035 * t) { hit = true; break; } t += s * .93; if (t > 6.6) break; }
  if (!hit && t < 6.6 && s < .006) hit = true;
  if (hit) { vec3 p = uEye + rd * t; vec4 a = headAt(toHead(p)), b = bodyAt(p); obj = least(a) <= least(b) ? 1 : 0; d = min(a, b); }
  float end = hit ? t : 30.; vec3 halo = vec3(0.);
  for (int i = 0; i < 6; i++) {                        // the team: small drones that light up while they work
    vec4 a = uAgents[i]; if (a.w <= .004) continue;
    vec3 k = uEye - a.xyz; float m = dot(k, rd), miss2 = dot(k, k) - m * m, r = a.w * 1.45; if (-m < end) halo += uGlow[i].rgb * uGlow[i].a * .00075 / (miss2 + .0035);
    if (miss2 > r * r) continue;
    float s = -m - sqrt(r * r - miss2), stop = -m + r; vec4 f;
    for (int n = 0; n < 26; n++) { f = droneAt(toDrone(uEye + rd * s, i)); float g = least(f) * a.w; if (g < .0006) { if (s < end) { end = s; d = f; obj = 3; who = i; } break; } s += g * .95; if (s > stop || s > end) break; }
  }
  vec3 p = uEye + rd * min(end, 9.), was = p, c;
  if (obj < 0) c = room(rd);
  else {
    c = paint(p, rd, end, d, obj, who, px);
    if (obj == 1) was = (uHead * (p - NECK)) * uHeadWas + NECK; else if (obj == 0) was.y += uBreathWas - uBreath; else was += uAgentsWas[who].xyz - uAgents[who].xyz;
    c *= smoothstep(-1.42, -.95, p.y);
  }
  o = vec4(min(c + halo, vec3(60.)), 1.); oMove = vec4(onScreen(p, uEye, uView) - onScreen(was, uEyeWas, uViewWas), min(end, 30.), 1.);
}`;

// --- smoke, in a picture of half the size ---
const ROBOT_HAZE = ROBOT_WORLD + `
out vec4 o;
float veil(vec3 p, vec3 l) {                            // a rougher shadow, for the smoke
  vec3 c = vec3(0., -.25, -.05) - p; float m = dot(c, l); if (m < 0. || dot(c, c) - m * m > 1.35) return 1.;
  float lit = 1., t = .08; for (int i = 0; i < 6; i++) { float d = near(p + l * t); lit = min(lit, 5. * d / t + .05); t += clamp(d, .07, .5); if (lit < .06 || t > 2.2) break; }
  return clamp(lit, 0., 1.);
}
vec4 smoke(vec3 rd, float end, vec2 px) {              // smoke in the beams behind it, cut by its own shadow
  float from = 3.1, step_ = (min(end, 7.6) - from) / 8., j = grain(gl_FragCoord.xy + 31.), clear = 1.; vec3 sum = vec3(0.);
  for (int i = 0; i < 8; i++) {
    vec3 p = uEye + rd * (from + (float(i) + j) * step_), w = vec3(uTime * .021, -uTime * .030, uTime * .012);
    float thick = textureLod(uSmoke, p * .16 + w, 0.).r * .75 + textureLod(uSmoke, p * .43 + w * 2.3, 0.).g * .45; thick = (.03 + 1.9 * smoothstep(.54, .95, thick)) * smoothstep(1.0, -.5, p.z) * (.75 + .5 * smoothstep(.6, -1.4, p.y));
    bool r = (i + int(uFrame)) % 2 == 0; vec3 l = (r ? LAMP_R : LAMP_L) - p; float len = length(l); l /= len;
    vec3 aim = normalize((r ? vec3(-.25, -.35, .3) : vec3(.25, -.3, .3)) - (r ? LAMP_R : LAMP_L)); float beam = smoothstep(.86, .985, dot(-l, aim)), c = dot(rd, l), phase = .05 + .55 * pow(max(.5 + .5 * c, 0.), 9.);
    float lit = beam > .01 && thick > .01 ? veil(p, l) : 0.;
    sum += clear * thick * step_ * ((r ? beacon() * 1.25 : cold()) * beam * phase * lit * 1.05 / (1. + .10 * len * len) * .68 + vec3(.0014, .0021, .0035) + uMood * uPower * .006 * exp(-dot(p - vec3(0., .5, .2), p - vec3(0., .5, .2)) * 2.));
    clear *= exp(-thick * step_ * .32);
  }
  return vec4(sum, clear);
}
void main() { ivec2 k = min(ivec2(gl_FragCoord.xy) * 2 + ivec2(int(uFrame) & 1, (int(uFrame) >> 1) & 1), ivec2(uSize) - 1); vec2 px = vec2(k) + .5; o = smoke(ray(px), texelFetch(uMove, k, 0).z, px); }`;
const ROBOT_MIX = `#version 300 es
precision highp float; precision highp int;
uniform sampler2D uNow, uMove, uHaze; uniform vec2 uLow; uniform float uFrame; out vec4 o;
void main() {                                          // smoke from the nine nearest points that are about as far away
  ivec2 p = ivec2(gl_FragCoord.xy), turn = ivec2(int(uFrame) & 1, (int(uFrame) >> 1) & 1), last = textureSize(uHaze, 0) - 1; float z = texelFetch(uMove, p, 0).z, all = 0.; vec4 sum = vec4(0.);
  vec2 q = (vec2(p) - vec2(turn)) * .5; ivec2 k = ivec2(floor(q + .5));
  for (int i = 0; i < 9; i++) { ivec2 n = clamp(k + ivec2(i % 3, i / 3) - 1, ivec2(0), last); vec2 b = vec2(k + ivec2(i % 3, i / 3) - 1) - q; float w = exp(-dot(b, b) * .55) / (abs(texelFetch(uMove, min(n * 2 + turn, ivec2(uLow) - 1), 0).z - z) * 6. + .02); sum += texelFetch(uHaze, n, 0) * w; all += w; }
  sum /= all; o = vec4(texelFetch(uNow, p, 0).rgb * sum.a + sum.rgb, 1.);
}`;

// --- laying the last pictures over each other ---
const ROBOT_MERGE = `#version 300 es
precision highp float;
uniform sampler2D uNow, uMove, uPast; uniform vec2 uLow, uOut, uJitter; uniform float uFresh; out vec4 o;
vec3 pack(vec3 c) { c /= 1. + max(c.r, max(c.g, c.b)); return vec3(dot(c, vec3(.25, .5, .25)), dot(c, vec3(.5, 0., -.5)), dot(c, vec3(-.25, .5, -.25))); }
vec3 open(vec3 y) { vec3 c = max(vec3(y.x + y.y - y.z, y.x + y.z, y.x - y.y - y.z), 0.); return c / max(1. - max(c.r, max(c.g, c.b)), .004); }
vec3 past(vec2 uv) {                                   // a sharper look at the old picture than the usual blend of four points
  vec2 p = uv * uOut, m = floor(p - .5) + .5, f = p - m, w0 = f * (-.5 + f * (1. - .5 * f)), w1 = 1. + f * f * (-2.5 + 1.5 * f), w2 = f * (.5 + f * (2. - 1.5 * f)), w3 = f * f * (-.5 + .5 * f), w = w1 + w2;
  vec2 a = (m - 1.) / uOut, b = (m + w2 / w) / uOut, c = (m + 2.) / uOut;
  vec4 s = vec4(texture(uPast, vec2(b.x, a.y)).rgb, 1.) * w.x * w0.y + vec4(texture(uPast, vec2(a.x, b.y)).rgb, 1.) * w0.x * w.y + vec4(texture(uPast, b).rgb, 1.) * w.x * w.y + vec4(texture(uPast, vec2(c.x, b.y)).rgb, 1.) * w3.x * w.y + vec4(texture(uPast, vec2(b.x, c.y)).rgb, 1.) * w.x * w3.y;
  return max(s.rgb / s.a, 0.);
}
void main() {
  vec2 uv = gl_FragCoord.xy / uOut, at = uv * uLow - uJitter; ivec2 mid = ivec2(floor(at)), end = ivec2(uLow) - 1;
  vec3 sum = vec3(0.), one = vec3(0.), two = vec3(0.); float all = 0., best = 0., near = 1e3; vec2 move = vec2(0.);
  for (int y = -1; y <= 1; y++) for (int x = -1; x <= 1; x++) {
    ivec2 k = clamp(mid + ivec2(x, y), ivec2(0), end); vec3 c = pack(texelFetch(uNow, k, 0).rgb); vec2 d = at - vec2(k) - .5; float w = exp(-2.1 * dot(d, d));
    sum += c * w; all += w; best = max(best, w); one += c; two += c * c;
    vec3 m = texelFetch(uMove, k, 0).xyz; if (m.z < near) { near = m.z; move = m.xy; }
  }
  vec3 now = sum / all, mean = one / 9., spread = sqrt(max(two / 9. - mean * mean, 0.)) * 1.35 + .002; vec2 old = uv - move;
  vec3 before = pack(past(old)), way = before - mean, unit = abs(way / spread); float over = max(unit.x, max(unit.y, unit.z)); if (over > 1.) before = mean + way / over;
  bool lost = uFresh > .5 || min(old.x, old.y) < 0. || max(old.x, old.y) > 1.;
  o = vec4(open(lost ? now : mix(before, now, mix(.035, .13, best) + min(length(move * uOut) * .012, .10))), 1.);
}`;
const ROBOT_SCREEN = `#version 300 es
in vec2 at; void main() { gl_Position = vec4(at, 0., 1.); }`;
const ROBOT_BLUR = `#version 300 es
precision highp float;
uniform sampler2D uFrom; uniform vec2 uStep, uTo; uniform float uBright; out vec4 o;
void main() {
  vec2 at = gl_FragCoord.xy / uTo; vec3 sum = vec3(0.); float all = 0.;
  for (int i = -7; i <= 7; i++) { float w = exp(-float(i * i) / 18.); sum += max(min(texture(uFrom, at + uStep * float(i)).rgb, vec3(14.)) - uBright, 0.) * w; all += w; }
  o = vec4(sum / all, 1.);
}`;
// --- the camera: glare, streaks, sparks close to the lens, colour, grain ---
const ROBOT_FINISH = `#version 300 es
precision highp float;
uniform sampler2D uScene, uSmall, uWide, uStreak; uniform vec2 uSize; uniform vec3 uMood; uniform float uTime, uSeen, uAlarm, uPower; out vec4 o;
float hash(vec2 p) { vec3 q = fract(vec3(p.xyx) * .1031); q += dot(q, q.yzx + 33.33); return fract((q.x + q.y) * q.z); }
vec3 film(vec3 c) {                                    // how film answers to light: soft in the bright parts, deep in the dark ones
  c = mat3(.59719, .07600, .02840, .35458, .90834, .13383, .04823, .01566, .83777) * c; c = (c * (c + .0245786) - .000090537) / (c * (.983729 * c + .4329510) + .238081);
  return clamp(mat3(1.60475, -.10208, -.00327, -.53108, 1.10813, -.07276, -.07367, -.00605, 1.07602) * c, 0., 1.);
}
vec3 sparks(vec2 p) {                                  // dust in the light, glowing embers when there is an alarm
  vec3 sum = vec3(0.);
  for (int i = 0; i < 4; i++) {
    float f = float(i), size = 3.2 + f * 1.9; vec2 g = p * size + vec2(sin(uTime * .22 + f * 2.) * .5 + f * 5.1, -uTime * (.16 + .07 * f) * (1. + uAlarm)), k = floor(g); float s = hash(k + f * 17.);
    if (s < .74 - .12 * uAlarm) continue;
    vec2 d = fract(g) - .5 - .30 * vec2(sin(uTime * (.7 + s) + s * 40.), cos(uTime * (.5 + s) + s * 70.)); d.y *= mix(1., .55, uAlarm); float r = (i == 0 ? .075 : .020) * (.6 + s * .7), m = length(d);
    sum += mix(vec3(.45, .66, 1.) * .22, vec3(1., .36, .07) * 1.9, uAlarm) * (i == 0 ? smoothstep(r, r * .7, m) * .10 : smoothstep(r, r * .1, m)) * (.45 + .55 * sin(uTime * (2. + 5. * s) + s * 90.));
  }
  return max(sum, 0.);
}
void main() {
  vec2 p = gl_FragCoord.xy / uSize, e = 1. / uSize, q = p * 2. - 1.; float far = dot(q, q);
  vec2 split = q * far * .0011; vec3 c = vec3(texture(uScene, p + split).r, texture(uScene, p).g, texture(uScene, p - split).b);
  vec3 around = .25 * (texture(uScene, p + vec2(e.x, 0.)).rgb + texture(uScene, p - vec2(e.x, 0.)).rgb + texture(uScene, p + vec2(0., e.y)).rgb + texture(uScene, p - vec2(0., e.y)).rgb);
  c = max(c + clamp((c - around) * .55, -.12 * c - .004, .35 * c + .02), 0.);
  c += texture(uSmall, p).rgb * .16 + texture(uWide, p).rgb * .24 + texture(uStreak, p).rgb * mix(vec3(.35, .6, 1.), uMood, .6) * .30;
  c += sparks((gl_FragCoord.xy - uSize * .5) / uSize.y * 2.) * (.3 + .7 * uPower);
  c = film(c * 1.55); float l = dot(c, vec3(.2126, .7152, .0722));
  c = mix(vec3(l), c, 1.10); c *= mix(vec3(.90, .98, 1.10), vec3(1.05, 1., .94), smoothstep(.0, .55, l));      // cold shadows, warmer light
  c = pow(max(c, 0.), vec3(1. / 2.2)); c = mix(c, c * c * (3. - 2. * c), .30); c *= 1. - .16 * far;
  c += (hash(gl_FragCoord.xy + fract(uTime) * 311.) - .5) * .030 * (1. - .6 * l);
  vec3 page = vec3(.0196, .0275, .0549); float edge = smoothstep(1., .62, pow(pow(abs(q.x), 3.5) + pow(abs(q.y), 3.5) * .92, 1. / 3.5));   // melts into the page
  o = vec4(mix(page, max(c, page * .75), edge * uSeen), 1.);
}`;

// --- surfaces: scratches, stains, grain and chips, made once. Everything repeats without a seam ---
const NOISE = `#version 300 es
precision highp float;
uniform float uLayer; out vec4 o;
float hash(vec3 p) { p = fract(p * .1031); p += dot(p, p.zyx + 31.32); return fract((p.x + p.y) * p.z); }
float value(vec3 p, float n) { vec3 i = floor(p), f = fract(p); f = f * f * f * (f * (f * 6. - 15.) + 10.); float s = 0.; for (int k = 0; k < 8; k++) { vec3 c = vec3(k & 1, (k >> 1) & 1, (k >> 2) & 1), w = mix(1. - f, f, c); s += hash(mod(i + c, n) + n) * w.x * w.y * w.z; } return s; }
float cloud(vec3 p, float n, int m) { float s = 0., a = .5, all = 0.; for (int i = 0; i < m; i++) { s += a * value(p * n, n); all += a; a *= .5; n *= 2.; } return s / all; }
`;
const ROBOT_SMOKE = NOISE + `void main() { vec3 p = vec3(gl_FragCoord.xy, uLayer + .5) / 64.; o = vec4(smoothstep(.2, .8, cloud(p, 4., 4)), smoothstep(.2, .8, cloud(p + .5, 9., 3)), 0., 1.); }`;
const ROBOT_WEAR = NOISE + `
float scratches(vec2 u, float n, float width) {
  vec2 g = u * n, k = floor(g); float s = 0.;
  for (int y = -1; y <= 1; y++) for (int x = -1; x <= 1; x++) for (int i = 0; i < 2; i++) {
    vec3 c = vec3(mod(k + vec2(x, y), n), float(i) + n); float a = hash(c + 3.) * 6.28, l = .25 + .75 * hash(c + 5.), bright = pow(hash(c + 7.), 3.);
    vec2 m = k + vec2(x, y) + vec2(hash(c + 11.), hash(c + 13.)), d = vec2(cos(a), sin(a)) * l * .5, q = g - m + d; float t = clamp(dot(q, d) / dot(d, d) * .5, 0., 1.);
    s = max(s, bright * smoothstep(width * n, 0., length(q - 2. * d * t)) * (1. - abs(t - .5)));
  }
  return s;
}
void main() {
  vec2 u = gl_FragCoord.xy / 1024.; vec3 p = vec3(u, .37);
  float stain = smoothstep(.25, .75, cloud(p, 5., 6)), dots = cloud(p + .3, 128., 2), chips = smoothstep(.22, .78, cloud(p + .6, 22., 5));
  o = vec4(clamp(scratches(u, 6., .0016) + scratches(u + .13, 14., .0011) + .6 * scratches(u + .47, 34., .0009), 0., 1.), stain, dots, chips);
}`;
const ROBOT_BUMP = `#version 300 es
precision highp float; uniform sampler2D uFrom; out vec4 o;
float high(ivec2 p) { vec4 w = texelFetch(uFrom, p & 1023, 0); return w.b * .55 + w.a * .55 + w.g * .5 - w.r * 1.3; }
float cloth(vec2 p) { vec2 t = p / 1024. * 96. * 3.14159; float a = sin(t.x) * sin(t.x), b = sin(t.y) * sin(t.y); return mod(floor(p.x / 1024. * 96.) + floor(p.y / 1024. * 96.), 2.) < 1. ? a * (.6 + .4 * b) : b * (.6 + .4 * a); }
void main() { ivec2 p = ivec2(gl_FragCoord.xy), x = ivec2(1, 0), y = ivec2(0, 1); vec2 f = gl_FragCoord.xy; o = vec4(vec2(high(p - x) - high(p + x), high(p - y) - high(p + y)) * .9 + .5, vec2(cloth(f - vec2(1., 0.)) - cloth(f + vec2(1., 0.)), cloth(f - vec2(0., 1.)) - cloth(f + vec2(0., 1.))) * .8 + .5); }`;
function stencils() {                                  // what is painted on the armour
  const c = document.createElement("canvas"), g = c.getContext("2d");
  c.width = c.height = 512;
  g.fillStyle = "#000"; g.fillRect(0, 0, 512, 512); g.fillStyle = g.strokeStyle = "#fff"; g.textBaseline = "middle"; g.textAlign = "center";
  const word = (text, x, y, size, width) => { g.font = `700 ${size}px Bahnschrift, "DIN Alternate", "Roboto Condensed", Impact, sans-serif`; g.fillText(text, x, y, width); };
  word("G U A R D I A N", 256, 66, 92, 490); word("01", 64, 196, 128, 118);
  word("CMD-01", 384, 176, 66, 240); g.fillRect(270, 214, 228, 6); word("24/7 DEFENCE", 384, 238, 30, 228);
  g.lineWidth = 15; for (const y of [300, 345, 390]) { g.beginPath(); g.moveTo(22, y + 34); g.lineTo(64, y); g.lineTo(106, y + 34); g.stroke(); }
  for (let x = 10, n = 7; x < 118; n = (n * 13 + 5) % 17) { g.fillRect(x, 450, 2 + (n % 4) * 2, 46); x += 6 + (n % 5) * 2; }
  g.lineWidth = 13; g.beginPath(); g.moveTo(192, 292); g.lineTo(242, 312); g.quadraticCurveTo(242, 420, 192, 466); g.quadraticCurveTo(142, 420, 142, 312); g.closePath(); g.stroke(); g.beginPath(); g.arc(192, 370, 20, 0, 7); g.fill();
  let seed = 7; const chance = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const hole = (x, y, r) => { const glow = g.createRadialGradient(x, y, 0, x, y, r); glow.addColorStop(0, "#303030"); glow.addColorStop(0.28, "#383838"); glow.addColorStop(0.4, "#fff"); glow.addColorStop(0.62, "#aaa"); glow.addColorStop(1, "#000"); g.fillStyle = glow; g.beginPath(); for (let i = 0; i < 18; i++) { const a = i / 18 * 6.283, l = r * (0.62 + 0.38 * chance()); g.lineTo(x + Math.cos(a) * l, y + Math.sin(a) * l); } g.fill(); };
  hole(432, 330, 26); hole(474, 398, 15); hole(420, 430, 11);
  g.lineCap = "round"; for (const [x, y, dx, dy, size] of [[404, 292, 78, 58, 3.4], [398, 306, 90, 66, 1.8], [412, 356, 60, 78, 2.6], [440, 282, 52, 30, 1.6], [400, 452, 84, 22, 2.2], [430, 474, 50, 16, 1.4]]) { g.strokeStyle = "#555"; g.lineWidth = size * 2.4; g.beginPath(); g.moveTo(x, y); g.lineTo(x + dx, y + dy); g.stroke(); g.strokeStyle = "#fff"; g.lineWidth = size; g.stroke(); }
  g.fillStyle = g.strokeStyle = "#fff"; // the marks above are damage: impacts and gouges
  g.globalCompositeOperation = "destination-out"; for (const x of [150, 262, 374]) g.fillRect(x, 0, 5, 128); // a stencil has bridges
  g.globalCompositeOperation = "destination-over"; g.fillStyle = "#000"; g.fillRect(0, 0, 512, 512);
  return c;
}

function makeRobot(canvas, ready) {
  const gl = canvas.getContext("webgl2", { alpha: false, antialias: false, powerPreference: "high-performance", failIfMajorPerformanceCaveat: true }); // null without a real graphics card
  if (!gl || !(gl.getExtension("EXT_color_buffer_float") || gl.getExtension("EXT_color_buffer_murkfloat"))) return null;
  gl.clearColor(0.0196, 0.0275, 0.0549, 1); gl.clear(gl.COLOR_BUFFER_BIT); // the colour of the page, until the robot is built
  const later = gl.getExtension("KHR_parallel_shader_compile"), clock = gl.getExtension("EXT_disjoint_timer_query_webgl2");
  const compile = (kind, text) => { const s = gl.createShader(kind); gl.shaderSource(s, text); gl.compileShader(s); return s; };
  const corner = compile(gl.VERTEX_SHADER, ROBOT_SCREEN);
  const make = (text) => {
    const p = gl.createProgram(), s = compile(gl.FRAGMENT_SHADER, text);
    gl.attachShader(p, corner); gl.attachShader(p, s); gl.bindAttribLocation(p, 0, "at"); gl.linkProgram(p);
    return { p, s, at: {} };
  };
  const scene = make(ROBOT_SCENE), haze = make(ROBOT_HAZE), blend = make(ROBOT_MIX), merge = make(ROBOT_MERGE), blur = make(ROBOT_BLUR), finish = make(ROBOT_FINISH), smokeMaker = make(ROBOT_SMOKE), wearMaker = make(ROBOT_WEAR), bumpMaker = make(ROBOT_BUMP);
  const makers = Object.fromEntries(Object.entries(SHAPES).map(([name, s]) => [name, make(SHAPE_TOOLS + s.text.replace(/\}\s*$/, "  oNear = vec4(min(min(o.x, o.y), min(o.z, o.w))); }"))]));
  const programs = [scene, haze, blend, merge, blur, finish, smokeMaker, wearMaker, bumpMaker, ...Object.values(makers)];
  const place = (g, name) => (g.at[name] === undefined ? (g.at[name] = gl.getUniformLocation(g.p, name)) : g.at[name]);
  const FLAT = gl.TEXTURE_2D, DEEP = gl.TEXTURE_3D;
  const settings = (kind, wrap, small = gl.LINEAR) => { for (const [name, value] of [[gl.TEXTURE_MIN_FILTER, small], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, wrap], [gl.TEXTURE_WRAP_T, wrap], [gl.TEXTURE_WRAP_R, wrap]]) if (kind === DEEP || name !== gl.TEXTURE_WRAP_R) gl.texParameteri(kind, name, value); };
  const target = (extra) => ({ t: gl.createTexture(), kind: FLAT, more: extra ? gl.createTexture() : null, f: gl.createFramebuffer(), w: 0, h: 0 });
  const fit = (x, w, h) => {
    if (x.w === w && x.h === h) return false;
    Object.assign(x, { w, h });
    gl.bindFramebuffer(gl.FRAMEBUFFER, x.f);
    [x.t, x.more].filter(Boolean).forEach((t, i) => {
      gl.bindTexture(FLAT, t); gl.texImage2D(FLAT, 0, gl.RGBA16F, w, h, 0, gl.RGBA, gl.HALF_FLOAT, null); settings(FLAT, gl.CLAMP_TO_EDGE);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0 + i, FLAT, t, 0);
    });
    gl.drawBuffers(x.more ? [gl.COLOR_ATTACHMENT0, gl.COLOR_ATTACHMENT1] : [gl.COLOR_ATTACHMENT0]);
    return true;
  };
  const low = target(true), murk = target(), mixed = target(), kept = [target(), target()], small = [target(), target()], wide = [target(), target()], streak = [target(), target()];
  const block = { smoke: { t: gl.createTexture(), kind: DEEP }, ...Object.fromEntries(Object.keys(SHAPES).map((n) => [n, { t: gl.createTexture(), kind: DEEP, more: gl.createTexture() }])) };
  const wear = { t: gl.createTexture(), kind: FLAT }, bump = { t: gl.createTexture(), kind: FLAT }, marks = { t: gl.createTexture(), kind: FLAT }, desk = gl.createFramebuffer();

  // what it should be doing now; the picture follows smoothly
  const want = { mood: [0.22, 0.62, 1], power: 1, think: 0, voice: 0, look: [0, 0], agents: [] };
  const is = { mood: [0.22, 0.62, 1], power: 0, think: 0, voice: 0, jaw: 0, yaw: 0, pitch: 0, roll: 0, look: [0, 0], nod: 0, blink: 1, seen: 0, breath: 0 };
  const agents = Array.from({ length: 6 }, () => ({ size: 0, glow: [0.2, 0.5, 1], busy: 0 }));
  let scale = 0.6, slow = 0, frames = 0, asked = null, shown = "", same = 0, count = 0, last = 0, started = 0, blinkAt = 2, visible = true, working = false, broken = false, touched = 0, was = null, fresh = true;
  const toward = (now, to, speed, dt) => now + (to - now) * (1 - Math.exp(-speed * dt));

  function pose(t, dt) {
    const m = want.think, still = calm.matches ? 0 : 1;
    is.mood = is.mood.map((v, i) => toward(v, want.mood[i], 3, dt));
    is.power = toward(is.power, want.power, 1.6, dt); is.think = toward(is.think, m, 4, dt); is.voice = toward(is.voice, want.voice, 22, dt);
    is.jaw = toward(is.jaw, Math.min(1, want.voice * 1.15), 16, dt); is.seen = toward(is.seen, 1, 1.5, dt);
    is.nod = toward(is.nod, 0, 5, dt); is.breath = 0.008 * Math.sin(t * 1.25) * still;
    const drift = [Math.sin(t * 0.37) * 0.07 + Math.sin(t * 0.83) * 0.03, Math.sin(t * 0.51) * 0.022, Math.sin(t * 0.29) * 0.025].map((v) => v * still);
    const talk = is.voice * still;
    is.yaw = toward(is.yaw, want.look[0] * 0.46 * (1 - m * 0.6) + drift[0] + m * 0.20 * Math.sin(t * 0.9) * still + talk * 0.06 * Math.sin(t * 2.3), 3.2, dt);
    is.pitch = toward(is.pitch, 0.03 + want.look[1] * -0.20 + drift[1] - m * 0.06 + (1 - is.power) * 0.34 + is.nod * 0.10 + talk * 0.03 * Math.sin(t * 3.7), 4.2, dt);
    is.roll = toward(is.roll, drift[2] + m * 0.06 + want.look[0] * -0.04, 3, dt);
    is.look = is.look.map((v, i) => toward(v, want.look[i], 7, dt));
    if (t > blinkAt) blinkAt = t + (Math.random() < 0.2 ? 0.28 : 2 + Math.random() * 4);
    const toBlink = blinkAt - t;
    is.blink = still && toBlink < 0.14 ? Math.abs(toBlink - 0.07) / 0.07 : 1;
    agents.forEach((a, i) => {
      const w = want.agents[i];
      a.size = toward(a.size, w ? 0.098 + 0.014 * w.busy : 0, 4, dt);
      a.busy = toward(a.busy, w ? w.busy : 0, 4, dt);
      if (w) a.glow = a.glow.map((v, n) => toward(v, w.color[n], 4, dt));
    });
  }
  function turn() { // yaw, then pitch, then roll; the shader needs the way back, which is the transposed matrix
    const [cy, sy, cp, sp, cr, sr] = [Math.cos(is.yaw), Math.sin(is.yaw), Math.cos(is.pitch), Math.sin(is.pitch), Math.cos(is.roll), Math.sin(is.roll)];
    return [cy * cr + sy * sp * sr, -cy * sr + sy * sp * cr, sy * cp, cp * sr, cp * cr, -sp, -sy * cr + cy * sp * sr, sy * sr + cy * sp * cr, cy * cp];
  }
  function camera(t) { // held by hand, a little below the eyes
    const s = calm.matches ? 0 : 1, eye = [0.24 * Math.sin(t * 0.17) * s + 0.006 * Math.sin(t * 1.9) * s, -0.16 + 0.035 * Math.sin(t * 0.23) * s + 0.004 * Math.sin(t * 2.7) * s, 4.12], to = [0, 0.085, 0];
    const unit = (v) => { const l = Math.hypot(...v); return v.map((x) => x / l); }, cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
    const ahead = unit(to.map((v, i) => v - eye[i])), right = unit(cross(ahead, [0.006 * Math.sin(t * 0.31) * s, 1, 0]));
    return { eye, view: [...right, ...cross(right, ahead), ...ahead] };
  }
  function pass(g, to, textures) {
    gl.useProgram(g.p);
    gl.bindFramebuffer(gl.FRAMEBUFFER, to ? to.f : null);
    gl.viewport(0, 0, to ? to.w : canvas.width, to ? to.h : canvas.height);
    textures.forEach(([name, x, more], i) => { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(FLAT, null); gl.bindTexture(DEEP, null); gl.bindTexture(x.kind, more ? x.more : x.t); gl.uniform1i(place(g, name), i); });
  }
  const paintIt = () => gl.drawArrays(gl.TRIANGLES, 0, 3);
  function soften(from, to, bright, stretch = [1, 1]) { // first sideways, then up and down
    for (const [a, b, step, cut] of [[from, to[0], [stretch[0] / to[0].w, 0], bright], [to[0], to[1], [0, stretch[1] / to[1].h], 0]]) {
      pass(blur, b, [["uFrom", a]]);
      gl.uniform2f(place(blur, "uStep"), ...step); gl.uniform2f(place(blur, "uTo"), b.w, b.h); gl.uniform1f(place(blur, "uBright"), cut);
      paintIt();
    }
  }
  const half = (n, base) => { let f = 1, r = 0; for (let i = n; i > 0; i = Math.floor(i / base)) { f /= base; r += f * (i % base); } return r; };
  function draw(ms) {
    const t = calm.matches ? 20 : (ms - started) / 1000, dt = Math.min(0.1, (ms - last) / 1000), css = canvas.getBoundingClientRect(), dense = Math.min(devicePixelRatio || 1, 1.5);
    const width = Math.max(2, Math.round(css.width * dense)), height = Math.max(2, Math.round(css.height * dense));
    if (canvas.width !== width || canvas.height !== height) { canvas.width = width; canvas.height = height; }
    const w = Math.max(2, Math.round(width * scale)), h = Math.max(2, Math.round(height * scale));
    fit(low, w, h); fit(mixed, w, h); fit(murk, (w + 1) >> 1, (h + 1) >> 1);
    for (const x of kept) fresh = fit(x, width, height) || fresh;
    for (const x of small) fit(x, Math.max(2, width >> 2), Math.max(2, height >> 2));
    for (const x of wide) fit(x, Math.max(2, width >> 4), Math.max(2, height >> 4));
    for (const x of streak) fit(x, Math.max(2, width >> 4), Math.max(2, height >> 2));
    pose((ms - started) / 1000, dt);
    const many = Math.max(1, want.agents.length), where = [], glow = [], seen = camera(t), jitter = [half(count % 16 + 1, 2) - 0.5, half(count % 16 + 1, 3) - 0.5];
    agents.forEach((a, i) => {
      const angle = Math.PI * (0.07 + 0.86 * (many === 1 ? 0.5 : i / (many - 1))), bob = calm.matches ? 0 : Math.sin(t * 1.1 + i * 1.9) * 0.020, side = -Math.cos(angle);
      where.push(side * Math.min(1.06, 0.88 * w / h), 0.30 + Math.sin(angle) * 0.60 + bob, -0.10 + 0.25 * a.busy, Math.max(a.size, 0.001)); glow.push(...a.glow, 0.08 + 0.92 * a.busy * (0.75 + 0.25 * Math.sin(t * 6 + i)));
    });
    const now = { head: turn(), breath: is.breath, where, ...seen }; was = was || now;
    const alarm = Math.max(0, Math.min(1, (is.mood[0] - is.mood[2] + 0.2) / 0.9)), slim = [["uHeadN", block.head, true], ["uJawN", block.jaw, true], ["uBodyN", block.body, true], ["uSmoke", block.smoke]];
    const tell = (g) => {
      gl.uniform2f(place(g, "uSize"), w, h); gl.uniform2f(place(g, "uJitter"), ...jitter); gl.uniform2f(place(g, "uLook"), ...is.look);
      for (const [name, v] of [["uTime", t], ["uFrame", count % 1024], ["uJaw", is.jaw], ["uVoice", is.voice], ["uBlink", is.blink], ["uBreath", now.breath], ["uBreathWas", was.breath], ["uThink", is.think], ["uPower", is.power], ["uAlarm", alarm]]) gl.uniform1f(place(g, name), v);
      for (const [name, v] of [["uHead", now.head], ["uHeadWas", was.head], ["uView", now.view], ["uViewWas", was.view]]) gl.uniformMatrix3fv(place(g, name), false, v);
      gl.uniform3f(place(g, "uEye"), ...now.eye); gl.uniform3f(place(g, "uEyeWas"), ...was.eye); gl.uniform3f(place(g, "uMood"), ...is.mood);
      gl.uniform4fv(place(g, "uAgents"), where); gl.uniform4fv(place(g, "uAgentsWas"), was.where); gl.uniform4fv(place(g, "uGlow"), glow);
    };
    pass(scene, low, [["uHeadV", block.head], ["uJawV", block.jaw], ["uBodyV", block.body], ["uDroneV", block.drone], ...slim, ["uWear", wear], ["uBump", bump], ["uMarks", marks]]);
    tell(scene);
    const time = clock && !asked && count % 6 === 5 ? gl.createQuery() : null;
    if (time) gl.beginQuery(clock.TIME_ELAPSED_EXT, time);
    paintIt();
    if (time) { gl.endQuery(clock.TIME_ELAPSED_EXT); asked = time; }
    pass(haze, murk, [...slim, ["uMove", low, true]]); tell(haze); paintIt();
    pass(blend, mixed, [["uNow", low], ["uMove", low, true], ["uHaze", murk]]); gl.uniform2f(place(blend, "uLow"), w, h); gl.uniform1f(place(blend, "uFrame"), count % 1024); paintIt();
    const [to, from] = count % 2 ? kept : [kept[1], kept[0]];
    pass(merge, to, [["uNow", mixed], ["uMove", low, true], ["uPast", from]]);
    gl.uniform2f(place(merge, "uLow"), w, h); gl.uniform2f(place(merge, "uOut"), width, height); gl.uniform2f(place(merge, "uJitter"), ...jitter); gl.uniform1f(place(merge, "uFresh"), fresh ? 1 : 0);
    paintIt();
    soften(to, small, 0.9);
    soften(small[1], wide, 0.0, [1.3, 1.3]);
    soften(small[1], streak, 0.5, [2.2, 0.35]);
    pass(finish, null, [["uScene", to], ["uSmall", small[1]], ["uWide", wide[1]], ["uStreak", streak[1]]]);
    gl.uniform2f(place(finish, "uSize"), width, height); gl.uniform3f(place(finish, "uMood"), ...is.mood);
    for (const [name, v] of [["uTime", t], ["uSeen", is.seen], ["uAlarm", alarm], ["uPower", is.power]]) gl.uniform1f(place(finish, name), v);
    paintIt();
    was = now; fresh = false; count++;
  }
  function pace(gap) { // a slow graphics card gets fewer points instead of a stuttering robot, a fast one gets more
    let took = 0;
    if (asked && gl.getQueryParameter(asked, gl.QUERY_RESULT_AVAILABLE)) {
      if (!gl.getParameter(clock.GPU_DISJOINT_EXT)) took = gl.getQueryParameter(asked, gl.QUERY_RESULT) / 1e6;
      gl.deleteQuery(asked); asked = null;
    } else if (!clock && gap < 200) took = gap * 0.6; // a longer gap only means that the browser was busy with something else
    if (!took) return;
    slow = slow ? slow * 0.7 + took * 0.3 : took;
    if (++frames < 5) return;
    const better = Math.max(0.36, Math.min(0.9, scale * Math.max(0.8, Math.min(1.08, Math.sqrt(BUDGET / slow)))));
    if (Math.abs(better / scale - 1) > 0.05) { slow *= (better / scale) ** 2; scale = better; frames = 0; }
  }
  function frame(ms) {
    if (broken) return;
    requestAnimationFrame(frame);
    if (!visible || document.hidden) { last = ms; frames = 0; return; }
    const lively = want.voice > 0 || want.think > 0 || is.seen < 0.98;
    const cost = slow || 8, gap = calm.matches && count > 40 ? 250 : lively ? Math.max(14, cost * 2.1) : ms - touched < 60000 ? Math.max(20, cost * 2.7) : Math.max(33, cost * 4);
    if (calm.matches && count > 40) { // a still picture for people who asked for less movement: only drawn again when something has changed
      const now = JSON.stringify([want, canvas.clientWidth, canvas.clientHeight]);
      if (now !== shown) { shown = now; same = 0; }
      if (same > 16) { last = ms; return; }
    }
    if (ms - last < gap) return; // the graphics card always gets a break, and a longer one when nothing is going on
    pace(ms - last);
    draw(ms);
    same++;
    last = ms;
  }

  // --- done once: measure the armour into blocks, make the surfaces ---
  function* prepare() {
    const layer = (x, i, w, h) => { gl.bindFramebuffer(gl.FRAMEBUFFER, desk); gl.framebufferTextureLayer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, x.t, 0, i); if (x.more) gl.framebufferTextureLayer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT1, x.more, 0, i); gl.drawBuffers(x.more ? [gl.COLOR_ATTACHMENT0, gl.COLOR_ATTACHMENT1] : [gl.COLOR_ATTACHMENT0]); gl.viewport(0, 0, w, h); };
    for (const [name, s] of Object.entries(SHAPES)) {
      const [w, h, deep] = s.count, g = makers[name];
      for (const [t, kind] of [[block[name].t, gl.RGBA16F], [block[name].more, gl.R16F]]) { gl.bindTexture(DEEP, t); gl.texStorage3D(DEEP, 1, kind, w, h, deep); settings(DEEP, gl.CLAMP_TO_EDGE); }
      for (let i = 0; i < deep; i++) {
        gl.useProgram(g.p); gl.uniform3f(place(g, "uFrom"), ...s.from); gl.uniform1f(place(g, "uCell"), s.cell); gl.uniform1f(place(g, "uLayer"), i);
        layer(block[name], i, w, h);
        if (!i && gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) throw new Error("this graphics card cannot draw into 3D blocks");
        paintIt();
        if (i % 24 === 23) yield;
      }
      yield;
    }
    gl.bindFramebuffer(gl.FRAMEBUFFER, desk); gl.framebufferTextureLayer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT1, null, 0, 0);
    gl.bindTexture(DEEP, block.smoke.t); gl.texStorage3D(DEEP, 1, gl.RGBA8, 64, 64, 64); settings(DEEP, gl.REPEAT);
    for (let i = 0; i < 64; i++) { gl.useProgram(smokeMaker.p); gl.uniform1f(place(smokeMaker, "uLayer"), i); layer(block.smoke, i, 64, 64); paintIt(); }
    yield;
    for (const [x, g, from] of [[wear, wearMaker, null], [bump, bumpMaker, wear]]) {
      gl.activeTexture(gl.TEXTURE0); gl.bindTexture(DEEP, null); gl.bindTexture(FLAT, x.t); gl.texStorage2D(FLAT, 11, gl.RGBA8, 1024, 1024); settings(FLAT, gl.REPEAT, gl.LINEAR_MIPMAP_LINEAR);
      gl.bindFramebuffer(gl.FRAMEBUFFER, desk); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, FLAT, x.t, 0); gl.viewport(0, 0, 1024, 1024);
      gl.useProgram(g.p); gl.bindTexture(FLAT, from && from.t); if (from) gl.uniform1i(place(g, "uFrom"), 0);
      paintIt();
      gl.bindTexture(FLAT, x.t); gl.generateMipmap(FLAT);
      yield;
    }
    gl.bindTexture(FLAT, marks.t); gl.texImage2D(FLAT, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, stencils()); settings(FLAT, gl.CLAMP_TO_EDGE, gl.LINEAR_MIPMAP_LINEAR); gl.generateMipmap(FLAT);
    gl.deleteFramebuffer(desk);
  }
  function fail(why) { console.warn("the robot cannot be drawn:", why); broken = true; ready(false); }
  function begin() {
    if (later && !programs.every((g) => gl.getProgramParameter(g.p, later.COMPLETION_STATUS_KHR))) return setTimeout(begin, 60);
    const wrong = programs.find((g) => !gl.getProgramParameter(g.p, gl.LINK_STATUS));
    if (wrong) return fail(`${gl.getProgramInfoLog(wrong.p)} ${gl.getShaderInfoLog(wrong.s)}`);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    const work = prepare();
    const go = () => {
      try { if (!work.next().done) return void setTimeout(go, 4); } catch (error) { return fail(error.message); }
      working = true; started = last = performance.now();
      ready(true);
      requestAnimationFrame(frame);
    };
    go();
  }
  canvas.addEventListener("webglcontextlost", () => { broken = true; if (working) ready(false); });
  for (const sign of ["pointermove", "keydown", "scroll"]) addEventListener(sign, () => { touched = performance.now(); }, { passive: true });
  new IntersectionObserver(([seen]) => { visible = seen.isIntersecting; }).observe(canvas);
  setTimeout(begin, 30);
  return { want, nod: (much = 1) => { is.nod = much; }, info: () => ({ scale, slow: Math.round(slow), working, broken, count }) };
}
