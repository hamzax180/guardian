"use strict";
// The Commander's armour as formulas: every point in space knows how far it is from the nearest surface, once per material.
// The graphics card works this out one time, when the page opens, and keeps it as a block of numbers. So the detail costs nothing later.
// The four numbers are: painted armour, bare metal, cloth and rubber, glass. x is never negative, because left and right are the same.
const SHAPE_TOOLS = `#version 300 es
precision highp float;
uniform vec3 uFrom; uniform float uCell, uLayer; layout(location = 0) out vec4 o; layout(location = 1) out vec4 oNear;
float smin(float a, float b, float k) { float h = max(k - abs(a - b), 0.) / k; return min(a, b) - h * h * k * .25; }
float smax(float a, float b, float k) { return -smin(-a, -b, k); }
float ell(vec3 p, vec3 r) { float a = length(p / r), b = length(p / (r * r)); return a * (a - 1.) / max(b, 1e-4); }
float box2(vec2 p, vec2 b, float r) { vec2 q = abs(p) - b + r; return length(max(q, 0.)) + min(max(q.x, q.y), 0.) - r; }
float box3(vec3 p, vec3 b, float r) { vec3 q = abs(p) - b + r; return length(max(q, 0.)) + min(max(q.x, max(q.y, q.z)), 0.) - r; }
float cut3(vec3 p, vec3 b, float c) { vec3 q = abs(p) - b; return max(max(q.x, max(q.y, q.z)), .7071 * max(max(q.x + q.y, q.y + q.z), q.x + q.z) + .7071 * c); }   // a block with bevelled edges
float rod(vec3 p, vec3 a, vec3 b, float r) { vec3 d = b - a; return length(p - a - d * clamp(dot(p - a, d) / dot(d, d), 0., 1.)) - r; }
float can(float side, float along, float r, float h, float e) { vec2 d = vec2(side - r, abs(along) - h) + e; return min(max(d.x, d.y), 0.) + length(max(d, 0.)) - e; }
float line(float d, float width, float depth) { return depth * smoothstep(width, width * .3, abs(d)); }
vec2 spin(vec2 p, float a) { float c = cos(a), s = sin(a); return vec2(c * p.x - s * p.y, s * p.x + c * p.y); }
float facets(vec3 h) {                                              // the angular plates of the face
  float d = ell(h - vec3(0., -.03, -.02), vec3(.345, .47, .47)), k = .014;
  d = smax(d, dot(h, vec3(.342, 0., .940)) - .402, k); d = smax(d, dot(h, vec3(.816, -.10, .569)) - .388, k);
  d = smax(d, dot(h, vec3(.60, -.64, .48)) - .446, k); d = smax(d, dot(h, vec3(0., -.78, .625)) - .525, k);
  return smax(d, -h.y - .440, k);
}
float jawLine(float x) { return x < .125 ? -.150 : -.215 + .35 * (x - .125); }
`;
const SHAPES = {
  head: { from: [0, -0.5, -0.62], to: [0.6, 0.72, 0.68], cell: 0.0056, text: `
void main() {
  vec3 h = uFrom + vec3(gl_FragCoord.xy - .5, uLayer) * uCell; float x = h.x, paint, metal, soft, glass;
  float face = facets(h);
  float top = min(.088 + .16 * x, .134), low = x < .07 ? mix(.034, -.040, x / .07) : mix(-.040, .020, (x - .07) / .25);
  float slit = max(max(h.y - top, low - h.y) * .96, x - .338), front = .05 - h.z;
  // --- the face: a base plate, a heavy brow and cheek plates on top of it, a dark slit for the eyes
  paint = max(max(face, -max(slit, front)), jawLine(x) + .010 - h.y);
  paint = min(paint, smax(max(face - .024, front), max(top + .010 - h.y - .0, h.y - .175) , .010));
  float cheek = max(max(h.y - low + .030, .110 - x * .9 - h.y * .22 - .02), jawLine(x) + .020 - h.y);
  paint = min(paint, smax(face - .013 + line(h.y + .085 + (x - .2) * .55, .008, .010), cheek, .010));
  metal = max(max(face - .007, abs(slit - .003) - .008), front);
  metal = min(metal, max(face + .046, -h.y - .20));
  metal = min(metal, max(max(face - .020, length(vec2(x - .262, h.y + .045)) - .013), front));             // a bolt in each cheek
  glass = max(max(face + .030, slit - .004), front);
  // --- the helmet: a cut combat shell with raised plates, rails and a mount for night vision
  float e = ell(h - vec3(0., .135, -.05), vec3(.432, .395, .505));
  e = smax(e, dot(h, vec3(.72, .69, 0.)) - .488, .03); e = smax(e, dot(h, vec3(0., .42, .907)) - .476, .03); e = smax(e, dot(h, vec3(.62, .30, .725)) - .478, .025);
  float rim = h.z > -.15 ? .158 : mix(.158, -.150, smoothstep(-.15, -.33, h.z));
  float seam = line(x - .165 - .10 * h.z, .009, .011) * step(.24, h.y) + line(h.z + .115 - .3 * (h.y - .3), .009, .011) * step(.17, x);
  paint = min(paint, smax(e + seam, rim - h.y, .008));
  paint = min(paint, smax(e - .017, max(max(x - .060 - .04 * max(h.z, 0.), .30 - h.y), abs(h.z + .02) - .33), .012));                 // ridge
  paint = min(paint, smax(e - .013, max(box2(vec2(h.z + .245, h.y - .315), vec2(.095, .070), .02), .17 - x), .010));                  // side plates
  paint = min(paint, smax(e - .013, max(box2(vec2(h.z - .070, h.y - .340), vec2(.120, .050), .02), .20 - x), .010));
  soft = max(abs(e + .003) - .015, abs(h.y - rim) * .8 - .011);
  float rail = max(max(e - .026, -e - .004), box2(vec2(h.z + .005, h.y - .222), vec2(.215, .025), .008));
  rail = max(rail, -max(abs(h.y - .222) - .012, abs(mod(h.z + .02, .048) - .024) - .013));
  metal = min(metal, max(rail, .2 - x));
  for (int i = 0; i < 5; i++) {
    vec3 c = i == 0 ? vec3(.315, .400, .135) : i == 1 ? vec3(.40, .245, .250) : i == 2 ? vec3(.335, .390, -.255) : i == 3 ? vec3(.385, .05, -.300) : vec3(.215, .235, .420);
    metal = min(metal, max(e - .019, length(h - c) - .017));
  }
  float mount = max(e - .036, max(box2(vec2(x, h.y - .300), vec2(.054, .064), .012), .1 - h.z));
  metal = min(metal, max(mount, -max(e * -1. + .016, box2(vec2(x, h.y - .300), vec2(.026, .036), .008))));
  // --- night vision, folded up: four tubes on a bridge
  vec3 v = h - vec3(0., .470, .455); v.yz = spin(v.yz, -.62);
  metal = min(metal, min(cut3(v - vec3(0., -.075, -.02), vec3(.030, .085, .026), .012), cut3(v - vec3(0., .010, .012), vec3(.205, .021, .024), .012)));
  for (int i = 0; i < 2; i++) {
    vec3 t = v - vec3(i == 0 ? .056 : .158, .018, .035); if (i == 1) t.xz = spin(t.xz, .26);
    float r = length(t.xy);
    paint = min(paint, can(r, t.z - .035, .043, .070, .008) + line(t.z - .060, .007, .006) + line(t.z - .020, .007, .006));
    metal = min(metal, max(can(r, t.z - .110, .047, .020, .006), .036 - r));
    glass = min(glass, can(r, t.z - .100, .038, .012, .004));
    soft = min(soft, can(r, t.z + .055, .037, .026, .010));
  }
  // --- headset
  vec3 q = h - vec3(.392, -.020, -.075); float cup = box2(q.yz, vec2(.112, .088), .070);
  paint = min(paint, smax(max(cup, abs(q.x) - .046), max(q.x + cup * .55 - .030, -1.), .010) + line(cup + .026, .008, .010) * step(0., q.x));
  soft = min(soft, max(cup - .010, abs(q.x + .052) - .022));
  metal = min(metal, can(length(q.yz), q.x - .040, .040, .018, .005) + line(length(q.yz) - .022, .006, .008));
  metal = min(metal, rod(h, vec3(.420, .080, -.095), vec3(.432, .215, -.085), .011)); metal = min(metal, rod(h, vec3(.420, .080, -.055), vec3(.432, .215, -.065), .011));
  soft = min(soft, max(rod(h, vec3(.30, -.18, .05), vec3(.21, -.46, -.10), .036) + .005 * sin(h.y * 190.), -1.));                       // hoses to the neck
  o = min(vec4(paint, metal, soft, glass), .3);
}` },
  jaw: { from: [0, -0.52, -0.1], to: [0.34, -0.1, 0.5], cell: 0.0056, text: `
void main() {
  vec3 h = uFrom + vec3(gl_FragCoord.xy - .5, uLayer) * uCell; float x = h.x, face = facets(h), under = h.y - jawLine(x);
  float paint = max(max(face - .003 + line(x - .165 - .3 * (h.y + .3), .008, .010), under), -.09 - h.z), metal = max(face + .018, under + .004), soft = 1., glass;
  vec3 m = h - vec3(0., -.272, .330); m.yz = spin(m.yz, .10);
  float block = cut3(m, vec3(.112, .098, .082), .042);                                                                        // the mask over the mouth
  block = max(block, -box3(m - vec3(0., .012, .090), vec3(.082, .034, .030), .006));
  block = max(block, -max(abs(abs(m.y + .064) - .012) - .0055, max(x - .060, .055 - m.z)));
  metal = min(metal, block);
  for (int i = 0; i < 4; i++) metal = min(metal, box3(m - vec3(.0125 + .0225 * float(i), .012, .073), vec3(.0042, .036, .010), .002));   // bars in front of the light
  glass = box3(m - vec3(0., .012, .058), vec3(.080, .033, .008), .003);
  paint = min(paint, max(cut3(m - vec3(0., .085, .012), vec3(.090, .022, .074), .018), -1.));
  vec3 f = h - vec3(.176, -.292, .262), way = normalize(vec3(.72, -.16, .675)); float along = dot(f, way), r = length(f - way * along);     // a filter on each side
  paint = min(paint, can(r, along, .064, .040, .010) + line(r - .046, .007, .009) * step(0., along));
  metal = min(metal, max(can(r, along - .030, .036, .018, .004), -max(abs(abs(dot(f, vec3(0., 1., 0.))) - .012) - .005, .034 - along)));
  soft = min(soft, can(r, along + .030, .070, .012, .008));
  metal = min(metal, max(face - .012, length(vec2(x - .215, h.y + .235)) - .012));
  o = min(vec4(paint, metal, soft, glass), .3);
}` },
  body: { from: [0, -1.5, -0.66], to: [1.2, 0.3, 0.52], cell: 0.0082, text: `
void main() {
  vec3 b = uFrom + vec3(gl_FragCoord.xy - .5, uLayer) * uCell; float x = b.x, paint, metal, soft, glass;
  float bent = b.z + x * x * .42;                                    // the chest is curved, so what lies on it is, too
  // --- neck: ribbed rubber, pistons and cables, with a throat guard
  soft = max(length(vec2(x, b.z + .055)) - .142 - .010 * abs(sin(b.y * 58.)), b.y - .24) * .8;
  metal = min(rod(b, vec3(.155, -.32, .080), vec3(.150, .20, .030), .021), rod(b, vec3(.180, -.34, .045), vec3(.158, -.04, .062), .036) + line(b.y + .10, .012, .008));
  metal = min(metal, rod(b, vec3(.13, -.30, -.17), vec3(.12, .20, -.15), .030));
  vec3 g = b - vec3(0., -.085, .120); g.yz = spin(g.yz, .22);
  paint = cut3(g, vec3(.074, .105, .034), .028) + line(g.y - .030, .010, .010) + line(g.y + .030, .010, .010);
  // --- padded collar with plates
  float ring = length(vec2(x * .84, b.z + .075)), rise = -.150 - .235 * smoothstep(-.10, .26, b.z);
  float collar = smax(abs(ring - .298 - .14 * (b.y + .22)) - .030, max(b.y - rise, -.44 - b.y), .03);
  soft = min(soft, collar + line(b.y + .245 + .16 * smoothstep(-.1, .26, b.z), .010, .008));
  paint = min(paint, smax(collar - .020, max(max(b.y - rise + .030, -b.y - .345), box2(vec2(b.z + .06, 0.), vec2(.150, 1.), .01)), .012));
  // --- body suit, plate carrier, straps, pouches
  float torso = smin(ell(b - vec3(0., -1.02, -.06), vec3(.64, .72, .345)), ell(vec3(sqrt(x * x + .004), b.yz) - vec3(.27, -.47, -.10), vec3(.42, .195, .225)), .22); torso = smin(torso, rod(vec3(x, b.yz), vec3(.10, -.10, -.10), vec3(.52, -.36, -.10), .105), .10);
  soft = min(soft, torso + .010 * sin(b.y * 23. + 2.4 * sin(x * 7. + b.y * 3.)) * smoothstep(-.35, -.6, b.y) + .006 * sin(x * 31. - b.y * 17.));       // a shirt with folds
  float corner = x * .62 + b.y * .785 + .205;
  float vest = smax(box3(vec3(x, b.y + .86, bent - .205), vec3(.420, .43, .115), .040), corner - .030, .03);
  soft = min(soft, vest + line(b.y + .925, .010, .010));
  soft = min(soft, smax(torso - .034, max(abs(b.y + 1.06) - .19, .20 - x), .02) + line(abs(b.y + 1.06) - .065, .010, .010));
  float strap = smax(torso - .034, max(abs(x - .245) - .070, -b.y - .60), .015);
  soft = min(soft, strap);
  paint = min(paint, smax(torso - .054, max(abs(x - .245) - .056, abs(b.z - .0) - .115), .012));
  metal = min(metal, max(max(torso - .056, max(box2(vec2(x - .245, b.y + .462), vec2(.052, .028), .008), -box2(vec2(x - .245, b.y + .462), vec2(.034, .012), .004))), -b.z));
  float plate = box3(vec3(x, b.y + .665, bent - .322), vec3(.290, .180, .034), .006);
  plate = smax(plate, corner + .040, .012); plate = smax(plate, .7071 * (x - b.y) - .742, .012); plate = smax(plate, .55 * (bent - .356) + .55 * (abs(b.y + .665) - .165), .006);
  plate += line(x - .150 - .5 * max(0., b.y + .60), .010, .014) + line(b.y + .745 + .35 * max(0., x - .15), .010, .014) * step(.15, x);
  float hub = length(vec2(x, b.y + .665));
  paint = min(paint, max(plate, .118 - hub));
  metal = min(metal, max(plate + .022, -1.));
  metal = min(metal, max(can(hub, bent - .345, .112, .034, .008), .078 - hub) + line(hub - .096, .006, .008));
  for (int i = 0; i < 3; i++) { float a = .52 + 1.047 * float(i); metal = min(metal, can(length(vec2(x, b.y + .665) - .096 * vec2(cos(a - 1.05), sin(a - 1.05))), bent - .372, .010, .012, .003)); }
  glass = can(hub, bent - .338, .080, .022, .006);
  paint = min(paint, cut3(vec3(x, b.y + .895, bent - .330), vec3(.215, .026, .026), .012));
  metal = min(metal, max(plate - .010, length(vec2(x - .245, b.y + .640)) - .013)); metal = min(metal, max(plate - .010, length(vec2(x - .215, b.y + .800)) - .013));
  float n = x - .200 * step(.100, x);
  float pouch = min(box3(vec3(n, b.y + 1.105, bent - .372), vec3(.087, .165, .060), .024), box3(vec3(n, b.y + .985, bent - .383), vec3(.092, .062, .062), .014));
  soft = min(soft, pouch); metal = min(metal, box3(vec3(n, b.y + 1.030, bent - .444), vec3(.018, .016, .010), .004));
  // --- shoulders: layered plates over a joint
  vec3 a = b - vec3(.770, -.480, -.050);
  float dome = ell(a, vec3(.345, .325, .350));
  dome = smax(dome, dot(a, vec3(.70, .62, .354)) - .258, .007); dome = smax(dome, dot(a, vec3(.80, .10, .592)) - .262, .007);
  dome = smax(dome, dot(a, vec3(.24, .935, .26)) - .238, .007); dome = smax(dome, dot(a, vec3(.05, .38, .924)) - .262, .007); dome = smax(dome, dot(a, vec3(.12, -.35, .929)) - .270, .007);
  float s = a.y * .92 - a.x * .40;
  paint = min(paint, smax(dome + line(a.x + .150, .008, .010) * step(0., a.z), -s - .002, .008));
  paint = min(paint, smax(dome - .016, max(max(abs(a.z) - .080, .045 - s), -.06 - a.x), .008) + line(abs(a.z) - .052, .008, .008));
  paint = min(paint, smax(dome + .016, max(s - .014, -s - .112), .008));
  paint = min(paint, smax(dome + .034, max(s + .100, -s - .215), .008));
  metal = min(metal, max(dome + .066, -a.y - .24));
  for (int i = 0; i < 3; i++) metal = min(metal, max(dome + .016 * float(i) - .010, length(vec2(s + (i == 0 ? -.028 : i == 1 ? .056 : .140), a.z - .150)) - .013));
  // --- arms
  float arm = rod(b, vec3(.835, -.70, -.05), vec3(.920, -1.60, .0), .122); metal = min(metal, arm);
  float yy = b.y + 1.16, axis = length(b.xz - vec2(.880, -.03) - (b.y + .78) * vec2(-.09, -.06));
  paint = min(paint, smax(smax(axis - .182, abs(yy) - .20, .012), .08 - (b.x - .80) - b.z * .6, .012) + line(yy - .06, .010, .012));
  soft = min(soft, max(abs(axis - .138) - .014, abs(b.y + .895) - .034));
  metal = min(metal, min(rod(b, vec3(.745, -.66, .095), vec3(.800, -1.10, .130), .021), rod(b, vec3(.775, -.92, .118), vec3(.830, -1.50, .150), .036)));
  // --- cables over the shoulder, and the power pack behind it
  metal = min(metal, rod(b, vec3(.16, -.21, -.07), vec3(.62, -.37, -.09), .046));
  soft = min(soft, rod(b, vec3(.17, -.17, .0), vec3(.60, -.33, .02), .024) + .004 * sin(x * 210.)); soft = min(soft, rod(b, vec3(.15, -.13, -.09), vec3(.58, -.29, -.10), .020));
  float pack = cut3(b - vec3(0., -.46, -.480), vec3(.460, .400, .140), .070) + line(x - .235, .012, .014) + line(b.y + .175, .012, .014);
  paint = min(paint, pack);
  float stack = length(b.xz - vec2(.350, -.485));
  metal = min(metal, max(can(stack, b.y + .020, .062, .125, .008), .046 - stack) + line(abs(b.y - .015) - .030, .010, .008));
  metal = min(metal, max(pack - .012, box2(vec2(x - .120, b.y + .120), vec2(.070, .030), .01)));
  o = min(vec4(paint, metal, soft, glass), .3);
}` },
  drone: { from: [0, -0.5, -1.05], to: [1.15, 0.5, 1.05], cell: 0.021, text: `
void main() {
  vec3 d = uFrom + vec3(gl_FragCoord.xy - .5, uLayer) * uCell;
  float paint = cut3(d, vec3(.33, .19, .44), .12) + line(d.x - .17, .03, .03) * step(0., d.y), eye = length(d.xy + vec2(0., .02));
  float metal = max(can(eye, d.z - .44, .20, .10, .03), .13 - eye), glass = can(eye, d.z - .42, .145, .09, .02), soft = 1.;
  vec3 a = vec3(d.x - .73, d.y - .10, abs(d.z) - .56); float r = length(a.xz);
  metal = min(metal, rod(vec3(d.xy, abs(d.z)), vec3(.24, .06, .20), vec3(.73, .08, .56), .050));
  paint = min(paint, box2(vec2(r - .345, a.y), vec2(.035, .085), .02));
  metal = min(metal, min(can(r, a.y, .075, .09, .02), max(abs(a.y - .02) - .014, max(r - .32, min(abs(a.x), abs(a.z)) - .030))));
  soft = min(soft, rod(d, vec3(.16, -.20, -.30), vec3(.20, -.40, .30), .030));
  o = min(vec4(paint, metal, soft, glass), .5);
}` },
};
