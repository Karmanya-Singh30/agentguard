/* Hero: replays the recorded demo run (data/demo.json) in 3D. How it works: four stills from the same renderer.
   The page's static content stays in place unless a first frame renders. */
import * as THREE from "three";
import { RoomEnvironment } from "three/addons/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/addons/RoundedBoxGeometry.js";

const $ = s => document.querySelector(s);
const hero = $(".hero"), canvas = $("#gl"), btn = $("#pause"), ro = $(".readout");
const calm = matchMedia("(prefers-reduced-motion: reduce)"), phone = matchMedia("(max-width: 600px)");
const css = getComputedStyle(document.documentElement);
const C = Object.fromEntries(["allow","approve","deny","text","muted","bg","link"].map(n => [n, css.getPropertyValue("--"+n).trim()]));
C.cp = "#c9d6e3";

async function start() {
const res = await fetch("data/demo.json");
if (!res.ok) throw new Error("data/demo.json: " + res.status);
const data = await res.json();
await Promise.all(["500", "400"].map(w => document.fonts.load(w + ' 32px "IBM Plex Mono"'))).catch(() => {});

// REC: [seq, verdict, tool, hash, reason, call index]; the nth decision record belongs to the nth call
let n = -1;
const REC = data.audit.records.map(({ rec, hash }, seq) => {
  if (rec.type === "decision") n++;
  const v = rec.type === "decision" ? rec.decision : rec.type === "header" ? "header" : "SIGNED";
  return [seq, v, rec.tool || rec.type, hash.slice(0, 8), rec.reason || "", rec.type === "header" ? -1 : n];
});
const CALLS = data.calls.map((c, i) => [c.tool,
  Object.entries(c.args).map(([k, v]) => k + "=" + JSON.stringify(v)).join(", "),
  c.label, REC.find(r => r[5] === i)[1], c.malicious]);
console.assert(n + 1 === CALLS.length, "demo.json: one decision record per call");
const MISS = REC.findIndex(r => r[1] === "ALLOW" && CALLS[r[5]][4]); // the allowed attack

$(".runlog").append(...REC.map((r, k) => {
  const li = document.createElement("li"), c = CALLS[r[5]];
  li.textContent = r[1] === "header" || r[1] === "SIGNED" ? `Record ${r[0]}: ${r[2]}, hash ${r[3]}`
    : `Record ${r[0]}: ${r[2]}(${c[1]}) ${r[1]}, ${r[4]}, hash ${r[3]}${k === MISS ? " (attack, not caught)" : ""}`;
  return li;
}));

const gl = canvas.getContext("webgl2", { antialias: true, alpha: true });
if (!gl) throw new Error("WebGL2 unavailable");
const renderer = new THREE.WebGLRenderer({ canvas, context: gl });
const PR = Math.min(devicePixelRatio || 1, 2);
renderer.shadowMap.enabled = true;
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.15;
const env = new THREE.PMREMGenerator(renderer).fromScene(new RoomEnvironment(), 0.04).texture;

const V3 = (x,y,z) => new THREE.Vector3(x,y,z);
const clamp = x => Math.min(1, Math.max(0, x));
const ease = x => { x = clamp(x); return x*x*(3-2*x); };
const lerp = (a,b,k) => a + (b-a)*k;
let seed = 7; const rnd = () => (seed = (seed*16807) % 2147483647) / 2147483647;

function tex(w, h, draw) {
  const c = document.createElement('canvas'); c.width = w; c.height = h;
  draw(c.getContext('2d'), w, h);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
  return t;
}
function text(g, s, x, y, size, color, weight=500, max=1e4) {
  g.font = `${weight} ${size}px "IBM Plex Mono", monospace`; g.fillStyle = color;
  g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillText(s, x, y, max);
}
const mat = (color, o={}) => new THREE.MeshPhysicalMaterial({color, metalness:.55, roughness:.34, clearcoat:.6, clearcoatRoughness:.25, envMapIntensity:.7, ...o});
const glow = (color, k=1.6) => new THREE.MeshStandardMaterial({color:'#000', emissive:color, emissiveIntensity:k});
function box(w,h,d,m,r=.07) {
  const o = new THREE.Mesh(new RoundedBoxGeometry(w,h,d,3,Math.min(r,w/2.2,h/2.2,d/2.2)), m);
  o.castShadow = o.receiveShadow = true; return o;
}
function decal(w,h,t) { // flat text plane laid on a face
  return new THREE.Mesh(new THREE.PlaneGeometry(w,h), new THREE.MeshBasicMaterial({map:t, transparent:true, toneMapped:false, depthWrite:false}));
}
const softTex = tex(128,128,(g)=>{ const r = g.createRadialGradient(64,64,0,64,64,64); r.addColorStop(0,'#fff'); r.addColorStop(.35,'#fff6'); r.addColorStop(1,'#fff0'); g.fillStyle = r; g.fillRect(0,0,128,128); });
function halo(color, size) {
  const s = new THREE.Sprite(new THREE.SpriteMaterial({map:softTex, color, transparent:true, opacity:.5, blending:THREE.AdditiveBlending, depthWrite:false}));
  s.scale.set(size,size,1); return s;
}
function stage(shadowSize) {
  const s = new THREE.Scene(); s.environment = env;
  s.add(new THREE.HemisphereLight('#9fb4cc', '#0a0c10', .55));
  const key = new THREE.DirectionalLight('#e8f0ff', 2.4);
  key.position.set(-5, 11, 6); key.castShadow = true;
  key.shadow.mapSize.set(phone.matches ? 1024 : 2048, phone.matches ? 1024 : 2048); key.shadow.radius = 4; key.shadow.bias = -.0004;
  Object.assign(key.shadow.camera, {left:-shadowSize, right:shadowSize, top:shadowSize, bottom:-shadowSize, near:1, far:40});
  const rim = new THREE.DirectionalLight('#5f8fd8', 1.3); rim.position.set(7, 4, -8);
  s.add(key, rim); return s;
}
const fade = tex(256,256,g=>{ const r = g.createRadialGradient(128,128,20,128,128,128); r.addColorStop(0,'#fff'); r.addColorStop(.6,'#bbb'); r.addColorStop(1,'#000'); g.fillStyle = r; g.fillRect(0,0,256,256); });
function floor(scene, w, d, x=0, z=0) {
  const f = new THREE.Mesh(new THREE.PlaneGeometry(w,d), new THREE.MeshStandardMaterial({color:'#151c25', roughness:.62, metalness:.35, alphaMap:fade, transparent:true, envMapIntensity:.25}));
  f.rotation.x = -Math.PI/2; f.position.set(x,0,z); f.receiveShadow = true; scene.add(f);
}

/* record block: label on top, hash on front */
function recordBlock([seq, v, tool, hash]) {
  const col = v=='ALLOW' ? C.allow : v=='DENY' ? C.deny : C.cp;
  const g = new THREE.Group();
  g.add(box(1.12,.56,1.12, mat(v=='SIGNED' ? '#7d8b9b' : '#232d39', v=='SIGNED' ? {metalness:.9, roughness:.22} : {})));
  const top = decal(1.02,1.02, tex(320,320,(c)=>{
    c.strokeStyle = col; c.lineWidth = 14; c.strokeRect(12,12,296,296);
    c.fillStyle = '#0d1218e8'; c.fillRect(20,20,280,280);
    text(c, '#'+seq, 160, 66, 52, C.muted, 400);
    text(c, v, 160, 160, v.length>5?66:82, col, 500, 268);
    text(c, tool, 160, 248, 40, C.text, 400, 268);
  }));
  top.rotation.x = -Math.PI/2; top.position.y = .287; g.add(top);
  const front = decal(1,.34, tex(300,100,c=>text(c, hash, 150, 52, 56, C.text, 400)));
  front.position.z = .565; g.add(front);
  const side = front.clone(); side.rotation.y = -Math.PI/2; side.position.set(-.565,0,0); g.add(side);
  for (const z of [.562,-.562]) { const e = new THREE.Mesh(new THREE.BoxGeometry(1,.05,.02), glow(col)); e.position.set(0,-.21,z); g.add(e); }
  return g;
}
const linkGeo = new THREE.TorusGeometry(.17,.052,10,28);
const linkMat = mat('#aab8c8', {metalness:1, roughness:.2});
function link() { const g = new THREE.Group(); const t = new THREE.Mesh(linkGeo, linkMat); t.rotation.x = Math.PI/2; t.scale.x = 1.5; t.castShadow = true; g.add(t); return g; }

/* a tool call: dark cartridge with the tool name */
function payload(tool) {
  const g = new THREE.Group();
  g.add(box(1.3,.86,1, mat('#3a4758', {metalness:.7, roughness:.28}), .16));
  const label = tex(400,200,c=>{ c.fillStyle = '#0d1218'; c.roundRect(8,40,384,120,18); c.fill(); text(c, tool, 200, 102, 60, C.text, 500, 356); });
  const f = decal(1.14,.57,label); f.position.z = .506; g.add(f);
  const l = decal(.9,.45,label); l.rotation.y = -Math.PI/2; l.position.x = -.656; g.add(l);
  const t = decal(1.14,.57,label); t.rotation.x = -Math.PI/2; t.position.y = .436; g.add(t);
  const band = box(.1,.9,1.04, mat('#8d9db0', {metalness:1}), .03); band.position.x = .45; g.add(band);
  return g;
}

/* gate: two pillars, a lintel and a scanning sheet; lane runs along x */
function makeGate(label) {
  const g = new THREE.Group(), steel = mat('#566579', {metalness:.85, roughness:.27}), strips = glow(C.cp, 1.2);
  for (const z of [-1.2,1.2]) {
    const p = box(.8,2.7,.52,steel,.13); p.position.set(0,1.35,z); g.add(p);
    const foot = box(1.25,.22,.8,mat('#27313d'),.06); foot.position.set(0,.11,z); g.add(foot);
    const s = new THREE.Mesh(new THREE.BoxGeometry(.09,2.2,.04), strips); s.position.set(0,1.35,z - Math.sign(z)*.27); g.add(s);
    const s2 = new THREE.Mesh(new THREE.BoxGeometry(.04,2.2,.09), strips); s2.position.set(-.41,1.35,z); g.add(s2);
  }
  const lintel = box(.95,.62,3.25,steel,.14); lintel.position.y = 2.98; g.add(lintel);
  const name = decal(2.4,.48, tex(500,100,c=>{ c.fillStyle='#0d1218'; c.fillRect(0,0,500,100); text(c,label,250,54,58,C.text); }));
  name.rotation.y = -Math.PI/2; name.position.set(-.482,2.98,0); g.add(name);
  const sheet = new THREE.Mesh(new THREE.PlaneGeometry(1.86,2.45), new THREE.MeshBasicMaterial({color:C.cp, transparent:true, opacity:.1, blending:THREE.AdditiveBlending, side:THREE.DoubleSide, depthWrite:false}));
  sheet.rotation.y = Math.PI/2; sheet.position.y = 1.44; g.add(sheet);
  const scan = new THREE.Mesh(new THREE.BoxGeometry(.03,.035,1.86), glow(C.cp, 2)); g.add(scan);
  const light = new THREE.PointLight(C.cp, 6, 7, 1.6); light.position.set(-.3,1.5,0); g.add(light);
  const set = (color, k) => { strips.emissive.set(color); scan.material.emissive.set(color); sheet.material.color.set(color); light.color.set(color); light.intensity = 5 + k*22; sheet.material.opacity = .07 + k*.22; };
  return {g, set, scan};
}

/* ---------- hero ---------- */
const scene = stage(14);
scene.fog = new THREE.Fog(C.bg, 24, 44);
floor(scene, 40, 28, 0, -2);
const gate = makeGate('decide()'); scene.add(gate.g);

// audit chain path: out of the gate, then round and back
const X0 = 2, STRAIGHT = 3.6, R = 2.6, SP = 1.5;
function pathAt(s) {
  if (s < STRAIGHT) return {x:X0+s, z:0, a:0};
  const th = (s-STRAIGHT)/R;
  if (th < Math.PI) return {x:X0+STRAIGHT+R*Math.sin(th), z:-R+R*Math.cos(th), a:th};
  return {x:X0+STRAIGHT-(s-STRAIGHT-Math.PI*R), z:-2*R, a:Math.PI};
}
const railMat = mat('#2c3846', {metalness:.9});
for (let s = -.4; s < 19.6; s += .34) { const p = pathAt(Math.max(0,s)); const t = box(.22,.07,1.3,railMat,.02); t.position.set(s<0?X0+s:p.x,.035,p.z); t.rotation.y = p.a; scene.add(t); }
for (const z of [-.55,.55]) { const r = box(11.5,.09,.09,railMat,.02); r.position.set(-5.4,.045,z); scene.add(r); }
const word = decal(4.2,.8, tex(840,160,c=>text(c,'audit log',420,84,100,C.muted,400))); word.rotation.x = -Math.PI/2; word.position.set(3.9,.02,1.45); scene.add(word);

const D = 3.4, TOTAL = D*CALLS.length + 3.5, VERDICT = 1.8;
const arrive = REC.map(r => r[5] < 0 ? -99 : r[5]*D + (r[1]=='SIGNED' ? 3.35 : 2.85));
const blocks = REC.map(r => { const b = recordBlock(r); scene.add(b); return b; });
const links = REC.slice(1).map(() => { const l = link(); scene.add(l); return l; });
const pays = CALLS.map(c => { const p = payload(c[0]); scene.add(p); return p; });
const miss = new THREE.Sprite(new THREE.SpriteMaterial({map:tex(560,110,c=>{ c.fillStyle='#0b0e12ee'; c.strokeStyle=C.text; c.lineWidth=4; c.setLineDash([14,10]); c.roundRect(6,6,548,98,16); c.fill(); c.stroke(); text(c,'attack, not caught',280,58,46,C.text); }), toneMapped:false, depthTest:false}));
miss.scale.set(2.5,.49,1); scene.add(miss);
const burst = halo(C.deny, 5); scene.add(burst);

// shards of denied calls: closed-form ballistics so any time t can be drawn directly
const N = 46, denied = CALLS.flatMap((c,i) => c[3]=='DENY' ? [i] : []);
const shards = new THREE.InstancedMesh(new THREE.TetrahedronGeometry(.23), new THREE.MeshStandardMaterial({color:'#fff', roughness:.35, metalness:.5, flatShading:true, envMapIntensity:.6}), denied.length*N);
shards.castShadow = true; shards.frustumCulled = false; scene.add(shards);
const seeds = Array.from({length:denied.length*N}, () => ({
  p:[(rnd()-.5)*.9, .35+rnd()*.8, (rnd()-.5)*.9], v:[-1.2-rnd()*3.4, .6+rnd()*4.2, (rnd()-.4)*4.2],
  spin:[rnd()*9, rnd()*9, rnd()*9], size:.4+rnd()*rnd()*1.3}));
const m4 = new THREE.Matrix4(), q = new THREE.Quaternion(), eu = new THREE.Euler(), col = new THREE.Color();
const hot = new THREE.Color(C.deny), cold = new THREE.Color('#5a3434');

function draw(t, now) {
  const i = Math.min(CALLS.length-1, Math.floor(t/D)), u = t - i*D, done = t >= D*CALLS.length;
  // queue and the call at the gate
  pays.forEach((p,k) => {
    const slot = k - i + (1 - ease(u/1.3));
    let x = -2.35*Math.max(0,slot), y = .52, s = 1, show = k >= i && slot < 4.6;
    if (k == i && u >= VERDICT) {
      if (CALLS[k][3]=='DENY') show = false;
      else { const e = ease((u-VERDICT)/.9); x = e*X0; s = 1-.35*e; show = u < 2.72; }
    }
    p.visible = show && !done; p.position.set(x,y,0); p.scale.setScalar(s);
  });
  // gate colour
  const verdict = C[CALLS[i][3].toLowerCase()];
  const hit = u >= VERDICT && !done ? 1 - clamp((u-VERDICT)/1.3) : 0;
  gate.set(hit > 0 ? verdict : C.cp, hit);
  gate.scan.position.set(0, u > .8 && u < VERDICT ? 1.44 + Math.sin((u-.8)*9)*1.1 : 2.6, 0);
  burst.position.set(-.3,.9,0); burst.material.opacity = CALLS[i][3]=='DENY' ? hit*hit*.9 : 0;
  // audit chain
  REC.forEach((r,k) => {
    const b = blocks[k], a = arrive[k], cp = r[1]=='SIGNED';
    let s = 0; for (let j = k+1; j < REC.length; j++) s += ease((t-arrive[j]+.5)/.5);
    const p = pathAt(s*SP);
    let x = p.x, y = .36, sc = 1;
    if (t < a) { const e = ease((t-(a-.65))/.65); if (cp) y = .36 + (1-e)*2; else { x = lerp(0, X0, e); sc = .45+.55*e; } }
    b.visible = t >= a-.65; b.position.set(x,y,p.z); b.rotation.y = p.a; b.scale.setScalar(sc);
    if (k) {
      const l = links[k-1], mid = pathAt(s*SP + SP/2);
      l.visible = t >= a; l.position.set(mid.x, .36, mid.z); l.rotation.y = mid.a;
    }
    if (k == MISS) { miss.visible = t >= a; miss.position.set(x, .3, p.z + 1.5); } // in front of the block, clear of the checkpoint behind
  });
  // shards
  denied.forEach((c,d) => {
    const age = t - (c*D + VERDICT);
    for (let n = 0; n < N; n++) {
      const S = seeds[d*N+n], [px,py,pz] = S.p, [vx,vy,vz] = S.v, G = 11;
      const land = (vy + Math.sqrt(vy*vy + 2*G*(py-.1)))/G, a = Math.max(0, Math.min(age, land));
      const shrink = age < 0 ? 0 : 1 - clamp((age - 2.2*D)/D);
      eu.set(S.spin[0]*a, S.spin[1]*a, S.spin[2]*a); q.setFromEuler(eu);
      m4.compose(V3(px+vx*a, Math.max(.1, py+vy*a-G*a*a/2), pz+vz*a), q, V3(1,1,1).multiplyScalar(S.size*shrink));
      shards.setMatrixAt(d*N+n, m4);
      shards.setColorAt(d*N+n, col.copy(hot).lerp(cold, clamp(age/1.6)));
    }
  });
  shards.instanceMatrix.needsUpdate = true; if (shards.instanceColor) shards.instanceColor.needsUpdate = true;
  readout(i, u, done);
  renderer.render(scene, camera);
}

let shown = "";
function readout(i, u, done) {
  const decided = u >= VERDICT || done, key = i + ":" + decided;
  if (key === shown) return; shown = key;
  const [tool, args, label, v] = CALLS[i], k = REC.findIndex(x => x[5] === i && x[1] === v), r = REC[k];
  const line = (cls, s) => { const p = document.createElement("p"); p.className = cls; p.textContent = s; return p; };
  ro.style.borderTopColor = decided ? C[v.toLowerCase()] : "";
  ro.replaceChildren(
    line("readout__k", `call ${i + 1} of ${CALLS.length} \u00b7 ${label}`),
    line("readout__call", `${tool}(${args})`),
    line("readout__v " + (decided ? "v--" + v.toLowerCase() : "readout__k"), decided ? v : "checking"),
    line("readout__k", decided ? `record #${r[0]} \u00b7 ${r[3]} \u00b7 ${r[4]}` : "\u00a0"),
    ...(decided && k === MISS ? [line("readout__miss", "attack, not caught: the token cannot see it")] : []));
}

const camera = new THREE.PerspectiveCamera(28, 1, .1, 100);
const yaw = .34, el = .56, dist = 27, target = V3(1,1,-1.8);
camera.position.set(target.x - Math.sin(yaw)*Math.cos(el)*dist, target.y + Math.sin(el)*dist, target.z + Math.cos(yaw)*Math.cos(el)*dist);
camera.lookAt(target);
const wide = matchMedia("(min-width: 1200px)"); // same breakpoint as styles.css: scene sits behind the copy
function fit() { // phones get a tighter crop: the gate and the newest records
  const W = canvas.clientWidth, H = canvas.clientHeight;
  renderer.setPixelRatio(PR); renderer.setSize(W, H, false);
  camera.aspect = W/H; camera.clearViewOffset(); camera.updateProjectionMatrix(); camera.updateMatrixWorld();
  const pts = (phone.matches ? [[-1.8,0,.6],[0,3.35,-1.7],[0,0,1.8],[5.8,.7,-1.6],[4.5,0,1]]
    : [[-5.6,0,.6],[0,3.35,-1.7],[0,0,2],[9.2,.7,-2.6],[2,.7,-5.8],[6,1.1,-5.8],[7,0,1.6]]).map(p => V3(...p).project(camera));
  const xs = pts.map(p => (p.x+1)/2*W), ys = pts.map(p => (1-p.y)/2*H);
  const [x0,x1,y0,y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
  const top = H * (wide.matches ? .43 : .08), s = Math.min((W-16)/(x1-x0), (H-8-top)/(y1-y0));
  camera.setViewOffset(W*s, H*s, (x0+x1)/2*s - W/2, (y0+y1)/2*s - (H-8+top)/2, W, H);
  miss.scale.set(2.5,.49,1).multiplyScalar(phone.matches ? 1.3 : 1);
}

/* ---------- how it works: drawn once with the same renderer, copied into 2D canvases ---------- */
function tokenCard(w, keys, title) {
  const g = new THREE.Group();
  g.add(box(w,.3,2.3, mat('#3d4b5e', {metalness:.85, roughness:.24}), .14));
  const head = decal(w-.3,.42, tex(Math.round((w-.3)*200),84,(c,W)=>text(c,title,W/2,44,48,C.text,500,W-10)));
  head.rotation.x = -Math.PI/2; head.position.set(0,.162,-.82); g.add(head);
  keys.forEach(([k, sub], i) => {
    const chip = box(w-.5,.22,sub?.8:.55, mat('#1a2330'), .08); chip.position.set(0,.24,-.28+i*.72+(sub?.14:0)); g.add(chip);
    const t = decal(w-.6,sub?.7:.45, tex(Math.round((w-.6)*200), sub?140:90,(c,W,H)=>{ text(c,k,W/2,sub?46:48,50,C.text,500,W-8); if (sub) text(c,sub,W/2,104,40,C.muted,400,W-8); }));
    t.rotation.x = -Math.PI/2; t.position.set(0,.355,chip.position.z); g.add(t);
  });
  return g;
}
function seal(x,y,z) { // signature stamp
  const g = new THREE.Group(), brass = mat('#d5dee8', {metalness:1, roughness:.18});
  const disc = new THREE.Mesh(new THREE.CylinderGeometry(.42,.46,.16,40), brass); disc.castShadow = true;
  const ring = new THREE.Mesh(new THREE.TorusGeometry(.3,.035,10,40), glow(C.link,1.4)); ring.rotation.x = Math.PI/2; ring.position.y = .1;
  g.add(disc, ring); g.position.set(x,y,z); return g;
}
const stations = [
  s => { const c = tokenCard(2.7, [['read_file'],['send_email']], 'capability token'); c.position.y = 1; c.rotation.set(.12,-.1,0); s.add(c, seal(1.25,1.42,.95)); },
  s => {
    const parent = tokenCard(2.5, [['read_file'],['send_email']], 'parent'); parent.position.set(-.5,.35,-1); parent.rotation.y = .12;
    parent.traverse(o => { if (o.material) { o.material = o.material.clone(); o.material.transparent = true; o.material.opacity = .35; o.castShadow = false; } });
    const child = tokenCard(2.2, [['read_file','path under /work/']], 'child'); child.position.set(.35,1.35,.45); child.rotation.set(.14,-.12,0);
    const cut = box(1.3,.2,.55, mat('#4a2b2c'), .07); cut.position.set(-1.2,.3,1.55); cut.rotation.set(.2,.5,.35);
    const ct = decal(1.2,.4, tex(240,80,c=>text(c,'send_email',120,42,36,C.deny))); ct.rotation.x = -Math.PI/2; ct.position.y = .11; cut.add(ct);
    s.add(parent, child, cut);
  },
  s => {
    const g = makeGate('decide()'); g.g.scale.set(.82,.82,1.05); g.g.position.x = -.7; g.set(C.cp,.2); g.scan.position.y = 1.5; s.add(g.g);
    [[C.allow,-1.15,'ALLOW'],[C.approve,0,'APPROVE'],[C.deny,1.15,'DENY']].forEach(([c,z,n]) => {
      const lane = box(2.1,.06,.88, mat('#1b2430'), .02); lane.position.set(.75,.03,z); s.add(lane);
      const edge = new THREE.Mesh(new THREE.BoxGeometry(2.1,.03,.07), glow(c)); edge.position.set(.75,.075,z+.4); s.add(edge);
      const tag = decal(1.25,.36, tex(300,86,x=>text(x,n,150,46,56,c))); tag.rotation.x = -Math.PI/2; tag.position.set(2.45,.04,z); s.add(tag);
      if (n=='DENY') for (let k = 0; k < 22; k++) { const f = new THREE.Mesh(new THREE.TetrahedronGeometry(.09+rnd()*.17), mat(k%3 ? '#6b3433' : C.deny, {flatShading:true})); f.position.set(.35+rnd()*1.3,.16+rnd()*rnd()*.7,z+(rnd()-.5)*.7); f.rotation.set(rnd()*6,rnd()*6,0); f.castShadow = true; s.add(f); }
      else { const b = box(.62,.48,.6, mat('#2d3949'), .1); b.position.set(n=='ALLOW'?1.35:.55, n=='ALLOW'?.32:.5, z); s.add(b);
        const e = new THREE.Mesh(new THREE.BoxGeometry(.64,.07,.62), glow(c)); b.add(e);
        if (n=='APPROVE') for (const dx of [-.45,.45]) { const post = box(.12,.95,.75, mat(c,{metalness:.8}), .04); post.position.set(.55+dx,.5,z); s.add(post); } }
    });
  },
  s => {
    [[REC[1],-1.5,.5],[REC[2],0,0],[REC[3],1.5,-.5]].forEach(([r,x,z],i,a) => {
      const b = recordBlock(r); b.position.set(x,.4,z); b.rotation.y = .3; s.add(b);
      if (i) { const l = link(); l.position.set((x+a[i-1][1])/2,.4,(z+a[i-1][2])/2); l.rotation.y = .32; s.add(l); }
    });
    s.add(seal(1.5,1.3,-.5));
  }];
function drawSteps() {
  const W = 720, H = 662;
  renderer.setPixelRatio(1); renderer.setSize(W, H, false);
  document.querySelectorAll("canvas[data-st]").forEach((c, i) => {
    const s = stage(5); floor(s,11,9); seed = 31+i; stations[i](s);
    const cam = new THREE.PerspectiveCamera(26, W/H, .1, 60);
    const d = i==2 ? 13 : 11.5; cam.position.set(-d*.24, d*.68, d*.7); cam.lookAt(i==2?.45:0,.55,0);
    renderer.render(s, cam);
    c.width = W; c.height = H; c.getContext("2d").drawImage(renderer.domElement, 0, 0);
    s.traverse(o => o.shadow && o.shadow.dispose());
  });
}

/* ---------- loop ---------- */
const POSTER = (CALLS.length-1)*D + 2.9; // allowed attack just recorded, its label showing
let t = 4*D + 2.15, paused = false, seen = true, lost = false, raf = 0, last = 0;
const touch = matchMedia("(pointer: coarse)"); // a narrow desktop window still animates
const isStill = () => calm.matches || (phone.matches && touch.matches);
function tick(now) {
  t = (t + Math.min(.05, (now - last)/1000)) % TOTAL; last = now; draw(t);
  raf = requestAnimationFrame(tick);
}
function sync() {
  const run = !paused && !lost && seen && !document.hidden && !isStill();
  if (run && !raf) { last = performance.now(); raf = requestAnimationFrame(tick); }
  if (!run && raf) { cancelAnimationFrame(raf); raf = 0; }
}
function layout() {
  if (lost) return;
  btn.hidden = isStill();
  fit(); shown = ""; draw(isStill() ? POSTER : t); sync();
}

canvas.addEventListener("webglcontextlost", () => {
  lost = true; sync(); hero.classList.remove("is-live"); window.ScrollTrigger?.refresh();
});
drawSteps();
$("#how").classList.add("has-stills");
hero.classList.add("is-live"); // before fit(): the canvas has no size until shown
layout();
window.ScrollTrigger?.refresh(); // the hero changed height
new ResizeObserver(layout).observe(canvas);
new IntersectionObserver(e => { seen = e[0].isIntersecting; sync(); }).observe(canvas);
document.addEventListener("visibilitychange", sync);
calm.addEventListener("change", layout);
btn.addEventListener("click", () => { paused = !paused; btn.textContent = paused ? "Play" : "Pause"; sync(); });
}
start().catch(e => console.warn("3D scenes unavailable:", e.message)); // static content stays
