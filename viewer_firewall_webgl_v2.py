import csv
import hashlib
import http.server
import json
import os
import socketserver
import sys
import threading
import webbrowser

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CSV = os.path.join(SCRIPT_DIR, "dataset_firewall_sphy_baremetal.csv")


def load_and_audit_firewall_csv(csv_path: str) -> dict:
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset não encontrado: {csv_path}")

    frames = []
    expected_prev = "0" * 128
    chain_valid = True
    first_broken = None

    with open(csv_path, mode="r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            frame_idx = int(row["frame"])
            ts_ns = int(row["timestamp_ns"])
            rdtsc_cycles = int(row["rdtsc_cycles"])
            num_qubits = int(row.get("num_qubits", 12))
            t_val = float(row["t"])
            phi_val = float(row["phi"])
            inst_val = float(row["instabilidade"])
            tent_val = int(row["tentativas"])
            tun_val = int(row["tunelado"])

            amp_a = float(row["amplitude_A"])
            noether_q = float(row["noether_charge"])
            er_epr = float(row["er_epr_correlation"])
            shannon = float(row["shannon_entropy"])
            g_einstein = float(row["einstein_tensor"])
            plasma_cern = float(row["plasma_cern"])
            v_neumann = float(row["von_neumann_s"])
            bell = float(row["bell_chsh"])
            phase_dec = float(row["phase_decoherence"])
            s_action = float(row["action_density"])
            wave_mid = float(row["wave_mid"])

            raw_phases = row.get("qubit_phases", "")
            q_phases = [float(p) for p in raw_phases.split(";") if p.strip()]
            if not q_phases:
                q_phases = [0.0] * max(1, num_qubits)

            claimed_prev = row["prev_sha512"].strip()
            claimed_hash = row["sha512"].strip()

            payload = (
                f"{claimed_prev}|{frame_idx}|{rdtsc_cycles}|{num_qubits}|{t_val:.4f}|"
                f"{phi_val:.4f}|{inst_val:.4f}|{tun_val}|{amp_a:.6f}|"
                f"{noether_q:.6f}|{bell:.6f}|{v_neumann:.6f}"
            ).encode("utf-8")
            computed_hash = hashlib.sha512(payload).hexdigest()
            frame_ok = (claimed_prev == expected_prev) and (computed_hash == claimed_hash)

            if not frame_ok and chain_valid:
                chain_valid = False
                first_broken = frame_idx

            frames.append({
                "frame": frame_idx,
                "ts_ns": ts_ns,
                "rdtsc": rdtsc_cycles,
                "num_qubits": num_qubits,
                "t": t_val,
                "phi": phi_val,
                "inst": inst_val,
                "tent": tent_val,
                "tun": tun_val,
                "A": amp_a,
                "noether": noether_q,
                "er_epr": er_epr,
                "shannon": shannon,
                "g_einstein": g_einstein,
                "plasma": plasma_cern,
                "v_neumann": v_neumann,
                "bell": bell,
                "phase_dec": phase_dec,
                "action": s_action,
                "wave_mid": wave_mid,
                "q_phases": q_phases,
                "hash": claimed_hash,
                "valid": frame_ok,
            })
            expected_prev = claimed_hash

    return {
        "csv_name": os.path.basename(csv_path),
        "total_frames": len(frames),
        "chain_valid": chain_valid,
        "first_broken": first_broken,
        "frames": frames,
    }


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SPHY Firewall Bare-Metal (12 Qubits) | Visualizador WebGL e Auditor SHA-512</title>
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;900&family=Share+Tech+Mono&display=swap" rel="stylesheet">
<style>
  :root { --void:#03050d; --cyan:#19e3ff; --mag:#ff3df2; --mint:#5dffb0; --blue:#6c8eff; --red:#ff4d6d; --ink:#d6e8ff; --dim:#6f88a8;
    --glass:rgba(8,16,34,.55); --pw:0px; --st:var(--mint);
    --disp:'Orbitron','Segoe UI',system-ui,sans-serif; --mono:'Share Tech Mono','Courier New',monospace; }
  * { box-sizing:border-box; }
  html,body { margin:0; height:100%; overflow:hidden; background:var(--void); color:var(--ink); font-family:var(--mono); }
  #cv { position:fixed; inset:0; touch-action:none; }
  #crt { position:fixed; inset:0; pointer-events:none; z-index:5; mix-blend-mode:overlay;
    background:repeating-linear-gradient(0deg, rgba(255,255,255,.025) 0 1px, transparent 1px 3px); }
  .glass { background:var(--glass); backdrop-filter:blur(14px) saturate(1.4); -webkit-backdrop-filter:blur(14px) saturate(1.4);
    border:1px solid rgba(25,227,255,.28); box-shadow:0 0 40px rgba(25,227,255,.07), inset 0 0 30px rgba(25,227,255,.04); transition:border-color .3s, box-shadow .3s; }

  #brand { position:fixed; top:20px; left:26px; z-index:6; pointer-events:none; }
  #brand h1 { margin:0; font:900 30px/1 var(--disp); letter-spacing:.12em; color:transparent; -webkit-background-clip:text; background-clip:text;
    background-image:linear-gradient(100deg,var(--cyan),#fff 40%,var(--blue) 80%); background-size:200% 100%; animation:sheen 6s linear infinite;
    filter:drop-shadow(0 0 14px rgba(25,227,255,.5)); }
  @keyframes sheen { to { background-position:-200% 0; } }
  #brand p { margin:6px 0 0; color:var(--dim); font-size:12px; letter-spacing:.06em; }

  #pill { position:fixed; top:22px; left:50%; translate:calc(-50% - var(--pw)/2) 0; z-index:6; padding:9px 22px; border-radius:999px;
    font:700 12px var(--disp); letter-spacing:.12em; white-space:nowrap; color:var(--st); border-color:var(--st); box-shadow:0 0 30px color-mix(in srgb, var(--st) 30%, transparent); }
  #pill.pop { animation:pop .9s cubic-bezier(.2,.8,.2,1); }
  @keyframes pop { 0% { scale:1.45; filter:brightness(2.3); } 100% { scale:1; filter:none; } }

  #hero { position:fixed; left:26px; top:96px; z-index:6; display:grid; gap:14px; pointer-events:none; }
  .big b { display:block; font:700 26px/1.05 var(--disp); color:#fff; text-shadow:0 0 18px currentColor; }
  .big span { font-size:12px; color:var(--dim); }
  .big.s b { color:var(--st); } .big.c b { color:var(--cyan); } .big.m b { color:var(--mag); }

  #hud { position:fixed; top:14px; right:14px; bottom:122px; width:min(395px, calc(100vw - 28px)); z-index:7; border-radius:14px; padding:16px 18px;
    overflow-y:auto; transition:transform .45s cubic-bezier(.2,.8,.2,1), opacity .3s, border-color .3s; }
  #hud.hide { transform:translateX(112%); opacity:0; pointer-events:none; }
  body.bad #hud, body.bad #chain { border-color:rgba(255,77,109,.75); box-shadow:0 0 40px rgba(255,77,109,.25); }
  #hud h2 { margin:14px 0 8px; font:700 12px var(--disp); letter-spacing:.14em; color:var(--cyan); } #hud h2:first-child { margin-top:0; }
  .ok { color:var(--mint); font-weight:bold; text-shadow:0 0 10px rgba(93,255,176,.5); } .err { color:var(--red); font-weight:bold; text-shadow:0 0 10px rgba(255,77,109,.6); }
  .kv { display:flex; justify-content:space-between; gap:10px; font-size:12.5px; margin-bottom:5px; } .kv i { font-style:normal; color:var(--dim); }
  .qgrid { display:grid; grid-template-columns:repeat(3, 1fr); gap:5px; margin-bottom:8px; }
  .qchip { background:rgba(25,227,255,.07); border:1px solid rgba(25,227,255,.22); border-radius:6px; padding:4px 6px; font-size:10.5px; }
  .qchip span { color:var(--dim); display:block; }
  .an { display:grid; grid-template-columns:1fr 100px; gap:2px 10px; align-items:center; margin-bottom:7px; font-size:12px; }
  .an i { font-style:normal; color:var(--dim); } .an b { grid-column:1; font-weight:normal; color:var(--ink); } .an canvas { grid-column:2; grid-row:1 / span 2; width:100px; height:24px; }
  #hash { font-size:10.5px; line-height:1.5; word-break:break-all; color:#ffd166; text-shadow:0 0 8px rgba(255,209,102,.4); }
  body.bad #hash { color:var(--red); }

  #dock { position:fixed; left:14px; right:calc(var(--pw) + 28px); bottom:14px; z-index:8; border-radius:16px; padding:10px 14px 12px; transition:right .45s cubic-bezier(.2,.8,.2,1); }
  #ctl { display:flex; gap:7px; align-items:center; flex-wrap:wrap; margin-bottom:8px; }
  #ctl button { background:rgba(25,227,255,.08); color:var(--ink); border:1px solid rgba(25,227,255,.35); border-radius:999px; padding:5px 12px; font:inherit; font-size:12px; cursor:pointer; transition:background .15s, box-shadow .15s, transform .1s; }
  #ctl button:hover { background:rgba(25,227,255,.22); box-shadow:0 0 14px rgba(25,227,255,.45); } #ctl button:active { transform:scale(.94); } #ctl button.on { background:rgba(25,227,255,.28); border-color:var(--cyan); }
  button:focus-visible { outline:2px solid var(--mag); outline-offset:2px; }
  #fr { margin-left:auto; font-size:12px; color:var(--cyan); }
  #tlw { position:relative; height:54px; border-radius:8px; overflow:hidden; border:1px solid rgba(25,227,255,.22); cursor:ew-resize; touch-action:none; }
  #tl { width:100%; height:100%; display:block; }
  #ph { position:absolute; top:0; bottom:0; width:2px; background:#fff; box-shadow:0 0 12px #fff, 0 0 24px var(--cyan); pointer-events:none; }
  #hint { position:fixed; left:26px; bottom:128px; z-index:6; font-size:11px; line-height:1.6; color:var(--dim); pointer-events:none; } #hint i { font-style:normal; margin-right:12px; }
  #hint i::before { content:""; display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; background:var(--c); box-shadow:0 0 8px var(--c); }

  #boot { position:fixed; inset:0; z-index:20; background:var(--void); display:grid; place-content:center; text-align:center; transition:opacity .8s, visibility .8s; }
  #boot.off { opacity:0; visibility:hidden; }
  #boot h3 { font:900 26px var(--disp); letter-spacing:.28em; margin:0 0 16px; color:var(--cyan); text-shadow:0 0 24px var(--cyan); }
  #boot p { margin:0 0 16px; color:var(--dim); font-size:12.5px; }
  #boot .ld { width:280px; height:2px; background:rgba(255,255,255,.1); margin:0 auto; overflow:hidden; }
  #boot .ld u { display:block; height:100%; width:0; background:linear-gradient(90deg,var(--cyan),var(--blue)); animation:load 1.4s ease-out forwards; }
  @keyframes load { to { width:100%; } }
  @media (max-width:900px) { #hero, #hint { display:none; } #brand h1 { font-size:22px; } #pill { top:66px; font-size:10px; } }
</style>
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/controls/OrbitControls.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/shaders/CopyShader.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/shaders/LuminosityHighPassShader.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/postprocessing/EffectComposer.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/postprocessing/RenderPass.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/postprocessing/ShaderPass.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/postprocessing/UnrealBloomPass.js"></script>
</head>
<body>
<div id="cv"></div>
<div id="crt"></div>

<div id="boot"><div><h3>SPHY FIREWALL 12Q</h3><p id="bootmsg">Auditando cadeia SHA-512...</p><div class="ld"><u></u></div></div></div>

<div id="brand"><h1>SPHY FIREWALL 12Q</h1><p>Bare-metal &middot; 12 qubits, rotação de fase, túnel e SHA-512</p></div>
<div id="pill" class="glass">-</div>

<div id="hero">
  <div class="big s"><b id="h_state">-</b><span>estado físico</span></div>
  <div class="big c"><b id="h_inst">-</b><span>instabilidade (limite 2.5)</span></div>
  <div class="big m"><b id="h_bell">-</b><span>bell_chsh</span></div>
  <div class="big"><b id="h_tent" style="font-size:22px">-</b><span>tentativas de invasão</span></div>
</div>

<div id="hint">
  <i style="--c:#5dffb0">Exposto / ativo</i><i style="--c:#6c8eff">Tunelado (oculto)</i><i style="--c:#ff4d6d">Instável</i><br>
  12 esferas = 12 qubits &middot; Partículas = tentativas &middot; Arraste: orbitar &middot; Roda: zoom
</div>

<aside id="hud" class="glass">
  <h2>AUDITORIA SHA-512</h2>
  <div id="chain" style="font-size:12.5px;line-height:1.5"></div>
  <h2>TELEMETRIA</h2>
  <div class="kv"><i>Frame</i><b id="v_frame">-</b></div>
  <div class="kv"><i>RDTSC ciclos</i><b id="v_rdtsc">-</b></div>
  <div class="kv"><i>Timestamp (ns)</i><b id="v_ts">-</b></div>
  <div class="kv"><i>Fase Phi</i><b id="v_phi">-</b></div>
  <div class="kv"><i>Amplitude A</i><b id="v_amp">-</b></div>
  <h2>FASES DOS 12 QUBITS (RAD)</h2>
  <div id="qgrid" class="qgrid"></div>
  <h2>ANALISADORES (CURVA COMPLETA)</h2>
  <div id="ans"></div>
  <h2>ASSINATURA DO FRAME <span id="valid"></span></h2>
  <div id="hash">-</div>
</aside>

<div id="dock" class="glass">
  <div id="ctl">
    <button id="bPlay">Pausar</button><button id="bPrev" title="Seta esquerda">&laquo;</button><button id="bNext" title="Seta direita">&raquo;</button>
    <button id="bSpd">Velocidade: 1x</button>
    <button id="bTun" title="Tecla 1">Próx. tunelado</button><button id="bUns" title="Tecla 2">Próx. instável</button>
    <button id="bTr" class="on" title="T">Rastro</button><button id="bBl" class="on" title="B">Bloom</button><button id="bRot" class="on" title="R">Orbitar</button>
    <button id="bPn" class="on" title="H">Painel</button><button id="bFs" title="F">Tela cheia</button>
    <span id="fr">0 / 0</span>
  </div>
  <div id="tlw"><canvas id="tl"></canvas><div id="ph"></div></div>
</div>

<script>
const AUDIT = __AUDIT_JSON__;
const frames = AUDIT.frames, N = frames.length, $ = i => document.getElementById(i);
const SEG = 120, HN = 44, NP = 160, NQ = 12;
const COLS = [[.1, 1, .7], [.42, .56, 1], [1, .3, .43]], HEXC = ['#5dffb0', '#6c8eff', '#ff4d6d'];
const LABEL = ['EXPOSTO / ATIVO', 'TUNELADO (OCULTO)', 'EXPOSTO / INSTÁVEL'];
const stateOf = f => f.tun ? 1 : (f.inst > 2.5 ? 2 : 0);

$('chain').innerHTML = AUDIT.chain_valid
  ? `<span class="ok">CADEIA SHA-512 ÍNTEGRA</span><br>${AUDIT.csv_name} &middot; ${N} frames`
  : `<span class="err">FALHA NA CADEIA SHA-512</span><br>primeiro frame quebrado: ${AUDIT.first_broken}`;
if (!AUDIT.chain_valid) document.body.classList.add('bad');

const qEls = [];
for (let q = 0; q < NQ; q++) {
  const d = document.createElement('div');
  d.className = 'qchip';
  d.innerHTML = `<span>Q${q < 10 ? '0' + q : q}</span><b id="qp_${q}">0.0000</b>`;
  $('qgrid').appendChild(d);
  qEls.push($(`qp_${q}`));
}

let iMin = Infinity, iMax = -Infinity, maxTent = 1;
for (const f of frames) { iMin = Math.min(iMin, f.inst); iMax = Math.max(iMax, f.inst); maxTent = Math.max(maxTent, f.tent); }

const scene = new THREE.Scene(); scene.background = new THREE.Color(0x03050d); scene.fog = new THREE.FogExp2(0x03050d, .004);
const camera = new THREE.PerspectiveCamera(55, innerWidth / innerHeight, .1, 1200);
const START = new THREE.Vector3(0, 80, 130), END = new THREE.Vector3(0, 24, 56); camera.position.copy(START);
const renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
renderer.setPixelRatio(Math.min(devicePixelRatio, 1.5)); renderer.setSize(innerWidth, innerHeight); $('cv').appendChild(renderer.domElement);
const controls = new THREE.OrbitControls(camera, renderer.domElement);
Object.assign(controls, { enableDamping: true, dampingFactor: .05, autoRotate: true, autoRotateSpeed: .5, maxDistance: 220, minDistance: 15 });
let composer = null, bloomOn = true;
if (THREE.EffectComposer && THREE.UnrealBloomPass) {
  composer = new THREE.EffectComposer(renderer); composer.addPass(new THREE.RenderPass(scene, camera));
  composer.addPass(new THREE.UnrealBloomPass(new THREE.Vector2(innerWidth, innerHeight), 1.0, .65, .04));
} else $('bBl').style.display = 'none';

const sky = new THREE.Mesh(new THREE.SphereGeometry(600, 32, 16), new THREE.ShaderMaterial({
  side: THREE.BackSide, depthWrite: false, fog: false, uniforms: { uT: { value: 0 } },
  vertexShader: `varying vec3 vD; void main(){ vD = normalize(position); gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }`,
  fragmentShader: `varying vec3 vD; uniform float uT;
    float h3(vec3 p){ p = fract(p * .3183099 + .1); p *= 17.; return fract(p.x * p.y * p.z * (p.x + p.y + p.z)); }
    float n3(vec3 x){ vec3 i = floor(x), f = fract(x); f = f*f*(3.-2.*f);
      return mix(mix(mix(h3(i),h3(i+vec3(1,0,0)),f.x),mix(h3(i+vec3(0,1,0)),h3(i+vec3(1,1,0)),f.x),f.y),
                 mix(mix(h3(i+vec3(0,0,1)),h3(i+vec3(1,0,1)),f.x),mix(h3(i+vec3(0,1,1)),h3(i+vec3(1,1,1)),f.x),f.y), f.z); }
    void main(){ vec3 d = normalize(vD); float a = n3(d*2.5 + uT*.01), b = n3(d*5. - uT*.015);
      gl_FragColor = vec4(vec3(.012,.02,.05) + vec3(0.,.1,.24)*pow(a,3.)*1.6 + vec3(.12,0.,.3)*pow(b,3.)*1.2, 1.); }`
}));
scene.add(sky);

const gp = [], gc = [];
for (let i = -40; i <= 40; i += 4) for (const [a, b, c, d] of [[i, -40, i, 40], [-40, i, 40, i]]) {
  const f = 1 - Math.abs(i) / 46; for (const [x, z] of [[a, b], [c, d]]) { gp.push(x, -12, z); gc.push(.05 * f, .3 * f, .55 * f); }
}
const gg = new THREE.BufferGeometry(); gg.setAttribute('position', new THREE.Float32BufferAttribute(gp, 3)); gg.setAttribute('color', new THREE.Float32BufferAttribute(gc, 3));
scene.add(new THREE.LineSegments(gg, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false })));

const ptMat = new THREE.ShaderMaterial({
  transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, uniforms: { uS: { value: 600 } },
  vertexShader: `attribute vec3 color; attribute float aS; uniform float uS; varying vec3 vC;
    void main(){ vC = color; vec4 mv = modelViewMatrix * vec4(position, 1.0); gl_PointSize = aS * uS / -mv.z; gl_Position = projectionMatrix * mv; }`,
  fragmentShader: `varying vec3 vC; void main(){ float r = length(gl_PointCoord - .5) * 2.; if (r > 1.) discard; float g = pow(1. - r, 2.); gl_FragColor = vec4(vC * (.5 + g * 1.5), g); }`
});
function makePts(n, size) {
  const g = new THREE.BufferGeometry(), pos = new Float32Array(n * 3), col = new Float32Array(n * 3), sz = new Float32Array(n).fill(size);
  g.setAttribute('position', new THREE.BufferAttribute(pos, 3).setUsage(THREE.DynamicDrawUsage));
  g.setAttribute('color', new THREE.BufferAttribute(col, 3).setUsage(THREE.DynamicDrawUsage));
  g.setAttribute('aS', new THREE.BufferAttribute(sz, 1).setUsage(THREE.DynamicDrawUsage));
  const m = new THREE.Points(g, ptMat); m.frustumCulled = false; scene.add(m); return { g, pos, col, sz, m };
}

const live = makePts(SEG + 1, 1.8);
const lineGeo = new THREE.BufferGeometry(), linePos = new Float32Array((SEG + 1) * 3);
lineGeo.setAttribute('position', new THREE.BufferAttribute(linePos, 3));
const lineMat = new THREE.LineBasicMaterial({ color: 0x00ffb3, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false });
const waveLine = new THREE.Line(lineGeo, lineMat); waveLine.frustumCulled = false; scene.add(waveLine);
const hPos = new Float32Array(HN * SEG * 6), hCol = new Float32Array(HN * SEG * 6), tmp = new Float32Array((SEG + 1) * 3);
const hGeo = new THREE.BufferGeometry();
hGeo.setAttribute('position', new THREE.BufferAttribute(hPos, 3).setUsage(THREE.DynamicDrawUsage));
hGeo.setAttribute('color', new THREE.BufferAttribute(hCol, 3).setUsage(THREE.DynamicDrawUsage));
const hist = new THREE.LineSegments(hGeo, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false }));
hist.frustumCulled = false; scene.add(hist);

function fillWave(f, arr, zoff) {
  for (let i = 0; i <= SEG; i++) {
    const u = i / SEG;
    arr[i * 3] = (u - .5) * 44;
    arr[i * 3 + 1] = f.tun ? 0 : Math.sin(u * Math.PI * 2) * (f.A * 6) + Math.sin(u * Math.PI * 4 + f.phi) * 2.5;
    arr[i * 3 + 2] = Math.cos(u * Math.PI * 2 + f.t * .4) * (2 + f.inst * .8) + zoff;
  }
}
function buildHistory(i0) {
  let v = 0;
  for (let k = 1; k < HN; k++) {
    const j = i0 - k; if (j < 0) break;
    const f = frames[j], c = COLS[stateOf(f)], fd = Math.pow(1 - k / HN, 1.8) * .55; fillWave(f, tmp, -k * 1.1);
    for (let i = 0; i < SEG; i++) for (let e = 0; e < 2; e++) {
      const s = (i + e) * 3; hPos[v] = tmp[s]; hPos[v + 1] = tmp[s + 1]; hPos[v + 2] = tmp[s + 2];
      hCol[v] = c[0] * fd; hCol[v + 1] = c[1] * fd; hCol[v + 2] = c[2] * fd; v += 3;
    }
  }
  hGeo.setDrawRange(0, v / 3); hGeo.attributes.position.needsUpdate = true; hGeo.attributes.color.needsUpdate = true;
}

const wallMat = new THREE.ShaderMaterial({
  transparent: true, depthWrite: false, side: THREE.DoubleSide, blending: THREE.AdditiveBlending,
  uniforms: { uT: { value: 0 }, uRip: { value: 2 }, uC: { value: new THREE.Color(.1, 1, .7) }, uOpen: { value: 0 } },
  vertexShader: `varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }`,
  fragmentShader: `varying vec2 vUv; uniform float uT, uRip, uOpen; uniform vec3 uC;
    float hexd(vec2 p){ p = abs(p); return max(dot(p, vec2(.5, .8660254)), p.x); }
    void main(){ vec2 p = (vUv - .5) * vec2(15., 12.); vec2 r = vec2(1., 1.7320508), h = r * .5;
      vec2 a = mod(p, r) - h, b = mod(p - h, r) - h; vec2 g = dot(a, a) < dot(b, b) ? a : b;
      float edge = smoothstep(.40, .48, hexd(g));
      float scan = exp(-pow((vUv.y - fract(uT * .12)) * 12., 2.)) * .5;
      float rip = exp(-pow((length((vUv - .5) * vec2(1., .9)) - uRip * .6) * 16., 2.)) * max(0., 1. - uRip * .8);
      float bd = smoothstep(0., .12, vUv.x) * smoothstep(1., .88, vUv.x) * smoothstep(0., .12, vUv.y) * smoothstep(1., .88, vUv.y);
      float a2 = (edge * (.28 + scan + rip * 1.2) + scan * .08 + rip * .25) * bd * mix(1., .35, uOpen);
      gl_FragColor = vec4(uC * a2 * 1.6, a2); }`
});
const wall = new THREE.Mesh(new THREE.PlaneGeometry(36, 30), wallMat); wall.rotation.y = Math.PI / 2; wall.position.y = 1; scene.add(wall);

const coreMat = new THREE.MeshBasicMaterial({ color: 0x00e1ff });
const coreMesh = new THREE.Mesh(new THREE.SphereGeometry(1.0, 20, 20), coreMat); scene.add(coreMesh);
const coreHalo = makePts(1, 12);
const coreWire = new THREE.Mesh(new THREE.IcosahedronGeometry(2.0, 1), new THREE.MeshBasicMaterial({ color: 0x00e1ff, wireframe: true, transparent: true, opacity: .45, blending: THREE.AdditiveBlending }));
scene.add(coreWire);

/* 12 qubits orbitando o núcleo */
const qubitMeshes = [];
const qGeo = new THREE.SphereGeometry(0.55, 16, 16);
for (let q = 0; q < NQ; q++) {
  const m = new THREE.Mesh(qGeo, new THREE.MeshBasicMaterial({ color: 0x5dffb0 }));
  scene.add(m);
  qubitMeshes.push(m);
}

const atk = makePts(NP, 1.9), seeds = Array.from({ length: NP }, () => ({ y: -8 + Math.random() * 18, z: -15 + Math.random() * 30, u: Math.random() * 2, v: .22 + Math.random() * .25 }));

let idx = 0, acc = 0, playing = true, shown = -1, si = 1, lastSt = -1, tHit = -10, curSt = 0, tail = true;
const SP = [.5, 1, 2, 5, 10];
const setPlay = p => { playing = p; $('bPlay').textContent = p ? 'Pausar' : 'Continuar'; };
const step = d => { setPlay(false); idx = (idx + d + N) % N; };
const setSpd = d => { si = Math.max(0, Math.min(SP.length - 1, si + d)); $('bSpd').textContent = 'Velocidade: ' + SP[si] + 'x'; };
const jump = s => { let j = frames.findIndex((f, i) => i > idx && stateOf(f) === s); if (j < 0) j = frames.findIndex(f => stateOf(f) === s); if (j >= 0) idx = j; };
let panelOpen = innerWidth > 900, pwCur = 0;
const togglePanel = () => { panelOpen = !panelOpen; $('hud').classList.toggle('hide', !panelOpen); $('bPn').classList.toggle('on', panelOpen); };
const toggleTail = () => { tail = !tail; $('bTr').classList.toggle('on', tail); hist.visible = tail; };
const toggleBloom = () => { bloomOn = !bloomOn; $('bBl').classList.toggle('on', bloomOn); };
const toggleRot = () => { controls.autoRotate = !controls.autoRotate; $('bRot').classList.toggle('on', controls.autoRotate); };
const fs = () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen();
$('bPlay').onclick = () => setPlay(!playing); $('bPrev').onclick = () => step(-1); $('bNext').onclick = () => step(1);
$('bSpd').onclick = () => { si = (si + 1) % SP.length; setSpd(0); }; $('bTun').onclick = () => jump(1); $('bUns').onclick = () => jump(2);
$('bTr').onclick = toggleTail; $('bBl').onclick = toggleBloom; $('bRot').onclick = toggleRot; $('bPn').onclick = togglePanel; $('bFs').onclick = fs;
addEventListener('keydown', e => {
  if (e.code === 'Space') { e.preventDefault(); setPlay(!playing); }
  else if (e.code === 'ArrowLeft') step(-1); else if (e.code === 'ArrowRight') step(1);
  else if (e.code === 'ArrowUp') setSpd(1); else if (e.code === 'ArrowDown') setSpd(-1);
  else if (e.key === '1') jump(1); else if (e.key === '2') jump(2);
  else if (/^t$/i.test(e.key)) toggleTail(); else if (/^b$/i.test(e.key)) toggleBloom(); else if (/^r$/i.test(e.key)) toggleRot();
  else if (/^h$/i.test(e.key)) togglePanel(); else if (/^f$/i.test(e.key)) fs();
});
if (!panelOpen) $('hud').classList.add('hide');

const tl = $('tl'), tlw = $('tlw'); let scrub = false, DPR = Math.min(devicePixelRatio || 1, 2);
function drawTL() {
  const w = tlw.clientWidth, h = tlw.clientHeight, c = tl.getContext('2d'); if (!w || !N) return;
  tl.width = w * DPR; tl.height = h * DPR; c.setTransform(DPR, 0, 0, DPR, 0, 0); c.clearRect(0, 0, w, h);
  for (let x = 0; x < w; x++) {
    const f = frames[Math.floor(x / w * (N - 1))], bh = 6 + (iMax > iMin ? (f.inst - iMin) / (iMax - iMin) : 1) * (h - 12);
    c.fillStyle = HEXC[stateOf(f)] + 'bb'; c.fillRect(x, h - bh, 1, bh);
    if (!f.valid) { c.fillStyle = '#ff2d4d'; c.fillRect(x, 0, 1, h); }
  }
}
const seek = e => { const r = tlw.getBoundingClientRect(); idx = Math.max(0, Math.min(N - 1, Math.round((e.clientX - r.left) / r.width * (N - 1)))); };
tlw.addEventListener('pointerdown', e => { scrub = true; setPlay(false); seek(e); tlw.setPointerCapture(e.pointerId); });
tlw.addEventListener('pointermove', e => { if (scrub) seek(e); }); tlw.addEventListener('pointerup', () => { scrub = false; });

const AN = [['noether', 'Noether Q'], ['er_epr', 'ER=EPR'], ['shannon', 'Shannon S'], ['g_einstein', 'Einstein G_uv'], ['plasma', 'Plasma CERN'],
  ['v_neumann', 'von Neumann S'], ['bell', 'Bell CHSH'], ['phase_dec', 'Decoerência de fase'], ['action', 'Densidade de ação'], ['wave_mid', 'wave_mid']];
const anEl = {};
AN.forEach(([k, l]) => {
  const row = document.createElement('div'); row.className = 'an'; row.innerHTML = `<i>${l}</i><canvas width="200" height="48"></canvas><b>-</b>`;
  $('ans').appendChild(row);
  const cv = row.querySelector('canvas'), off = document.createElement('canvas'); off.width = 200; off.height = 48;
  const vals = frames.map(f => f[k]), mn = Math.min(...vals), mx = Math.max(...vals), o = off.getContext('2d');
  o.strokeStyle = 'rgba(25,227,255,.8)'; o.lineWidth = 1.6; o.beginPath();
  for (let i = 0; i < 200; i++) { const y = vals[Math.floor(i / 199 * (N - 1))], py = 44 - (mx > mn ? (y - mn) / (mx - mn) : .5) * 40; i ? o.lineTo(i, py) : o.moveTo(i, py); }
  o.stroke(); anEl[k] = { v: row.querySelector('b'), cv, off, mn, mx };
});
function spark(e, val, i) {
  const c = e.cv.getContext('2d'); c.clearRect(0, 0, 200, 48); c.drawImage(e.off, 0, 0);
  const x = N > 1 ? i / (N - 1) * 199 : 0, y = 44 - (e.mx > e.mn ? (val - e.mn) / (e.mx - e.mn) : .5) * 40;
  c.fillStyle = 'rgba(255,255,255,.25)'; c.fillRect(x, 0, 1.5, 48); c.fillStyle = '#fff'; c.shadowColor = '#fff'; c.shadowBlur = 10; c.beginPath(); c.arc(x, y, 3.5, 0, 6.3); c.fill();
}
const HEX = '0123456789abcdef'; let hashT = '', hashK = 999;
function scramble() {
  if (hashK >= hashT.length) return; hashK += 24; let s = hashT.slice(0, hashK); while (s.length < hashT.length) s += HEX[(Math.random() * 16) | 0];
  $('hash').textContent = 'SHA-512: ' + (hashK >= hashT.length ? hashT : s);
}
function updateHUD(f) {
  const st = stateOf(f); curSt = st;
  document.documentElement.style.setProperty('--st', HEXC[st]);
  document.body.classList.toggle('bad', !AUDIT.chain_valid || !f.valid);
  $('pill').textContent = LABEL[st];
  if (st !== lastSt) { if (lastSt !== -1) { tHit = performance.now() / 1000; } const p = $('pill'); p.classList.remove('pop'); void p.offsetWidth; p.classList.add('pop'); lastSt = st; }
  $('h_state').textContent = LABEL[st]; $('h_inst').textContent = f.inst.toFixed(4); $('h_bell').textContent = f.bell.toFixed(6); $('h_tent').textContent = f.tent;
  $('v_frame').textContent = f.frame; $('v_rdtsc').textContent = f.rdtsc; $('v_ts').textContent = f.ts_ns; $('v_phi').textContent = f.phi.toFixed(4); $('v_amp').textContent = f.A.toFixed(6);
  for (let q = 0; q < NQ; q++) {
    const qp = f.q_phases[q] ?? 0;
    qEls[q].textContent = qp.toFixed(4);
  }
  AN.forEach(([k]) => { const e = anEl[k]; e.v.textContent = f[k].toFixed(6); spark(e, f[k], idx); });
  $('valid').innerHTML = f.valid ? '<span class="ok">VÁLIDO</span>' : '<span class="err">INVÁLIDO</span>';
  if (f.hash !== hashT) { hashT = f.hash; hashK = 40; }
  $('fr').textContent = `frame ${idx} / ${Math.max(0, N - 1)}`; $('ph').style.left = (N > 1 ? idx / (N - 1) * 100 : 0) + '%';
  const c = COLS[st]; wallMat.uniforms.uC.value.setRGB(c[0], c[1], c[2]); wallMat.uniforms.uOpen.value = st === 1 ? 1 : 0;
  lineMat.color.setRGB(c[0], c[1], c[2]); coreMat.color.setRGB(st === 1 ? .42 : 0, st === 1 ? .56 : .88, 1); coreWire.material.color.copy(coreMat.color);
  qubitMeshes.forEach(m => m.material.color.setRGB(c[0], c[1], c[2]));
  fillWave(f, tmp, 0); linePos.set(tmp); lineGeo.attributes.position.needsUpdate = true;
  for (let i = 0; i <= SEG; i++) { live.pos.set([tmp[i * 3], tmp[i * 3 + 1], tmp[i * 3 + 2]], i * 3); live.col.set(c, i * 3); }
  live.g.attributes.position.needsUpdate = true; live.g.attributes.color.needsUpdate = true;
  coreHalo.col.set(c, 0); coreHalo.g.attributes.color.needsUpdate = true;
  buildHistory(idx);
}

const clock = new THREE.Clock(); let introT = 0, started = false, coreY = 0, lastHit = 0;
function animate() {
  requestAnimationFrame(animate);
  const dt = Math.min(.1, clock.getDelta()), t = clock.elapsedTime, now = performance.now() / 1000;
  sky.material.uniforms.uT.value = t; wallMat.uniforms.uT.value = t; ptMat.uniforms.uS.value = renderer.domElement.height / (2 * Math.tan(camera.fov * Math.PI / 360));
  if (N && playing) { acc += dt * 60 * SP[si]; const k = Math.floor(acc); acc -= k; idx = (idx + k) % N; }
  if (N && shown !== idx) { updateHUD(frames[idx]); shown = idx; }
  scramble();

  if (N) {
    const f = frames[idx], st = curSt;
    if (st === 2 && now - lastHit > .9) { tHit = now; lastHit = now; }
    wallMat.uniforms.uRip.value = Math.min(2, (now - tHit) / 1.4);
    const target = f.tun ? -6 : f.A * 4; coreY += (target - coreY) * Math.min(1, dt * 7);
    coreMesh.position.y = coreY; coreWire.position.y = coreY; coreWire.rotation.y += dt * .9; coreWire.rotation.x += dt * .6; coreHalo.pos.set([0, coreY, 0], 0); coreHalo.g.attributes.position.needsUpdate = true;
    coreHalo.sz[0] = 12 + 3 * Math.sin(t * 4); coreHalo.g.attributes.aS.needsUpdate = true;

    const ringR = f.tun ? 2.2 : 5.2;
    for (let q = 0; q < NQ; q++) {
      const ang = (f.q_phases[q] ?? (q * Math.PI * 2 / NQ));
      qubitMeshes[q].position.set(
        Math.cos(ang) * ringR,
        coreY + Math.sin(ang + t * 1.4) * 1.6,
        Math.sin(ang) * ringR
      );
      qubitMeshes[q].visible = !f.tun || (q % 2 === 0);
    }

    for (let i = 0; i <= SEG; i++) live.sz[i] = 1.4 + 1.4 * (.5 + .5 * Math.sin(i * .35 - t * 6)); live.g.attributes.aS.needsUpdate = true;

    const active = Math.max(1, Math.ceil(f.tent / maxTent * NP)), c = COLS[st];
    for (let i = 0; i < NP; i++) {
      const s = seeds[i]; s.u = (s.u + dt * s.v * (.6 + SP[si] * .4)) % 2;
      let x, k = 1;
      if (s.u < 1) { x = -28 + s.u * 28; k = .9; }
      else { const v = s.u - 1; if (f.tun) { x = v * 28; k = (1 - v) * .9; } else { x = -v * 12; k = (1 - v) * 1.1; } }
      atk.pos[i * 3] = x; atk.pos[i * 3 + 1] = s.y; atk.pos[i * 3 + 2] = s.z;
      const on = i < active ? 1 : 0, col = s.u < 1 ? [1, .75, .25] : c;
      atk.col[i * 3] = col[0] * k * on; atk.col[i * 3 + 1] = col[1] * k * on; atk.col[i * 3 + 2] = col[2] * k * on;
    }
    atk.g.attributes.position.needsUpdate = true; atk.g.attributes.color.needsUpdate = true;
  }

  pwCur += ((panelOpen && innerWidth > 900 ? 414 : 0) - pwCur) * Math.min(1, dt * 8);
  document.documentElement.style.setProperty('--pw', pwCur + 'px');
  camera.setViewOffset(innerWidth, innerHeight, pwCur / 2, 0, innerWidth, innerHeight);
  if (started && introT < 1) { introT = Math.min(1, introT + dt / 2.8); const e = 1 - Math.pow(1 - introT, 3); controls.enabled = introT >= 1; if (introT < 1) camera.position.lerpVectors(START, END, e); }
  controls.update();
  (composer && bloomOn) ? composer.render() : renderer.render(scene, camera);
}
animate();

addEventListener('resize', () => {
  camera.aspect = innerWidth / innerHeight; camera.updateProjectionMatrix(); renderer.setSize(innerWidth, innerHeight);
  if (composer) composer.setSize(innerWidth, innerHeight); drawTL();
});
drawTL();
$('bootmsg').textContent = `${N} frames carregados. ${AUDIT.chain_valid ? 'Cadeia íntegra.' : 'ATENÇÃO: cadeia quebrada.'}`;
setTimeout(() => { $('boot').classList.add('off'); started = true; START.copy(camera.position); }, 1500);
</script>
</body>
</html>
"""


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def main():
    csv_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CSV
    audit = load_and_audit_firewall_csv(csv_path)
    out_html = os.path.join(SCRIPT_DIR, "sphy_firewall_webgl.html")
    with open(out_html, "w", encoding="utf-8") as f:
        f.write(HTML_TEMPLATE.replace("__AUDIT_JSON__", json.dumps(audit)))

    with socketserver.TCPServer(("127.0.0.1", 0), QuietHandler) as httpd:
        port = httpd.server_address[1]
        url = f"http://127.0.0.1:{port}/{os.path.basename(out_html)}"
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        print(f"[SPHY Firewall WebGL 12Q] {url} ({audit['total_frames']} frames | SHA-512 válido: {audit['chain_valid']})")
        webbrowser.open(url)
        try:
            th.join()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
