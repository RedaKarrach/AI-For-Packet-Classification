"use strict";
// flowmap's web page: results, a live demo of the model, the test results, how to run it.
// Same page in three places: `flowmap web` (local server), GitHub Pages (demo.json), and the
// offline HTML report (window.FLOWMAP_REPORT). French first, English on the switch.

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const store = {
  get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } },
};
let LANG = store.get("fm-lang") === "en" ? "en" : "fr";
let THEME = store.get("fm-theme") || (window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
const L = (fr, en) => (LANG === "fr" ? fr : en);

// ---------------------------------------------------------------- numbers

const LOC = () => (LANG === "fr" ? "fr-FR" : "en-GB");
const fmt = (x, d) => (x == null || Number.isNaN(+x) ? "–" : (+x).toLocaleString(LOC(), { minimumFractionDigits: d, maximumFractionDigits: d }));
const pct = (x, d = 0) => (x == null ? "–" : fmt(x * 100, d) + L(" %", "%"));
const num = (x) => {
  if (x == null || Number.isNaN(+x)) return "–";
  const a = Math.abs(x);
  if (Number.isInteger(x) || a >= 1000) return fmt(Math.round(x), 0);
  if (a >= 10) return fmt(x, 1);
  return a === 0 ? "0" : (+x).toLocaleString(LOC(), { maximumSignificantDigits: 3 });
};
const per100 = (p) => (p >= 0.1 ? fmt(Math.round(p * 100), 0) : fmt(p * 100, 1));

// ---------------------------------------------------------------- colours and words

const PALETTE = {
  dark: ["#d98a90", "#d9b45a", "#8fb39a", "#8aa4c8", "#c98a5a", "#b48ab8", "#6fb3ad", "#e07a6a", "#a8b06a", "#c9a98f", "#7f9fd9", "#d27fa8"],
  light: ["#9c2f3c", "#8a6a14", "#3f7a56", "#3d6390", "#8f4f22", "#6e4a7a", "#2f7a74", "#b0473a", "#5f6a1f", "#7a5e48", "#4a64a8", "#9a3f6e"],
};
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const ccolor = (i) => (PALETTE[THEME] || PALETTE.dark)[i % 12];
const truthColor = (v) => (v ? css("--pos") : css("--ok"));

const NAMES = {
  fr: { dur: "durée (s)", spkts: "paquets envoyés", dpkts: "paquets reçus", sbytes: "octets envoyés", dbytes: "octets reçus", rate: "paquets / seconde", sttl: "TTL envoyé", dttl: "TTL reçu", smean: "taille moy. envoyée", dmean: "taille moy. reçue" },
  en: { dur: "duration (s)", spkts: "packets sent", dpkts: "packets received", sbytes: "bytes sent", dbytes: "bytes received", rate: "packets / second", sttl: "TTL sent", dttl: "TTL received", smean: "avg size sent", dmean: "avg size received" },
};
const nm = (f) => NAMES[LANG][f] || f;

const FR_PHRASES = [
  ["high-rate short exchanges", "échanges courts à haut débit"], ["quick request / answer", "requête / réponse rapide"],
  ["small conversations", "petites conversations"], ["two-way sessions", "sessions bidirectionnelles"],
  ["unanswered flows", "flux sans réponse"], ["one-way probes", "sondes sans réponse"], ["one-way bursts", "rafales sans réponse"],
  ["bulk downloads", "gros téléchargements"], ["bulk uploads", "gros envois"],
  ["few or no packets back", "peu de paquets en retour"], ["little or nothing returned", "peu de retour"],
  ["many packets sent", "beaucoup de paquets envoyés"], ["few packets sent", "peu de paquets envoyés"],
  ["many packets back", "beaucoup de paquets reçus"], ["very short flows", "très courts"], ["long flows", "longs"],
  ["large uploads", "gros envois"], ["tiny requests", "petites requêtes"], ["large downloads", "gros téléchargements"],
  ["high packet rate", "débit de paquets élevé"], ["low packet rate", "débit de paquets faible"],
  ["high source TTL", "TTL envoyé élevé"], ["low source TTL", "TTL envoyé bas"], ["high answer TTL", "TTL reçu élevé"], ["low answer TTL", "TTL reçu bas"],
  ["big source packets", "gros paquets source"], ["small source packets", "petits paquets source"],
  ["big answer packets", "gros paquets de réponse"], ["small answer packets", "petits paquets de réponse"],
];
const tr = (s) => (LANG !== "fr" || !s ? s : FR_PHRASES.reduce((out, [en, fr]) => out.split(en).join(fr), s));

const S = { mode: "static", report: null, tests: null, job: null, files: [], source: null, scatter: "cluster", demo: null, version: "" };

// ---------------------------------------------------------------- charts

const svg = (w, h, body) => `<svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="xMidYMid meet">${body}</svg>`;

function stacked(rows, colorOf, labelOf) {
  const W = 520, H = 230, Lm = 44, R = 6, T = 8, B = 30, keys = ["NORMAL", "ATTACK"];
  const bw = (W - Lm - R) / rows.length, Y = (v) => T + (1 - v) * (H - T - B);
  let g = "";
  [0, 0.5, 1].forEach((v) => { g += `<line class="grid" x1="${Lm}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${Lm - 6}" y="${Y(v) + 4}" text-anchor="end">${pct(v)}</text>`; });
  rows.forEach((r, i) => {
    let acc = 0;
    const x = Lm + i * bw + bw * 0.18, w = bw * 0.64;
    keys.forEach((k) => {
      const v = r.values[k] || 0;
      if (v > 0) g += `<rect x="${x}" y="${Y(acc + v)}" width="${w}" height="${Y(acc) - Y(acc + v)}" style="fill:${colorOf(k)}"><title>${esc(r.label)} · ${labelOf(k)} ${pct(v)}</title></rect>`;
      acc += v;
    });
    g += `<text x="${x + w / 2}" y="${H - B + 16}" text-anchor="middle">${esc(r.label)}</text>`;
  });
  return svg(W, H, g) + `<div class="legend">${keys.map((k) => `<span><i style="background:${colorOf(k)}"></i>${labelOf(k)}</span>`).join("")}</div>`;
}

function drawScatter(canvas, r, color, extra) {
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1, w = canvas.clientWidth || 500, h = Math.round(w * 0.62);
  canvas.width = w * dpr; canvas.height = h * dpr; canvas.style.height = h + "px";
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  const p = r.points;
  const q = (a, f) => { const s = a.slice().sort((x, y) => x - y); return s[Math.floor(f * (s.length - 1))]; };
  let x0 = q(p.pc1, 0.003), x1 = q(p.pc1, 0.997), y0 = q(p.pc2, 0.003), y1 = q(p.pc2, 0.997);
  const px = (x1 - x0) * 0.06, py = (y1 - y0) * 0.08; x0 -= px; x1 += px; y0 -= py; y1 += py;
  const X = (x) => 8 + ((x - x0) / (x1 - x0)) * (w - 16), Y = (y) => h - 8 - ((y - y0) / (y1 - y0)) * (h - 16);
  ctx.globalAlpha = 0.6;
  for (let i = 0; i < p.pc1.length; i++) { ctx.fillStyle = color(i); ctx.beginPath(); ctx.arc(X(p.pc1[i]), Y(p.pc2[i]), 1.8, 0, 6.283); ctx.fill(); }
  ctx.globalAlpha = 1;
  if (extra) {
    ctx.strokeStyle = css("--warn"); ctx.lineWidth = 2.5; ctx.beginPath(); ctx.arc(X(extra[0]), Y(extra[1]), 11, 0, 6.283); ctx.stroke();
    ctx.fillStyle = css("--warn"); ctx.beginPath(); ctx.arc(X(extra[0]), Y(extra[1]), 4, 0, 6.283); ctx.fill();
  }
}
const scatterColor = (r, mode) => (mode === "truth" && r.points.label
  ? ((a, n) => (i) => (r.points.label[i] ? a : n))(truthColor(1), truthColor(0))
  : (i) => ccolor(r.points.cluster[i]));

// ---------------------------------------------------------------- sections

function results(r) {
  const rv = r.reveal, t = r.ttl, rt = (r.redteam || {}).round1_strict;
  const rows = [
    [num(r.meta.flows), L("connexions analysées", "connections analysed"), esc(r.meta.source)],
    [String(r.sweep.k), L("groupes trouvés", "groups found"), L("sans connaître les réponses (PCA + K-Means)", "without knowing the answers (PCA + K-Means)")],
  ];
  if (rv) {
    const one = rv.block_rule.prevalence.find((x) => x.prevalence === 0.01);
    rows.push([pct(rv.purity), L("connexions bien rangées", "connections sorted right"), L(`référence sans modèle : ${pct(rv.baseline_all_attack)}`, `baseline without a model: ${pct(rv.baseline_all_attack)}`)]);
    rows.push([pct(rv.block_rule.tpr), L("attaques arrêtées si on bloque les groupes « attaque »", "attacks stopped by blocking the \"attack\" groups"), L(`mais ${pct(rv.block_rule.fpr)} du trafic normal bloqué aussi`, `but ${pct(rv.block_rule.fpr)} of normal traffic blocked too`)]);
    rows.push([`${per100(one.precision)} / 100`, L("alertes justes sur un vrai réseau", "right alerts on a real network"), L("si 1 % du trafic est malveillant", "if 1% of traffic is malicious")]);
    if (t) rows.push([pct(t.lab_rule_accuracy), L("bonnes réponses avec une seule règle sur le TTL", "right answers with a single rule on the TTL"), L("biais du jeu de données", "a bias of the dataset")]);
    if (rt && rt.min_changes != null) rows.push([String(rt.min_changes), L("mesure à changer pour tromper le modèle", "measure to change to fool the model"), L(`${pct(rt.success)} des attaques testées`, `${pct(rt.success)} of the tested attacks`)]);
  }
  return `<section id="results"><h2><span class="n">1</span>${L("Résultats", "Results")}</h2>
    <div class="scroll"><table>${rows.map(([v, what, note]) => `<tr><td class="v">${v}</td><td>${what}</td><td class="muted">${note}</td></tr>`).join("")}</table></div></section>`;
}

function charts(r) {
  const rv = r.reveal;
  const modes = [["cluster", L("par groupe", "by group")], ...(r.points.label ? [["truth", L("vraie réponse", "real answer")]] : [])];
  let h = `<section id="charts"><h2><span class="n">2</span>${L("En images", "In pictures")}</h2><div class="two">
    <div class="box"><div class="t">${L("Chaque point est une connexion (PCA, 2 axes).", "Each dot is a connection (PCA, 2 axes).")}</div>
      <div class="chips" id="sc">${modes.map(([k, l]) => `<button class="chip ${S.scatter === k ? "on" : ""}" data-c="${k}">${l}</button>`).join("")}</div>
      <canvas id="scatter" aria-label="PCA"></canvas><div class="legend" id="sclegend"></div></div>`;
  if (rv) {
    const rows = rv.clusters.map((c) => ({ label: String(c.id), values: { NORMAL: 1 - c.attack_share, ATTACK: c.attack_share } }));
    h += `<div class="box"><div class="t">${L("Part d'attaques réelle dans chaque groupe.", "Real share of attacks in each group.")}</div>${stacked(rows, (k) => truthColor(k === "ATTACK" ? 1 : 0), (k) => (k === "ATTACK" ? L("attaque", "attack") : "normal"))}</div>`;
  }
  return h + `</div></section>`;
}
function drawCharts(r) {
  const draw = () => {
    drawScatter($("scatter"), r, scatterColor(r, S.scatter));
    $("sclegend").innerHTML = S.scatter === "truth"
      ? `<span><i style="background:${truthColor(0)}"></i>normal</span><span><i style="background:${truthColor(1)}"></i>${L("attaque", "attack")}</span>`
      : r.clusters.map((c) => `<span><i style="background:${ccolor(c.id)}"></i>${c.id}</span>`).join("");
    $("sc").querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.dataset.c === S.scatter));
  };
  $("sc").querySelectorAll("button").forEach((b) => { b.onclick = () => { S.scatter = b.dataset.c; draw(); }; });
  draw();
}

function groups(r) {
  const per = r.reveal ? Object.fromEntries(r.reveal.clusters.map((c) => [c.id, c])) : {};
  const rows = r.clusters.map((c) => {
    const p = per[c.id];
    return `<tr><td class="n">${c.id}</td><td><span class="dot" style="background:${ccolor(c.id)}"></span>${esc(tr(c.name))}</td><td class="n">${num(c.size)}</td>
      <td>${p ? `${pct(p.attack_share)}<div class="share"><i style="width:${(p.attack_share * 100).toFixed(1)}%"></i></div>` : "–"}</td>
      <td class="muted">${p && p.top_categories.length ? p.top_categories.slice(0, 2).map(([k, v]) => `${esc(k)} ${pct(v)}`).join(", ") : ""}</td></tr>`;
  }).join("");
  return `<section id="groups"><h2><span class="n">3</span>${L("Les groupes", "The groups")}</h2>
    <p class="cap">${L("Les noms viennent des chiffres de chaque groupe, pas des réponses.", "The names come from each group's numbers, not from the answers.")}</p>
    <div class="scroll"><table><tr><th class="n">#</th><th>${L("comportement", "behaviour")}</th><th class="n">${L("connexions", "connections")}</th><th>${L("attaques", "attacks")}</th><th>${L("types principaux", "main types")}</th></tr>${rows}</table></div></section>`;
}

// live demo: the real model, running in the browser
function demo(r) {
  if (!r.playground || !r.playground.length || !r.model.clusters[0].majority) return "";
  return `<section id="demo"><h2><span class="n">4</span>${L("Démo en direct", "Live demo")}</h2>
    <p class="cap">${L("Le modèle tourne dans votre navigateur. Choisissez une connexion, changez une valeur si vous voulez, et comparez sa réponse à la vraie.", "The model runs in your browser. Pick a connection, change a value if you like, and compare its answer with the real one.")}</p>
    <div class="demo"><div class="box"><div class="row" style="margin-bottom:10px"><label class="field">${L("connexion", "connection")}<select id="d_pick"></select></label>
      <button class="btn ghost" id="d_reset">${L("valeurs d'origine", "original values")}</button></div><div class="inputs" id="d_inputs"></div></div>
    <div class="box"><div id="d_out"></div><button class="btn" id="d_find" style="margin-top:12px">${L("plus petit changement qui trompe le modèle", "smallest change that fools the model")}</button><div class="found" id="d_found"></div>
      <canvas id="d_map" style="margin-top:12px"></canvas></div></div></section>`;
}
function runDemo(r) {
  if (!$("d_pick")) return;
  const m = r.model, P = r.playground;
  if (!S.demo) {
    // open on an example the model gets right; the wrong ones are still in the list
    const right = P.findIndex((p) => (m.clusters[FlowEngine.assign(m, m.features.map((f) => p.flow[f])).cluster].majority === "ATTACK") === (p.category !== "Normal"));
    S.demo = { idx: Math.max(right, 0), x: null };
  }
  $("d_pick").innerHTML = P.map((p, i) => `<option value="${i}">#${i + 1} · ${p.category === "Normal" ? "normal" : L("attaque", "attack") + " (" + esc(p.category) + ")"}</option>`).join("");
  $("d_pick").value = String(S.demo.idx);
  const base = () => m.features.map((f) => P[S.demo.idx].flow[f]);
  const inputs = () => {
    $("d_inputs").innerHTML = m.features.map((f, i) => `<label id="dl_${i}">${esc(nm(f))}<input type="number" step="any" min="0" value="${+S.demo.x[i].toPrecision(6)}" data-i="${i}"></label>`).join("");
    $("d_inputs").querySelectorAll("input").forEach((el) => { el.oninput = () => { const v = +el.value; S.demo.x[+el.dataset.i] = v >= 0 ? v : 0; $("d_found").textContent = ""; show(); }; });
  };
  const show = () => {
    const z = FlowEngine.transform(m, S.demo.x), a = FlowEngine.assignZ(m, z), c = m.clusters[a.cluster];
    const saysAttack = c.majority === "ATTACK", p = P[S.demo.idx], isAttack = p.category !== "Normal";
    const b = base();
    m.features.forEach((f, i) => { const el = $("dl_" + i); if (el) el.classList.toggle("changed", Math.abs(S.demo.x[i] - b[i]) > 1e-9 * Math.max(1, Math.abs(b[i]))); });
    $("d_out").innerHTML = `<div class="muted">${L("le modèle dit", "the model says")}</div>
      <div class="verdict ${saysAttack ? "bad" : "good"}">${saysAttack ? L("ATTAQUE", "ATTACK") : "NORMAL"}</div>
      <div class="muted">${L("groupe", "group")} ${c.id} · ${esc(tr(c.name))} · ${pct(c.attack_share)} ${L("d'attaques", "attacks")}</div>
      <div style="margin-top:8px">${L("vraie réponse", "real answer")} : <b>${isAttack ? L("attaque", "attack") + " (" + esc(p.category) + ")" : "normal"}</b>
      ${saysAttack === isAttack ? `<span class="good">✓ ${L("correct", "right")}</span>` : `<span class="bad">✗ ${L("faux", "wrong")}</span>`}</div>`;
    $("d_find").classList.toggle("hidden", !saysAttack);
    drawScatter($("d_map"), r, (i) => ccolor(r.points.cluster[i]), FlowEngine.project(m, z));
  };
  const load = () => { S.demo.x = base(); $("d_found").textContent = ""; inputs(); show(); };
  $("d_pick").onchange = () => { S.demo.idx = +$("d_pick").value; load(); };
  $("d_reset").onclick = load;
  $("d_find").onclick = () => {
    const d = FlowEngine.disguise(m, S.demo.x, { maxChanges: 4 });
    if (d.end === null) { $("d_found").textContent = L("Aucun changement de 4 valeurs ou moins ne le trompe.", "No change of 4 values or fewer fools it."); return; }
    Object.entries(d.changes).forEach(([f, [, b]]) => { S.demo.x[m.features.indexOf(f)] = b; });
    $("d_found").textContent = Object.entries(d.changes).map(([f, [a, b]]) => `${nm(f)} : ${num(a)} → ${num(b)}`).join(", ") + L(" suffit.", " is enough.");
    inputs(); show();
  };
  if (!S.demo.x || S.demo.x.length !== m.features.length) load(); else { inputs(); show(); }
}

const TEST_GROUPS = {
  test_pipeline: ["l'analyse complète", "the full analysis"], test_data: ["lecture des données", "reading the data"],
  test_model: ["le modèle", "the model"], test_redteam: ["test de robustesse", "robustness test"],
  test_web_parity: ["navigateur = Python", "browser = Python"], test_web: ["serveur web", "web server"], test_cli: ["ligne de commande", "command line"],
};
function tests() {
  const t = S.tests;
  let h = `<section id="tests"><h2><span class="n">5</span>${L("Tests", "Tests")}</h2>`;
  if (!t) return h + `<p class="cap">${L("Lancez <code>uv run pytest</code> pour les exécuter.", "Run <code>uv run pytest</code> to run them.")}</p></section>`;
  const ok = t.failed === 0;
  h += `<p class="cap"><b class="${ok ? "good" : "bad"}">${t.passed} / ${t.total} ${L("tests passés", "tests passed")}</b> ${L("en", "in")} ${fmt(t.seconds, 1)} s · ${esc(t.date)} · Python ${esc(t.python)}.
    ${L("Ils tournent aussi à chaque push sur Linux, macOS et Windows", "They also run on every push on Linux, macOS and Windows")} (<a href="https://github.com/RedaKarrach/AI-For-Packet-Classification/actions">GitHub Actions</a>).</p>`;
  h += t.groups.map((g) => `<div class="group">${esc(L(...(TEST_GROUPS[g.file] || [g.file, g.file])))}</div><ul class="tests">${g.tests.map((x) => `<li class="${x.ok ? "" : "fail"}"><b>${x.ok ? "✓" : "✗"}</b>${esc(x.name)}</li>`).join("")}</ul>`).join("");
  return h + `</section>`;
}

function runIt(r) {
  let h = `<section id="run"><h2><span class="n">6</span>${L("Le lancer chez vous", "Run it yourself")}</h2>
    <pre><code>uv tool install git+https://github.com/RedaKarrach/AI-For-Packet-Classification
flowmap demo        # ${L("exemple inventé, sans jeu de données", "made-up example, no dataset needed")}
flowmap web         # ${L("cette page, sur votre machine", "this page, on your machine")}</code></pre>
    <p class="cap">${L("Détails et options dans le", "Details and options in the")} <a href="https://github.com/RedaKarrach/AI-For-Packet-Classification#readme">README</a>.</p>`;
  if (S.mode === "local" && S.job) {
    h += `<div class="group">${L("Tester le modèle sur un autre fichier", "Test the model on another file")}</div>
      <div class="row"><label class="field">${L("fichier", "file")}<select id="t_file">${S.files.filter((f) => f.name !== r.meta.source).concat(S.files.filter((f) => f.name === r.meta.source)).map((f) => `<option value="${esc(f.path)}">${esc(f.name)}</option>`).join("")}</select></label>
      <button class="btn" id="t_go">${L("lancer", "run")}</button>
      <a class="btn ghost" href="api/download?id=${S.job}&what=html">${L("rapport HTML", "HTML report")}</a>
      <a class="btn ghost" href="api/download?id=${S.job}&what=model">${L("modèle", "model")}</a></div><div id="t_out" style="margin-top:12px"></div>`;
  }
  return h + `</section>`;
}
function wireTest() {
  if (!$("t_go")) return;
  $("t_go").onclick = async () => {
    $("t_out").innerHTML = `<p class="muted">…</p>`;
    try {
      const ev = await (await fetch(`api/predict?id=${S.job}&source=file&path=${encodeURIComponent($("t_file").value)}`, { method: "POST" })).json();
      if (ev.error) throw new Error(ev.error);
      const e = ev.eval;
      $("t_out").innerHTML = e ? `<table>${[
        [pct(e.accuracy), L("bien rangées", "sorted right"), L(`référence ${pct(e.baseline)}`, `baseline ${pct(e.baseline)}`)],
        [pct(e.recall), L("attaques repérées", "attacks caught"), ""],
        [pct(e.fpr), L("trafic normal bloqué", "normal traffic blocked"), ""],
      ].map(([v, a, b]) => `<tr><td class="v">${v}</td><td>${a}</td><td class="muted">${b}</td></tr>`).join("")}</table>` : `<p>${num(ev.flows)} ${L("connexions placées.", "connections placed.")}</p>`;
    } catch (err) { $("t_out").innerHTML = `<p class="err">${esc(err.message)}</p>`; }
  };
}

// ---------------------------------------------------------------- page

function renderAll() {
  document.documentElement.lang = LANG;
  document.documentElement.dataset.theme = THEME;
  document.querySelectorAll(".switch button").forEach((b) => b.classList.toggle("on", b.dataset.lang === LANG));
  $("intro").innerHTML = L("flowmap range des connexions réseau en groupes <b>sans connaître les réponses</b> (PCA + K-Means), puis vérifie le résultat avec les vraies étiquettes. ",
    "flowmap sorts network connections into groups <b>without knowing the answers</b> (PCA + K-Means), then checks the result against the real labels. ") +
    (S.mode === "static" ? L("Démo calculée sur le jeu de données UNSW-NB15.", "Demo computed on the UNSW-NB15 dataset.") : S.mode === "local" ? L("Tourne sur votre machine.", "Running on your machine.") : "");
  drawLoader();
  const r = S.report;
  $("content").innerHTML = r ? results(r) + charts(r) + groups(r) + demo(r) + tests() + runIt(r) : (S.mode === "local" ? tests() : "");
  if (r) { drawCharts(r); runDemo(r); wireTest(); }
  $("footer").innerHTML = `<span>flowmap ${esc((r && r.meta.version) || S.version)}</span><a href="https://github.com/RedaKarrach/AI-For-Packet-Classification">${L("code source", "source code")}</a>
    <span>UNSW-NB15 : N. Moustafa, J. Slay, 2015</span><span>LAB 03 · ${L("IA pour la cybersécurité", "AI for cybersecurity")}</span><span>Reda Karrach</span>`;
}

function drawLoader() {
  const wrap = $("loaderwrap");
  if (S.mode !== "local") { wrap.innerHTML = ""; return; }
  const srcs = [...S.files.map((f) => ["file:" + f.path, f.name]), ["demo", L("exemple inventé", "made-up example")], ["upload", L("téléverser un CSV", "upload a CSV")]];
  if (!srcs.some(([k]) => k === S.source)) {
    const lab = S.files.find((f) => /testing/i.test(f.name)) || S.files[0];
    S.source = lab ? "file:" + lab.path : "demo";
  }
  const sample = $("o_sample") ? $("o_sample").value : "12000";
  wrap.innerHTML = `<div class="box" style="margin-top:14px"><div class="chips">${srcs.map(([k, l]) => `<button class="chip ${k === S.source ? "on" : ""}" data-s="${esc(k)}">${esc(l)}</button>`).join("")}</div>
    ${S.source === "upload" ? `<input type="file" id="up" accept=".csv" style="margin-bottom:10px">` : ""}
    <div class="row"><label class="field">${L("connexions", "connections")}<input type="number" id="o_sample" value="${esc(sample)}" min="0" step="1000"></label>
    <button class="btn" id="go">${L("analyser", "analyse")}</button><span class="muted" style="font-size:13px;padding-bottom:9px">${L("20 à 60 s", "20 to 60 s")}</span></div></div>`;
  wrap.querySelectorAll(".chip").forEach((b) => { b.onclick = () => { S.source = b.dataset.s; drawLoader(); }; });
  $("go").onclick = startJob;
}

function setProgress(text, frac) {
  $("progress").classList.remove("hidden");
  $("progtext").innerHTML = text;
  $("progbar").style.width = Math.round((frac || 0) * 100) + "%";
}

async function startJob() {
  $("error").textContent = "";
  const q = new URLSearchParams({ sample: $("o_sample").value || "0" });
  const opts = { method: "POST" };
  if (S.source === "demo") q.set("source", "demo");
  else if (S.source === "upload") {
    const f = $("up") && $("up").files[0];
    if (!f) { $("error").textContent = L("choisissez un fichier CSV", "pick a CSV file"); return; }
    q.set("source", "upload"); q.set("name", f.name); opts.body = f;
  } else { q.set("source", "file"); q.set("path", S.source.slice(5)); }
  $("go").disabled = true;
  setProgress(L("démarrage", "starting"), 0.02);
  try {
    const j = await (await fetch("api/analyze?" + q.toString(), opts)).json();
    if (j.error) throw new Error(j.error);
    poll(j.job);
  } catch (e) { $("error").textContent = e.message; $("go").disabled = false; $("progress").classList.add("hidden"); }
}

async function poll(id) {
  try {
    const j = await (await fetch("api/job?id=" + encodeURIComponent(id))).json();
    if (j.state === "running") { setProgress(`${esc(j.log[j.log.length - 1] || "…")} · ${fmt(j.seconds, 0)} s`, j.progress); setTimeout(() => poll(id), 700); return; }
    $("progress").classList.add("hidden");
    if (j.state === "error") { $("error").textContent = j.error; if ($("go")) $("go").disabled = false; return; }
    S.job = id; S.report = j.report; S.demo = null;
    renderAll();
  } catch (e) { $("error").textContent = e.message; }
}

async function loadTests() {
  try { const res = await fetch("tests.json"); if (res.ok) S.tests = await res.json(); } catch (e) { /* optional */ }
}

async function boot() {
  document.documentElement.dataset.theme = THEME;
  document.querySelectorAll(".switch button").forEach((b) => { b.onclick = () => { LANG = b.dataset.lang; store.set("fm-lang", LANG); renderAll(); }; });
  $("theme").onclick = () => { THEME = THEME === "dark" ? "light" : "dark"; store.set("fm-theme", THEME); renderAll(); };
  if (window.FLOWMAP_REPORT) { S.mode = "file"; S.report = window.FLOWMAP_REPORT; S.tests = window.FLOWMAP_TESTS || null; renderAll(); return; }
  try {
    const st = await (await fetch("api/status")).json();
    S.mode = "local"; S.files = st.files || []; S.version = st.version;
    await loadTests();
    renderAll();
    if (st.preload) poll(st.preload);
    return;
  } catch (e) { /* not the local server: static demo */ }
  S.mode = "static";
  renderAll();
  setProgress(L("chargement", "loading"), 0.3);
  try {
    await loadTests();
    S.report = await (await fetch("demo.json")).json();
    $("progress").classList.add("hidden");
    renderAll();
  } catch (e) { $("progress").classList.add("hidden"); $("error").textContent = "demo.json : " + e.message; }
}

let lastWidth = window.innerWidth;
window.addEventListener("resize", () => {
  if (window.innerWidth === lastWidth || !S.report) return;
  lastWidth = window.innerWidth;
  drawCharts(S.report);
  if ($("d_map")) runDemo(S.report);
});
boot();
