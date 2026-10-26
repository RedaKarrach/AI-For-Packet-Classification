"use strict";
// flowmap's web UI. Three ways to get here, one renderer:
//   flowmap web         a local server: pick or upload a CSV, the analysis runs in Python
//   GitHub Pages        a static copy that loads demo.json (a report computed on UNSW-NB15)
//   flowmap --html      a single offline file with the report embedded (window.FLOWMAP_REPORT)
// French first, English on the switch, like redakarrach.github.io.

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const store = {
  get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } },
};

let LANG = store.get("fm-lang") === "en" ? "en" : "fr";
let THEME = store.get("fm-theme") || (window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
const L = (fr, en) => (LANG === "fr" ? fr : en);

// ---------------------------------------------------------------- numbers, in the reader's language

const LOC = () => (LANG === "fr" ? "fr-FR" : "en-GB");
const fmt = (x, d) => (x == null || Number.isNaN(+x) ? "–" : (+x).toLocaleString(LOC(), { minimumFractionDigits: d, maximumFractionDigits: d }));
const pct = (x, d = 1) => (x == null ? "–" : fmt(x * 100, d) + L(" %", "%"));
const num = (x) => {
  if (x == null || Number.isNaN(+x)) return "–";
  const a = Math.abs(x);
  if (a >= 1e6) return fmt(x / 1e6, 2) + L(" M", "M");
  if (Number.isInteger(x) || a >= 1000) return fmt(Math.round(x), 0);
  if (a >= 10) return fmt(x, 1);
  if (a === 0) return "0";
  return (+x).toLocaleString(LOC(), { maximumSignificantDigits: 3 });
};
const plural = (n, one, many) => (Math.abs(n) === 1 ? one : many);

// ---------------------------------------------------------------- colours, read from the theme

const PALETTE = {
  dark: ["#d98a90", "#d9b45a", "#8fb39a", "#8aa4c8", "#c98a5a", "#b48ab8", "#6fb3ad", "#e07a6a", "#a8b06a", "#c9a98f", "#7f9fd9", "#d27fa8"],
  light: ["#9c2f3c", "#8a6a14", "#3f7a56", "#3d6390", "#8f4f22", "#6e4a7a", "#2f7a74", "#b0473a", "#5f6a1f", "#7a5e48", "#4a64a8", "#9a3f6e"],
};
const CATS = ["Normal", "Generic", "Exploits", "Fuzzers", "DoS", "Reconnaissance", "Analysis", "Backdoor", "Shellcode", "Worms"];
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const pal = () => PALETTE[THEME] || PALETTE.dark;
const ccolor = (i) => pal()[i % pal().length];
const catColor = (c) => (c === "Normal" ? css("--ok") : pal()[(CATS.indexOf(c) + 11) % 12] || css("--faint"));
const truthColor = (v) => (v ? css("--pos") : css("--ok"));
const shareClass = (s) => (s == null ? "" : s >= 0.8 ? "bad" : s >= 0.4 ? "warn" : "good");
function rgb(hex) {
  const h = hex.replace("#", "");
  const n = parseInt(h.length === 3 ? h.split("").map((c) => c + c).join("") : h, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

// ---------------------------------------------------------------- words from the Python side, in French

const FR_PHRASES = [
  ["close to the overall average", "proche de la moyenne"],
  ["high-rate short exchanges", "échanges courts à haut débit"],
  ["quick request / answer", "requête / réponse rapide"],
  ["small conversations", "petites conversations"],
  ["two-way sessions", "sessions bidirectionnelles"],
  ["unanswered flows", "flux sans réponse"],
  ["one-way probes", "sondes sans réponse"],
  ["one-way bursts", "rafales sans réponse"],
  ["bulk downloads", "gros téléchargements"],
  ["bulk uploads", "gros envois"],
  ["few or no packets back", "peu ou pas de paquets en retour"],
  ["little or nothing returned", "peu ou rien en retour"],
  ["many packets sent", "beaucoup de paquets envoyés"],
  ["few packets sent", "peu de paquets envoyés"],
  ["many packets back", "beaucoup de paquets en retour"],
  ["very short flows", "flux très courts"],
  ["long flows", "flux longs"],
  ["large uploads", "gros envois"],
  ["tiny requests", "requêtes minuscules"],
  ["large downloads", "gros téléchargements"],
  ["high packet rate", "débit de paquets élevé"],
  ["low packet rate", "débit de paquets faible"],
  ["high source TTL", "TTL source élevé"],
  ["low source TTL", "TTL source bas"],
  ["high answer TTL", "TTL de réponse élevé"],
  ["low answer TTL", "TTL de réponse bas"],
  ["big source packets", "gros paquets source"],
  ["small source packets", "petits paquets source"],
  ["big answer packets", "gros paquets de réponse"],
  ["small answer packets", "petits paquets de réponse"],
];
const FR_VERDICTS = {
  "near-pure attack: worth a detection rule, after checking the normal flows in it": "attaque quasi pure : mérite une règle de détection, après vérification des flux normaux qu'il contient",
  "mostly attacks: investigate, do not auto-block (the normal flows in it would go too)": "surtout des attaques : enquêter, ne pas bloquer automatiquement (les flux normaux partiraient avec)",
  "mixed: the features do not separate attack from normal here, needs another signal": "mixte : les features ne séparent pas attaque et normal ici, il faut un autre signal",
  "mostly normal: baseline traffic with a few attacks hiding in it": "surtout normal : trafic de référence où se cachent quelques attaques",
  "normal baseline": "référence normale",
};
const tr = (s) => {
  if (LANG !== "fr" || !s) return s;
  if (FR_VERDICTS[s]) return FR_VERDICTS[s];
  let out = s;
  FR_PHRASES.forEach(([en, fr]) => { out = out.split(en).join(fr); });
  return out;
};
// the lab's own feature table (LAB 03, 1.2)
const FEAT_FR = {
  dur: ["Durée totale du flux", "un scan dure quelques microsecondes, un téléchargement plusieurs secondes"],
  spkts: ["Paquets source → destination", "envoi massif : DoS, transfert de données"],
  dpkts: ["Paquets destination → source", "0 paquet en retour : personne n'a répondu (port fermé, scan, flux filtré)"],
  sbytes: ["Octets source → destination", "gros envoi : upload, voire exfiltration"],
  dbytes: ["Octets destination → source", "gros retour : téléchargement de données ou d'une charge"],
  rate: ["Taux de paquets du flux", "très élevé sur un flux très court : outil automatisé"],
  sttl: ["TTL côté source", "dépend du système qui envoie et du chemin, pas de l'intention"],
  dttl: ["TTL côté destination", "idem, pour les réponses du serveur"],
  smean: ["Taille moyenne des paquets source", "petits paquets : contrôle, sondage ; gros : données"],
  dmean: ["Taille moyenne des paquets destination", "idem, pour les réponses"],
};
const featWhat = (r, f) => (LANG === "fr" && FEAT_FR[f] ? FEAT_FR[f][0] : (r.stats[f] || {}).what || "");
const featReveals = (r, f) => (LANG === "fr" && FEAT_FR[f] ? FEAT_FR[f][1] : (r.stats[f] || {}).reveals || "");

// readable names for the ten measures; the column name stays next to it in small print
const NAMES = {
  fr: { dur: "durée", spkts: "paquets envoyés", dpkts: "paquets reçus", sbytes: "octets envoyés", dbytes: "octets reçus", rate: "paquets / seconde", sttl: "TTL envoyé", dttl: "TTL reçu", smean: "taille moy. envoyée", dmean: "taille moy. reçue" },
  en: { dur: "duration", spkts: "packets sent", dpkts: "packets received", sbytes: "bytes sent", dbytes: "bytes received", rate: "packets / second", sttl: "TTL sent", dttl: "TTL received", smean: "avg size sent", dmean: "avg size received" },
};
const nm = (f) => NAMES[LANG][f] || f;
const fname = (f) => `${esc(nm(f))} <small class="faint">${esc(f)}</small>`;
const plainTrait = (t) => tr(String(t).replace(/\s*\([a-z]+ z [^)]*\)/, ""));
const per100 = (p) => (p >= 0.1 ? fmt(Math.round(p * 100), 0) : fmt(p * 100, 1));
const plain = (s) => `<p class="plain">${s}</p>`;
const tech = (title, body) => `<details class="tech"><summary>${title}</summary><div class="tech-body">${body}</div></details>`;

const S = { mode: "static", report: null, job: null, pg: null, files: [], source: null, scatter: "none", loaderOpen: true, observer: null };

// ---------------------------------------------------------------- charts (plain SVG, theme colours)

function svg(w, h, body, label) {
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="${esc(label || "")}" preserveAspectRatio="xMidYMid meet">${body}</svg>`;
}
function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}

function lineChart(xs, ys, o = {}) {
  const W = 580, H = 250, Lm = 56, R = 16, T = 18, B = 38;
  const ymin = o.ymin != null ? o.ymin : Math.min(...ys), ymax = o.ymax != null ? o.ymax : Math.max(...ys);
  const span = ymax - ymin || 1, xmin = Math.min(...xs), xmax = Math.max(...xs);
  const X = (x) => Lm + ((x - xmin) / (xmax - xmin || 1)) * (W - Lm - R);
  const Y = (y) => T + (1 - (y - ymin) / span) * (H - T - B);
  const color = o.color || "var(--accent-text)";
  let g = "";
  for (let i = 0; i <= 4; i++) {
    const v = ymin + (span * i) / 4;
    g += `<line class="grid" x1="${Lm}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${Lm - 8}" y="${Y(v) + 4}" text-anchor="end">${esc((o.yfmt || num)(v))}</text>`;
  }
  g += `<line class="axis" x1="${Lm}" y1="${H - B}" x2="${W - R}" y2="${H - B}"/>`;
  xs.forEach((x) => { g += `<text x="${X(x)}" y="${H - B + 18}" text-anchor="middle">${x}</text>`; });
  if (o.hline != null) g += `<line x1="${Lm}" x2="${W - R}" y1="${Y(o.hline)}" y2="${Y(o.hline)}" style="stroke:var(--faint)" stroke-dasharray="3 5"/><text x="${W - R}" y="${Y(o.hline) - 6}" text-anchor="end">${esc(o.hlabel || "")}</text>`;
  (o.marks || []).forEach(([x, label, c]) => {
    const right = X(x) > W - 130; // near the right edge: put the label on the left of the line
    g += `<line x1="${X(x)}" x2="${X(x)}" y1="${T - 4}" y2="${H - B}" style="stroke:${c}" stroke-dasharray="2 4"/><text x="${X(x) + (right ? -8 : 8)}" y="${H - B - 10}" text-anchor="${right ? "end" : "start"}" style="fill:${c}">${esc(label)}</text>`;
  });
  const area = `${X(xs[0])},${H - B} ` + xs.map((x, i) => `${X(x)},${Y(ys[i])}`).join(" ") + ` ${X(xs[xs.length - 1])},${H - B}`;
  if (o.area !== false) g += `<polygon points="${area}" style="fill:${color};opacity:.08"/>`;
  g += `<polyline fill="none" style="stroke:${color}" stroke-width="2.2" stroke-linejoin="round" points="${xs.map((x, i) => `${X(x)},${Y(ys[i])}`).join(" ")}"/>`;
  xs.forEach((x, i) => { g += `<circle cx="${X(x)}" cy="${Y(ys[i])}" r="3.6" style="fill:var(--bg);stroke:${color}" stroke-width="2"><title>${x} : ${esc((o.yfmt || num)(ys[i]))}</title></circle>`; });
  if (o.xlabel) g += `<text x="${(Lm + W - R) / 2}" y="${H - 2}" text-anchor="middle">${esc(o.xlabel)}</text>`;
  return svg(W, H, g, o.label);
}

function barChart(labels, values, o = {}) {
  const W = 580, H = o.h || 230, Lm = 56, R = 10, T = 22, B = o.rot ? 76 : 36;
  const max = niceMax(o.max || Math.max(...values, 1e-9));
  const bw = (W - Lm - R) / labels.length;
  const Y = (v) => T + (1 - v / max) * (H - T - B);
  let g = "";
  for (let i = 0; i <= 4; i++) {
    const v = (max * i) / 4;
    g += `<line class="grid" x1="${Lm}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${Lm - 8}" y="${Y(v) + 4}" text-anchor="end">${esc((o.yfmt || num)(v))}</text>`;
  }
  labels.forEach((lab, i) => {
    const x = Lm + i * bw + bw * 0.18, w = bw * 0.64, y = Y(values[i]);
    const col = typeof o.color === "function" ? o.color(i) : o.color || "var(--accent-text)";
    g += `<rect x="${x}" y="${y}" width="${w}" height="${Math.max(H - B - y, 0)}" rx="5" style="fill:${col}"><title>${esc(lab)} : ${esc((o.vfmt || num)(values[i]))}</title></rect>`;
    if (o.values !== false && labels.length <= 16) g += `<text x="${x + w / 2}" y="${y - 6}" text-anchor="middle" style="fill:var(--muted)">${esc((o.vfmt || num)(values[i]))}</text>`;
    g += o.rot
      ? `<text transform="translate(${x + w / 2},${H - B + 12}) rotate(-38)" text-anchor="end">${esc(lab)}</text>`
      : `<text x="${x + w / 2}" y="${H - B + 18}" text-anchor="middle">${esc(lab)}</text>`;
  });
  g += `<line class="axis" x1="${Lm}" y1="${H - B}" x2="${W - R}" y2="${H - B}"/>`;
  return svg(W, H, g, o.label);
}

function histChart(h, o = {}) {
  const W = 580, H = 210, Lm = 56, R = 10, T = 12, B = 38;
  const max = niceMax(Math.max(...h.counts));
  const n = h.counts.length, bw = (W - Lm - R) / n;
  const Y = (v) => T + (1 - v / max) * (H - T - B);
  let g = "";
  for (let i = 0; i <= 4; i++) {
    const v = (max * i) / 4;
    g += `<line class="grid" x1="${Lm}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${Lm - 8}" y="${Y(v) + 4}" text-anchor="end">${num(v)}</text>`;
  }
  h.counts.forEach((c, i) => {
    g += `<rect x="${Lm + i * bw + 0.5}" y="${Y(c)}" width="${Math.max(bw - 1.5, 1)}" height="${H - B - Y(c)}" rx="1.5" style="fill:${o.color || "var(--accent-text)"}"><title>${num(h.edges[i])} – ${num(h.edges[i + 1])} : ${c}</title></rect>`;
  });
  g += `<line class="axis" x1="${Lm}" y1="${H - B}" x2="${W - R}" y2="${H - B}"/>`;
  [0, Math.floor(n / 2), n].forEach((i) => { g += `<text x="${Lm + i * bw}" y="${H - B + 18}" text-anchor="middle">${num(h.edges[i])}</text>`; });
  if (o.xlabel) g += `<text x="${(Lm + W - R) / 2}" y="${H - 2}" text-anchor="middle">${esc(o.xlabel)}</text>`;
  return svg(W, H, g, o.label);
}

function stacked(rows, keys, colorOf, o = {}) {
  const W = 580, H = o.h || 250, Lm = 50, R = 10, T = 12, B = 36;
  const bw = (W - Lm - R) / rows.length;
  const Y = (v) => T + (1 - v) * (H - T - B);
  let g = "";
  [0, 0.25, 0.5, 0.75, 1].forEach((v) => { g += `<line class="grid" x1="${Lm}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${Lm - 8}" y="${Y(v) + 4}" text-anchor="end">${pct(v, 0)}</text>`; });
  rows.forEach((r, i) => {
    let acc = 0;
    const x = Lm + i * bw + bw * 0.16, w = bw * 0.68;
    keys.forEach((k) => {
      const v = r.values[k] || 0;
      if (v <= 0) return;
      g += `<rect x="${x}" y="${Y(acc + v)}" width="${w}" height="${Math.max(Y(acc) - Y(acc + v) - 1, 0.5)}" style="fill:${colorOf(k)}"><title>${esc(r.label)} · ${esc(k)} : ${pct(v)}</title></rect>`;
      acc += v;
    });
    g += `<text x="${x + w / 2}" y="${H - B + 18}" text-anchor="middle">${esc(r.label)}</text>`;
  });
  return svg(W, H, g, o.label) + `<div class="legend">${keys.map((k) => `<span><i style="background:${colorOf(k)}"></i>${esc(o.keyLabel ? o.keyLabel(k) : k)}</span>`).join("")}</div>`;
}

function heatColor(v, lim) {
  const t = Math.max(-1, Math.min(1, v / (lim || 1)));
  const [r, g, b] = rgb(t >= 0 ? css("--pos") : css("--neg"));
  return `rgba(${r},${g},${b},${(0.05 + 0.8 * Math.abs(t)).toFixed(3)})`;
}
function heatmap(rowLabels, colLabels, matrix, o = {}) {
  const lim = o.lim || Math.max(1, ...matrix.flat().map(Math.abs));
  let h = `<div class="scroll"><table class="hm"><tr><th></th>${colLabels.map((c) => `<th>${esc(c)}</th>`).join("")}</tr>`;
  matrix.forEach((row, i) => {
    h += `<tr><td class="rowh">${rowLabels[i]}</td>${row.map((v) => `<td style="background:${heatColor(v, lim)}" title="${esc(fmt(v, 3))}">${v == null ? "" : fmt(v, o.digits == null ? 2 : o.digits)}</td>`).join("")}</tr>`;
  });
  return h + "</table></div>";
}

function table(cols, rows, o = {}) {
  const head = cols.map((c) => `<th class="${c.n ? "n" : ""}">${esc(c.t)}</th>`).join("");
  const body = rows.map((r, i) => `<tr class="${o.sel && o.sel(i) ? "sel" : ""}">${r.map((v, j) => `<td class="${cols[j].n ? "n" : ""}">${v}</td>`).join("")}</tr>`).join("");
  return `<div class="scroll"><table><tr>${head}</tr>${body}</table></div>`;
}

function stats(items) {
  return `<div class="stats">${items.filter(Boolean).map(([v, l, cls]) => `<div><div class="v ${cls || ""}">${v}</div><div class="l">${l}</div></div>`).join("")}</div>`;
}

// ---------------------------------------------------------------- scatter (canvas)

function drawScatter(canvas, r, color, extra) {
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 600, h = Math.min(Math.round(w * 0.6), 540);
  canvas.width = w * dpr; canvas.height = h * dpr; canvas.style.height = h + "px";
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  const p = r.points;
  const xs = p.pc1.concat(r.clusters.map((c) => c.pc[0])), ys = p.pc2.concat(r.clusters.map((c) => c.pc[1]));
  const q = (a, f) => { const s = a.slice().sort((x, y) => x - y); return s[Math.floor(f * (s.length - 1))]; };
  let x0 = q(xs, 0.002), x1 = q(xs, 0.998), y0 = q(ys, 0.002), y1 = q(ys, 0.998);
  const px = (x1 - x0) * 0.06, py = (y1 - y0) * 0.07; x0 -= px; x1 += px; y0 -= py; y1 += py;
  const X = (x) => 30 + ((x - x0) / (x1 - x0)) * (w - 44), Y = (y) => h - 28 - ((y - y0) / (y1 - y0)) * (h - 44);
  ctx.fillStyle = css("--faint"); ctx.font = "12px 'Bricolage Grotesque', system-ui, sans-serif";
  ctx.fillText("PC1 →", w - 56, h - 10);
  ctx.save(); ctx.translate(14, 64); ctx.rotate(-Math.PI / 2); ctx.fillText("PC2 →", -40, 0); ctx.restore();
  ctx.globalAlpha = THEME === "light" ? 0.55 : 0.6;
  for (let i = 0; i < p.pc1.length; i++) {
    ctx.fillStyle = color(i);
    ctx.beginPath(); ctx.arc(X(p.pc1[i]), Y(p.pc2[i]), 1.9, 0, 6.283); ctx.fill();
  }
  ctx.globalAlpha = 1;
  if (S.scatter === "cluster" || extra) {
    r.clusters.forEach((c) => {
      const cx = X(c.pc[0]), cy = Y(c.pc[1]);
      ctx.fillStyle = css("--bg"); ctx.strokeStyle = ccolor(c.id); ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(cx, cy, 11, 0, 6.283); ctx.fill(); ctx.stroke();
      ctx.fillStyle = css("--fg"); ctx.font = "italic 15px 'Instrument Serif', Georgia, serif"; ctx.textAlign = "center";
      ctx.fillText(String(c.id), cx, cy + 5); ctx.textAlign = "start";
    });
  }
  if (extra) {
    const ex = X(extra[0]), ey = Y(extra[1]);
    ctx.strokeStyle = css("--warn"); ctx.lineWidth = 2.5;
    ctx.beginPath(); ctx.arc(ex, ey, 13, 0, 6.283); ctx.stroke();
    ctx.fillStyle = css("--warn"); ctx.beginPath(); ctx.arc(ex, ey, 4.5, 0, 6.283); ctx.fill();
  }
}
function scatterColor(r, mode) {
  const p = r.points;
  if (mode === "cluster") return (i) => ccolor(p.cluster[i]);
  if (mode === "truth" && p.label) { const a = truthColor(1), n = truthColor(0); return (i) => (p.label[i] ? a : n); }
  if (mode === "category" && p.category) return (i) => catColor(p.category[i]);
  if (mode === "anomaly") {
    const [lo, hi] = r.anomaly.score_range, [r1, g1, b1] = rgb(css("--neg")), [r2, g2, b2] = rgb(css("--pos"));
    return (i) => { const t = Math.min(1, Math.max(0, (p.anomaly[i] - lo) / (hi - lo || 1))); return `rgb(${Math.round(r1 + (r2 - r1) * t)},${Math.round(g1 + (g2 - g1) * t)},${Math.round(b1 + (b2 - b1) * t)})`; };
  }
  const f = css("--muted");
  return () => f;
}
function scatterLegend(r, mode) {
  if (mode === "cluster") return r.clusters.map((c) => `<span><i style="background:${ccolor(c.id)}"></i>${c.id} · ${esc(tr(c.name))}</span>`).join("");
  if (mode === "truth") return `<span><i style="background:${truthColor(0)}"></i>NORMAL</span><span><i style="background:${truthColor(1)}"></i>ATTACK</span>`;
  if (mode === "category") return CATS.map((k) => `<span><i style="background:${catColor(k)}"></i>${k}</span>`).join("");
  if (mode === "anomaly") return `<span>${L("bleu : habituel · rouge : inhabituel", "blue: usual · red: unusual")}</span>`;
  return `<span>${L("un point par connexion, sans couleur : c'est tout ce que voit l'IA", "one dot per connection, no colour: this is all the AI sees")}</span>`;
}

// ---------------------------------------------------------------- the story, in both languages

function takeaways(r) {
  const out = [], rv = r.reveal, k = r.sweep.k;
  out.push(L(`L'IA a rangé les connexions en ${k} groupes qui se ressemblent, sans savoir lesquelles étaient des attaques.`,
    `The AI sorted the connections into ${k} groups of look-alikes, without knowing which ones were attacks.`));
  if (!rv) {
    out.push(L("Ce fichier ne contient pas la vraie réponse : les groupes sont décrits, pas notés.", "This file has no answers: the groups are described, not graded."));
    return out;
  }
  const top = rv.clusters.slice().sort((a, b) => b.attack_share - a.attack_share || b.attack - a.attack)[0];
  const topName = tr(r.clusters.find((c) => c.id === top.id).name);
  out.push(L(`Le groupe ${top.id} (${topName}) est à ${pct(top.attack_share, 0)} fait d'attaques et en contient ${pct(top.attacks_captured, 0)} au total.`,
    `Group ${top.id} (${topName}) is ${pct(top.attack_share, 0)} attacks and holds ${pct(top.attacks_captured, 0)} of them overall.`));
  const br = rv.block_rule, one = br.prevalence.find((x) => x.prevalence === 0.01);
  out.push(L(`Bloquer les groupes « attaque » en arrêterait ${pct(br.tpr, 0)}, mais bloquerait aussi ${pct(br.fpr, 0)} du trafic normal.`,
    `Blocking the "attack" groups would stop ${pct(br.tpr, 0)} of attacks, but also block ${pct(br.fpr, 0)} of normal traffic.`));
  out.push(L(`Sur un vrai réseau (environ 1 % d'attaques), seules ${per100(one.precision)} alertes sur 100 seraient justes.`,
    `On a real network (about 1% attacks), only ${per100(one.precision)} alerts out of 100 would be right.`));
  if (r.ttl) {
    out.push(L(`Une règle toute simple sur le TTL devine juste ${pct(r.ttl.lab_rule_accuracy, 0)} du temps, mieux que l'IA (${pct(r.ttl.kmeans_purity, 0)}). C'est un biais du jeu de données, pas une vraie leçon sur les attaques.`,
      `A very simple rule on the TTL is right ${pct(r.ttl.lab_rule_accuracy, 0)} of the time, better than the AI (${pct(r.ttl.kmeans_purity, 0)}). That is a bias of the dataset, not a real lesson about attacks.`));
  }
  const ae = r.anomaly_eval;
  if (ae && ae.auc_iforest != null && ae.auc_iforest < 0.5) {
    out.push(L("Chercher les connexions « bizarres » ne marche pas ici : les attaques sont justement le trafic le plus répétitif.",
      "Looking for \"strange\" connections does not work here: the attacks are the most repetitive traffic."));
  }
  const rt = r.redteam || {};
  if (rt.round1_strict && rt.round1_strict.min_changes != null) {
    out.push(L(`Test de robustesse : le modèle se trompe dès qu'on modifie ${rt.round1_strict.min_changes} seule mesure sur une attaque. Il est fragile.`,
      `Robustness test: the model gets it wrong as soon as ${rt.round1_strict.min_changes} single measure of an attack is changed. It is fragile.`));
  }
  return out;
}

// ---------------------------------------------------------------- hero

function steps() {
  return `<ol class="steps">
    <li><b>${L("L'IA regroupe", "The AI groups")}</b><span>${L("des milliers de connexions, sans savoir lesquelles sont des attaques.", "thousands of connections, without knowing which are attacks.")}</span></li>
    <li><b>${L("On révèle la réponse", "The answers come out")}</b><span>${L("et on regarde si ses groupes aident vraiment un analyste.", "and we check whether its groups really help an analyst.")}</span></li>
    <li><b>${L("On teste sa solidité", "We test how solid it is")}</b><span>${L("en cherchant la plus petite modification qui le fait se tromper.", "by looking for the smallest change that makes it wrong.")}</span></li>
  </ol>`;
}

function heroHTML(r) {
  const kick = `<span class="kicker">${L("LAB 03 · IA pour la cybersécurité", "LAB 03 · AI for cybersecurity")}</span>`;
  if (!r) {
    return `<header class="hero">${kick}<h1>${L("Une IA trie le trafic réseau <em>sans connaître les réponses.</em>", "An AI sorts network traffic <em>without knowing the answers.</em>")}</h1>
      <p class="lead">${L("Choisissez un fichier ci-dessous et lancez l'analyse.", "Pick a file below and start the analysis.")}</p>${steps()}</header>`;
  }
  const rv = r.reveal, t = r.ttl, rt = (r.redteam || {}).round1_strict, k = r.sweep.k;
  let h1;
  if (t && rv && t.lab_rule_accuracy > t.kmeans_purity) h1 = L(`L'IA trouve ${k} groupes toute seule. <em>Une règle d'une ligne fait mieux.</em>`, `The AI finds ${k} groups on its own. <em>A one-line rule does better.</em>`);
  else if (rv) h1 = L(`L'IA range bien ${pct(rv.purity, 0)} des connexions. <em>Pas assez pour bloquer à l'aveugle.</em>`, `The AI sorts ${pct(rv.purity, 0)} of connections right. <em>Not enough to block blindly.</em>`);
  else h1 = L(`${k} comportements dans ${num(r.meta.flows)} connexions, <em>sans aucune réponse fournie.</em>`, `${k} behaviours in ${num(r.meta.flows)} connections, <em>with no answers given.</em>`);
  const lead = L(`${num(r.meta.flows)} connexions réseau de <b>${esc(r.meta.source)}</b>, avec 10 mesures chacune : durée, octets, paquets…`,
    `${num(r.meta.flows)} network connections from <b>${esc(r.meta.source)}</b>, with 10 measures each: duration, bytes, packets…`);
  let figs;
  if (rv) {
    const one = rv.block_rule.prevalence.find((x) => x.prevalence === 0.01);
    figs = [
      [pct(rv.purity, 0), L("des connexions bien rangées par l'IA", "of connections sorted right by the AI")],
      t && [pct(t.lab_rule_accuracy, 0), L("de bonnes réponses avec une seule règle sur le TTL", "right answers with a single rule on the TTL"), "hot"],
      [`${per100(one.precision)}<small>/100</small>`, L("alertes justes sur un vrai réseau, avec 1 % d'attaques", "right alerts on a real network with 1% attacks"), "hot"],
      rt && rt.min_changes != null && [String(rt.min_changes), L("mesure à changer pour que le modèle se trompe", "measure to change for the model to be wrong")],
    ].filter(Boolean);
  } else {
    figs = [[String(k), L("groupes trouvés", "groups found")], [num(r.meta.flows), L("connexions", "connections")], [pct(r.pca.total_2 / 100, 0), L("de l'information gardée sur la carte", "of the information kept on the map")]];
  }
  const cav = rv ? `<div class="caveat"><b>${L("À savoir.", "Good to know.")}</b> ${L(`Ici, ${pct(rv.attack_rate, 0)} des connexions sont des attaques. Sur un vrai réseau, c'est plutôt 1 % ou moins, et ça change beaucoup les chiffres (§ 05).`, `Here, ${pct(rv.attack_rate, 0)} of connections are attacks. On a real network it is 1% or less, and that changes the numbers a lot (§ 05).`)}</div>` : "";
  return `<header class="hero">${kick}<h1>${h1}</h1><p class="lead">${lead}</p>
    <div class="figures">${figs.map(([v, l, c]) => `<div><div class="v ${c || ""}">${v}</div><div class="l">${l}</div></div>`).join("")}</div>${cav}${steps()}</header>`;
}

// ---------------------------------------------------------------- chapters

const CH = [];
const chapter = (id, title, body, after) => CH.push({ id, title, body, after });

chapter("summary", () => L("En bref", "In short"), (r) => `<span class="kicker">§ 00 · ${L("en bref", "in short")}</span>
  <h2>${L("Ce qu'il faut <em>retenir</em>.", "What to <em>remember</em>.")}</h2>
  <ul class="take">${takeaways(r).map((t) => `<li><span>${esc(t)}</span></li>`).join("")}</ul>`);

chapter("data", () => L("Les données", "The data"), (r) => {
  const feats = r.meta.features, s = r.stats;
  const opts = feats.filter((f) => r.histograms[f].log).map((f) => `<option value="${f}" ${f === "sbytes" ? "selected" : ""}>${esc(nm(f))}</option>`).join("");
  let h = `<span class="kicker">§ 01 · ${L("les données", "the data")}</span>
    <h2>${L(`L'IA ne voit que <em>${feats.length} chiffres</em> par connexion.`, `The AI only sees <em>${feats.length} numbers</em> per connection.`)}</h2>
    ${plain(L("Combien de temps dure la connexion, combien de données partent, combien reviennent… La réponse (attaque ou normal) est gardée de côté jusqu'à la fin.", "How long the connection lasts, how much data goes out, how much comes back… The answer (attack or normal) is kept aside until the end."))}`;
  h += table([{ t: L("mesure", "measure") }, { t: L("valeur typique", "typical value"), n: 1 }, { t: "max", n: 1 }, { t: L("ce qu'elle peut montrer", "what it can show") }],
    feats.map((f) => [fname(f), num(s[f].median), num(s[f].max), `<span class="muted">${esc(featReveals(r, f))}</span>`]));
  h += `<h3>${L("Tout remettre à la même échelle", "Putting everything on the same scale")}</h3>
    <p>${L(`Les octets montent jusqu'à ${num(s.sbytes ? s.sbytes.max : 0)}, le TTL s'arrête à 255. Sans correction, l'IA ne regarderait que les plus gros chiffres. On réduit donc les valeurs énormes, puis on met chaque mesure sur la même échelle.`, `Bytes go up to ${num(s.sbytes ? s.sbytes.max : 0)}, the TTL stops at 255. Left alone, the AI would only look at the biggest numbers. So huge values are shrunk, then every measure is put on the same scale.`)}</p>
    <p class="note">${L("Mesure :", "Measure:")} <select id="histf" aria-label="measure">${opts}</select></p>
    <div class="two"><div class="pane"><div class="lbl">${L("avant : tout est tassé à gauche", "before: everything is squeezed on the left")}</div><div id="h_raw"></div></div><div class="pane"><div class="lbl">${L("après : la forme devient lisible", "after: the shape becomes readable")}</div><div id="h_log"></div></div></div>`;
  h += tech(L("Détails techniques (log1p, StandardScaler)", "Technical details (log1p, StandardScaler)"),
    `<p class="note">${L("log(1 + x) sur les 8 mesures à longue traîne, puis z = (x − moyenne) / écart-type sur les 10.", "log(1 + x) on the 8 long-tailed measures, then z = (x − mean) / std on all 10.")}</p>` +
    table([{ t: "feature" }, { t: "min", n: 1 }, { t: L("médiane", "median"), n: 1 }, { t: "max", n: 1 }, { t: "log1p" }, { t: L("moyenne après", "mean after"), n: 1 }, { t: L("écart-type après", "std after"), n: 1 }],
      feats.map((f) => [f, num(s[f].min), num(s[f].median), num(s[f].max), s[f].logged ? "✓" : "", fmt(r.scaling[f][0], 3), fmt(r.scaling[f][1], 3)])));
  return h;
}, (r) => {
  const draw = () => {
    const f = $("histf").value;
    $("h_raw").innerHTML = histChart(r.histograms[f].raw, { xlabel: nm(f), color: "var(--faint)" });
    $("h_log").innerHTML = histChart(r.histograms[f].log, { xlabel: nm(f) });
  };
  $("histf").onchange = draw;
  draw();
});

function axisWords(tl) {
  const up = tl.filter(([, v]) => v > 0).map(([f]) => nm(f)), down = tl.filter(([, v]) => v < 0).map(([f]) => nm(f));
  const list = (a) => (a.length < 2 ? a.join("") : a.slice(0, -1).join(", ") + L(" et ", " and ") + a[a.length - 1]);
  const de = (a) => (/^[aeiouyéèêh]/i.test(a[0] || "") ? "d'" : "de ") + list(a); // plus d'octets, plus de paquets
  if (up.length && down.length) return L(`plus ${de(up)}, moins ${de(down)}`, `more ${list(up)}, less ${list(down)}`);
  return up.length ? L(`plus ${de(up)}`, `more ${list(up)}`) : L(`moins ${de(down)}`, `less ${list(down)}`);
}

chapter("pca", () => L("La carte", "The map"), (r) => {
  const p = r.pca, feats = r.meta.features;
  const modes = [["none", L("sans couleur", "no colour")], ["cluster", L("par groupe", "by group")], ...(r.points.label ? [["truth", L("vraie réponse", "real answer")], ["category", L("type d'attaque", "attack type")]] : []), ["anomaly", L("connexions inhabituelles", "unusual connections")]];
  let h = `<span class="kicker">§ 02 · ${L("la carte", "the map")}</span><h2>${L("Toutes les connexions <em>sur une seule carte.</em>", "Every connection <em>on one map.</em>")}</h2>
    ${plain(L(`Les 10 mesures sont résumées en 2 axes pour dessiner les connexions. Un point = une connexion ; deux points proches se ressemblent. Cette carte garde ${pct(p.total_2 / 100, 0)} de l'information.`, `The 10 measures are summed up in 2 axes to draw the connections. One dot = one connection; two close dots look alike. This map keeps ${pct(p.total_2 / 100, 0)} of the information.`))}
    <p class="note">${L("Commencez sans couleur (c'est ce que voit l'IA), puis affichez ce qu'elle ne savait pas.", "Start with no colour (that is what the AI sees), then show what it did not know.")}</p>
    <div class="seg" id="sc">${modes.map(([k, l]) => `<button class="chip ${S.scatter === k ? "on" : ""}" data-c="${k}">${l}</button>`).join("")}</div>
    <div class="legend" id="sclegend"></div><canvas id="scatter" aria-label="map"></canvas>
    <p class="note">${L("Vers la droite", "To the right")} : ${esc(axisWords(p.top_loadings[0]))}. ${L("Vers le haut", "Upwards")} : ${esc(axisWords(p.top_loadings[1]))}.</p>`;
  h += tech(L("Détails techniques (PCA)", "Technical details (PCA)"),
    `<div class="two"><div><h3>${L("Variance expliquée", "Explained variance")}</h3>${barChart(["PC1", "PC2"], p.variance, { vfmt: (v) => pct(v / 100), yfmt: (v) => pct(v / 100, 0) })}</div>
    <div><h3>${L(`${p.n_for_90} composantes pour 90 %`, `${p.n_for_90} components for 90%`)}</h3>${lineChart(p.cumulative.map((_, i) => i + 1), p.cumulative, { ymin: 0, ymax: 100, hline: 90, hlabel: "90 %", yfmt: (v) => pct(v / 100, 0), marks: [[p.n_for_90, String(p.n_for_90), "var(--warn)"]], xlabel: L("composantes", "components") })}</div></div>
    <h3>Loadings</h3>${heatmap(feats, ["PC1", "PC2"], feats.map((f) => p.loadings[f]), { digits: 2 })}`);
  return h;
}, (r) => {
  const draw = () => {
    $("sclegend").innerHTML = scatterLegend(r, S.scatter);
    drawScatter($("scatter"), r, scatterColor(r, S.scatter));
    $("sc").querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.dataset.c === S.scatter));
  };
  $("sc").querySelectorAll("button").forEach((b) => { b.onclick = () => { S.scatter = b.dataset.c; draw(); }; });
  draw();
});

chapter("k", () => L("Combien de groupes", "How many groups"), (r) => {
  const sw = r.sweep, ks = sw.rows.map((x) => x.k);
  let h = `<span class="kicker">§ 03 · ${L("combien de groupes ?", "how many groups?")}</span>
    <h2>${L(`On a essayé de ${ks[0]} à ${ks[ks.length - 1]} groupes : <em>${sw.k} sont les plus nets.</em>`, `We tried ${ks[0]} to ${ks[ks.length - 1]} groups: <em>${sw.k} are the clearest.</em>`)}</h2>
    ${plain(L("Pour chaque nombre de groupes, on regarde s'ils sont bien séparés : chaque connexion doit être nettement plus proche de son groupe que du voisin.", "For each number of groups, we check how well they are separated: each connection should be clearly closer to its own group than to the next one."))}
    <div class="pane">${lineChart(ks, sw.rows.map((x) => x.silhouette), { marks: [[sw.k, L(`choisi : ${sw.k}`, `chosen: ${sw.k}`), "var(--accent-text)"]], xlabel: L("nombre de groupes", "number of groups"), yfmt: (v) => fmt(v, 2) })}
    <div class="lbl" style="text-align:center">${L("netteté des groupes (plus haut = mieux)", "how clear the groups are (higher is better)")}</div></div>`;
  if (sw.k_elbow !== sw.k) h += `<p class="note">${L(`Une autre méthode aurait proposé ${sw.k_elbow} groupes. Il n'y a pas une seule bonne réponse : c'est un choix d'analyste.`, `Another method would have suggested ${sw.k_elbow} groups. There is no single right answer: it is an analyst's call.`)}</p>`;
  h += tech(L("Détails techniques (silhouette, inertie, coude)", "Technical details (silhouette, inertia, elbow)"),
    `<div class="pane">${lineChart(ks, sw.rows.map((x) => x.inertia), { marks: [[sw.k_elbow, L("coude", "elbow"), "var(--warn)"]], xlabel: "K" })}<div class="lbl" style="text-align:center">${L("inertie", "inertia")}</div></div>` +
    table([{ t: "K", n: 1 }, { t: L("inertie", "inertia"), n: 1 }, { t: "silhouette", n: 1 }, { t: L("plus petit groupe", "smallest group"), n: 1 }],
      sw.rows.map((x) => [x.k, num(x.inertia), fmt(x.silhouette, 4), num(x.smallest)]), { sel: (i) => sw.rows[i].k === sw.k }) +
    `<p class="note">${L(`K-Means relancé ${r.meta.n_init} fois par valeur de K.`, `K-Means restarted ${r.meta.n_init} times per K.`)}</p>`);
  return h;
});

chapter("clusters", () => L("Les groupes", "The groups"), (r) => {
  const feats = r.meta.features, per = r.reveal ? Object.fromEntries(r.reveal.clusters.map((c) => [c.id, c])) : {};
  let h = `<span class="kicker">§ 04 · ${L("les groupes", "the groups")}</span><h2>${L(`${r.sweep.k} groupes, <em>décrits avec des mots.</em>`, `${r.sweep.k} groups, <em>described in words.</em>`)}</h2>
    ${plain(L("Chaque nom vient des chiffres du groupe, pas de la réponse. La barre montre ensuite la part d'attaques qu'il contenait vraiment. Cliquez sur un groupe pour le détail.", "Each name comes from the group's numbers, not from the answer. The bar then shows the share of attacks it really held. Click a group for details."))}`;
  h += `<div class="ledger">` + r.clusters.map((c) => {
    const p = per[c.id];
    const share = p ? `<div class="sh"><div class="share"><i style="width:${(p.attack_share * 100).toFixed(1)}%"></i></div><small><span class="${shareClass(p.attack_share)}">${pct(p.attack_share, 0)} ${L("d'attaques", "attacks")}</span></small></div>` : `<div class="sh"></div>`;
    let body = `<div><p class="lbl">${L("ce qui le distingue", "what sets it apart")}</p><ul style="margin:0 0 12px;padding-left:18px">${c.traits.map((t) => `<li>${esc(plainTrait(t))}</li>`).join("")}</ul>`;
    if (p) {
      body += `<p class="lbl">${L("conseil pour un analyste", "advice for an analyst")}</p><p class="verdict">${esc(tr(p.verdict))}</p>`;
      body += `<p class="note">${L(`Le bloquer arrêterait ${pct(p.attacks_captured, 0)} de toutes les attaques, et ${num(p.normal)} connexions normales avec.`, `Blocking it would stop ${pct(p.attacks_captured, 0)} of all attacks, and ${num(p.normal)} normal connections with them.`)}</p>`;
      if (p.top_categories.length) body += `<p class="lbl">${L("types d'attaque dedans", "attack types inside")}</p>` + p.top_categories.map(([k2, v]) => `<span class="tag">${esc(k2)} ${pct(v, 0)}</span>`).join("");
      if (p.techniques.length) body += `<p class="lbl" style="margin-top:10px">MITRE ATT&amp;CK <span class="faint">(${L("approximatif", "approximate")})</span></p>` + p.techniques.map((t) => `<span class="tag att">${esc(t.id)} ${esc(t.name)}</span>`).join("");
    }
    body += `</div><div><p class="lbl">${L("une connexion typique de ce groupe", "a typical connection in this group")}</p>${table([{ t: L("mesure", "measure") }, { t: L("valeur", "value"), n: 1 }], feats.map((f) => [fname(f), num(c.median[f])]))}</div>`;
    return `<details><summary><span class="id">${c.id}</span><span class="nm"><span class="dot" style="background:${ccolor(c.id)}"></span>${esc(tr(c.name))}</span><span class="sz">${num(c.size)} ${L("connexions", "connections")}</span>${share}<span class="chev">›</span></summary><div class="body">${body}</div></details>`;
  }).join("") + `</div>`;
  h += tech(L("Détails techniques (profil standardisé)", "Technical details (standardised profile)"),
    `<p class="note">${L("Rouge : au-dessus de la moyenne générale. Bleu : en dessous.", "Red: above the overall mean. Blue: below.")}</p>` +
    heatmap(r.clusters.map((c) => `<span class="dot" style="background:${ccolor(c.id)}"></span>${c.id}`), feats, r.clusters.map((c) => feats.map((f) => c.z[f]))));
  return h;
});

chapter("reveal", () => L("Les réponses", "The answers"), (r) => {
  const rv = r.reveal, br = rv.block_rule;
  let h = `<span class="kicker">§ 05 · ${L("les réponses", "the answers")}</span>
    <h2>${L(`On révèle les réponses : <em>${pct(rv.purity, 0)} des connexions</em> étaient au bon endroit.`, `The answers come out: <em>${pct(rv.purity, 0)} of connections</em> were in the right place.`)}</h2>
    ${plain(L(`Si chaque groupe prend l'étiquette de sa majorité, ${pct(rv.purity, 0)} des connexions sont bien classées. Pour comparer : répondre « attaque » à tout le monde donnerait déjà ${pct(rv.baseline_all_attack, 0)}.`, `If each group takes the label of its majority, ${pct(rv.purity, 0)} of connections are classified right. For comparison: answering "attack" for everyone would already give ${pct(rv.baseline_all_attack, 0)}.`))}`;
  const rows = rv.clusters.map((c) => ({ label: String(c.id), values: { NORMAL: 1 - c.attack_share, ATTACK: c.attack_share } }));
  const crow = rv.clusters.map((c) => ({ label: String(c.id), values: c.categories }));
  h += `<div class="two"><div><h3>${L("Normal ou attaque, par groupe", "Normal or attack, per group")}</h3>${stacked(rows, ["NORMAL", "ATTACK"], (k) => truthColor(k === "ATTACK" ? 1 : 0), { keyLabel: (k) => (k === "ATTACK" ? L("attaque", "attack") : "normal") })}</div>
    <div><h3>${L("Types d'attaque, par groupe", "Attack types, per group")}</h3>${stacked(crow, rv.categories, catColor)}</div></div>`;
  h += `<h3 class="serif" style="font-size:30px;font-weight:400;margin-top:40px">${L("Et si on bloquait les groupes « attaque » ?", "What if we blocked the \"attack\" groups?")}</h3>
    <p>${L(`On arrêterait <b>${pct(br.tpr, 0)}</b> des attaques, mais on bloquerait aussi <b>${pct(br.fpr, 0)}</b> du trafic normal. Combien d'alertes seraient justes ? Ça dépend de la quantité d'attaques sur le réseau :`, `It would stop <b>${pct(br.tpr, 0)}</b> of attacks, but also block <b>${pct(br.fpr, 0)}</b> of normal traffic. How many alerts would be right? It depends on how many attacks the network sees:`)}</p>`;
  h += `<div class="odds">${br.prevalence.map((x) => `<div><div class="v ${x.precision < 0.5 ? "hot" : ""}">${per100(x.precision)}<small>/100</small></div><div class="l">${L(`alertes justes si ${pct(x.prevalence, x.prevalence < 0.01 ? 1 : 0)} du trafic est une attaque`, `right alerts if ${pct(x.prevalence, x.prevalence < 0.01 ? 1 : 0)} of traffic is attacks`)}${x.prevalence === 0.01 ? `<br><b>${L("≈ un vrai réseau", "≈ a real network")}</b>` : ""}</div></div>`).join("")}</div>`;
  h += `<div class="caveat"><b>${L("Pourquoi ça chute ?", "Why does it drop?")}</b> ${L("Le détecteur reste le même. Mais quand les attaques sont rares, les petites erreurs sur l'énorme masse de trafic normal finissent par noyer les vraies alertes. C'est pour ça qu'un analyste regarde un groupe avant de le bloquer.", "The detector stays the same. But when attacks are rare, the small mistakes on the huge mass of normal traffic end up drowning the real alerts. That is why an analyst looks at a group before blocking it.")}</div>`;
  h += tech(L("Détails techniques (ARI, NMI, répartition)", "Technical details (ARI, NMI, spread)"),
    stats([[fmt(rv.ari, 3), "ARI"], [fmt(rv.nmi, 3), "NMI"], [fmt(rv.ari_category, 3), L("ARI sur les catégories", "ARI on categories")], [fmt(rv.purity, 4), L("pureté", "purity")]]) +
    `<p class="note">${L(`ARI et NMI comparent les groupes aux vraies étiquettes. Ils pénalisent ${r.sweep.k} groupes pour 2 classes, donc restent bas même avec de bons groupes.`, `ARI and NMI compare the groups with the real labels. They penalise ${r.sweep.k} groups for 2 classes, so they stay low even with good groups.`)}</p>` +
    heatmap(rv.categories.map((c) => `${esc(c)} <span class="faint">${num(rv.category_spread[c].flows)}</span>`), r.clusters.map((c) => String(c.id)),
      rv.categories.map((c) => r.clusters.map((k) => rv.category_spread[c].clusters[String(k.id)] * 100)), { digits: 0, lim: 100 }) +
    table([{ t: L("part d'attaques", "attack share") }, { t: L("précision", "precision"), n: 1 }, { t: L("fausses alertes par vraie", "false alarms per real"), n: 1 }, { t: L("alertes / 10 000", "alerts / 10,000"), n: 1 }],
      br.prevalence.map((x) => [pct(x.prevalence, 1), pct(x.precision), num(x.false_alarms_per_true), num(x.alerts_per_10k_flows)])));
  return h;
});

chapter("ttl", () => L("Le biais du TTL", "The TTL bias"), (r) => {
  const t = r.ttl, wins = t.lab_rule_accuracy > t.kmeans_purity, w = t.without_ttl;
  let h = `<span class="kicker">§ 06 · ${L("le biais du TTL", "the TTL bias")}</span>
    <h2>${wins ? L("Une règle d'une ligne <em>fait mieux que l'IA.</em>", "A one-line rule <em>beats the AI.</em>") : L("Un seul réglage <em>en dit presque autant que l'IA.</em>", "One setting <em>says almost as much as the AI.</em>")}</h2>
    ${plain(L("Le TTL est un petit compteur dans chaque paquet. Sa valeur de départ dépend surtout de l'ordinateur qui envoie (64 sous Linux, 128 sous Windows…), pas de ses intentions. Dans ce jeu de données, les attaques venaient d'autres machines que le trafic normal, d'où un TTL différent.", "The TTL is a small counter in every packet. Its starting value mostly depends on the computer that sends it (64 on Linux, 128 on Windows…), not on its intent. In this dataset the attacks came from other machines than the normal traffic, hence a different TTL."))}`;
  h += stats([[pct(t.lab_rule_accuracy, 0), L(`de bonnes réponses avec « attaque si TTL = ${t.lab_rule.join(" ou ")} »`, `right answers with "attack if TTL = ${t.lab_rule.join(" or ")}"`), "hot"],
    [pct(t.kmeans_purity, 0), L("pour l'IA avec les 10 mesures", "for the AI with the 10 measures")],
    w && [pct(w.without.purity, 0), L("pour l'IA sans le TTL", "for the AI without the TTL")]]);
  h += `<div class="caveat"><b>${L("La leçon.", "The lesson.")}</b> ${L("Un modèle qui s'appuie sur le TTL apprend surtout le réseau du labo. Sur un autre réseau, ce raccourci ne tiendrait pas : il faut se méfier d'un score trop beau.", "A model that leans on the TTL mostly learns the lab's network. On another network this shortcut would not hold: be wary of a score that looks too good.")}</div>`;
  h += tech(L("Détails techniques (table des TTL, avec / sans TTL)", "Technical details (TTL table, with / without TTL)"),
    `<div class="two"><div>` + table([{ t: "sttl", n: 1 }, { t: L("normaux", "normal"), n: 1 }, { t: L("attaques", "attacks"), n: 1 }, { t: "% " + L("attaque", "attack"), n: 1 }],
      t.table.map((x) => [x.sttl, num(x.normal), num(x.attack), `<span class="${shareClass(x.attack_pct / 100)}">${fmt(x.attack_pct, 1)}</span>`])) + `</div><div>` +
    (w ? table([{ t: "" }, { t: L("avec TTL", "with TTL"), n: 1 }, { t: L("sans TTL", "without TTL"), n: 1 }], ["ari", "nmi", "purity"].map((k) => [k === "purity" ? L("pureté", "purity") : k.toUpperCase(), fmt(w.with[k], 4), fmt(w.without[k], 4)])) : "") +
    `<p class="note">${L(`Règle apprise sur les données : TTL ∈ {${t.learned_values.slice(0, 6).join(", ")}} → ${fmt(t.learned_rule_accuracy, 4)}.`, `Rule learned from the data: TTL in {${t.learned_values.slice(0, 6).join(", ")}} → ${fmt(t.learned_rule_accuracy, 4)}.`)}</p></div></div>`);
  return h;
});

chapter("anomaly", () => L("L'inhabituel", "The unusual"), (r) => {
  const ae = r.anomaly_eval, an = r.anomaly, feats = r.meta.features;
  const below = ae && ae.auc_iforest < 0.5;
  const top5 = ae && ae.budgets.find((b) => b.budget === 0.05);
  let h = `<span class="kicker">§ 07 · ${L("les connexions inhabituelles", "unusual connections")}</span>
    <h2>${below ? L("Inhabituel ne veut pas dire <em>malveillant.</em>", "Unusual does not mean <em>malicious.</em>") : L("Repérer l'inhabituel, <em>sans aucune réponse.</em>", "Spotting the unusual, <em>with no answers.</em>")}</h2>
    ${plain(L("Autre approche : au lieu de regrouper ce qui se ressemble, on cherche les connexions qui ne ressemblent à rien d'autre.", "Another approach: instead of grouping look-alikes, look for the connections that look like nothing else.") + " " +
      (below ? L("Ici ça ne marche pas : les attaques sont répétitives (des milliers presque identiques), alors que le trafic normal est plus varié.", "Here it does not work: the attacks are repetitive (thousands of near-identical ones), while normal traffic is more varied.") : ""))}`;
  if (ae && top5 && r.reveal) {
    h += stats([[pct(top5.precision, 0), L("d'attaques parmi les 5 % les plus inhabituelles", "attacks among the 5% most unusual"), below ? "warn" : ""], [pct(r.reveal.attack_rate, 0), L("d'attaques dans tout le fichier", "attacks in the whole file")]]);
    h += `<h3>${L("Part de chaque type d'attaque parmi les 5 % les plus inhabituelles", "Share of each attack type among the 5% most unusual")}</h3>` +
      barChart(ae.by_category.map((c) => c.category), ae.by_category.map((c) => c.in_top5 * 100), { rot: true, h: 260, vfmt: (v) => pct(v / 100, 0), yfmt: (v) => pct(v / 100, 0), color: (i) => catColor(ae.by_category[i].category) });
  }
  h += tech(L("Détails techniques (Isolation Forest, AUC, budgets)", "Technical details (Isolation Forest, AUC, budgets)"),
    (ae ? stats([[fmt(ae.auc_iforest, 3), L("AUC Isolation Forest (0,5 = hasard)", "Isolation Forest AUC (0.5 = chance)")], [fmt(ae.auc_distance, 3), L("AUC distance au centre du groupe", "AUC of distance to group centre")]]) +
      table([{ t: L("budget d'alertes", "alert budget") }, { t: L("alertes", "alerts"), n: 1 }, { t: L("précision", "precision"), n: 1 }, { t: L("rappel", "recall"), n: 1 }], ae.budgets.map((b) => [pct(b.budget, 0), num(b.alerts), pct(b.precision), pct(b.recall)])) : "") +
    `<h3>${L("Les connexions les plus inhabituelles", "The most unusual connections")}</h3>` +
    table([{ t: "score", n: 1 }, { t: L("groupe", "group"), n: 1 }, ...(an.top[0] && an.top[0].category ? [{ t: L("réponse", "answer") }] : []), ...feats.map((f) => ({ t: f, n: 1 }))],
      an.top.map((t) => [fmt(t.score, 3), t.cluster, ...(t.category ? [`<span class="${t.label ? "bad" : "good"}">${esc(t.category)}</span>`] : []), ...feats.map((f) => num(t.flow[f]))])));
  return h;
});

chapter("redteam", () => L("Solidité du modèle", "Model robustness"), (r) => {
  const rt = r.redteam, r1 = rt && rt.round1_strict;
  const m = r1 && r1.min_changes;
  let h = `<span class="kicker">§ 08 · ${L("test de solidité", "robustness test")}</span>
    <h2>${m != null ? L(`Changer <em>${m} seule mesure</em> suffit à tromper le modèle.`, `Changing <em>${m} single measure</em> is enough to fool the model.`) : L("Le modèle est-il solide ?", "Is the model solid?")}</h2>
    ${plain(L("Un bon détecteur ne doit pas changer d'avis pour un détail. On prend des attaques connues et on cherche la plus petite modification qui les fait ranger dans un groupe « normal ». Moins il en faut, plus le modèle est fragile.", "A good detector should not change its mind over a detail. We take known attacks and look for the smallest change that gets them placed in a \"normal\" group. The fewer changes it takes, the more fragile the model."))}`;
  if (!rt) return h + `<p class="warn">${esc(r.redteam_skipped || L("Ce test n'a pas tourné sur ce rapport.", "This test did not run on this report."))}</p>`;
  const labels = {
    round1_strict: L("modèle complet · toute mesure peut changer", "full model · any measure can change"),
    round1_realistic: L("modèle complet · seulement ce que l'émetteur contrôle", "full model · only what the sender controls"),
    round2_strict: L("modèle sans TTL · toute mesure peut changer", "model without TTL · any measure can change"),
    round2_realistic: L("modèle sans TTL · seulement ce que l'émetteur contrôle", "model without TTL · only what the sender controls"),
  };
  h += table([{ t: L("scénario", "scenario") }, { t: L("attaques mal classées", "attacks misclassified"), n: 1 }, { t: L("changements le plus souvent", "changes, most often"), n: 1 }, { t: L("mesures les plus sensibles", "most sensitive measures") }],
    Object.entries(labels).filter(([k]) => rt[k]).map(([k, l]) => {
      const c = rt[k];
      return [l, `<span class="bad">${pct(c.success, 0)}</span>`, c.median_changes == null ? "–" : num(c.median_changes), c.feature_use.slice(0, 3).map(([f]) => esc(nm(f))).join(", ")];
    }));
  h += `<p class="note">${L("« Ce que l'émetteur contrôle » : la durée, ce qu'il envoie et son TTL. Pas les réponses du serveur. Le débit et la taille moyenne en découlent automatiquement.", "\"What the sender controls\": the duration, what it sends and its TTL. Not the server's answers. The rate and average size follow automatically.")}</p>`;
  h += `<div class="caveat"><b>${L("Ce qu'un défenseur en retient.", "What a defender takes from this.")}</b> ${L("Des groupes faits sur quelques mesures se déplacent facilement : il faut les combiner avec d'autres signaux (contenu, réputation, contexte) et un contrôle d'anomalie, plutôt que de s'y fier seuls.", "Groups built on a few measures move easily: combine them with other signals (content, reputation, context) and an anomaly check, rather than relying on them alone.")}</div>`;
  h += tech(L("Détails techniques (manches, histogrammes, exemples)", "Technical details (rounds, histograms, examples)"),
    table([{ t: L("scénario", "scenario") }, { t: L("testées", "tested"), n: 1 }, { t: L("déjà mal classées", "already misclassified"), n: 1 }, { t: "min", n: 1 }, { t: "1 / 2 / 3 / 4 / " + L("échec", "failed") }],
      Object.entries(labels).filter(([k]) => rt[k]).map(([k, l]) => { const c = rt[k], hh = c.histogram; return [l, num(c.flows), num(c.already_hidden), c.min_changes == null ? "–" : c.min_changes, [1, 2, 3, 4].map((i) => hh[String(i)] || 0).join(" / ") + " / " + (hh.failed || 0)]; })) +
    `<p class="note">${L("Recherche exhaustive sur 1 à 4 mesures, en recopiant la valeur médiane d'un groupe normal.", "Exhaustive search over 1 to 4 measures, copying the median value of a normal group.")}</p>`);
  h += `<h3 class="serif" style="font-size:30px;font-weight:400;margin-top:40px">${L("Essayez vous-même", "Try it yourself")}</h3>
    <p class="note">${L("Le vrai modèle de ce rapport tourne dans votre navigateur. Choisissez une attaque, bougez les curseurs et regardez dans quel groupe le modèle la range.", "The real model from this report runs in your browser. Pick an attack, move the sliders and watch which group the model puts it in.")}</p>
    <div class="fields" style="margin-top:6px">
      <div class="field"><label for="pg_flow">${L("attaque", "attack")}</label><select id="pg_flow"></select></div>
      <div class="field"><span class="lbl">${L("modèle", "model")}</span><div class="seg" id="pg_round"><button class="chip" data-r="1">${L("complet", "full")}</button>${rt.model_no_ttl ? `<button class="chip" data-r="2">${L("sans TTL", "without TTL")}</button>` : ""}</div></div>
      <label class="check"><input type="checkbox" id="pg_real"> ${L("seulement ce que l'émetteur contrôle", "only what the sender controls")}</label>
    </div>
    <div class="fields" style="margin-top:12px"><button class="btn" id="pg_find">${L("trouver le plus petit changement", "find the smallest change")}</button><button class="btn ghost" id="pg_reset">${L("revenir à l'original", "back to the original")}</button></div>
    <div class="pg"><div id="pg_feats"></div><div><div class="says" id="pg_says"><div id="pg_verdict"></div><canvas id="pg_scatter"></canvas></div></div></div>`;
  return h;
}, (r) => playground(r));

function playground(r) {
  if (!r.redteam || !r.playground || !$("pg_flow")) return;
  if (!S.pg) S.pg = { idx: 0, round: 1, real: false, x: null, base: null, found: null };
  const sel = $("pg_flow");
  sel.innerHTML = r.playground.map((p, i) => `<option value="${i}">${esc(p.category)} #${i} · ${L("groupe", "group")} ${p.cluster}</option>`).join("");
  sel.value = String(S.pg.idx);
  const model = () => (S.pg.round === 2 && r.redteam.model_no_ttl ? r.redteam.model_no_ttl : r.model);
  const range = (m, i) => {
    const f = m.features[i];
    if (f === "sttl" || f === "dttl") return { hi: 255, log: false };
    const vals = m.medians.map((row) => row[i]).concat([S.pg.base[i]]);
    return { hi: Math.max(...vals) * 4 + 10, log: true };
  };
  const toS = (v, rg) => (rg.log ? Math.log1p(v) / Math.log1p(rg.hi) : v / rg.hi) * 1000;
  const fromS = (s, rg) => (rg.log ? Math.expm1((s / 1000) * Math.log1p(rg.hi)) : (s / 1000) * rg.hi);
  const load = () => {
    const m = model(), flow = r.playground[S.pg.idx].flow;
    S.pg.base = m.features.map((f) => flow[f]);
    S.pg.x = S.pg.base.slice();
    S.pg.found = null;
    drawFeats(); update();
  };
  const syncDerived = () => {
    const m = model();
    m.features.forEach((f, i) => {
      if (!FlowEngine.DERIVED.includes(f) || !$("pf_" + i)) return;
      $("pf_" + i).querySelector("input[type=number]").value = +S.pg.x[i].toPrecision(6);
      $("pf_" + i).querySelector("input[type=range]").value = toS(S.pg.x[i], range(m, i));
    });
  };
  const drawFeats = () => {
    const m = model(), real = S.pg.real;
    $("pg_feats").innerHTML = m.features.map((f, i) => {
      const rg = range(m, i), locked = real && !(f in FlowEngine.REALISTIC);
      const note = !real ? "" : FlowEngine.REALISTIC[f] ? (FlowEngine.REALISTIC[f] === "up" ? "↑ " + L("seulement", "only") : L("libre", "free")) : FlowEngine.DERIVED.includes(f) ? L("en découle", "follows") : L("serveur", "server");
      return `<div class="feat ${locked ? "locked" : ""}" id="pf_${i}"><span class="fn" title="${esc(featWhat(r, f))}">${esc(nm(f))}<small>${f}${note ? " · " + note : ""}</small></span>
        <input type="range" min="0" max="1000" step="1" value="${toS(S.pg.x[i], rg)}" data-i="${i}" ${locked ? "disabled" : ""} aria-label="${f}">
        <input type="number" value="${+S.pg.x[i].toPrecision(6)}" step="any" min="0" data-i="${i}" ${locked ? "disabled" : ""} aria-label="${f}"></div>`;
    }).join("");
    $("pg_feats").querySelectorAll("input").forEach((el) => {
      el.oninput = () => {
        const i = +el.dataset.i, rg = range(model(), i), f = model().features[i];
        let v = el.type === "range" ? fromS(+el.value, rg) : +el.value;
        if (!(v >= 0)) v = 0;
        if (["sttl", "dttl", "spkts", "dpkts", "sbytes", "dbytes"].includes(f)) v = Math.round(v);
        S.pg.x[i] = v;
        const row = $("pf_" + i);
        if (el.type === "range") row.querySelector("input[type=number]").value = +v.toPrecision(6);
        else row.querySelector("input[type=range]").value = toS(v, rg);
        if (S.pg.real) { S.pg.x = FlowEngine.derive(model().features, S.pg.x); syncDerived(); }
        S.pg.found = null;
        update();
      };
    });
  };
  const update = () => {
    const m = model(), x = S.pg.x;
    const z = FlowEngine.transform(m, x), a = FlowEngine.assignZ(m, z), c = m.clusters[a.cluster];
    const changed = m.features.filter((f, i) => Math.abs(x[i] - S.pg.base[i]) > 1e-9 * Math.max(1, Math.abs(S.pg.base[i])));
    m.features.forEach((f, i) => { const el = $("pf_" + i); if (el) el.classList.toggle("changed", changed.includes(f)); });
    const normal = c.majority === "NORMAL", far = a.distance > m.dist_p99[a.cluster];
    let h = `<div class="lbl">${L("le modèle range cette connexion dans un groupe", "the model puts this connection in a group that is")}</div>
      <div class="big ${normal ? "good" : "bad"}">${normal ? "NORMAL" : L("ATTAQUE", "ATTACK")}</div>
      <div><span class="dot" style="background:${ccolor(c.id)}"></span>${c.id} · ${esc(tr(c.name))} <span class="faint">· ${pct(c.attack_share, 0)} ${L("d'attaques dans ce groupe", "attacks in this group")}</span></div>
      <p class="note">${L("distance au centre du groupe", "distance to the group's centre")} ${fmt(a.distance, 2)}${far ? ` · <span class="warn">${L("très loin des autres membres du groupe : un contrôle d'anomalie la repérerait quand même", "far from the other members: an anomaly check would still catch it")}</span>` : ""}</p>
      <p style="margin:6px 0 0">${changed.length ? `<b>${changed.length}</b> ${plural(changed.length, L("mesure modifiée", "measure changed"), L("mesures modifiées", "measures changed"))} : ${changed.map((f) => `<code>${esc(nm(f))}</code>`).join(" ")}` : `<span class="muted">${L("connexion d'origine", "original connection")} (${esc(r.playground[S.pg.idx].category)})</span>`}</p>`;
    if (S.pg.found) h += `<p class="verdict" style="margin-top:10px">${S.pg.found}</p>`;
    $("pg_verdict").innerHTML = h;
    const cv = $("pg_scatter");
    if (S.pg.round === 1) { cv.classList.remove("hidden"); drawScatter(cv, r, (i) => ccolor(r.points.cluster[i]), FlowEngine.project(m, z)); }
    else cv.classList.add("hidden");
  };
  sel.onchange = () => { S.pg.idx = +sel.value; load(); };
  $("pg_real").checked = S.pg.real;
  $("pg_real").onchange = () => { S.pg.real = $("pg_real").checked; S.pg.x = S.pg.base.slice(); S.pg.found = null; drawFeats(); update(); };
  $("pg_round").querySelectorAll("button").forEach((b) => {
    b.classList.toggle("on", +b.dataset.r === S.pg.round);
    b.onclick = () => { S.pg.round = +b.dataset.r; $("pg_round").querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b)); load(); };
  });
  $("pg_reset").onclick = load;
  $("pg_find").onclick = () => {
    const m = model();
    const d = FlowEngine.disguise(m, S.pg.base, { maxChanges: 4, realistic: S.pg.real });
    S.pg.x = S.pg.base.slice();
    if (d.end === null) S.pg.found = L("le modèle tient bon : aucun changement de 4 mesures ou moins ne le trompe", "the model holds: no change of 4 measures or fewer fools it") + (S.pg.real ? L(" avec ces règles.", " under these rules.") : ".");
    else if (!Object.keys(d.changes).length) S.pg.found = L("cette attaque est déjà rangée dans un groupe normal : le modèle la rate telle quelle.", "this attack is already in a normal group: the model misses it as it is.");
    else {
      Object.entries(d.changes).concat(Object.entries(d.derived)).forEach(([f, [, b]]) => { S.pg.x[m.features.indexOf(f)] = b; });
      const n = Object.keys(d.changes).length;
      S.pg.found = `${n} ${plural(n, L("changement suffit", "change is enough"), L("changements suffisent", "changes are enough"))} : ` +
        Object.entries(d.changes).map(([f, [a, b]]) => `<code>${esc(nm(f))}</code> ${num(a)} → ${num(b)}`).join(", ") +
        (Object.keys(d.derived).length ? ` <span class="faint">(${Object.entries(d.derived).map(([f, [a, b]]) => `${f} ${num(a)} → ${num(b)}`).join(", ")})</span>` : "");
    }
    drawFeats(); update();
  };
  if (!S.pg.x || S.pg.x.length !== model().features.length) load();
  else { drawFeats(); update(); }
}

chapter("test", () => L("Tester", "Test"), (r) => {
  let h = `<span class="kicker">§ 09 · ${L("tester et exporter", "test and export")}</span><h2>${L("Et sur une <em>autre capture</em> ?", "And on <em>another capture</em>?")}</h2>`;
  if (S.mode === "local" && S.job) {
    h += `<p class="lead">${L("On garde le modèle et on y range les flux d'un autre fichier (les deux fichiers UNSW-NB15 sont des captures séparées). S'il a des étiquettes, la majorité de chaque groupe est notée comme un classifieur.", "Keep the model and place the flows of another file in it (the two UNSW-NB15 files are separate captures). If it has labels, each cluster's majority is graded as a classifier.")}</p>
      <div class="fields"><div class="field"><label for="t_file">${L("fichier", "file")}</label><select id="t_file">${S.files.slice().sort((a, b) => (a.name === r.meta.source) - (b.name === r.meta.source)).map((f) => `<option value="${esc(f.path)}">${esc(f.name)} · ${fmt(f.size / 1e6, 1)} MB${f.name === r.meta.source ? L(" · celui de l'entraînement", " · the training file") : ""}</option>`).join("")}<option value="__upload">${L("téléverser un CSV…", "upload a CSV…")}</option></select></div>
      <input type="file" id="t_upload" accept=".csv" class="hidden"><button class="btn" id="t_go">${L("lancer", "run")}</button></div><div id="t_out"></div>
      <h3>${L("Téléchargements", "Downloads")}</h3><div class="fields"><a class="btn ghost" href="api/download?id=${S.job}&what=html">${L("rapport HTML", "HTML report")}</a><a class="btn ghost" href="api/download?id=${S.job}&what=json">${L("rapport JSON", "JSON report")}</a><a class="btn ghost" href="api/download?id=${S.job}&what=model">${L("modèle (.joblib)", "model (.joblib)")}</a></div>
      <p class="note">${L("Le modèle s'utilise avec <code>flowmap predict model.joblib autre.csv</code>. Ne chargez que des modèles faits par vous : un fichier joblib peut exécuter du code.", "The model works with <code>flowmap predict model.joblib other.csv</code>. Only load models you made yourself: a joblib file can run code.")}</p>`;
  } else {
    h += `<p class="lead">${L("Cette page est une copie statique avec un rapport précalculé. Pour analyser votre propre fichier, tester le modèle sur une autre capture ou le télécharger, lancez flowmap sur votre machine :", "This page is a static copy with a precomputed report. To analyse your own file, test the model on another capture or download it, run flowmap on your machine:")}</p>
      <pre><code>uv tool install git+https://github.com/RedaKarrach/AI-For-Packet-Classification
flowmap web</code></pre><div class="fields"><button class="btn ghost" id="dljson">${L("télécharger ce rapport (JSON)", "download this report (JSON)")}</button></div>`;
  }
  return h;
}, (r) => {
  const dl = $("dljson");
  if (dl) dl.onclick = () => { const b = new Blob([JSON.stringify(r)], { type: "application/json" }); const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "flowmap-report.json"; a.click(); };
  if (!$("t_go")) return;
  $("t_file").onchange = () => $("t_upload").classList.toggle("hidden", $("t_file").value !== "__upload");
  $("t_go").onclick = async () => {
    const out = $("t_out");
    out.innerHTML = `<p class="note">${L("placement des flux…", "placing the flows…")}</p>`;
    const v = $("t_file").value;
    try {
      let res;
      if (v === "__upload") {
        const f = $("t_upload").files[0];
        if (!f) { out.innerHTML = `<p class="err">${L("choisissez d'abord un fichier", "pick a file first")}</p>`; return; }
        res = await fetch(`api/predict?id=${S.job}&source=upload`, { method: "POST", body: f });
      } else res = await fetch(`api/predict?id=${S.job}&source=file&path=${encodeURIComponent(v)}`, { method: "POST" });
      const ev = await res.json();
      if (ev.error) throw new Error(ev.error);
      out.innerHTML = evalView(ev);
    } catch (e) { out.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
  };
});

function evalView(ev) {
  let h = `<p>${L(`${num(ev.flows)} flux de <b>${esc(ev.source)}</b> sur le modèle entraîné sur ${esc(ev.trained_on)}. ${num(ev.outside_known_groups)} sont plus loin de leur centroïde que 99 % des flux d'entraînement de leur groupe.`, `${num(ev.flows)} flows from <b>${esc(ev.source)}</b> on the model trained on ${esc(ev.trained_on)}. ${num(ev.outside_known_groups)} sit farther from their centroid than 99% of that cluster's training flows.`)}</p>`;
  if (ev.eval) {
    const e = ev.eval;
    h += stats([[fmt(e.accuracy, 3), L(`exactitude · référence ${fmt(e.baseline, 3)}`, `accuracy · baseline ${fmt(e.baseline, 3)}`)], [e.recall == null ? "–" : fmt(e.recall, 3), L("rappel", "recall")],
      [e.fpr == null ? "–" : pct(e.fpr, 1), L("taux de faux positifs", "false-positive rate"), e.fpr > 0.2 ? "hot" : ""], [e.ttl_rule_accuracy == null ? "–" : fmt(e.ttl_rule_accuracy, 3), L("règle TTL sur ce fichier", "TTL rule on this file")]]);
  }
  h += table([{ t: "#", n: 1 }, { t: L("comportement", "behaviour") }, { t: L("flux", "flows"), n: 1 }, { t: L("part", "share"), n: 1 }, { t: L("attaques à l'entraînement", "attacks in training"), n: 1 }],
    ev.clusters.map((c) => [c.id, esc(tr(c.name)), num(c.flows), pct(c.share), `<span class="${shareClass(c.train_attack_share)}">${pct(c.train_attack_share, 0)}</span>`]));
  return h;
}

// ---------------------------------------------------------------- page assembly

function renderAll() {
  document.documentElement.lang = LANG;
  document.documentElement.dataset.theme = THEME;
  document.querySelectorAll(".switch button").forEach((b) => b.classList.toggle("on", b.dataset.lang === LANG));
  $("where").textContent = S.mode === "local" ? L("sur votre machine", "on your machine") : S.mode === "file" ? L("rapport hors ligne", "offline report") : L("démo statique sur UNSW-NB15, tout tourne dans votre navigateur", "static demo on UNSW-NB15, everything runs in your browser");
  $("hero").innerHTML = heroHTML(S.report);
  drawLoader();
  $("footer").innerHTML = `<span>flowmap ${esc((S.report && S.report.meta.version) || S.version || "")}</span><a href="https://github.com/RedaKarrach/AI-For-Packet-Classification">${L("code source", "source")}</a><span>UNSW-NB15 : N. Moustafa, J. Slay, MilCIS 2015</span><span>Instrument Serif · Bricolage Grotesque (OFL)</span><span>Reda Karrach · ${L("usage pédagogique et défensif", "for education and defensive use")}</span>`;
  const r = S.report;
  if (!r) { $("layout").classList.add("hidden"); return; }
  $("layout").classList.remove("hidden");
  const list = CH.filter((c) => (["reveal", "ttl", "redteam"].includes(c.id) ? !!r.reveal && (c.id !== "ttl" || !!r.ttl) : true));
  $("rail").innerHTML = list.map((c, i) => `<a href="#ch-${c.id}" data-id="${c.id}"><span>${String(i).padStart(2, "0")}</span>${esc(c.title())}</a>`).join("");
  $("chapters").innerHTML = list.map((c) => `<section class="ch" id="ch-${c.id}">${c.body(r)}</section>`).join("");
  list.forEach((c) => { if (c.after) c.after(r); });
  if (S.observer) S.observer.disconnect();
  if ("IntersectionObserver" in window) {
    S.observer = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        const id = e.target.id.slice(3);
        $("rail").querySelectorAll("a").forEach((a) => {
          a.classList.toggle("on", a.dataset.id === id);
          if (a.dataset.id === id && window.innerWidth <= 980) a.scrollIntoView({ block: "nearest", inline: "center" });
        });
      });
    }, { rootMargin: "-30% 0px -60% 0px" });
    document.querySelectorAll("section.ch").forEach((s) => S.observer.observe(s));
  }
}

function drawLoader() {
  const wrap = $("loaderwrap");
  if (S.mode !== "local") { wrap.innerHTML = ""; return; }
  if (S.report && !S.loaderOpen) {
    wrap.innerHTML = `<div class="fields" style="margin-top:10px"><button class="btn ghost" id="reopen">${L("analyser un autre fichier", "analyse another file")}</button></div>`;
    $("reopen").onclick = () => { S.loaderOpen = true; drawLoader(); };
    return;
  }
  const srcs = [["demo", L("exemple inventé", "made-up example")], ...S.files.map((f) => ["file:" + f.path, f.name]), ["upload", L("téléverser un CSV", "upload a CSV")]];
  if (!srcs.some(([k]) => k === S.source)) {
    // the lab used the 175k-row file (named "testing-set" in the distributed files)
    const lab = S.files.find((f) => /testing/i.test(f.name)) || S.files[0];
    S.source = lab ? "file:" + lab.path : "demo";
  }
  const keep = (id, d) => ($(id) ? $(id).value : d);
  const vals = { s: keep("o_sample", "12000"), k: keep("o_k", ""), a: keep("o_kmin", "2"), b: keep("o_kmax", "12"), n: keep("o_ninit", "20") };
  const nottl = $("o_nottl") ? $("o_nottl").checked : false, red = $("o_redteam") ? $("o_redteam").checked : true;
  wrap.innerHTML = `<div class="loader"><h2>${L("Quelles connexions analyser ?", "Which connections?")}</h2>
    <p class="note">${S.source === "upload" ? L("un CSV au format UNSW-NB15 : dur, spkts, dpkts, sbytes, dbytes, rate, sttl, dttl, smean, dmean (label et attack_cat facultatifs)", "a UNSW-NB15 style CSV: dur, spkts, dpkts, sbytes, dbytes, rate, sttl, dttl, smean, dmean (label and attack_cat optional)")
      : S.source === "demo" ? L("des connexions inventées qui imitent UNSW-NB15. Rien de réel.", "made-up connections shaped like UNSW-NB15. Nothing real.")
        : L("un fichier du dossier data/ à côté de l'endroit où vous avez lancé flowmap", "a file from the data/ folder next to where you started flowmap")}</p>
    <div class="chips">${srcs.map(([k, l]) => `<button class="chip ${k === S.source ? "on" : ""}" data-s="${esc(k)}">${esc(l)}</button>`).join("")}</div>
    ${S.source === "upload" ? `<input type="file" id="up" accept=".csv">` : ""}
    ${!S.files.length ? `<p class="note warn">${L("Aucun jeu de données dans ./data. Téléchargez les CSV UNSW-NB15 (voir data/README.md) ou téléversez-en un.", "No dataset in ./data. Download the UNSW-NB15 CSVs there (see data/README.md) or upload one.")}</p>` : ""}
    <div class="fields">
      <div class="field"><label for="o_sample">${L("connexions à analyser", "connections to analyse")}</label><input type="number" id="o_sample" value="${esc(vals.s)}" min="0" step="1000"></div>
      <div class="field"><label for="o_k">${L("nombre de groupes (vide = automatique)", "number of groups (empty = automatic)")}</label><input type="number" id="o_k" min="2" max="30" placeholder="auto" value="${esc(vals.k)}"></div>
      <div class="field"><label>${L("groupes essayés, de … à …", "groups to try, from … to …")}</label><span><input type="number" id="o_kmin" value="${esc(vals.a)}" min="2" style="width:56px"> – <input type="number" id="o_kmax" value="${esc(vals.b)}" min="3" style="width:56px"></span></div>
      <div class="field"><label for="o_ninit">${L("essais par nombre", "tries per number")}</label><input type="number" id="o_ninit" value="${esc(vals.n)}" min="1" max="50" style="width:80px"></div>
      <label class="check"><input type="checkbox" id="o_nottl" ${nottl ? "checked" : ""}> ${L("ignorer le TTL", "ignore the TTL")}</label>
      <label class="check"><input type="checkbox" id="o_redteam" ${red ? "checked" : ""}> ${L("test de solidité", "robustness test")}</label>
      <button class="btn" id="go">${L("analyser", "analyse")} →</button>
    </div>
    <p class="note" style="margin-top:14px">${L("12 000 connexions : 20 à 60 secondes. Rien ne quitte cette machine.", "12,000 connections: 20 to 60 seconds. Nothing leaves this machine.")}</p></div>`;
  wrap.querySelectorAll(".chip").forEach((b) => { b.onclick = () => { S.source = b.dataset.s; drawLoader(); }; });
  $("go").onclick = startJob;
}

function setProgress(text, frac) {
  $("progress").classList.remove("hidden");
  $("progtext").innerHTML = text;
  $("progbar").style.width = Math.round((frac || 0) * 100) + "%";
}

function showReport(rep) {
  S.report = rep;
  S.pg = null;
  S.loaderOpen = false;
  $("progress").classList.add("hidden");
  renderAll();
  const h = (location.hash || "").slice(1);
  if (h && $(h)) $(h).scrollIntoView();
}

async function startJob() {
  $("error").textContent = "";
  const q = new URLSearchParams(), get = (id) => $(id).value.trim();
  q.set("sample", get("o_sample") || "0");
  if (get("o_k")) q.set("k", get("o_k"));
  q.set("k_min", get("o_kmin")); q.set("k_max", get("o_kmax")); q.set("n_init", get("o_ninit"));
  if ($("o_nottl").checked) q.set("no_ttl", "1");
  if (!$("o_redteam").checked) q.set("no_redteam", "1");
  const opts = { method: "POST" };
  if (S.source === "demo") q.set("source", "demo");
  else if (S.source === "upload") {
    const f = $("up") && $("up").files[0];
    if (!f) { $("error").textContent = L("choisissez d'abord un fichier CSV", "pick a CSV file first"); return; }
    q.set("source", "upload"); q.set("name", f.name); opts.body = f;
  } else { q.set("source", "file"); q.set("path", S.source.slice(5)); }
  $("go").disabled = true;
  setProgress(`<span class="run">${L("démarrage", "starting")}</span>`, 0.02);
  try {
    const j = await (await fetch("api/analyze?" + q.toString(), opts)).json();
    if (j.error) throw new Error(j.error);
    poll(j.job);
  } catch (e) { $("error").textContent = e.message; $("go").disabled = false; $("progress").classList.add("hidden"); }
}

async function poll(id) {
  try {
    const j = await (await fetch("api/job?id=" + encodeURIComponent(id))).json();
    if (j.state === "running") {
      setProgress(`<span class="run">${esc(j.log[j.log.length - 1] || "…")}</span> <span class="faint">${fmt(j.seconds, 0)} s</span>`, j.progress);
      setTimeout(() => poll(id), 700);
      return;
    }
    if ($("go")) $("go").disabled = false;
    if (j.state === "error") { $("progress").classList.add("hidden"); $("error").textContent = j.error; return; }
    S.job = id;
    showReport(j.report);
  } catch (e) { $("error").textContent = e.message; if ($("go")) $("go").disabled = false; }
}

function wireBar() {
  document.querySelectorAll(".switch button").forEach((b) => {
    b.onclick = () => { LANG = b.dataset.lang; store.set("fm-lang", LANG); renderAll(); };
  });
  $("theme").onclick = () => { THEME = THEME === "dark" ? "light" : "dark"; store.set("fm-theme", THEME); renderAll(); };
}

async function boot() {
  document.documentElement.dataset.theme = THEME;
  wireBar();
  if (window.FLOWMAP_REPORT) { S.mode = "file"; showReport(window.FLOWMAP_REPORT); return; }
  try {
    const st = await (await fetch("api/status")).json();
    S.mode = "local"; S.files = st.files || []; S.version = st.version;
    renderAll();
    if (st.preload) poll(st.preload);
    return;
  } catch (e) { /* not the local server: try the static demo */ }
  S.mode = "static";
  renderAll();
  try {
    setProgress(L("chargement du rapport de démo", "loading the demo report"), 0.3);
    showReport(await (await fetch("demo.json")).json());
  } catch (e) {
    $("progress").classList.add("hidden");
    $("error").textContent = L("impossible de charger demo.json : ", "could not load demo.json: ") + e.message;
  }
}

let lastWidth = window.innerWidth;
window.addEventListener("resize", () => {
  if (window.innerWidth === lastWidth || !S.report) return; // mobile address bars resize the height only
  lastWidth = window.innerWidth;
  const pca = CH.find((c) => c.id === "pca");
  if ($("scatter")) pca.after(S.report);
});
boot();
