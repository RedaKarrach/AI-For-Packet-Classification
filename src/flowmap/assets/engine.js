// flowmap's model in the browser: log1p + scale, nearest centroid, PCA projection, and the
// red-team search. A port of model.py / redteam.py; tests/test_web_parity.py checks both
// give the same answers. Works as a browser global (FlowEngine) and as a Node module.
(function (root) {
  "use strict";

  const REALISTIC = { dur: "up", spkts: "up", sbytes: "up", sttl: "any" };
  const DERIVED = ["rate", "smean"];

  // rate and smean follow from the other columns, the way UNSW-NB15 computes them
  function derive(features, x) {
    const f = {}; features.forEach((n, i) => { f[n] = i; });
    const y = x.slice();
    if (["rate", "spkts", "dpkts", "dur"].every((n) => n in f)) {
      const dur = y[f.dur];
      y[f.rate] = dur > 0 ? (y[f.spkts] + y[f.dpkts] - 1) / dur : 0;
    }
    if (["smean", "sbytes", "spkts"].every((n) => n in f)) {
      y[f.smean] = y[f.spkts] > 0 ? Math.floor(y[f.sbytes] / y[f.spkts]) : 0;
    }
    return y;
  }

  function transform(m, x) {
    return x.map((v, i) => {
      const a = m.log[i] ? Math.log1p(Math.max(v, 0)) : v;
      return (a - m.mean[i]) / m.scale[i];
    });
  }

  function assignZ(m, z) {
    let best = -1, bestD = Infinity;
    m.centroids.forEach((c, k) => {
      let d = 0;
      for (let i = 0; i < c.length; i++) { const t = z[i] - c[i]; d += t * t; }
      if (d < bestD) { bestD = d; best = k; }
    });
    return { cluster: best, distance: Math.sqrt(bestD) };
  }

  function assign(m, x) {
    return assignZ(m, transform(m, x));
  }

  function project(m, z) {
    return m.pca_components.map((comp) => comp.reduce((s, w, i) => s + w * (z[i] - m.pca_mean[i]), 0));
  }

  function normalClusters(m) {
    return m.clusters.filter((c) => c.majority === "NORMAL").map((c) => c.id);
  }

  function allowed(f, oldV, newV, realistic) {
    if (!realistic) return true;
    const r = REALISTIC[f];
    if (!r) return false;
    if (r === "up") return newV >= oldV;
    if (r === "down") return newV <= oldV;
    return true;
  }

  function* combinations(arr, k, start = 0, prefix = []) {
    if (prefix.length === k) { yield prefix.slice(); return; }
    for (let i = start; i < arr.length; i++) {
      prefix.push(arr[i]);
      yield* combinations(arr, k, i + 1, prefix);
      prefix.pop();
    }
  }

  // Same search as redteam.disguise: fewest features copied from a normal cluster's median,
  // ties to the candidate closest to its new centroid, then the first subset in feature order.
  function disguise(m, x, opts = {}) {
    const maxChanges = opts.maxChanges || 4, realistic = !!opts.realistic;
    const start = assign(m, x).cluster;
    const targets = normalClusters(m);
    const out = { start, end: null, changes: {}, derived: {} };
    if (targets.includes(start)) { out.end = start; return out; }
    if (!targets.length) return out;
    const idx = m.features.map((f, i) => i).filter((i) => !realistic || m.features[i] in REALISTIC);
    for (let size = 1; size <= maxChanges; size++) {
      let best = null;
      for (const subset of combinations(idx, size)) {
        for (const t of targets) {
          let nx = x.slice();
          subset.forEach((i) => { nx[i] = m.medians[t][i]; });
          if (subset.some((i) => nx[i] === x[i])) continue;
          if (!subset.every((i) => allowed(m.features[i], x[i], nx[i], realistic))) continue;
          if (realistic) nx = derive(m.features, nx);
          const a = assign(m, nx);
          if (targets.includes(a.cluster) && (best === null || a.distance < best.distance)) {
            best = { distance: a.distance, cluster: a.cluster, subset, nx };
          }
        }
      }
      if (best) {
        out.end = best.cluster;
        best.subset.forEach((i) => { out.changes[m.features[i]] = [x[i], best.nx[i]]; });
        m.features.forEach((f, i) => {
          if (DERIVED.includes(f) && !best.subset.includes(i) && best.nx[i] !== x[i]) out.derived[f] = [x[i], best.nx[i]];
        });
        return out;
      }
    }
    return out;
  }

  const api = { transform, assign, assignZ, project, disguise, derive, normalClusters, REALISTIC, DERIVED };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.FlowEngine = api;
})(typeof self !== "undefined" ? self : this);
