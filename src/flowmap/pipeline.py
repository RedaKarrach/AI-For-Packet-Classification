"""The lab, end to end, as one function: analyze(flows) -> (report dict, model).

Order matters and follows the lab: the labels stay hidden through scaling, PCA, the K
sweep and K-Means. Only then are they revealed to score the clusters, name the
majority class of each one, and run the TTL, anomaly, base-rate and red-team checks.

The report is plain JSON-able data. The terminal view, the web UI and the HTML report
all draw from it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA
from sklearn.metrics import (
    adjusted_rand_score,
    normalized_mutual_info_score,
    roc_auc_score,
    silhouette_score,
)

from flowmap import __version__, profile, redteam, story
from flowmap.data import DESCRIPTIONS, LOG_FEATURES, TTL_FEATURES, Flows
from flowmap.model import ClusterInfo, FlowModel, Preprocessor

LAB_TTL_RULE = (62, 254)  # the lab's one-line rule: ATTACK if sttl is 62 or 254
PREVALENCES = (0.5, 0.1, 0.01, 0.001)
BUDGETS = (0.01, 0.05, 0.10)


@dataclass
class Config:
    k: int | None = None  # None: best silhouette in the sweep
    k_min: int = 2
    k_max: int = 12
    n_init: int = 20
    seed: int = 42
    silhouette_sample: int = 3000
    points: int = 2500  # flows kept for the scatter plots
    redteam_flows: int = 200
    max_changes: int = 4
    redteam: bool = True


def _r(x, n: int = 4):
    return None if x is None else round(float(x), n)


def histogram(values: np.ndarray, bins: int = 60) -> dict:
    counts, edges = np.histogram(values, bins=bins)
    return {"counts": counts.tolist(), "edges": [round(float(e), 4) for e in edges]}


def elbow(ks: list[int], inertia: list[float]) -> int:
    """The K farthest from the straight line joining the first and last points of the curve."""
    x = np.array(ks, dtype=float)
    y = np.array(inertia, dtype=float)
    if len(x) < 3:
        return int(x[0])
    xn = (x - x[0]) / (x[-1] - x[0])
    yn = (y - y[-1]) / (y[0] - y[-1] or 1)
    gap = (1 - xn) - yn  # distance below the chord
    return int(x[int(np.argmax(np.abs(gap)))])


def sweep(Z: np.ndarray, cfg: Config, progress=None) -> list[dict]:
    rows = []
    for k in range(cfg.k_min, cfg.k_max + 1):
        if progress:
            progress(f"K-Means, K={k}")
        km = KMeans(n_clusters=k, random_state=cfg.seed, n_init=cfg.n_init).fit(Z)
        sil = silhouette_score(Z, km.labels_, sample_size=min(cfg.silhouette_sample, len(Z)), random_state=cfg.seed)
        rows.append({"k": k, "inertia": float(km.inertia_), "silhouette": float(sil),
                     "smallest": int(np.bincount(km.labels_).min())})
    return rows


def pca_report(Z: np.ndarray, features: list[str], seed: int) -> dict:
    full = PCA(random_state=seed).fit(Z)
    ratio = full.explained_variance_ratio_
    cum = np.cumsum(ratio)
    comps = full.components_[:2]
    names = []
    for c in comps:
        order = np.argsort(-np.abs(c))[:3]
        names.append([[features[i], round(float(c[i]), 3)] for i in order])
    return {
        "variance": [_r(ratio[0] * 100, 2), _r(ratio[1] * 100, 2)],
        "total_2": _r((ratio[0] + ratio[1]) * 100, 2),
        "cumulative": [_r(v * 100, 2) for v in cum],
        "n_for_90": int(np.searchsorted(cum, 0.90) + 1),
        "loadings": {f: [_r(comps[0][i], 3), _r(comps[1][i], 3)] for i, f in enumerate(features)},
        "top_loadings": names,
    }


def purity(clusters: np.ndarray, labels: np.ndarray) -> tuple[float, dict[int, int]]:
    tab = pd.crosstab(clusters, labels)
    major = tab.idxmax(axis=1).to_dict()
    pred = pd.Series(clusters).map(major).to_numpy()
    return float((pred == labels).mean()), {int(k): int(v) for k, v in major.items()}


def prevalence_view(tpr: float, fpr: float) -> list[dict]:
    """What "block the attack-majority clusters" would look like at a realistic attack rate.

    Same detector, same recall and false-positive rate; only the share of attacks changes.
    precision = p*TPR / (p*TPR + (1-p)*FPR).
    """
    out = []
    for p in PREVALENCES:
        tp, fp = p * tpr, (1 - p) * fpr
        prec = tp / (tp + fp) if tp + fp else 0.0
        alerts_per_10k = (tp + fp) * 10000
        out.append({"prevalence": p, "precision": _r(prec), "false_alarms_per_true": _r(fp / tp, 2) if tp else None,
                    "alerts_per_10k_flows": _r(alerts_per_10k, 1)})
    return out


def analyze(flows: Flows, cfg: Config | None = None, progress=None) -> tuple[dict, FlowModel]:
    cfg = cfg or Config()
    t0 = time.time()
    say = progress or (lambda _msg: None)
    feats = flows.features
    X = flows.X
    n = len(flows)
    if n < cfg.k_max * 3:
        raise ValueError(f"only {n} usable flows, too few for K up to {cfg.k_max}")

    # 1. scale ------------------------------------------------------------------
    say("log1p + StandardScaler")
    prep = Preprocessor(feats).fit(X)
    Z = prep.transform(X)
    raw = X.to_numpy(dtype=float)
    logged = prep._log(raw)
    stats = {f: {"min": _r(raw[:, i].min(), 4), "median": _r(np.median(raw[:, i]), 4), "mean": _r(raw[:, i].mean(), 4),
                 "std": _r(raw[:, i].std(), 4), "max": _r(raw[:, i].max(), 4),
                 "logged": f in LOG_FEATURES, "what": DESCRIPTIONS.get(f, ("", ""))[0],
                 "reveals": DESCRIPTIONS.get(f, ("", ""))[1]} for i, f in enumerate(feats)}
    hists = {f: {"raw": histogram(raw[:, i]), "log": histogram(logged[:, i]) if f in LOG_FEATURES else None}
             for i, f in enumerate(feats)}
    scaling = {f: [_r(Z[:, i].mean(), 3), _r(Z[:, i].std(), 3)] for i, f in enumerate(feats)}

    # 2. PCA ----------------------------------------------------------------------
    say("PCA")
    pca = pca_report(Z, feats, cfg.seed)

    # 3. choose K -------------------------------------------------------------------
    rows = sweep(Z, cfg, say)
    ks = [r["k"] for r in rows]
    best_sil = max(rows, key=lambda r: r["silhouette"])["k"]
    k_elbow = elbow(ks, [r["inertia"] for r in rows])
    k = cfg.k or best_sil
    reason = "set by hand" if cfg.k else "highest silhouette in the sweep"

    # 4. final model ----------------------------------------------------------------
    say(f"final K-Means, K={k}, and Isolation Forest")
    model = FlowModel.fit(X, feats, k, seed=cfg.seed, n_init=cfg.n_init, source=flows.source)
    labels = model.kmeans.labels_
    P = model.pca.transform(Z)
    cpc = model.pca.transform(model.kmeans.cluster_centers_)
    score = model.anomaly(Z)
    dist = np.linalg.norm(Z - model.kmeans.cluster_centers_[labels], axis=1)

    zprof, med = name_clusters(model, X, Z)
    names = [c.name for c in model.clusters]
    tr = [c.traits for c in model.clusters]
    sizes = np.bincount(labels, minlength=k)

    report: dict = {
        "meta": {"tool": "flowmap", "version": __version__, "source": flows.source, "rows_read": flows.rows_read,
                 "rows_dropped": flows.rows_dropped, "flows": n, "features": feats, "seed": cfg.seed,
                 "has_truth": flows.has_truth, "k_range": [cfg.k_min, cfg.k_max], "n_init": cfg.n_init},
        "stats": stats,
        "histograms": hists,
        "scaling": scaling,
        "pca": pca,
        "sweep": {"rows": [{**r, "inertia": _r(r["inertia"], 1), "silhouette": _r(r["silhouette"])} for r in rows],
                  "k_silhouette": best_sil, "k_elbow": k_elbow, "k": k, "reason": reason},
        "clusters": [],
    }
    for c in range(k):
        report["clusters"].append({
            "id": c, "size": int(sizes[c]), "share": _r(sizes[c] / n), "name": names[c], "traits": tr[c],
            "median": {f: _r(med.loc[c, f], 4) for f in feats},
            "z": {f: _r(zprof.loc[c, f], 3) for f in feats},
            "pc": [_r(cpc[c, 0], 3), _r(cpc[c, 1], 3)],
        })

    rng = np.random.default_rng(cfg.seed)
    keep = np.sort(rng.choice(n, size=min(cfg.points, n), replace=False))
    pts = {"pc1": [_r(v, 3) for v in P[keep, 0]], "pc2": [_r(v, 3) for v in P[keep, 1]],
           "cluster": labels[keep].tolist(), "anomaly": [_r(v, 3) for v in score[keep]]}

    anomaly = {"method": "Isolation Forest (200 trees) on the scaled features, and the distance to the flow's own centroid as a second score",
               "score_range": [_r(score.min(), 3), _r(score.max(), 3)]}
    top = np.argsort(-score)[:12]
    anomaly["top"] = [{"row": int(i), "score": _r(score[i], 3), "cluster": int(labels[i]),
                       "flow": {f: _r(raw[i, j], 4) for j, f in enumerate(feats)}} for i in top]

    # 5. reveal -----------------------------------------------------------------------
    if flows.has_truth:
        say("revealing the labels")
        y = flows.frame["label"].to_numpy()
        cat = flows.frame["attack_cat"].to_numpy()
        pts["label"] = y[keep].tolist()
        pts["category"] = cat[keep].tolist()
        for t in anomaly["top"]:
            t["label"] = int(y[t["row"]])
            t["category"] = str(cat[t["row"]])
        report["reveal"] = reveal(flows, labels, y, cat, model, report, k)
        report["ttl"] = ttl_check(flows, prep, labels, y, k, cfg)
        report["anomaly_eval"] = anomaly_eval(score, dist, y, cat)
        if cfg.redteam and model.normal_clusters():
            say("red team, round 1 (10 features)")
            rounds = {"round1_strict": redteam.campaign(model, flows.frame, n=cfg.redteam_flows, max_changes=cfg.max_changes, seed=cfg.seed),
                      "round1_realistic": redteam.campaign(model, flows.frame, n=cfg.redteam_flows, max_changes=cfg.max_changes, realistic=True, seed=cfg.seed)}
            no_ttl = [f for f in feats if f not in TTL_FEATURES]
            if len(no_ttl) < len(feats):
                say("red team, round 2 (TTL removed)")
                m2 = FlowModel.fit(X[no_ttl], no_ttl, k, seed=cfg.seed, n_init=cfg.n_init, source=flows.source)
                name_clusters(m2, X[no_ttl], m2.transform(X[no_ttl]))
                _label_clusters(m2, m2.kmeans.labels_, y, cat)
                if m2.normal_clusters():
                    rounds["round2_strict"] = redteam.campaign(m2, flows.frame, n=cfg.redteam_flows, max_changes=cfg.max_changes, seed=cfg.seed)
                    rounds["round2_realistic"] = redteam.campaign(m2, flows.frame, n=cfg.redteam_flows, max_changes=cfg.max_changes, realistic=True, seed=cfg.seed)
                    rounds["model_no_ttl"] = m2.to_web()
            report["redteam"] = rounds
        elif cfg.redteam:
            report["redteam_skipped"] = (f"no cluster is mostly normal at K={k}, so there is no normal cluster "
                                         "to hide an attack in. Try a larger K.")
        report["playground"] = playground(flows, labels, cfg.seed)

    report["points"] = pts
    report["anomaly"] = anomaly
    report["model"] = model.to_web()
    report["takeaways"] = story.takeaways(report)
    report["meta"]["seconds"] = round(time.time() - t0, 1)
    return report, model


def name_clusters(model: FlowModel, X: pd.DataFrame, Z: np.ndarray) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Behaviour names from the features only (no labels): fills model.clusters."""
    labels, k, feats = model.kmeans.labels_, model.k, model.features
    zprof = pd.DataFrame(Z, columns=feats).groupby(labels).mean()
    med = X[feats].groupby(labels).median()
    names = [profile.name(med.loc[c], zprof.loc[c]) for c in range(k)]
    tr = [profile.traits(zprof.loc[c]) for c in range(k)]
    names = profile.unique_names(names, tr)
    sizes = np.bincount(labels, minlength=k)
    model.clusters = [ClusterInfo(id=c, size=int(sizes[c]), name=names[c], traits=tr[c]) for c in range(k)]
    return zprof, med


def _label_clusters(model: FlowModel, labels: np.ndarray, y: np.ndarray, cat: np.ndarray) -> None:
    k = model.k
    for c in range(k):
        m = labels == c
        share = float(y[m].mean()) if m.any() else 0.0
        cats = pd.Series(cat[m & (y == 1)]).value_counts(normalize=True) if (m & (y == 1)).any() else pd.Series(dtype=float)
        info = model.clusters[c]
        info.attack_share = round(share, 4)
        info.majority = "ATTACK" if share > 0.5 else "NORMAL"
        info.top_categories = [(str(i), float(v)) for i, v in cats.head(4).items()]
        info.verdict = profile.verdict(share, int(m.sum()))


def reveal(flows: Flows, labels: np.ndarray, y: np.ndarray, cat: np.ndarray, model: FlowModel,
           report: dict, k: int) -> dict:
    _label_clusters(model, labels, y, cat)
    n_attack = int(y.sum())
    n_normal = int(len(y) - n_attack)
    pur, major = purity(labels, y)
    blocked = np.isin(labels, [c for c, v in major.items() if v == 1])
    tpr = float((blocked & (y == 1)).sum() / max(n_attack, 1))
    fpr = float((blocked & (y == 0)).sum() / max(n_normal, 1))
    cats = sorted(set(cat.tolist()), key=lambda c: (c != "Normal", c))
    per = []
    for c in range(k):
        m = labels == c
        info = model.clusters[c]
        cat_share = pd.Series(cat[m]).value_counts(normalize=True)
        per.append({
            "id": c, "normal": int((m & (y == 0)).sum()), "attack": int((m & (y == 1)).sum()),
            "attack_share": info.attack_share, "majority": info.majority, "verdict": info.verdict,
            "categories": {k2: _r(cat_share.get(k2, 0.0)) for k2 in cats},
            "top_categories": [[a, _r(b)] for a, b in info.top_categories],
            "attacks_captured": _r((m & (y == 1)).sum() / max(n_attack, 1)),
            "normal_cost": _r((m & (y == 0)).sum() / max(n_normal, 1)),
            "techniques": profile.techniques(info.top_categories),
        })
        rc = report["clusters"][c]
        rc.update({"majority": info.majority, "attack_share": info.attack_share, "verdict": info.verdict})
    # how K-Means splits each category: where do the Exploits go?
    spread = {}
    for cname in cats:
        m = cat == cname
        spread[cname] = {"flows": int(m.sum()), "clusters": {str(c): _r((labels[m] == c).mean()) for c in range(k)}}
    return {
        "attack_rate": _r(n_attack / len(y)),
        "normal": n_normal, "attack": n_attack,
        "ari": _r(adjusted_rand_score(y, labels)),
        "nmi": _r(normalized_mutual_info_score(y, labels)),
        "ari_category": _r(adjusted_rand_score(cat, labels)),
        "nmi_category": _r(normalized_mutual_info_score(cat, labels)),
        "purity": _r(pur),
        "baseline_all_attack": _r(max(y.mean(), 1 - y.mean())),
        "majority": {str(c): ("ATTACK" if v == 1 else "NORMAL") for c, v in major.items()},
        "block_rule": {"tpr": _r(tpr), "fpr": _r(fpr), "prevalence": prevalence_view(tpr, fpr)},
        "categories": cats,
        "clusters": per,
        "category_spread": spread,
    }


def ttl_check(flows: Flows, prep: Preprocessor, labels: np.ndarray, y: np.ndarray, k: int, cfg: Config) -> dict | None:
    fr = flows.frame
    if "sttl" not in fr:
        return None
    tab = pd.crosstab(fr["sttl"], y)
    tab = tab.reindex(columns=[0, 1], fill_value=0)
    tab["total"] = tab[0] + tab[1]
    tab = tab.sort_values("total", ascending=False)
    table = [{"sttl": int(v), "normal": int(r[0]), "attack": int(r[1]), "total": int(r["total"]),
              "attack_pct": _r(r[1] / r["total"] * 100, 1)} for v, r in tab.head(8).iterrows()]
    lab_rule = fr["sttl"].isin(LAB_TTL_RULE).astype(int).to_numpy()
    learned = sorted(int(v) for v, r in tab.iterrows() if r[1] > r[0])
    learned_rule = fr["sttl"].isin(learned).astype(int).to_numpy()
    pur, _ = purity(labels, y)
    out = {"table": table, "lab_rule": list(LAB_TTL_RULE), "lab_rule_accuracy": _r((lab_rule == y).mean()),
           "learned_values": learned[:20], "learned_rule_accuracy": _r((learned_rule == y).mean()),
           "kmeans_purity": _r(pur), "baseline": _r(max(y.mean(), 1 - y.mean()))}
    no_ttl = [f for f in flows.features if f not in TTL_FEATURES]
    if len(no_ttl) < len(flows.features):
        p2 = Preprocessor(no_ttl).fit(fr[no_ttl])
        l2 = KMeans(n_clusters=k, random_state=cfg.seed, n_init=cfg.n_init).fit_predict(p2.transform(fr[no_ttl]))
        pur2, _ = purity(l2, y)
        out["without_ttl"] = {
            "with": {"ari": _r(adjusted_rand_score(y, labels)), "nmi": _r(normalized_mutual_info_score(y, labels)), "purity": _r(pur)},
            "without": {"ari": _r(adjusted_rand_score(y, l2)), "nmi": _r(normalized_mutual_info_score(y, l2)), "purity": _r(pur2)},
            "features": no_ttl,
        }
    return out


def anomaly_eval(score: np.ndarray, dist: np.ndarray, y: np.ndarray, cat: np.ndarray) -> dict:
    """How well "strange" lines up with "attack". Labels are only used to grade the scores."""
    out = {"auc_iforest": _r(roc_auc_score(y, score)) if 0 < y.mean() < 1 else None,
           "auc_distance": _r(roc_auc_score(y, dist)) if 0 < y.mean() < 1 else None, "budgets": []}
    order = np.argsort(-score)
    for b in BUDGETS:
        top = order[: max(1, int(len(score) * b))]
        flagged = np.zeros(len(score), dtype=bool)
        flagged[top] = True
        out["budgets"].append({"budget": b, "alerts": int(flagged.sum()), "precision": _r(y[flagged].mean()),
                               "recall": _r((flagged & (y == 1)).sum() / max(y.sum(), 1))})
    top5 = np.zeros(len(score), dtype=bool)
    top5[order[: max(1, int(len(score) * 0.05))]] = True
    out["by_category"] = sorted(
        [{"category": c, "flows": int((cat == c).sum()), "in_top5": _r(top5[cat == c].mean()),
          "mean_score": _r(score[cat == c].mean(), 3)} for c in set(cat.tolist())],
        key=lambda r: -r["in_top5"])
    return out


def playground(flows: Flows, labels: np.ndarray, seed: int, per_cat: int = 4) -> list[dict]:
    """A few flows per category (normal ones first) for the live demo in the web UI."""
    fr = flows.frame.assign(_cluster=labels)
    out = []
    for c, g in sorted(fr.groupby("attack_cat"), key=lambda kv: kv[0] != "Normal"):
        for _, row in g.sample(n=min(per_cat, len(g)), random_state=seed).iterrows():
            out.append({"category": str(c), "cluster": int(row["_cluster"]),
                        "flow": {f: _r(row[f], 6) for f in flows.features}})
    return out


def evaluate(model: FlowModel, flows: Flows) -> dict:
    """Apply a saved model to another file (the testing set) and grade it if labels exist."""
    Z = model.transform(flows.X)
    lab, dist = model.assign_z(Z)
    score = model.anomaly(Z)
    far = dist > model.dist_p99[lab]
    sizes = np.bincount(lab, minlength=model.k)
    out = {"flows": len(flows), "source": flows.source, "trained_on": model.trained_on, "k": model.k,
           "clusters": [{"id": c.id, "name": c.name, "flows": int(sizes[c.id]), "share": _r(sizes[c.id] / len(flows)),
                         "majority": c.majority, "train_attack_share": c.attack_share} for c in model.clusters],
           "outside_known_groups": int(far.sum())}
    if flows.has_truth:
        y = flows.frame["label"].to_numpy()
        maj = np.array([1 if c.majority == "ATTACK" else 0 for c in model.clusters])
        pred = maj[lab]
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        tn = int(((pred == 0) & (y == 0)).sum())
        out["eval"] = {
            "attack_rate": _r(y.mean()), "accuracy": _r((pred == y).mean()),
            "precision": _r(tp / (tp + fp)) if tp + fp else None, "recall": _r(tp / (tp + fn)) if tp + fn else None,
            "fpr": _r(fp / (fp + tn)) if fp + tn else None, "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
            "ari": _r(adjusted_rand_score(y, lab)), "nmi": _r(normalized_mutual_info_score(y, lab)),
            "baseline": _r(max(y.mean(), 1 - y.mean())),
            "ttl_rule_accuracy": _r((flows.frame["sttl"].isin(LAB_TTL_RULE).astype(int).to_numpy() == y).mean())
            if "sttl" in flows.frame else None,
            "auc_iforest": _r(roc_auc_score(y, score)) if 0 < y.mean() < 1 else None,
            "prevalence": prevalence_view(tp / max(tp + fn, 1), fp / max(fp + tn, 1)),
        }
    return out


def assign_table(model: FlowModel, flows: Flows) -> pd.DataFrame:
    """Per-flow output for `flowmap predict`: cluster, its name, how far, how strange."""
    Z = model.transform(flows.X)
    lab, dist = model.assign_z(Z)
    score = model.anomaly(Z)
    out = flows.frame.copy()
    out["cluster"] = lab
    out["cluster_name"] = [model.clusters[c].name for c in lab]
    out["cluster_majority"] = [model.clusters[c].majority for c in lab]
    out["distance"] = np.round(dist, 4)
    out["outside_cluster"] = dist > model.dist_p99[lab]
    out["anomaly"] = np.round(score, 4)
    return out
