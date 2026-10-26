"""Red team: how few changes does an attack flow need to land in a "normal" cluster?

The defender's model labels a cluster NORMAL when most of its training flows were normal.
The attacker takes one attack flow and copies, feature by feature, the typical (median)
value of a normal cluster, until the model puts the flow there. The search is exhaustive
over subsets of 1..max_changes features, so the answer is the true minimum for this kind
of move, not a greedy guess.

Two rule sets:

  strict     any feature can take any value (what the model alone allows, even values
             no real flow could have)
  realistic  the attacker only controls its own side of the flow: it can slow down
             (dur up), pad (spkts and sbytes up) and pick its initial TTL (sttl). It
             cannot choose what the server answers: dpkts, dbytes, dttl and dmean stay
             as they are. rate and smean are not set directly; they are recomputed
             the way UNSW-NB15 computes them: rate = (spkts + dpkts - 1) / dur,
             smean = sbytes // spkts.

Round 1 attacks the 10-feature model. Round 2 attacks a model retrained without the
TTL columns, the defender's obvious reaction once the TTL trick is known.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from itertools import combinations

import numpy as np
import pandas as pd

from flowmap.model import FlowModel

# feature -> allowed direction of change for an attacker who only controls its own packets
REALISTIC = {"dur": "up", "spkts": "up", "sbytes": "up", "sttl": "any"}
DERIVED = ("rate", "smean")


def derive(features: list[str], x: np.ndarray) -> np.ndarray:
    """Recompute rate and smean from the other columns, as the dataset does."""
    f = {n: i for i, n in enumerate(features)}
    x = x.copy()
    if {"rate", "spkts", "dpkts", "dur"} <= f.keys():
        dur = x[f["dur"]]
        x[f["rate"]] = (x[f["spkts"]] + x[f["dpkts"]] - 1) / dur if dur > 0 else 0.0
    if {"smean", "sbytes", "spkts"} <= f.keys():
        x[f["smean"]] = np.floor(x[f["sbytes"]] / x[f["spkts"]]) if x[f["spkts"]] > 0 else 0.0
    return x


@dataclass
class Disguise:
    flow: dict[str, float]
    category: str | None
    start_cluster: int
    end_cluster: int | None
    changes: dict[str, tuple[float, float]] = field(default_factory=dict)
    derived: dict[str, tuple[float, float]] = field(default_factory=dict)

    @property
    def success(self) -> bool:
        return self.end_cluster is not None

    @property
    def n_changes(self) -> int | None:
        return len(self.changes) if self.success else None

    def to_dict(self) -> dict:
        return {"category": self.category, "start_cluster": self.start_cluster, "end_cluster": self.end_cluster,
                "success": self.success, "n_changes": self.n_changes,
                "changes": {f: [round(a, 6), round(b, 6)] for f, (a, b) in self.changes.items()},
                "derived": {f: [round(a, 6), round(b, 6)] for f, (a, b) in self.derived.items()},
                "flow": {f: round(v, 6) for f, v in self.flow.items()}}


def changeable(model: FlowModel, realistic: bool) -> list[int]:
    return [i for i, f in enumerate(model.features) if not realistic or f in REALISTIC]


def _allowed(feature: str, old: float, new: float, realistic: bool) -> bool:
    if not realistic:
        return True
    rule = REALISTIC.get(feature)
    if rule is None:
        return False
    if rule == "up":
        return new >= old
    if rule == "down":
        return new <= old
    return True


def disguise(model: FlowModel, x: np.ndarray, *, max_changes: int = 4, realistic: bool = False,
             category: str | None = None) -> Disguise:
    """The smallest set of features to copy from a normal cluster's median so `x` lands in one.

    Ties on the number of changes go to the candidate closest to its new centroid (the most
    convincing disguise), then to the first subset in feature order.
    """
    x = np.asarray(x, dtype=float)
    start, _ = model.assign(x[None, :])
    start = int(start[0])
    flow = dict(zip(model.features, x.tolist(), strict=True))
    targets = model.normal_clusters()
    d = Disguise(flow=flow, category=category, start_cluster=start, end_cluster=None)
    if start in targets:
        d.end_cluster = start
        return d
    if not targets:
        return d
    idx = changeable(model, realistic)
    for size in range(1, max_changes + 1):
        cands, meta = [], []
        for subset in combinations(idx, size):
            for t in targets:
                new = x.copy()
                new[list(subset)] = model.medians[t, list(subset)]
                # a "change" to the value it already has is not a change; the smaller subset covers it
                if any(new[i] == x[i] for i in subset):
                    continue
                if all(_allowed(model.features[i], x[i], new[i], realistic) for i in subset):
                    cands.append(derive(model.features, new) if realistic else new)
                    meta.append(subset)
        if not cands:
            continue
        C = np.array(cands)
        lab, dist = model.assign(C)
        ok = np.isin(lab, targets)
        if ok.any():
            j = int(np.flatnonzero(ok)[np.argmin(dist[ok])])
            d.end_cluster = int(lab[j])
            d.changes = {model.features[i]: (float(x[i]), float(C[j, i])) for i in meta[j]}
            d.derived = {f: (float(x[i]), float(C[j, i])) for i, f in enumerate(model.features)
                         if f in DERIVED and i not in meta[j] and C[j, i] != x[i]}
            return d
    return d


def campaign(model: FlowModel, frame: pd.DataFrame, *, n: int = 300, max_changes: int = 4,
             realistic: bool = False, seed: int = 42, examples: int = 4) -> dict:
    """Disguise a sample of attack flows and summarise how hard it was."""
    attacks = frame[frame["label"] == 1]
    if len(attacks) > n:
        attacks = attacks.sample(n=n, random_state=seed)
    X = attacks[model.features].to_numpy(dtype=float)
    cats = attacks["attack_cat"].tolist() if "attack_cat" in attacks else [None] * len(attacks)

    results = [disguise(model, X[i], max_changes=max_changes, realistic=realistic, category=cats[i])
               for i in range(len(X))]
    hist = Counter("already hidden" if r.n_changes == 0 else (r.n_changes if r.success else "failed") for r in results)
    used = Counter(f for r in results for f in r.changes)
    by_cat: dict[str, dict] = {}
    for r in results:
        b = by_cat.setdefault(r.category or "?", {"flows": 0, "hidden": 0, "changes": []})
        b["flows"] += 1
        if r.success:
            b["hidden"] += 1
            b["changes"].append(r.n_changes)
    per_cat = [{"category": c, "flows": b["flows"], "success": round(b["hidden"] / b["flows"], 4),
                "mean_changes": round(float(np.mean(b["changes"])), 2) if b["changes"] else None}
               for c, b in sorted(by_cat.items(), key=lambda kv: -kv[1]["flows"])]
    succ = [r for r in results if r.success]
    moved = [r for r in succ if r.n_changes]
    moved.sort(key=lambda r: (r.n_changes, r.category or ""))
    picked, seen = [], set()
    for r in moved:
        if r.category not in seen:
            picked.append(r)
            seen.add(r.category)
        if len(picked) >= examples:
            break
    mins = [r.n_changes for r in moved]
    return {
        "flows": len(results),
        "rules": "realistic" if realistic else "strict",
        "features": model.features,
        "max_changes": max_changes,
        "already_hidden": hist.get("already hidden", 0),
        "success": round(len(succ) / max(len(results), 1), 4),
        "min_changes": min(mins) if mins else None,
        "median_changes": float(np.median(mins)) if mins else None,
        "histogram": {str(k): hist.get(k, 0) for k in ["already hidden", *range(1, max_changes + 1), "failed"]},
        "feature_use": [[f, c] for f, c in used.most_common()],
        "by_category": per_cat,
        "examples": [r.to_dict() for r in picked],
    }
