import json

import numpy as np

from flowmap import data, pipeline
from tests.conftest import FAST


def test_report_is_json(report):
    json.dumps(report)


def test_labels_never_reach_the_algorithms(flows, report):
    """Shuffle the labels: everything computed before the reveal must be identical."""
    shuffled = flows.frame.copy()
    rng = np.random.default_rng(0)
    shuffled["label"] = rng.permutation(shuffled["label"].to_numpy())
    shuffled["attack_cat"] = rng.permutation(shuffled["attack_cat"].to_numpy())
    other, _ = pipeline.analyze(data.prepare(shuffled, sample=None), pipeline.Config(**FAST, redteam=False))
    for key in ("stats", "scaling", "pca", "sweep"):
        assert other[key] == report[key], key
    assert [c["name"] for c in other["clusters"]] == [c["name"] for c in report["clusters"]]
    assert other["points"]["cluster"] == report["points"]["cluster"]


def test_scaling_is_standard(report):
    for mean, std in report["scaling"].values():
        assert abs(mean) < 1e-6
        assert abs(std - 1) < 1e-3


def test_sweep_and_selection(report):
    rows = report["sweep"]["rows"]
    assert [r["k"] for r in rows] == list(range(2, FAST["k_max"] + 1))
    inertia = [r["inertia"] for r in rows]
    assert inertia == sorted(inertia, reverse=True)
    best = max(rows, key=lambda r: r["silhouette"])["k"]
    assert report["sweep"]["k"] == best
    assert len(report["clusters"]) == best


def test_forced_k(flows):
    rep, model = pipeline.analyze(flows, pipeline.Config(k=3, k_max=4, n_init=2, redteam=False))
    assert rep["sweep"]["k"] == 3 and model.k == 3
    assert rep["sweep"]["reason"] == "set by hand"


def test_elbow_finds_the_bend():
    ks = list(range(2, 10))
    inertia = [100, 50, 20, 18, 16, 14, 12, 10]
    assert pipeline.elbow(ks, inertia) == 4


def test_reveal_consistent(report, flows):
    rv = report["reveal"]
    assert rv["normal"] + rv["attack"] == len(flows)
    assert sum(c["normal"] + c["attack"] for c in rv["clusters"]) == len(flows)
    assert rv["purity"] >= rv["baseline_all_attack"] - 1e-9
    for c in rv["clusters"]:
        assert (c["attack_share"] > 0.5) == (c["majority"] == "ATTACK")


def test_prevalence_math():
    rows = pipeline.prevalence_view(tpr=0.9, fpr=0.1)
    one = next(r for r in rows if r["prevalence"] == 0.01)
    # 0.01*0.9 / (0.01*0.9 + 0.99*0.1)
    assert abs(one["precision"] - 0.0833) < 1e-3
    precisions = [r["precision"] for r in rows]
    assert precisions == sorted(precisions, reverse=True)


def test_ttl_check(report):
    t = report["ttl"]
    assert t["lab_rule"] == [62, 254]
    assert 0 <= t["lab_rule_accuracy"] <= 1
    assert "sttl" not in t["without_ttl"]["features"]
    # the synthetic data reproduces the dataset's TTL leak on purpose
    assert t["lab_rule_accuracy"] > t["baseline"]


def test_anomaly_scores(report):
    ae = report["anomaly_eval"]
    assert 0 <= ae["auc_iforest"] <= 1
    assert [b["budget"] for b in ae["budgets"]] == [0.01, 0.05, 0.10]
    assert len(report["anomaly"]["top"]) == 12


def test_takeaways(report):
    assert len(report["takeaways"]) >= 6
    assert any("TTL" in t for t in report["takeaways"])


def test_without_truth(frame):
    f = data.prepare(frame.drop(columns=["label", "attack_cat"]), sample=None)
    rep, model = pipeline.analyze(f, pipeline.Config(k_max=4, n_init=2))
    assert "reveal" not in rep and "redteam" not in rep
    assert all(c.majority is None for c in model.clusters)
    assert rep["takeaways"][-1].startswith("The file has no labels")


def test_evaluate_on_other_split(model, frame):
    other = data.prepare(frame.sample(500, random_state=3), sample=None, source="other")
    ev = pipeline.evaluate(model, other)
    assert ev["flows"] == 500
    assert sum(c["flows"] for c in ev["clusters"]) == 500
    e = ev["eval"]
    c = e["confusion"]
    assert c["tp"] + c["fp"] + c["fn"] + c["tn"] == 500
    assert 0 <= e["accuracy"] <= 1


def test_assign_table(model, flows):
    t = pipeline.assign_table(model, flows)
    assert {"cluster", "cluster_name", "distance", "anomaly", "outside_cluster"} <= set(t.columns)
    assert (t["cluster"].to_numpy() == model.kmeans.labels_).all()
