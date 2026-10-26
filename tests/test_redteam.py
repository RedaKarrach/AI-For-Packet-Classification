from itertools import combinations

import numpy as np
import pytest

from flowmap import redteam


def _attacks(model, flows, n=25):
    fr = flows.frame
    return fr[fr["label"] == 1][model.features].to_numpy(dtype=float)[:n]


def test_disguise_lands_in_a_normal_cluster(model, flows):
    targets = model.normal_clusters()
    assert targets
    tried = 0
    for x in _attacks(model, flows):
        d = redteam.disguise(model, x)
        if not d.success:
            continue
        tried += 1
        y = x.copy()
        for f, (old, new) in d.changes.items():
            i = model.features.index(f)
            assert y[i] == old
            y[i] = new
        lab, _ = model.assign(y[None, :])
        assert lab[0] in targets
        assert lab[0] == d.end_cluster
    assert tried > 0


def test_disguise_is_minimal(model, flows):
    """No smaller set of the same kind of move works."""
    for x in _attacks(model, flows, 10):
        d = redteam.disguise(model, x)
        if not d.success or d.n_changes in (0, 1):
            continue
        for size in range(1, d.n_changes):
            for subset in combinations(range(len(model.features)), size):
                for t in model.normal_clusters():
                    y = x.copy()
                    y[list(subset)] = model.medians[t, list(subset)]
                    lab, _ = model.assign(y[None, :])
                    assert lab[0] not in model.normal_clusters()


def test_realistic_rules(model, flows):
    server_side = {"dpkts", "dbytes", "dttl", "dmean"}
    for x in _attacks(model, flows):
        d = redteam.disguise(model, x, realistic=True)
        for f, (old, new) in d.changes.items():
            assert f in redteam.REALISTIC
            assert f not in server_side
            rule = redteam.REALISTIC[f]
            if rule == "up":
                assert new >= old
        assert set(d.derived) <= set(redteam.DERIVED)


def test_derive_matches_dataset_formula():
    feats = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl", "smean", "dmean"]
    x = np.array([2.0, 10, 6, 1000, 500, 0, 62, 252, 0, 83])
    y = redteam.derive(feats, x)
    assert y[feats.index("rate")] == pytest.approx((10 + 6 - 1) / 2.0)
    assert y[feats.index("smean")] == 100
    z = redteam.derive(feats, np.array([0.0, 2, 0, 114, 0, 999, 254, 0, 57, 0]))
    assert z[feats.index("rate")] == 0


def test_already_hidden_needs_nothing(model, flows):
    fr = flows.frame
    lab = model.kmeans.labels_
    normal = set(model.normal_clusters())
    hidden = [i for i in np.flatnonzero(fr["label"].to_numpy() == 1) if lab[i] in normal]
    if not hidden:
        pytest.skip("no attack flow sits in a normal cluster in this sample")
    d = redteam.disguise(model, fr.loc[hidden[0], model.features].to_numpy(dtype=float))
    assert d.success and d.n_changes == 0


def test_campaign_summary(model, flows):
    c = redteam.campaign(model, flows.frame, n=30)
    assert c["flows"] == 30
    assert sum(c["histogram"].values()) == 30
    assert 0 <= c["success"] <= 1
    if c["min_changes"] is not None:
        assert 1 <= c["min_changes"] <= c["max_changes"]
