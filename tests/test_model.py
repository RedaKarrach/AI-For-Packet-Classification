import numpy as np

from flowmap.model import FlowModel


def test_save_load_roundtrip(tmp_path, model, flows):
    p = tmp_path / "m.joblib"
    model.save(p)
    m2 = FlowModel.load(p)
    a, _ = model.assign(flows.X)
    b, _ = m2.assign(flows.X)
    assert (a == b).all()
    assert [c.name for c in m2.clusters] == [c.name for c in model.clusters]


def test_assign_matches_kmeans(model, flows):
    lab, dist = model.assign(flows.X)
    assert (lab == model.kmeans.predict(model.transform(flows.X))).all()
    assert (dist >= 0).all()


def test_inverse_transform(model, flows):
    Z = model.transform(flows.X)
    back = model.prep.inverse(Z)
    assert np.allclose(back, flows.X.to_numpy(dtype=float), rtol=1e-6, atol=1e-6)


def test_web_export_is_plain(model):
    w = model.to_web()
    assert len(w["centroids"]) == model.k
    assert len(w["medians"][0]) == len(model.features)
    assert all(isinstance(c["name"], str) for c in w["clusters"])
