"""The JavaScript engine (assets/engine.js) must place flows and find disguises exactly like Python."""

import json
import shutil
import subprocess
from importlib import resources
from pathlib import Path

import numpy as np
import pytest

from flowmap import redteam

NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_engine_parity(tmp_path, model, flows):
    fr = flows.frame
    X = np.vstack([fr[fr["label"] == 1][model.features].to_numpy(dtype=float)[:40],
                   fr[fr["label"] == 0][model.features].to_numpy(dtype=float)[:10]])
    cases = tmp_path / "cases.json"
    cases.write_text(json.dumps({"model": model.to_web(), "flows": X.tolist()}))
    engine = Path(str(resources.files("flowmap") / "assets" / "engine.js"))
    script = Path(__file__).with_name("web_parity.mjs")
    res = subprocess.run([NODE, str(script), str(engine), str(cases)], capture_output=True, text=True, check=True)
    js = json.loads(res.stdout)

    lab, dist = model.assign(X)
    pcs = model.pca.transform(model.transform(X))
    for i, r in enumerate(js):
        assert r["cluster"] == lab[i]
        assert r["distance"] == pytest.approx(dist[i], rel=1e-9)
        assert r["pc"] == pytest.approx(pcs[i].tolist(), rel=1e-7, abs=1e-9)
        for key, realistic in (("strict", False), ("real", True)):
            d = redteam.disguise(model, X[i], max_changes=3, realistic=realistic)
            assert r[key]["end"] == d.end_cluster, (i, key)
            assert sorted(r[key]["changes"]) == sorted(d.changes), (i, key)
            for f, (a, b) in d.changes.items():
                assert r[key]["changes"][f] == pytest.approx([a, b])
            assert sorted(r[key]["derived"]) == sorted(d.derived), (i, key)
