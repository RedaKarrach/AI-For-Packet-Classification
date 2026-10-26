import json

from flowmap.cli import main

FAST = ["--k-max", "6", "--n-init", "3", "--redteam-flows", "20"]


def test_features(capsys):
    assert main(["features"]) == 0
    assert "sbytes" in capsys.readouterr().out


def test_analyze_predict_report(tmp_path, csv_path, capsys):
    j, h, m = tmp_path / "r.json", tmp_path / "r.html", tmp_path / "m.joblib"
    assert main(["analyze", str(csv_path), *FAST, "--json", str(j), "--html", str(h), "--save-model", str(m), "--full"]) == 0
    out = capsys.readouterr().out
    assert "Choosing K" in out and "Red team" in out and "TTL trap" in out
    rep = json.loads(j.read_text(encoding="utf-8"))
    assert rep["meta"]["flows"] == 2000
    assert "window.FLOWMAP_REPORT" in h.read_text(encoding="utf-8")

    csv_out = tmp_path / "scored.csv"
    assert main(["predict", str(m), str(csv_path), "-o", str(csv_out)]) == 0
    assert "Where the new flows land" in capsys.readouterr().out
    assert csv_out.read_text().splitlines()[0].endswith("anomaly")

    assert main(["predict", str(m), str(csv_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["eval"]["accuracy"] > 0

    assert main(["report", str(j)]) == 0
    assert "Clusters" in capsys.readouterr().out


def test_no_ttl(csv_path, capsys):
    assert main(["analyze", str(csv_path), *FAST, "--no-ttl", "--no-redteam"]) == 0
    out = capsys.readouterr().out
    assert "TTL trap" not in out


def test_redteam_command(csv_path, capsys):
    assert main(["redteam", str(csv_path), "--flows", "15", "-k", "4", "--realistic", "--json"]) == 0
    res = json.loads(capsys.readouterr().out)
    assert res["flows"] == 15 and res["rules"] == "realistic"


def test_bad_file_is_a_clean_error(tmp_path, capsys):
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n1,2\n")
    assert main(["analyze", str(bad)]) == 2
    assert "missing columns" in capsys.readouterr().err


def test_figures(tmp_path, csv_path):
    j = tmp_path / "r.json"
    assert main(["analyze", str(csv_path), *FAST, "--no-redteam", "--json", str(j), "-q"]) == 0
    assert main(["figures", str(j), "-o", str(tmp_path / "fig")]) == 0
    assert len(list((tmp_path / "fig").glob("*.png"))) == 8
