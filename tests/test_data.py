import numpy as np
import pandas as pd
import pytest

from flowmap import data


def test_missing_columns_named(frame):
    with pytest.raises(data.DataError, match="sttl"):
        data.prepare(frame.drop(columns=["sttl"]))


def test_truth_required_when_asked(frame):
    with pytest.raises(data.DataError, match="label"):
        data.prepare(frame.drop(columns=["label"]), require_truth=True)


def test_broken_rows_dropped(frame):
    df = frame.head(100).copy()
    df["spkts"] = df["spkts"].astype(object)
    df.loc[0, "rate"] = np.inf
    df.loc[1, "sbytes"] = np.nan
    df.loc[2, "dur"] = -1
    df.loc[3, "spkts"] = "oops"
    f = data.prepare(df, sample=None)
    assert len(f) == 96
    assert f.rows_dropped == 4
    assert np.isfinite(f.X.to_numpy()).all()


def test_sample_is_reproducible(frame):
    a = data.prepare(frame, sample=500, seed=1)
    b = data.prepare(frame, sample=500, seed=1)
    c = data.prepare(frame, sample=500, seed=2)
    assert a.frame.equals(b.frame)
    assert not a.frame.equals(c.frame)


def test_truth_normalised():
    df = pd.DataFrame({f: [1.0, 2.0, 3.0] for f in data.FEATURES})
    df["Label"] = ["1", "0", "1"]
    df["attack_cat"] = [" Exploits ", "", "Backdoors"]
    f = data.prepare(df, sample=None)
    assert f.frame["label"].tolist() == [1, 0, 1]
    assert f.frame["attack_cat"].tolist() == ["Exploits", "Normal", "Backdoor"]


def test_no_truth_is_fine(frame):
    f = data.prepare(frame.drop(columns=["label", "attack_cat"]), sample=None)
    assert not f.has_truth


def test_load_reads_csv(csv_path):
    f = data.load(csv_path)
    assert f.source == "flows.csv"
    assert f.has_truth


def test_load_missing_file(tmp_path):
    with pytest.raises(data.DataError, match="no such file"):
        data.load(tmp_path / "nope.csv")
