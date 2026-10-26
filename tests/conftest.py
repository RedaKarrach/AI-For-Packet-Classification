"""Shared fixtures. Everything runs on synthetic flows: no dataset, no network."""

from __future__ import annotations

import pytest

from flowmap import data, pipeline, synth

FAST = dict(k_max=6, n_init=3, redteam_flows=40, points=600)


@pytest.fixture(scope="session")
def frame():
    return synth.flows(2000, seed=7)


@pytest.fixture(scope="session")
def flows(frame):
    return data.prepare(frame, sample=None, source="synthetic")


@pytest.fixture(scope="session")
def analysed(flows):
    return pipeline.analyze(flows, pipeline.Config(**FAST))


@pytest.fixture(scope="session")
def report(analysed):
    return analysed[0]


@pytest.fixture(scope="session")
def model(analysed):
    return analysed[1]


@pytest.fixture
def csv_path(tmp_path, frame):
    p = tmp_path / "flows.csv"
    frame.to_csv(p, index=False)
    return p
