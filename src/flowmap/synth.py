"""Made-up flows that look roughly like UNSW-NB15, for `flowmap demo`, the tests and CI.

None of this is real traffic. Each category gets a rough behaviour (a scan is two
packets and no answer, normal web traffic is a two-way session, Generic is a burst of
tiny one-way flows) and the TTL artifact of the real dataset is reproduced on purpose:
attacks mostly leave with TTL 254 or 62, normal traffic with 31. That is the trap
the lab's TTL section is about, so the demo shows it too.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

# category: (share, generator name)
MIX = {
    "Normal": 0.38, "Generic": 0.20, "Exploits": 0.15, "Fuzzers": 0.09, "DoS": 0.07,
    "Reconnaissance": 0.06, "Analysis": 0.02, "Backdoor": 0.015, "Shellcode": 0.01, "Worms": 0.005,
}


def _lognorm(rng, median, spread, n):
    return np.exp(rng.normal(np.log(median), spread, n))


def _ttl(rng, n, values, probs):
    return rng.choice(values, size=n, p=probs)


def _block(rng: np.random.Generator, cat: str, n: int) -> pd.DataFrame:
    if cat == "Normal":
        quick = rng.random(n) < 0.35  # DNS-like request / answer
        dur = np.where(quick, _lognorm(rng, 2e-5, 0.6, n), _lognorm(rng, 0.6, 1.4, n))
        spkts = np.where(quick, 2, np.maximum(4, _lognorm(rng, 14, 0.8, n))).round()
        dpkts = np.where(quick, 2, np.maximum(2, _lognorm(rng, 18, 0.9, n))).round()
        sbytes = np.where(quick, _lognorm(rng, 140, 0.3, n), spkts * _lognorm(rng, 90, 0.4, n))
        dbytes = np.where(quick, _lognorm(rng, 170, 0.3, n), dpkts * _lognorm(rng, 700, 0.7, n))
        sttl = _ttl(rng, n, [31, 62, 254, 0], [0.88, 0.06, 0.02, 0.04])
        dttl = _ttl(rng, n, [29, 252, 0], [0.9, 0.04, 0.06])
    elif cat in ("Generic", "Reconnaissance", "Analysis", "Backdoor"):
        size = {"Generic": 114, "Reconnaissance": 160, "Analysis": 300, "Backdoor": 420}[cat]
        dur = _lognorm(rng, 8e-6, 0.5, n)
        spkts = np.where(rng.random(n) < 0.85, 2, 4).astype(float)
        dpkts = np.where(rng.random(n) < (0.9 if cat == "Generic" else 0.7), 0, 2).astype(float)
        sbytes = spkts * _lognorm(rng, size / 2, 0.15, n)
        dbytes = dpkts * _lognorm(rng, 60, 0.2, n)
        sttl = _ttl(rng, n, [254, 62, 31], [0.92, 0.06, 0.02])
        dttl = np.where(dpkts > 0, 252, 0)
    elif cat in ("Exploits", "Worms", "Shellcode"):
        dur = _lognorm(rng, 0.4, 1.0, n)
        spkts = np.maximum(4, _lognorm(rng, 12 if cat == "Exploits" else 8, 0.5, n)).round()
        dpkts = np.maximum(2, _lognorm(rng, 8, 0.5, n)).round()
        sbytes = spkts * _lognorm(rng, 150 if cat != "Worms" else 400, 0.5, n)
        dbytes = dpkts * _lognorm(rng, 110, 0.6, n)
        sttl = _ttl(rng, n, [254, 62, 31], [0.6, 0.35, 0.05])
        dttl = _ttl(rng, n, [252, 29, 0], [0.75, 0.15, 0.1])
    elif cat == "Fuzzers":
        dur = _lognorm(rng, 0.3, 0.9, n)
        spkts = np.maximum(2, _lognorm(rng, 9, 0.5, n)).round()
        dpkts = np.where(rng.random(n) < 0.5, 0, np.maximum(2, _lognorm(rng, 4, 0.4, n))).round()
        sbytes = spkts * _lognorm(rng, 120, 0.5, n)
        dbytes = dpkts * _lognorm(rng, 60, 0.3, n)
        sttl = _ttl(rng, n, [254, 62], [0.7, 0.3])
        dttl = np.where(dpkts > 0, 252, 0)
    elif cat == "DoS":
        dur = _lognorm(rng, 0.5, 1.2, n)
        spkts = np.maximum(4, _lognorm(rng, 18, 0.6, n)).round()
        dpkts = np.maximum(0, _lognorm(rng, 2, 0.6, n)).round()
        sbytes = spkts * _lognorm(rng, 300, 0.6, n)
        dbytes = dpkts * _lognorm(rng, 60, 0.3, n)
        sttl = _ttl(rng, n, [254, 62], [0.8, 0.2])
        dttl = np.where(dpkts > 0, 252, 0)
    else:
        raise ValueError(cat)
    sbytes, dbytes = sbytes.round(), dbytes.round()
    rate = np.where(dur > 0, (spkts + dpkts - 1) / np.maximum(dur, 1e-6), 0.0)
    smean = np.where(spkts > 0, sbytes / np.maximum(spkts, 1), 0).round()
    dmean = np.where(dpkts > 0, dbytes / np.maximum(dpkts, 1), 0).round()
    return pd.DataFrame({
        "dur": dur.round(6), "spkts": spkts, "dpkts": dpkts, "sbytes": sbytes, "dbytes": dbytes,
        "rate": rate.round(3), "sttl": sttl, "dttl": dttl, "smean": smean, "dmean": dmean,
        "attack_cat": cat, "label": int(cat != "Normal"),
    })


def flows(n: int = 6000, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    parts = [_block(rng, cat, max(3, int(round(n * share)))) for cat, share in MIX.items()]
    df = pd.concat(parts, ignore_index=True)
    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
