"""Loading and cleaning UNSW-NB15 style flow tables.

The algorithms only ever see FEATURES. `label` and `attack_cat` are kept next to them
for the reveal at the end, and nothing in pipeline.py reads them before that point.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

FEATURES = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl", "smean", "dmean"]
# heavy-tailed, non-negative columns that get log1p before scaling (the TTLs are bounded 0-255)
LOG_FEATURES = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "smean", "dmean"]
TTL_FEATURES = ["sttl", "dttl"]
GROUND_TRUTH = ["label", "attack_cat"]

# What each column is, and what it can give away (from the lab's feature table).
DESCRIPTIONS = {
    "dur": ("flow duration, seconds", "a scan lasts microseconds, a download several seconds"),
    "spkts": ("packets source -> destination", "mass sending: DoS, data transfer"),
    "dpkts": ("packets destination -> source", "0 back means nobody answered: closed port, scan, filtered"),
    "sbytes": ("bytes source -> destination", "a big upload, possibly exfiltration"),
    "dbytes": ("bytes destination -> source", "a big download, of data or of a payload"),
    "rate": ("packets per second for the flow", "very high on a very short flow: an automated tool"),
    "sttl": ("source-side TTL", "depends on the sender's OS and the path, not on intent"),
    "dttl": ("destination-side TTL", "same, for the server's answers"),
    "smean": ("mean source packet size, bytes", "small packets are control or probing, big ones carry data"),
    "dmean": ("mean destination packet size, bytes", "same, for the answers"),
}

CATEGORIES = ["Normal", "Fuzzers", "Analysis", "Backdoor", "DoS", "Exploits", "Generic", "Reconnaissance", "Shellcode", "Worms"]


class DataError(ValueError):
    """The file is not something flowmap can work with."""


@dataclass
class Flows:
    """A cleaned working table: FEATURES, plus ground truth when the file has it."""

    frame: pd.DataFrame
    features: list[str]
    source: str
    rows_read: int
    rows_dropped: int

    @property
    def has_truth(self) -> bool:
        return all(c in self.frame.columns for c in GROUND_TRUTH)

    @property
    def X(self) -> pd.DataFrame:  # noqa: N802 - the usual name for a feature matrix
        return self.frame[self.features]

    def __len__(self) -> int:
        return len(self.frame)


def prepare(df: pd.DataFrame, *, features: list[str] | None = None, sample: int | None = 12000,
            seed: int = 42, require_truth: bool = False, source: str = "<frame>") -> Flows:
    """Check the columns, drop broken rows, sample, normalise the ground-truth columns."""
    features = list(features or FEATURES)
    df = df.rename(columns={c: c.strip() for c in df.columns})
    if "Label" in df.columns and "label" not in df.columns:
        df = df.rename(columns={"Label": "label"})
    missing = [c for c in features if c not in df.columns]
    if require_truth:
        missing += [c for c in GROUND_TRUTH if c not in df.columns]
    if missing:
        raise DataError(f"missing columns: {', '.join(missing)}. Expected the UNSW-NB15 CSV layout "
                        f"(training or testing set), with at least {', '.join(features)}.")

    keep = features + [c for c in GROUND_TRUTH if c in df.columns]
    work = df[keep].copy()
    for c in features:
        work[c] = pd.to_numeric(work[c], errors="coerce")
    rows_read = len(work)
    work = work.replace([np.inf, -np.inf], np.nan).dropna(subset=features)
    if (work[features] < 0).any().any():
        work = work[(work[features] >= 0).all(axis=1)]
    dropped = rows_read - len(work)
    if len(work) == 0:
        raise DataError("no usable rows left after cleaning")

    if sample and len(work) > sample:
        work = work.sample(n=sample, random_state=seed)
    work = work.reset_index(drop=True)

    if "label" in work.columns:
        work["label"] = pd.to_numeric(work["label"], errors="coerce").fillna(0).astype(int).clip(0, 1)
    if "attack_cat" in work.columns:
        cat = work["attack_cat"].astype(str).str.strip()
        cat = cat.replace({"": "Normal", "nan": "Normal", "-": "Normal", "Backdoors": "Backdoor"})
        work["attack_cat"] = cat

    return Flows(frame=work, features=features, source=source, rows_read=rows_read, rows_dropped=dropped)


def load(path: str | Path, **kw) -> Flows:
    path = Path(path)
    if not path.exists():
        raise DataError(f"{path}: no such file")
    try:
        if path.suffix.lower() == ".parquet":
            df = pd.read_parquet(path)
        else:
            df = pd.read_csv(path, low_memory=False)
    except Exception as e:  # noqa: BLE001
        raise DataError(f"{path}: could not read it as a table ({e})") from e
    return prepare(df, source=path.name, **kw)
