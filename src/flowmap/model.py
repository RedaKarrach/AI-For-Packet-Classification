"""The fitted pieces: log1p + StandardScaler, PCA, K-Means, Isolation Forest.

A FlowModel is what `flowmap analyze --save-model` writes and `flowmap predict` reads.
It also exports itself as plain numbers (`to_web`) so the browser can place a flow in a
cluster without Python: transform, then nearest centroid. tests/test_web_parity.py checks
that the JavaScript port gives the same answers.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from flowmap import __version__
from flowmap.data import LOG_FEATURES


class Preprocessor:
    """log1p on the heavy-tailed columns, then z = (x - mean) / std on every column."""

    def __init__(self, features: list[str]):
        self.features = list(features)
        self.log_mask = np.array([f in LOG_FEATURES for f in self.features])
        self.scaler = StandardScaler()

    def _log(self, X) -> np.ndarray:
        A = np.asarray(X, dtype=float).copy()
        A[:, self.log_mask] = np.log1p(np.clip(A[:, self.log_mask], 0, None))
        return A

    def fit(self, X) -> Preprocessor:
        self.scaler.fit(self._log(self._frame(X)))
        return self

    def transform(self, X) -> np.ndarray:
        return self.scaler.transform(self._log(self._frame(X)))

    def inverse(self, Z) -> np.ndarray:
        A = self.scaler.inverse_transform(np.asarray(Z, dtype=float))
        A[:, self.log_mask] = np.expm1(A[:, self.log_mask])
        return A

    def _frame(self, X):
        if isinstance(X, pd.DataFrame):
            return X[self.features].to_numpy(dtype=float)
        return np.asarray(X, dtype=float)


@dataclass
class ClusterInfo:
    id: int
    size: int
    name: str
    traits: list[str]
    # filled only when the training file had ground truth, after clustering
    majority: str | None = None
    attack_share: float | None = None
    top_categories: list[tuple[str, float]] = field(default_factory=list)
    verdict: str | None = None

    def to_dict(self) -> dict:
        return {"id": self.id, "size": self.size, "name": self.name, "traits": self.traits,
                "majority": self.majority, "attack_share": self.attack_share,
                "top_categories": [[c, round(p, 4)] for c, p in self.top_categories], "verdict": self.verdict}


@dataclass
class FlowModel:
    features: list[str]
    prep: Preprocessor
    pca: PCA
    kmeans: KMeans
    iforest: IsolationForest
    clusters: list[ClusterInfo]
    dist_p99: np.ndarray  # per cluster: 99th percentile of the distance of its own flows to the centroid
    medians: np.ndarray  # per cluster: median of each feature in real units (what a "typical" member looks like)
    trained_on: str = ""
    version: str = __version__

    @classmethod
    def fit(cls, X: pd.DataFrame, features: list[str], k: int, *, seed: int = 42, n_init: int = 20,
            source: str = "") -> FlowModel:
        prep = Preprocessor(features).fit(X)
        Z = prep.transform(X)
        pca = PCA(n_components=2, random_state=seed).fit(Z)
        km = KMeans(n_clusters=k, random_state=seed, n_init=n_init).fit(Z)
        iso = IsolationForest(n_estimators=200, random_state=seed).fit(Z)
        d = np.linalg.norm(Z - km.cluster_centers_[km.labels_], axis=1)
        p99 = np.array([np.percentile(d[km.labels_ == c], 99) if (km.labels_ == c).any() else 0.0 for c in range(k)])
        raw = X[features].to_numpy(dtype=float)
        med = np.array([np.median(raw[km.labels_ == c], axis=0) for c in range(k)])
        return cls(features=list(features), prep=prep, pca=pca, kmeans=km, iforest=iso, clusters=[],
                   dist_p99=p99, medians=med, trained_on=source)

    @property
    def k(self) -> int:
        return int(self.kmeans.n_clusters)

    def transform(self, X) -> np.ndarray:
        return self.prep.transform(X)

    def assign_z(self, Z: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Nearest centroid and the distance to it, for already-transformed rows."""
        C = self.kmeans.cluster_centers_
        d2 = ((Z[:, None, :] - C[None, :, :]) ** 2).sum(axis=2)
        lab = d2.argmin(axis=1)
        return lab, np.sqrt(d2[np.arange(len(Z)), lab])

    def assign(self, X) -> tuple[np.ndarray, np.ndarray]:
        return self.assign_z(self.transform(X))

    def anomaly(self, Z: np.ndarray) -> np.ndarray:
        """Isolation Forest score turned around so that higher means stranger (about 0.3 to 0.8)."""
        return -self.iforest.score_samples(Z)

    def info(self, cid: int) -> ClusterInfo:
        return self.clusters[cid]

    def normal_clusters(self) -> list[int]:
        return [c.id for c in self.clusters if c.majority == "NORMAL"]

    # persistence -------------------------------------------------------------

    def save(self, path) -> None:
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path) -> FlowModel:
        m = joblib.load(path)
        if not isinstance(m, FlowModel):
            raise ValueError(f"{path} is not a flowmap model")
        return m

    def to_web(self) -> dict:
        """Everything the browser needs to place a flow: plain lists, no pickles."""
        return {
            "features": self.features,
            "log": [bool(b) for b in self.prep.log_mask],
            "mean": self.prep.scaler.mean_.tolist(),
            "scale": self.prep.scaler.scale_.tolist(),
            "pca_mean": self.pca.mean_.tolist(),
            "pca_components": self.pca.components_.tolist(),
            "centroids": self.kmeans.cluster_centers_.tolist(),
            "dist_p99": self.dist_p99.tolist(),
            "medians": self.medians.tolist(),
            "clusters": [c.to_dict() for c in self.clusters],
        }
