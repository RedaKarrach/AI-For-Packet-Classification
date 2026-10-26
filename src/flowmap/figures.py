"""The lab's deliverable figures as PNG files, drawn from a saved report (needs matplotlib).

    flowmap analyze data.csv --json report.json
    flowmap figures report.json -o figures/
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

BG, FG, DIM, ACC, AMBER = "#130f10", "#f3ecea", "#b9a9aa", "#d98a90", "#d9b45a"
TRUTH = {0: "#8fb39a", 1: "#d9707d"}


def _style() -> None:
    plt.rcParams.update({"figure.facecolor": BG, "axes.facecolor": "#1c1517", "axes.edgecolor": "#3a2c2f",
                         "axes.labelcolor": FG, "xtick.color": DIM, "ytick.color": DIM, "text.color": FG,
                         "axes.titleweight": "bold", "font.family": "sans-serif", "savefig.facecolor": BG,
                         "axes.grid": True, "grid.color": "#2a2022"})


def _save(fig, out: Path, name: str) -> Path:
    p = out / name
    fig.tight_layout()
    fig.savefig(p, dpi=130, bbox_inches="tight", pad_inches=0.25)
    plt.close(fig)
    return p


def _hist(ax, h, color, xlabel, title):
    e = np.array(h["edges"])
    ax.bar(e[:-1], h["counts"], width=np.diff(e), align="edge", color=color)
    ax.set(xlabel=xlabel, ylabel="flows", title=title)


def render_all(r: dict, out: Path) -> list[Path]:
    _style()
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    k, pts = r["sweep"], r["points"]

    fig, axs = plt.subplots(1, 2, figsize=(11, 3.8))
    _hist(axs[0], r["histograms"]["sbytes"]["raw"], ACC, "sbytes", "sbytes before log1p")
    _hist(axs[1], r["histograms"]["sbytes"]["log"], AMBER, "log(1 + sbytes)", "sbytes after log1p")
    paths.append(_save(fig, out, "01_sbytes_log1p.png"))

    p = r["pca"]
    fig, axs = plt.subplots(1, 2, figsize=(11, 3.8))
    axs[0].bar(["PC1", "PC2"], p["variance"], color=ACC)
    axs[0].set(ylabel="explained variance (%)", title="PCA: variance kept")
    cum = p["cumulative"]
    axs[1].plot(range(1, len(cum) + 1), cum, marker="o", color=ACC)
    axs[1].axhline(90, ls="--", color=DIM)
    axs[1].set(xlabel="components kept", ylabel="cumulative variance (%)", title=f"{p['n_for_90']} components for 90%")
    paths.append(_save(fig, out, "02_pca_variance.png"))

    fig, ax = plt.subplots(figsize=(8, 5.5))
    ax.scatter(pts["pc1"], pts["pc2"], s=6, alpha=0.35, color=ACC)
    ax.set(xlabel="PC1", ylabel="PC2", title="PCA projection, labels hidden")
    paths.append(_save(fig, out, "03_pca_no_labels.png"))

    ks = [row["k"] for row in k["rows"]]
    fig, axs = plt.subplots(1, 2, figsize=(11, 3.8))
    axs[0].plot(ks, [row["inertia"] for row in k["rows"]], marker="o", color=ACC)
    axs[0].axvline(k["k_elbow"], ls="--", color=AMBER)
    axs[0].set(xlabel="K", ylabel="inertia", title="elbow method", xticks=ks)
    axs[1].plot(ks, [row["silhouette"] for row in k["rows"]], marker="o", color=AMBER)
    axs[1].axvline(k["k"], ls="--", color=ACC)
    axs[1].set(xlabel="K", ylabel="silhouette", title="silhouette score", xticks=ks)
    paths.append(_save(fig, out, "04_choose_k.png"))

    cmap = plt.get_cmap("tab20")
    fig, ax = plt.subplots(figsize=(9, 6))
    ax.scatter(pts["pc1"], pts["pc2"], c=[cmap(c % 20) for c in pts["cluster"]], s=6, alpha=0.4)
    for c in r["clusters"]:
        ax.scatter(*c["pc"], marker="X", s=220, color=cmap(c["id"] % 20), edgecolors="black", linewidths=1.5)
        ax.annotate(str(c["id"]), c["pc"], xytext=(7, 7), textcoords="offset points")
    ax.set(xlabel="PC1", ylabel="PC2", title=f"K-Means clusters (K={k['k']}) in the PCA plane")
    paths.append(_save(fig, out, "05_pca_clusters.png"))

    feats = r["meta"]["features"]
    Z = np.array([[c["z"][f] for f in feats] for c in r["clusters"]])
    lim = max(1.0, float(np.abs(Z).max()))
    fig, ax = plt.subplots(figsize=(11, 0.5 * len(Z) + 2))
    im = ax.imshow(Z, aspect="auto", cmap="coolwarm", vmin=-lim, vmax=lim)
    ax.set_xticks(range(len(feats)), feats, rotation=40, ha="right")
    ax.set_yticks(range(len(Z)), [f"{c['id']} {c['name']}" for c in r["clusters"]])
    ax.grid(False)
    fig.colorbar(im, label="standardised mean")
    ax.set_title("behaviour profile of the clusters")
    paths.append(_save(fig, out, "06_cluster_profile.png"))

    rv = r.get("reveal")
    if rv:
        ids = [str(c["id"]) for c in rv["clusters"]]
        att = np.array([c["attack_share"] for c in rv["clusters"]]) * 100
        fig, ax = plt.subplots(figsize=(9, 4.5))
        ax.bar(ids, 100 - att, color=TRUTH[0], label="NORMAL")
        ax.bar(ids, att, bottom=100 - att, color=TRUTH[1], label="ATTACK")
        ax.set(xlabel="cluster", ylabel="%", title="real NORMAL / ATTACK composition per cluster")
        ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1))
        paths.append(_save(fig, out, "07_cluster_composition.png"))

        fig, ax = plt.subplots(figsize=(8, 5.5))
        ax.scatter(pts["pc1"], pts["pc2"], c=[TRUTH[v] for v in pts["label"]], s=6, alpha=0.35)
        ax.set(xlabel="PC1", ylabel="PC2", title="PCA projection, colours = ground truth")
        paths.append(_save(fig, out, "08_pca_truth.png"))
    return paths
