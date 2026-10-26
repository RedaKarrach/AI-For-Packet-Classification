# Changelog

## 0.1.0

First release: LAB 03 (unsupervised exploration of UNSW-NB15) turned into a tool.

- The lab end to end, labels hidden until the reveal: log1p + StandardScaler, PCA (variance, cumulative
  curve, loadings), K sweep with inertia, automatic elbow and silhouette, final K-Means.
- Behaviour names and traits for every cluster, computed from the features only.
- Reveal: composition, categories, ARI, NMI, purity against the majority baseline, category spread.
- SOC triage per cluster, cost of blocking it, approximate ATT&CK mapping.
- Base-rate view: the precision of "block the attack clusters" at 50%, 10%, 1% and 0.1% attacks.
- The TTL trap: the lab's one-line rule, a learned TTL rule, and K-Means without the TTL columns.
- Anomaly detection: Isolation Forest and distance to centroid, AUC and alert-budget precision/recall.
- Red team: exhaustive minimal-disguise search, strict and attacker's-side-only rules, two rounds.
- `predict`: apply a saved model to another capture and grade it there.
- Terminal report, local web UI with a robustness playground, single-file HTML report, GitHub Pages demo,
  the lab's figures as PNG files, and an offline demo on synthetic flows.
- The page explains every result in plain words first (French by default, English on the switch, light
  and dark themes); the technical metrics are folded under "technical details".
