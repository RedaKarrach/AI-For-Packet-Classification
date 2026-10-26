"""The short version: what the numbers in a report add up to, in plain sentences.

Built only from the report, so it never says more than the analysis measured.
"""

from __future__ import annotations


def _pct(x: float | None, digits: int = 0) -> str:
    return "?" if x is None else f"{x * 100:.{digits}f}%"


def takeaways(r: dict) -> list[str]:
    out = []
    pca, sw = r["pca"], r["sweep"]
    out.append(f"PC1 and PC2 keep {pca['total_2']:.1f}% of the variance; {pca['n_for_90']} components are needed for 90%. "
               "The 2D picture is a sketch, not the whole structure.")
    out.append(f"K = {sw['k']} ({sw['reason']}). The elbow points at K = {sw['k_elbow']}; "
               "silhouette and elbow rarely agree, so the choice is a judgement call.")
    rv = r.get("reveal")
    if not rv:
        out.append("The file has no labels, so the clusters are described by behaviour only.")
        return out
    worst = max(rv["clusters"], key=lambda c: (c["attack_share"] or 0, c["attack"]))
    cname = next(c["name"] for c in r["clusters"] if c["id"] == worst["id"])
    out.append(f"Cluster {worst['id']} ({cname}) is {_pct(worst['attack_share'])} attacks and holds "
               f"{_pct(worst['attacks_captured'])} of all attacks.")
    out.append(f"Purity {rv['purity']:.3f} against {rv['baseline_all_attack']:.3f} for the do-nothing answer "
               f"(always say the majority class). ARI {rv['ari']:.3f}, NMI {rv['nmi']:.3f}.")
    br = rv["block_rule"]
    real = next((p for p in br["prevalence"] if p["prevalence"] == 0.01), None)
    if real and real["precision"] is not None:
        out.append(f"Blocking the attack-majority clusters catches {_pct(br['tpr'])} of attacks and hits "
                   f"{_pct(br['fpr'], 1)} of normal flows. At a realistic 1% attack rate that is "
                   f"{real['precision'] * 100:.1f}% precision: about {real['false_alarms_per_true']:.0f} false alarms per real one.")
    t = r.get("ttl")
    if t:
        out.append(f"The one-line TTL rule (sttl in {t['lab_rule']}) scores {t['lab_rule_accuracy']:.3f} accuracy, "
                   f"against {t['kmeans_purity']:.3f} for the whole K-Means pipeline. The dataset leaks the label "
                   "through the sender's TTL, which an attacker sets with one sysctl.")
        wt = t.get("without_ttl")
        if wt:
            out.append(f"Without the TTL columns, purity goes from {wt['with']['purity']:.3f} to {wt['without']['purity']:.3f} "
                       f"and ARI from {wt['with']['ari']:.3f} to {wt['without']['ari']:.3f}.")
    ae = r.get("anomaly_eval")
    if ae and ae.get("auc_iforest") is not None:
        b5 = next(b for b in ae["budgets"] if b["budget"] == 0.05)
        auc, base = ae["auc_iforest"], rv["attack_rate"]
        if auc < 0.5:
            out.append(f"Isolation Forest (no labels) scores AUC {auc:.3f}, below chance: here the attacks are the common, "
                       f"repetitive traffic and the normal flows are the odd ones. Its top 5% is {_pct(b5['precision'])} attacks "
                       f"for a {_pct(base)} base rate. Strange is not the same as malicious.")
        else:
            out.append(f"Isolation Forest (no labels) ranks attacks above normal flows with AUC {auc:.3f}; "
                       f"its top 5% is {_pct(b5['precision'])} attacks for a {_pct(base)} base rate.")
    rt = r.get("redteam") or {}
    for key, label in (("round1_strict", "round 1"), ("round2_strict", "round 2, TTL removed")):
        c = rt.get(key)
        if c and c["min_changes"] is not None:
            feats = ", ".join(f for f, _ in c["feature_use"][:3])
            hidden = c["already_hidden"] / max(c["flows"], 1)
            already = f" ({_pct(hidden)} were already in a normal cluster)" if hidden >= 0.01 else ""
            out.append(f"Red team, {label}: {_pct(c['success'])} of attack flows pass as normal with at most "
                       f"{c['max_changes']} changes{already}. Minimum: {c['min_changes']} change(s), most used: {feats}.")
    real_rt = rt.get("round1_realistic")
    if real_rt:
        out.append(f"Changing only what the attacker controls (its own packets and TTL), {_pct(real_rt['success'])} still get through.")
    return out
