"""Terminal output with rich. No analysis in here: it only draws a report dict."""

from __future__ import annotations

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

ACC = "#d98a90"
SHARE_STYLE = [(0.98, "bold red"), (0.8, "red"), (0.4, "yellow"), (0.05, "green"), (0.0, "bold green")]


def _share_style(s: float | None) -> str:
    if s is None:
        return ""
    for cut, style in SHARE_STYLE:
        if s >= cut:
            return style
    return ""


def _pct(x, d: int = 1) -> str:
    return "-" if x is None else f"{x * 100:.{d}f}%"


def _num(x) -> str:
    if x is None:
        return "-"
    if abs(x) >= 1000:
        return f"{x:,.0f}"
    if abs(x) >= 10:
        return f"{x:.1f}"
    return f"{x:.4g}"


def _table(title: str, *cols: str, **kw) -> Table:
    t = Table(title=title, title_justify="left", title_style=f"bold {ACC}", box=box.SIMPLE_HEAVY, **kw)
    for c in cols:
        t.add_column(c)
    return t


def header(console: Console, r: dict) -> None:
    m, sw, pca = r["meta"], r["sweep"], r["pca"]
    head = Text()
    head.append("flowmap ", style=f"bold {ACC}")
    head.append(f"{m['source']}  ")
    head.append(f"{m['flows']:,} flows", style="bold")
    head.append(f" (read {m['rows_read']:,}, dropped {m['rows_dropped']:,})  {m['seconds']}s\n", style="dim")
    head.append(f"PCA  PC1+PC2 keep {pca['total_2']:.1f}% of the variance, {pca['n_for_90']} components for 90%\n")
    head.append(f"K    {sw['k']} ({sw['reason']}; elbow says {sw['k_elbow']})\n")
    rv = r.get("reveal")
    if rv:
        head.append("Reveal ", style="bold")
        head.append(f"purity {rv['purity']:.3f} vs {rv['baseline_all_attack']:.3f} baseline, ARI {rv['ari']:.3f}, NMI {rv['nmi']:.3f}, "
                    f"{_pct(rv['attack_rate'], 0)} of the flows are attacks")
    else:
        head.append("No label column: clusters are described by behaviour only.", style="dim")
    console.print(Panel(head, border_style=ACC))
    if r.get("takeaways"):
        t = Text()
        for line in r["takeaways"]:
            t.append(" - ", style=ACC)
            t.append(line + "\n")
        console.print(Panel(t, title="what it adds up to", title_align="left", border_style="dim"))


def features(console: Console, r: dict) -> None:
    t = _table("What the algorithms see (labels hidden)", "feature", "min", "median", "max", "log1p", "what it is")
    for f, s in r["stats"].items():
        t.add_row(f, _num(s["min"]), _num(s["median"]), _num(s["max"]), "yes" if s["logged"] else "", s["what"])
    console.print(t)


def pca(console: Console, r: dict) -> None:
    p = r["pca"]
    t = _table(f"PCA  PC1 {p['variance'][0]:.1f}%  PC2 {p['variance'][1]:.1f}%  cumulative: "
               + " ".join(f"{v:.0f}" for v in p["cumulative"]), "feature", "PC1", "PC2")
    for f, (a, b) in sorted(p["loadings"].items(), key=lambda kv: -abs(kv[1][0])):
        t.add_row(f, f"{a:+.3f}", f"{b:+.3f}")
    console.print(t)


def sweep(console: Console, r: dict) -> None:
    sw = r["sweep"]
    t = _table("Choosing K", "K", "inertia", "silhouette", "smallest cluster", "")
    best = max(x["silhouette"] for x in sw["rows"])
    for row in sw["rows"]:
        mark = []
        if row["k"] == sw["k"]:
            mark.append("selected")
        if row["k"] == sw["k_elbow"]:
            mark.append("elbow")
        style = f"bold {ACC}" if row["k"] == sw["k"] else ""
        sil = Text(f"{row['silhouette']:.4f}", style="bold" if row["silhouette"] == best else "")
        t.add_row(str(row["k"]), f"{row['inertia']:,.0f}", sil, f"{row['smallest']:,}", ", ".join(mark), style=style)
    console.print(t)


def clusters(console: Console, r: dict) -> None:
    rv = r.get("reveal")
    cols = ["#", "flows", "behaviour", "what sets it apart"]
    if rv:
        cols += ["attacks", "mostly", "verdict"]
    t = _table("Clusters", *cols, show_lines=True, expand=True)
    per = {c["id"]: c for c in rv["clusters"]} if rv else {}
    for c in r["clusters"]:
        row = [str(c["id"]), f"{c['size']:,}\n{_pct(c['share'])}", c["name"], "\n".join(c["traits"])]
        if rv:
            p = per[c["id"]]
            cats = ", ".join(f"{a} {b * 100:.0f}%" for a, b in p["top_categories"][:3]) or "-"
            row += [Text(_pct(p["attack_share"], 0), style=_share_style(p["attack_share"])), cats, p["verdict"]]
        t.add_row(*row)
    console.print(t)


def reveal(console: Console, r: dict) -> None:
    rv = r.get("reveal")
    if not rv:
        return
    br = rv["block_rule"]
    t = _table(f"If the SOC blocked every attack-majority cluster: catches {_pct(br['tpr'])} of attacks, "
               f"blocks {_pct(br['fpr'])} of normal flows", "attack rate", "precision", "false alarms per real attack",
               "alerts per 10k flows")
    for p in br["prevalence"]:
        t.add_row(_pct(p["prevalence"], 1), _pct(p["precision"]), _num(p["false_alarms_per_true"]), _num(p["alerts_per_10k_flows"]))
    console.print(t)
    console.print(Text("  Same detector each line, only the share of attacks changes. This dataset is "
                       f"{_pct(rv['attack_rate'], 0)} attacks; a real network is closer to 1% or less.", style="dim"))


def ttl(console: Console, r: dict) -> None:
    tt = r.get("ttl")
    if not tt:
        return
    t = _table("The TTL trap: source TTL against the label", "sttl", "normal", "attack", "% attack")
    for row in tt["table"]:
        t.add_row(str(row["sttl"]), f"{row['normal']:,}", f"{row['attack']:,}",
                  Text(f"{row['attack_pct']:.1f}", style=_share_style(row["attack_pct"] / 100)))
    rules = _table("One line against the whole pipeline", "approach", "score")
    rules.add_row(f"rule: sttl in {tt['lab_rule']}", f"{tt['lab_rule_accuracy']:.4f} accuracy")
    rules.add_row("K-Means, majority label per cluster", f"{tt['kmeans_purity']:.4f} purity")
    rules.add_row("always answer the majority class", f"{tt['baseline']:.4f}")
    wt = tt.get("without_ttl")
    if wt:
        rules.add_row("K-Means without sttl and dttl", f"{wt['without']['purity']:.4f} purity, ARI {wt['without']['ari']:.3f} "
                      f"(was {wt['with']['ari']:.3f})")
    console.print(Group(t, rules))


def anomaly(console: Console, r: dict) -> None:
    ae = r.get("anomaly_eval")
    if not ae:
        return
    t = _table(f"Anomaly detection without labels: Isolation Forest AUC {ae['auc_iforest']}, "
               f"distance to centroid AUC {ae['auc_distance']}", "alert budget", "alerts", "precision", "recall")
    for b in ae["budgets"]:
        t.add_row(_pct(b["budget"], 0), f"{b['alerts']:,}", _pct(b["precision"]), _pct(b["recall"]))
    c = _table("Which categories look strange (share in the top 5% most anomalous)", "category", "flows", "in top 5%", "mean score")
    for row in ae["by_category"]:
        c.add_row(row["category"], f"{row['flows']:,}", _pct(row["in_top5"]), f"{row['mean_score']:.3f}")
    console.print(Group(t, c))


def redteam(console: Console, r: dict) -> None:
    rt = r.get("redteam")
    if not rt:
        if r.get("redteam_skipped"):
            console.print(Text(f"Red team skipped: {r['redteam_skipped']}", style="yellow"))
        return
    names = {"round1_strict": "round 1, any change", "round1_realistic": "round 1, attacker's side only",
             "round2_strict": "round 2 (no TTL), any change", "round2_realistic": "round 2 (no TTL), attacker's side only"}
    t = _table("Red team: disguise attack flows as normal", "round", "flows", "hidden", "already", "min", "median",
               "1 / 2 / 3 / 4 / failed", "most changed")
    for key, label in names.items():
        c = rt.get(key)
        if not c:
            continue
        h = c["histogram"]
        hist = " / ".join(str(h.get(str(i), 0)) for i in range(1, c["max_changes"] + 1)) + f" / {h.get('failed', 0)}"
        t.add_row(label, str(c["flows"]), _pct(c["success"], 0), str(c["already_hidden"]), _num(c["min_changes"]),
                  _num(c["median_changes"]), hist, ", ".join(f for f, _ in c["feature_use"][:3]))
    console.print(t)
    for key, title in (("round1_strict", "any change"), ("round1_realistic", "attacker's side only")):
        ex = (rt.get(key) or {}).get("examples") or []
        if ex:
            console.print(Text(f"  examples, {title}:", style="bold"))
        for e in ex[:3]:
            moves = ", ".join(f"{f} {_num(a)} -> {_num(b)}" for f, (a, b) in e["changes"].items())
            follows = ", ".join(f"{f} {_num(a)} -> {_num(b)}" for f, (a, b) in (e.get("derived") or {}).items())
            line = f"    {e['category']}: cluster {e['start_cluster']} -> {e['end_cluster']} with {moves}"
            console.print(Text(line + (f" (so {follows})" if follows else ""), style="dim"))


def print_report(console: Console, r: dict, *, full: bool = False) -> None:
    header(console, r)
    if full:
        features(console, r)
        pca(console, r)
    sweep(console, r)
    clusters(console, r)
    reveal(console, r)
    ttl(console, r)
    anomaly(console, r)
    redteam(console, r)


def print_eval(console: Console, ev: dict) -> None:
    head = Text()
    head.append("flowmap predict ", style=f"bold {ACC}")
    head.append(f"{ev['source']}: {ev['flows']:,} flows on a model trained on {ev['trained_on'] or '?'} (K={ev['k']})\n")
    head.append(f"{ev['outside_known_groups']:,} flows sit farther from their centroid than 99% of that cluster's training flows.")
    console.print(Panel(head, border_style=ACC))
    t = _table("Where the new flows land", "#", "behaviour", "flows", "share", "train: attacks")
    for c in ev["clusters"]:
        t.add_row(str(c["id"]), c["name"], f"{c['flows']:,}", _pct(c["share"]),
                  Text(_pct(c["train_attack_share"], 0), style=_share_style(c["train_attack_share"])))
    console.print(t)
    e = ev.get("eval")
    if e:
        s = _table("Cluster majority used as a classifier, on this file", "metric", "value")
        for k, label in [("accuracy", "accuracy"), ("precision", "precision"), ("recall", "recall"), ("fpr", "false positive rate"),
                         ("ari", "ARI"), ("nmi", "NMI"), ("auc_iforest", "Isolation Forest AUC"),
                         ("baseline", "majority-class baseline"), ("ttl_rule_accuracy", "TTL rule accuracy")]:
            v = e.get(k)
            s.add_row(label, "-" if v is None else f"{v:.4f}")
        console.print(s)
