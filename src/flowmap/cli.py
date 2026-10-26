"""The flowmap command line.

    flowmap analyze data/UNSW_NB15_testing-set.csv     the lab, end to end, in the terminal
    flowmap web                                         the same thing in a browser
    flowmap demo                                        offline, on made-up flows
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console

from flowmap import __version__, data, output, pipeline, redteam, report, synth
from flowmap.model import FlowModel

CONTEXT = {"help_option_names": ["-h", "--help"], "max_content_width": 100}
_DEBUG = False


def _console(quiet: bool = False) -> Console:
    return Console(stderr=True, quiet=quiet, highlight=False)


def _progress(console: Console):
    def say(msg: str) -> None:
        console.print(f"[dim]  {msg}[/dim]")
    return say


def _config(k, k_min, k_max, n_init, seed, redteam_flows, no_redteam) -> pipeline.Config:
    return pipeline.Config(k=k, k_min=k_min, k_max=k_max, n_init=n_init, seed=seed,
                           redteam_flows=redteam_flows, redteam=not no_redteam)


def analysis_options(f):
    opts = [
        click.option("--sample", default=12000, show_default=True, help="Flows to keep (random, reproducible). 0 keeps them all."),
        click.option("--seed", default=42, show_default=True, help="Random seed for sampling and every model."),
        click.option("-k", "--k", type=int, help="Force the number of clusters instead of taking the best silhouette."),
        click.option("--k-min", default=2, show_default=True),
        click.option("--k-max", default=12, show_default=True),
        click.option("--n-init", default=20, show_default=True, help="K-Means restarts per K (the lab uses 20)."),
        click.option("--no-ttl", is_flag=True, help="Leave sttl and dttl out of the features."),
        click.option("--redteam-flows", default=200, show_default=True, help="Attack flows the red team tries to disguise."),
        click.option("--no-redteam", is_flag=True, help="Skip the red-team rounds (faster)."),
    ]
    for o in reversed(opts):
        f = o(f)
    return f


def _features(no_ttl: bool) -> list[str]:
    return [f for f in data.FEATURES if not (no_ttl and f in data.TTL_FEATURES)]


@click.group(context_settings=CONTEXT)
@click.version_option(__version__, prog_name="flowmap")
@click.option("--debug", is_flag=True, help="Show full tracebacks.")
def cli(debug: bool) -> None:
    """Explore network flows without their labels: PCA, K-Means, then a SOC reading of the clusters.

    Works on the UNSW-NB15 CSV files (training or testing set). Labels are hidden from every
    algorithm and only used at the end, to grade what was found.
    """
    global _DEBUG
    _DEBUG = debug


@cli.command("analyze")
@click.argument("csv", type=click.Path(dir_okay=False, exists=True))
@analysis_options
@click.option("--json", "json_out", type=click.Path(dir_okay=False), help="Write the full report as JSON.")
@click.option("--html", "html_out", type=click.Path(dir_okay=False), help="Write a single-file HTML report (the web UI, offline).")
@click.option("--save-model", type=click.Path(dir_okay=False), help="Save the fitted model, for `flowmap predict`.")
@click.option("--full", is_flag=True, help="Also print the feature statistics and the PCA loadings.")
@click.option("-q", "--quiet", is_flag=True, help="No terminal report (use with --json / --html).")
def analyze_cmd(csv, sample, seed, k, k_min, k_max, n_init, no_ttl, redteam_flows, no_redteam,
                json_out, html_out, save_model, full, quiet) -> None:
    """Run the whole lab on a flow CSV and print what the clusters mean."""
    err = _console(quiet)
    flows = data.load(csv, features=_features(no_ttl), sample=sample or None, seed=seed)
    err.print(f"[#d98a90]flowmap[/] {flows.source}: {len(flows):,} flows, labels {'present, hidden until the end' if flows.has_truth else 'absent'}")
    rep, model = pipeline.analyze(flows, _config(k, k_min, k_max, n_init, seed, redteam_flows, no_redteam), _progress(err))
    _finish(rep, model, json_out, html_out, save_model, full, quiet)


@cli.command("demo")
@click.option("--flows", "n", default=6000, show_default=True, help="How many made-up flows.")
@click.option("--seed", default=42, show_default=True)
@click.option("--json", "json_out", type=click.Path(dir_okay=False))
@click.option("--html", "html_out", type=click.Path(dir_okay=False))
@click.option("--full", is_flag=True)
def demo_cmd(n, seed, json_out, html_out, full) -> None:
    """The same analysis on synthetic flows. Offline, no dataset needed (about 30 s)."""
    err = _console()
    flows = data.prepare(synth.flows(n, seed), sample=None, source="synthetic demo flows")
    err.print(f"[#d98a90]flowmap demo[/]: {len(flows):,} made-up flows shaped like UNSW-NB15. Nothing here is real traffic.")
    rep, model = pipeline.analyze(flows, pipeline.Config(seed=seed, redteam_flows=100), _progress(err))
    _finish(rep, model, json_out, html_out, None, full, False)


def _finish(rep, model, json_out, html_out, save_model, full, quiet) -> None:
    if not quiet:
        output.print_report(Console(highlight=False), rep, full=full)
    err = _console(quiet)
    if json_out:
        Path(json_out).write_text(json.dumps(rep, ensure_ascii=False), encoding="utf-8")
        err.print(f"[green]wrote[/green] {json_out}")
    if html_out:
        Path(html_out).write_text(report.html(rep), encoding="utf-8")
        err.print(f"[green]wrote[/green] {html_out}")
    if save_model:
        model.save(save_model)
        err.print(f"[green]wrote[/green] {save_model}  (flowmap predict {save_model} <csv>)")


@cli.command("predict")
@click.argument("model_path", metavar="MODEL", type=click.Path(dir_okay=False, exists=True))
@click.argument("csv", type=click.Path(dir_okay=False, exists=True))
@click.option("--sample", default=0, show_default=True, help="Only score this many flows (0 = all).")
@click.option("-o", "--out", type=click.Path(dir_okay=False), help="Write every flow with its cluster, distance and anomaly score (CSV).")
@click.option("--json", "as_json", is_flag=True, help="Print the summary as JSON.")
def predict_cmd(model_path, csv, sample, out, as_json) -> None:
    """Place new flows in the clusters of a saved model, and grade it if the file has labels."""
    model = FlowModel.load(model_path)
    flows = data.load(csv, features=model.features, sample=sample or None)
    ev = pipeline.evaluate(model, flows)
    if out:
        pipeline.assign_table(model, flows).to_csv(out, index=False)
        _console().print(f"[green]wrote[/green] {out}")
    if as_json:
        click.echo(json.dumps(ev, indent=2))
    else:
        output.print_eval(Console(highlight=False), ev)


@cli.command("redteam")
@click.argument("csv", type=click.Path(dir_okay=False, exists=True))
@click.option("--model", "model_path", type=click.Path(dir_okay=False, exists=True), help="Attack this saved model instead of fitting one.")
@click.option("--flows", "n", default=300, show_default=True, help="Attack flows to disguise.")
@click.option("--max-changes", default=4, show_default=True)
@click.option("--realistic", is_flag=True, help="Only change what the attacker controls: its own packets and TTL.")
@click.option("--no-ttl", is_flag=True, help="Attack a model fitted without sttl and dttl (round 2).")
@click.option("-k", "--k", type=int, help="Clusters for the fitted model (default: best silhouette).")
@click.option("--sample", default=12000, show_default=True)
@click.option("--seed", default=42, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def redteam_cmd(csv, model_path, n, max_changes, realistic, no_ttl, k, sample, seed, as_json) -> None:
    """Switch sides: how few changes hide an attack flow in a normal cluster?"""
    err = _console(as_json)
    if model_path:
        model = FlowModel.load(model_path)
        flows = data.load(csv, features=model.features, sample=sample or None, seed=seed, require_truth=True)
    else:
        flows = data.load(csv, features=_features(no_ttl), sample=sample or None, seed=seed, require_truth=True)
        cfg = pipeline.Config(k=k, seed=seed, redteam=False)
        _, model = pipeline.analyze(flows, cfg, _progress(err))
    res = redteam.campaign(model, flows.frame, n=n, max_changes=max_changes, realistic=realistic, seed=seed)
    if as_json:
        click.echo(json.dumps(res, indent=2))
        return
    key = f"round{'2' if no_ttl else '1'}_{res['rules']}"
    output.redteam(Console(highlight=False), {"redteam": {key: res}})
    c = Console(highlight=False)
    t = output._table("By category", "category", "flows", "hidden", "mean changes")
    for row in res["by_category"]:
        t.add_row(row["category"], str(row["flows"]), output._pct(row["success"], 0), output._num(row["mean_changes"]))
    c.print(t)


@cli.command("features")
def features_cmd() -> None:
    """The ten flow features the models use, and what each can give away."""
    c = Console(highlight=False)
    t = output._table("Features (s = source -> destination, d = the answer)", "feature", "log1p", "what it is", "what it can reveal")
    for f in data.FEATURES:
        what, reveals = data.DESCRIPTIONS[f]
        t.add_row(f, "yes" if f in data.LOG_FEATURES else "", what, reveals)
    c.print(t)
    c.print("[dim]Hidden from the algorithms, used only at the end: label (0 normal, 1 attack), attack_cat.[/dim]")


@cli.command("web")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8714, show_default=True)
@click.option("--no-browser", is_flag=True, help="Do not open a browser tab.")
@click.option("--data", "data_path", type=click.Path(dir_okay=False, exists=True), help="Analyse this CSV at start-up.")
def web_cmd(host, port, no_browser, data_path) -> None:
    """Open the point-and-click version in your browser. Runs on this machine only."""
    from flowmap import web

    web.serve(host=host, port=port, open_browser=not no_browser, preload=data_path)


@cli.command("export-web")
@click.argument("csv", type=click.Path(dir_okay=False, exists=True))
@click.option("--out", default="docs/demo.json", show_default=True, type=click.Path(dir_okay=False))
@click.option("--sample", default=12000, show_default=True)
@click.option("--seed", default=42, show_default=True)
def export_web_cmd(csv, out, sample, seed) -> None:
    """Write the report the GitHub Pages demo loads, and refresh docs/ from the packaged UI."""
    err = _console()
    flows = data.load(csv, sample=sample or None, seed=seed)
    rep, _ = pipeline.analyze(flows, pipeline.Config(seed=seed), _progress(err))
    report.export_site(rep, Path(out))
    err.print(f"[green]wrote[/green] {out} and the page next to it")


@cli.command("report")
@click.argument("json_path", type=click.Path(dir_okay=False, exists=True))
@click.option("--html", "html_out", type=click.Path(dir_okay=False), help="Also write the HTML report.")
@click.option("--full", is_flag=True)
def report_cmd(json_path, html_out, full) -> None:
    """Print a saved JSON report again, or turn it into HTML."""
    rep = json.loads(Path(json_path).read_text(encoding="utf-8"))
    output.print_report(Console(highlight=False), rep, full=full)
    if html_out:
        Path(html_out).write_text(report.html(rep), encoding="utf-8")
        _console().print(f"[green]wrote[/green] {html_out}")


@cli.command("figures")
@click.argument("json_path", type=click.Path(dir_okay=False, exists=True))
@click.option("-o", "--out", default="figures", show_default=True, type=click.Path(file_okay=False))
def figures_cmd(json_path, out) -> None:
    """The lab's figures as PNG files, from a saved JSON report (needs the `plots` extra)."""
    try:
        from flowmap import figures
    except ImportError:
        raise click.ClickException("matplotlib is missing: pip install 'flowmap[plots]'") from None
    rep = json.loads(Path(json_path).read_text(encoding="utf-8"))
    for p in figures.render_all(rep, Path(out)):
        _console().print(f"[green]wrote[/green] {p}")


def main(argv: list[str] | None = None) -> int:
    try:
        cli.main(args=argv, prog_name="flowmap", standalone_mode=False)
    except click.exceptions.Exit as e:
        return int(e.exit_code or 0)
    except click.ClickException as e:
        e.show()
        return e.exit_code
    except click.exceptions.Abort:
        return 130
    except (data.DataError, ValueError) as e:
        if _DEBUG:
            raise
        _console().print(f"[red]error:[/red] {e}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
