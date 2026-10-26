"""`flowmap web`: the point-and-click version, served from this machine.

Standard library only. It binds to 127.0.0.1 by default, so only this computer can reach it.
An analysis runs in a background thread; the page polls /api/job for progress.

    GET  /                      the page
    GET  /api/status            version, CSV files found in ./data
    POST /api/analyze?...       start a job: source=demo | file&path=... | upload (CSV as the body)
    GET  /api/job?id=...        progress, then the report
    POST /api/predict?id=...    place another file's flows in that job's clusters
    GET  /api/download?id=&what=json|html|model

Only files listed by /api/status can be opened by path; anything else is refused.
"""

from __future__ import annotations

import io
import json
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pandas as pd

from flowmap import __version__, data, pipeline, report, synth

MAX_UPLOAD = 600 * 1024 * 1024
JOBS: dict[str, dict] = {}
LOCK = threading.Lock()
STEPS = 20  # rough number of progress messages in a full run, for the bar


def data_files(root: Path | None = None) -> list[dict]:
    root = root or Path.cwd()
    found = []
    for d in (root / "data", root):
        if d.is_dir():
            for p in sorted(d.glob("*.csv")):
                found.append({"name": p.name, "path": str(p.resolve()), "size": p.stat().st_size})
    seen, out = set(), []
    for f in found:
        if f["path"] not in seen:
            seen.add(f["path"])
            out.append(f)
    return out


def _int(q: dict, key: str, default: int | None) -> int | None:
    v = (q.get(key) or [""])[0].strip()
    if not v:
        return default
    return int(v)


def start_job(q: dict, body: bytes | None, allowed: list[dict]) -> str:
    source = (q.get("source") or ["demo"])[0]
    no_ttl = (q.get("no_ttl") or ["0"])[0] == "1"
    feats = [f for f in data.FEATURES if not (no_ttl and f in data.TTL_FEATURES)]
    sample = _int(q, "sample", 12000) or None
    cfg = pipeline.Config(k=_int(q, "k", None), k_min=_int(q, "k_min", 2), k_max=_int(q, "k_max", 12),
                          n_init=max(1, min(_int(q, "n_init", 20), 50)),
                          redteam=(q.get("no_redteam") or ["0"])[0] != "1")
    if cfg.k is not None and not 2 <= cfg.k <= 40:
        raise ValueError("K must be between 2 and 40")
    if not 2 <= cfg.k_min < cfg.k_max <= 40:
        raise ValueError("the K range must satisfy 2 <= min < max <= 40")

    if source == "demo":
        flows = data.prepare(synth.flows(6000), features=feats, sample=None, source="synthetic demo flows")
        cfg.redteam_flows = 100
    elif source == "file":
        path = (q.get("path") or [""])[0]
        if path not in {f["path"] for f in allowed}:
            raise ValueError("that file is not one of the CSVs flowmap found in ./data")
        flows = data.load(path, features=feats, sample=sample)
    elif source == "upload":
        if not body:
            raise ValueError("empty upload")
        name = (q.get("name") or ["upload.csv"])[0][:120]
        flows = data.prepare(pd.read_csv(io.BytesIO(body), low_memory=False), features=feats, sample=sample, source=name)
    else:
        raise ValueError(f"unknown source {source!r}")

    jid = uuid.uuid4().hex[:12]
    job = {"state": "running", "log": [f"{len(flows):,} flows from {flows.source}"], "t0": time.time(),
           "report": None, "model": None, "error": None}
    with LOCK:
        JOBS[jid] = job

    def say(msg: str) -> None:
        job["log"].append(msg)

    def run() -> None:
        try:
            rep, model = pipeline.analyze(flows, cfg, say)
            job["report"], job["model"], job["state"] = rep, model, "done"
        except Exception as e:  # noqa: BLE001
            job["error"], job["state"] = f"{type(e).__name__}: {e}", "error"

    threading.Thread(target=run, daemon=True).start()
    return jid


def job_view(jid: str) -> dict:
    job = JOBS.get(jid)
    if not job:
        return {"state": "error", "error": "unknown job"}
    out = {"state": job["state"], "log": job["log"][-6:], "seconds": round(time.time() - job["t0"], 1),
           "progress": min(0.97, len(job["log"]) / STEPS)}
    if job["state"] == "done":
        out["report"] = job["report"]
    if job["state"] == "error":
        out["error"] = job["error"]
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = f"flowmap/{__version__}"
    root: Path = Path.cwd()
    preload: str | None = None

    def log_message(self, *args: object) -> None:
        pass

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        extra = extra or {}
        if "Cache-Control" not in extra:
            self.send_header("Cache-Control", "no-store")
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _local_origin(self) -> bool:
        """Refuse cross-site POSTs: a web page you visit must not be able to drive this server."""
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host", "")
        return urlparse(origin).netloc == host

    def do_GET(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path in ("/", "/index.html"):
                self._send(200, report.page(static=False).encode("utf-8"), "text/html; charset=utf-8")
            elif u.path == "/app.js":
                self._send(200, report.asset("web.js").encode("utf-8"), "text/javascript; charset=utf-8")
            elif u.path == "/engine.js":
                self._send(200, report.asset("engine.js").encode("utf-8"), "text/javascript; charset=utf-8")
            elif u.path == "/tests.json":
                p = self.root / "docs" / "tests.json"  # written by docs/build.py, optional
                if p.is_file():
                    self._send(200, p.read_bytes(), "application/json; charset=utf-8")
                else:
                    self._send(404, b"no test report yet: run python docs/build.py", "text/plain")
            elif u.path == "/api/status":
                self._json(200, {"version": __version__, "files": data_files(self.root), "preload": self.preload})
            elif u.path == "/api/job":
                self._json(200, job_view((q.get("id") or [""])[0]))
            elif u.path == "/api/download":
                self._download(q)
            else:
                self._send(404, b"not found", "text/plain")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if not self._local_origin():
            return self._json(403, {"error": "cross-origin request refused"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_UPLOAD:
            return self._json(413, {"error": f"file too large (limit {MAX_UPLOAD // 2**20} MB)"})
        body = self.rfile.read(length) if length else None
        try:
            if u.path == "/api/analyze":
                self._json(200, {"job": start_job(q, body, data_files(self.root))})
            elif u.path == "/api/predict":
                self._json(200, self._predict(q, body))
            else:
                self._send(404, b"not found", "text/plain")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # noqa: BLE001
            self._json(400, {"error": str(e)})

    def _predict(self, q: dict, body: bytes | None) -> dict:
        job = JOBS.get((q.get("id") or [""])[0])
        if not job or not job.get("model"):
            raise ValueError("run an analysis first")
        model = job["model"]
        if (q.get("source") or [""])[0] == "upload":
            if not body:
                raise ValueError("empty upload")
            flows = data.prepare(pd.read_csv(io.BytesIO(body), low_memory=False), features=model.features, sample=None, source="uploaded file")
        else:
            path = (q.get("path") or [""])[0]
            if path not in {f["path"] for f in data_files(self.root)}:
                raise ValueError("that file is not one of the CSVs flowmap found in ./data")
            flows = data.load(path, features=model.features, sample=None)
        return pipeline.evaluate(model, flows)

    def _download(self, q: dict) -> None:
        job = JOBS.get((q.get("id") or [""])[0])
        what = (q.get("what") or ["json"])[0]
        if not job or job["state"] != "done":
            return self._send(404, b"no such finished job", "text/plain")
        stem = Path(job["report"]["meta"]["source"]).stem.replace(" ", "-") or "flowmap"
        if what == "json":
            body, ctype, name = json.dumps(job["report"], ensure_ascii=False).encode("utf-8"), "application/json", f"{stem}.flowmap.json"
        elif what == "html":
            body, ctype, name = report.html(job["report"]).encode("utf-8"), "text/html; charset=utf-8", f"{stem}.flowmap.html"
        elif what == "model":
            buf = io.BytesIO()
            import joblib

            joblib.dump(job["model"], buf, compress=3)
            body, ctype, name = buf.getvalue(), "application/octet-stream", f"{stem}.flowmap.joblib"
        else:
            return self._send(400, b"what=json|html|model", "text/plain")
        self._send(200, body, ctype, {"Content-Disposition": f'attachment; filename="{name}"'})


def serve(host: str = "127.0.0.1", port: int = 8714, open_browser: bool = True, preload: str | None = None,
          root: Path | None = None) -> None:
    Handler.root = root or Path.cwd()
    if preload:
        p = str(Path(preload).resolve())
        files = data_files(Handler.root)
        if p not in {f["path"] for f in files}:
            files.append({"name": Path(p).name, "path": p, "size": Path(p).stat().st_size})
        Handler.preload = start_job({"source": ["file"], "path": [p]}, None, files)
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/"
    print(f"flowmap {__version__} is serving at {url}")
    if host in ("0.0.0.0", "::"):
        print("  reachable from your network: anyone who can reach this port can read the CSVs in ./data.")
    print("  press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
    finally:
        httpd.server_close()
