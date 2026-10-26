"""The local server, on a random port, driven like the page drives it."""

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from flowmap import report, web


@pytest.fixture
def server(tmp_path, frame):
    (tmp_path / "data").mkdir()
    frame.head(800).to_csv(tmp_path / "data" / "small.csv", index=False)
    web.Handler.root = tmp_path
    web.Handler.preload = None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def get(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.status, r.headers.get("Content-Type"), r.read()


def post(url, body=b"", headers=None):
    req = urllib.request.Request(url, data=body, method="POST", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def wait(base, jid):
    for _ in range(300):
        _, _, body = get(f"{base}/api/job?id={jid}")
        j = json.loads(body)
        if j["state"] != "running":
            return j
        time.sleep(0.2)
    raise AssertionError("job did not finish")


FAST = "k_max=4&n_init=2&no_redteam=1&sample=0"


def test_page_and_assets(server):
    code, ctype, body = get(server + "/")
    assert code == 200 and "text/html" in ctype
    assert b'src="app.js"' in body and b"<!--SCRIPTS-->" not in body
    assert get(server + "/app.js")[0] == 200
    assert get(server + "/engine.js")[0] == 200
    code, ctype, body = get(server + "/fonts/instrument-serif.woff2")
    assert code == 200 and ctype == "font/woff2" and body[:4] == b"wOF2"
    with pytest.raises(urllib.error.HTTPError):
        get(server + "/fonts/../web.py")


def test_status_lists_data_files(server):
    st = json.loads(get(server + "/api/status")[2])
    assert [f["name"] for f in st["files"]] == ["small.csv"]


def test_analyze_file_then_predict_and_download(server):
    st = json.loads(get(server + "/api/status")[2])
    path = st["files"][0]["path"]
    code, j = post(f"{server}/api/analyze?source=file&path={urllib.request.quote(path)}&{FAST}")
    assert code == 200
    done = wait(server, j["job"])
    assert done["state"] == "done", done
    assert done["report"]["meta"]["flows"] == 800
    code, ev = post(f"{server}/api/predict?id={j['job']}&source=file&path={urllib.request.quote(path)}")
    assert code == 200 and ev["flows"] == 800
    for what in ("json", "html", "model"):
        code, _, body = get(f"{server}/api/download?id={j['job']}&what={what}")
        assert code == 200 and body


def test_upload(server, frame):
    body = frame.head(500).to_csv(index=False).encode()
    code, j = post(f"{server}/api/analyze?source=upload&name=up.csv&{FAST}", body)
    assert code == 200
    done = wait(server, j["job"])
    assert done["state"] == "done"
    assert done["report"]["meta"]["source"] == "up.csv"


def test_only_listed_files_can_be_read(server, tmp_path):
    # the server lists ./data and its own folder; anything elsewhere must be refused
    (tmp_path / "elsewhere").mkdir()
    secret = tmp_path / "elsewhere" / "secret.csv"
    secret.write_text("a,b\n1,2\n")
    code, j = post(f"{server}/api/analyze?source=file&path={urllib.request.quote(str(secret))}&{FAST}")
    assert code == 400 and "not one of the CSVs" in j["error"]


def test_cross_origin_post_refused(server):
    code, j = post(f"{server}/api/analyze?source=demo&{FAST}", headers={"Origin": "https://evil.example"})
    assert code == 403


def test_bad_k_range(server):
    code, j = post(f"{server}/api/analyze?source=demo&k_min=8&k_max=4")
    assert code == 400


def test_html_report_is_self_contained(analysed):
    rep = dict(analysed[0])
    rep["meta"] = {**rep["meta"], "source": "</script><script>alert(1)</script>.csv"}
    html = report.html(rep)
    assert "window.FLOWMAP_REPORT" in html
    assert 'src="app.js"' not in html
    embedded = html.split("window.FLOWMAP_REPORT = ", 1)[1].split(";</script>", 1)[0]
    assert "</script>" not in embedded
    assert json.loads(embedded.replace("<\\/", "</"))["meta"]["source"].startswith("</script>")
