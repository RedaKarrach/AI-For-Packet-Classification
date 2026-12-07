<p align="center"><img src="docs/assets/logo-wordmark.png" width="860" alt="flowmap: unsupervised clustering of network connections"></p>

# flowmap

[![tests](https://github.com/RedaKarrach/AI-For-Packet-Classification/actions/workflows/ci.yml/badge.svg)](https://github.com/RedaKarrach/AI-For-Packet-Classification/actions/workflows/ci.yml)

flowmap sorts network connections into groups **without knowing which ones are attacks** (PCA +
K-Means), then checks the result against the real answers. Built from LAB 03 of the *AI for
Cybersecurity* module (the original notebook is in [`lab/`](lab/)).

**Demo: https://redakarrach.github.io/AI-For-Packet-Classification/** (runs in the browser, FR / EN)

![the demo page: results, charts, groups](docs/assets/web-ui.png)

## Results

12,000 connections from UNSW-NB15:

| | |
|---|---|
| **89%** | connections sorted right (68% without any model) |
| **99%** | attacks stopped if you block the "attack" groups, but **31%** of normal traffic blocked too |
| **3 / 100** | right alerts on a real network, where about 1% of traffic is malicious |
| **92%** | right answers with one rule on the TTL alone: a bias of the dataset, not a real lesson |
| **1** | measure to change for the model to call an attack "normal" |

## Proof that it works

- **47 tests**, all passing, run on every push on Linux, macOS and Windows (badge above). The list is on
  the [demo page](https://redakarrach.github.io/AI-For-Packet-Classification/#tests).
- What they check: the answers never reach the model before the end, results are the same every run,
  saved models give the same answers, the browser and Python give the same answers, the local server
  only opens the files it lists.
- **Live demo** on the page: the real model runs in your browser. Pick a connection and compare its
  answer with the real one.

![the live demo: the model's answer next to the real one](docs/assets/demo.png)

## Run it locally

**1. Install [uv](https://docs.astral.sh/uv/)** (Python 3.11 or newer is fetched for you):

```bash
pip install uv
```

**2. Get flowmap:**

```bash
git clone https://github.com/RedaKarrach/AI-For-Packet-Classification.git
cd AI-For-Packet-Classification
uv sync --all-extras
```

**3. Try it without any dataset:**

```bash
uv run flowmap demo
```

**4. Add the dataset.** Download `UNSW_NB15_testing-set.csv` and `UNSW_NB15_training-set.csv` from the
[UNSW-NB15 page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) into `data/`
(details in [`data/README.md`](data/README.md)).

**5. Start the web page:**

```bash
uv run flowmap web
```

It opens http://127.0.0.1:8714 in your browser. Pick a file, press *analyse* (20 to 60 seconds).
Nothing leaves your machine.

**Other ways to run it:**

```bash
uv run flowmap web --host 0.0.0.0           # reachable from other machines on your network
uv run flowmap analyze data/UNSW_NB15_testing-set.csv --html report.html   # one offline HTML file
uv run pytest                               # run the tests yourself
```

To install it as a command instead of cloning: `uv tool install git+https://github.com/RedaKarrach/AI-For-Packet-Classification`.

**Publish your own demo page** (GitHub Pages):

```bash
uv run python docs/build.py data/UNSW_NB15_testing-set.csv   # runs the tests, then rebuilds docs/
```

Then in the repository settings: *Pages* → *Deploy from a branch* → `main` / `docs`. The build stops if
a test fails, so a broken version is never published.

## Terminal commands

```bash
flowmap analyze data.csv                         # the whole analysis, printed
flowmap analyze data.csv --save-model m.joblib   # keep the model
flowmap predict m.joblib other.csv -o out.csv    # apply it to another file
flowmap figures report.json -o figures/          # the lab's figures as PNG
flowmap --help                                   # everything else
```

## For the lab

Steps as in LAB 03, the answers hidden until step 5:

1. 10 features (`dur spkts dpkts sbytes dbytes rate sttl dttl smean dmean`), 12,000 flows.
2. `log1p` on the 8 long-tailed features, then `StandardScaler`.
3. PCA: PC1 + PC2 keep 74.3% of the variance, 4 components reach 90%.
4. K-Means, K = 2 to 12, 20 restarts. Best silhouette at K = 10 (0.625), elbow at 6.
5. Reveal: purity 0.893 (baseline 0.681), ARI 0.294, NMI 0.299.
6. TTL rule `sttl in {62, 254}`: 0.918. Without the TTL columns, purity 0.842.

Added: names and advice per cluster, the real-network (base rate) view, an Isolation Forest
(AUC 0.196), the robustness search (question 13: one modification), and the test on the other
UNSW-NB15 file (55% of normal traffic blocked). Figures in [`docs/figures/`](docs/figures/).

<details>
<summary>Code layout</summary>

```
src/flowmap/   data, model, pipeline, profile, redteam, story, output, web, report, figures, synth
src/flowmap/assets/   the web page (web.html, web.js) and the model in JavaScript (engine.js)
docs/          the GitHub Pages demo, build.py, figures, screenshots
lab/           the original notebook
tests/         pytest on made-up data, plus a browser / Python check
```

</details>

## Limits

- UNSW-NB15 is a 2015 lab capture with 55 to 68% attacks: the numbers describe it, not your network.
- 10 of the 45 columns, as in the lab.
- Model files are Python pickles: only load your own.

## Dataset and licence

N. Moustafa and J. Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection systems*,
MilCIS 2015. Free for academic research, not included here.

MIT. Reda Karrach. For education and defensive use.
