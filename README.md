<p align="center"><img src="docs/assets/logo-wordmark.svg" width="860" alt="flowmap: an AI sorts network traffic without the answers, then we check what it got right"></p>

# flowmap

An AI gets thousands of network connections and **no answers**: it does not know which ones are attacks.
It sorts them into groups of look-alikes. Then we reveal the answers and ask simple questions. Are the
groups useful to a security analyst? Could you block the "attack" groups? How easily is the model fooled?

**Try it in your browser: https://redakarrach.github.io/AI-For-Packet-Classification/** (French by
default, English on the switch, nothing to install)

![flowmap, the first screen: the headline, four key numbers and the three steps](docs/assets/web-ui.png)

This started as LAB 03 of the *AI for Cybersecurity* module (5CIRA). The original notebook is in
[`lab/`](lab/). flowmap turns it into a tool you can run on your own files, with a page that explains
every result in plain words.

## What it found

On 12,000 connections from the UNSW-NB15 dataset:

| | |
|---|---|
| **89%** | of connections end up in the right group (attack or normal) |
| **92%** | right answers with a *single rule* on one network setting, the TTL. The AI loses to one line of code |
| **31%** | of normal traffic would be blocked if you blocked every "attack" group |
| **3 out of 100** | alerts would be right on a real network, where about 1% of traffic is malicious |
| **1** | measure is enough to change for the model to put an attack in a "normal" group |

What that means:

- **The groups are real, but not a blocklist.** One group is 98% attacks and holds 59% of all of them.
  But blocking groups blindly also hits a lot of normal traffic, and on a real network almost every alert
  would be a false alarm. An analyst has to look first.
- **Be wary of a score that looks too good.** The TTL is set by the sending computer, not by its
  intentions. In this dataset the attacks simply came from other machines. A model that leans on it has
  learned the lab's network, not the attacks.
- **"Unusual" is not "malicious".** Looking for strange connections fails here: the attacks are the most
  repetitive traffic in the file.
- **The model is fragile.** Small changes move a connection from one group to another, so groups like
  these should be one signal among others, not the only one.
- **It does not carry over.** Applied to the other UNSW-NB15 file, the same model blocks 55% of normal
  traffic.

![the groups, each described in words, with the share of attacks it really held](docs/assets/groups.png)

## Run it

Python 3.11 or newer.

```bash
uv tool install git+https://github.com/RedaKarrach/AI-For-Packet-Classification
```

Then, in a folder with the dataset in `data/` (see [`data/README.md`](data/README.md)):

```bash
flowmap web
```

That opens the page on your own machine. Pick a file, press *analyse*, and read the results top to
bottom. No dataset yet? Pick *made-up example*, or run `flowmap demo` in the terminal.

Without installing anything:

```bash
uvx --from git+https://github.com/RedaKarrach/AI-For-Packet-Classification flowmap demo
```

## The page, chapter by chapter

| | |
|---|---|
| **In short** | the things to remember, in one list |
| **The data** | the 10 numbers the AI gets per connection, and why they are put on the same scale |
| **The map** | every connection on one picture; colour it by group, by the real answer, by attack type |
| **How many groups** | how the number of groups is chosen |
| **The groups** | each group described in words, with its share of attacks and advice for an analyst |
| **The answers** | how good the groups are, and what blocking them would really cost |
| **The TTL bias** | the one-line rule that beats the AI, and why it is a trap |
| **The unusual** | looking for strange connections instead |
| **Model robustness** | how small a change fools the model, with a playground to try it yourself |
| **Test** | apply the model to another file, download the report and the model |

Every chapter starts with a plain explanation. The precise metrics (silhouette, ARI, NMI, AUC,
loadings...) are still there, folded under *technical details*.

## In the terminal

```bash
flowmap analyze data/UNSW_NB15_testing-set.csv            # the whole analysis, printed
flowmap analyze data.csv --html report.html               # a single page you can open offline
flowmap analyze data.csv --save-model model.joblib        # keep the model...
flowmap predict model.joblib other.csv -o scored.csv      # ...and use it on another file
flowmap figures report.json -o figures/                   # the lab's figures as images
flowmap features                                          # the 10 measures, explained
```

Other options: `-k 6` to choose the number of groups yourself, `--no-ttl` to leave the TTL out,
`--sample 0` to use every connection instead of 12,000. `flowmap --help` lists everything.

## For the lab

The steps follow LAB 03, and the answers stay hidden until step 5 (a test checks that shuffling them
changes nothing before that point):

1. Keep 10 features (`dur spkts dpkts sbytes dbytes rate sttl dttl smean dmean`), sample 12,000 flows.
2. `log1p` on the 8 long-tailed features, then `StandardScaler`.
3. PCA: PC1 + PC2 keep 74.3% of the variance, 4 components reach 90%.
4. K-Means for K = 2 to 12, 20 restarts each. Best silhouette at K = 10 (0.625); the elbow says 6.
5. Reveal: purity 0.893 (baseline 0.681), ARI 0.294, NMI 0.299.
6. TTL: the rule `sttl in {62, 254}` scores 0.918. Without `sttl` and `dttl`, purity drops to 0.842.

Added on top of the lab: a plain-language name per cluster, advice per cluster and an approximate
MITRE ATT&CK mapping, the base-rate view, an Isolation Forest (AUC 0.196, below chance), a robustness
search that finds the true minimum number of changes, and the check on the other UNSW-NB15 file. The
answer to the lab's question 13 is one modification.

The lab's figures are in [`docs/figures/`](docs/figures/).

<details>
<summary>How it is built</summary>

```
src/flowmap/
  data.py       columns, cleaning, sampling
  model.py      scaling, PCA, K-Means, Isolation Forest; save, load, export to the browser
  pipeline.py   the lab end to end; evaluate() for another file
  profile.py    cluster names, advice, ATT&CK mapping
  redteam.py    the robustness search
  story.py      the plain-language summary for the terminal
  output.py     terminal output
  web.py        the local server (standard library only)
  report.py     the offline HTML report and the GitHub Pages export
  figures.py    the lab's figures (optional, needs matplotlib)
  synth.py      made-up connections for the demo and the tests
  assets/       the page, its scripts, and the two fonts (OFL)
lab/            the original notebook
docs/           the GitHub Pages demo, figures, logo, screenshots
tests/          pytest on made-up data, plus a check that the browser and Python agree
```

The page uses the same colours as [my portfolio](https://redakarrach.github.io/), Instrument Serif and
Bricolage Grotesque (both SIL Open Font License, bundled, no CDN).

```bash
uv sync --extra dev --extra plots
uv run pytest
```

</details>

## Limits

- UNSW-NB15 is a 2015 lab capture, with 55 to 68% attacks depending on the file. Its numbers describe
  it, not your network.
- The lab uses 10 of the 45 columns. Others (protocol, service, timings) separate the classes better.
- The robustness search only tries one kind of change (copying a typical normal value), so the real
  minimum could be even lower.
- Model files are Python pickles: only load the ones you made.

## Dataset and licence

N. Moustafa and J. Slay, *UNSW-NB15: a comprehensive data set for network intrusion detection systems*,
MilCIS 2015. [Dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset). Free for
academic research, not included here.

MIT. Reda Karrach. For education and defensive use.
