# Dataset

flowmap is built around **UNSW-NB15** (N. Moustafa and J. Slay, *UNSW-NB15: a comprehensive data set for
network intrusion detection systems*, MilCIS 2015), from the Cyber Range Lab of UNSW Canberra.

The two partitioned CSV files go here:

```
data/UNSW_NB15_testing-set.csv    175,341 flows, 68% attacks   <- the file the lab uses
data/UNSW_NB15_training-set.csv    82,332 flows, 55% attacks
```

Watch the names: in the files as distributed, *testing-set* is the bigger one, while the paper describes
the 175,341-flow partition as the training set. Check the row counts rather than trusting the name.
The lab ("two flows out of three are attacks", largest `sbytes` around 10 MB) runs on that one, so
flowmap's defaults and the numbers in the README do too. The other file is used to check how the model
holds up on traffic it has not seen (`flowmap predict`).

Download them from the [UNSW-NB15 page](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
(folder *Training and Testing Sets*). The files are not versioned in this repo (about 47 MB together).
The dataset is free for academic research; cite the papers listed on that page if you use it.

Each file has 45 columns. flowmap reads ten of them, plus the two ground-truth columns:

| column | used as |
|---|---|
| `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `sttl`, `dttl`, `smean`, `dmean` | features |
| `label` (0 normal, 1 attack), `attack_cat` | ground truth, only after clustering |

`flowmap web` lists every `.csv` it finds in this folder.
