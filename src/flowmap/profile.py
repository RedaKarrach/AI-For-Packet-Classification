"""Turning a cluster's numbers into words an analyst would write in a ticket.

Two layers. `describe` only looks at the features (it runs before the labels are
revealed), so it names clusters by behaviour: "one-way probes", "bulk downloads".
`triage` runs after the reveal and says what a SOC could do with the cluster.
"""

from __future__ import annotations

import pandas as pd

# Approximate ATT&CK mapping of the UNSW-NB15 categories. The dataset's categories are
# broader than techniques, so treat these as a starting point for the ticket, not a verdict.
ATTACK = {
    "Reconnaissance": [("T1595", "Active Scanning"), ("T1046", "Network Service Discovery")],
    "Analysis": [("T1595.002", "Vulnerability Scanning"), ("T1046", "Network Service Discovery")],
    "Fuzzers": [("T1595.002", "Vulnerability Scanning")],
    "DoS": [("T1498", "Network Denial of Service"), ("T1499", "Endpoint Denial of Service")],
    "Exploits": [("T1190", "Exploit Public-Facing Application"), ("T1210", "Exploitation of Remote Services")],
    "Backdoor": [("T1205", "Traffic Signaling"), ("T1071", "Application Layer Protocol")],
    "Shellcode": [("T1203", "Exploitation for Client Execution")],
    "Worms": [("T1210", "Exploitation of Remote Services"), ("T1570", "Lateral Tool Transfer")],
    "Generic": [],  # protocol / cipher-level attacks with no single technique
}

WORDS = {
    "dur": ("long flows", "very short flows"),
    "spkts": ("many packets sent", "few packets sent"),
    "dpkts": ("many packets back", "few or no packets back"),
    "sbytes": ("large uploads", "tiny requests"),
    "dbytes": ("large downloads", "little or nothing returned"),
    "rate": ("high packet rate", "low packet rate"),
    "sttl": ("high source TTL", "low source TTL"),
    "dttl": ("high answer TTL", "low answer TTL"),
    "smean": ("big source packets", "small source packets"),
    "dmean": ("big answer packets", "small answer packets"),
}


def traits(z: pd.Series, top: int = 3) -> list[str]:
    """The features that set this cluster apart, strongest first, as short phrases with the z."""
    out = []
    for f in z.abs().sort_values(ascending=False).index[:top]:
        v = float(z[f])
        if abs(v) < 0.5:
            break
        hi, lo = WORDS.get(f, (f"high {f}", f"low {f}"))
        out.append(f"{hi if v > 0 else lo} ({f} z {v:+.1f})")
    return out or ["close to the overall average"]


def name(med: pd.Series, z: pd.Series) -> str:
    """A behaviour name from the medians (real units) and the standardised means."""
    dur, dpkts, sbytes, dbytes = med.get("dur", 0), med.get("dpkts", 0), med.get("sbytes", 0), med.get("dbytes", 0)
    rate_z = z.get("rate", 0)
    if dpkts == 0 and dur < 0.01:
        base = "one-way probes" if rate_z <= 1 else "one-way bursts"
    elif dpkts == 0:
        base = "unanswered flows"
    elif dbytes > 20000 and z.get("dbytes", 0) > 0.8:
        base = "bulk downloads"
    elif sbytes > 20000 and z.get("sbytes", 0) > 0.8:
        base = "bulk uploads"
    elif rate_z > 1:
        base = "high-rate short exchanges"
    elif z.get("spkts", 0) > 0.5 and z.get("dpkts", 0) > 0.5:
        base = "two-way sessions"
    elif dur < 0.01:
        base = "quick request / answer"
    else:
        base = "small conversations"
    sttl = med.get("sttl")
    if sttl is not None:
        base += f", TTL {int(sttl)}"
    return base


def unique_names(names: list[str], extra: list[list[str]]) -> list[str]:
    seen: dict[str, int] = {}
    for n in names:
        seen[n] = seen.get(n, 0) + 1
    out = []
    for n, ex in zip(names, extra, strict=True):
        if seen[n] > 1 and ex and ex[0] != "close to the overall average":
            trait = ex[0].split(" (")[0]
            head, sep, ttl = n.partition(", TTL ")
            out.append(f"{head}, {trait}{sep}{ttl}")
        else:
            out.append(n)
    # still a tie: number them
    counts: dict[str, int] = {}
    final = []
    for n in out:
        counts[n] = counts.get(n, 0) + 1
        final.append(n if out.count(n) == 1 else f"{n} #{counts[n]}")
    return final


def verdict(attack_share: float, size: int) -> str:
    if attack_share >= 0.98:
        return "near-pure attack: worth a detection rule, after checking the normal flows in it"
    if attack_share >= 0.8:
        return "mostly attacks: investigate, do not auto-block (the normal flows in it would go too)"
    if attack_share >= 0.4:
        return "mixed: the features do not separate attack from normal here, needs another signal"
    if attack_share >= 0.05:
        return "mostly normal: baseline traffic with a few attacks hiding in it"
    return "normal baseline"


def techniques(categories: list[tuple[str, float]]) -> list[dict]:
    out, seen = [], set()
    for cat, share in categories:
        for tid, tname in ATTACK.get(cat, []):
            if tid not in seen:
                seen.add(tid)
                out.append({"id": tid, "name": tname, "from": cat, "share": round(share, 4)})
    return out
