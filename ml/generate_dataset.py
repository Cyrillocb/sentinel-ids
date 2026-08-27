"""
ml/generate_dataset.py
Génère un jeu de données de FLUX réseau étiqueté, réaliste et reproductible.
Un RECOUVREMENT contrôlé et du BRUIT sont injectés (hôtes légitimes très actifs,
scans lents, force brute discrète...) afin d'éviter une séparabilité triviale et
de refléter la difficulté réelle de la détection par anomalie sur un LAN.
Colonnes = FEATURE_NAMES (partagées avec le NIDS en direct).
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from ml.feature_extraction import FEATURE_NAMES, flow_to_vector

RNG = np.random.default_rng(42)
COMMON_PORTS = [80, 443, 53, 22, 3389, 8080, 445, 25, 110, 143]


def _normal(n):
    rows = []
    for _ in range(n):
        proto = RNG.choice(["TCP", "UDP", "ICMP"], p=[0.72, 0.23, 0.05])
        busy = RNG.random() < 0.12       # hôtes légitimes très actifs (bursty)
        fwd = int(abs(RNG.normal(160 if busy else 22, 60 if busy else 18)) + 1)
        bwd = int(fwd * RNG.uniform(0.4, 1.6))
        rows.append({
            "protocol": proto, "duration": float(abs(RNG.normal(6, 6)) + 0.2),
            "dst_port": int(RNG.choice(COMMON_PORTS)) if RNG.random() < 0.8
            else int(RNG.integers(1024, 60000)),
            "fwd_packets": fwd, "bwd_packets": bwd,
            "fwd_bytes": int(fwd * RNG.uniform(60, 900)),
            "bwd_bytes": int(bwd * RNG.uniform(60, 1400)),
            "syn_count": int(RNG.integers(0, 6 if busy else 2)),
            "rst_count": int(RNG.integers(0, 3 if busy else 1)),
            "distinct_dst_ports": int(RNG.integers(1, 9 if busy else 4)),
            "label": "Normal"})
    return rows


def _portscan(n):
    rows = []
    for _ in range(n):
        stealth = RNG.random() < 0.35
        fwd = int(abs(RNG.normal(40 if stealth else 120, 30)) + 8)
        rows.append({
            "protocol": "TCP", "duration": float(abs(RNG.normal(3, 2)) + 0.1),
            "dst_port": int(RNG.integers(1, 65535)),
            "fwd_packets": fwd, "bwd_packets": int(fwd * RNG.uniform(0.0, 0.4)),
            "fwd_bytes": int(fwd * RNG.uniform(40, 80)),
            "bwd_bytes": int(fwd * RNG.uniform(0, 60)),
            "syn_count": int(fwd * RNG.uniform(0.6, 1.0)),
            "rst_count": int(fwd * RNG.uniform(0.1, 0.6)),
            "distinct_dst_ports": int(abs(RNG.normal(18 if stealth else 70, 25)) + 8),
            "label": "PortScan"})
    return rows


def _synflood(n):
    rows = []
    for _ in range(n):
        low = RNG.random() < 0.3
        fwd = int(abs(RNG.normal(220 if low else 600, 180)) + 60)
        rows.append({
            "protocol": "TCP", "duration": float(abs(RNG.normal(1.8, 1.2)) + 0.1),
            "dst_port": int(RNG.choice([80, 443, 22, 3389, 8080])),
            "fwd_packets": fwd, "bwd_packets": int(fwd * RNG.uniform(0.0, 0.15)),
            "fwd_bytes": int(fwd * RNG.uniform(40, 70)),
            "bwd_bytes": int(fwd * RNG.uniform(0, 30)),
            "syn_count": int(fwd * RNG.uniform(0.8, 1.0)),
            "rst_count": int(fwd * RNG.uniform(0.0, 0.2)),
            "distinct_dst_ports": int(RNG.integers(1, 3)),
            "label": "SYN-Flood"})
    return rows


def _icmpflood(n):
    rows = []
    for _ in range(n):
        low = RNG.random() < 0.25
        fwd = int(abs(RNG.normal(180 if low else 500, 180)) + 60)
        rows.append({
            "protocol": "ICMP", "duration": float(abs(RNG.normal(2.2, 1.4)) + 0.1),
            "dst_port": 0,
            "fwd_packets": fwd, "bwd_packets": int(fwd * RNG.uniform(0.2, 0.95)),
            "fwd_bytes": int(fwd * RNG.uniform(60, 1500)),
            "bwd_bytes": int(fwd * RNG.uniform(60, 1500)),
            "syn_count": 0, "rst_count": 0,
            "distinct_dst_ports": int(RNG.integers(1, 3)),
            "label": "ICMP-Flood"})
    return rows


def _bruteforce(n):
    rows = []
    for _ in range(n):
        slow = RNG.random() < 0.4
        fwd = int(abs(RNG.normal(28 if slow else 55, 18)) + 8)
        rows.append({
            "protocol": "TCP", "duration": float(abs(RNG.normal(15, 8)) + 1),
            "dst_port": int(RNG.choice([22, 21, 23, 3389, 3306, 445])),
            "fwd_packets": fwd, "bwd_packets": int(fwd * RNG.uniform(0.5, 1.1)),
            "fwd_bytes": int(fwd * RNG.uniform(80, 320)),
            "bwd_bytes": int(fwd * RNG.uniform(80, 420)),
            "syn_count": int(fwd * RNG.uniform(0.25, 0.55)),
            "rst_count": int(fwd * RNG.uniform(0.0, 0.25)),
            "distinct_dst_ports": int(RNG.integers(1, 4)),
            "label": "BruteForce"})
    return rows


def build_dataframe(per_class=None, noise: float = 0.06) -> pd.DataFrame:
    per_class = per_class or {"Normal": 6000, "PortScan": 1600, "SYN-Flood": 1600,
                              "ICMP-Flood": 1400, "BruteForce": 1400}
    raw = (_normal(per_class["Normal"]) + _portscan(per_class["PortScan"]) +
           _synflood(per_class["SYN-Flood"]) + _icmpflood(per_class["ICMP-Flood"]) +
           _bruteforce(per_class["BruteForce"]))
    RNG.shuffle(raw)
    feats, labels = [], []
    for r in raw:
        v = np.array(flow_to_vector(r), dtype=float)
        jitter = 1 + RNG.normal(0, noise, size=v.shape)
        jitter[1:4] = 1.0                 # ne pas bruiter les one-hot protocole
        v = np.clip(v * jitter, 0, None)
        feats.append(v.tolist())
        labels.append(r["label"])
    df = pd.DataFrame(feats, columns=FEATURE_NAMES)
    df["label"] = labels
    return df


if __name__ == "__main__":
    import os
    os.makedirs("analysis", exist_ok=True)
    df = build_dataframe()
    df.to_csv("analysis/ids_dataset.csv", index=False)
    print(f"Jeu de données généré : {df.shape[0]} flux, {df.shape[1]-1} features")
    print(df["label"].value_counts())
