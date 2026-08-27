"""
ml/load_ids2025.py
Adaptateur du dataset IDS 2025 (CSE-CIC-IDS2018, plusieurs CSV au format
CICFlowMeter) vers l'espace de caractéristiques du projet (15 features, 5 classes).

Points clés :
  - lit UN fichier, un DOSSIER, ou un motif glob (plusieurs CSV) ;
  - lecture PAR MORCEAUX (chunks) + colonnes utiles seulement -> économe en RAM
    même sur des fichiers de plusieurs centaines de Mo ;
  - ÉQUILIBRAGE des classes : plafond configurable par classe (max_per_class),
    car le trafic bénin domine massivement le dataset ;
  - mappe les libellés d'attaque (Hulk, GoldenEye, LOIC, HOIC, SSH-Bruteforce,
    Infilteration, ...) sur les 5 classes du projet.

Usage :
    python -m ml.load_ids2025 data/ids2025/            # dossier de CSV
    python -m ml.load_ids2025 data/ids2025.csv         # un seul fichier
    python -m ml.load_ids2025 "data/*.csv" out.csv     # motif + sortie
"""
from __future__ import annotations

import glob
import os
import re
import sys

import numpy as np
import pandas as pd

from ml.feature_extraction import FEATURE_NAMES, CLASSES

DURATION_UNIT = "us"        # CICFlowMeter : microsecondes
MAX_PER_CLASS = 60000       # plafond d'échantillons par classe (équilibrage)
CHUNKSIZE = 250000          # lignes lues à la fois (mémoire)
SEED = 42


# --------------------------------------------------------------------------- #
# Résolution robuste des colonnes (les CSV CIC varient dans les noms)
# --------------------------------------------------------------------------- #
def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


_ALIASES = {
    "dst_port":     ["destinationport", "dstport"],
    "duration":     ["flowduration", "duration"],
    "fwd_packets":  ["totalfwdpackets", "totfwdpkts", "fwdpackets"],
    "bwd_packets":  ["totalbackwardpackets", "totbwdpkts", "bwdpackets"],
    "fwd_bytes":    ["totallengthoffwdpackets", "totlenfwdpkts", "fwdpktslentot"],
    "bwd_bytes":    ["totallengthofbwdpackets", "totlenbwdpkts", "bwdpktslentot"],
    "flow_bytes_s": ["flowbytess", "flowbyts"],
    "flow_pkts_s":  ["flowpacketss", "flowpktss"],
    "syn_count":    ["synflagcount", "synflagcnt"],
    "rst_count":    ["rstflagcount", "rstflagcnt"],
    "avg_pkt_size": ["averagepacketsize", "pktsizeavg", "avgpktsize"],
    "protocol":     ["protocol", "proto"],
    "label":        ["label", "attackcategory", "attack", "class"],
}


def _resolve(columns) -> dict:
    norm_map = {_norm(c): c for c in columns}
    return {k: next((norm_map[a] for a in al if a in norm_map), None)
            for k, al in _ALIASES.items()}


# --------------------------------------------------------------------------- #
# Mappage des libellés -> 5 classes (priorité décroissante)
# --------------------------------------------------------------------------- #
_LABEL_RULES = [
    ("Normal",      ["benign", "normal"]),
    ("BruteForce",  ["brute", "patator", "bruteforce"]),
    ("PortScan",    ["portscan", "port scan", "scan", "infilt", "recon", "probe", "nmap"]),
    ("ICMP-Flood",  ["icmp", "ping"]),
    ("SYN-Flood",   ["syn", "dos", "ddos", "hulk", "goldeneye", "slowloris",
                     "slowhttptest", "hoic", "loic", "flood"]),
]


def _map_label(raw):
    s = str(raw).lower()
    for cls, keys in _LABEL_RULES:
        if any(k in s for k in keys):
            return cls
    return None


# --------------------------------------------------------------------------- #
# Projection d'un morceau sur les 15 features
# --------------------------------------------------------------------------- #
def _project(df: pd.DataFrame, col: dict) -> pd.DataFrame:
    def num(key, default=0.0):
        c = col.get(key)
        if c is None or c not in df.columns:
            return pd.Series(np.full(len(df), default), index=df.index)
        s = pd.to_numeric(df[c], errors="coerce").replace([np.inf, -np.inf], np.nan)
        return s.fillna(default)

    dur = num("duration", 0.0)
    duration = (dur / 1e6 if DURATION_UNIT == "us" else dur).clip(lower=1e-6)
    fwd_p = num("fwd_packets"); bwd_p = num("bwd_packets")
    fwd_b = num("fwd_bytes");   bwd_b = num("bwd_bytes")
    tot_p = (fwd_p + bwd_p).clip(lower=1)
    tot_b = fwd_b + bwd_b

    proto = df[col["protocol"]] if col.get("protocol") else pd.Series(6, index=df.index)
    pnum = pd.to_numeric(proto, errors="coerce")
    ps = proto.astype(str).str.lower()
    is_tcp = ((pnum == 6) | ps.str.contains("tcp")).astype(float)
    is_udp = ((pnum == 17) | ps.str.contains("udp")).astype(float)
    is_icmp = ((pnum == 1) | ps.str.contains("icmp")).astype(float)

    bytes_s = num("flow_bytes_s", np.nan); bytes_s = bytes_s.where(bytes_s.notna(), tot_b / duration)
    pkts_s = num("flow_pkts_s", np.nan);   pkts_s = pkts_s.where(pkts_s.notna(), tot_p / duration)
    mean_pkt = num("avg_pkt_size", np.nan); mean_pkt = mean_pkt.where(mean_pkt.notna(), tot_b / tot_p)

    out = pd.DataFrame({
        "duration": duration, "proto_tcp": is_tcp, "proto_udp": is_udp,
        "proto_icmp": is_icmp, "dst_port": num("dst_port"),
        "fwd_packets": fwd_p, "bwd_packets": bwd_p, "fwd_bytes": fwd_b, "bwd_bytes": bwd_b,
        "bytes_per_sec": bytes_s.replace([np.inf, -np.inf], 0).fillna(0),
        "packets_per_sec": pkts_s.replace([np.inf, -np.inf], 0).fillna(0),
        "syn_ratio": (num("syn_count") / tot_p).clip(0, 1),
        "rst_ratio": (num("rst_count") / tot_p).clip(0, 1),
        "mean_pkt_size": mean_pkt.replace([np.inf, -np.inf], 0).fillna(0),
        "distinct_dst_ports": 1.0,
    })
    out["label"] = df[col["label"]].map(_map_label)
    return out.dropna(subset=["label"])


# --------------------------------------------------------------------------- #
# Liste des fichiers
# --------------------------------------------------------------------------- #
def _list_csv(source: str):
    if os.path.isdir(source):
        files = sorted(glob.glob(os.path.join(source, "*.csv")))
    elif any(ch in source for ch in "*?["):
        files = sorted(glob.glob(source))
    else:
        files = [source]
    files = [f for f in files if os.path.isfile(f)]
    if not files:
        raise FileNotFoundError(f"Aucun CSV trouvé pour : {source}")
    return files


# --------------------------------------------------------------------------- #
# Construction du jeu d'entraînement équilibré
# --------------------------------------------------------------------------- #
def build_dataframe(source: str, max_per_class: int = MAX_PER_CLASS,
                    chunksize: int = CHUNKSIZE) -> pd.DataFrame:
    files = _list_csv(source)
    print(f"[ids2025] {len(files)} fichier(s) à traiter, plafond {max_per_class}/classe")
    budget = {c: max_per_class for c in CLASSES}
    parts, contrib = [], {}

    for fp in files:
        if all(v <= 0 for v in budget.values()):
            break
        try:
            head = pd.read_csv(fp, nrows=0)
        except Exception as e:
            print(f"[ids2025]   {os.path.basename(fp)} : illisible ({e}) -> ignoré"); continue
        col = _resolve(list(head.columns))
        if col["label"] is None:
            print(f"[ids2025]   {os.path.basename(fp)} : colonne Label absente -> ignoré"); continue
        usecols = list({v for v in col.values() if v})
        name = os.path.basename(fp); kept_here = 0

        for chunk in pd.read_csv(fp, usecols=usecols, chunksize=chunksize, low_memory=False):
            proj = _project(chunk, col)
            for cls, sub in proj.groupby("label"):
                b = budget.get(cls, 0)
                if b <= 0:
                    continue
                if len(sub) > b:
                    sub = sub.sample(b, random_state=SEED)
                parts.append(sub); budget[cls] -= len(sub); kept_here += len(sub)
                contrib.setdefault(name, {}); contrib[name][cls] = contrib[name].get(cls, 0) + len(sub)
            if all(v <= 0 for v in budget.values()):
                break
        print(f"[ids2025]   {name} : +{kept_here} lignes")

    df = pd.concat(parts, ignore_index=True)[FEATURE_NAMES + ["label"]]
    df = df.sample(frac=1, random_state=SEED).reset_index(drop=True)   # mélange

    print("[ids2025] répartition finale :", df["label"].value_counts().to_dict())
    absent = [c for c in CLASSES if c not in df["label"].unique()]
    if absent:
        print(f"[ids2025] classes ABSENTES du dataset : {absent} "
              f"(couvertes par les signatures du NIDS)")
    return df


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "data/ids2025"
    dst = sys.argv[2] if len(sys.argv) > 2 else "analysis/ids_dataset.csv"
    df = build_dataframe(src)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    df.to_csv(dst, index=False)
    print(f"[ids2025] écrit -> {dst}  ({len(df)} lignes, {len(FEATURE_NAMES)} features)")


if __name__ == "__main__":
    main()
