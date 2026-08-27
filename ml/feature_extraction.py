"""
ml/feature_extraction.py
Définition CANONIQUE des caractéristiques de flux réseau.
Ce module est la source de vérité partagée entre :
  - le générateur de jeu de données (ml/generate_dataset.py)
  - l'entraînement des modèles (ml/train.py)
  - le moteur d'anomalie en direct (nids/anomaly_engine.py)
S'inspire des attributs de flux de NSL-KDD / CICIDS2017 (durée, volumétrie,
drapeaux TCP, débits) tout en restant calculable en temps réel sur un LAN.
"""
from __future__ import annotations

# Ordre STRICT des colonnes du vecteur de features (ne pas réordonner).
FEATURE_NAMES = [
    "duration",            # durée du flux (s)
    "proto_tcp",           # one-hot protocole
    "proto_udp",
    "proto_icmp",
    "dst_port",            # port destination
    "fwd_packets",         # paquets aller
    "bwd_packets",         # paquets retour
    "fwd_bytes",           # octets aller
    "bwd_bytes",           # octets retour
    "bytes_per_sec",       # débit octets/s
    "packets_per_sec",     # débit paquets/s
    "syn_ratio",           # proportion de SYN dans le flux
    "rst_ratio",           # proportion de RST
    "mean_pkt_size",       # taille moyenne des paquets
    "distinct_dst_ports",  # ports distincts contactés par la source (fenêtre)
]

# Libellés des classes (multi-classes)
CLASSES = ["Normal", "PortScan", "SYN-Flood", "ICMP-Flood", "BruteForce"]


def flow_to_vector(flow: dict) -> list[float]:
    """Transforme un flux (dict de compteurs) en vecteur ordonné selon FEATURE_NAMES."""
    dur = max(flow.get("duration", 0.0), 1e-6)
    fwd_p = flow.get("fwd_packets", 0)
    bwd_p = flow.get("bwd_packets", 0)
    fwd_b = flow.get("fwd_bytes", 0)
    bwd_b = flow.get("bwd_bytes", 0)
    tot_p = fwd_p + bwd_p
    tot_b = fwd_b + bwd_b
    proto = flow.get("protocol", "TCP")
    return [
        dur,
        1.0 if proto == "TCP" else 0.0,
        1.0 if proto == "UDP" else 0.0,
        1.0 if proto == "ICMP" else 0.0,
        float(flow.get("dst_port", 0)),
        float(fwd_p),
        float(bwd_p),
        float(fwd_b),
        float(bwd_b),
        tot_b / dur,
        tot_p / dur,
        flow.get("syn_count", 0) / max(tot_p, 1),
        flow.get("rst_count", 0) / max(tot_p, 1),
        tot_b / max(tot_p, 1),
        float(flow.get("distinct_dst_ports", 1)),
    ]
