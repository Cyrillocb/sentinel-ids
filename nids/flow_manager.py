# """
# nids/flow_manager.py
# Agrège les paquets en FLUX bidirectionnels et en extrait les caractéristiques
# statistiques consommées par le moteur d'anomalie ML.
# Un flux est identifié par la clé canonique (ip_a, port_a, ip_b, port_b, proto).
# """
# from __future__ import annotations

# import time
# from collections import defaultdict, deque

# from ml.feature_extraction import flow_to_vector


# def _flow_key(pkt):
#     a = (pkt.get("src_ip"), pkt.get("src_port") or 0)
#     b = (pkt.get("dst_ip"), pkt.get("dst_port") or 0)
#     lo, hi = sorted([a, b])
#     return (lo[0], lo[1], hi[0], hi[1], pkt.get("protocol"))


# class FlowManager:
#     def __init__(self, timeout: float = 15.0):
#         self.timeout = timeout
#         self.flows: dict = {}
#         # historique des ports contactés par source (fenêtre 10s) -> feature de scan
#         self._src_ports: dict = defaultdict(lambda: deque())

#     def update(self, pkt: dict):
#         ts = pkt.get("ts", time.time())
#         key = _flow_key(pkt)
#         f = self.flows.get(key)
#         if f is None:
#             f = {"protocol": pkt.get("protocol"), "start": ts, "last": ts,
#                  "initiator": pkt.get("src_ip"),
#                  "dst_port": pkt.get("dst_port") or 0,
#                  "fwd_packets": 0, "bwd_packets": 0,
#                  "fwd_bytes": 0, "bwd_bytes": 0,
#                  "syn_count": 0, "rst_count": 0, "ack_count": 0}
#             self.flows[key] = f
#         f["last"] = ts
#         forward = pkt.get("src_ip") == f["initiator"]
#         plen = pkt.get("payload_len", 0) + 40
#         if forward:
#             f["fwd_packets"] += 1
#             f["fwd_bytes"] += plen
#         else:
#             f["bwd_packets"] += 1
#             f["bwd_bytes"] += plen
#         flags = pkt.get("flags", "")
#         if "S" in flags and "A" not in flags:
#             f["syn_count"] += 1
#         if "R" in flags:
#             f["rst_count"] += 1
#         if "A" in flags:
#             f["ack_count"] += 1

#         # feature de dispersion de ports (indice de scan)
#         src = pkt.get("src_ip")
#         dq = self._src_ports[src]
#         dq.append((ts, pkt.get("dst_port")))
#         while dq and ts - dq[0][0] > 10:
#             dq.popleft()

#     def _distinct_ports(self, src) -> int:
#         return len({p for _, p in self._src_ports.get(src, [])})

#     def expire(self, now: float | None = None):
#         """Renvoie la liste des (flux, vecteur_features) clôturés (inactifs)."""
#         now = now or time.time()
#         done = []
#         for key in list(self.flows.keys()):
#             f = self.flows[key]
#             if now - f["last"] > self.timeout:
#                 f["duration"] = f["last"] - f["start"]
#                 f["distinct_dst_ports"] = self._distinct_ports(f["initiator"])
#                 vec = flow_to_vector(f)
#                 done.append((f, vec))
#                 del self.flows[key]
#         return done

"""
nids/flow_manager.py
Agrège les paquets en FLUX bidirectionnels et en extrait les caractéristiques
statistiques consommées par le moteur d'anomalie ML.
Un flux est identifié par la clé canonique (ip_a, port_a, ip_b, port_b, proto).

Thread-safe : update() (thread de capture) et expire() (thread d'expiration)
accèdent aux mêmes structures ; un verrou réentrant protège ces accès pour
éviter l'erreur « deque mutated during iteration ».
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from ml.feature_extraction import flow_to_vector


def _flow_key(pkt):
    a = (pkt.get("src_ip"), pkt.get("src_port") or 0)
    b = (pkt.get("dst_ip"), pkt.get("dst_port") or 0)
    lo, hi = sorted([a, b])
    return (lo[0], lo[1], hi[0], hi[1], pkt.get("protocol"))


class FlowManager:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.flows: dict = {}
        # historique des ports contactés par source (fenêtre 10s) -> feature de scan
        self._src_ports: dict = defaultdict(lambda: deque())
        # verrou réentrant : protège self.flows et self._src_ports contre les
        # accès concurrents des threads de capture et d'expiration
        self._lock = threading.RLock()

    def update(self, pkt: dict):
        ts = pkt.get("ts", time.time())
        key = _flow_key(pkt)
        with self._lock:
            f = self.flows.get(key)
            if f is None:
                f = {"protocol": pkt.get("protocol"), "start": ts, "last": ts,
                     "initiator": pkt.get("src_ip"),
                     "dst_port": pkt.get("dst_port") or 0,
                     "fwd_packets": 0, "bwd_packets": 0,
                     "fwd_bytes": 0, "bwd_bytes": 0,
                     "syn_count": 0, "rst_count": 0, "ack_count": 0}
                self.flows[key] = f
            f["last"] = ts
            forward = pkt.get("src_ip") == f["initiator"]
            plen = pkt.get("payload_len", 0) + 40
            if forward:
                f["fwd_packets"] += 1
                f["fwd_bytes"] += plen
            else:
                f["bwd_packets"] += 1
                f["bwd_bytes"] += plen
            flags = pkt.get("flags", "")
            if "S" in flags and "A" not in flags:
                f["syn_count"] += 1
            if "R" in flags:
                f["rst_count"] += 1
            if "A" in flags:
                f["ack_count"] += 1

            # feature de dispersion de ports (indice de scan)
            src = pkt.get("src_ip")
            dq = self._src_ports[src]
            dq.append((ts, pkt.get("dst_port")))
            while dq and ts - dq[0][0] > 10:
                dq.popleft()

    def _distinct_ports(self, src) -> int:
        # itère sur une COPIE figée de la deque (évite la mutation concurrente)
        with self._lock:
            return len({p for _, p in list(self._src_ports.get(src, []))})

    def expire(self, now: float | None = None):
        """Renvoie la liste des (flux, vecteur_features) clôturés (inactifs)."""
        now = now or time.time()
        done = []
        with self._lock:
            for key in list(self.flows.keys()):
                f = self.flows[key]
                if now - f["last"] > self.timeout:
                    f["duration"] = f["last"] - f["start"]
                    f["distinct_dst_ports"] = self._distinct_ports(f["initiator"])
                    vec = flow_to_vector(f)
                    done.append((f, vec))
                    del self.flows[key]
        return done