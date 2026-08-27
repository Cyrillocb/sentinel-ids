"""
manager/correlator.py
CORRÉLATEUR du manager : fusionne les alertes provenant du NIDS et des HIDS pour
(1) réduire les faux positifs par recoupement multi-sources et
(2) élever la gravité quand plusieurs capteurs concordent sur une même source.

Règle centrale (méta-alerte) : si, pour une même IP source, le NIDS ET un HIDS
lèvent une alerte dans une fenêtre courte, la menace est jugée confirmée
(corrélation inter-couches) → gravité 'critical'.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque

from core.models import Alert, Method, Severity, Source


class Correlator:
    def __init__(self, window_sec: float = 30.0):
        self.window = window_sec
        # historique récent par IP source : liste de (ts, source, category)
        self._by_src: dict = defaultdict(lambda: deque())
        self._meta_cooldown: dict = {}

    def process(self, alert: Alert) -> list[Alert]:
        """Renvoie l'alerte d'origine + éventuellement une méta-alerte corrélée."""
        out = [alert]
        src = alert.src_ip
        now = time.time()
        if not src:
            return out

        dq = self._by_src[src]
        dq.append((now, alert.source, alert.category))
        while dq and now - dq[0][0] > self.window:
            dq.popleft()

        sources = {s for _, s, _ in dq}
        cats = {c for _, _, c in dq}
        # Corrélation inter-couches NIDS + HIDS sur la même source
        if Source.NIDS in sources and Source.HIDS in sources:
            if now - self._meta_cooldown.get(src, 0) > self.window:
                self._meta_cooldown[src] = now
                out.append(Alert(
                    source=Source.NIDS, sensor_id="correlator",
                    method=Method.CORRELATION, category="Multi-Stage-Attack",
                    severity=Severity.CRITICAL,
                    message=(f"Attaque confirmée par recoupement NIDS+HIDS sur {src} — "
                             f"catégories : {', '.join(sorted(cats))}"),
                    src_ip=src, confidence=0.98,
                    context={"correlated_categories": sorted(cats),
                             "sources": sorted(s.value for s in sources)}))
        return out
