"""
hids/log_monitor.py
Surveillance des JOURNAUX D'AUTHENTIFICATION pour détecter les attaques par
force brute côté hôte (mascarade / accès non autorisé). Lit /var/log/auth.log
(Linux) en continu ; l'équivalent Windows (journal Security) est fourni par
l'agent PowerShell hids/win_agent.ps1.
"""
from __future__ import annotations

import os
import re
import time
from collections import defaultdict, deque

from core.models import Alert, Method, Severity, Source

_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
_ACCEPT = re.compile(r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)")


class AuthLogMonitor:
    def __init__(self, config: dict, sensor_id: str):
        acfg = config["hids"]["auth_log"]
        self.enabled = acfg.get("enabled", True)
        self.path = acfg.get("path", "/var/log/auth.log")
        self.threshold = acfg.get("brute_force_threshold", 5)
        self.window = acfg.get("window_sec", 60)
        self.sensor_id = sensor_id
        self._fails: dict = defaultdict(lambda: deque())
        self._pos = 0
        self._cooldown: dict = {}

    def _new_lines(self) -> list[str]:
        if not os.path.exists(self.path):
            return []
        try:
            with open(self.path, "r", errors="ignore") as f:
                f.seek(self._pos)
                lines = f.readlines()
                self._pos = f.tell()
            return lines
        except PermissionError:
            return []

    def scan(self) -> list[Alert]:
        if not self.enabled:
            return []
        alerts = []
        now = time.time()
        for line in self._new_lines():
            m = _FAIL.search(line)
            if m:
                user, ip = m.group(1), m.group(2)
                dq = self._fails[ip]
                dq.append(now)
                while dq and now - dq[0] > self.window:
                    dq.popleft()
                if len(dq) >= self.threshold and now - self._cooldown.get(ip, 0) > 30:
                    self._cooldown[ip] = now
                    alerts.append(Alert(
                        source=Source.HIDS, sensor_id=self.sensor_id,
                        method=Method.SIGNATURE, category="BruteForce-SSH",
                        severity=Severity.HIGH,
                        message=(f"Force brute SSH : {len(dq)} échecs depuis {ip} "
                                 f"(cible user='{user}') en {self.window}s"),
                        src_ip=ip, signature_id="SID-3002", confidence=0.95,
                        context={"failures": len(dq), "user": user}))
            elif _ACCEPT.search(line):
                m2 = _ACCEPT.search(line)
                ip = m2.group(2)
                if len(self._fails.get(ip, [])) >= self.threshold:
                    alerts.append(Alert(
                        source=Source.HIDS, sensor_id=self.sensor_id,
                        method=Method.CORRELATION, category="BruteForce-Success",
                        severity=Severity.CRITICAL,
                        message=(f"Connexion RÉUSSIE depuis {ip} après une série "
                                 f"d'échecs — compromission probable (user="
                                 f"{m2.group(1)})"),
                        src_ip=ip, signature_id="SID-3003", confidence=0.9))
        return alerts
