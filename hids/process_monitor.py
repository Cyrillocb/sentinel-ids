"""
hids/process_monitor.py
Surveillance des PROCESSUS de l'hôte : détecte le lancement d'outils offensifs
(nmap, hydra, nc, mimikatz...) et les processus à forte consommation CPU
(cryptomineurs, DoS local). Utilise psutil.
"""
from __future__ import annotations

from core.models import Alert, Method, Severity, Source

try:
    import psutil
    _PS = True
except Exception:
    _PS = False


class ProcessMonitor:
    def __init__(self, config: dict, sensor_id: str):
        pcfg = config["hids"]["process_monitor"]
        self.enabled = pcfg.get("enabled", True)
        self.suspicious = set(n.lower() for n in pcfg.get("suspicious_names", []))
        self.cpu_alert = pcfg.get("cpu_alert_pct", 90)
        self.sensor_id = sensor_id
        self._seen: set = set()

    def scan(self) -> list[Alert]:
        if not self.enabled or not _PS:
            return []
        alerts = []
        for p in psutil.process_iter(["pid", "name", "cpu_percent", "username"]):
            try:
                name = (p.info["name"] or "").lower()
                pid = p.info["pid"]
                if name in self.suspicious and pid not in self._seen:
                    self._seen.add(pid)
                    alerts.append(Alert(
                        source=Source.HIDS, sensor_id=self.sensor_id,
                        method=Method.SIGNATURE, category="Suspicious-Process",
                        severity=Severity.HIGH,
                        message=(f"Processus offensif détecté : '{name}' (pid={pid}, "
                                 f"user={p.info.get('username')})"),
                        signature_id="SID-3004", confidence=0.85,
                        context={"pid": pid, "name": name}))
                cpu = p.info.get("cpu_percent") or 0
                if cpu >= self.cpu_alert and pid not in self._seen:
                    self._seen.add(pid)
                    alerts.append(Alert(
                        source=Source.HIDS, sensor_id=self.sensor_id,
                        method=Method.ANOMALY, category="High-CPU",
                        severity=Severity.MEDIUM,
                        message=f"Processus '{name}' à {cpu:.0f}% CPU (pid={pid})",
                        anomaly_score=cpu / 100, confidence=0.6,
                        context={"pid": pid, "cpu": cpu}))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return alerts
