"""
hids/file_integrity.py
Vérification d'INTÉGRITÉ DES FICHIERS (FIM) : calcule une empreinte SHA-256 des
fichiers sensibles, mémorise une baseline, et alerte à chaque modification,
création ou suppression — pilier du HIDS (détection de rootkits, altération de
/etc/passwd, /etc/shadow, sshd_config, crontab...).
"""
from __future__ import annotations

import hashlib
import json
import os

from core.models import Alert, Method, Severity, Source


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (FileNotFoundError, PermissionError):
        return None


class FileIntegrityMonitor:
    def __init__(self, config: dict, sensor_id: str):
        fcfg = config["hids"]["file_integrity"]
        self.enabled = fcfg.get("enabled", True)
        self.watch = fcfg.get("watch", [])
        self.baseline_path = fcfg.get("baseline_path", "hids_baseline.json")
        self.sensor_id = sensor_id
        self.baseline = self._load_baseline()

    def _load_baseline(self) -> dict:
        if os.path.exists(self.baseline_path):
            with open(self.baseline_path, "r", encoding="utf-8") as f:
                return json.load(f)
        base = {p: _sha256(p) for p in self.watch}
        with open(self.baseline_path, "w", encoding="utf-8") as f:
            json.dump(base, f, indent=2)
        print(f"[fim] baseline créée pour {len(base)} fichiers")
        return base

    def _mk(self, msg, path, sev=Severity.HIGH) -> Alert:
        return Alert(source=Source.HIDS, sensor_id=self.sensor_id,
                     method=Method.SIGNATURE, category="FileIntegrity",
                     severity=sev, message=msg, signature_id="SID-3001",
                     confidence=1.0, context={"path": path})

    def scan(self) -> list[Alert]:
        if not self.enabled:
            return []
        alerts = []
        for path in self.watch:
            current = _sha256(path)
            known = self.baseline.get(path)
            if known and current is None:
                alerts.append(self._mk(
                    f"Fichier surveillé SUPPRIMÉ : {path}", path, Severity.CRITICAL))
                self.baseline[path] = None
            elif known is None and current is not None:
                alerts.append(self._mk(
                    f"Nouveau fichier surveillé CRÉÉ : {path}", path, Severity.MEDIUM))
                self.baseline[path] = current
            elif current and known and current != known:
                alerts.append(self._mk(
                    f"Fichier sensible MODIFIÉ : {path} (empreinte SHA-256 changée)",
                    path, Severity.HIGH))
                self.baseline[path] = current
        return alerts
