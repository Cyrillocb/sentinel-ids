"""
hids/agent.py
AGENT HIDS : orchestre les trois moniteurs (intégrité fichiers, logs auth,
processus) selon un cycle de sondage, et transmet les alertes au manager.
"""
from __future__ import annotations

import platform
import socket
import time

import requests

from hids.file_integrity import FileIntegrityMonitor
from hids.log_monitor import AuthLogMonitor
from hids.process_monitor import ProcessMonitor


class HIDSAgent:
    def __init__(self, config: dict):
        self.cfg = config
        self.sensor_id = f"hids-{socket.gethostname()}"
        self.manager_url = config["hids"]["manager_url"]
        self.manager_ca = config["hids"].get("manager_ca", False)
        _key = config.get("manager", {}).get("sensor_key")
        self._headers = {"X-Sensor-Key": _key} if _key else {}
        self.poll = config["hids"].get("poll_interval", 3)
        self.monitors = [
            FileIntegrityMonitor(config, self.sensor_id),
            AuthLogMonitor(config, self.sensor_id),
            ProcessMonitor(config, self.sensor_id),
        ]

    def _send(self, alert):
        try:
            requests.post(self.manager_url, json=alert.to_dict(),
                          headers=self._headers, timeout=2, verify=self.manager_ca)
        except Exception:
            pass
        print(f"[HIDS][{alert.severity.value.upper()}] {alert.category} :: "
              f"{alert.message}")

    def run(self):
        print(f"[hids] agent démarré sur {platform.node()} "
              f"({platform.system()}) -> {self.manager_url}")
        while True:
            for m in self.monitors:
                for a in m.scan():
                    self._send(a)
            time.sleep(self.poll)
