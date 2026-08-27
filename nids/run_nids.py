"""
nids/run_nids.py
Point d'entrée du NIDS. Orchestre : Capteur -> (Signature + Anomalie) -> Manager.
Exécution :  sudo -E python -m nids.run_nids
"""
from __future__ import annotations

import queue
import threading
import time

import requests

from core.config_loader import load_config
from nids.sensor import PacketSensor
from nids.signature_engine import SignatureEngine
from nids.anomaly_engine import AnomalyEngine
from nids.flow_manager import FlowManager


class NIDS:
    def __init__(self, config: dict):
        self.cfg = config
        ncfg = config["nids"]
        self.sensor_id = ncfg["sensor_id"]
        self.manager_url = ncfg["manager_url"]
        self.manager_ca = ncfg.get("manager_ca", False)
        _key = config.get("manager", {}).get("sensor_key")
        self._headers = {"X-Sensor-Key": _key} if _key else {}
        self.sig = SignatureEngine(config, "config/signatures.rules", self.sensor_id)
        self.anom = AnomalyEngine(config, self.sensor_id)
        self.flows = FlowManager(ncfg.get("flow_timeout", 15))
        self.q: queue.Queue = queue.Queue(maxsize=10000)
        self._running = True

    # --- envoi d'alerte au manager (fire-and-forget) ---
    def _send(self, alert):
        try:
            requests.post(self.manager_url, json=alert.to_dict(),
                          headers=self._headers, timeout=2, verify=self.manager_ca)
        except Exception:
            pass
        print(f"[ALERTE][{alert.severity.value.upper()}] {alert.category} :: "
              f"{alert.message}")

    def _on_packet(self, pkt: dict):
        self.q.put(pkt)

    def _worker(self):
        while self._running:
            try:
                pkt = self.q.get(timeout=1)
            except queue.Empty:
                continue
            for a in self.sig.inspect(pkt):     # moteur signature (temps réel)
                self._send(a)
            self.flows.update(pkt)              # agrégation pour l'anomalie

    def _flow_expiry_loop(self):
        while self._running:
            time.sleep(2)
            for flow, vec in self.flows.expire():
                a = self.anom.analyze(flow, vec)   # moteur anomalie (par flux)
                if a:
                    self._send(a)

    def start(self):
        threading.Thread(target=self._worker, daemon=True).start()
        threading.Thread(target=self._flow_expiry_loop, daemon=True).start()
        sensor = PacketSensor(self.cfg["nids"]["interface"],
                              self.cfg["nids"]["bpf_filter"])
        print(f"[nids] démarré (sensor_id={self.sensor_id}) -> {self.manager_url}")
        sensor.start(self._on_packet)


if __name__ == "__main__":
    NIDS(load_config()).start()
