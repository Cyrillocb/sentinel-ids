"""
nids/anomaly_engine.py
Moteur de détection PAR ANOMALIE fondé sur des modèles ML entraînés hors-ligne
(ml/train.py). Reçoit un vecteur de features de flux et rend un verdict.
Deux couches successives :
  1. Modèle supervisé (RandomForest ou XGBoost, choisi via config.yaml) :
     prédit une classe d'attaque connue + probabilité.
  2. Autoencodeur (non supervisé) : si la couche 1 ne détecte rien
     (verdict "Normal" ou confiance insuffisante), on vérifie quand même
     l'erreur de reconstruction. Un flux jamais vu à l'entraînement
     (ex. ICMP-Flood, absent du dataset IDS 2025) peut ainsi être signalé
     comme anomalie "inconnue" même sans étiquette dédiée.
"""
from __future__ import annotations

import os
import joblib
import numpy as np

from core.models import Alert, Method, Severity, Source
from ml.feature_extraction import CLASSES

_SEV = {"PortScan": Severity.HIGH, "SYN-Flood": Severity.CRITICAL,
        "ICMP-Flood": Severity.HIGH, "BruteForce": Severity.HIGH}


class AnomalyEngine:
    def __init__(self, config: dict, sensor_id: str = "nids-01"):
        acfg = config["nids"]["anomaly"]
        self.enabled = acfg.get("enabled", True)
        self.threshold = acfg.get("threshold", 0.55)
        self.sensor_id = sensor_id
        self.model = None
        self.scaler = None
        if self.enabled and os.path.exists(acfg["model_path"]):
            self.model = joblib.load(acfg["model_path"])
            if os.path.exists(acfg["scaler_path"]):
                self.scaler = joblib.load(acfg["scaler_path"])
        elif self.enabled:
            print(f"[anomaly] Modèle introuvable ({acfg['model_path']}). "
                  f"Lance d'abord : python -m ml.train")

        # --- Autoencodeur (couche 2, optionnelle) ---
        ae_cfg = acfg.get("autoencoder", {})
        self.ae_enabled = ae_cfg.get("enabled", False)
        self.ae_model = None
        self.ae_threshold = None
        ae_path = ae_cfg.get("model_path", "models/autoencoder.joblib")
        if self.ae_enabled and os.path.exists(ae_path):
            artifact = joblib.load(ae_path)
            self.ae_model = artifact["model"]
            self.ae_threshold = artifact["threshold"]
            print(f"[anomaly] Autoencodeur chargé (seuil={self.ae_threshold:.4f})")
        elif self.ae_enabled:
            print(f"[anomaly] Autoencodeur introuvable ({ae_path}). "
                  f"Lance d'abord : python -m ml.train")

    def analyze(self, flow: dict, vec: list[float]) -> Alert | None:
        if not self.model:
            return None
        X = [vec]
        if self.scaler is not None:
            X = self.scaler.transform(X)
        proba = self.model.predict_proba(X)[0]
        pred_idx = int(proba.argmax())
        pred = self.model.classes_[pred_idx]
        conf = float(proba[pred_idx])

        if pred != "Normal" and conf >= self.threshold:
            sev = _SEV.get(pred, Severity.MEDIUM)
            return Alert(
                source=Source.NIDS, sensor_id=self.sensor_id, method=Method.ANOMALY,
                category=f"Anomalie/{pred}", severity=sev,
                message=(f"Flux anormal classé « {pred} » (score={conf:.2f}) "
                         f"{flow.get('initiator')} -> port {flow.get('dst_port')}"),
                src_ip=flow.get("initiator"), dst_port=flow.get("dst_port"),
                protocol=flow.get("protocol"), anomaly_score=conf, confidence=conf,
                context={"proba": {c: round(float(p), 3)
                                   for c, p in zip(self.model.classes_, proba)}})

        # Couche 2 : le modèle supervisé n'a rien classé -> vérifier
        # l'autoencodeur pour capter un flux inconnu/non labellisé.
        if self.ae_model is not None:
            error = float(np.mean((X - self.ae_model.predict(X)) ** 2))
            if error > self.ae_threshold:
                score = min(1.0, error / (self.ae_threshold * 2))
                return Alert(
                    source=Source.NIDS, sensor_id=self.sensor_id,
                    method=Method.ANOMALY, category="Anomalie/Inconnue",
                    severity=Severity.MEDIUM,
                    message=(f"Flux hors-profil (erreur reconstruction="
                             f"{error:.4f}, seuil={self.ae_threshold:.4f}) "
                             f"{flow.get('initiator')} -> port {flow.get('dst_port')}"),
                    src_ip=flow.get("initiator"), dst_port=flow.get("dst_port"),
                    protocol=flow.get("protocol"), anomaly_score=score,
                    confidence=score,
                    context={"reconstruction_error": round(error, 4),
                             "threshold": round(self.ae_threshold, 4),
                             "layer": "autoencoder"})
        return None
