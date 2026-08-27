#!/usr/bin/env bash
# run.sh — lance le manager (+ entraîne le modèle si absent). VM IDS uniquement.
set -e
cd "$(dirname "$0")"
if [ ! -f models/anomaly_rf.joblib ]; then
  echo "[run] modèle d'anomalie absent -> entraînement..."
  python3 -m ml.train
fi
echo "[run] démarrage du manager sur :8000"
python3 -m manager.server
