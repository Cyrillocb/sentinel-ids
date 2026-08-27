#!/usr/bin/env bash
set -e
cd /app
export IDS_CONFIG=${IDS_CONFIG:-/app/docker/config.docker.yaml}

# Entraîne le modèle d'anomalie s'il n'est pas déjà présent (il l'est en général)
if [ ! -f models/anomaly_rf.joblib ]; then
  echo "[ids] modèle d'anomalie absent -> entraînement..."
  python -m ml.train || echo "[ids] (entraînement ignoré)"
fi

echo "[ids] manager (:8000) + dashboard en arrière-plan"
python -m manager.server &

# mini serveur HTTP en clair (:8081), pour démontrer les signatures de contenu
# (SQLi, XSS...) : le manager (:8000) est en TLS et n'est plus exploitable pour
# ces démos. Le trafic vers ce port reste local à ce conteneur donc visible du
# capteur NIDS quelle que soit la commutation du pont Docker.
mkdir -p /var/www/ids-demo
cp -n docker/target_webroot/ids_index.html /var/www/ids-demo/index.html || true
(cd /var/www/ids-demo && python3 -m http.server 8081 &)

sleep 3

echo "[ids] démarrage du NIDS sur eth0"
exec python -m nids.run_nids
