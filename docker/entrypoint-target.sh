#!/usr/bin/env bash
set -e
cd /app

# journalisation (pour que /var/log/auth.log existe et soit alimenté)
rsyslogd || service rsyslog start || true
sleep 1
# serveur SSH (cible des attaques par force brute)
/usr/sbin/sshd

# mini serveur HTTP en clair (cible des attaques applicatives : SQLi, XSS, LFI...)
# sert un dossier statique dédié pour ne pas exposer le code de l'agent
mkdir -p /var/www/target
cp -n /app/docker/target_webroot/index.html /var/www/target/index.html 2>/dev/null || true
(cd /var/www/target && python3 -m http.server 80 &)

echo "[cible] sshd + serveur HTTP (80) + rsyslog actifs ; démarrage de l'agent HIDS -> manager"
exec python -m hids.run_hids
