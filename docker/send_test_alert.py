#!/usr/bin/env python3
"""Injecte des alertes de démonstration dans le manager pour vérifier le
temps réel du dashboard sans lancer d'attaques. Usage : python send_test_alert.py"""
import time, random, requests
BASE = "https://localhost:8000/api/ingest"
DEMO = [
 {"source":"NIDS","sensor_id":"nids-01","method":"signature","category":"PortScan",
  "severity":"high","message":"Balayage de ports détecté","src_ip":"192.168.56.40",
  "dst_ip":"192.168.56.10","signature_id":"SID-1001"},
 {"source":"HIDS","sensor_id":"hids-ubuntu","method":"signature","category":"BruteForce-SSH",
  "severity":"high","message":"9 échecs SSH","src_ip":"192.168.56.40","signature_id":"SID-3002"},
 {"source":"NIDS","sensor_id":"nids-01","method":"signature","category":"SYN-Flood",
  "severity":"critical","message":"Inondation SYN","src_ip":"192.168.56.40",
  "dst_ip":"192.168.56.30","dst_port":80,"signature_id":"SID-1002"},
]
print("Envoi d'alertes de test vers", BASE, "(Ctrl+C pour arrêter)")
while True:
    a = random.choice(DEMO)
    try: requests.post(BASE, json=a, timeout=2, verify=False); print("envoyé:", a["category"])
    except Exception as e: print("erreur:", e)
    time.sleep(1.5)
