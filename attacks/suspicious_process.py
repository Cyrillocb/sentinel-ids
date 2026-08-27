"""
attacks/suspicious_process.py — lancement d'un processus offensif nommé, et
simulation de forte consommation CPU. S'exécute SUR la cible elle-même
(action post-compromission) :
    docker exec target-ubuntu python -m attacks.suspicious_process
    docker exec target-ubuntu python -m attacks.suspicious_process --cpu

Déclenche SID-3004 (Suspicious-Process, HIDS) en faisant tourner un binaire
sous l'un des noms de la liste config.yaml: hids.process_monitor.suspicious_names
(nc, ncat, socat, nmap, hydra, mimikatz, meterpreter) — ou l'alerte High-CPU
avec --cpu (charge mono-coeur soutenue).
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

DEFAULT_NAME = "nc"


def spawn_named(name=DEFAULT_NAME, duration=6):
    """Copie un binaire inoffensif (sleep) sous le nom surveillé et l'exécute,
    pour que psutil voie un processus dont le nom correspond exactement."""
    real = shutil.which("sleep") or "/bin/sleep"
    fake = f"/tmp/{name}"
    shutil.copy(real, fake)
    os.chmod(fake, 0o755)
    print(f"[suspicious-process] lancement de '{name}' (pid visible {duration}s)...")
    p = subprocess.Popen([fake, str(duration)])
    p.wait()
    os.remove(fake)
    print("[suspicious-process] terminé")


def burn_cpu(duration=8):
    print(f"[suspicious-process] charge CPU soutenue pendant {duration}s...")
    end = time.time() + duration
    x = 0
    while time.time() < end:
        x = (x * 1000003 + 1) % 999999937
    print("[suspicious-process] terminé")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("name", nargs="?", default=DEFAULT_NAME,
                     help="nom du binaire surveillé à simuler (nc, hydra, mimikatz...)")
    ap.add_argument("--cpu", action="store_true", help="simuler une charge CPU forte")
    args = ap.parse_args()

    if args.cpu:
        burn_cpu()
    else:
        spawn_named(args.name)
