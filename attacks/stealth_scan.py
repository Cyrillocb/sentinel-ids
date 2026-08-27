"""
attacks/stealth_scan.py — scans furtifs TCP (FIN / NULL / XMAS) contre une cible.
Usage : sudo python -m attacks.stealth_scan 192.168.56.20 [fin|null|xmas]
Déclenche SID-1006 (Stealth-Scan) : seuil par défaut 10 ports distincts / 5s.
Ces scans n'ouvrent jamais de vraie connexion (pas de SYN) — c'est justement
ce qui les rend "furtifs" face à un pare-feu à états, mais pas face à ce
détecteur qui inspecte les combinaisons de drapeaux TCP.
"""
import sys
from scapy.all import IP, TCP, send, conf

conf.verb = 0

_FLAGS = {"fin": "F", "null": "", "xmas": "FPU"}


def scan(target, kind="fin", ports=range(1, 30)):
    flags = _FLAGS.get(kind, "F")
    ports = list(ports)
    print(f"[stealth-scan] {kind.upper()} scan de {target} sur {len(ports)} ports...")
    for p in ports:
        send(IP(dst=target) / TCP(dport=p, flags=flags))
    print("[stealth-scan] terminé")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.20"
    kind = sys.argv[2] if len(sys.argv) > 2 else "fin"
    scan(target, kind)
