"""
attacks/udp_scan.py — balayage de ports UDP contre une cible.
Usage : sudo python -m attacks.udp_scan 192.168.56.20
Déclenche SID-1007 (UDP-Scan) : seuil par défaut 15 ports distincts / 5s.
"""
import sys
from scapy.all import IP, UDP, send, conf

conf.verb = 0


def scan(target, ports=range(1, 40)):
    ports = list(ports)
    print(f"[udp-scan] balayage UDP de {target} sur {len(ports)} ports...")
    for p in ports:
        send(IP(dst=target) / UDP(dport=p) / b"probe")
    print("[udp-scan] terminé")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.20"
    scan(target)
