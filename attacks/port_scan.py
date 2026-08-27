"""
attacks/port_scan.py — balayage de ports TCP (SYN scan) contre une cible.
Usage : sudo python attacks/port_scan.py 192.168.56.20
Déclenche le détecteur SID-1001 (PortScan) du NIDS.
"""
import sys
from scapy.all import IP, TCP, sr1, conf

conf.verb = 0


def scan(target, ports=range(1, 1025)):
    print(f"[scan] SYN scan de {target} sur {len(list(ports))} ports...")
    open_ports = []
    for p in ports:
        r = sr1(IP(dst=target) / TCP(dport=p, flags="S"), timeout=0.3)
        if r and r.haslayer(TCP) and r[TCP].flags == 0x12:   # SYN-ACK
            open_ports.append(p)
    print("[scan] ports ouverts :", open_ports)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.20"
    scan(target, range(1, 200))
