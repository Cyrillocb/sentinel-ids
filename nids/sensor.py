"""
nids/sensor.py
CAPTEUR réseau : sniffe l'interface reliée au LAN-TP et normalise chaque paquet
en dictionnaire exploitable par les analyseurs (signature + anomalie).
Utilise scapy comme simple bibliothèque de manipulation de paquets — ce n'est PAS
un moteur de détection (toute la logique de détection est écrite dans ce projet).
"""
from __future__ import annotations

import time
from typing import Callable

try:
    from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, ARP, Raw
    _SCAPY = True
except Exception:                       # scapy absent : mode dégradé (tests)
    _SCAPY = False


_TCP_FLAGS = [("F", 0x01), ("S", 0x02), ("R", 0x04),
              ("P", 0x08), ("A", 0x10), ("U", 0x20)]


def _decode_flags(flags: int) -> str:
    return "".join(ch for ch, bit in _TCP_FLAGS if flags & bit)


def normalize(scapy_pkt) -> dict | None:
    """Transforme un paquet scapy en dict normalisé, ou None si non pertinent."""
    ts = time.time()
    pkt = {"ts": ts, "payload_len": 0, "payload": b""}

    if ARP in scapy_pkt:
        arp = scapy_pkt[ARP]
        pkt.update({"protocol": "ARP", "arp_op": int(arp.op),
                    "arp_src_ip": arp.psrc, "arp_src_mac": arp.hwsrc,
                    "src_ip": arp.psrc, "dst_ip": arp.pdst})
        return pkt

    if IP not in scapy_pkt:
        return None
    ip = scapy_pkt[IP]
    pkt["src_ip"] = ip.src
    pkt["dst_ip"] = ip.dst

    if TCP in scapy_pkt:
        tcp = scapy_pkt[TCP]
        pkt.update({"protocol": "TCP", "src_port": int(tcp.sport),
                    "dst_port": int(tcp.dport), "flags": _decode_flags(int(tcp.flags))})
    elif UDP in scapy_pkt:
        udp = scapy_pkt[UDP]
        pkt.update({"protocol": "UDP", "src_port": int(udp.sport),
                    "dst_port": int(udp.dport), "flags": ""})
    elif ICMP in scapy_pkt:
        pkt.update({"protocol": "ICMP", "flags": ""})
    else:
        return None

    if Raw in scapy_pkt:
        data = bytes(scapy_pkt[Raw].load)
        pkt["payload"] = data
        pkt["payload_len"] = len(data)
    return pkt


class PacketSensor:
    def __init__(self, interface: str, bpf_filter: str = "ip or arp"):
        self.interface = interface
        self.bpf_filter = bpf_filter

    def start(self, on_packet: Callable[[dict], None]):
        if not _SCAPY:
            raise RuntimeError(
                "scapy n'est pas installé. Installe : pip install scapy, "
                "puis lance le NIDS avec les privilèges root (sudo).")

        def _cb(sp):
            try:
                p = normalize(sp)
                if p:
                    on_packet(p)
            except Exception as e:      # un paquet malformé ne doit pas tuer le capteur
                print("[sensor] paquet ignoré:", e)

        print(f"[sensor] capture sur {self.interface} (filtre='{self.bpf_filter}')")
        sniff(iface=self.interface, filter=self.bpf_filter, prn=_cb, store=False)
