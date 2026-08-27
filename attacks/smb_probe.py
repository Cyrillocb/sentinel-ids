"""
attacks/smb_probe.py — usage SMBv1 et motif d'exploitation EternalBlue simulés.
Usage : sudo python -m attacks.smb_probe 192.168.56.20 [--exploit]
Déclenche SID-1009 (SMB1-Usage) ou, avec --exploit, SID-1010 (SMB-Exploit /
MS17-010). Le paquet est forgé directement (couche 3) : aucun serveur SMB réel
n'est nécessaire côté cible, seul l'octet observé sur le fil compte pour la
détection par signature.
"""
import sys
from scapy.all import IP, TCP, Raw, send, conf

conf.verb = 0

_SMB1_HEADER = b"\xffSMB\x72\x00\x00\x00\x00\x18\x01\x00"          # Negotiate Protocol
_SMB1_TRANS2 = b"\xffSMB\x32\x00\x00\x00\x00\x18\x01\x00"          # Trans2 (EternalBlue)


def probe(target, exploit=False, port=445):
    payload = _SMB1_TRANS2 if exploit else _SMB1_HEADER
    label = "Trans2 (EternalBlue)" if exploit else "Negotiate Protocol (SMBv1)"
    print(f"[smb] envoi d'un en-tête SMB1 {label} vers {target}:{port}...")
    pkt = IP(dst=target) / TCP(dport=port, flags="PA") / Raw(load=payload)
    send(pkt)
    print("[smb] terminé")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.20"
    exploit = "--exploit" in sys.argv[2:]
    probe(target, exploit)
