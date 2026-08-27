"""
nids/signature_engine.py
Moteur de détection PAR SIGNATURE (misuse detection) — implémentation maison.
Aucun moteur externe (Snort/Suricata) : tout est écrit ici.

Deux familles de règles :
  1. Détecteurs "stateful" à fenêtre glissante (scan, floods, brute force, ARP spoof)
  2. Signatures de contenu "payload" (recherche de motifs d'octets)

Chaque détection produit un objet Alert.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Optional

from core.models import Alert, Method, Severity, Source

_SEV = {"info": Severity.INFO, "low": Severity.LOW, "medium": Severity.MEDIUM,
        "high": Severity.HIGH, "critical": Severity.CRITICAL}


class _SlidingWindow:
    """Compteur d'événements sur une fenêtre temporelle glissante."""
    def __init__(self, window_sec: float):
        self.window = window_sec
        self.events: deque[float] = deque()

    def add(self, ts: float) -> None:
        self.events.append(ts)
        self._trim(ts)

    def _trim(self, ts: float) -> None:
        while self.events and ts - self.events[0] > self.window:
            self.events.popleft()

    def count(self) -> int:
        return len(self.events)


class SignatureEngine:
    def __init__(self, config: dict, rules_path: str, sensor_id: str = "nids-01"):
        self.cfg = config["nids"]["signatures"]
        self.sensor_id = sensor_id
        self.payload_rules = self._load_payload_rules(rules_path)

        # États des détecteurs stateful
        self._scan_ports: dict[str, dict] = defaultdict(
            lambda: {"win": _SlidingWindow(self.cfg["port_scan"]["window_sec"]),
                     "ports": set(), "last": 0.0})
        self._syn: dict[tuple, _SlidingWindow] = defaultdict(
            lambda: _SlidingWindow(self.cfg["syn_flood"]["window_sec"]))
        self._icmp: dict[str, _SlidingWindow] = defaultdict(
            lambda: _SlidingWindow(self.cfg["icmp_flood"]["window_sec"]))
        self._brute: dict[tuple, _SlidingWindow] = defaultdict(
            lambda: _SlidingWindow(self.cfg["brute_force"]["window_sec"]))
        _sc = self.cfg.get("stealth_scan", {}).get("window_sec", 5)
        _us = self.cfg.get("udp_scan", {}).get("window_sec", 5)
        _uf = self.cfg.get("udp_flood", {}).get("window_sec", 3)
        self._stealth: dict[str, dict] = defaultdict(
            lambda: {"win": _SlidingWindow(_sc), "ports": set()})
        self._udp_scan_st: dict[str, dict] = defaultdict(
            lambda: {"win": _SlidingWindow(_us), "ports": set()})
        self._udp_flood: dict[str, _SlidingWindow] = defaultdict(
            lambda: _SlidingWindow(_uf))
        _dt = self.cfg.get("dns_tunnel", {}).get("window_sec", 10)
        self._dns: dict[str, _SlidingWindow] = defaultdict(
            lambda: _SlidingWindow(_dt))
        self._arp_table: dict[str, str] = {}          # ip -> mac observée
        self._alert_cooldown: dict[str, float] = {}   # anti-spam d'alertes

    # ------------------------------------------------------------------ #
    def _load_payload_rules(self, path: str) -> list[dict]:
        rules = []
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    raw = line.split("|")
                    if len(raw) < 5:
                        continue
                    sid, cat, sev = raw[0].strip(), raw[1].strip(), raw[2].strip()
                    msg = raw[-1].strip()
                    cond = "|".join(raw[3:-1]).strip()   # tolère les '|' dans le motif
                    if cond.startswith("payload:"):
                        pat = cond[len("payload:"):]
                        rules.append({"sid": sid, "cat": cat, "sev": sev,
                                      "pattern": pat.lower(), "raw": pat, "msg": msg})
        except FileNotFoundError:
            pass
        return rules

    def _cooldown_ok(self, key: str, ts: float, cooldown: float = 5.0) -> bool:
        if ts - self._alert_cooldown.get(key, 0) < cooldown:
            return False
        self._alert_cooldown[key] = ts
        return True

    def _sig(self, name, key, default):
        return self.cfg.get(name, {}).get(key, default)

    def _mk(self, sid, cat, sev, msg, **kw) -> Alert:
        return Alert(source=Source.NIDS, sensor_id=self.sensor_id,
                     method=Method.SIGNATURE, category=cat, severity=_SEV[sev],
                     message=msg, signature_id=f"SID-{sid}", **kw)

    # ------------------------------------------------------------------ #
    def inspect(self, pkt: dict) -> list[Alert]:
        """Analyse un paquet normalisé (dict) et renvoie 0..n alertes."""
        alerts: list[Alert] = []
        ts = pkt.get("ts", time.time())
        proto = pkt.get("protocol")

        if proto == "ARP":
            a = self._check_arp(pkt, ts)
            if a:
                alerts.append(a)
            return alerts

        # Payload matching (HTTP/TCP)
        payload = pkt.get("payload", b"")
        if payload:
            alerts.extend(self._check_payload(pkt, payload, ts))

        if proto == "TCP":
            alerts.extend(self._check_port_scan(pkt, ts))
            alerts.extend(self._check_stealth_scan(pkt, ts))
            alerts.extend(self._check_syn_flood(pkt, ts))
            alerts.extend(self._check_brute_force(pkt, ts))
            alerts.extend(self._check_smb(pkt, ts))
        elif proto == "ICMP":
            a = self._check_icmp_flood(pkt, ts)
            if a:
                alerts.append(a)
        elif proto == "UDP":
            alerts.extend(self._check_udp_scan(pkt, ts))
            alerts.extend(self._check_udp_flood(pkt, ts))
            alerts.extend(self._check_dns_tunnel(pkt, ts))
        return alerts

    # ------------------------ Détecteurs stateful ---------------------- #
    def _check_port_scan(self, pkt, ts) -> list[Alert]:
        flags = pkt.get("flags", "")
        if "S" not in flags or "A" in flags:          # on suit les SYN sans ACK
            return []
        src = pkt.get("src_ip")
        st = self._scan_ports[src]
        st["win"].add(ts)
        st["ports"].add(pkt.get("dst_port"))
        # ne garder que les ports vus dans la fenêtre : approximation via reset
        if st["win"].count() == 1:
            st["ports"] = {pkt.get("dst_port")}
        thr = self.cfg["port_scan"]["distinct_ports"]
        if len(st["ports"]) >= thr and self._cooldown_ok(f"scan:{src}", ts):
            n = len(st["ports"])
            st["ports"] = set()
            return [self._mk(1001, "PortScan", "high",
                             f"Balayage de ports détecté depuis {src} ({n} ports en "
                             f"{self.cfg['port_scan']['window_sec']}s)",
                             src_ip=src, dst_ip=pkt.get("dst_ip"), protocol="TCP",
                             confidence=0.95, context={"distinct_ports": n})]
        return []

    def _check_syn_flood(self, pkt, ts) -> list[Alert]:
        flags = pkt.get("flags", "")
        if flags != "S":
            return []
        key = (pkt.get("src_ip"), pkt.get("dst_ip"), pkt.get("dst_port"))
        w = self._syn[key]
        w.add(ts)
        thr = self.cfg["syn_flood"]["syn_count"]
        if w.count() >= thr and self._cooldown_ok(f"syn:{key}", ts, 3):
            c = w.count()
            return [self._mk(1002, "SYN-Flood", "critical",
                             f"Inondation SYN (DoS) vers {pkt.get('dst_ip')}:"
                             f"{pkt.get('dst_port')} — {c} SYN/"
                             f"{self.cfg['syn_flood']['window_sec']}s",
                             src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"),
                             dst_port=pkt.get("dst_port"), protocol="TCP",
                             confidence=0.9, context={"syn_rate": c})]
        return []

    def _check_icmp_flood(self, pkt, ts) -> Optional[Alert]:
        dst = pkt.get("dst_ip")
        w = self._icmp[dst]
        w.add(ts)
        thr = self.cfg["icmp_flood"]["icmp_count"]
        if w.count() >= thr and self._cooldown_ok(f"icmp:{dst}", ts, 3):
            c = w.count()
            return self._mk(1003, "ICMP-Flood", "high",
                            f"Inondation ICMP vers {dst} — {c} paquets/"
                            f"{self.cfg['icmp_flood']['window_sec']}s",
                            src_ip=pkt.get("src_ip"), dst_ip=dst, protocol="ICMP",
                            confidence=0.85, context={"icmp_rate": c})
        return None

    def _check_brute_force(self, pkt, ts) -> list[Alert]:
        dport = pkt.get("dst_port")
        if dport not in self.cfg["brute_force"]["ports"]:
            return []
        # Nouvelle connexion = SYN
        if pkt.get("flags") != "S":
            return []
        key = (pkt.get("src_ip"), pkt.get("dst_ip"), dport)
        w = self._brute[key]
        w.add(ts)
        thr = self.cfg["brute_force"]["attempts"]
        if w.count() >= thr and self._cooldown_ok(f"brute:{key}", ts, 10):
            c = w.count()
            return [self._mk(1004, "BruteForce", "high",
                             f"Force brute sur {pkt.get('dst_ip')}:{dport} depuis "
                             f"{pkt.get('src_ip')} — {c} tentatives",
                             src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"),
                             dst_port=dport, protocol="TCP", confidence=0.8,
                             context={"attempts": c})]
        return []

    def _check_stealth_scan(self, pkt, ts) -> list[Alert]:
        """Scans furtifs TCP : NULL (aucun flag), FIN (FIN seul), XMAS (FIN+PSH+URG)."""
        flags = pkt.get("flags", "")
        fset = set(flags)
        if fset & {"S", "A", "R"}:          # trafic normal -> ignoré
            return []
        if flags == "":
            kind = "NULL"
        elif fset == {"F"}:
            kind = "FIN"
        elif {"F", "P", "U"} <= fset:
            kind = "XMAS"
        else:
            return []
        src = pkt.get("src_ip")
        st = self._stealth[src]
        st["win"].add(ts)
        st["ports"].add(pkt.get("dst_port"))
        if st["win"].count() == 1:
            st["ports"] = {pkt.get("dst_port")}
        thr = self._sig("stealth_scan", "distinct_ports", 10)
        if len(st["ports"]) >= thr and self._cooldown_ok(f"stealth:{src}", ts):
            n = len(st["ports"]); st["ports"] = set()
            return [self._mk(1006, "Stealth-Scan", "high",
                             f"Scan furtif {kind} détecté depuis {src} ({n} ports)",
                             src_ip=src, dst_ip=pkt.get("dst_ip"), protocol="TCP",
                             confidence=0.9,
                             context={"scan_type": kind, "distinct_ports": n})]
        return []

    def _check_udp_scan(self, pkt, ts) -> list[Alert]:
        """Balayage de ports UDP : une source contacte de nombreux ports UDP."""
        src = pkt.get("src_ip")
        st = self._udp_scan_st[src]
        st["win"].add(ts)
        st["ports"].add(pkt.get("dst_port"))
        if st["win"].count() == 1:
            st["ports"] = {pkt.get("dst_port")}
        thr = self._sig("udp_scan", "distinct_ports", 15)
        if len(st["ports"]) >= thr and self._cooldown_ok(f"udpscan:{src}", ts):
            n = len(st["ports"]); st["ports"] = set()
            return [self._mk(1007, "UDP-Scan", "high",
                             f"Balayage de ports UDP depuis {src} ({n} ports)",
                             src_ip=src, dst_ip=pkt.get("dst_ip"), protocol="UDP",
                             confidence=0.85, context={"distinct_ports": n})]
        return []

    def _check_udp_flood(self, pkt, ts) -> list[Alert]:
        """Inondation UDP : fort débit de paquets UDP vers une cible (DoS)."""
        dst = pkt.get("dst_ip")
        w = self._udp_flood[dst]
        w.add(ts)
        thr = self._sig("udp_flood", "udp_count", 150)
        if w.count() >= thr and self._cooldown_ok(f"udpflood:{dst}", ts, 3):
            c = w.count()
            return [self._mk(1008, "UDP-Flood", "critical",
                             f"Inondation UDP (DoS) vers {dst} — {c} paquets/"
                             f"{self._sig('udp_flood','window_sec',3)}s",
                             src_ip=pkt.get("src_ip"), dst_ip=dst, protocol="UDP",
                             confidence=0.85, context={"udp_rate": c})]
        return []

    @staticmethod
    def _dns_qname_len(payload: bytes):
        """Longueur du nom de requête DNS et de sa plus longue étiquette."""
        try:
            if len(payload) < 13:
                return 0, 0
            i, total, labels, maxlabel = 12, 0, 0, 0
            while i < len(payload):
                l = payload[i]
                if l == 0 or (l & 0xC0):      # fin, ou pointeur de compression
                    break
                i += 1
                total += l; labels += 1; maxlabel = max(maxlabel, l); i += l
                if labels > 40:
                    break
            return total, maxlabel
        except Exception:
            return 0, 0

    def _check_dns_tunnel(self, pkt, ts) -> list[Alert]:
        """Tunneling DNS : noms de requête anormalement longs et répétés."""
        if pkt.get("dst_port") != 53 and pkt.get("src_port") != 53:
            return []
        payload = pkt.get("payload", b"")
        if not payload:
            return []
        total, maxlabel = self._dns_qname_len(payload)
        if total < self._sig("dns_tunnel", "qname_len", 50) and maxlabel < 40:
            return []
        src = pkt.get("src_ip")
        w = self._dns[src]; w.add(ts)
        if w.count() >= self._sig("dns_tunnel", "count", 5) \
                and self._cooldown_ok(f"dns:{src}", ts, 10):
            c = w.count()
            return [self._mk(1011, "DNS-Tunnel", "high",
                             f"Tunneling DNS suspecté depuis {src} "
                             f"({c} requêtes à noms longs, jusqu'à {total} caractères)",
                             src_ip=src, dst_ip=pkt.get("dst_ip"), dst_port=53,
                             protocol="UDP", confidence=0.8,
                             context={"qname_len": total, "count": c})]
        return []

    def _check_smb(self, pkt, ts) -> list[Alert]:
        """Exploitation SMB : usage de SMBv1 et motif EternalBlue (Trans2)."""
        if pkt.get("dst_port") != 445 and pkt.get("src_port") != 445:
            return []
        payload = pkt.get("payload", b"")
        if b"\xffSMB" not in payload:            # en-tête SMBv1 (0xFF 'SMB')
            return []
        src = pkt.get("src_ip")
        # SMB1 + commande Trans2 (0x32) = vecteur classique d'EternalBlue (MS17-010)
        if b"\xffSMB\x32" in payload and self._cooldown_ok(f"smb:eb:{src}", ts, 5):
            return [self._mk(1010, "SMB-Exploit", "critical",
                             f"Exploitation SMB (EternalBlue / MS17-010) suspectée depuis {src}",
                             src_ip=src, dst_ip=pkt.get("dst_ip"), dst_port=445,
                             protocol="TCP", confidence=0.85,
                             context={"indicator": "SMB1 Trans2"})]
        if self._cooldown_ok(f"smb:v1:{src}", ts, 30):
            return [self._mk(1009, "SMB1-Usage", "medium",
                             f"Utilisation du protocole SMBv1 (déprécié, vecteur EternalBlue) "
                             f"depuis {src}",
                             src_ip=src, dst_ip=pkt.get("dst_ip"), dst_port=445,
                             protocol="TCP", confidence=0.6,
                             context={"indicator": "SMB1"})]
        return []

    def _check_arp(self, pkt, ts) -> Optional[Alert]:
        if not self.cfg["arp_spoof"]["enabled"]:
            return None
        if pkt.get("arp_op") != 2:                    # on n'analyse que les réponses ARP
            return None
        ip = pkt.get("arp_src_ip")
        mac = pkt.get("arp_src_mac")
        if not ip or not mac:
            return None
        prev = self._arp_table.get(ip)
        self._arp_table[ip] = mac
        if prev and prev != mac and self._cooldown_ok(f"arp:{ip}", ts, 5):
            return self._mk(1005, "ARP-Spoofing", "critical",
                            f"Empoisonnement ARP : l'IP {ip} change de MAC "
                            f"{prev} -> {mac} (Man-in-the-Middle probable)",
                            src_ip=ip, protocol="ARP", confidence=0.97,
                            context={"old_mac": prev, "new_mac": mac})
        return None

    # ------------------------ Signatures de contenu -------------------- #
    def _check_payload(self, pkt, payload: bytes, ts) -> list[Alert]:
        alerts = []
        try:
            text = payload.decode("latin-1", errors="ignore").lower()
        except Exception:
            return alerts
        for r in self.payload_rules:
            if r["pattern"] in text:
                key = f"pl:{r['sid']}:{pkt.get('src_ip')}"
                if self._cooldown_ok(key, ts, 3):
                    alerts.append(self._mk(
                        r["sid"], r["cat"], r["sev"],
                        r["msg"] + f" (depuis {pkt.get('src_ip')})",
                        src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"),
                        dst_port=pkt.get("dst_port"), protocol=pkt.get("protocol"),
                        confidence=0.9, context={"matched": r.get("raw", r["pattern"])}))
        return alerts
