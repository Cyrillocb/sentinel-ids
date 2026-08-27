"""
core/models.py
Modèles de données partagés par tous les composants de SENTINEL-IDS.
Un IDS suit le pipeline : Source -> Capteur -> Événement -> Analyseur -> Alerte -> Manager.
Ce module définit les deux structures qui circulent dans ce pipeline :
  - Event  : donnée brute normalisée produite par un Capteur (NIDS ou HIDS)
  - Alert  : verdict produit par un Analyseur (signature ou anomalie)
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional


class Source(str, Enum):
    NIDS = "NIDS"          # Capteur réseau
    HIDS = "HIDS"          # Capteur hôte


class Method(str, Enum):
    SIGNATURE = "signature"   # misuse detection
    ANOMALY = "anomaly"       # anomaly detection
    CORRELATION = "correlation"  # produit par le corrélateur du manager


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()) + \
        f".{int((time.time() % 1) * 1000):03d}"


@dataclass
class Event:
    """Événement normalisé émis par un capteur (donnée brute filtrée/formatée)."""
    source: Source
    sensor_id: str
    event_type: str                       # ex: "tcp_packet", "auth_log", "file_change"
    timestamp: str = field(default_factory=_now_iso)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    payload_len: int = 0
    features: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class Alert:
    """Alerte produite par un analyseur puis transmise au manager."""
    source: Source
    sensor_id: str
    method: Method
    category: str                          # ex: "PortScan", "ARP-Spoofing"
    severity: Severity
    message: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=_now_iso)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    signature_id: Optional[str] = None     # renseigné si method == signature
    anomaly_score: Optional[float] = None  # renseigné si method == anomaly
    confidence: float = 1.0
    context: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["source"] = self.source.value
        d["method"] = self.method.value
        d["severity"] = self.severity.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Alert":
        return Alert(
            source=Source(d["source"]),
            sensor_id=d["sensor_id"],
            method=Method(d["method"]),
            category=d["category"],
            severity=Severity(d["severity"]),
            message=d["message"],
            id=d.get("id", str(uuid.uuid4())),
            timestamp=d.get("timestamp", _now_iso()),
            src_ip=d.get("src_ip"),
            dst_ip=d.get("dst_ip"),
            src_port=d.get("src_port"),
            dst_port=d.get("dst_port"),
            protocol=d.get("protocol"),
            signature_id=d.get("signature_id"),
            anomaly_score=d.get("anomaly_score"),
            confidence=d.get("confidence", 1.0),
            context=d.get("context", {}),
        )
