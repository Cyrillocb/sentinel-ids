"""core/config_loader.py — chargement de la configuration YAML."""
from __future__ import annotations
import os
import yaml

_DEFAULT = os.path.join(os.path.dirname(__file__), "..", "config", "config.yaml")


def load_config(path: str | None = None) -> dict:
    path = path or os.environ.get("IDS_CONFIG", _DEFAULT)
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)
