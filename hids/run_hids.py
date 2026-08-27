"""hids/run_hids.py — point d'entrée de l'agent HIDS (sudo -E python -m hids.run_hids)."""
from core.config_loader import load_config
from hids.agent import HIDSAgent

if __name__ == "__main__":
    HIDSAgent(load_config()).run()
