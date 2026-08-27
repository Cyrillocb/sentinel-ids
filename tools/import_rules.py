#!/usr/bin/env python3
"""
tools/import_rules.py
Convertit une base de règles ouverte au format Suricata/Snort (ex. Emerging
Threats Open) vers le format maison de l'IDS, en ne gardant QUE les signatures
que notre moteur peut évaluer fidèlement (correspondance de sous-chaîne).

Pourquoi un filtre ? Notre moteur fait une recherche de sous-chaîne simple. On
ne peut donc PAS honorer : pcre, byte_test/byte_jump, flowbits, content
multiples, content négués, offsets/depth, dsize... Les règles qui en dépendent
sont IGNORÉES (sinon faux positifs massifs). On ne garde que les règles à
UN SEUL content textuel imprimable.

Usage :
    python tools/import_rules.py emerging-all.rules
    python tools/import_rules.py emerging-all.rules --max 5000 --min-len 6

La sortie est écrite dans config/signatures.imported.rules et un bloc balisé est
ajouté à config/signatures.rules (idempotent : réexécuter remplace le bloc).

ATTRIBUTION : les signatures importées proviennent d'Emerging Threats Open
(https://rules.emergingthreats.net/) sous leur licence respective — à créditer
dans le mémoire. Ce script ne redistribue rien : il convertit un fichier que
VOUS fournissez.
"""
from __future__ import annotations
import argparse, os, re, sys

BEGIN = "# === BEGIN IMPORTED (Emerging Threats Open) ==="
END   = "# === END IMPORTED ==="

# classtype Suricata/Snort -> (catégorie maison, sévérité)
CLASSMAP = {
    "web-application-attack": ("Web-Attack", "high"),
    "attempted-admin":        ("Exploit", "critical"),
    "attempted-user":         ("Exploit", "high"),
    "shellcode-detect":       ("Exploit", "critical"),
    "trojan-activity":        ("Malware-C2", "high"),
    "command-and-control":    ("Malware-C2", "high"),
    "malware-cnc":            ("Malware-C2", "high"),
    "attempted-recon":        ("Recon", "medium"),
    "network-scan":           ("Recon", "medium"),
    "attempted-dos":          ("DoS", "high"),
    "denial-of-service":      ("DoS", "high"),
    "policy-violation":       ("Policy", "low"),
    "credential-theft":       ("Credential", "high"),
    "coin-mining":            ("Cryptominer", "high"),
}
DEFAULT = ("ET-Imported", "medium")

_content_re = re.compile(r'content:"((?:[^"\\]|\\.)*)"', re.I)
_msg_re     = re.compile(r'msg:"((?:[^"\\]|\\.)*)"', re.I)
_class_re   = re.compile(r'classtype:\s*([a-z0-9\-]+)', re.I)
_sid_re     = re.compile(r'\bsid:\s*(\d+)', re.I)
# options incompatibles avec notre moteur -> règle ignorée
_INCOMPATIBLE = re.compile(r'\b(pcre|byte_test|byte_jump|byte_extract|flowbits|'
                           r'isdataat|base64_decode|lua)\b', re.I)


def decode_content(raw: str):
    """Décode un content Suricata (échappements \\; \\" \\\\ et blocs |hex|).
       Renvoie le texte si entièrement imprimable, sinon None."""
    out = bytearray()
    i = 0
    in_hex = False
    while i < len(raw):
        ch = raw[i]
        if ch == "|":
            in_hex = not in_hex; i += 1; continue
        if in_hex:
            if ch.strip() == "":
                i += 1; continue
            hexpair = raw[i:i+2]
            try:
                out.append(int(hexpair, 16))
            except ValueError:
                return None
            i += 2; continue
        if ch == "\\" and i + 1 < len(raw):     # échappement
            nxt = raw[i+1]
            out.extend(nxt.encode("latin-1", "ignore")); i += 2; continue
        out.extend(ch.encode("latin-1", "ignore")); i += 1
    # ne garder que du texte imprimable (notre moteur matche du texte)
    if all(0x20 <= b <= 0x7e for b in out):
        return out.decode("latin-1")
    return None


def convert(path, max_rules, min_len):
    kept, seen, dropped = [], set(), 0
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or not line.startswith("alert"):
                continue
            if _INCOMPATIBLE.search(line):
                dropped += 1; continue
            contents = _content_re.findall(line)
            if len(contents) != 1 or "!content" in line.replace(" ", ""):
                dropped += 1; continue
            pat = decode_content(contents[0])
            if not pat or len(pat) < min_len:
                dropped += 1; continue
            pat = pat.replace("\n", " ").replace("\r", " ")
            key = pat.lower()
            if key in seen:
                continue
            seen.add(key)
            m_msg = _msg_re.search(line); msg = m_msg.group(1) if m_msg else "signature importée"
            msg = msg.replace("|", "/").replace("\n", " ").strip()[:120]
            m_cls = _class_re.search(line)
            cat, sev = CLASSMAP.get(m_cls.group(1).lower() if m_cls else "", DEFAULT)
            m_sid = _sid_re.search(line); sid = "ET" + (m_sid.group(1) if m_sid else str(len(kept)))
            kept.append(f"{sid} | {cat} | {sev} | payload:{pat} | {msg}")
            if len(kept) >= max_rules:
                break
    return kept, dropped


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rules_file", help="fichier .rules Suricata/Snort (ET Open)")
    ap.add_argument("--max", type=int, default=5000, help="nombre max de règles à importer")
    ap.add_argument("--min-len", type=int, default=6, help="longueur minimale du motif")
    args = ap.parse_args()

    if not os.path.exists(args.rules_file):
        print("Fichier introuvable :", args.rules_file); sys.exit(1)

    kept, dropped = convert(args.rules_file, args.max, args.min_len)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    imported = os.path.join(here, "config", "signatures.imported.rules")
    header = (BEGIN + "\n# Source : Emerging Threats Open — à créditer dans le mémoire.\n"
              "# Généré par tools/import_rules.py (signatures à content unique, texte imprimable).\n")
    with open(imported, "w", encoding="utf-8") as fh:
        fh.write(header + "\n".join(kept) + "\n" + END + "\n")

    # Ajout idempotent d'un bloc balisé à signatures.rules
    main_rules = os.path.join(here, "config", "signatures.rules")
    s = open(main_rules, encoding="utf-8").read()
    s = re.sub(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", "", s, flags=re.S)
    with open(main_rules, "w", encoding="utf-8") as fh:
        fh.write(s.rstrip() + "\n\n" + header + "\n".join(kept) + "\n" + END + "\n")

    print(f"[import] {len(kept)} signatures importées, {dropped} ignorées (incompatibles).")
    print(f"[import] écrit dans config/signatures.imported.rules et ajouté à config/signatures.rules")


if __name__ == "__main__":
    main()
