#!/usr/bin/env python3
"""Génère l'empreinte pbkdf2 d'un mot de passe pour config.yaml (manager.auth).

Usage :
    python tools/hash_password.py "monNouveauMotDePasse"
Copie la ligne affichée dans config/config.yaml sous manager.auth.password_hash.
"""
import sys, os, base64, hashlib

def make_hash(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 100_000)
    return "pbkdf2_sha256$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print('Usage : python tools/hash_password.py "monMotDePasse"'); sys.exit(1)
    print(make_hash(sys.argv[1]))
