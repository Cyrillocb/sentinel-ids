"""
attacks/file_tamper.py — altération d'un fichier sensible surveillé (FIM).
S'exécute SUR la cible elle-même (action post-compromission), pas depuis
l'attaquant réseau :
    docker exec target-ubuntu python -m attacks.file_tamper

Déclenche SID-3001 (FileIntegrity, HIDS) : modifie l'empreinte SHA-256 d'un
fichier de la liste surveillée (config.yaml: hids.file_integrity.watch).
Par défaut cible /etc/crontab (ajout d'une ligne commentaire, sans danger).
"""
import sys

DEFAULT_TARGET = "/etc/crontab"
MARKER = "# demo-ids-hybride : ligne ajoutée pour déclencher la détection FIM\n"


def tamper(path=DEFAULT_TARGET):
    print(f"[file-tamper] altération de {path}...")
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(MARKER)
        print("[file-tamper] terminé (empreinte SHA-256 modifiée)")
    except PermissionError:
        print(f"[file-tamper] échec : permissions insuffisantes sur {path} "
              f"(lance en root)")
    except FileNotFoundError:
        print(f"[file-tamper] {path} n'existe pas sur cette cible")


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_TARGET
    tamper(path)
