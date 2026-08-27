# SENTINEL-IDS — IDS hybride pour réseau local (LAN) — Signature + Anomalie, NIDS + HIDS

Système de détection d'intrusion **hybride** entièrement implémenté *from scratch*
(aucun moteur externe type Snort/Suricata). Il combine :

- la **détection par signature** (misuse) — détecteurs stateful (balayage de
  ports, scans furtifs, inondations SYN/ICMP/UDP, force brute, tunneling DNS,
  SMB/EternalBlue, empoisonnement ARP) et une centaine de signatures de contenu
  (SQLi, XSS, traversée de répertoire/LFI/RFI, injection de commandes,
  webshell, CVE connues — Log4Shell, Shellshock, XXE, SSRF —, reverse shell,
  C2/malware, cryptominage), plus un ruleset importé Emerging Threats Open ;
- la **détection par anomalie** — plusieurs modèles de machine learning /
  deep learning comparés (Forêt Aléatoire, XGBoost, MLP, Autoencodeur, Isolation
  Forest...) sur des caractéristiques de flux réseau, avec la Forêt Aléatoire
  retenue en production ;
- au niveau **réseau (NIDS)** *et* au niveau **hôte (HIDS)** — intégrité des
  fichiers, journaux d'authentification, surveillance des processus ;
- un **manager central** (FastAPI, **HTTPS/WSS**) qui corrèle les alertes
  NIDS + HIDS et les diffuse en temps réel à un **dashboard web** (React ou
  version HTML autonome) via WebSocket.

> Partie IPS (blocage/réaction) volontairement exclue : l'IDS est **passif**
> (détection + alerte uniquement), conformément à la consigne.

Deux façons d'exécuter le lab : des **conteneurs Docker** (rapide, quelques
secondes — voir [`README.docker.md`](README.docker.md)) ou des **machines
virtuelles VirtualBox** (fidèle au lab d'origine — voir §3 ci-dessous). Les
deux partagent le même code, la même configuration, le même plan d'adressage
et le même dashboard.

---

## 1. Architecture

```
                         ┌──────────────────────────────┐
                         │        DASHBOARD (React)      │
                         │   KPIs · flux · topologie ·   │
                         │   graphiques  (WebSocket)     │
                         └───────────────▲──────────────┘
                                         │ wss:// /ws  (temps réel)
                         ┌───────────────┴──────────────┐
                         │   MANAGER (FastAPI, HTTPS)    │
                         │  ingestion · corrélation ·    │
                         │  SQLite · API REST · WebSocket│
                         └──────▲────────────────▲───────┘
                     https://.../api/ingest  (idem)
                         │                        │
           ┌─────────────┴──────┐      ┌──────────┴───────────────┐
           │   NIDS (VM/ids)    │      │  HIDS (Ubuntu + Windows) │
           │  Capteur scapy     │      │  Intégrité fichiers      │
           │  Signature engine  │      │  Journaux auth (SSH/RDP) │
           │  Anomaly engine ML │      │  Surveillance processus  │
           └────────────────────┘      └──────────────────────────┘
```

Le pipeline reprend le modèle IDS classique : **Source → Capteur → Événement →
Analyseur → Alerte → Manager**. Le canal manager (dashboard + ingestion des
capteurs) est chiffré : un certificat auto-signé est fourni pour le lab
(`certs/`, généré via `openssl` — voir §3 et §4).

### Arborescence

```
hybrid-ids/
├── core/           # modèles de données, config, base SQLite
├── nids/           # capteur réseau + moteurs signature & anomalie
├── hids/           # agent hôte (Linux) + agent Windows (PowerShell)
├── manager/        # serveur FastAPI (HTTPS/WSS) + corrélateur
├── ml/             # dataset, entraînement, évaluation comparative ML/DL
├── attacks/        # bibliothèque d'attaques pour la démo (voir §5)
├── dashboard/      # tableau de bord React (Vite) + version autonome HTML
├── analysis/       # jeu de données + figures + métriques générés
├── docs/           # document d'analyse des performances (HTML/PDF)
├── models/         # modèles ML entraînés (.joblib) + scaler (non versionnés)
├── config/         # config.yaml + signatures.rules
├── docker/         # Dockerfiles, config.docker.yaml, entrypoints, webroot cible
├── certs/          # certificat TLS du manager (auto-signé, généré localement)
├── tools/          # utilitaires (régénération du hash de mot de passe...)
├── requirements.txt
└── run.sh
```

---

## 2. Réseau LAN-TP : plan d'adressage

Le même sous-réseau `192.168.56.0/24` est utilisé quel que soit le mode
d'exécution (Docker ou VirtualBox), avec un **switch** central reliant tous
les hôtes (représenté tel quel dans la topologie du dashboard) :

| Machine          | Rôle                           | IP              | Conteneur Docker |
|-------------------|--------------------------------|-----------------|-------------------|
| **IDS**          | Manager + NIDS + Dashboard      | 192.168.56.10   | `ids`            |
| **Ubuntu**       | Cible + agent HIDS               | 192.168.56.20   | `target-ubuntu`  |
| **Windows**      | Cible + agent HIDS *(voir note)* | 192.168.56.30   | `target-2`       |
| **Kali**         | Attaquant                        | 192.168.56.40   | `attacker`       |
| Passerelle       | Routeur / gateway                | 192.168.56.1    | (bridge Docker)  |

> **Note Windows/Docker** : Docker Desktop (moteur Linux) ne peut pas
> exécuter de conteneur Windows ; `target-2` est donc une 2ᵉ cible Linux en
> conteneurs. L'agent `hids/win_agent.ps1` reste fourni pour un **vrai** hôte
> Windows (VirtualBox ou machine physique).

---

## 3. Installation — Machines virtuelles VirtualBox (lab d'origine)

### 3.1 Réseau VirtualBox
1. Crée un **réseau interne** VirtualBox nommé `LAN-TP` (ou un réseau
   *Host-Only* `vboxnet0`) en `192.168.56.0/24`.
2. Pour chaque VM : **Configuration → Réseau → Carte 1** → *Réseau interne*
   `LAN-TP` (ou *Réseau privé hôte* pour accéder au dashboard depuis l'hôte).
3. **Mode promiscuité : Autoriser tout** — indispensable pour que le NIDS
   capture le trafic des autres VM (une vraie carte "réseau interne" en
   promiscuité se comporte comme un hub ; c'est ce qui manque à un bridge
   Docker, voir la limite documentée dans `README.docker.md` §7).
4. Fixe les IP statiques du tableau ci-dessus dans chaque VM.
5. Sur Ubuntu, adapte le nom de l'interface interne (`ip a` → souvent
   `enp0s8`) dans `config/config.yaml` (`nids.interface`).

### 3.2 VM-IDS (manager + NIDS) — Ubuntu
```bash
sudo apt update && sudo apt install -y python3-pip git tcpdump openssl
git clone <votre-repo> hybrid-ids && cd hybrid-ids
pip install -r requirements.txt --break-system-packages
```
Génère le certificat TLS du manager (auto-signé, une seule fois) :
```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout certs/server.key -out certs/server.crt \
  -subj "/CN=sentinel-ids-lan" \
  -addext "subjectAltName=DNS:ids,DNS:localhost,IP:192.168.56.10,IP:127.0.0.1"
```

### 3.3 VM-Ubuntu et VM-Windows (agents HIDS)
Copie le dossier `hybrid-ids/` puis :
```bash
pip install psutil requests pyyaml          # Linux
```
Windows : Python 3 + `pip install psutil requests pyyaml` (ou utilise
directement l'agent PowerShell `hids/win_agent.ps1`, sans Python).

### 3.4 VM-Kali (attaquant)
```bash
pip install scapy
sudo apt install -y sshpass openssh-client   # pour attacks.brute_force --real
```

---

## 4. Démarrage (dans l'ordre)

### Étape 1 — Entraîner le modèle d'anomalie (une seule fois, sur la machine IDS)
```bash
python3 -m ml.train          # génère le dataset, entraîne la Forêt Aléatoire
```
Produit `models/anomaly_rf.joblib` et `models/scaler.joblib` (non versionnés,
voir `.gitignore` — à régénérer après chaque clonage).

### Étape 2 — Lancer le manager + dashboard (machine IDS)
```bash
# option A : script tout-en-un (entraîne si besoin puis démarre le manager)
./run.sh

# option B : manuel
python3 -m manager.server    # écoute sur https://0.0.0.0:8000 (TLS actif)
```
> Le manager sert en **HTTPS/WSS** avec le certificat de `certs/` (voir §3.2).
> Certificat auto-signé de lab → le navigateur affiche un avertissement de
> sécurité la première fois : « Avancé » → « Continuer vers... ».

**Dashboard** — deux possibilités :
- **Rapide (zéro installation)** : ouvre `dashboard/standalone.html` dans un
  navigateur. Bascule le bouton **Temps réel** (il se connecte à
  `wss://192.168.56.10:8000/ws`). Le mode **Démo** fonctionne sans manager et
  fait défiler l'intégralité des familles d'attaques détectables.
- **Production (React)** :
  ```bash
  cd dashboard
  npm install
  npm run build          # génère dashboard/dist, servi automatiquement par le manager
  ```
  Puis visite `https://192.168.56.10:8000/` (ou `npm run dev` pour le mode dev).

**Connexion** — utilisateur `admin`, mot de passe `admin` par défaut
(`config.yaml: manager.auth`). Pour changer le mot de passe :
```bash
python3 tools/hash_password.py "monNouveauMotDePasse"
# colle la ligne affichée dans config.yaml (et config.docker.yaml en Docker)
# sous manager.auth.password_hash, puis redémarre le manager
```

### Étape 3 — Lancer le NIDS (machine IDS, privilèges root)
```bash
sudo -E python3 -m nids.run_nids
```

### Étape 4 — Lancer les agents HIDS (sur chaque cible)
```bash
# VM-Ubuntu
sudo -E python3 -m hids.run_hids
# VM-Windows (PowerShell administrateur)
powershell -ExecutionPolicy Bypass -File hids\win_agent.ps1
```

### Étape 5 — Simuler des attaques (VM-Kali)
Voir le catalogue complet en §5. Scénario complet enchaîné (recommandé pour
la démo, couvre toutes les familles détectables) :
```bash
sudo python3 -m attacks.run_all 192.168.56.20 192.168.56.1
```
Observe les détections apparaître **en temps réel** sur le dashboard : la
topologie du LAN (passerelle → switch → hôtes) s'illumine avec la trajectoire
exacte de chaque attaque (ligne animée, via le switch, jusqu'à la cible), le
flux d'alertes défile, et une **méta-alerte corrélée** « Multi-Stage-Attack »
se déclenche quand le NIDS et le HIDS concordent sur une même source.

---

## 5. Catalogue des attaques (`attacks/`)

Chaque script est exécutable seul (`python3 -m attacks.<nom> [cible] ...`) ou
via le scénario complet `attacks.run_all`. Deux scripts s'exécutent **sur une
cible** (action post-compromission), pas depuis l'attaquant réseau.

| Script                        | Attaques couvertes | SID(s) |
|--------------------------------|---------------------|--------|
| `port_scan.py`                | Balayage de ports TCP (SYN) | SID-1001 |
| `stealth_scan.py`             | Scans furtifs FIN / NULL / XMAS | SID-1006 |
| `udp_scan.py`                 | Balayage de ports UDP | SID-1007 |
| `syn_flood.py`                | Inondation SYN (DoS) | SID-1002 |
| `icmp_flood.py`               | Inondation ICMP (ping flood) | SID-1003 |
| `udp_flood.py`                | Inondation UDP (DoS) | SID-1008 |
| `dns_tunnel.py`                | Tunneling DNS (exfiltration simulée) | SID-1011 |
| `smb_probe.py`                | Usage SMBv1 / EternalBlue (MS17-010) | SID-1009 / SID-1010 |
| `brute_force.py`              | Force brute réseau ; `--real` : tentatives SSH authentiques (auth.log + succès après échecs) | SID-1004 / SID-3002 / SID-3003 |
| `arp_poison.py`               | Empoisonnement ARP (MITM) | SID-1005 |
| `web_payloads.py`             | Reconnaissance web (scanners), SQLi, XSS, traversée de répertoire/LFI/RFI, injection de commandes, webshell, CVE connues (Log4Shell, Shellshock, XXE, Struts, SSRF, désérialisation), reverse shell, C2/malware, cryptominage, violations de politique — ~70 motifs, par catégorie ou en bloc (`--category` / `--all`) | SID-2001 à SID-2913 |
| `file_tamper.py` *(sur la cible)* | Altération d'un fichier surveillé (intégrité) | SID-3001 |
| `suspicious_process.py` *(sur la cible)* | Lancement d'un processus offensif nommé ; `--cpu` : charge CPU forte | SID-3004 / High-CPU |

Exemples :
```bash
sudo python3 -m attacks.port_scan     192.168.56.20
sudo python3 -m attacks.web_payloads  192.168.56.10 --port 8081 --category SQLi
python3      -m attacks.brute_force   192.168.56.20 --real
# sur la cible :
python3 -m attacks.file_tamper
python3 -m attacks.suspicious_process
```

> **Visibilité du NIDS.** Sur un LAN commuté (VirtualBox en mode promiscuité
> comme un hub, ou — en Docker — le port `192.168.56.10:8081`), le capteur
> voit tout le trafic qui l'atteint. Sur un bridge Docker « nu », le trafic
> entre deux **autres** conteneurs ne transite pas par `ids` (comportement
> normal d'un switch). Voir `README.docker.md` §4 et §7 pour le détail et les
> cibles recommandées selon le mode d'exécution.

---

## 6. Analyse des performances (ML/DL)

```bash
python3 -m ml.evaluate        # entraîne 10 algos, produit métriques + figures
python3 docs/_build_report.py # (re)génère le document d'analyse HTML
```
Sorties : `analysis/metrics.csv`, `analysis/figures/*.png`, et
**`docs/analyse_performances.html`** (comparaison Naïf de Bayes, Arbre de
Décision, Forêt Aléatoire, XGBoost, SVM, Régression Logistique, KNN,
MLP/Deep Learning, Isolation Forest et Autoencodeur — avec matrices de
confusion, courbes ROC et importances).

---

## 7. Règles de détection couvertes

| SID          | Source  | Méthode     | Catégorie                                   |
|--------------|---------|-------------|----------------------------------------------|
| SID-1001     | NIDS    | signature   | Balayage de ports TCP                         |
| SID-1002     | NIDS    | signature   | Inondation SYN (DoS)                          |
| SID-1003     | NIDS    | signature   | Inondation ICMP                               |
| SID-1004     | NIDS    | signature   | Force brute (réseau)                          |
| SID-1005     | NIDS    | signature   | Empoisonnement ARP                            |
| SID-1006     | NIDS    | signature   | Scan furtif (FIN / NULL / XMAS)               |
| SID-1007     | NIDS    | signature   | Balayage de ports UDP                         |
| SID-1008     | NIDS    | signature   | Inondation UDP (DoS)                          |
| SID-1009/10  | NIDS    | signature   | SMBv1 / Exploitation SMB (EternalBlue)        |
| SID-1011     | NIDS    | signature   | Tunneling DNS                                 |
| SID-2001…13  | NIDS    | signature   | Reconnaissance web (scanners), SQLi, XSS, LFI/RFI, injection de commandes, webshell, CVE connues, reverse shell, C2/malware, cryptominage, politique |
| ET-*         | NIDS    | signature   | Ruleset importé Emerging Threats Open (bruit réaliste) |
| —            | NIDS    | anomalie    | Classification ML du flux (PortScan / SYN-Flood / ICMP-Flood / BruteForce) |
| SID-3001     | HIDS    | signature   | Intégrité de fichiers                         |
| SID-3002/3   | HIDS    | signature / corrélation | Force brute SSH / succès après échecs |
| SID-3004     | HIDS    | signature   | Processus offensif                            |
| SID-3005     | HIDS    | signature   | Force brute RDP (Windows)                     |
| —            | HIDS    | anomalie    | Forte consommation CPU                        |
| —            | Manager | corrélation | Attaque multi-étapes (NIDS+HIDS, même source) |

---

## 8. Limites connues / choix documentés

- **Détection ≠ dépendance réseau.** Le lien visuel attaquant↔manager dans la
  topologie n'implique pas que le trafic attaquant→cible transite par le
  manager — c'est un chemin direct séparé sur le même LAN commuté.
- **Visibilité du NIDS sur un bridge Docker** : un switch (logiciel ou
  physique, hors mode promiscuité/hub) ne délivre à chaque port que le trafic
  qui lui est adressé. Détail et solutions pratiques dans
  `README.docker.md` §7.
- **Segmentation du manager** : le manager est actuellement joignable depuis
  le même segment que l'attaquant (non isolé sur un réseau de management
  dédié) — choix délibéré pour ce lab, mais à noter comme axe d'amélioration
  réaliste (réduction de la surface d'attaque de l'infrastructure IDS
  elle-même).
- **Certificat TLS auto-signé** : suffisant pour un lab, à remplacer par une
  autorité de confiance (interne ou publique) en déploiement réel.

---

## 9. Dépannage
- **Le NIDS ne voit rien** : vérifie le mode promiscuité de la carte réseau et
  le nom d'interface (`nids.interface` dans `config.yaml`) — VirtualBox
  uniquement ; en Docker voir `README.docker.md` §4/§7.
- **Dashboard « Manager injoignable »** : le manager doit tourner et le
  pare-feu autoriser le port 8000. Teste `curl -k https://192.168.56.10:8000/api/health`
  (le `-k` ignore le certificat auto-signé).
- **Connexion au dashboard refusée / identifiants invalides** : par défaut
  `admin` / `admin`. Si ça ne passe pas, régénère le hash (§4, étape 2) —
  `password_hash` et le mot de passe réel doivent correspondre exactement.
- **`scapy` nécessite root** : lance le NIDS et les attaques réseau avec `sudo`.
- **Modèle introuvable** : lance `python3 -m ml.train` avant le NIDS (les
  `.joblib` ne sont pas versionnés, voir `.gitignore`).
- **`attacks.brute_force --real` échoue** : nécessite `sshpass` et `ssh`
  (`sudo apt install sshpass openssh-client` sur l'attaquant).

---

## 10. Déploiement Docker

Voir [`README.docker.md`](README.docker.md) pour le guide complet
(prérequis, démarrage en 3 commandes, catalogue d'attaques adapté au bridge
Docker, dépannage spécifique).
