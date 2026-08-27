# SENTINEL-IDS — version Docker (équivalent du lab VirtualBox)

Cette version reproduit **à l'identique** le lab « LAN-TP » (mêmes IP, mêmes
détections, même dashboard) mais avec des **conteneurs Docker** au lieu de VM.
C'est beaucoup plus léger et rapide à démarrer : quelques secondes au lieu de
plusieurs machines virtuelles.

## Ce que Docker remplace

| Lab VirtualBox            | Conteneur Docker | IP             | Rôle |
|---------------------------|------------------|----------------|------|
| VM-IDS (Ubuntu)           | `ids`            | 192.168.56.10  | Manager (HTTPS) + NIDS + Dashboard |
| VM-Ubuntu (cible)         | `target-ubuntu`  | 192.168.56.20  | Cible (SSH + mini serveur HTTP) + agent HIDS |
| VM-Windows (cible)        | `target-2`       | 192.168.56.30  | Cible + agent HIDS *(voir note Windows)* |
| VM-Kali (attaquant)       | `attacker`       | 192.168.56.40  | Attaquant : outils Kali natifs **+** scripts `attacks/*.py` du projet |
| Passerelle                | (bridge Docker)  | 192.168.56.1   | Passerelle du réseau |

Le réseau Docker `lan-tp` utilise le même sous-réseau `192.168.56.0/24`, donc
la configuration, les signatures, la topologie du dashboard et les scripts
d'attaque restent inchangés.

---

## 1. Prérequis

- **Docker Desktop** installé et démarré (Windows, macOS ou Linux).
- Vérifie que tout est prêt :
  ```bash
  docker --version
  docker compose version
  ```

---

## 2. Démarrage en 3 commandes

Place-toi dans le dossier `hybrid-ids/` (là où se trouve `docker-compose.yml`) :

```bash
# 1) construire les images (la première fois, ~1 min grâce au .dockerignore
#    qui exclut data/ et models/ du contexte de build)
docker compose build

# 2) tout démarrer en arrière-plan
docker compose up -d

# 3) vérifier que les 4 conteneurs tournent
docker compose ps
```

Tu dois voir `ids`, `target-ubuntu`, `target-2` et `attacker` à l'état *Up*.

Pour suivre les journaux du manager et du NIDS :
```bash
docker compose logs -f ids
```

---

## 3. Ouvrir le dashboard

Va sur **https://localhost:8000/** dans ton navigateur (le manager sert en
**TLS**, avec un certificat auto-signé de lab — accepte l'avertissement de
sécurité : « Avancé » → « Continuer vers localhost »).

Connexion : utilisateur `admin`, mot de passe `admin` (change-le via
`python tools/hash_password.py` — voir `README.md` §4).

Le dashboard se met **automatiquement en mode « Temps réel »** et se
connecte au manager (statut **« Connecté »** en haut à droite).

> Le dashboard reste vide tant qu'aucune attaque n'a généré d'alerte — c'est
> normal. Passe à l'étape suivante pour le voir s'animer.

Pour vérifier que le temps réel fonctionne **sans lancer d'attaque** (juste
des alertes de démonstration injectées directement dans le manager) :
```bash
docker exec -it ids python /app/docker/send_test_alert.py
```

---

## 4. Lancer des attaques

Le conteneur `attacker` a **le projet monté en direct** (`./:/app`, comme
`ids`) avec Python 3, `scapy`, `sshpass`/`ssh` installés — il peut donc
exécuter **tous** les scripts de `attacks/` (catalogue complet dans
`README.md` §5), en plus de ses outils Kali natifs (`nmap`, `hping3`, `hydra`,
`dsniff`/`arpspoof`). Ouvre un shell dedans :

```bash
docker exec -it attacker bash
```

### 4.a — Visibilité du NIDS sur le bridge Docker (important)

Comme sur un vrai switch, le NIDS du conteneur `ids` ne voit que le trafic
qui **atteint `ids` lui-même** — le bridge Docker ne réplique pas le trafic
entre deux *autres* conteneurs (contrairement au réseau interne VirtualBox en
mode promiscuité, qui se comporte comme un hub). Deux cibles garanties
visibles sont donc prévues sur le conteneur `ids` :

- **`192.168.56.10:8000`** (HTTPS) — le manager/dashboard lui-même.
- **`192.168.56.10:8081`** (HTTP en clair) — mini serveur dédié aux démos de
  signatures de contenu (SQLi, XSS...), puisque le port 8000 est chiffré.

```bash
# scénario complet, adapté au bridge Docker (cible réseau = l'IDS lui-même)
python3 -m attacks.run_all 192.168.56.20 192.168.56.1

# ou détaillé, avec les outils natifs :
nmap -sS -T4 192.168.56.10                          # -> SID-1001
hping3 -S --flood -p 80 192.168.56.10                # -> SID-1002
hping3 -1 --flood 192.168.56.10                       # -> SID-1003
arpspoof -i eth0 -t 192.168.56.10 192.168.56.1        # -> SID-1005
```

Les attaques dirigées vers `target-ubuntu` (192.168.56.20) ou `target-2`
(192.168.56.30) génèrent bien du trafic réel — utile pour la force brute SSH
(HIDS, détecté **sur la cible**, peu importe le réseau) et pour illustrer la
topologie — mais ne seront pas forcément vues par le **NIDS** pour les mêmes
raisons de commutation. `target-ubuntu` héberge aussi un mini serveur HTTP en
clair sur le port 80, utile comme cible de démonstration visuelle même si le
NIDS ne le voit pas nécessairement.

### 4.b — Attaques hôte vues par le HIDS → viser une cible (192.168.56.20)

Le HIDS tourne **sur la cible** et détecte toujours, quel que soit le réseau.

```bash
# Force brute SSH authentique (utilisateur test / test123) -> SID-3002, puis
# SID-3003 (connexion réussie après une série d'échecs)
python3 -m attacks.brute_force 192.168.56.20 --real
```

Intégrité de fichiers (**SID-3001**) et processus offensif (**SID-3004**) —
ces scripts s'exécutent **sur la cible elle-même** :
```bash
docker exec target-ubuntu python3 -m attacks.file_tamper
docker exec target-ubuntu python3 -m attacks.suspicious_process
docker exec target-ubuntu python3 -m attacks.suspicious_process --cpu
```

### 4.c — Scénario complet + corrélation (méta-alerte Multi-Stage-Attack)

Pour déclencher la corrélation NIDS+HIDS, l'attaquant `192.168.56.40` doit
générer **une alerte réseau et une alerte hôte** dans la même fenêtre :

```bash
# dans le conteneur attacker :
python3 -m attacks.port_scan 192.168.56.10                        # -> alerte NIDS depuis .40
python3 -m attacks.brute_force 192.168.56.20 --real                # -> alerte HIDS depuis .40
```

Le manager recoupe les deux (même source `.40`) et émet une alerte
**« Multi-Stage-Attack » critique**. Sur le dashboard, la topologie du LAN
s'anime (ligne de trajectoire via le switch, jusqu'à la cible) et le flux se
remplit en temps réel.

---

## 5. Commandes utiles

```bash
docker compose logs -f ids            # journaux manager + NIDS
docker compose logs -f target-ubuntu  # journaux agent HIDS
docker compose restart ids            # redémarrer l'IDS
docker compose down                   # tout arrêter et supprimer les conteneurs
docker compose up -d --build          # reconstruire après une modif de code
curl -k https://localhost:8000/api/health   # état du manager (-k : certificat auto-signé)
```

> **Où éditer quoi (rebuild ou pas ?)** `ids` et `attacker` montent le code en
> direct (`./:/app`) : modifier un fichier Python suffit, `docker compose
> restart <service>` recharge. `target-ubuntu`/`target-2` **copient** le code
> à la construction de l'image (`COPY . /app`, pas de montage) : après avoir
> modifié `attacks/file_tamper.py`, `hids/*`, ou `docker/entrypoint-target.sh`,
> il faut `docker compose build target-ubuntu target-2` puis `up -d
> --force-recreate`. Idem pour `docker/entrypoint-ids.sh`, qui est copié dans
> l'image `ids` (`docker compose build ids`).

---

## 6. Différences avec VirtualBox & limites

- **Windows** : Docker Desktop (moteur Linux) ne peut pas exécuter de
  conteneur Windows. La cible Windows est donc remplacée par une 2ᵉ cible
  Linux (`target-2`). L'agent `hids/win_agent.ps1` reste fourni pour un
  **vrai** hôte Windows du réseau (ou un moteur de conteneurs Windows).
- **Visibilité du NIDS** : sur un bridge Docker comme sur un switch, le
  trafic entre deux autres conteneurs ne passe pas par l'IDS (§4.a). Pour un
  placement « en coupure » réaliste, il faudrait mettre l'IDS en passerelle
  entre deux sous-réseaux — possible mais hors périmètre de cette démo.
- **TLS** : le manager sert en HTTPS/WSS avec un certificat auto-signé
  (`certs/server.crt` / `server.key`, généré via `openssl` — voir `README.md`
  §3.2). Les capteurs (`nids`, `hids`) désactivent la vérification du
  certificat (`manager_ca: false` dans `config.docker.yaml`), acceptable pour
  un lab, pas pour un déploiement réel.
- **Capture réseau** : les conteneurs `ids` et `attacker` reçoivent les
  capacités `NET_ADMIN` + `NET_RAW` (déjà configurées dans
  `docker-compose.yml`) pour permettre respectivement la capture (scapy) et
  l'envoi de paquets bruts (nmap/hping3/arpspoof/scapy).
- **Contexte de build** : `.dockerignore` exclut `data/` et `models/` (jeux
  de données et modèles entraînés, plusieurs Go) du contexte envoyé à Docker
  — ni `target-ubuntu`/`target-2` ni `attacker` n'en ont besoin (seul `ids`,
  qui monte le code en direct sans `COPY`, y accède). Sans cet exclusion, le
  contexte dépasse 3 Go et les builds deviennent très lents, voire instables.

---

## 7. Dépannage

| Symptôme | Cause / solution |
|----------|------------------|
| `https://localhost:8000` ne répond pas | `docker compose ps` : le conteneur `ids` est-il *Up* ? Voir `docker compose logs ids`. |
| Le navigateur bloque la page (certificat) | Normal avec un certificat auto-signé : « Avancé » → « Continuer ». |
| Dashboard « Manager injoignable » | Attends quelques secondes que le manager démarre, puis recharge la page. |
| Identifiants invalides sur le dashboard | Par défaut `admin`/`admin`. Régénère le hash si besoin (`README.md` §4). |
| Le NIDS ne détecte rien | Vise bien `192.168.56.10` (§4.a) et vérifie que l'attaque part du conteneur `attacker`. |
| Pas d'alerte HIDS SSH | La cible doit tourner (`docker compose ps`) ; utilise `python3 -m attacks.brute_force <cible> --real` (utilisateur `test`). |
| `ModuleNotFoundError: attacks.xxx` dans `attacker` | Le conteneur n'a pas été reconstruit après l'ajout du script : `docker compose build attacker && docker compose up -d --force-recreate attacker`. |
| `arpspoof: command not found` | Reconstruire l'image attaquant : `docker compose build attacker`. |
| Le build de `target-ubuntu`/`target-2` est très lent ou échoue (couche corrompue) | Contexte de build trop gros : vérifie que `.gitignore`/`.dockerignore` excluent bien `data/` et `models/` (§6). |
| Docker Desktop plante ou répond en erreur 500 pendant un build | Souvent lié à un contexte de build énorme (voir ci-dessus) ; redémarre Docker Desktop puis relance `docker compose build`. |
| Port 8000 déjà utilisé | Change le mapping dans `docker-compose.yml` (ex. `"8443:8000"`) et ouvre `https://localhost:8443`. |

---

Tout le reste du projet (moteurs de détection, modèle ML, document d'analyse
des performances, dashboard) est **identique** à la version VirtualBox —
seul l'environnement d'exécution change. Voir `README.md` pour l'architecture
complète, le catalogue d'attaques détaillé et l'installation VirtualBox.
