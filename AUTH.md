# Accès sécurisé au dashboard (authentification)

Le tableau de bord est désormais protégé par un **écran de connexion**
(nom d'utilisateur + mot de passe). La sécurité est appliquée **côté serveur** :
sans jeton valide, ni les données (`/api/alerts`, `/api/stats`) ni le flux
temps réel (WebSocket) ne sont accessibles — l'écran de connexion n'est donc pas
qu'un décor.

## Identifiants par défaut

```
utilisateur : admin
mot de passe : admin
```
**À changer avant toute utilisation réelle** (voir plus bas).

## Comment ça marche

1. À l'ouverture de `http://localhost:8000/`, l'écran de connexion s'affiche.
2. `POST /api/login` vérifie les identifiants et renvoie un **jeton signé**
   (HMAC-SHA256, avec expiration — 120 min par défaut).
3. Le dashboard envoie ce jeton :
   - au WebSocket, comme premier message `{"type":"auth","token":"…"}` ;
   - dans l'en-tête `Authorization: Bearer …` pour les appels API.
4. Le serveur rejette tout accès sans jeton valide (HTTP 401 / fermeture du WS).
   Le jeton est conservé le temps de la session du navigateur ; le bouton
   **Déconnexion** l'efface.

Le mot de passe n'est **jamais stocké en clair** : `config.yaml` ne contient
qu'une empreinte pbkdf2 (100 000 itérations, sel aléatoire).

## Changer le mot de passe

```bash
python tools/hash_password.py "monNouveauMotDePasse"
```
Copie la ligne affichée dans `config/config.yaml` :

```yaml
manager:
  auth:
    enabled: true
    username: "admin"
    password_hash: "pbkdf2_sha256$....$...."   # <- colle ici
    secret: "CHANGE-MOI"                         # <- mets une longue chaîne aléatoire
    token_ttl_min: 120
```

> Change aussi `secret` (clé qui signe les jetons) : une valeur unique et longue.
> Après modification, redémarre le manager (`docker compose restart ids` ou relance `run.sh`).

## Désactiver l'authentification (démo rapide)

Mets `enabled: false` sous `manager.auth`. L'écran de connexion est contourné et
tous les accès sont ouverts. À n'utiliser qu'en local pour une démonstration.

## Sécuriser aussi l'ingestion des capteurs (optionnel)

Par défaut, `/api/ingest` (utilisé par le NIDS/HIDS) est ouvert sur le réseau
interne. Pour exiger une clé partagée :

```yaml
manager:
  sensor_key: "une-cle-partagee-secrete"
```

Le NIDS et le HIDS lisent automatiquement cette clé et l'envoient dans l'en-tête
`X-Sensor-Key` — aucune autre manipulation n'est nécessaire. Sans clé configurée
(`null`), l'ingestion reste ouverte (comportement d'origine).

## Note sur l'aperçu local

Si tu ouvres `dashboard/standalone.html` en **fichier local** (hors serveur), un
champ « serveur » apparaît sur l'écran de connexion pour indiquer l'adresse du
manager (`localhost:8000` par défaut). Le bouton **Aperçu démo (hors ligne)**
permet de visualiser le dashboard avec des données simulées, sans connexion.
