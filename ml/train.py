# """
# ml/train.py
# Entraîne les modèles d'anomalie de PRODUCTION utilisés par le NIDS en direct,
# ainsi que le normaliseur (StandardScaler). Les artefacts sont sauvegardés
# dans models/ et chargés par nids/anomaly_engine.py.

# Trois artefacts supervisés/non-supervisés sont produits :
#   - models/anomaly_rf.joblib   : Random Forest (référence historique)
#   - models/anomaly_xgb.joblib  : XGBoost (généralement plus performant)
#   - models/autoencoder.joblib  : Autoencodeur (MLPRegressor) entraîné
#     uniquement sur le trafic Normal, + seuil (P95 erreur de reconstruction).
#     Sert de filet de sécurité pour détecter des flux inconnus/non labellisés
#     (ex. ICMP-Flood, absent du dataset IDS 2025) que le modèle supervisé
#     classerait par erreur comme "Normal".

# Le fichier models/scaler.joblib est PARTAGÉ entre les trois modèles (même
# espace de features standardisées).

# Exécution :  python -m ml.train
# """
# from __future__ import annotations

# import os

# import joblib
# import numpy as np
# import pandas as pd
# from sklearn.ensemble import RandomForestClassifier
# from sklearn.model_selection import train_test_split
# from sklearn.neural_network import MLPRegressor
# from sklearn.preprocessing import StandardScaler
# from sklearn.metrics import classification_report

# try:
#     from xgboost import XGBClassifier
#     HAS_XGBOOST = True
# except ImportError:
#     HAS_XGBOOST = False

# from ml.feature_extraction import FEATURE_NAMES
# from ml.generate_dataset import build_dataframe as build_synth

# DATA_CSV = "analysis/ids_dataset.csv"     # CSV projeté (15 features + label)

# # Emplacements possibles du dataset IDS 2025 BRUT (dossier de CSV, fichier ou glob).
# IDS2025_CANDIDATES = [
#     os.environ.get("IDS2025_CSV", ""),
#     "data/ids2025",              # dossier recommandé (plusieurs CSV CIC-IDS2018)
#     "data/ids2025.csv",
#     "data/cse-cic-ids2018",
# ]


# def load_data() -> pd.DataFrame:
#     """Ordre de préférence :
#        1. dataset IDS 2025 réel (dossier/fichier) -> adapté + équilibré + mis en cache ;
#        2. CSV projeté déjà en cache ;
#        3. jeu synthétique de repli.
#     """
#     os.makedirs("analysis", exist_ok=True)
#     for raw in IDS2025_CANDIDATES:
#         if raw and (os.path.isdir(raw) or os.path.exists(raw)):
#             from ml.load_ids2025 import build_dataframe as build_ids2025
#             print(f"[train] dataset IDS 2025 détecté : {raw}")
#             df = build_ids2025(raw)
#             df.to_csv(DATA_CSV, index=False)
#             return df
#     if os.path.exists(DATA_CSV):
#         print(f"[train] utilisation du cache {DATA_CSV}")
#         return pd.read_csv(DATA_CSV)
#     print("[train] aucun dataset IDS 2025 -> jeu SYNTHÉTIQUE de repli")
#     df = build_synth()
#     df.to_csv(DATA_CSV, index=False)
#     return df


# def _train_autoencoder(Xtr_normal: np.ndarray) -> dict:
#     """Entraîne l'autoencodeur sur le trafic Normal uniquement et calcule
#     le seuil de détection (P95 de l'erreur de reconstruction en entraînement).
#     Retourne un dict {model, threshold} sauvegardé tel quel dans un seul
#     fichier joblib (évite un second fichier de config à synchroniser)."""
#     n_features = Xtr_normal.shape[1]
#     bottleneck = max(2, n_features // 3)
#     ae = MLPRegressor(
#         hidden_layer_sizes=(n_features, bottleneck, n_features),
#         activation="relu", solver="adam", max_iter=300,
#         early_stopping=True, random_state=42,
#     )
#     ae.fit(Xtr_normal, Xtr_normal)
#     errors = np.mean((Xtr_normal - ae.predict(Xtr_normal)) ** 2, axis=1)
#     threshold = float(np.percentile(errors, 95))
#     return {"model": ae, "threshold": threshold}


# def main():
#     os.makedirs("models", exist_ok=True)
#     df = load_data()
#     X = df[FEATURE_NAMES].values
#     y = df["label"].values
#     Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25,
#                                           random_state=42, stratify=y)
#     scaler = StandardScaler().fit(Xtr)
#     Xtr_s, Xte_s = scaler.transform(Xtr), scaler.transform(Xte)

#     # --- Random Forest (référence) ---
#     rf = RandomForestClassifier(n_estimators=200, max_depth=None,
#                                 n_jobs=-1, random_state=42)
#     rf.fit(Xtr_s, ytr)
#     print("=== Random Forest ===")
#     print(classification_report(yte, rf.predict(Xte_s)))
#     joblib.dump(rf, "models/anomaly_rf.joblib")
#     print("Modèle sauvegardé -> models/anomaly_rf.joblib")

#     # --- XGBoost (généralement plus performant, même coût d'inférence) ---
#     if HAS_XGBOOST:
#         xgb = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
#                             n_jobs=-1, random_state=42, eval_metric="mlogloss")
#         xgb.fit(Xtr_s, ytr)
#         print("=== XGBoost ===")
#         print(classification_report(yte, xgb.predict(Xte_s)))
#         joblib.dump(xgb, "models/anomaly_xgb.joblib")
#         print("Modèle sauvegardé -> models/anomaly_xgb.joblib")
#     else:
#         print("[train] xgboost non installé -> modèle XGBoost ignoré "
#               "(pip install xgboost)")

#     # --- Autoencodeur (non supervisé, filet de sécurité pour l'inconnu) ---
#     Xtr_normal = Xtr_s[ytr == "Normal"]
#     ae_artifact = _train_autoencoder(Xtr_normal)
#     joblib.dump(ae_artifact, "models/autoencoder.joblib")
#     print(f"Autoencodeur sauvegardé -> models/autoencoder.joblib "
#           f"(seuil={ae_artifact['threshold']:.4f})")

#     joblib.dump(scaler, "models/scaler.joblib")
#     print("Scaler sauvegardé -> models/scaler.joblib")
#     print("\nPour choisir le modèle supervisé utilisé en direct par le NIDS, "
#           "règle 'nids.anomaly.model_path' dans config.yaml sur "
#           "'models/anomaly_rf.joblib' ou 'models/anomaly_xgb.joblib'.")


# if __name__ == "__main__":
#     main()

"""
ml/train.py
Entraîne les modèles d'anomalie de PRODUCTION utilisés par le NIDS en direct,
ainsi que le normaliseur (StandardScaler). Les artefacts sont sauvegardés
dans models/ et chargés par nids/anomaly_engine.py.

Trois artefacts supervisés/non-supervisés sont produits :
  - models/anomaly_rf.joblib   : Random Forest (référence historique)
  - models/anomaly_xgb.joblib  : XGBoost (généralement plus performant)
  - models/autoencoder.joblib  : Autoencodeur (MLPRegressor) entraîné
    uniquement sur le trafic Normal, + seuil (P95 erreur de reconstruction).
    Sert de filet de sécurité pour détecter des flux inconnus/non labellisés
    (ex. ICMP-Flood, absent du dataset IDS 2025) que le modèle supervisé
    classerait par erreur comme "Normal".

Le fichier models/scaler.joblib est PARTAGÉ entre les trois modèles (même
espace de features standardisées).

Exécution :  python -m ml.train
"""
from __future__ import annotations

import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import LabelEncoder, StandardScaler

try:
    from xgboost import XGBClassifier
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

from ml.feature_extraction import FEATURE_NAMES
from ml.generate_dataset import build_dataframe as build_synth

DATA_CSV = "analysis/ids_dataset.csv"     # CSV projeté (15 features + label)

# Emplacements possibles du dataset IDS 2025 BRUT (dossier de CSV, fichier ou glob).
IDS2025_CANDIDATES = [
    os.environ.get("IDS2025_CSV", ""),
    "data/ids2025",              # dossier recommandé (plusieurs CSV CIC-IDS2018)
    "data/ids2025.csv",
    "data/cse-cic-ids2018",
]


def load_data() -> pd.DataFrame:
    """Ordre de préférence :
       1. dataset IDS 2025 réel (dossier/fichier) -> adapté + équilibré + mis en cache ;
       2. CSV projeté déjà en cache ;
       3. jeu synthétique de repli.
    """
    os.makedirs("analysis", exist_ok=True)
    for raw in IDS2025_CANDIDATES:
        if raw and (os.path.isdir(raw) or os.path.exists(raw)):
            from ml.load_ids2025 import build_dataframe as build_ids2025
            print(f"[train] dataset IDS 2025 détecté : {raw}")
            df = build_ids2025(raw)
            df.to_csv(DATA_CSV, index=False)
            return df
    if os.path.exists(DATA_CSV):
        print(f"[train] utilisation du cache {DATA_CSV}")
        return pd.read_csv(DATA_CSV)
    print("[train] aucun dataset IDS 2025 -> jeu SYNTHÉTIQUE de repli")
    df = build_synth()
    df.to_csv(DATA_CSV, index=False)
    return df


def _train_autoencoder(Xtr_normal: np.ndarray) -> dict:
    """Entraîne l'autoencodeur sur le trafic Normal uniquement et calcule
    le seuil de détection (P95 de l'erreur de reconstruction en entraînement).
    Retourne un dict {model, threshold} sauvegardé tel quel dans un seul
    fichier joblib (évite un second fichier de config à synchroniser)."""
    n_features = Xtr_normal.shape[1]
    bottleneck = max(2, n_features // 3)
    ae = MLPRegressor(
        hidden_layer_sizes=(n_features, bottleneck, n_features),
        activation="relu", solver="adam", max_iter=300,
        early_stopping=True, random_state=42,
    )
    ae.fit(Xtr_normal, Xtr_normal)
    errors = np.mean((Xtr_normal - ae.predict(Xtr_normal)) ** 2, axis=1)
    threshold = float(np.percentile(errors, 95))
    return {"model": ae, "threshold": threshold}


def main():
    os.makedirs("models", exist_ok=True)
    df = load_data()
    X = df[FEATURE_NAMES].values
    y = df["label"].values

    # Encodage numérique des labels pour XGBoost
    le = LabelEncoder()
    y_encoded = le.fit_transform(y)

    Xtr, Xte, ytr, yte, ytr_enc, yte_enc = train_test_split(
        X, y, y_encoded, test_size=0.25, random_state=42, stratify=y
    )
    scaler = StandardScaler().fit(Xtr)
    Xtr_s, Xte_s = scaler.transform(Xtr), scaler.transform(Xte)

    # --- Random Forest (référence) ---
    rf = RandomForestClassifier(n_estimators=200, max_depth=None,
                                n_jobs=-1, random_state=42)
    rf.fit(Xtr_s, ytr)
    print("=== Random Forest ===")
    print(classification_report(yte, rf.predict(Xte_s)))
    joblib.dump(rf, "models/anomaly_rf.joblib")
    print("Modèle sauvegardé -> models/anomaly_rf.joblib")

    # --- XGBoost (généralement plus performant, même coût d'inférence) ---
    if HAS_XGBOOST:
        xgb = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                            n_jobs=-1, random_state=42, eval_metric="mlogloss")
        xgb.fit(Xtr_s, ytr_enc)
        print("=== XGBoost ===")
        preds_xgb_enc = xgb.predict(Xte_s)
        preds_xgb = le.inverse_transform(preds_xgb_enc)
        print(classification_report(yte, preds_xgb))
        
        joblib.dump(xgb, "models/anomaly_xgb.joblib")
        joblib.dump(le, "models/label_encoder.joblib")
        print("Modèle sauvegardé -> models/anomaly_xgb.joblib")
        print("LabelEncoder sauvegardé -> models/label_encoder.joblib")
    else:
        print("[train] xgboost non installé -> modèle XGBoost ignoré "
              "(pip install xgboost)")

    # --- Autoencodeur (non supervisé, filet de sécurité pour l'inconnu) ---
    Xtr_normal = Xtr_s[ytr == "Normal"]
    ae_artifact = _train_autoencoder(Xtr_normal)
    joblib.dump(ae_artifact, "models/autoencoder.joblib")
    print(f"Autoencodeur sauvegardé -> models/autoencoder.joblib "
          f"(seuil={ae_artifact['threshold']:.4f})")

    joblib.dump(scaler, "models/scaler.joblib")
    print("Scaler sauvegardé -> models/scaler.joblib")
    print("\nPour choisir le modèle supervisé utilisé en direct par le NIDS, "
          "règle 'nids.anomaly.model_path' dans config.yaml sur "
          "'models/anomaly_rf.joblib' ou 'models/anomaly_xgb.joblib'.")


if __name__ == "__main__":
    main()