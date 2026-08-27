# """
# ml/evaluate.py
# Analyse comparative des algorithmes de ML/DL pour la détection par anomalie.
# Compare : Naïf de Bayes, Arbre de Décision, Forêt Aléatoire, SVM, Régression
# Logistique, KNN, Perceptron multicouche (réseau de neurones / DL), et
# Isolation Forest (non supervisé). Produit :
#   - un tableau de métriques (accuracy, précision, rappel, F1, temps)
#   - des figures (comparaison, matrice de confusion, courbes ROC, importances)
#   - un JSON de résultats consommé par le document d'analyse.

# Exécution :  python -m ml.evaluate
# """
# from __future__ import annotations

# import json
# import os
# import time

# import matplotlib
# matplotlib.use("Agg")
# import matplotlib.pyplot as plt
# import numpy as np
# import pandas as pd
# import seaborn as sns
# from sklearn.ensemble import RandomForestClassifier, IsolationForest
# from sklearn.linear_model import LogisticRegression
# from sklearn.metrics import (accuracy_score, precision_score, recall_score,
#                              f1_score, confusion_matrix, roc_curve, auc)
# from sklearn.model_selection import train_test_split
# from sklearn.naive_bayes import GaussianNB
# from sklearn.neighbors import KNeighborsClassifier
# from sklearn.neural_network import MLPClassifier
# from sklearn.preprocessing import StandardScaler, label_binarize
# from sklearn.svm import LinearSVC
# from sklearn.tree import DecisionTreeClassifier

# from ml.feature_extraction import FEATURE_NAMES, CLASSES
# from ml.train import load_data

# FIG_DIR = "analysis/figures"
# PALETTE = ["#6366f1", "#22d3ee", "#34d399", "#fbbf24", "#f472b6",
#            "#a78bfa", "#f87171", "#38bdf8"]


# def get_models():
#     return {
#         "Naïf de Bayes": GaussianNB(),
#         "Arbre de Décision": DecisionTreeClassifier(max_depth=12, random_state=42),
#         "Forêt Aléatoire": RandomForestClassifier(n_estimators=200, n_jobs=-1,
#                                                   random_state=42),
#         "SVM (Linear)": LinearSVC(max_iter=2000, dual=False, random_state=42),
#         "Régression Log.": LogisticRegression(max_iter=1000, random_state=42),
#         "KNN": KNeighborsClassifier(n_neighbors=7),
#         "MLP (Deep Learning)": MLPClassifier(hidden_layer_sizes=(128, 64, 32),
#                                              max_iter=400, random_state=42),
#     }


# def run():
#     os.makedirs(FIG_DIR, exist_ok=True)
#     df = load_data()
#     X = df[FEATURE_NAMES].values
#     y = df["label"].values
#     Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25,
#                                           random_state=42, stratify=y)
#     scaler = StandardScaler().fit(Xtr)
#     Xtr_s, Xte_s = scaler.transform(Xtr), scaler.transform(Xte)

#     results = {}
#     trained = {}
#     for name, model in get_models().items():
#         t0 = time.perf_counter()
#         model.fit(Xtr_s, ytr)
#         train_time = time.perf_counter() - t0
#         t1 = time.perf_counter()
#         pred = model.predict(Xte_s)
#         infer_time = (time.perf_counter() - t1) / len(Xte) * 1000  # ms/flux
#         results[name] = {
#             "accuracy": accuracy_score(yte, pred),
#             "precision": precision_score(yte, pred, average="macro", zero_division=0),
#             "recall": recall_score(yte, pred, average="macro", zero_division=0),
#             "f1": f1_score(yte, pred, average="macro", zero_division=0),
#             "train_time_s": train_time,
#             "infer_ms_per_flow": infer_time,
#         }
#         trained[name] = model
#         print(f"{name:22s} acc={results[name]['accuracy']:.4f} "
#               f"f1={results[name]['f1']:.4f} t={train_time:.2f}s")

#     # --- Isolation Forest (non supervisé) : détecte 'anormal' vs 'Normal' ---
#     iso = IsolationForest(n_estimators=150, contamination=0.35, random_state=42)
#     iso.fit(Xtr_s[ytr == "Normal"])
#     iso_pred = np.where(iso.predict(Xte_s) == -1, "Attaque", "Normal")
#     y_bin = np.where(yte == "Normal", "Normal", "Attaque")
#     results["Isolation Forest*"] = {
#         "accuracy": accuracy_score(y_bin, iso_pred),
#         "precision": precision_score(y_bin, iso_pred, pos_label="Attaque",
#                                      zero_division=0),
#         "recall": recall_score(y_bin, iso_pred, pos_label="Attaque", zero_division=0),
#         "f1": f1_score(y_bin, iso_pred, pos_label="Attaque", zero_division=0),
#         "train_time_s": 0.0, "infer_ms_per_flow": 0.0, "note": "non supervisé, binaire",
#     }

#     _fig_comparison(results)
#     _fig_confusion(yte, trained["Forêt Aléatoire"].predict(Xte_s))
#     _fig_roc(trained, Xte_s, yte)
#     _fig_importance(trained["Forêt Aléatoire"])
#     _fig_time(results)

#     with open("analysis/metrics.json", "w", encoding="utf-8") as f:
#         json.dump(results, f, indent=2, ensure_ascii=False)
#     pd.DataFrame(results).T.to_csv("analysis/metrics.csv")
#     print("\nRésultats -> analysis/metrics.json | figures -> analysis/figures/")
#     return results


# # --------------------------- Figures --------------------------------------- #
# def _style():
#     plt.rcParams.update({"figure.facecolor": "white", "axes.grid": True,
#                          "grid.alpha": 0.25, "font.size": 11})


# def _fig_comparison(results):
#     _style()
#     names = [n for n in results if not n.endswith("*")]
#     metrics = ["accuracy", "precision", "recall", "f1"]
#     labels = ["Exactitude", "Précision", "Rappel", "F1-score"]
#     x = np.arange(len(names))
#     w = 0.2
#     fig, ax = plt.subplots(figsize=(12, 6))
#     for i, (m, lab) in enumerate(zip(metrics, labels)):
#         ax.bar(x + i * w, [results[n][m] for n in names], w, label=lab,
#                color=PALETTE[i])
#     ax.set_xticks(x + 1.5 * w)
#     ax.set_xticklabels(names, rotation=20, ha="right")
#     ax.set_ylim(0.7, 1.0)
#     ax.set_ylabel("Score")
#     ax.set_title("Comparaison des algorithmes ML/DL — détection d'intrusion")
#     ax.legend(ncol=4, loc="lower right")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/comparaison_modeles.png", dpi=140)
#     plt.close()


# def _fig_confusion(y_true, y_pred):
#     _style()
#     labels = CLASSES
#     cm = confusion_matrix(y_true, y_pred, labels=labels)
#     cmn = cm.astype(float) / cm.sum(axis=1, keepdims=True)
#     plt.figure(figsize=(8, 6.5))
#     sns.heatmap(cmn, annot=cm, fmt="d", cmap="Purples", xticklabels=labels,
#                 yticklabels=labels, cbar_kws={"label": "Proportion"})
#     plt.title("Matrice de confusion — Forêt Aléatoire")
#     plt.ylabel("Classe réelle")
#     plt.xlabel("Classe prédite")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/matrice_confusion_rf.png", dpi=140)
#     plt.close()


# def _fig_roc(trained, Xte_s, yte):
#     _style()
#     classes = CLASSES
#     y_bin = label_binarize(yte, classes=classes)
#     plt.figure(figsize=(8.5, 6.5))
#     model = trained["Forêt Aléatoire"]
#     proba = model.predict_proba(Xte_s)
#     order = list(model.classes_)
#     for i, cls in enumerate(classes):
#         j = order.index(cls)
#         fpr, tpr, _ = roc_curve(y_bin[:, i], proba[:, j])
#         plt.plot(fpr, tpr, color=PALETTE[i], lw=2,
#                  label=f"{cls} (AUC={auc(fpr, tpr):.3f})")
#     plt.plot([0, 1], [0, 1], "k--", alpha=0.4)
#     plt.xlabel("Taux de faux positifs")
#     plt.ylabel("Taux de vrais positifs")
#     plt.title("Courbes ROC par classe — Forêt Aléatoire (one-vs-rest)")
#     plt.legend(loc="lower right")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/courbes_roc_rf.png", dpi=140)
#     plt.close()


# def _fig_importance(rf):
#     _style()
#     imp = rf.feature_importances_
#     idx = np.argsort(imp)[::-1]
#     plt.figure(figsize=(10, 6))
#     plt.barh([FEATURE_NAMES[i] for i in idx][::-1], imp[idx][::-1],
#              color="#6366f1")
#     plt.title("Importance des caractéristiques — Forêt Aléatoire")
#     plt.xlabel("Importance (Gini)")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/importance_features.png", dpi=140)
#     plt.close()


# def _fig_time(results):
#     _style()
#     names = [n for n in results if not n.endswith("*")]
#     times = [results[n]["train_time_s"] for n in names]
#     plt.figure(figsize=(10, 5.5))
#     plt.bar(names, times, color="#22d3ee")
#     plt.ylabel("Temps d'entraînement (s)")
#     plt.title("Coût d'entraînement par modèle")
#     plt.xticks(rotation=20, ha="right")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/temps_entrainement.png", dpi=140)
#     plt.close()


# if __name__ == "__main__":
#     run()
# """
# ml/evaluate.py
# Analyse comparative des algorithmes de ML/DL pour la détection par anomalie.
# Compare : Naïf de Bayes, Arbre de Décision, Forêt Aléatoire, SVM, Régression
# Logistique, KNN, Perceptron multicouche (réseau de neurones / DL), et
# Isolation Forest (non supervisé). Produit :
#   - un tableau de métriques (accuracy, précision, rappel, F1, temps)
#   - des figures (comparaison, matrice de confusion, courbes ROC, importances)
#   - un JSON de résultats consommé par le document d'analyse.

# Exécution :  python -m ml.evaluate
# """
# from __future__ import annotations

# import json
# import os
# import time

# import matplotlib
# matplotlib.use("Agg")
# import matplotlib.pyplot as plt
# import numpy as np
# import pandas as pd
# import seaborn as sns
# from sklearn.ensemble import RandomForestClassifier, IsolationForest
# from sklearn.linear_model import LogisticRegression
# from sklearn.metrics import (accuracy_score, precision_score, recall_score,
#                              f1_score, confusion_matrix, roc_curve, auc)
# from sklearn.model_selection import train_test_split
# from sklearn.naive_bayes import GaussianNB
# from sklearn.neighbors import KNeighborsClassifier
# from sklearn.neural_network import MLPClassifier
# from sklearn.preprocessing import StandardScaler, label_binarize
# from sklearn.svm import LinearSVC
# from sklearn.tree import DecisionTreeClassifier

# from ml.feature_extraction import FEATURE_NAMES, CLASSES
# from ml.train import load_data

# FIG_DIR = "analysis/figures"
# PALETTE = ["#6366f1", "#22d3ee", "#34d399", "#fbbf24", "#f472b6",
#            "#a78bfa", "#f87171", "#38bdf8"]


# def get_models():
#     return {
#         "Naïf de Bayes": GaussianNB(),
#         "Arbre de Décision": DecisionTreeClassifier(max_depth=12, random_state=42),
#         "Forêt Aléatoire": RandomForestClassifier(n_estimators=200, n_jobs=-1,
#                                                   random_state=42),
#         "SVM (Linear)": LinearSVC(max_iter=2000, dual=False, random_state=42),
#         "Régression Log.": LogisticRegression(max_iter=1000, random_state=42),
#         "KNN": KNeighborsClassifier(n_neighbors=7),
#         "MLP (Deep Learning)": MLPClassifier(hidden_layer_sizes=(128, 64, 32),
#                                              max_iter=400, random_state=42),
#     }


# def run():
#     os.makedirs(FIG_DIR, exist_ok=True)
#     df = load_data()
#     X = df[FEATURE_NAMES].values
#     y = df["label"].values
#     Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25,
#                                           random_state=42, stratify=y)
#     scaler = StandardScaler().fit(Xtr)
#     Xtr_s, Xte_s = scaler.transform(Xtr), scaler.transform(Xte)

#     results = {}
#     trained = {}
#     for name, model in get_models().items():
#         t0 = time.perf_counter()
#         model.fit(Xtr_s, ytr)
#         train_time = time.perf_counter() - t0
#         t1 = time.perf_counter()
#         pred = model.predict(Xte_s)
#         infer_time = (time.perf_counter() - t1) / len(Xte) * 1000  # ms/flux
#         results[name] = {
#             "accuracy": accuracy_score(yte, pred),
#             "precision": precision_score(yte, pred, average="macro", zero_division=0),
#             "recall": recall_score(yte, pred, average="macro", zero_division=0),
#             "f1": f1_score(yte, pred, average="macro", zero_division=0),
#             "train_time_s": train_time,
#             "infer_ms_per_flow": infer_time,
#         }
#         trained[name] = model
#         print(f"{name:22s} acc={results[name]['accuracy']:.4f} "
#               f"f1={results[name]['f1']:.4f} t={train_time:.2f}s")

#     # --- Isolation Forest (non supervisé) : détecte 'anormal' vs 'Normal' ---
#     iso = IsolationForest(n_estimators=150, contamination=0.35, random_state=42)
#     iso.fit(Xtr_s[ytr == "Normal"])
#     iso_pred = np.where(iso.predict(Xte_s) == -1, "Attaque", "Normal")
#     y_bin = np.where(yte == "Normal", "Normal", "Attaque")
#     results["Isolation Forest*"] = {
#         "accuracy": accuracy_score(y_bin, iso_pred),
#         "precision": precision_score(y_bin, iso_pred, pos_label="Attaque",
#                                      zero_division=0),
#         "recall": recall_score(y_bin, iso_pred, pos_label="Attaque", zero_division=0),
#         "f1": f1_score(y_bin, iso_pred, pos_label="Attaque", zero_division=0),
#         "train_time_s": 0.0, "infer_ms_per_flow": 0.0, "note": "non supervisé, binaire",
#     }

#     _fig_comparison(results)
#     _fig_confusion(yte, trained["Forêt Aléatoire"].predict(Xte_s))
#     _fig_roc(trained, Xte_s, yte)
#     _fig_importance(trained["Forêt Aléatoire"])
#     _fig_time(results)

#     with open("analysis/metrics.json", "w", encoding="utf-8") as f:
#         json.dump(results, f, indent=2, ensure_ascii=False)
#     pd.DataFrame(results).T.to_csv("analysis/metrics.csv")
#     print("\nRésultats -> analysis/metrics.json | figures -> analysis/figures/")
#     return results


# # --------------------------- Figures --------------------------------------- #
# def _style():
#     plt.rcParams.update({"figure.facecolor": "white", "axes.grid": True,
#                          "grid.alpha": 0.25, "font.size": 11})


# def _fig_comparison(results):
#     _style()
#     names = [n for n in results if not n.endswith("*")]
#     metrics = ["accuracy", "precision", "recall", "f1"]
#     labels = ["Exactitude", "Précision", "Rappel", "F1-score"]
#     x = np.arange(len(names))
#     w = 0.2
#     fig, ax = plt.subplots(figsize=(12, 6))
#     for i, (m, lab) in enumerate(zip(metrics, labels)):
#         ax.bar(x + i * w, [results[n][m] for n in names], w, label=lab,
#                color=PALETTE[i])
#     ax.set_xticks(x + 1.5 * w)
#     ax.set_xticklabels(names, rotation=20, ha="right")
#     ax.set_ylim(0.7, 1.0)
#     ax.set_ylabel("Score")
#     ax.set_title("Comparaison des algorithmes ML/DL — détection d'intrusion")
#     ax.legend(ncol=4, loc="lower right")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/comparaison_modeles.png", dpi=140)
#     plt.close()


# def _fig_confusion(y_true, y_pred):
#     _style()
#     labels = CLASSES
#     cm = confusion_matrix(y_true, y_pred, labels=labels)
#     row_sums = cm.sum(axis=1, keepdims=True)
#     cmn = np.divide(cm.astype(float), row_sums, out=np.zeros_like(cm, dtype=float),
#                      where=row_sums != 0)
#     plt.figure(figsize=(8, 6.5))
#     sns.heatmap(cmn, annot=cm, fmt="d", cmap="Purples", xticklabels=labels,
#                 yticklabels=labels, cbar_kws={"label": "Proportion"})
#     plt.title("Matrice de confusion — Forêt Aléatoire")
#     plt.ylabel("Classe réelle")
#     plt.xlabel("Classe prédite")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/matrice_confusion_rf.png", dpi=140)
#     plt.close()


# def _fig_roc(trained, Xte_s, yte):
#     _style()
#     model = trained["Forêt Aléatoire"]
#     order = list(model.classes_)
#     # Ne garder que les classes à la fois définies dans CLASSES et
#     # effectivement vues par le modèle (certaines, ex. ICMP-Flood, peuvent
#     # être absentes du dataset et couvertes uniquement par les signatures).
#     classes = [c for c in CLASSES if c in order]
#     missing = [c for c in CLASSES if c not in order]
#     if missing:
#         print(f"[roc] classes ignorées (absentes du jeu d'entraînement) : {missing}")
#     y_bin = label_binarize(yte, classes=classes)
#     plt.figure(figsize=(8.5, 6.5))
#     proba = model.predict_proba(Xte_s)
#     for i, cls in enumerate(classes):
#         j = order.index(cls)
#         fpr, tpr, _ = roc_curve(y_bin[:, i], proba[:, j])
#         plt.plot(fpr, tpr, color=PALETTE[i % len(PALETTE)], lw=2,
#                  label=f"{cls} (AUC={auc(fpr, tpr):.3f})")
#     plt.plot([0, 1], [0, 1], "k--", alpha=0.4)
#     plt.xlabel("Taux de faux positifs")
#     plt.ylabel("Taux de vrais positifs")
#     plt.title("Courbes ROC par classe — Forêt Aléatoire (one-vs-rest)")
#     plt.legend(loc="lower right")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/courbes_roc_rf.png", dpi=140)
#     plt.close()


# def _fig_importance(rf):
#     _style()
#     imp = rf.feature_importances_
#     idx = np.argsort(imp)[::-1]
#     plt.figure(figsize=(10, 6))
#     plt.barh([FEATURE_NAMES[i] for i in idx][::-1], imp[idx][::-1],
#              color="#6366f1")
#     plt.title("Importance des caractéristiques — Forêt Aléatoire")
#     plt.xlabel("Importance (Gini)")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/importance_features.png", dpi=140)
#     plt.close()


# def _fig_time(results):
#     _style()
#     names = [n for n in results if not n.endswith("*")]
#     times = [results[n]["train_time_s"] for n in names]
#     plt.figure(figsize=(10, 5.5))
#     plt.bar(names, times, color="#22d3ee")
#     plt.ylabel("Temps d'entraînement (s)")
#     plt.title("Coût d'entraînement par modèle")
#     plt.xticks(rotation=20, ha="right")
#     plt.tight_layout()
#     plt.savefig(f"{FIG_DIR}/temps_entrainement.png", dpi=140)
#     plt.close()


# if __name__ == "__main__":
#     run()

"""
ml/evaluate.py
Analyse comparative des algorithmes de ML/DL pour la détection par anomalie.
Compare : Naïf de Bayes, Arbre de Décision, Forêt Aléatoire, SVM, Régression
Logistique, KNN, Perceptron multicouche (réseau de neurones / DL), et
Isolation Forest (non supervisé). Produit :
  - un tableau de métriques (accuracy, précision, rappel, F1, temps)
  - des figures (comparaison, matrice de confusion, courbes ROC, importances)
  - un JSON de résultats consommé par le document d'analyse.

Exécution :  python -m ml.evaluate
"""
from __future__ import annotations

import json
import os
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix, roc_curve, auc)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier, MLPRegressor
from sklearn.preprocessing import StandardScaler, LabelEncoder, label_binarize
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

try:
    from xgboost import XGBClassifier
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

from ml.feature_extraction import FEATURE_NAMES, CLASSES
from ml.train import load_data

FIG_DIR = "analysis/figures"
PALETTE = ["#6366f1", "#22d3ee", "#34d399", "#fbbf24", "#f472b6",
           "#a78bfa", "#f87171", "#38bdf8"]


class _XGBStringLabels:
    """xgboost exige des labels entiers 0..n-1, contrairement aux autres
    modèles scikit-learn de ce module qui acceptent les labels texte
    ('Normal', 'PortScan', ...). Ce wrapper encode/décode en interne pour
    rester un remplaçant direct dans la boucle générique fit/predict."""

    def __init__(self, **kwargs):
        self.model = XGBClassifier(**kwargs)
        self.le = LabelEncoder()

    def fit(self, X, y):
        self.model.fit(X, self.le.fit_transform(y))
        self.classes_ = self.le.classes_
        return self

    def predict(self, X):
        return self.le.inverse_transform(self.model.predict(X))

    def predict_proba(self, X):
        return self.model.predict_proba(X)

    @property
    def feature_importances_(self):
        return self.model.feature_importances_


def get_models():
    models = {
        "Naïf de Bayes": GaussianNB(),
        "Arbre de Décision": DecisionTreeClassifier(max_depth=12, random_state=42),
        "Forêt Aléatoire": RandomForestClassifier(n_estimators=200, n_jobs=-1,
                                                  random_state=42),
        "SVM (Linear)": LinearSVC(max_iter=2000, dual=False, random_state=42),
        "Régression Log.": LogisticRegression(max_iter=1000, random_state=42),
        "KNN": KNeighborsClassifier(n_neighbors=7),
        "MLP (Deep Learning)": MLPClassifier(hidden_layer_sizes=(128, 64, 32),
                                             max_iter=400, random_state=42),
    }
    if HAS_XGBOOST:
        models["XGBoost"] = _XGBStringLabels(
            n_estimators=300, max_depth=6, learning_rate=0.1,
            n_jobs=-1, random_state=42, eval_metric="mlogloss",
        )
    else:
        print("[évaluation] xgboost non installé -> modèle XGBoost ignoré "
              "(pip install xgboost dans requirements.txt / Dockerfile)")
    return models


def run():
    os.makedirs(FIG_DIR, exist_ok=True)
    df = load_data()
    X = df[FEATURE_NAMES].values
    y = df["label"].values
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25,
                                          random_state=42, stratify=y)
    scaler = StandardScaler().fit(Xtr)
    Xtr_s, Xte_s = scaler.transform(Xtr), scaler.transform(Xte)

    results = {}
    trained = {}
    for name, model in get_models().items():
        t0 = time.perf_counter()
        model.fit(Xtr_s, ytr)
        train_time = time.perf_counter() - t0
        t1 = time.perf_counter()
        pred = model.predict(Xte_s)
        infer_time = (time.perf_counter() - t1) / len(Xte) * 1000  # ms/flux
        results[name] = {
            "accuracy": accuracy_score(yte, pred),
            "precision": precision_score(yte, pred, average="macro", zero_division=0),
            "recall": recall_score(yte, pred, average="macro", zero_division=0),
            "f1": f1_score(yte, pred, average="macro", zero_division=0),
            "train_time_s": train_time,
            "infer_ms_per_flow": infer_time,
        }
        trained[name] = model
        print(f"{name:22s} acc={results[name]['accuracy']:.4f} "
              f"f1={results[name]['f1']:.4f} t={train_time:.2f}s")

    # --- Isolation Forest (non supervisé) : détecte 'anormal' vs 'Normal' ---
    iso = IsolationForest(n_estimators=150, contamination=0.35, random_state=42)
    iso.fit(Xtr_s[ytr == "Normal"])
    iso_pred = np.where(iso.predict(Xte_s) == -1, "Attaque", "Normal")
    y_bin = np.where(yte == "Normal", "Normal", "Attaque")
    results["Isolation Forest*"] = {
        "accuracy": accuracy_score(y_bin, iso_pred),
        "precision": precision_score(y_bin, iso_pred, pos_label="Attaque",
                                     zero_division=0),
        "recall": recall_score(y_bin, iso_pred, pos_label="Attaque", zero_division=0),
        "f1": f1_score(y_bin, iso_pred, pos_label="Attaque", zero_division=0),
        "train_time_s": 0.0, "infer_ms_per_flow": 0.0, "note": "non supervisé, binaire",
    }

    # --- Autoencodeur (non supervisé, DL) : reconstruction du trafic 'Normal' ---
    # Principe : un réseau encodeur-décodeur (goulot d'étranglement) apprend à
    # reconstruire uniquement le trafic normal. Une erreur de reconstruction
    # élevée sur un flux inconnu = signature d'une anomalie / attaque.
    t0 = time.perf_counter()
    n_features = Xtr_s.shape[1]
    bottleneck = max(2, n_features // 3)
    autoencoder = MLPRegressor(
        hidden_layer_sizes=(n_features, bottleneck, n_features),
        activation="relu", solver="adam", max_iter=300,
        early_stopping=True, random_state=42,
    )
    Xtr_normal = Xtr_s[ytr == "Normal"]
    autoencoder.fit(Xtr_normal, Xtr_normal)  # cible = entrée (reconstruction)
    ae_train_time = time.perf_counter() - t0

    def _reconstruction_error(X):
        return np.mean((X - autoencoder.predict(X)) ** 2, axis=1)

    # Seuil = 95e percentile de l'erreur sur le trafic normal d'entraînement
    train_errors = _reconstruction_error(Xtr_normal)
    threshold = np.percentile(train_errors, 95)

    t1 = time.perf_counter()
    test_errors = _reconstruction_error(Xte_s)
    ae_infer_time = (time.perf_counter() - t1) / len(Xte) * 1000  # ms/flux
    ae_pred = np.where(test_errors > threshold, "Attaque", "Normal")
    results["Autoencodeur*"] = {
        "accuracy": accuracy_score(y_bin, ae_pred),
        "precision": precision_score(y_bin, ae_pred, pos_label="Attaque",
                                     zero_division=0),
        "recall": recall_score(y_bin, ae_pred, pos_label="Attaque", zero_division=0),
        "f1": f1_score(y_bin, ae_pred, pos_label="Attaque", zero_division=0),
        "train_time_s": ae_train_time, "infer_ms_per_flow": ae_infer_time,
        "note": "non supervisé, binaire, seuil=P95 erreur reconstruction",
    }
    print(f"{'Autoencodeur*':22s} acc={results['Autoencodeur*']['accuracy']:.4f} "
          f"f1={results['Autoencodeur*']['f1']:.4f} t={ae_train_time:.2f}s "
          f"(seuil={threshold:.4f})")
    _fig_reconstruction_error(train_errors, test_errors, y_bin, threshold)

    _fig_comparison(results)
    _fig_confusion(yte, trained["Forêt Aléatoire"].predict(Xte_s))
    _fig_roc(trained, Xte_s, yte)
    _fig_importance(trained["Forêt Aléatoire"])
    _fig_time(results)

    with open("analysis/metrics.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    pd.DataFrame(results).T.to_csv("analysis/metrics.csv")
    print("\nRésultats -> analysis/metrics.json | figures -> analysis/figures/")
    return results


# --------------------------- Figures --------------------------------------- #
def _style():
    plt.rcParams.update({"figure.facecolor": "white", "axes.grid": True,
                         "grid.alpha": 0.25, "font.size": 11})


def _fig_comparison(results):
    _style()
    names = [n for n in results if not n.endswith("*")]
    metrics = ["accuracy", "precision", "recall", "f1"]
    labels = ["Exactitude", "Précision", "Rappel", "F1-score"]
    x = np.arange(len(names))
    w = 0.2
    fig, ax = plt.subplots(figsize=(12, 6))
    for i, (m, lab) in enumerate(zip(metrics, labels)):
        ax.bar(x + i * w, [results[n][m] for n in names], w, label=lab,
               color=PALETTE[i])
    ax.set_xticks(x + 1.5 * w)
    ax.set_xticklabels(names, rotation=20, ha="right")
    ax.set_ylim(0.7, 1.0)
    ax.set_ylabel("Score")
    ax.set_title("Comparaison des algorithmes ML/DL — détection d'intrusion")
    ax.legend(ncol=4, loc="lower right")
    plt.tight_layout()
    plt.savefig(f"{FIG_DIR}/comparaison_modeles.png", dpi=140)
    plt.close()


def _fig_confusion(y_true, y_pred):
    _style()
    labels = CLASSES
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    row_sums = cm.sum(axis=1, keepdims=True)
    cmn = np.divide(cm.astype(float), row_sums, out=np.zeros_like(cm, dtype=float),
                     where=row_sums != 0)
    plt.figure(figsize=(8, 6.5))
    sns.heatmap(cmn, annot=cm, fmt="d", cmap="Purples", xticklabels=labels,
                yticklabels=labels, cbar_kws={"label": "Proportion"})
    plt.title("Matrice de confusion — Forêt Aléatoire")
    plt.ylabel("Classe réelle")
    plt.xlabel("Classe prédite")
    plt.tight_layout()
    plt.savefig(f"{FIG_DIR}/matrice_confusion_rf.png", dpi=140)
    plt.close()


def _fig_roc(trained, Xte_s, yte):
    _style()
    model = trained["Forêt Aléatoire"]
    order = list(model.classes_)
    # Ne garder que les classes à la fois définies dans CLASSES et
    # effectivement vues par le modèle (certaines, ex. ICMP-Flood, peuvent
    # être absentes du dataset et couvertes uniquement par les signatures).
    classes = [c for c in CLASSES if c in order]
    missing = [c for c in CLASSES if c not in order]
    if missing:
        print(f"[roc] classes ignorées (absentes du jeu d'entraînement) : {missing}")
    y_bin = label_binarize(yte, classes=classes)
    plt.figure(figsize=(8.5, 6.5))
    proba = model.predict_proba(Xte_s)
    for i, cls in enumerate(classes):
        j = order.index(cls)
        fpr, tpr, _ = roc_curve(y_bin[:, i], proba[:, j])
        plt.plot(fpr, tpr, color=PALETTE[i % len(PALETTE)], lw=2,
                 label=f"{cls} (AUC={auc(fpr, tpr):.3f})")
    plt.plot([0, 1], [0, 1], "k--", alpha=0.4)
    plt.xlabel("Taux de faux positifs")
    plt.ylabel("Taux de vrais positifs")
    plt.title("Courbes ROC par classe — Forêt Aléatoire (one-vs-rest)")
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(f"{FIG_DIR}/courbes_roc_rf.png", dpi=140)
    plt.close()


def _fig_reconstruction_error(train_errors, test_errors, y_bin, threshold):
    _style()
    plt.figure(figsize=(9, 5.5))
    normal_err = test_errors[y_bin == "Normal"]
    attaque_err = test_errors[y_bin == "Attaque"]
    bins = np.linspace(0, np.percentile(test_errors, 99), 60)
    plt.hist(normal_err, bins=bins, alpha=0.6, label="Normal", color="#22d3ee")
    plt.hist(attaque_err, bins=bins, alpha=0.6, label="Attaque", color="#f87171")
    plt.axvline(threshold, color="k", linestyle="--", lw=1.5,
                label=f"Seuil (P95 train) = {threshold:.4f}")
    plt.xlabel("Erreur de reconstruction (MSE)")
    plt.ylabel("Nombre de flux")
    plt.title("Autoencodeur — distribution de l'erreur de reconstruction")
    plt.legend()
    plt.tight_layout()
    plt.savefig(f"{FIG_DIR}/autoencodeur_erreur_reconstruction.png", dpi=140)
    plt.close()


def _fig_importance(rf):
    _style()
    imp = rf.feature_importances_
    idx = np.argsort(imp)[::-1]
    plt.figure(figsize=(10, 6))
    plt.barh([FEATURE_NAMES[i] for i in idx][::-1], imp[idx][::-1],
             color="#6366f1")
    plt.title("Importance des caractéristiques — Forêt Aléatoire")
    plt.xlabel("Importance (Gini)")
    plt.tight_layout()
    plt.savefig(f"{FIG_DIR}/importance_features.png", dpi=140)
    plt.close()


def _fig_time(results):
    _style()
    names = [n for n in results if not n.endswith("*")]
    times = [results[n]["train_time_s"] for n in names]
    plt.figure(figsize=(10, 5.5))
    plt.bar(names, times, color="#22d3ee")
    plt.ylabel("Temps d'entraînement (s)")
    plt.title("Coût d'entraînement par modèle")
    plt.xticks(rotation=20, ha="right")
    plt.tight_layout()
    plt.savefig(f"{FIG_DIR}/temps_entrainement.png", dpi=140)
    plt.close()


if __name__ == "__main__":
    run()