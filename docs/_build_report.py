import base64, json, os

FIGS = "analysis/figures"
def b64(p):
    with open(p, "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode()

m = json.load(open("analysis/metrics.json"))
order = ["Forêt Aléatoire","XGBoost","Arbre de Décision","MLP (Deep Learning)",
         "SVM (Linear)","KNN","Régression Log.","Naïf de Bayes",
         "Isolation Forest*","Autoencodeur*"]
def fmt(v): return f"{v*100:.2f}"
rows = ""
for n in order:
    d = m[n]
    tt = "—" if d.get("note") else f"{d['train_time_s']:.2f}"
    itt = "—" if d.get("note") else f"{d['infer_ms_per_flow']:.3f}"
    best = ' class="best"' if n=="Forêt Aléatoire" else ""
    rows += (f"<tr{best}><td class='mn'>{n}</td><td>{fmt(d['accuracy'])}</td>"
             f"<td>{fmt(d['precision'])}</td><td>{fmt(d['recall'])}</td>"
             f"<td>{fmt(d['f1'])}</td><td>{tt}</td><td>{itt}</td></tr>")

html = f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<style>
@page {{ size: A4; margin: 20mm 18mm; }}
* {{ box-sizing: border-box; }}
body {{ font-family: 'Segoe UI', Helvetica, Arial, sans-serif; color:#1e293b;
       font-size: 11pt; line-height: 1.55; }}
h1 {{ font-size: 21pt; color:#4338ca; margin-bottom:2px; }}
h2 {{ font-size: 14.5pt; color:#4338ca; border-bottom:2px solid #c7d2fe;
      padding-bottom:4px; margin-top:26px; }}
h3 {{ font-size:12pt; color:#5b21b6; margin-top:18px; }}
.sub {{ color:#64748b; font-size:10.5pt; margin-top:0; }}
.meta {{ background:#eef2ff; border-left:4px solid #6366f1; padding:10px 14px;
        border-radius:6px; font-size:10pt; margin:14px 0; }}
table {{ border-collapse:collapse; width:100%; font-size:9.7pt; margin:12px 0; }}
th {{ background:#4338ca; color:#fff; padding:7px 6px; text-align:center; }}
td {{ border:1px solid #e2e8f0; padding:6px; text-align:center; }}
td.mn {{ text-align:left; font-weight:600; }}
tr.best {{ background:#ecfdf5; }}
tr.best td.mn {{ color:#047857; }}
tr:nth-child(even):not(.best) {{ background:#f8fafc; }}
figure {{ margin:14px 0; text-align:center; }}
figure img {{ max-width:100%; border:1px solid #e2e8f0; border-radius:6px; }}
figcaption {{ font-size:9pt; color:#64748b; margin-top:5px; font-style:italic; }}
.grid2 {{ display:flex; gap:10px; }}
.grid2 figure {{ flex:1; }}
.kpi {{ display:flex; gap:10px; margin:12px 0; }}
.kpi div {{ flex:1; background:#f1f5f9; border-radius:8px; padding:10px; text-align:center; }}
.kpi .v {{ font-size:17pt; font-weight:700; color:#4338ca; }}
.kpi .l {{ font-size:8.5pt; color:#64748b; }}
code {{ background:#f1f5f9; padding:1px 4px; border-radius:3px; font-size:9.5pt; }}
.foot {{ margin-top:30px; border-top:1px solid #e2e8f0; padding-top:8px;
        font-size:8.5pt; color:#94a3b8; }}
</style></head><body>

<h1>Analyse des performances du moteur de détection par anomalie</h1>
<p class="sub">SENTINEL-IDS — IDS hybride pour réseau local (LAN) — volet apprentissage automatique / profond</p>

<div class="meta"><b>Contexte.</b> Ce document accompagne le mémoire de master
« Étude et mise en place d'un système de détection d'intrusion hybride utilisant la
détection par signature et par anomalie dans un LAN ». Il évalue le moteur d'anomalie
du NIDS, qui complète le moteur par signatures pour couvrir les attaques inconnues
(zero-day) — la complémentarité au cœur de l'approche hybride.</div>

<div class="kpi">
  <div><div class="v">12 000</div><div class="l">flux étiquetés</div></div>
  <div><div class="v">15</div><div class="l">caractéristiques</div></div>
  <div><div class="v">5</div><div class="l">classes de trafic</div></div>
  <div><div class="v">10</div><div class="l">algorithmes comparés</div></div>
</div>

<h2>1. Méthodologie</h2>
<p>Le moteur d'anomalie raisonne au niveau du <b>flux réseau</b> (et non du paquet).
Chaque flux bidirectionnel est résumé par 15 caractéristiques statistiques inspirées
de NSL-KDD et CICIDS2017 : durée, protocole (one-hot TCP/UDP/ICMP), port destination,
volumétrie aller/retour (paquets et octets), débits (octets/s, paquets/s), proportions
de drapeaux TCP (SYN, RST), taille moyenne des paquets, et nombre de ports distincts
contactés par la source (indicateur de balayage). Ce même extracteur
(<code>ml/feature_extraction.py</code>) est utilisé à l'entraînement <i>et</i> en
production, garantissant la cohérence entre le modèle et le NIDS en direct.</p>

<p>Le jeu de données (12 000 flux) est généré avec des distributions par classe et un
<b>recouvrement contrôlé</b> reproduisant les difficultés réelles : hôtes légitimes très
actifs (profils « bursty »), scans lents et discrets, force brute à faible cadence.
Un bruit gaussien est ajouté. Répartition : Normal 6 000, PortScan 1 600, SYN-Flood
1 600, ICMP-Flood 1 400, BruteForce 1 400. Découpage entraînement/test = 75 / 25 %
stratifié, features normalisées (StandardScaler).</p>

<h2>2. Modèles comparés</h2>
<p>Dix familles d'algorithmes sont évaluées, couvrant le spectre du mémoire :
Naïf de Bayes, Arbre de Décision, Forêt Aléatoire, <b>XGBoost</b> (boosting de
gradient), SVM (linéaire), Régression Logistique, k plus proches voisins (KNN),
un <b>perceptron multicouche (MLP, 128-64-32)</b> représentant l'apprentissage
profond, ainsi que deux méthodes non supervisées marquées d'un astérisque
(entraînées uniquement sur le trafic normal, évaluation binaire Normal / Attaque) :
une <b>Isolation Forest</b> et un <b>autoencodeur</b> (réseau encodeur-décodeur
détectant l'anomalie via l'erreur de reconstruction).</p>

<h2>3. Résultats globaux</h2>
<table>
<tr><th>Modèle</th><th>Exactitude</th><th>Précision</th><th>Rappel</th>
<th>F1-score</th><th>Entraînement (s)</th><th>Inférence (ms/flux)</th></tr>
{rows}
</table>
<p style="font-size:9pt;color:#64748b">Valeurs en %. Précision / rappel / F1 en
moyenne macro (multi-classes). <b>* Isolation Forest</b> : non supervisée, métriques
binaires. Ligne verte = meilleur compromis retenu pour la production.</p>

<figure><img src="{b64(FIGS+'/comparaison_modeles.png')}">
<figcaption>Figure 1 — Comparaison des scores (exactitude, précision, rappel, F1)
par algorithme supervisé.</figcaption></figure>

<h2>4. Analyse détaillée du modèle retenu</h2>
<p>La <b>Forêt Aléatoire</b> obtient le meilleur compromis
(F1 ≈ 99,9 %) avec un temps d'inférence négligeable, ce qui la rend adaptée à une
détection en quasi temps réel sur le LAN. Ce résultat est cohérent avec la littérature
du mémoire (Chaitra et al. rapportent RF 99,9 %, SVM 99,8 %, LR 99,3 % sur KDD'99).
L'Arbre de Décision atteint une performance quasi identique pour un coût d'entraînement
40× moindre — un excellent choix si les ressources sont contraintes.</p>

<div class="grid2">
<figure><img src="{b64(FIGS+'/matrice_confusion_rf.png')}">
<figcaption>Figure 2 — Matrice de confusion (Forêt Aléatoire).</figcaption></figure>
<figure><img src="{b64(FIGS+'/courbes_roc_rf.png')}">
<figcaption>Figure 3 — Courbes ROC par classe (one-vs-rest).</figcaption></figure>
</div>

<p>La matrice de confusion montre que les rares erreurs se concentrent à la frontière
<b>Normal ↔ BruteForce</b> : la force brute lente ressemble à un trafic applicatif
légitime, difficulté bien connue en détection d'anomalie. Les floods (SYN, ICMP) et
le balayage de ports, aux signatures statistiques marquées, sont classés sans
ambiguïté (AUC ≈ 1,0).</p>

<figure><img src="{b64(FIGS+'/importance_features.png')}">
<figcaption>Figure 4 — Importance des caractéristiques (Forêt Aléatoire).</figcaption></figure>

<p>Les caractéristiques les plus discriminantes sont le <b>nombre de ports distincts</b>
(révélateur de balayage), le <b>débit de paquets</b> et la <b>proportion de SYN</b>
(révélateurs des inondations). Ce classement guide aussi l'ingénierie des règles du
moteur par signatures.</p>

<figure><img src="{b64(FIGS+'/temps_entrainement.png')}">
<figcaption>Figure 5 — Coût d'entraînement par modèle.</figcaption></figure>

<h2>5. Apprentissage profond et méthodes non supervisées</h2>
<p>Le <b>MLP</b> (réseau de neurones, ~99,5 %) confirme la capacité du DL à égaler les
meilleurs modèles classiques, au prix du temps d'entraînement le plus élevé. <b>XGBoost</b>
(boosting de gradient) rejoint le peloton de tête aux côtés de la Forêt Aléatoire, avec
des temps d'entraînement et d'inférence très compétitifs. Sur des données de flux
tabulaires de cette taille, le DL n'apporte pas de gain décisif face à ces modèles à base
d'arbres ; son intérêt se révèle surtout sur des séquences brutes de paquets, où les
architectures convolutives (CNN1D) et récurrentes (LSTM) évoquées dans la revue de
littérature exploitent les dépendances temporelles.</p>

<p>Deux méthodes purement non supervisées, entraînées sans aucune étiquette d'attaque,
illustrent la détection par anomalie « pure ». L'<b>Isolation Forest</b> atteint un
rappel élevé (~99 %) mais une précision plus faible — beaucoup de faux positifs — ce qui
matérialise le principal défaut de la détection par anomalie souligné dans le mémoire.
L'<b>autoencodeur</b> (réseau encodeur-décodeur) apprend à reconstruire uniquement le
trafic normal ; une erreur de reconstruction élevée (au-delà du seuil P95 mesuré sur le
jeu d'entraînement) signale une anomalie. Il offre un compromis précision/rappel différent
de l'Isolation Forest, illustrant que la sensibilité au seuil est un paramètre clé de ces
méthodes non supervisées.</p>

<figure><img src="{b64(FIGS+'/autoencodeur_erreur_reconstruction.png')}">
<figcaption>Figure 6 — Distribution de l'erreur de reconstruction de l'autoencodeur
(trafic normal vs attaque), avec seuil de décision P95.</figcaption></figure>

<h2>6. Positionnement dans l'architecture hybride</h2>
<p>Ces résultats justifient l'<b>hybridation</b>. Le moteur par signatures traite les
attaques connues avec un taux de faux positifs très faible et une grande
interprétabilité ; le moteur par anomalie (Forêt Aléatoire) rattrape les variantes et
les comportements inédits. La corrélation au niveau du manager (recoupement NIDS + HIDS
sur une même source) réduit encore les faux positifs et élève la confiance des alertes,
répondant directement à la problématique du mémoire : <i>détecter les attaques connues
et inconnues tout en réduisant au maximum le taux de fausses alarmes</i>.</p>

<div class="foot">Document généré automatiquement par <code>ml/evaluate.py</code> +
<code>docs/_build_report.py</code> — SENTINEL-IDS (LAN). Les chiffres sont reproductibles
(graine aléatoire fixée à 42).</div>
</body></html>"""

open("docs/analyse_performances.html","w",encoding="utf-8").write(html)
print("HTML report written")
