

import pandas as pd
import numpy as np
import pickle
import json
from sklearn.ensemble        import GradientBoostingClassifier, RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing   import StandardScaler
from sklearn.metrics         import (classification_report, confusion_matrix,
                                     roc_auc_score, accuracy_score)

# ── 1. Chargement ────────────────────────────────────────────────────────────
print("Chargement du dataset v3...")
df = pd.read_csv(r"../data/login_logs_dataset.csv")
print(f"   {len(df)} entrées | colonnes: {list(df.columns)}")

n = (df["label"] == 0).sum()
a = (df["label"] == 1).sum()
print(f"   Normal: {n} ({n/len(df)*100:.1f}%) | Attaque: {a} ({a/len(df)*100:.1f}%)")

# ── 2. Features (déjà encodées dans v3) ──────────────────────────────────────
FEATURES = [
    "status",                  # FAILED=1, SUCCESS=0  (déjà encodé dans v3)
    "attempts_last_60s",
    "distinct_users_last_60s",
    "time_between_attempts",
    "username_suspicious",
    "ip_is_private",
    "hour",
    "is_night",
]

from sklearn.utils import resample

# ── 2. Encodage + équilibrage ────────────────────────────────────────────────
# Encoder status string → int
df["status"] = (df["status"] == "FAILED").astype(int)

# Équilibrer le dataset (sous-échantillonner la classe majoritaire)
df_normal  = df[df["label"] == 0]
df_attack  = df[df["label"] == 1]
target     = min(len(df_normal), len(df_attack))   # prendre le min

df_normal_bal  = resample(df_normal,  n_samples=target, random_state=42)
df_attack_bal  = resample(df_attack,  n_samples=target, random_state=42)
df = pd.concat([df_normal_bal, df_attack_bal]).sample(frac=1, random_state=42)

print(f"   Après équilibrage → Normal: {(df['label']==0).sum()} | Attaque: {(df['label']==1).sum()}")

X = df[FEATURES]
y = df["label"]

print(f"\n🔧 Features: {FEATURES}")

# ── 3. Split ─────────────────────────────────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f" Train: {len(X_train)} | Test: {len(X_test)}")

scaler      = StandardScaler()
X_train_sc  = scaler.fit_transform(X_train)
X_test_sc   = scaler.transform(X_test)

# ── 4. Entraînement ──────────────────────────────────────────────────────────
print("\n Entraînement Gradient Boosting...")
model = GradientBoostingClassifier(
    n_estimators=200,
    max_depth=4,
    learning_rate=0.08,
    subsample=0.8,
    min_samples_split=15,
    max_features="sqrt",    # force à utiliser plusieurs features
    random_state=42,
)
model.fit(X_train, y_train)

# ── 5. Évaluation ────────────────────────────────────────────────────────────
print("\n Évaluation...")
y_pred      = model.predict(X_test)
y_pred_prob = model.predict_proba(X_test)[:, 1]

acc = accuracy_score(y_test, y_pred)
auc = roc_auc_score(y_test, y_pred_prob)

print(f"\n   Accuracy : {acc:.4f} ({acc*100:.1f}%)")
print(f"   ROC-AUC  : {auc:.4f}")
print(f"\n{classification_report(y_test, y_pred, target_names=['Normal','Attaque'])}")

cm = confusion_matrix(y_test, y_pred)
print(f"   Matrice de confusion:")
print(f"   [[TN={cm[0][0]}  FP={cm[0][1]}]")
print(f"    [FN={cm[1][0]}  TP={cm[1][1]}]]")

# Importance des features
print("\n Importance des features:")
importances = sorted(zip(FEATURES, model.feature_importances_),
                     key=lambda x: x[1], reverse=True)
for feat, imp in importances:
    bar = "█" * int(imp * 60)
    print(f"   {feat:<30} {bar} {imp:.4f}")

# Cross-val
cv = cross_val_score(model, X, y, cv=5, scoring="f1")
print(f"\n   Cross-val F1 (5-fold): {cv.mean():.4f} ± {cv.std():.4f}")

# ── 6. Export ────────────────────────────────────────────────────────────────
print("\nExport du modèle...")
with open("../models/login_threat_model.pkl", "wb") as f:
    pickle.dump(model, f)
with open("../models/login_threat_scaler.pkl", "wb") as f:
    pickle.dump(scaler, f)

SUSPICIOUS_USERS = [
    "admin","root","administrator","sa","test","guest",
    "oracle","postgres","mysql","ubuntu","pi",
    "support","backup","deploy","nagios"
]

metadata = {
    "features": FEATURES,
    "suspicious_users": SUSPICIOUS_USERS,
    "accuracy": round(acc, 4),
    "roc_auc": round(auc, 4),
    "threshold": 0.5,
    "version": "3.0",
    "attack_types": [
        "A1: brute-force single account (attempts↑, time↓, distinct=1)",
        "A2: brute-force multi-account (distinct↑)",
        "A3: credential stuffing slow (attempts moderate, time moderate)",
        "A4: automated night attack (is_night=1, time↓, volume↑)"
    ]
}
with open("../models/model_metadata.json", "w") as f:
    json.dump(metadata, f, indent=2)

print("   ✅ login_threat_model.pkl")
print("   ✅ login_threat_scaler.pkl")
print("   ✅ model_metadata.json  (version 3.0)")
print("\n🎉 Entraînement v3 terminé !")