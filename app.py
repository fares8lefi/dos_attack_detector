"""
API Flask — Serveur de prédiction v3
══════════════════════════════════════════════════════════════════════════════
Compatible avec login_threat_model.pkl (version 3.0)

Features attendues par le modèle :
  status, attempts_last_60s, distinct_users_last_60s,
  time_between_attempts, username_suspicious, ip_is_private,
  hour, is_night

Lancer :
  pip install flask numpy scikit-learn
  python server.py

Endpoints :
  GET  /health            → état du serveur
  POST /predict           → analyser un seul événement de login
  POST /predict/batch     → analyser une liste de logs
  GET  /blocked           → liste des IPs bloquées (session courante)
  POST /unblock           → débloquer une IP manuellement
══════════════════════════════════════════════════════════════════════════════
"""

from flask import Flask, request, jsonify
import pickle
import json
import numpy as np
import pandas as pd
from datetime import datetime

# ─────────────────────────────────────────────────────────────────────────────
# Chargement du modèle
# ─────────────────────────────────────────────────────────────────────────────
try:
    with open("models/login_threat_model.pkl", "rb") as f:
        MODEL = pickle.load(f)
    with open("models/model_metadata.json") as f:
        META = json.load(f)
    print(f" Modèle v{META['version']} chargé")
    print(f"   Accuracy={META['accuracy']} | AUC={META['roc_auc']}")
    print(f"   Features: {META['features']}")
except FileNotFoundError as e:
    print(f" Fichier manquant : {e}")
    print("   Lance d'abord : python trainModel.py")
    exit(1)

SUSPICIOUS_USERS = set(META["suspicious_users"])
# Ordre exact des features tel qu'entraîné
FEATURE_ORDER = [
    "status",
    "attempts_last_60s",
    "distinct_users_last_60s",
    "time_between_attempts",
    "username_suspicious",
    "ip_is_private",
    "hour",
    "is_night",
]

# Stockage en mémoire des IPs bloquées (remplace par MySQL en prod)
blocked_ips: dict = {}   # { "ip": {"reason": ..., "score": ..., "blocked_at": ...} }

app = Flask(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Extraction des features depuis un dict JSON
# ─────────────────────────────────────────────────────────────────────────────
def extract_features(data: dict) -> list:
    """
    Accepte le JSON envoyé par JavaFX et retourne un vecteur numpy
    dans l'ordre exact attendu par le modèle v3.

    Champs JSON :
      ip                      (str)  ex: "203.0.113.42"
      username                (str)  ex: "admin"
      status                  (str)  "FAILED" | "SUCCESS"
      attempts_last_60s       (int)  nombre de tentatives sur cette IP en 60s
      distinct_users_last_60s (int)  comptes différents ciblés en 60s
      time_between_attempts   (int)  secondes depuis la dernière tentative
      timestamp               (str)  "2025-04-27 03:12:00"  (optionnel)
    """
    # 1. status → 1 si FAILED, 0 si SUCCESS
    status = 1 if str(data.get("status", "")).upper() == "FAILED" else 0

    # 2. attempts
    attempts = int(data.get("attempts_last_60s", 1))

    # 3. distinct users
    distinct = int(data.get("distinct_users_last_60s", 1))

    # 4. time between attempts
    time_between = int(data.get("time_between_attempts", 0))

    # 5. username suspicious
    username = str(data.get("username", "")).lower().strip()
    username_suspicious = 1 if username in SUSPICIOUS_USERS else 0

    # 6. IP privée ou publique
    ip = str(data.get("ip", "0.0.0.0"))
    try:
        first_octet = int(ip.split(".")[0])
        ip_is_private = 1 if first_octet in (10, 172, 192) else 0
    except Exception:
        ip_is_private = 0

    # 7. Heure
    timestamp = data.get("timestamp", "")
    try:
        hour = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S").hour
    except Exception:
        hour = datetime.now().hour

    # 8. Nuit (0h-5h ou 23h)
    is_night = 1 if (hour <= 5 or hour >= 23) else 0

    return [status, attempts, distinct, time_between,
            username_suspicious, ip_is_private, hour, is_night]


def score_to_risk(score: float) -> tuple[str, str]:
    """Retourne (risk_level, action) selon le score de probabilité d'attaque."""
    if score >= 0.85:
        return "CRITICAL", "BLOCK"
    elif score >= 0.65:
        return "HIGH", "BLOCK"
    elif score >= 0.40:
        return "MEDIUM", "MONITOR"
    else:
        return "LOW", "ALLOW"


# ─────────────────────────────────────────────────────────────────────────────
# GET /health
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status":         "ok",
        "model_version":  META["version"],
        "accuracy":       META["accuracy"],
        "roc_auc":        META["roc_auc"],
        "blocked_count":  len(blocked_ips),
        "timestamp":      datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })


# ─────────────────────────────────────────────────────────────────────────────
# POST /predict  — un seul événement de login
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/predict", methods=["POST"])
def predict():
    """
    Exemple de body JSON depuis JavaFX :
    {
        "ip":                      "203.0.113.42",
        "username":                "admin",
        "status":                  "FAILED",
        "attempts_last_60s":       8,
        "distinct_users_last_60s": 1,
        "time_between_attempts":   1,
        "timestamp":               "2025-04-27 03:12:00"
    }

    Réponse :
    {
        "ip":         "203.0.113.42",
        "username":   "admin",
        "prediction": "ATTACK",
        "score":      0.9123,
        "risk":       "CRITICAL",
        "action":     "BLOCK",
        "block":      true,
        "already_blocked": false,
        "features":   { ... }
    }
    """
    try:
        data = request.get_json(force=True)
        print(f"\n[RECEIVE] {datetime.now().strftime('%H:%M:%S')} - Prediction Request:")
        print(json.dumps(data, indent=2))
        
        if not data:
            return jsonify({"error": "Body JSON requis"}), 400

        ip       = str(data.get("ip", "unknown"))
        username = str(data.get("username", ""))

        # Vérifier si déjà bloquée
        already_blocked = ip in blocked_ips

        # Extraction + prédiction
        feat        = extract_features(data)
        X_df        = pd.DataFrame([feat], columns=FEATURE_ORDER)
        
        prediction  = int(MODEL.predict(X_df)[0])
        proba       = MODEL.predict_proba(X_df)[0]
        score       = round(float(proba[1]), 4)
        risk, action = score_to_risk(score)

        print(f"[RESULT] Prediction: {'ATTACK' if prediction == 1 else 'NORMAL'}")
        print(f"         Score: {score} | Risk: {risk} | Action: {action}")

        # Bloquer si nécessaire
        if action == "BLOCK" and not already_blocked:
            blocked_ips[ip] = {
                "username":   username,
                "reason":     f"{risk} | score={score}",
                "score":      score,
                "blocked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            print(f" [ACTION] IP BLOQUÉE : {ip}")
        elif action == "MONITOR":
            print(f" [ACTION] IP SOUS SURVEILLANCE : {ip}")
        elif already_blocked:
            print(f" [INFO] IP déjà bloquée : {ip}")

        return jsonify({
            "ip":              ip,
            "username":        username,
            "prediction":      "ATTACK" if prediction == 1 else "NORMAL",
            "score":           score,
            "risk":            risk,
            "action":          action,
            "block":           action == "BLOCK",
            "already_blocked": already_blocked,
            "features": dict(zip(FEATURE_ORDER, feat)),
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ─────────────────────────────────────────────────────────────────────────────
# POST /predict/batch  — liste de logs d'un coup
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/predict/batch", methods=["POST"])
def predict_batch():
    """
    Body : liste JSON de logs (même format que /predict)
    Réponse :
    {
        "total":        15,
        "attacks":      5,
        "ips_to_block": ["203.0.113.42", ...],
        "results":      [ { ... }, ... ]
    }
    """
    try:
        logs = request.get_json(force=True)
        print(f"\n[RECEIVE] {datetime.now().strftime('%H:%M:%S')} - Batch Request ({len(logs) if isinstance(logs, list) else 0} logs)")
        
        if not isinstance(logs, list):
            return jsonify({"error": "Liste JSON attendue"}), 400

        results      = []
        ips_to_block = set()

        for log in logs:
            ip   = str(log.get("ip", "unknown"))
            feat = extract_features(log)
            X_df = pd.DataFrame([feat], columns=FEATURE_ORDER)
            
            pred  = int(MODEL.predict(X_df)[0])
            score = round(float(MODEL.predict_proba(X_df)[0][1]), 4)
            risk, action = score_to_risk(score)

            if action == "BLOCK":
                ips_to_block.add(ip)
                if ip not in blocked_ips:
                    blocked_ips[ip] = {
                        "username":   log.get("username", ""),
                        "reason":     f"Batch | {risk} | score={score}",
                        "score":      score,
                        "blocked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    }

            results.append({
                "ip":         ip,
                "username":   log.get("username", ""),
                "prediction": "ATTACK" if pred == 1 else "NORMAL",
                "score":      score,
                "risk":       risk,
                "action":     action,
                "block":      action == "BLOCK",
            })
            
            print(f"  → Log: {ip} | {log.get('username','')} | Score: {score} | Risk: {risk} | Action: {action}")

        print(f"\n BATCH SUMMARY : {len(results)} logs processed")
        print(f"   • Attacks detected: {sum(1 for r in results if r['prediction']=='ATTACK')}")
        print(f"   • IPs to block: {len(ips_to_block)}")

        return jsonify({
            "total":        len(results),
            "attacks":      sum(1 for r in results if r["prediction"] == "ATTACK"),
            "ips_to_block": list(ips_to_block),
            "results":      results,
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ─────────────────────────────────────────────────────────────────────────────
# GET /blocked  — liste des IPs bloquées
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/blocked", methods=["GET"])
def get_blocked():
    return jsonify({
        "count":   len(blocked_ips),
        "blocked": blocked_ips,
    })


# ─────────────────────────────────────────────────────────────────────────────
# POST /unblock  — débloquer une IP
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/unblock", methods=["POST"])
def unblock():
    """Body : { "ip": "203.0.113.42" }"""
    data = request.get_json(force=True)
    ip   = data.get("ip", "")
    if ip in blocked_ips:
        del blocked_ips[ip]
        print(f"Débloqué : {ip}")
        return jsonify({"status": "unblocked", "ip": ip})
    return jsonify({"status": "not_found", "ip": ip}), 404


# ─────────────────────────────────────────────────────────────────────────────
# Démarrage
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "═" * 55)
    print("  🛡️  Serveur de détection d'intrusion — v3.0")
    print("═" * 55)
    print("  GET  http://localhost:5000/health")
    print("  POST http://localhost:5000/predict")
    print("  POST http://localhost:5000/predict/batch")
    print("  GET  http://localhost:5000/blocked")
    print("  POST http://localhost:5000/unblock")
    print("═" * 55 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=False)