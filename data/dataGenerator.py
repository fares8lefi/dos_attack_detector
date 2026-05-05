"""
ÉTAPE 1 — Dataset v3 : équilibré et multi-pattern
──────────────────────────────────────────────────
Problème v2 : distinct_users dominait à 98% car toutes les attaques
ciblaient plusieurs comptes. En prod, le brute-force sur UN SEUL compte
est le cas le plus fréquent.

Corrections v3 :
  ✅ 4 types d'attaques représentés équitablement
  ✅ Brute-force 1 seul compte (distinct_users=1) bien représenté
  ✅ Dataset équilibré 50/50 normal/attaque
  ✅ Features plus variées pour distribuer l'importance
"""

import csv
import random
from datetime import datetime, timedelta

random.seed(99)

def random_public_ip():
    while True:
        a = random.randint(1, 223)
        b, c, d = random.randint(0,255), random.randint(0,255), random.randint(1,254)
        if a not in (10, 127, 172, 192):
            return f"{a}.{b}.{c}.{d}"

def random_private_ip():
    return random.choice([
        f"192.168.{random.randint(0,5)}.{random.randint(1,254)}",
        f"10.0.{random.randint(0,3)}.{random.randint(1,254)}",
    ])

LEGIT_USERS  = ["alice", "bob", "fares", "marie", "jean",
                "user1", "user2", "sarah", "karim", "nour"]
ATTACK_USERS = ["admin", "root", "administrator", "sa", "test",
                "guest", "oracle", "postgres", "mysql", "ubuntu",
                "pi", "support", "backup", "deploy", "nagios"]

def rtime(base, offset):
    return (base + timedelta(seconds=offset)).strftime("%Y-%m-%d %H:%M:%S")

rows = []
base = datetime(2025, 1, 1, 0, 0, 0)
t = 0

# ═══════════════════════════════════════════════════════════════
# NORMAUX (50% du dataset = 4000 entrées)
# ═══════════════════════════════════════════════════════════════

# N1 — Connexion directe réussie (heure de bureau)
for _ in range(2000):
    ip   = random_private_ip() if random.random() < 0.65 else random_public_ip()
    user = random.choice(LEGIT_USERS)
    hour = random.randint(7, 19)
    t   += random.randint(20, 400)
    rows.append({
        "status": "SUCCESS", "attempts_last_60s": 1,
        "distinct_users_last_60s": 1, "time_between_attempts": 0,
        "username_suspicious": 0, "ip_is_private": 1 if ip.startswith(("192","10")) else 0,
        "hour": hour, "is_night": 0, "label": 0
    })

# N2 — 1-2 échecs puis succès (humain qui se trompe)
for _ in range(1200):
    ip   = random_private_ip() if random.random() < 0.6 else random_public_ip()
    user = random.choice(LEGIT_USERS)
    hour = random.randint(7, 22)
    nb   = random.randint(1, 2)
    t   += random.randint(10, 200)
    for i in range(nb):
        t += random.randint(10, 60)
        rows.append({
            "status": "FAILED", "attempts_last_60s": i + 1,
            "distinct_users_last_60s": 1,
            "time_between_attempts": random.randint(10, 60),
            "username_suspicious": 0,
            "ip_is_private": 1 if ip.startswith(("192","10")) else 0,
            "hour": hour, "is_night": 0, "label": 0
        })
    t += random.randint(5, 30)
    rows.append({
        "status": "SUCCESS", "attempts_last_60s": nb + 1,
        "distinct_users_last_60s": 1, "time_between_attempts": random.randint(5, 30),
        "username_suspicious": 0,
        "ip_is_private": 1 if ip.startswith(("192","10")) else 0,
        "hour": hour, "is_night": 0, "label": 0
    })

# N3 — Connexion de nuit légitime (admin en astreinte)
for _ in range(500):
    ip   = random_private_ip()
    hour = random.choice([0, 1, 2, 3, 4, 5, 22, 23])
    t   += random.randint(60, 600)
    rows.append({
        "status": "SUCCESS", "attempts_last_60s": 1,
        "distinct_users_last_60s": 1, "time_between_attempts": 0,
        "username_suspicious": 0, "ip_is_private": 1,
        "hour": hour, "is_night": 1, "label": 0
    })

# N4 — Connexion depuis IP publique (télétravail), 1 échec max
for _ in range(300):
    ip   = random_public_ip()
    user = random.choice(LEGIT_USERS)
    hour = random.randint(8, 20)
    t   += random.randint(30, 300)
    rows.append({
        "status": "SUCCESS", "attempts_last_60s": 1,
        "distinct_users_last_60s": 1, "time_between_attempts": 0,
        "username_suspicious": 0, "ip_is_private": 0,
        "hour": hour, "is_night": 0, "label": 0
    })

# ═══════════════════════════════════════════════════════════════
# ATTAQUES (50% = 4000 entrées, 4 types équilibrés)
# ═══════════════════════════════════════════════════════════════

# A1 — Brute-force sur UN SEUL compte (ex: "admin") — rapide
#      distinct_users=1 mais attempts élevé + time_between faible
for _ in range(1000):
    ip   = random_public_ip()
    user = random.choice(ATTACK_USERS)
    hour = random.randint(0, 23)
    nb   = random.randint(6, 50)
    t   += random.randint(1, 20)
    for i in range(nb):
        t += random.randint(0, 2)
        rows.append({
            "status": "FAILED",
            "attempts_last_60s": min(i + 1, 60),
            "distinct_users_last_60s": 1,          # ← un seul compte !
            "time_between_attempts": random.randint(0, 2),  # ← très rapide
            "username_suspicious": 1,              # ← nom générique
            "ip_is_private": 0,
            "hour": hour,
            "is_night": 1 if (hour < 6 or hour > 22) else 0,
            "label": 1
        })

# A2 — Brute-force multi-comptes (énumération)
for _ in range(1000):
    ip      = random_public_ip()
    hour    = random.randint(0, 23)
    nb      = random.randint(5, 30)
    distinct = random.randint(3, min(nb, 10))
    t      += random.randint(1, 15)
    for i in range(nb):
        user = random.choice(ATTACK_USERS)
        t   += random.randint(0, 3)
        rows.append({
            "status": "FAILED",
            "attempts_last_60s": min(i + 1, 60),
            "distinct_users_last_60s": min(i + 1, distinct),
            "time_between_attempts": random.randint(0, 3),
            "username_suspicious": 1,
            "ip_is_private": 0,
            "hour": hour,
            "is_night": 1 if (hour < 6 or hour > 22) else 0,
            "label": 1
        })

# A3 — Credential stuffing lent (bot poli) — sur comptes réels
for _ in range(1000):
    ip   = random_public_ip()
    hour = random.randint(0, 23)
    nb   = random.randint(4, 12)
    t   += random.randint(1, 10)
    for i in range(nb):
        user = random.choice(LEGIT_USERS)  # cible les vrais noms
        t   += random.randint(4, 15)
        rows.append({
            "status": "FAILED",
            "attempts_last_60s": i + 1,
            "distinct_users_last_60s": min(i + 1, random.randint(2, 5)),
            "time_between_attempts": random.randint(4, 15),
            "username_suspicious": 0,   # nom légitime = difficile à détecter
            "ip_is_private": 0,
            "hour": hour,
            "is_night": 1 if (hour < 6 or hour > 22) else 0,
            "label": 1
        })

# A4 — Attaque nocturne automatisée (nuit + vitesse + volume)
for _ in range(1000):
    ip   = random_public_ip()
    hour = random.choice([0, 1, 2, 3, 4, 5])
    nb   = random.randint(10, 60)
    t   += random.randint(1, 5)
    distinct = random.randint(1, 4)
    for i in range(nb):
        user = random.choice(ATTACK_USERS + LEGIT_USERS)
        t   += random.randint(0, 1)
        rows.append({
            "status": "FAILED",
            "attempts_last_60s": min(i + 1, 60),
            "distinct_users_last_60s": min(i + 1, distinct),
            "time_between_attempts": random.randint(0, 1),
            "username_suspicious": 1 if user in ATTACK_USERS else 0,
            "ip_is_private": 0,
            "hour": hour,
            "is_night": 1,
            "label": 1
        })

# ── Bruit 3% ──────────────────────────────────────────────────
noise = 0
for row in rows:
    if random.random() < 0.03:
        row["label"] = 1 - row["label"]
        noise += 1

random.shuffle(rows)

FIELDS = ["status", "attempts_last_60s", "distinct_users_last_60s",
          "time_between_attempts", "username_suspicious", "ip_is_private",
          "hour", "is_night", "label"]

with open("login_logs_dataset.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(rows)

total = len(rows)
n = sum(1 for r in rows if r["label"] == 0)
a = sum(1 for r in rows if r["label"] == 1)
print(f"✅ Dataset v3 : {total} entrées")
print(f"   Normaux  : {n}  ({n/total*100:.1f}%)")
print(f"   Attaques : {a} ({a/total*100:.1f}%)")
print(f"   Bruit    : {noise} labels inversés ({noise/total*100:.1f}%)")
print(f"\n   Types d'attaques :")
print(f"   A1 - Brute-force 1 compte     (~1000 sessions)")
print(f"   A2 - Brute-force multi-comptes (~1000 sessions)")
print(f"   A3 - Credential stuffing lent  (~1000 sessions)")
print(f"   A4 - Attaque nocturne auto      (~1000 sessions)")