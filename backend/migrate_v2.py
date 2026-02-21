"""
v2.0 Database Migration Script
Adds all new columns to existing SQLite database without losing attack data.
Run once: python migrate_v2.py
"""
import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "honeypot.db")

print(f"Migrating database: {DB_PATH}")

ATTACK_COLUMNS = [
    ("ai_summary",    "TEXT"),
    ("ai_intent",     "TEXT"),
    ("ai_confidence", "REAL"),
    ("ttp_tags",      "JSON"),
    ("tool_guess",    "TEXT"),
    ("raw_command",   "TEXT"),
    ("risk_score",    "REAL DEFAULT 0.0"),
]

PROFILE_COLUMNS = [
    ("threat_level",     "TEXT DEFAULT 'LOW'"),
    ("tool_signatures",  "JSON"),
    ("ttps",             "JSON"),
    ("protocols_used",   "JSON"),
    ("commands_seen",    "JSON"),
    ("ai_report",        "TEXT"),
    ("ai_actor_type",    "TEXT"),
    ("country",          "TEXT"),
    ("city",             "TEXT"),
    ("ja3_hashes",       "JSON"),
]

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

# Get existing columns
def existing_columns(table):
    cur.execute(f"PRAGMA table_info({table})")
    return {row[1] for row in cur.fetchall()}

existing_attack = existing_columns("attack")
existing_profile = existing_columns("attackerprofile")

added = []

for col, dtype in ATTACK_COLUMNS:
    if col not in existing_attack:
        try:
            cur.execute(f"ALTER TABLE attack ADD COLUMN {col} {dtype}")
            added.append(f"attack.{col}")
        except sqlite3.OperationalError as e:
            print(f"  Skip attack.{col}: {e}")

for col, dtype in PROFILE_COLUMNS:
    if col not in existing_profile:
        try:
            cur.execute(f"ALTER TABLE attackerprofile ADD COLUMN {col} {dtype}")
            added.append(f"attackerprofile.{col}")
        except sqlite3.OperationalError as e:
            print(f"  Skip attackerprofile.{col}: {e}")

conn.commit()
conn.close()

if added:
    print(f"[OK] Migration complete! Added {len(added)} columns:")
    for c in added:
        print(f"   + {c}")
else:
    print("[OK] Database already up to date.")
