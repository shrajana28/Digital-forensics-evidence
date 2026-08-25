"""
models.py
---------
Database access layer for the Digital Forensics Evidence Tracker.

Design notes (security-relevant):
- SQLite accessed only via parameterized queries (no string-formatted SQL)
  to prevent SQL injection.
- Passwords are never stored in plaintext; only salted hashes
  (werkzeug.security, PBKDF2-SHA256) are persisted.
- The chain-of-custody log is hash-chained (each entry embeds the SHA-256
  hash of the previous entry, similar to a blockchain ledger) so that any
  retroactive edit, deletion, or reordering of custody events becomes
  mathematically detectable. See verify_chain().
- Evidence files are hashed with SHA-256 on ingest; the stored hash is
  compared on every retrieval to detect corruption or tampering.
"""

import sqlite3
import hashlib
import os
from datetime import datetime, timezone
from contextlib import contextmanager

DB_PATH = os.path.join(os.path.dirname(__file__), "instance", "evidence.db")

GENESIS_HASH = "0" * 64  # anchor for first custody entry of each evidence item


def utcnow_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def get_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','investigator','viewer')),
                full_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_number TEXT NOT NULL,
                item_code TEXT UNIQUE NOT NULL,
                description TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                collected_by TEXT NOT NULL,
                collected_at TEXT NOT NULL,
                storage_location TEXT NOT NULL,
                filename TEXT,
                sha256_hash TEXT,
                status TEXT NOT NULL DEFAULT 'Collected',
                created_by INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS custody_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                investigator TEXT NOT NULL,
                action TEXT NOT NULL,
                from_custodian TEXT,
                to_custodian TEXT,
                notes TEXT,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                recorded_by INTEGER NOT NULL,
                FOREIGN KEY(evidence_id) REFERENCES evidence(id),
                FOREIGN KEY(recorded_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT,
                action TEXT NOT NULL,
                details TEXT,
                timestamp TEXT NOT NULL,
                ip_address TEXT
            );
            """
        )


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def create_user(username, password_hash, role, full_name):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, full_name, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (username, password_hash, role, full_name, utcnow_iso()),
        )


def get_user_by_username(username):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def list_users():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, username, role, full_name, created_at FROM users ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

def create_evidence(case_number, item_code, description, evidence_type,
                     collected_by, collected_at, storage_location,
                     filename, sha256_hash, created_by):
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO evidence
               (case_number, item_code, description, evidence_type, collected_by,
                collected_at, storage_location, filename, sha256_hash, status,
                created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Collected', ?, ?)""",
            (case_number, item_code, description, evidence_type, collected_by,
             collected_at, storage_location, filename, sha256_hash, created_by,
             utcnow_iso()),
        )
        return cur.lastrowid


def get_evidence(evidence_id):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        return dict(row) if row else None


def get_evidence_by_item_code(item_code):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM evidence WHERE item_code = ?", (item_code,)).fetchone()
        return dict(row) if row else None


def list_evidence(search=None):
    with get_conn() as conn:
        if search:
            like = f"%{search}%"
            rows = conn.execute(
                """SELECT * FROM evidence
                   WHERE case_number LIKE ? OR item_code LIKE ? OR description LIKE ?
                   ORDER BY id DESC""",
                (like, like, like),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM evidence ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def update_evidence_status(evidence_id, status):
    with get_conn() as conn:
        conn.execute("UPDATE evidence SET status = ? WHERE id = ?", (status, evidence_id))


# ---------------------------------------------------------------------------
# Chain-of-custody log (hash-chained, append-only)
# ---------------------------------------------------------------------------

def _compute_entry_hash(prev_hash, evidence_id, seq, timestamp, investigator,
                         action, from_custodian, to_custodian, notes):
    payload = "|".join([
        prev_hash, str(evidence_id), str(seq), timestamp, investigator, action,
        from_custodian or "", to_custodian or "", notes or "",
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def add_custody_entry(evidence_id, investigator, action, from_custodian,
                       to_custodian, notes, recorded_by):
    """Append a tamper-evident entry to an evidence item's custody chain."""
    with get_conn() as conn:
        last = conn.execute(
            "SELECT * FROM custody_log WHERE evidence_id = ? ORDER BY seq DESC LIMIT 1",
            (evidence_id,),
        ).fetchone()
        seq = (last["seq"] + 1) if last else 1
        prev_hash = last["entry_hash"] if last else GENESIS_HASH
        timestamp = utcnow_iso()
        entry_hash = _compute_entry_hash(
            prev_hash, evidence_id, seq, timestamp, investigator, action,
            from_custodian, to_custodian, notes,
        )
        conn.execute(
            """INSERT INTO custody_log
               (evidence_id, seq, timestamp, investigator, action, from_custodian,
                to_custodian, notes, prev_hash, entry_hash, recorded_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (evidence_id, seq, timestamp, investigator, action, from_custodian,
             to_custodian, notes, prev_hash, entry_hash, recorded_by),
        )
        return seq, entry_hash


def get_custody_chain(evidence_id):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM custody_log WHERE evidence_id = ? ORDER BY seq ASC",
            (evidence_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def verify_chain(evidence_id):
    """Recompute every entry hash and confirm linkage + content integrity.

    Returns (is_valid: bool, first_bad_seq: int|None, message: str)
    """
    chain = get_custody_chain(evidence_id)
    expected_prev = GENESIS_HASH
    for entry in chain:
        if entry["prev_hash"] != expected_prev:
            return False, entry["seq"], f"Broken link at seq {entry['seq']}: prev_hash mismatch"
        recomputed = _compute_entry_hash(
            entry["prev_hash"], entry["evidence_id"], entry["seq"], entry["timestamp"],
            entry["investigator"], entry["action"], entry["from_custodian"],
            entry["to_custodian"], entry["notes"],
        )
        if recomputed != entry["entry_hash"]:
            return False, entry["seq"], f"Content tampered at seq {entry['seq']}: hash mismatch"
        expected_prev = entry["entry_hash"]
    return True, None, "Chain intact" if chain else "No custody entries yet"


# ---------------------------------------------------------------------------
# Audit log (system-wide action log, separate from evidence custody chain)
# ---------------------------------------------------------------------------

def log_audit(user_id, username, action, details=None, ip_address=None):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_log (user_id, username, action, details, timestamp, ip_address) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, username, action, details, utcnow_iso(), ip_address),
        )


def list_audit_log(limit=200):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def compute_file_sha256(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()
