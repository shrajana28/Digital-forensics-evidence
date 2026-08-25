# Digital-forensics-evidence-tracker

A working MVP for tracking digital forensics evidence, cryptographic hashes,
investigators, timestamps, and a **tamper-evident chain of custody**.

Built with Flask + SQLite (zero external services required). Intended for
use on authorized systems, with synthetic/test data, in an isolated lab
environment — as scoped for this project.

---

## 1. Features

- **Evidence register**: case number, unique item code, description, type,
  collecting officer, collection timestamp, storage location.
- **Automatic SHA-256 hashing** of any uploaded evidence file at intake, with
  **re-verification on every download** — if the stored file's hash no
  longer matches, the download is blocked and an integrity alert is logged.
- **Hash-chained chain-of-custody log**: every custody event (collected,
  transferred, analyzed, stored, released, destroyed) is appended to a
  per-item ledger where each entry cryptographically embeds the hash of the
  previous entry (see [Security Features](#3-security-features)). Editing,
  deleting, or reordering any past entry is automatically detectable.
- **Role-based access control**: `admin`, `investigator`, `viewer`.
- **System-wide audit log** of logins, evidence changes, custody entries,
  and integrity failures.
- **Search** across case number, item code, and description.
- **One-click integrity re-verification** (JSON endpoint) for any evidence
  item's custody chain and file hash.

---

## 2. Quick Start

```bash
cd evidence_tracker
pip install -r requirements.txt

python3 app.py
# Serving on http://127.0.0.1:5000
```

On first run, the app auto-creates an `admin` account with a random
password, printed to `instance/FIRST_RUN_ADMIN_PASSWORD.txt`:

```bash
cat instance/FIRST_RUN_ADMIN_PASSWORD.txt
```

Log in with those credentials, **then immediately create a named admin
account** for yourself under **Users**, delete the default account (or at
least the password file), and change your password. This file is a
development convenience only — see [Section 5](#5-known-limitations--production-hardening-notes)
for production notes.

### Typical workflow

1. Log in as `admin`.
2. Go to **Users** → create `investigator` accounts for your team.
3. Log in as an investigator → **+ New Evidence** → fill in case details,
   optionally attach a file (it is SHA-256 hashed automatically).
4. Open the evidence item → the first custody entry (`COLLECTED`) is created
   automatically. Add further entries as evidence moves
   (`TRANSFERRED`, `ANALYZED`, `STORED`, `RELEASED`, `DESTROYED`, `NOTE`).
5. The evidence detail page shows a live chain-integrity check
   (✅ verified / ⚠️ tampering detected) and the full custody ledger with
   each entry's hash.
6. Admins can review **Audit Log** for all security-relevant events.

---

## 3. Security Features

| # | Feature | Implementation |
|---|---|---|
| 1 | Password hashing | `werkzeug.security.generate_password_hash` (salted PBKDF2-SHA256); plaintext passwords are never stored or logged. |
| 2 | Session-based authentication | Server-signed Flask session cookie (`HttpOnly`, `SameSite=Lax`); `@login_required` guards every sensitive route. |
| 3 | Role-based access control | `@roles_required(...)` decorator restricts evidence creation / custody entry / user management to `admin`/`investigator`; `viewer` is read-only. |
| 4 | CSRF protection | Per-session random token (`secrets.token_hex(32)`) embedded in every form and validated with constant-time comparison (`secrets.compare_digest`) on every POST. |
| 5 | SQL injection prevention | All database access goes through parameterized queries in `models.py`; no string-formatted SQL anywhere. |
| 6 | Evidence file integrity | SHA-256 computed on upload; **re-verified on every download** — a mismatch aborts the download with HTTP 500 and writes an `INTEGRITY_FAILURE` audit entry. |
| 7 | Tamper-evident chain of custody | Each custody entry stores `prev_hash` (the previous entry's hash) and its own `entry_hash = SHA256(prev_hash \|\| evidence_id \|\| seq \|\| timestamp \|\| investigator \|\| action \|\| from \|\| to \|\| notes)`. `verify_chain()` recomputes every hash and confirms linkage — any edit, deletion, or reorder of history breaks the chain and is flagged on the evidence page and via a JSON verify endpoint. |
| 8 | Audit logging | Every login (success/failure), logout, evidence creation, custody entry, user creation, download, and integrity failure is recorded with timestamp, username, and source IP. |
| 9 | Safe file handling | Uploaded filenames are sanitized (`werkzeug.utils.secure_filename`) and stored under a randomized name outside any web-servable static path; files are only ever served through an authenticated, integrity-checked route. |
| 10 | No username enumeration | Failed logins return an identical generic message regardless of whether the username exists. |
| 11 | Upload size limit | `MAX_CONTENT_LENGTH` caps request bodies (64 MB) to reduce DoS risk from oversized uploads. |
| 12 | Duplicate-evidence prevention | Item codes are enforced unique at the database level, preventing accidental record collisions. |

### Why a hash chain for custody, specifically

Chain of custody is the single most legally sensitive part of a forensics
workflow — if a log entry can be silently altered after the fact (e.g. to
hide an unauthorized access, or to fabricate a transfer that never
happened), the evidentiary value of the whole item is compromised. Chaining
each entry's hash to the one before it (the same core idea used in
blockchains and git commit history) means that changing *any* historical
field — timestamp, investigator, action, or notes — changes that entry's
hash, which no longer matches what the *next* entry recorded as
`prev_hash`. The break is detected automatically and shown prominently on
the evidence page, rather than requiring someone to manually audit a log by
eye.

---

## 4. Testing

Automated tests (`pytest`) cover authentication, RBAC, CSRF enforcement,
file-hash correctness, duplicate-item rejection, and — most importantly —
custody-chain integrity, including two adversarial scenarios where a test
directly mutates or deletes a row in the underlying SQLite database (as an
attacker with raw DB access might attempt) and confirms `verify_chain()`
still detects it.

```bash
pip install -r requirements.txt
pytest tests/test_app.py -v
```

**Latest run: 14/14 passed** — full output saved in
[`tests/test_results.txt`](tests/test_results.txt).

```
tests/test_app.py::test_login_page_loads PASSED
tests/test_app.py::test_invalid_login_shows_generic_error PASSED
tests/test_app.py::test_password_is_hashed_not_plaintext PASSED
tests/test_app.py::test_dashboard_requires_login PASSED
tests/test_app.py::test_full_login_flow_and_dashboard_access PASSED
tests/test_app.py::test_viewer_cannot_create_evidence PASSED
tests/test_app.py::test_investigator_can_create_evidence PASSED
tests/test_app.py::test_post_without_csrf_token_rejected PASSED
tests/test_app.py::test_file_upload_computes_correct_sha256 PASSED
tests/test_app.py::test_custody_chain_valid_after_normal_entries PASSED
tests/test_app.py::test_custody_chain_detects_tampering PASSED
tests/test_app.py::test_custody_chain_detects_deleted_entry PASSED
tests/test_app.py::test_file_integrity_check_on_download_detects_corruption PASSED
tests/test_app.py::test_duplicate_item_code_rejected PASSED
============================== 14 passed in 3.92s ===============================
```

A full manual end-to-end run (server started, admin login, evidence created
with a real file upload, hash verified against `sha256sum`, custody entry
added, chain re-verified, RBAC checked for a `viewer` account) was also
performed against the live app via `curl` — see [`demo.md`](demo.md) for the
transcript.

---

## 5. Known Limitations / Production Hardening Notes

This is an MVP for a lab/demo environment, not a production deployment. If
adapting for real casework, additionally consider:

- **Transport security**: run behind HTTPS (e.g. reverse proxy with TLS);
  set `SESSION_COOKIE_SECURE = True` once on HTTPS.
- **Production WSGI server**: replace the Flask dev server (`app.run`) with
  gunicorn/uwsgi behind nginx.
- **Secret management**: set `EVIDENCE_TRACKER_SECRET` via environment
  variable / secrets manager rather than relying on the auto-generated
  fallback, so sessions survive restarts and aren't regenerated per-process.
  Move the first-run admin credential out of a plaintext file and into an
  interactive setup step or secrets manager.
- **Password policy / MFA**: enforce stronger password rules and add
  multi-factor authentication for admin/investigator accounts.
- **Rate limiting**: add login rate limiting / lockout to blunt brute-force
  attempts (not currently implemented).
- **Digital signatures**: for court-grade non-repudiation, consider having
  each custody entry additionally signed with the recording investigator's
  private key, not just hash-chained.
- **Backups & WORM storage**: pair the app-level hash chain with
  write-once-read-many (WORM) storage or periodic external notarization
  (e.g. publishing chain roots to an external timestamping service) so the
  chain's integrity doesn't rely solely on the same database it's stored in.
- **File storage at scale**: move evidence files to dedicated
  write-protected storage (e.g. object storage with object-lock) instead of
  local disk.

---

## 6. Project Structure

```
evidence_tracker/
├── app.py                  # Flask routes, auth, RBAC, CSRF
├── models.py                # SQLite data layer + hash-chain logic
├── requirements.txt
├── README.md
├── demo.md                  # Recorded demo transcript / walkthrough
├── templates/                # Jinja2 HTML templates
│   ├── base.html
│   ├── login.html
│   ├── dashboard.html
│   ├── add_evidence.html
│   ├── evidence_detail.html
│   ├── admin_users.html
│   └── audit_log.html
├── static/
│   └── style.css
├── tests/
│   ├── test_app.py           # 14 automated tests
│   └── test_results.txt      # Latest pytest run output
├── instance/                 # SQLite DB + first-run admin password (gitignored contents)
└── uploads/                  # Uploaded evidence files (randomized filenames)
```

---

## 7. Data Model Summary

- **users**: `id, username, password_hash, role, full_name, created_at`
- **evidence**: `id, case_number, item_code (unique), description, evidence_type, collected_by, collected_at, storage_location, filename, sha256_hash, status, created_by, created_at`
- **custody_log**: `id, evidence_id, seq, timestamp, investigator, action, from_custodian, to_custodian, notes, prev_hash, entry_hash, recorded_by`
- **audit_log**: `id, user_id, username, action, details, timestamp, ip_address`

---

## Disclaimer

Built and tested against synthetic sample data in an isolated environment.
Not audited for production/court-grade forensic use as-is — see
[Section 5](#5-known-limitations--production-hardening-notes) before any
real deployment.
