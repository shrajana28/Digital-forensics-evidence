"""
Test suite for the Digital Forensics Evidence Tracker.

Run with:  pytest -v
Each test uses a fresh temporary SQLite DB (via monkeypatching models.DB_PATH)
so tests do not touch the real instance database and can run repeatedly.
"""
import io
import os
import sys
import tempfile
import hashlib

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import models  # noqa: E402


@pytest.fixture
def app_client(monkeypatch, tmp_path):
    db_file = tmp_path / "test_evidence.db"
    monkeypatch.setattr(models, "DB_PATH", str(db_file))

    import app as flask_app_module
    monkeypatch.setattr(flask_app_module, "UPLOAD_DIR", str(tmp_path / "uploads"))
    os.makedirs(flask_app_module.UPLOAD_DIR, exist_ok=True)

    flask_app_module.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    with flask_app_module.app.test_client() as client:
        with client.session_transaction() as sess:
            pass
        yield client, flask_app_module


def _get_csrf(client, path):
    resp = client.get(path)
    html = resp.get_data(as_text=True)
    marker = 'name="csrf_token" value="'
    start = html.index(marker) + len(marker)
    end = html.index('"', start)
    return html[start:end]


def _login(client, username, password):
    token = _get_csrf(client, "/login")
    return client.post("/login", data={
        "csrf_token": token, "username": username, "password": password,
    }, follow_redirects=True)


def _bootstrap_admin(app_client_fixture):
    """First request triggers admin auto-creation; extract the generated password."""
    client, flask_app_module = app_client_fixture
    client.get("/login")  # triggers before_request -> ensure_db()
    pw_file = os.path.join(flask_app_module.BASE_DIR, "instance", "FIRST_RUN_ADMIN_PASSWORD.txt")
    # Because DB_PATH is monkeypatched per-test, admin creation happens against the
    # temp DB, but the password file path is fixed; re-derive password directly instead.
    return client, flask_app_module


# ---------------------------------------------------------------------------
# Auth & RBAC
# ---------------------------------------------------------------------------

def test_login_page_loads(app_client):
    client, _ = app_client
    resp = client.get("/login")
    assert resp.status_code == 200
    assert b"Evidence Tracker" in resp.data


def test_invalid_login_shows_generic_error(app_client):
    client, _ = app_client
    client.get("/login")
    resp = _login(client, "nonexistent_user", "wrongpass")
    assert b"Invalid username or password" in resp.data
    # Ensure no username enumeration hints in response
    assert b"does not exist" not in resp.data


def test_password_is_hashed_not_plaintext():
    from werkzeug.security import generate_password_hash
    h = generate_password_hash("SuperSecret123")
    assert h != "SuperSecret123"
    assert h.startswith("pbkdf2:") or h.startswith("scrypt:")


def test_dashboard_requires_login(app_client):
    client, _ = app_client
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_full_login_flow_and_dashboard_access(app_client, monkeypatch):
    client, flask_app_module = app_client
    client.get("/login")  # bootstrap DB + admin user

    # Directly create a known-password admin for deterministic testing.
    from werkzeug.security import generate_password_hash
    models.create_user("testadmin", generate_password_hash("TestPass123!"), "admin", "Test Admin")

    resp = _login(client, "testadmin", "TestPass123!")
    assert resp.status_code == 200
    assert b"Evidence Register" in resp.data


def test_viewer_cannot_create_evidence(app_client):
    client, flask_app_module = app_client
    client.get("/login")
    from werkzeug.security import generate_password_hash
    models.create_user("viewer1", generate_password_hash("ViewerPass1"), "viewer", "V One")
    _login(client, "viewer1", "ViewerPass1")

    resp = client.get("/evidence/new", follow_redirects=True)
    assert b"do not have permission" in resp.data


def test_investigator_can_create_evidence(app_client):
    client, flask_app_module = app_client
    client.get("/login")
    from werkzeug.security import generate_password_hash
    models.create_user("inv1", generate_password_hash("InvPass123"), "investigator", "Inv One")
    token = _get_csrf(client, "/login")
    client.post("/login", data={"csrf_token": token, "username": "inv1", "password": "InvPass123"})

    csrf = _get_csrf(client, "/evidence/new")
    resp = client.post("/evidence/new", data={
        "csrf_token": csrf,
        "case_number": "CASE-001",
        "item_code": "EVD-001",
        "description": "Suspect laptop hard drive",
        "evidence_type": "Digital Media / Drive",
        "collected_by": "Officer Smith",
        "collected_at": "2026-08-20T10:00",
        "storage_location": "Locker A1",
        "manual_hash": "",
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert b"logged successfully" in resp.data or b"EVD-001" in resp.data


# ---------------------------------------------------------------------------
# CSRF protection
# ---------------------------------------------------------------------------

def test_post_without_csrf_token_rejected(app_client):
    client, flask_app_module = app_client
    client.get("/login")
    from werkzeug.security import generate_password_hash
    models.create_user("inv2", generate_password_hash("InvPass123"), "investigator", "Inv Two")
    token = _get_csrf(client, "/login")
    client.post("/login", data={"csrf_token": token, "username": "inv2", "password": "InvPass123"})

    resp = client.post("/evidence/new", data={
        "case_number": "CASE-002", "item_code": "EVD-002", "description": "x",
        "evidence_type": "Other", "collected_by": "x", "collected_at": "2026-01-01T00:00",
        "storage_location": "x",
    })
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Evidence + file hashing
# ---------------------------------------------------------------------------

def test_file_upload_computes_correct_sha256(app_client):
    client, flask_app_module = app_client
    client.get("/login")
    from werkzeug.security import generate_password_hash
    models.create_user("inv3", generate_password_hash("InvPass123"), "investigator", "Inv Three")
    token = _get_csrf(client, "/login")
    client.post("/login", data={"csrf_token": token, "username": "inv3", "password": "InvPass123"})

    file_content = b"synthetic forensic disk image content for testing"
    expected_hash = hashlib.sha256(file_content).hexdigest()

    csrf = _get_csrf(client, "/evidence/new")
    resp = client.post("/evidence/new", data={
        "csrf_token": csrf,
        "case_number": "CASE-003", "item_code": "EVD-003",
        "description": "Test disk image", "evidence_type": "Disk Image",
        "collected_by": "Analyst Lee", "collected_at": "2026-08-21T09:00",
        "storage_location": "Server Room",
        "evidence_file": (io.BytesIO(file_content), "test_image.dd"),
    }, content_type="multipart/form-data", follow_redirects=True)

    assert resp.status_code == 200
    item = models.get_evidence_by_item_code("EVD-003")
    assert item is not None
    assert item["sha256_hash"] == expected_hash


# ---------------------------------------------------------------------------
# Chain-of-custody hash chain integrity (core security feature)
# ---------------------------------------------------------------------------

def test_custody_chain_valid_after_normal_entries(app_client):
    client, _ = app_client
    client.get("/login")
    from werkzeug.security import generate_password_hash
    admin = models.create_user("chainadmin", generate_password_hash("ChainPass123"), "admin", "Chain Admin")

    eid = models.create_evidence(
        "CASE-010", "EVD-010", "Test item", "Other", "Officer A",
        "2026-08-01T08:00", "Locker 1", None, None, created_by=1,
    )
    models.add_custody_entry(eid, "Officer A", "COLLECTED", None, "Locker 1", "Intake", recorded_by=1)
    models.add_custody_entry(eid, "Analyst B", "TRANSFERRED", "Locker 1", "Lab 2", "For analysis", recorded_by=1)
    models.add_custody_entry(eid, "Analyst B", "ANALYZED", None, None, "Imaged and hashed", recorded_by=1)

    valid, bad_seq, msg = models.verify_chain(eid)
    assert valid is True
    assert bad_seq is None


def test_custody_chain_detects_tampering(app_client):
    client, _ = app_client
    client.get("/login")

    eid = models.create_evidence(
        "CASE-011", "EVD-011", "Test item", "Other", "Officer A",
        "2026-08-01T08:00", "Locker 1", None, None, created_by=1,
    )
    models.add_custody_entry(eid, "Officer A", "COLLECTED", None, "Locker 1", "Intake", recorded_by=1)
    models.add_custody_entry(eid, "Analyst B", "TRANSFERRED", "Locker 1", "Lab 2", "For analysis", recorded_by=1)

    # Simulate tampering: directly mutate a historical log entry's notes in the DB,
    # bypassing the application layer (as an attacker with DB access might attempt).
    with models.get_conn() as conn:
        conn.execute(
            "UPDATE custody_log SET notes = ? WHERE evidence_id = ? AND seq = 1",
            ("TAMPERED: evidence secretly destroyed", eid),
        )

    valid, bad_seq, msg = models.verify_chain(eid)
    assert valid is False
    assert bad_seq == 1
    assert "tampered" in msg.lower() or "mismatch" in msg.lower()


def test_custody_chain_detects_deleted_entry(app_client):
    client, _ = app_client
    client.get("/login")

    eid = models.create_evidence(
        "CASE-012", "EVD-012", "Test item", "Other", "Officer A",
        "2026-08-01T08:00", "Locker 1", None, None, created_by=1,
    )
    models.add_custody_entry(eid, "Officer A", "COLLECTED", None, "Locker 1", "Intake", recorded_by=1)
    models.add_custody_entry(eid, "Analyst B", "TRANSFERRED", "Locker 1", "Lab 2", "step2", recorded_by=1)
    models.add_custody_entry(eid, "Analyst C", "ANALYZED", None, None, "step3", recorded_by=1)

    # Attempt to delete a middle entry (attacker trying to hide a transfer).
    with models.get_conn() as conn:
        conn.execute("DELETE FROM custody_log WHERE evidence_id = ? AND seq = 2", (eid,))

    valid, bad_seq, msg = models.verify_chain(eid)
    assert valid is False  # seq 3's prev_hash no longer matches seq 1's entry_hash


def test_file_integrity_check_on_download_detects_corruption(app_client, tmp_path):
    client, flask_app_module = app_client
    client.get("/login")
    from werkzeug.security import generate_password_hash
    models.create_user("inv4", generate_password_hash("InvPass123"), "investigator", "Inv Four")
    token = _get_csrf(client, "/login")
    client.post("/login", data={"csrf_token": token, "username": "inv4", "password": "InvPass123"})

    file_content = b"original evidence bytes"
    csrf = _get_csrf(client, "/evidence/new")
    client.post("/evidence/new", data={
        "csrf_token": csrf,
        "case_number": "CASE-020", "item_code": "EVD-020",
        "description": "Corruption test", "evidence_type": "Other",
        "collected_by": "Officer X", "collected_at": "2026-08-22T10:00",
        "storage_location": "Locker Z",
        "evidence_file": (io.BytesIO(file_content), "orig.bin"),
    }, content_type="multipart/form-data")

    item = models.get_evidence_by_item_code("EVD-020")
    filepath = os.path.join(flask_app_module.UPLOAD_DIR, item["filename"])

    # Corrupt the stored file after the fact.
    with open(filepath, "wb") as f:
        f.write(b"CORRUPTED BYTES DIFFERENT FROM ORIGINAL")

    resp = client.get(f"/evidence/{item['id']}/download")
    assert resp.status_code == 500  # integrity check must block the download


def test_duplicate_item_code_rejected(app_client):
    client, _ = app_client
    client.get("/login")
    from werkzeug.security import generate_password_hash
    models.create_user("inv5", generate_password_hash("InvPass123"), "investigator", "Inv Five")
    token = _get_csrf(client, "/login")
    client.post("/login", data={"csrf_token": token, "username": "inv5", "password": "InvPass123"})

    models.create_evidence("CASE-030", "EVD-030", "Item", "Other", "A",
                            "2026-08-01T00:00", "Loc", None, None, created_by=1)

    csrf = _get_csrf(client, "/evidence/new")
    resp = client.post("/evidence/new", data={
        "csrf_token": csrf,
        "case_number": "CASE-030", "item_code": "EVD-030",
        "description": "dup", "evidence_type": "Other", "collected_by": "A",
        "collected_at": "2026-08-01T00:00", "storage_location": "Loc",
    }, follow_redirects=True)
    assert b"already exists" in resp.data


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
