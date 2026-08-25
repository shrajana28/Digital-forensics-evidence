"""
app.py
------
Digital Forensics Evidence Tracker - Flask application.

Security features implemented (see README.md for full write-up):
  1. Password hashing with werkzeug (PBKDF2-SHA256, salted).
  2. Session-based auth with server-side session secret; login required
     on every sensitive route via @login_required.
  3. Role-based access control (admin / investigator / viewer) via @roles_required.
  4. CSRF protection on all state-changing POST forms (token in session).
  5. Parameterized SQL everywhere (see models.py) — no string-built queries.
  6. SHA-256 file hashing on upload + integrity re-check on download.
  7. Hash-chained, append-only chain-of-custody log (tamper-evident).
  8. System-wide audit log of security-relevant actions (login, evidence
     add, custody entries, failed logins).
  9. Secure filename handling for uploads (werkzeug.secure_filename) and
     files stored outside any web-servable static path, served only via
     an authenticated route.
  10. Generic error messages on login (no username enumeration).
"""

import os
import secrets
from functools import wraps
from datetime import datetime

from flask import (
    Flask, render_template, request, redirect, url_for, session, flash,
    send_from_directory, abort, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

import models

BASE_DIR = os.path.dirname(__file__)
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("EVIDENCE_TRACKER_SECRET", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024  # 64 MB upload cap
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

ROLES = ("admin", "investigator", "viewer")


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*allowed_roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login", next=request.path))
            if session.get("role") not in allowed_roles:
                flash("You do not have permission to perform that action.", "error")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def current_user():
    if "user_id" not in session:
        return None
    return {"id": session["user_id"], "username": session["username"], "role": session["role"]}


def gen_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def check_csrf():
    token = request.form.get("csrf_token", "")
    if not token or not secrets.compare_digest(token, session.get("csrf_token", "")):
        abort(400, description="Invalid or missing CSRF token")


app.jinja_env.globals["csrf_token"] = gen_csrf_token
app.jinja_env.globals["current_user"] = current_user


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------

@app.before_request
def ensure_db():
    models.init_db()
    # First-run convenience: create a default admin if no users exist.
    if not models.list_users():
        pw = secrets.token_urlsafe(9)
        models.create_user("admin", generate_password_hash(pw), "admin", "System Administrator")
        os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
        with open(os.path.join(BASE_DIR, "instance", "FIRST_RUN_ADMIN_PASSWORD.txt"), "w") as f:
            f.write(f"username: admin\npassword: {pw}\n"
                    f"Change this immediately after first login and delete this file.\n")


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = models.get_user_by_username(username)
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            gen_csrf_token()
            models.log_audit(user["id"], user["username"], "LOGIN_SUCCESS",
                              ip_address=request.remote_addr)
            nxt = request.args.get("next") or url_for("dashboard")
            return redirect(nxt)
        # Generic message: don't reveal whether username exists.
        models.log_audit(None, username, "LOGIN_FAILURE", ip_address=request.remote_addr)
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    user = current_user()
    if user:
        models.log_audit(user["id"], user["username"], "LOGOUT", ip_address=request.remote_addr)
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.route("/")
@login_required
def dashboard():
    search = request.args.get("q", "").strip() or None
    items = models.list_evidence(search)
    return render_template("dashboard.html", items=items, search=search or "")


# ---------------------------------------------------------------------------
# Evidence routes
# ---------------------------------------------------------------------------

@app.route("/evidence/new", methods=["GET", "POST"])
@roles_required("admin", "investigator")
def new_evidence():
    if request.method == "POST":
        check_csrf()
        user = current_user()

        case_number = request.form.get("case_number", "").strip()
        item_code = request.form.get("item_code", "").strip()
        description = request.form.get("description", "").strip()
        evidence_type = request.form.get("evidence_type", "").strip()
        collected_by = request.form.get("collected_by", "").strip()
        collected_at = request.form.get("collected_at", "").strip()
        storage_location = request.form.get("storage_location", "").strip()

        errors = []
        if not case_number: errors.append("Case number is required.")
        if not item_code: errors.append("Item code is required.")
        if not description: errors.append("Description is required.")
        if not evidence_type: errors.append("Evidence type is required.")
        if not collected_by: errors.append("Collected-by is required.")
        if not collected_at: errors.append("Collection date/time is required.")
        if not storage_location: errors.append("Storage location is required.")
        if models.get_evidence_by_item_code(item_code):
            errors.append(f"Item code '{item_code}' already exists.")

        filename = None
        sha256_hash = request.form.get("manual_hash", "").strip() or None

        file = request.files.get("evidence_file")
        if file and file.filename:
            safe_name = secure_filename(file.filename)
            unique_name = f"{secrets.token_hex(8)}_{safe_name}"
            filepath = os.path.join(UPLOAD_DIR, unique_name)
            file.save(filepath)
            filename = unique_name
            sha256_hash = models.compute_file_sha256(filepath)

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("add_evidence.html", form=request.form)

        evidence_id = models.create_evidence(
            case_number, item_code, description, evidence_type, collected_by,
            collected_at, storage_location, filename, sha256_hash, user["id"],
        )
        # First custody entry: initial collection, anchored to genesis hash.
        models.add_custody_entry(
            evidence_id, investigator=collected_by, action="COLLECTED",
            from_custodian=None, to_custodian=storage_location,
            notes="Initial intake into evidence tracker.", recorded_by=user["id"],
        )
        models.log_audit(user["id"], user["username"], "EVIDENCE_CREATED",
                          details=f"item_code={item_code}", ip_address=request.remote_addr)
        flash(f"Evidence '{item_code}' logged successfully.", "success")
        return redirect(url_for("evidence_detail", evidence_id=evidence_id))

    return render_template("add_evidence.html", form={})


@app.route("/evidence/<int:evidence_id>")
@login_required
def evidence_detail(evidence_id):
    item = models.get_evidence(evidence_id)
    if not item:
        abort(404)
    chain = models.get_custody_chain(evidence_id)
    valid, bad_seq, message = models.verify_chain(evidence_id)
    return render_template(
        "evidence_detail.html", item=item, chain=chain,
        chain_valid=valid, bad_seq=bad_seq, chain_message=message,
    )


@app.route("/evidence/<int:evidence_id>/custody", methods=["POST"])
@roles_required("admin", "investigator")
def add_custody(evidence_id):
    check_csrf()
    item = models.get_evidence(evidence_id)
    if not item:
        abort(404)
    user = current_user()

    investigator = request.form.get("investigator", "").strip()
    action = request.form.get("action", "").strip()
    from_custodian = request.form.get("from_custodian", "").strip() or None
    to_custodian = request.form.get("to_custodian", "").strip() or None
    notes = request.form.get("notes", "").strip() or None

    if not investigator or not action:
        flash("Investigator and action are required for a custody entry.", "error")
        return redirect(url_for("evidence_detail", evidence_id=evidence_id))

    models.add_custody_entry(evidence_id, investigator, action, from_custodian,
                              to_custodian, notes, user["id"])

    status_map = {
        "COLLECTED": "Collected", "TRANSFERRED": "In Transit", "ANALYZED": "Under Analysis",
        "STORED": "In Storage", "RELEASED": "Released", "DESTROYED": "Destroyed",
    }
    if action in status_map:
        models.update_evidence_status(evidence_id, status_map[action])

    models.log_audit(user["id"], user["username"], "CUSTODY_ENTRY_ADDED",
                      details=f"evidence_id={evidence_id} action={action}",
                      ip_address=request.remote_addr)
    flash("Custody entry recorded.", "success")
    return redirect(url_for("evidence_detail", evidence_id=evidence_id))


@app.route("/evidence/<int:evidence_id>/download")
@login_required
def download_evidence(evidence_id):
    item = models.get_evidence(evidence_id)
    if not item or not item["filename"]:
        abort(404)
    filepath = os.path.join(UPLOAD_DIR, item["filename"])
    if not os.path.isfile(filepath):
        abort(404)
    # Integrity check on every retrieval.
    current_hash = models.compute_file_sha256(filepath)
    if current_hash != item["sha256_hash"]:
        models.log_audit(session.get("user_id"), session.get("username"),
                          "INTEGRITY_FAILURE",
                          details=f"evidence_id={evidence_id} stored file hash mismatch",
                          ip_address=request.remote_addr)
        abort(500, description="Integrity check failed: file hash does not match recorded hash.")
    models.log_audit(session.get("user_id"), session.get("username"), "EVIDENCE_DOWNLOADED",
                      details=f"evidence_id={evidence_id}", ip_address=request.remote_addr)
    return send_from_directory(UPLOAD_DIR, item["filename"], as_attachment=True,
                                download_name=item["item_code"] + "_" + item["filename"].split("_", 1)[-1])


@app.route("/evidence/<int:evidence_id>/verify")
@login_required
def verify_evidence(evidence_id):
    """JSON endpoint: re-verify the custody chain + file hash on demand."""
    item = models.get_evidence(evidence_id)
    if not item:
        abort(404)
    valid, bad_seq, message = models.verify_chain(evidence_id)
    file_ok = None
    if item["filename"]:
        filepath = os.path.join(UPLOAD_DIR, item["filename"])
        if os.path.isfile(filepath):
            file_ok = models.compute_file_sha256(filepath) == item["sha256_hash"]
    return jsonify({
        "evidence_id": evidence_id, "item_code": item["item_code"],
        "chain_valid": valid, "chain_message": message, "bad_seq": bad_seq,
        "file_hash_valid": file_ok,
    })


# ---------------------------------------------------------------------------
# Admin: user management + audit log
# ---------------------------------------------------------------------------

@app.route("/admin/users", methods=["GET", "POST"])
@roles_required("admin")
def admin_users():
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        if role not in ROLES:
            flash("Invalid role.", "error")
        elif not username or not password or len(password) < 8:
            flash("Username required; password must be at least 8 characters.", "error")
        elif models.get_user_by_username(username):
            flash("Username already exists.", "error")
        else:
            models.create_user(username, generate_password_hash(password), role, full_name)
            user = current_user()
            models.log_audit(user["id"], user["username"], "USER_CREATED",
                              details=f"new_user={username} role={role}",
                              ip_address=request.remote_addr)
            flash(f"User '{username}' created.", "success")
        return redirect(url_for("admin_users"))
    return render_template("admin_users.html", users=models.list_users(), roles=ROLES)


@app.route("/admin/audit")
@roles_required("admin")
def admin_audit():
    return render_template("audit_log.html", entries=models.list_audit_log())


if __name__ == "__main__":
    models.init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
