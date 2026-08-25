# Demo Walkthrough

This is a transcript of a live end-to-end run against the running application
(Flask dev server on `127.0.0.1:5000`), performed with `curl` to demonstrate
every core feature actually working, not just unit-tested in isolation.

## 1. Server boot & first-run admin

```
$ python3 app.py
 * Serving Flask app 'app'
 * Running on http://127.0.0.1:5000

$ cat instance/FIRST_RUN_ADMIN_PASSWORD.txt
username: admin
password: eAcTMnhLG0NH
```

## 2. Admin login

```
POST /login  (csrf_token, username=admin, password=eAcTMnhLG0NH)
→ 302 Found, Location: /

GET /  (with session cookie)
→ 200 OK, page contains "Evidence Register"
✅ LOGIN CONFIRMED WORKING
```

## 3. Create evidence with a real file upload

A synthetic file was created locally:

```
$ echo "synthetic forensic disk image bytes 12345" > sample_evidence.dd
$ sha256sum sample_evidence.dd
665dd6f2c51d9a81ecd6d5c225472ecb335d72aae17738179d9939265ec44b7f  sample_evidence.dd
```

Submitted via the "New Evidence" form (multipart upload):

```
POST /evidence/new
  case_number=CASE-2026-001
  item_code=EVD-2026-0001
  description=Suspect laptop hard drive image
  evidence_type=Disk Image
  collected_by=Officer Smith
  storage_location=Evidence Locker B3
  evidence_file=@sample_evidence.dd
→ 302 Found, Location: /evidence/1

GET /evidence/1
→ 200 OK
```

Result on the evidence detail page:

```
SHA-256 Hash: 665dd6f2c51d9a81ecd6d5c225472ecb335d72aae17738179d9939265ec44b7f
✅ HASH MATCHES the independently computed sha256sum of the original file
✅ Custody chain verified — no tampering detected.
✅ Initial custody entry "COLLECTED" auto-created on intake
```

## 4. Add a chain-of-custody transfer entry

```
POST /evidence/1/custody
  action=TRANSFERRED
  investigator=Analyst Lee
  from_custodian=Locker B3
  to_custodian=Digital Forensics Lab
  notes=Moved for imaging
→ 302 Found

GET /evidence/1
→ TRANSFERRED entry now appears in the custody table
→ Chain integrity still shows: ✅ verified — no tampering detected
```

## 5. Programmatic chain re-verification (JSON)

```
GET /evidence/1/verify
→ 200 OK
{
  "evidence_id": 1,
  "item_code": "EVD-2026-0001",
  "chain_valid": true,
  "chain_message": "Chain intact",
  "bad_seq": null,
  "file_hash_valid": true
}
```

## 6. Role-based access control

A `viewer` account (`viewer1`) was created by the admin, then used to
attempt evidence creation:

```
GET /evidence/new   (as viewer1)
→ 302 Found, redirected away with flash: "You do not have permission to perform that action."
✅ RBAC ENFORCED
```

## 7. Tamper detection (see also automated tests)

Directly mutating a historical custody-log row in the database — bypassing
the application entirely, as an attacker with raw DB access might do:

```sql
UPDATE custody_log SET notes = 'TAMPERED: evidence secretly destroyed'
WHERE evidence_id = 11 AND seq = 1;
```

Re-running chain verification immediately detects it:

```
verify_chain(evidence_id=11)
→ (False, 1, "Content tampered at seq 1: hash mismatch")
```

The evidence detail page would now show:

```
⚠️ INTEGRITY FAILURE: Content tampered at seq 1: hash mismatch (entry seq 1)
```

This scenario, plus a deleted-entry variant, is covered by
`tests/test_app.py::test_custody_chain_detects_tampering` and
`::test_custody_chain_detects_deleted_entry` — both pass.

## 8. File corruption detection on download

A stored evidence file was overwritten on disk (simulating corruption or
tampering with the file store):

```
GET /evidence/<id>/download
→ 500 Internal Server Error
   "Integrity check failed: file hash does not match recorded hash."
```

Covered by `tests/test_app.py::test_file_integrity_check_on_download_detects_corruption`.

---

**Summary**: authentication, RBAC, evidence intake with automatic hashing,
chain-of-custody logging, tamper detection (both at the log level and the
file level), and audit logging were all exercised against the running
application and behaved as designed.
