# Secure Code Review Report

**Project:** CodeAlpha_SecureCodingReview – Task 3
**Reviewer:** Aqil Nagiyev (aqilnagiyev2007@gmail.com)
**Target:** `vulnerable_app.py` – a small Python/Flask web app (login, search, ping, file download, profile)
**Language / framework:** Python 3, Flask, SQLite
**Method:** manual code inspection against the OWASP Top 10 and CWE, then dynamic verification with attack payloads (`verify_fixes.py`). Static analyzers such as **Bandit** (`bandit -r .`) and **Semgrep** are recommended as a follow-up for automated scanning.

## 1. Summary

| # | Vulnerability | Location | CWE | OWASP 2021 | Severity |
|---|---|---|---|---|---|
| V3 | SQL injection | `/login` | CWE-89 | A03 Injection | **Critical** |
| V5 | OS command injection | `/ping` | CWE-78 | A03 Injection | **Critical** |
| V7 | Insecure deserialization (pickle) | `/profile` | CWE-502 | A08 Integrity Failures | **Critical** |
| V6 | Path traversal | `/download` | CWE-22 | A01 Broken Access Control | **High** |
| V4 | Reflected XSS | `/search` | CWE-79 | A03 Injection | **High** |
| V2 | Weak password hashing (unsalted MD5) | `/login`, `init()` | CWE-328 / CWE-916 | A02 Cryptographic Failures | **High** |
| V1 | Hardcoded secret key | top of file | CWE-798 | A07 Auth Failures | **High** |
| V8 | Debug mode on and bound to 0.0.0.0 | `app.run` | CWE-489 | A05 Misconfiguration | **High** |
| V9 | Missing security headers, no rate limiting or CSRF protection | whole app | CWE-693 / CWE-307 | A05 / A07 | Medium |

## 2. Findings and remediation

### V3 – SQL injection (Critical)
**Issue:** the query is built with an f-string from user input.
```python
q = f"SELECT * FROM users WHERE username='{u}' AND password='{h}'"
```
**Exploit:** username `admin' --` removes the password check and logs in as admin (confirmed).
**Fix:** parameterised queries.
```python
db().execute("SELECT password FROM users WHERE username=?", (u,))
```

### V5 – Command injection (Critical)
**Issue:** user input is concatenated into a shell command with `shell=True`.
**Exploit:** `/ping?host=127.0.0.1;echo PWNED` runs an extra command (confirmed).
**Fix:** validate the input (IP/hostname allow-list), pass arguments as a list, never use `shell=True`, set a timeout.

### V7 – Insecure deserialization (Critical)
**Issue:** `pickle.loads()` on a cookie lets an attacker execute arbitrary code.
**Fix:** use a data-only format such as JSON and validate the structure. If integrity is needed, sign the data (e.g. `itsdangerous`).

### V6 – Path traversal (High)
**Issue:** `open("files/" + name)` accepts `../`.
**Exploit:** `/download?name=../vulnerable_app.py` returned the source code (confirmed).
**Fix:** resolve the path and check that it stays inside the allowed directory, or use `send_from_directory`.

### V4 – Reflected XSS (High)
**Issue:** user input is returned in HTML without encoding.
**Fix:** escape output (`markupsafe.escape` or a Jinja2 template with auto-escaping) and add a Content-Security-Policy header.

### V2 – Weak password hashing (High)
**Issue:** MD5 is fast and unsalted, so passwords can be cracked easily.
**Fix:** `werkzeug.security.generate_password_hash` / `check_password_hash` (salted, slow hash); bcrypt or Argon2 are also good choices.

### V1 – Hardcoded secret (High)
**Issue:** a secret in source code leaks through the repository.
**Fix:** read it from an environment variable or secret manager, rotate leaked values.

### V8 – Insecure configuration (High)
**Issue:** `debug=True` exposes the Werkzeug debugger (remote code execution) and `0.0.0.0` exposes the app to the network.
**Fix:** `debug=False`, bind to `127.0.0.1` for development, and use a production WSGI server (gunicorn) behind a reverse proxy in production.

### V9 – Missing hardening (Medium)
**Fix:** add `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`; add rate limiting (e.g. Flask-Limiter) to `/login`; use CSRF tokens (Flask-WTF) for state-changing forms; add authentication and authorisation checks to sensitive routes; log failed logins.

## 3. Verification

`python3 verify_fixes.py` sends the same attack payloads to both applications:

| Test | Vulnerable app | Secure app (`secure_app.py`) |
|---|---|---|
| SQL injection login bypass | EXPLOITED | blocked |
| Reflected XSS | EXPLOITED | blocked |
| Path traversal | EXPLOITED | blocked |
| Command injection | EXPLOITED | blocked |

Insecure deserialization, weak hashing, the hardcoded secret and the debug configuration were confirmed by code inspection and fixed in `secure_app.py`.

## 4. Secure coding best practices
1. Never trust input – validate (allow-list) on the server and encode on output.
2. Use parameterised queries / ORMs.
3. Avoid shell execution, `eval`, `exec` and `pickle` on untrusted data.
4. Hash passwords with bcrypt/Argon2/scrypt; keep secrets out of source control.
5. Apply least privilege and deny-by-default access control.
6. Disable debug in production, keep dependencies updated (`pip-audit`), add security headers.
7. Run static analysis (Bandit, Semgrep) in CI and do peer code reviews.
8. Log security events without logging secrets.

## 5. Conclusion
The original app had 3 critical and 5 high-severity issues that could lead to full compromise. All were remediated in `secure_app.py` and the exploitable ones verified as blocked.
