
# Task D: Dynamic Analysis and Exploit Development

**Target:** `app.py` (the Task C "My Shop" Flask application), run locally at `http://127.0.0.1:5000`
**Vulnerability classes exploited:** CWE-89 (SQL Injection — authentication bypass), CWE-863 (Broken
Access Control / forced browsing), CWE-79 (Stored Cross-Site Scripting)
**Tools used:** OWASP ZAP (automated DAST scan), Burp Suite (proxy, Repeater, manual exploitation)

## 1. Files

| File                | Purpose                                                      |
| ------------------- | ------------------------------------------------------------ |
| `app/app.py`      | The dynamic analysis target (the pre-fix Task C application) |
| `Dockerfile`      | Container used to run the target consistently for testing    |
| `ZAP-Report.html` | Full OWASP ZAP scan report                                   |
| `evidence/`    | Evidence from the browser, Burp Suite and ZAP (see section 6)      |

## 2. Method: Dynamic Analysis vs. Static Analysis

Task C found flaws by reading the source code. Task D instead attacks the **running** application, the
way a real attacker would, with no access to the source. Two tools were used for this, each for a
different purpose:

- **OWASP ZAP** — an automated scanner, used first to get broad, repeatable coverage of the live
  application and to confirm that source-level findings are actually reachable over HTTP.
- **Burp Suite** — used manually, to intercept, replay and modify individual requests with Repeater, which
  is necessary to prove *exploitability* (an authentication bypass, a privilege check being skipped) rather
  than just flag a pattern.

The target was run from the project's `Dockerfile`, which builds on `python:3.9-slim`, patches OS packages,
creates and switches to a non-root user (`secureuser`), and starts the Flask app with `python app.py` on
port 8080 inside the container (mapped to `127.0.0.1:5000` for testing). Running the target in a container
keeps the test environment identical between runs.

## 3. Discovering the Flaws (ZAP Automated Scan)

ZAP's automated scan of `http://localhost:5000` (Figure 7, Alerts panel) returned **9 alerts**: 1 High,
3 Medium, 3 Low, and 2 Informational, confirmed in the report's own summary table
(`ZAP-Report.html`, section "Alert Counts by Risk and Confidence"):

| Risk           | Alert                                                | Relevance                                                                                                             |
| -------------- | ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| **High** | SQL Injection (`/login`, parameter `username`)   | Matches the Task C `tainted-sql-string` static findings — now confirmed reachable and exploitable over the network |
| Medium         | Absence of Anti-CSRF Tokens                          | Forms (`add_product`, `become_seller`) can be submitted cross-site                                                |
| Medium         | Cookie without SameSite Attribute                    | Session cookie is not scoped, widening CSRF/session-fixation risk                                                     |
| Medium         | Server Leaks Version Information via "Server" Header | `Werkzeug/3.1.9 Python/3.15.2` disclosed in every response, aiding exploit targeting                                |
| Low            | Content Security Policy (CSP) Header Not Set         | No defence-in-depth against the stored XSS confirmed in section 5                                                           |
| Low            | Missing Anti-clickjacking Header                     | No `X-Frame-Options` / `frame-ancestors`                                                                          |
| Low            | X-Content-Type-Options Header Missing                | MIME-sniffing not disabled                                                                                            |
| Info           | Authentication Request Identified                    | ZAP correctly fingerprinted `/login`                                                                                |
| Info           | Session Management Response Identified               | ZAP correctly fingerprinted the session cookie                                                                        |

ZAP's SQL Injection alert against `/login` shows a **High risk / Low confidence** automated finding, with
the single quote `'` as the attack string and a `500 INTERNAL SERVER ERROR` as the evidence — the database
driver rejecting a malformed, attacker-broken query. This is a strong signal but not proof of exploitation
on its own, so it was followed up manually with Burp Suite in section 4.

## 4. Exploit 1: SQL Injection → Authentication Bypass

**Target:** `/login`, parameter `username`
**Root cause (from Task C):** `query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"`

### 4.1 Payload

```
Username: admin' --
Password: (anything)
```

The payload closes the string literal around `username` and comments out the rest of the query
(`-- ` is the SQL line-comment token), so the password check is never evaluated. The query the
database actually executes is:

```sql
SELECT * FROM users WHERE username = 'admin' --' AND password = 'anything'
```

### 4.2 Evidence

- The payload entered into the login form (Figure 2).
- The browser's **Save password?** prompt after a successful login (Figure 1) shows the application
  redirected to `/`, which displays **"Welcome to My Shop, admin!"**, proving the attacker is now
  authenticated as `admin` without knowing the admin password.

This is the dynamic, black-box confirmation of the same SQL injection class that Semgrep flagged
statically in Task C — the difference is that this test proves the flaw is reachable and exploitable from
an unauthenticated browser with no knowledge of the source code.

## 5. Exploit 2: Broken Access Control via Forced Browsing

**Target:** `/admin`
**Observation:** the `Admin Panel` link is only rendered in the navigation bar for admin users, but the
Flask route itself needs to be checked for whether it *enforces* that restriction, independent of whether
the UI hides the link.

### 5.1 Method (Burp Suite)

1. With Burp's proxy intercepting, the session cookie was captured from a normal `testuser` login
   (non-admin) and a direct `GET /admin` request was issued (Figure 3). Burp's site map confirms the
   `/admin` endpoint exists and was reachable (Figure 4).
2. The request was sent to **Repeater** and replayed with the `testuser` cookie attached
   (Figures 5–6). The response's `Cookie` value in the Inspector panel was decoded to confirm which
   identity the request was using.

### 5.2 Result

The response for the `testuser` session rendered the full **Admin Panel**, listing every user (`admin`,
`test`, `testuser`) and every product with delete controls (Figure 6) — identical output to what an
actual `admin` session receives. The server-side route either has no role check, or the check can be
bypassed, so a non-privileged, authenticated user achieves full administrative access simply by requesting
the URL directly. This is a textbook CWE-863 (Incorrect Authorization) / forced-browsing finding: the
front end hides the link, but the back end does not re-verify the permission.

## 6. Exploit 3: Stored Cross-Site Scripting (XSS)

**Target:** `/add` (the "List a New Product" form), `description` field
**Root cause (from Task C):** the vulnerable template builds product HTML with an f-string, so any
HTML in `description` is rendered, not escaped.

### 6.1 Payload

```html
<img src=x onerror="alert(document.cookie)">
```

Entered into the **Description** field when listing a new product (Figure 8). Because the image's `src`
is invalid, the browser fires `onerror`, running the injected JavaScript.

### 6.2 Proving impact with Burp Suite

Rather than relying on the browser popup alone, the same payload was sent through Burp's **Repeater** as a
raw `POST /add` request with the payload URL-encoded in the `description` parameter
(Figure 11). The request was followed to its `302` redirect, confirming the server accepted and stored the
payload without sanitisation.

### 6.3 Result

- Visiting the home page as the `admin` user, the stored payload fires and discloses the session cookie
  via a JavaScript `alert()` (Figure 9): **`username=admin`** is read directly from `document.cookie`
  (reflecting the Task C insecure cookie-based identity, which predates the session migration also
  introduced in the Task C fix).
- The product listing confirms the payload is persisted for every visitor, not just the attacker
  (Figure 10): the `<img>` tag is now embedded in the "TEST PRODUCT 2" entry on the public product page.

Because the payload is stored server-side and executes for **any** user who later views the product page
(seller, buyer, or admin), this is **stored XSS**, the most severe XSS sub-class: it requires no
social-engineering step (no malicious link to click), and in a real deployment it could be used to steal
session cookies at scale, exactly as demonstrated in Figure 9, or to perform actions as any
victim who views the page.

## 7. Discussion / Limitations

- **ZAP found the SQL injection but not the broken access control or the stored XSS as High-risk items.**
  The automated scan flagged CSRF, headers and version disclosure, all real but lower-severity, while the
  two most serious exploitable flaws in this application (admin bypass, stored XSS) were found only by
  manual, authenticated testing with Burp Suite. This demonstrates a limitation of automated DAST: an
  unauthenticated, generic scan cannot discover flaws that only appear once a tester is logged in and
  understands the application's roles and workflows.
- **Confidence vs. certainty.** ZAP correctly rated its own SQL injection finding "Low confidence" because
  a `500` error is suggestive, not conclusive. The manual exploit in section 4 converts that into certainty by
  achieving an actual unauthorised login.
- **This is the same application as Task C, pre-fix.** Every flaw exploited here (`tainted-sql-string`,
  `raw-html-format`, the forgeable-cookie identity) was already identified by static analysis in Task C;
  Task D's contribution is proving real-world, runtime exploitability and business impact (full account
  takeover, full admin access, cookie theft) rather than new discovery.
- **Scope.** Testing was limited to the local Docker instance under lab conditions; no testing was
  performed against any system the tester did not own or have explicit authorisation to test.

## 8. Evidence Index

| Figure | File                                                 | What it shows                                                                                                                         |
| ------ | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| 1      | `evidence/01-sqli-login-success.png`            | Logged in as `admin` after submitting `admin' --` as the username                                                                 |
| 2      | `evidence/02-sqli-login-form.png`               | The SQL injection payload entered into the login form                                                                                 |
| 3      | `evidence/03-burp-admin-intercept.png`          | Burp Proxy intercepting a direct `GET /admin` request                                                                               |
| 4      | `evidence/04-burp-admin-cookie-sitemap.png`     | Burp site map confirming `/admin` exists and the request's cookies                                                                  |
| 5      | `evidence/05-burp-admin-cookie-before-edit.png` | Repeater request to `/admin` before swapping in the low-privilege cookie                                                            |
| 6      | `evidence/06-burp-admin-access-granted.png`     | Full Admin Panel rendered for a non-admin session — broken access control confirmed                                                  |
| 7      | `evidence/07-zap-alerts.png`                    | ZAP Alerts panel: 9 findings including High-risk SQL Injection on `/login`                                                          |
| 8      | `evidence/08-xss-payload-entry.png`             | Stored XSS payload entered into the product description field                                                                         |
| 9      | `evidence/09-xss-cookie-disclosure.png`         | Payload executing and disclosing `document.cookie` via `alert()`                                                                  |
| 10     | `evidence/10-xss-payload-stored-product.png`    | The payload persisted and listed publicly as a product                                                                                |
| 11     | `evidence/11-burp-xss-request-response.png`     | Burp Repeater: raw `POST /add` request carrying the URL-encoded XSS payload |
| 12     | `evidence/12-burp-privesc-baseline.png`         | Baseline: `POST /become_seller` sent with the plain, unsigned cookie `username=testuser` (decoded in Inspector) returns `302` to `/` |
| 13     | `evidence/13-burp-privesc-negative-ghostuser.png` | Negative control: cookie edited to `username=ghostuser123` (a non-existent user), so the page shows only Login/Register and the app grants no identity |
| 14     | `evidence/14-burp-privesc-confirmed.png`        | Confirmed: with `username=testuser` the app greets "Welcome to My Shop, testuser!" and shows the seller-only "Add a Product" link. Identity and role come from an editable cookie |


## References

- [OWASP ZAP Documentation](https://www.zaproxy.org/docs/)
- [Burp Suite Documentation](https://portswigger.net/burp/documentation)
- [OWASP WSTG: Testing for SQL Injection](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection/)
- [CWE-79: Cross-site Scripting](https://cwe.mitre.org/data/definitions/79.html)