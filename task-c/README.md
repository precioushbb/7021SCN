# Task C: Automated Security Testing

**Tool:** Semgrep (static application security testing, SAST) run in GitHub Actions
**Vulnerability classes found:** CWE-89 (SQL Injection), CWE-79 (Cross-site Scripting), CWE-489 (Active Debug Code), CWE-20 / NaN injection (unvalidated numeric input)

## 1. Files

| File | Purpose |
|---|---|
| `app/app.py` | Deliberately vulnerable Flask shop application (the "before") |
| `app/app_fixed.py` | Remediated version using secure coding practices (the "after") |
| `custom-rules.yaml` | Custom Semgrep rule enforcing a company policy (no MD5) |
| `semgrep-vulnerable.json` | Semgrep report for `app.py` — 50 findings |
| `semgrep-fixed.json` | Semgrep report for `app_fixed.py` — 0 findings |
| `.github/workflows/semgrep-sast.yml` | CI pipeline: informational scan of the vulnerable app, blocking scan of the fixed app |
| `evidence/` | Evidence from GitHub Actions (see section 8) |

## 2. Method: Static Analysis in CI

Semgrep was chosen because it analyses source code without running it, so flaws are caught at commit time
rather than in production. It was wired into GitHub Actions (workflow *Automated SAST (Semgrep)*) so that
every push is scanned automatically, with two deliberately different scan steps:

| Step | Target | Behaviour |
|---|---|---|
| **Scan vulnerable app (informational)** | `app.py` | Reports findings but never fails the build, so the "before" evidence can always be produced |
| **Scan fixed app (gate: must be clean)** | `app_fixed.py` | Any finding fails the build. This is the quality gate |

Rule sets used (from the scan log): `p/owasp-top-ten` and `p/python`, plus `custom-rules.yaml`. For the
fixed app Semgrep loaded **600 rules** (599 community, 1 custom) and ran 152 Python rules and 39
multi-language rules against the file. Reports are saved as JSON and uploaded as a build artifact by the
*Upload Semgrep reports* step.

This two-step design was not the pipeline's first form. The earliest runs used a single, undifferentiated
`Run Semgrep` step against whatever was committed, with no separation between "informational" and "gate" —
so the very first scan of the vulnerable `app.py` (Figures 1–3) failed the build outright on all 50
findings, rather than being allowed to pass informationally. The two-step split was introduced specifically
so that scanning the known-vulnerable "before" state would never itself block the pipeline.

## 3. Discovering the Flaws

Scanning `app.py` (Semgrep 1.188.0) produced **50 findings: 17 ERROR and 33 WARNING**, covering 45
distinct lines of a ~470-line file:

| Rule | Count | CWE | What it means in this app |
|---|---|---|---|
| `sql-injection-db-cursor-execute` | 23 | CWE-89 | User data reaches `conn.execute()` |
| `tainted-sql-string` | 17 | CWE-704 (rule label) | The query itself is built with an f-string from request data |
| `raw-html-format` | 5 | CWE-79 | HTML assembled with f-strings, unescaped |
| `directly-returned-format-string` | 4 | CWE-79 | Route returns an f-string built from DB/user data |
| `debug-enabled` | 1 | CWE-489 | `app.run(debug=True)` exposes the Werkzeug debugger |

Representative vulnerable code:

```python
# login(): classic authentication bypass, e.g. username  ' OR '1'='1' --
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
user = conn.execute(query).fetchone()

# product_page(): stored XSS, a review containing <script> runs for every visitor
html += f"<p><strong>{review['author_name']}:</strong> {review['comment']}</p>"
```

Full results: `semgrep-vulnerable.json`. The live scan producing these findings is shown in Figures 1–3:
an early pipeline run, before the informational/gate split existed, where this scan alone failed the
build with all 50 findings reported as blocking.

## 4. Triaging the Findings

Fifty raw findings is not fifty decisions — it is noise until someone reviews it, and an unreviewed scan is
no better than no scan at all. Every finding was taken through the same three questions before any code was
changed: *is this reachable with attacker-controlled input, is it exploitable in this specific codebase, and
can it be fixed at the root rather than patched line-by-line?*

**Deduplication.** The 50 raw findings collapse into **4 root causes**, because two overlapping SQL rules
fire on the same sink (`sql-injection-db-cursor-execute` and `tainted-sql-string` both match the same 17
string-built queries, 23 + 17 = 40 of the 50 findings). One fix, parameterisation — closes both rule hits
at once, so triage here is also what kept the fix effort proportionate to the actual number of defects
rather than the raw finding count.

**Classifying each finding.**

| Finding class | Verdict | Reasoning |
|---|---|---|
| SQL injection (40 findings) | **True positive** | Every flagged query interpolates a cookie or form value directly into SQL text |
| XSS (9 findings) | **True positive** (stored) | Every flagged template interpolates `product[...]`, `review[...]` or `user[...]`, values written by other users into the database |
| Debug mode (1 finding) | **True positive** | `app.run(debug=True)` is unconditional in `app.py` |

**A genuine candidate for a false positive — and why it was not suppressed.** The closest this codebase
came to a false positive was the `tainted-sql-string` rule's own metadata, which labels its findings
*CWE-704 (Incorrect Type Conversion)* rather than CWE-89. Taken at face value, that label does not match
what the vulnerable code actually does — it does not convert a type, it concatenates a string into SQL. A
less careful triage could have dismissed this as a mislabelled, lower-severity finding and left it at
WARNING. It was not suppressed, because the *underlying pattern match* (an f-string built from
`request.form` or `request.cookies` reaching `conn.execute`) is correct regardless of the label attached to
it; only the CWE metadata was corrected, to CWE-89, in this report's own classification. This is the
difference between triaging a finding and triaging a label: the rule's output was right, its paperwork was
not, and conflating the two would have been the wrong call.

**Confirming true negatives.** Routes that return only static HTML plus `url_for()` (for example `about()`)
were not flagged by any rule, which is the expected, correct behaviour and a sign the rule set is not
over-matching on this codebase — if it were, the triage effort above would have been far larger.

**Why no suppressions were used.** `app_fixed.py` contains no `# nosemgrep` markers and the repository has
no `.semgrepignore`. Suppression is appropriate only for a finding shown to be genuinely unexploitable, with
the reasoning recorded next to it; here, every true finding was fixed at the source instead, so the clean
result in section 6 is earned by remediation, not by hiding output. This is a deliberate choice: suppressing a
finding without fixing it would have produced the same green pipeline with none of the actual protection.

**Custom rule.** `custom-rules.yaml` adds `banned-hashlib-md5` (severity ERROR, CWE-327, OWASP A02:2021),
which fails the build on `hashlib.md5(...)` or `hashlib.new("md5", ...)`. It matched nothing in either file
— a true negative, not a false positive, since neither file ever called MD5 — and it now acts as a
guardrail: the password hashing introduced in section 5 cannot later be "simplified" to MD5 without the pipeline
failing.

## 5. Fixing the Flaws

Each class was fixed at the root rather than by patching individual strings (full code in `app_fixed.py`):

| Flaw (Semgrep finding) | Fix in `app_fixed.py` |
|---|---|
| **SQL injection** (40 findings across 17 string-built queries) | Every query is parameterised: `conn.execute("SELECT * FROM users WHERE username = ?", (username,))`. Data can no longer change the structure of the SQL |
| **XSS** (9 findings) | Manual HTML f-strings replaced with Jinja templates via `render_template_string`, where `{{ value }}` is **auto-escaped**. User data is passed as context, never concatenated into markup |
| **Debug mode** (1 finding) | `app.run(debug=os.environ.get("FLASK_DEBUG") == "1")`: opt-in only, off by default |
| **NaN injection** (found by the gate, see section 6) | New `parse_price()` helper rejects `nan`, `inf` and negative values with `math.isfinite()` |

Weaknesses the scanner did **not** flag but that were fixed during the same review, because a clean scan
does not mean a secure application:

- **Forgeable authentication.** The original trusted a plain `username` cookie, so anyone could set
  `username=admin`. Replaced with Flask's signed `session`, with `HttpOnly`, `SameSite=Lax` and an
  environment-controlled `Secure` flag; `session.clear()` on login and logout.
- **Plaintext passwords.** Now stored with `generate_password_hash()` and checked with `check_password_hash()`.
- **Hard-coded secret key.** `app.secret_key` now comes from the `SECRET_KEY` environment variable (random fallback).
- **Broken access control.** Any seller could edit or delete *any* product. `can_manage()` now requires the
  admin role or ownership of the product.
- **State change via GET.** Deleting a product was a plain link; `/delete/<id>` is now `POST`-only.

## 6. The Quality Gate Catching a Residual Flaw (Failed Result)

Even after the two-step design was introduced and the SQL/XSS/debug fixes were in place, the gate on
`app_fixed.py` **still failed on multiple iterations** (runs #31–#37; Figures 5 and 7). Run **#37**
("url mismatch fixed") is a representative example: *Scan vulnerable app (informational)* passes, but
*Scan fixed app (gate: must be clean)* is still red (Figure 5). Drilling into that failure shows the gate
blocking on **2 findings** for the same rule:

```
task-c/app/app_fixed.py
  python.flask.security.injection.nan-injection.nan-injection   « Blocking »
  236|  price = float(request.form['price'])
  292|  price = float(request.form['price'])
```

(Figure 6.)

Passing user input straight into `float()` accepts the string `"nan"`, which silently breaks comparisons
and sorting. This was a real defect that had been missed during manual review of the fix, which is exactly
the value of an automated gate. It was resolved by routing both call sites through `parse_price()`:

```python
def parse_price(raw):
    """Return a finite, non-negative float, or None if invalid."""
    try:
        price = float(raw)
    except ValueError:
        return None
    if not math.isfinite(price) or price < 0:
        return None
    return price
```

The fix validates the value (rather than adding a suppression comment), so the protection is real, not just
a quieter report.

## 7. Verifying the Fix (Successful Result)

`semgrep-fixed.json`:

```json
{"version":"1.188.0","results":[],"errors":[],"paths":{"scanned":["task-c/app/app_fixed.py"]}}
```

Zero results and zero errors. In GitHub Actions, run **#39** (*semgrep reports*, commit `b84d3c1`) passes
every step, including **Scan fixed app (gate: must be clean)** (Figure 8); the preceding run **#38**
(*fixed app updated*, commit `cd6aabd`) also passes. The full run history (Figure 7) shows the iteration:
the gate blocked on runs #31–#37 until the code was correct, then stayed green from #38 onward.

## 8. Evidence Index

| Figure | File | What it shows |
|---|---|---|
| 1 | `evidence/01-early-run-job-overview.png` | An early pipeline run, before the informational/gate split existed: a single `Run Semgrep` step, failed |
| 2 | `evidence/02-initial-scan-findings.png` | That run's log: scanning `app.py`, SQL-injection findings beginning to appear |
| 3 | `evidence/03-initial-scan-summary-failure.png` | Same log continued: the `debug-enabled` finding, then `Scan Summary — 50 findings (50 blocking)`, exit code 1 — at this stage every finding blocked the build |
| 4 | `evidence/04-actions-history-early.png` | Actions history: run #1 (pipeline initialised) green; runs #4–#5 red, the early failures |
| 5 | `evidence/05-gate-still-failing-run37.png` | Run #37 ("url mismatch fixed"): the two-step design is now in place — the informational scan passes, but the gate is still red |
| 6 | `evidence/06-gate-failure-nan-injection.png` | **Failed result:** the gate blocking on the 2 `nan-injection` findings (lines 236, 292) |
| 7 | `evidence/07-actions-history-iterations.png` | Full run history #30–#39: the string of failing runs while fixing, ending green at #38–#39 |
| 8 | `evidence/08-run39-success.png` | **Successful result:** run #39, all steps green including the gate |
| – | `semgrep-reports/semgrep-vulnerable.json` | 50 findings on `app.py` (before) |
| – | `semgrep-reports/semgrep-fixed.json` | 0 findings on `app_fixed.py` (after) |

## 9. Critical Reflection: Limitations of the Tool and the SDLC

A zero-finding scan overstates how secure `app_fixed.py` actually is. Semgrep never reported the forgeable
`username` cookie, the plaintext passwords, the hard-coded secret key, or the broken access control listed
in section 5 — all four were found only by manual review alongside the fix, not by the tool. Semgrep also has
structural limits of its own: it reasons about one function at a time, so once the vulnerable `float()`
call moved into `parse_price()`, the scanner could not verify that `math.isfinite()` inside that helper
actually protects every caller — that guarantee rests on the manual review in section 6, not on the tool. The
custom MD5 rule is a guardrail against one specific regression, not a general defence; it would not catch
a different weak algorithm introduced in its place.

This also exposed real friction in integrating security into the SDLC, beyond the code itself. The pipeline
itself went through its own iteration: the earliest version (Figures 1–4) had no separation between
informational and blocking scans, so even the deliberately vulnerable "before" state failed the build
outright — a design that would have made it impossible to produce the "before" evidence this report needs
without first weakening the gate. After introducing the two-step split, several further failures (#35–#37,
per the commit messages "url issue fixed", "syntax error on semgrep fixed", "url mismatch fixed"; Figure 5)
were workflow configuration mistakes, not application findings — a reminder that a quality gate adds a
second surface that can break, and that a team under time pressure may be tempted to work around a failing
gate rather than fix it, which would defeat its purpose entirely.

Remaining gaps in `app_fixed.py` that this pipeline does not and cannot catch include the absence of CSRF
tokens on POST forms (`SameSite=Lax` reduces but does not remove the risk), no login rate-limiting, and no
migration path for any plaintext passwords already stored in an existing `database.db`. In a real project,
this pipeline would need to sit alongside dynamic testing (see Task D) and periodic manual review, not
replace them — a clean SAST gate is a necessary control, not a sufficient one.

## References

- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [OWASP Top 10: 2021](https://owasp.org/Top10/)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [Semgrep Documentation](https://semgrep.dev/docs/)
