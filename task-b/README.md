# Task B: Threat Modelling and SDLC

**Methodology:** STRIDE, applied across a three-level Data Flow Diagram
**Tool:** OWASP Threat Dragon (schema v2.6.2)

## 1. Files

| File                                         | Purpose                                                                                                                                                            |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `OWASP Threat Dragon.pdf`                  | Report exported from OWASP Threat Dragon: the diagrams, every threat with its STRIDE category, severity, description and mitigation, generated from the JSON model |
| `evidence/Mental_Health_Threat_Model.json` | STRIDE threat model (OWASP Threat Dragon), one file covering all three diagram levels                                                                              |

## 2. Method: Three-Level Decomposition, Threats Attached Where They Can Be Fixed

Threat modelling was done in the order the system is actually structured, not the order threats were found. A single-process context diagram (Level 0) establishes the trust boundaries and external entities first: Student, Therapist, Admin, Donor and the Payment Gateway, inside four zones (Internet, Internal, Privileged, External). Only once that boundary model was settled was the system decomposed into its six constituent processes and six data stores (Level 1), and only the process judged to carry the most sensitive data (Chat & Video Session, the one place a counselling conversation actually happens) was decomposed a level further (Level 2), into session setup, connection signalling, message/video exchange, logging and content moderation.

**Threats are deliberately not attached to the Level 0 diagram.** A single undifferentiated "the system" bubble is too coarse a target to fix: a finding such as "SQL injection is possible somewhere" gives a developer nothing to act on. Every threat in this model is instead attached at Level 1 or Level 2, where it can be pinned to a specific process or data store: "1.0 Authenticate & Manage Accounts builds its login query by string concatenation" is a finding a developer can open a ticket against. Level 0 is retained in the model purely as the structural, boundary-setting diagram it is meant to be.

## 3. STRIDE Coverage

**27 threats** are recorded, all on Level 1 and Level 2, concentrated on processes and data stores rather than external entities or flows (an external entity cannot usually be "fixed", so it rarely carries its own threat).

| Diagram                            | Threats |
| ---------------------------------- | ------- |
| Level 0 (context, structural only) | 0       |
| Level 1 (main decomposition)       | 20      |
| Level 2 (chat/video decomposition) | 7       |

| STRIDE category        | Count |
| ---------------------- | ----- |
| Tampering              | 7     |
| Information disclosure | 6     |
| Elevation of privilege | 5     |
| Spoofing               | 4     |
| Repudiation            | 3     |
| Denial of service      | 2     |

**Severity:** 16 High, 10 Medium, 1 Low, reflecting what this specific application actually handles (authentication, live counselling sessions and payment) rather than an arbitrary default.

## 4. STRIDE Threat Analysis

All six STRIDE categories are represented using only Level 1 and Level 2 findings.

### Spoofing

#### Threat: Credential brute-forcing with no rate limiting

Process 1.0 (Authenticate & Manage Accounts) is where user identity is established for every later flow. With no lockout or rate limit on login, an attacker can guess passwords without limit against any known username and, once a guess succeeds, is treated as that user. If the guessed account belongs to an administrator, every Admin-facing management flow in the Level 1 diagram becomes available to the attacker.

The mitigation is to add progressive throttling and lockout after repeated failures, a CAPTCHA once the rate of attempts looks suspicious, and a minimum password-strength policy at registration so that weak passwords cannot be accepted in the first place.

#### Threat: Signalling channel hijacking during video/chat connection setup

Process 2.2 (Establish Connection) exchanges offer/answer signalling messages between Student and Therapist to set up a video/chat session. If these messages are not bound to an authenticated, specific session pair, an attacker able to reach the signalling channel could inject themselves into the handshake, redirecting or intercepting the call before any media encryption is even established, effectively impersonating one of the two legitimate participants during setup.

The mitigation is to bind every signalling message to a single-use, per-session token validated on both legs of the exchange, reject any offer/answer/ICE candidate that does not match the expected participant pair, and expire the token immediately once the session is established so it cannot be replayed later.

---

### Tampering

#### Threat: SQL injection authentication bypass

Process 1.0 (Authenticate & Manage Accounts) builds its login query by interpolating the submitted username directly into SQL text. A username such as `admin' --` closes the string literal and comments out the rest of the query, removing the password check entirely and authenticating as an arbitrary account with no valid credential. Because authentication is the first checkpoint every other flow in the DFD depends on, this single defect undermines every downstream access-control decision in the system.

The mitigation is to migrate every database interaction to parameterised queries or an ORM's query builder, enforced by a static-analysis rule in the build pipeline that blocks any string-concatenated SQL from merging, plus a regression test that submits this exact payload class and asserts rejection.

#### Threat: Stored script injection via chat message content

Process 2.0 (Chat & Video Session) renders messages to the other participant. If this is done by concatenating raw text into HTML rather than passing it through an escaping template, a message containing a script payload executes in the recipient's browser exactly as any stored cross-site scripting vulnerability would. The severity is higher here because the recipient is specifically the other half of a counselling relationship, and the payload can persist in the D2 Chat/Message Logs store for as long as the conversation is retrievable.

The mitigation is to render all message content exclusively through an auto-escaping template layer, enforced by a lint rule banning raw HTML construction in the messaging path, with a strict Content-Security-Policy on the chat interface as a second, independent layer.

---

### Repudiation

#### Threat: Deletion of reported-message evidence

Process 6.0 (Moderate Reported Messages) writes to the D6 Reported Messages store. If an admin, whether acting carelessly or with intent to cover up a moderation failure, can delete a report record outright rather than only change its status, there is no way to later prove a report was ever made or how it was handled, which is a serious gap on a platform with explicit safeguarding responsibilities.

The mitigation is to make report records immutable once created: permit only status transitions (open, under review, resolved), never deletion, and write every status change to an independent, append-only audit log capturing who made the change and when.

#### Threat: Donation record tampering combined with insufficient segregation of duties

Process 4.0 (Process Donations) and its D4 Donations store are both managed by the same admin role, with no reconciliation against the payment gateway's own records. An admin who can both create and silently edit a donation record can alter or conceal a discrepancy, and because no independent process checks the ledger against the payment provider, there is nothing to detect that a change occurred or to attribute it to anyone. The record itself cannot be trusted as evidence of what actually happened.

The mitigation is to separate creating a donation from modifying one: represent any correction as a new, linked adjustment record rather than an in-place edit, and reconcile the donation ledger against the payment provider's own transaction records on a scheduled, independent basis so a discrepancy surfaces automatically rather than depending on someone noticing.

---

### Information Disclosure

#### Threat: Weak or reversible password storage

The D1 Users store holds every account's credentials. If passwords are ever stored using a fast, non-adaptive hash rather than a dedicated password-hashing function, a compromise of this single store lets an attacker recover a large proportion of plaintext passwords quickly using precomputed tables or commodity hardware, with knock-on risk to any other service where a user has reused that password.

The mitigation is to store passwords only via a slow, salted, adaptive algorithm such as bcrypt, scrypt or Argon2, enforced architecturally with a banned-function static-analysis rule so a fast general-purpose hash cannot be reintroduced silently in a future change.

#### Threat: Unauthorised access to stored therapy conversations

The D2 Chat/Message Logs store holds the full content of every counselling session. If read access is not independently restricted to the conversation's own two participants and explicitly authorised, audit-logged admins, a broken access control defect anywhere else in the system (for example, in how a conversation ID is looked up) could expose private therapy conversations to users who were never party to them, arguably the single most damaging disclosure this platform could suffer.

The mitigation is to enforce row-level access control at the data-access layer itself, not only in the route that happens to call it, so a conversation record can only ever be returned to a query scoped to its own participants, and to encrypt this data class at rest given its sensitivity.

---

### Denial of Service

#### Threat: Unbounded login attempts exhausting authentication resources

Process 1.0 (Authenticate & Manage Accounts) is reachable directly from the internet. Without a rate limit, an attacker can flood the login endpoint with high-volume requests, consuming server and database resources and making authentication unavailable to legitimate students and therapists, a risk independent of whether any individual password is ever actually guessed.

The mitigation is to rate-limit login attempts per account and per source IP with progressive backoff, and to place a reverse proxy or web application firewall in front of the endpoint to drop abusive volumetric traffic before it reaches the application layer.

#### Threat: Signalling flood exhausting session-setup resources

Process 2.2 (Establish Connection) allocates server-side resources to track each in-progress call setup. An attacker can repeatedly initiate signalling without ever completing the handshake, exhausting the resources needed to establish new sessions and preventing real counselling sessions from connecting at the moment capacity is needed most.

The mitigation is to rate-limit session-initiation requests per account, require a short-lived authenticated token before any signalling resource is allocated, and discard half-open signalling state after a short timeout so abandoned attempts cannot accumulate indefinitely.

---

### Elevation of Privilege

#### Threat: Unauthorised access to the moderation queue

Process 6.0 (Moderate Reported Messages) is intended for admins only. If this is enforced by hiding the link in the navigation bar rather than checking the caller's role on the server, any authenticated user who discovers the route, potentially including the subject of a report, could view, dismiss, or otherwise interfere with reports meant only for administrative review, undermining the platform's safeguarding function entirely.

The mitigation is to require an explicit, server-verified admin role before granting any access to the moderation queue, and to immutably log every view and status change so that even an unauthorised access attempt is independently auditable afterward.

#### Threat: Unauthorised approval of a therapist application

Process 5.0 (Manage Therapist Applications) is reachable by Admin in the DFD, but if the approval function checks only that a session exists rather than that the session specifically belongs to an administrator, any authenticated user could approve or reject a therapist application directly, potentially granting an unvetted individual access to client conversations under the guise of a verified therapist, which is a safeguarding failure well beyond a conventional data exposure.

The mitigation is to require a server-verified admin role for every approval or rejection action, and to require a mandatory second reviewer's sign-off specifically for therapist approvals, given the safeguarding stakes of the access being granted.

## 5. SDLC Integration

The 27 threats are not only a list of findings. Each one changes what the team does at a particular point in the lifecycle. The table below groups the threats by the part of the system they affect and shows what that group requires at each stage. Every control named is one recorded as a mitigation in the threat model.

| System area (threats from the model)                                                                                                                                                                                                     | Requirements                                                                                                                        | Design                                                                                                                                                                                         | Implementation                                                                                                 | Testing                                                                                                    | Operations                                                                                                                                                                 |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Authentication and stored credentials** (SQL injection, credential brute-forcing, unbounded login attempts, weak password storage)                                                                                               | Login must resist guessing and flooding; stored passwords must not be recoverable.                                                  | Parameterised queries or an ORM everywhere; bcrypt, scrypt or Argon2 only; rate limiting per account and per source IP.                                                                        | Build-blocking static-analysis rules for string-built SQL and for fast hash functions.                         | Regression test using the `admin' --` payload class; checks that throttling and lockout trigger.         | Reverse proxy or WAF dropping volumetric login traffic before it reaches the application.                                                                                  |
| **Chat and video sessions** (stored script injection, unencrypted transport, chained account takeover, forged session request, signalling hijack, signalling flood, eavesdropping, stored conversations)                           | Only the two participants may join a session; session content is always encrypted; only participants may read stored conversations. | TLS for chat and DTLS-SRTP for media with no fallback; signed session token on every request; single-use per-session signalling token; row-level access control and encryption at rest for D2. | Auto-escaping templates enforced by lint; strict CSP on the session interface; session cookie marked HttpOnly. | A failed encryption negotiation blocks the session; a replayed or mismatched signalling token is rejected. | Sessions bound to device or IP context with an alert on unexpected use; failed negotiations logged; half-open signalling state discarded after a timeout.                  |
| **Articles** (stored cross-site scripting, persisted malicious script)                                                                                                                                                             | Articles may contain rich formatting but never executable content.                                                                  | Auto-escaping on output; allow-list HTML sanitiser if rich formatting is needed; validation at the point of storage.                                                                           | Output escaping and storage validation applied in the article path.                                            | Injection patterns submitted and confirmed to render inert.                                                | Scheduled scan of existing articles for known injection patterns.                                                                                                          |
| **Donations and payments** (invalid donation amounts, forged payment authorisation, donation record tampering, segregation of duties)                                                                                              | A donation is recorded as paid only after verified payment; amounts must be valid; records cannot be edited in place.               | Signature-verified payment callback; append-only donation records; corrections as new linked adjustments.                                                                                      | Amounts validated as finite, bounded and positive before any downstream use.                                   | Dedicated edge-case suite for amounts; a forged callback is rejected.                                      | Scheduled reconciliation against the payment provider's ledger; audit logs stored where the admin role cannot alter them.                                                  |
| **Admin and safeguarding workflows** (unauthorised therapist approval, unauthorised moderation access, unauthenticated management and approval requests, deletion of report evidence, applicant data exposure, moderation evasion) | Admin-only actions and the second-reviewer rule for therapist approvals are written as testable rules.                              | Admin role verified server-side from the signed session on every request; reports immutable once created; narrow role for applicant data.                                                      | Server-side role check on every route; sensitive applicant fields encrypted at rest.                           | A non-admin request is rejected on each admin route; an admin account cannot delete a report.              | Immutable log of every moderation view and status change; periodic review of unflagged content samples; rejected applicants' attachments deleted after a retention period. |

Two points follow from this grouping. First, the threats in a single row share their fixes, so one design decision (for example, verifying the admin role server-side on every request) closes several threats at once, and the mitigations in the model are written to be reused in that way. Second, the Repudiation threats around donation and report records are the only ones that need a control at every stage: the requirement defines what "immutable" means, the design decides where the audit log lives, implementation enforces append-only access, testing proves an admin cannot delete a record, and operations reviews the reconciliation on a schedule.

## 6. Discussion / Limitations

- **Level 0 is intentionally threat-free.** This was a deliberate scoping decision, not an oversight: a context diagram's single process is too coarse to attach an actionable finding to, so every threat was pushed down to the level of decomposition where it names a specific process or store. A reviewer checking this model should expect zero findings on the Level 0 diagram and treat that as correct, not incomplete.
- **Decomposition stopped at Level 2 for one process.** Chat & Video Session was judged the highest-value target for a further level of detail; a more exhaustive exercise would decompose Donations and Authentication to the same depth, and might surface additional findings this model does not contain.
- **STRIDE does not cover everything.** Business-logic abuse that doesn't map cleanly onto one of the six categories (for example, a user submitting implausible numbers of donation requests to probe for a race condition) is not well served by this framework and would need a complementary technique such as abuse-case analysis.
- **Severity ratings are judgement calls.** They were set by reasoning about plausible impact given the domain (a mental-health platform, holding special-category data), not by a formal scoring system like CVSS, and a different reviewer could reasonably disagree with some of them.
- **Threats, not proof.** This document predicts where weaknesses are likely to exist based on the architecture; it does not itself confirm that any of them are exploitable in a live build. That confirmation is a separate activity from threat modelling, using different techniques entirely.

## 7. Evidence Index

| Item | File                                         | What it shows                                                                                                       |
| ---- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| 1    | `evidence/DFD-LEVEL-0.png`                 | Context diagram: 5 external entities, 4 trust zones, 1 system process; no threats attached, by design               |
| 2    | `evidence/DFD-LEVEL-1.png`                 | 6 processes (1.0–6.0), 6 data stores (D1–D6), full external flow set: 20 threats                                  |
| 3    | `evidence/DFD-LEVEL-2.png`                 | Decomposition of 2.0 into 5 sub-processes, with the moderation hand-off shown as a reference back to 6.0: 7 threats |
| –   | `evidence/Mental_Health_Threat_Model.json` | 27 STRIDE threats across Level 1 and Level 2, schema-validated for OWASP Threat Dragon 2.6.2                        |

## References


## References

- [Threats – Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Threat Modeling: Designing for Security (Shostack)](https://www.wiley.com/en-us/Threat+Modeling%3A+Designing+for+Security-p-9781118809990)
