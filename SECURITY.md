# Security design: Lab 1, Lab 2 and secure design principles

This document maps the running Campus portal to the supplied Lab 1 (security requirements) and Lab 2 (STRIDE threat modeling) worksheets. The portal has **Student and Lecturer roles only**. It describes implemented behavior and remaining configuration gaps; it is not an ASVS compliance assessment.

## Current control status

| Control | Implementation | Practical limit |
| --- | --- | --- |
| Self-registration | Student registration; lecturer registration needs a single-use, email-bound invitation | A local coordinator issues invitations and assigns courses; registration does not grant arbitrary course access |
| Email verification | Random six-digit code, HMAC digest, ten-minute expiry, five attempts, resend cooldown and source/email rate limits | Resend must accept and deliver the email. Its testing sender is restricted; a verified sending domain is needed for general recipients |
| Authenticator MFA | Required before a newly registered account activates; password + TOTP or one-use recovery code at later sign-ins | Existing demo accounts enroll through Security; they are not silently forced into enrollment. HTTPS and protected TOTP seed storage remain necessary |
| Registration CAPTCHA | Six-character vector image, session-bound challenge, five-minute expiry and one-use validation | A classroom anti-automation demonstration, not a production-grade managed CAPTCHA or an OCR-resistant guarantee |
| Malware scanning | ClamAV INSTREAM adapter; only an explicit clean result permits saving a new upload | **ClamAV is not installed by this project.** An unavailable, timed-out or malformed scanner response rejects the upload. A real engine/signature database is required |
| Messaging and feedback URLs | Course-scoped student/lecturer messaging; HTTP/HTTPS URL allowlist; escaped text; safe link attributes | HTTP/HTTPS does not establish that a destination is trustworthy or eliminate social engineering |
| Profile-change notifications | Notifications for contact, password and MFA changes; email changes notify old and new addresses | Provider acceptance is not proof of inbox delivery. Failures are recorded; updated contact addresses are not separately reverified by this prototype |
| Profile/message/feedback limits | Persistent user and source-IP counters; 429 on excess requests | Shared lab IPs share source limits; there is no complete gateway-level DoS defense |
| Email gateway | Server-only senders: Gmail SMTP (STARTTLS with certificate verification, app password from the environment) or the Resend HTTPS API (environment key, idempotency keys) | Live sending/signature/domain setup has not been verified by automated tests; the browser-to-portal lab connection still uses HTTP |
| Audit storage | Action records in private local SQLite | Not tamper-resistant against a host-level attacker; no independent immutable log service |

## Lab 1 - Security requirements from system specification

### Part 1: Analyze user stories

| User story | Business goal | Security requirement | Portal behavior |
| --- | --- | --- | --- |
| Login and registration | Access academic data | Valid, active users only; do not allow a registrant to assign themselves lecturer privileges | CAPTCHA, email-code confirmation, mandatory MFA enrollment for new accounts, invitation checks for lecturers, password throttling and server-side sessions |
| Assignment upload | Submit work for lecturer review | Only enrolled students upload; files need safe handling | Role/enrollment checks, 5 MB limit, format validation, fail-closed ClamAV scan and private storage |
| Messaging | Let students and lecturers communicate | Verify identity, restrict recipients, validate URLs and display content safely | Recipients must have the opposite role and a shared course; sender comes from the session; messages are escaped and rate limited |
| Profile update | Maintain accurate contact information | Update only the signed-in user's allowed fields; confirm sensitive changes and notify the user | Current password, fresh MFA/recovery code when enrolled, explicit fields, email uniqueness, audit event and notification |

### Parts 2 and 3: ATT&CK threats and control mapping

The ASVS names and IDs below reproduce **references from the supplied Lab 1 worksheet**. They have not been independently checked against the standard, so they should not be presented as independently verified compliance evidence.

| Feature | Lab ATT&CK technique | Threat | Worksheet ASVS reference | Implemented mitigation / gap |
| --- | --- | --- | --- | --- |
| Login | T1110 - Brute Force | Password guessing | V6: 6.3.1, 6.4.1, 6.2.1 | Account/source throttling, registration CAPTCHA and authenticator MFA; legacy demo users must enroll explicitly |
| Login | T1589 - Credential Harvesting / Gather Victim Identity Information | Discover valid identities | V4: 4.2.1 | Generic login errors and dummy hash verification for unknown users; registration validation is not a guarantee against all enumeration |
| Upload | T1204.002 - User Execution: Malicious File | Lecturer opens a malicious submission | V5: 5.3.1, 5.4.3 | ClamAV scan before saving, no application execution of uploads, private files and attachment downloads; a running engine and current signatures are required |
| Upload | T1036 - Masquerading | Disguised type or unsafe filename | V5: 5.3.2, 5.4.2 | Sanitized names (also used for storage, with a numbered suffix instead of overwriting), PDF/DOCX format checks (DOCX: real Word parts, no macros, zip-bomb and path limits) and size limits; scanning adds another layer but is not an absolute safety guarantee |
| Messaging | T1598.003 - Phishing for Information: Spearphishing Link | Deceptive links | V1: 1.2.2 | Only well-formed HTTP/HTTPS URLs; reject credentials in URLs and unsupported schemes; safe link attributes; phishing can still use HTTPS |
| Messaging | T1204.001 - User Execution: Malicious Link | Unsafe displayed content | V1: 1.3.3 | Jinja escaping, structured text/link rendering and CSP; no user HTML is marked trusted |
| Profile | T1098 - Account Manipulation | Alter another account or gain lecturer privileges | V8: 8.2.2, 8.2.3 | Session-derived owner, explicit fields, immutable profile role, invitation-bound lecturer registration and fresh MFA for enrolled users |
| Profile | T1078 - Valid Accounts | Misuse stolen credentials | V6 / V16: 6.3.3, 16.3.1 | Authenticator MFA, password confirmation, sensitive-action confirmation, session revocation, audit events and notification emails; host compromise remains a risk |

## Secure design principles

| Principle | How the portal demonstrates it | Evidence / remaining limit |
| --- | --- | --- |
| Fail-safe defaults / Fail secure | Deny absent, inactive, expired or revoked identities. Reject an upload unless its scanner explicitly confirms clean. Do not activate a registrant before verification and authenticator confirmation | Scanner downtime rejects files; failed/expired OTPs never activate accounts. New accounts start without course assignments |
| Least privilege | Only two roles. Students access their own work; lecturers access assigned courses. Registrants cannot select a lecturer role without the matching invitation | Changing submission IDs or recipient IDs does not grant access; no Admin endpoint or public course-assignment editor |
| Complete mediation | Check current account status per protected request, and check course, enrollment, sender/recipient and ownership at each relevant operation | `allowed`, `assignment_access`, message contact checks, CSRF on POST, rate limits and rechecked code state |
| Economy of mechanism | Flask/Jinja pages and SQLite with shared authentication, rate-limit, notification and URL-validation helpers; standard libraries/adapters rather than separate copies per page | Core portal stays in `src/app.py`; feature logic is grouped in `src/security.py`; integrations in `src/integrations.py` |
| Open design | Source can be inspected; security depends on secrets and explicit permissions, not hidden route names or hidden algorithms. Uses Werkzeug scrypt, standard TOTP through PyOTP, and documented ClamAV, SMTP/STARTTLS and Resend protocols | Homegrown CAPTCHA is disclosed as a limited demonstration. Public code alone does not establish correctness |
| Separation of privilege | Password plus a second factor for MFA sign-in; lecturer signup also requires a coordinator-issued, email-bound invitation; profile changes require fresh MFA when enabled | An email verification code alone is not treated as authenticator MFA. Existing unenrolled demo accounts remain a rollout gap |
| Least common mechanism | Per-user MFA seeds and recovery codes, per-session authentication/CSRF state, owner-restricted records and per-user counters reduce shared authority | SQLite, the web process and source-IP limits remain shared infrastructure; this principle is only partially realized at the host level |
| Psychological acceptability | Clear labels and role-specific navigation; actionable errors; recovery codes for a lost authenticator; visible resend cooldowns and scanner failure messages | CAPTCHA accessibility and shared-IP lockouts need more work for a real university service |

## Lab 2 - Threat modeling with STRIDE

### Part 1: Architecture overview

| Component | Purpose |
| --- | --- |
| Browser: Student / Lecturer | Register, authenticate and use permitted academic functions |
| Authentication processes | CAPTCHA, email OTP, invitation checks, TOTP enrollment, MFA/recovery verification and sessions |
| Assignment processes | Authorize, validate, scan, store and download files |
| Messaging and grading processes | Authorize course participants, validate text/URLs, rate limit and record academic communication |
| Profile process | Confirm password/MFA, update explicit fields and generate account notifications |
| SQLite `data/portal.db` | Users, academic records, sessions, limits, invitations, pending challenges, MFA metadata, messages, email-delivery records and audit events |
| Private files `data/uploads/` | Assignment files under cleaned original names, outside static hosting |
| ClamAV daemon | Scan file bytes before they are persisted |
| Email sender | Send verification/notification messages through Gmail SMTP (STARTTLS) or the Resend HTTPS API; reads a private app password or key from the environment |

### Part 2: Level 1 data flow and boundaries

```mermaid
flowchart LR
  S[Student browser]
  L[Lecturer browser]
  subgraph APP[Flask application boundary]
    P1[1.0 Registration, login and MFA]
    P2[2.0 Assignment upload and download]
    P3[3.0 Messages, grades and feedback]
    P4[4.0 Profile update]
    P5[5.0 Email delivery]
  end
  subgraph DATA[Private local data boundary]
    D1[(Users, sessions and security records)]
    D2[(Courses, enrollments and submissions)]
    D3[(Messages and feedback)]
    D4[(Upload files)]
    D5[(Audit and delivery records)]
  end
  S -->|TB01 credentials, CAPTCHA, email code and MFA| P1
  L -->|TB01 credentials, invitation and MFA| P1
  S -->|TB02 file or download request| P2
  L -->|TB02 course download request| P2
  S -->|TB03 message or own grade request| P3
  L -->|TB03 message, grade or feedback| P3
  S -->|TB04 own contact details| P4
  L -->|TB04 own contact details| P4
  P1 <-->|TB05 parameterized queries| D1
  P2 <-->|TB05 authorization and metadata| D2
  P3 <-->|TB05 academic and message records| D3
  P3 <-->|TB05 course permissions| D2
  P4 <-->|TB05 own profile| D1
  P2 <-->|Authorized private file I/O| D4
  P2 -->|INSTREAM scan boundary| AV[ClamAV on trusted socket]
  AV -->|Clean, detected or error| P2
  P1 -->|Registration verification| P5
  P4 -->|Account notification| P5
  P5 -->|TB08 SMTP STARTTLS / HTTPS API| E[Email gateway: Gmail SMTP or Resend]
  P1 -->|Authentication events| D5
  P2 -->|Scan, upload and download events| D5
  P3 -->|Message and grade events| D5
  P4 -->|Profile events| D5
  P5 -->|Delivery acceptance or failure| D5
```

The stores are logical divisions of the same SQLite database except upload files. TB06 cloud storage and TB07 external identity provider are absent: storage and identity are local. The ClamAV socket is an additional implementation boundary, not a claim that the worksheet's cloud-storage integration exists.

### Part 3: Trust boundaries

| Boundary | Assets / entry points | Treatment |
| --- | --- | --- |
| TB01 - External user to authentication | Passwords, email codes, CAPTCHA and MFA state; `/register`, `/register/verify`, `/register/mfa`, `/login`, `/mfa` | Browser input is untrusted; HMAC challenge state, expiration, attempt limits, invitations, MFA and current account checks |
| TB02 - External user to assignment operations | Files, academic metadata and ownership; assignment/upload/download routes | Enrollment/course/owner checks, size and format checks, scanner approval, cleaned non-overwriting storage names and attachment downloads |
| TB03 - External user to messaging | Sender, recipient, body, links, grades and feedback; `/messages` and grading routes | Session-derived sender, opposite-role/shared-course recipients, escaping, URL allowlist and user/source limits |
| TB04 - External user to profile | Contact and password fields; `/profile` and `/security` | Own record, explicit fields, current password, fresh MFA when enrolled, notification and rate limits |
| TB05 - Application to database | Credentials/security state, academic data, messages and audit records | Parameterized SQL, foreign keys and transactional uniqueness; host filesystem permissions remain essential |
| TB06 - Application to cloud storage | External object storage | Not included; private local files are used instead |
| TB07 - Application to identity provider | External identity tokens | Not included; password and TOTP verification are handled locally |
| TB08 - Application to email gateway | Verification codes, notifications, recipients and app password / API key | Fixed SMTP host with verified STARTTLS or fixed HTTPS Resend endpoint, credentials in private environment, server-generated escaped templates and delivery metadata |

### Part 4: STRIDE by boundary

S = Spoofing; T = Tampering; R = Repudiation; I = Information Disclosure; D = Denial of Service; E = Elevation of Privilege.

| Boundary | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| TB01 | Password + authenticator, email-code checks and session-bound CAPTCHA | CSRF and one-use challenge state | Authentication/MFA audit events | Generic login failures; no OTP in HTTP page or live outbox content | Account/IP limits, code expiry and attempt ceilings | Lecturer invitation; no authenticated session before MFA completion |
| TB02 | Authenticated student/lecturer | Size/type validation, scan result and sanitized paths | Scan/upload/download audit events | Own-file/course checks; private attachments | 5 MB cap and replacement cooldown; no total quota | No execution of uploads; every download checks permissions |
| TB03 | Sender is the current user | URL validation, escaped text, valid grades and CSRF | Message/grade audit events | Participant-only history and course-limited grades | Message/feedback user and source limits | Forged recipient or lecturer IDs do not grant course authority |
| TB04 | Current password and fresh enrolled MFA | Explicit permitted fields, email claims and CSRF | Profile/MFA audit events and notification attempt | Own-profile access; no public delivery-content views | Profile/security-setting limits | Role cannot be changed through a profile form |
| TB05 | Local application/OS identity | Bound SQL and constraints | Local audit records; not immutable | Private database; no public SQL interface | Rate-limited application entry points; no complete DB-level quota | Application checks are required because SQLite has no per-role server accounts |
| TB06 | Not present | Not present | Not present | Local file checks apply instead | Local size limits apply instead | Cloud permissions require review if added |
| TB07 | Not present | Not present | Not present | Local session/TOTP protections apply instead | Local authentication limits apply | External token/claim validation requires review if added |
| TB08 | Private app password or sending key and configured sender | Verified TLS transport, fixed SMTP/API host and escaped email templates | Delivery key/state recorded; provider acceptance is not delivery proof | No key in source/browser; no live OTP retained in outbox HTML | Registration/resend limits and bounded HTTP timeout | No client-selected API host, key or arbitrary template HTML |

ClamAV's TCP interface is not encrypted/authenticated. Use a trusted local socket/interface and protect access if the scanner is remote. Unavailable or unrecognized scan responses reject saving the file.

## Session, code and storage details

- Passwords are Werkzeug scrypt hashes. Random authentication tokens are held in signed HttpOnly/SameSite=Lax cookies; token digests are stored server-side. Sessions expire after 30 minutes. Logout, password changes and MFA replacement revoke relevant sessions.
- Newly registered users must confirm the email-code step and authenticator before activation. No enrollment is granted automatically. Coordinator CLI commands issue lecturer invitations and assign courses without exposing account-management privileges to registrants.
- TOTP verification accepts a narrow clock window and atomically advances the last accepted counter. Reusing that counter is rejected. Recovery codes have random 64-bit values, are HMAC-digested in the database and are deleted on use. Pending MFA challenges last five minutes and permit five attempts; account/source limits also apply.
- TOTP enrollment seeds are stored in the private database because verification needs the secret. They are not encrypted at rest by this prototype. Protect host access, backups and the application secret; a database/host compromise can defeat MFA.
- Pending registration codes are HMAC-digested, expire in ten minutes and allow five attempts. Resend replacement invalidates the old code. CAPTCHA answers are HMAC-digested; challenge images do not contain the answer in a text node. Challenge state is session-bound, short-lived and consumed on a registration attempt.
- Profile email changes notify the previous and new addresses and clear the verified-email flag. Re-verifying a changed email address is still a gap. Name/password-only changes notify the existing address. Email/OTP content is never placed in console request logs.
- `.env` is ignored by Git and supplies the email configuration (Gmail app password or Resend key). The browser never receives these secrets. The internal test mail mode stores test content in temporary databases; there are no public email-template or preview routes.
- The scanner must return a complete explicit clean reply before a new file is saved. Historical files are not retroactively scanned. Signature scanning cannot prove every file harmless; downloaded PDFs still need safe handling.
- Rate counters persist in SQLite across reloads: profile 5/user/10 minutes, messages 10/user/5 minutes and grading 20/lecturer/5 minutes, with additional source-IP limits. Source-IP limits can affect multiple lab users behind the same proxy.
- Browser-to-portal HTTPS is still not deployed in the current HTTP lab setup. `PORTAL_HTTPS=1` sets Secure cookies/HSTS only when a real HTTPS deployment exists; it does not create TLS. Never claim that setting alone encrypts the connection.
- Audit data is local and modifiable by a host-level attacker. Tamper-resistant storage, retention cleanup, a disk quota and comprehensive DoS defenses remain gaps.

## Verification and lab demonstration

Run `.venv\bin\python.exe -m unittest discover -s tests -v` on this Windows/MSYS2 setup. Standard Windows environments use `.venv\Scripts\python.exe`; Kali uses `.venv/bin/python`. Tests use temporary databases and mocked mail/scanner behavior, never the real SMTP password or Resend key.

| Requirement | Automated evidence / manual demonstration |
| --- | --- |
| Student registration and MFA | Registration-to-code-to-authenticator workflow and one-use recovery tests |
| Lecturer privilege boundary | Signup without a matching invitation fails; valid invitation is consumed once |
| CAPTCHA | Wrong and replayed challenges do not create pending registrations |
| Email verification | Expired/exhausted codes cannot advance registration; resend cooldown returns 429; mock Resend adapter receives the intended recipient |
| MFA | Password alone cannot access the portal, challenges expire, old sessions are revoked after enrollment and used TOTP/recovery codes fail |
| Messaging | Same-role/unrelated-course recipients are denied; another student cannot read a private conversation; script-like content is escaped |
| URL validation | Unsupported schemes and credential-bearing URLs are rejected in messages and grading feedback |
| Notifications | Old/new profile email addresses receive notification attempts; delivery content has no public preview route |
| Rate limits | Excess profile, message and grading requests return 429 |
| Upload scanner | Mock clean, detected, malformed, incomplete and offline results; only clean results permit persistence |
| Existing academic controls | Ownership, enrollment, role, CSRF, session revocation, upload format/size and submit/grade tests remain in place |

For real lab evidence, capture registration/MFA, rate-limit and role-boundary behavior; verify inbox delivery with Gmail SMTP (or an allowed Resend recipient); configure an actual ClamAV service and demonstrate its scan result. Mock-provider tests do not prove live email delivery or a running antivirus engine. Keep real passwords, OTPs, QR secrets and recovery codes out of screenshots.

Implementation references: [PyOTP security guidance](https://pyauth.github.io/pyotp/), [ClamAV scanning](https://docs.clamav.net/manual/Usage/Scanning.html), [ClamD protocol](https://docs.clamav.net/manual/Usage/ClamdProtocol.html), [Gmail SMTP with app passwords](https://support.google.com/accounts/answer/185833), and [Resend Email API](https://resend.com/docs/api-reference/emails/send-email).
