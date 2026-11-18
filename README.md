# Campus · Student Portal

A local coursework application built with **Flask, SQLite, Jinja templates and Waitress**. It has responsive pages and real server-side workflows, without a JavaScript build step.

## Run on Windows

Open PowerShell in this folder. Python 3.10 or later is required.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe src/app.py init-demo
.\.venv\Scripts\python.exe src/app.py
```

On this computer, `python` uses MSYS2 and the virtual environment executables are in **`.venv\bin`**, so use:

```powershell
.\.venv\bin\python.exe -m pip install -r requirements.txt
.\.venv\bin\python.exe src/app.py init-demo
.\.venv\bin\python.exe src/app.py
```

Open **http://127.0.0.1:5050**. Stop with Ctrl+C. Alternatively, after installing requirements and initializing the demo, double-click `run.bat`; it detects either virtual environment layout. From a terminal, `run.bat init-demo` initializes demo accounts. Set `PORTAL_PORT` in your environment to use another port.

`init-demo` prints randomly generated passwords for **student**, **student2** and **lecturer**. Save them privately; they appear only once. Re-running initialization preserves your existing data. Students can self-register; lecturers register with an email-bound coordinator invitation. Existing demo accounts can enable MFA under Security. Local passwords are stored as scrypt hashes, never plaintext.

### Refresh changes during development

`run.bat` enables `PORTAL_RELOAD=1` by default. Save HTML or CSS changes and refresh the browser to see them. Python changes automatically reload the local server; allow a moment for it to restart, then refresh. The interactive debugger stays disabled. Installing dependencies or changing launcher/environment settings can still require a manual restart.

After this launcher update, stop the old server with Ctrl+C and run `./run.bat` once. Later template, style and Python edits do not need a manual restart. If a browser keeps an older stylesheet, use Ctrl+F5.

For Waitress without the development reloader, run `python src/app.py` with `PORTAL_RELOAD` unset or set to `0`. In PowerShell, `$env:PORTAL_RELOAD = '0'; .\run.bat` also disables reloading. Changing environment variables takes effect when the server starts.

While the server runs, the terminal displays HTTP access logs such as `127.0.0.1 GET /login 200`. These show the time, client IP, method, path and response status. Query strings, form contents and cookies are omitted. Successful static-file requests (CSS and icons) are omitted; failed static-file requests remain visible. Repeated startup and reloader messages are hidden, while server warnings and errors remain enabled. Changes under tests, virtual environments, caches and data do not trigger Python reloads. No requests appear until a browser or testing tool connects. These console logs are separate from the audit events stored in the database.

## Features

| Role | Available actions |
| --- | --- |
| Student | View enrolled courses and assignment briefs; submit, replace or remove (before grading) PDF or Word (.docx) files; download own submissions; view own grades and feedback; edit own profile/password; use authenticator MFA; send course-scoped messages; receive account-change notifications |
| Lecturer | View assigned courses; download submissions for those courses; assign a 0–100 grade and plain-text feedback; edit own profile/password; use authenticator MFA; send course-scoped messages; receive account-change notifications |

Only Student and Lecturer roles are supported. Registration is available at `/register`; course creation, assignment creation and course assignments remain local coordinator tasks; the seed function in `src/app.py` defines the example course data. Deadlines are displayed, and submissions after the due date remain allowed with a recorded UTC timestamp. Graded work cannot be replaced by the student.

Uploads and the database persist in `data/`, which is ignored by Git. The SQLite database is named `portal.db`. Windows may display it as `portal` when file extensions are hidden. Files are stored outside the public static directory under their cleaned original names; a number such as `report (2).pdf` is added when a name is already taken, so no upload overwrites another. PDF and Word (.docx) files are limited to 5 MB; Word files must be genuine documents without macros. Each new upload must also receive a clean ClamAV scan result. If the scanner is unavailable or returns an error, the file is not saved. Download access is checked on every request, and downloads use attachment headers.

## Registration and authenticator MFA

Open `/register` from the sign-in page. Complete the local visual CAPTCHA, confirm the registration code, and scan the authenticator QR code. Registration activates the account only after authenticator confirmation. Save the eight one-use recovery codes; they are displayed once. The verification code is delivered to the registered email address (Gmail SMTP by default). After the recovery codes page, the person signs in themselves with their password and authenticator code. It expires after ten minutes and allows five attempts.

At later sign-ins, registered accounts require the password plus an authenticator or unused recovery code. Authenticator codes are rejected after use. Existing demo accounts keep their current passwords and can enroll through **Security**. They are not automatically forced into MFA. If you just used a code for enrollment or a profile change, wait for the next 30-second code before reusing that authenticator.

A person with local project access can issue a lecturer invitation bound to an email address:

```powershell
.\run.bat invite-lecturer huinan26+3@gmail.com
```

To fill an existing demo database with sample submissions, grades, feedback and messages (safe to run more than once; `init-demo` already does this on a new database):

```powershell
.
un.bat demo-content
```

To reset a forgotten password (omit the password to generate and print a random one). This signs the account out everywhere:

```powershell
.\run.bat reset-password student "New-Password-2026"
```

The printed token expires after 48 hours and can be redeemed once. Give it only to the intended lecturer. A new account starts without courses. Assign students or lecturers locally:

```powershell
.\run.bat enroll newstudent ASC
.\run.bat assign-lecturer newlecturer ASC
```

Create a new course (coordinator only; there is no web page for this, so lecturers cannot give themselves new courses):

```powershell
.\run.bat add-course NET "Network Security" lecturer
.\run.bat enroll student NET
```

The code must be 2-10 letters or digits and unique; the lecturer must be an existing, active lecturer account.

The second command changes the course's lecturer. These are coordinator operations and are not exposed through a public registration form.

## Registration emails and profile-change notifications

The private root `.env` file stores the email configuration and is ignored by Git. Use `.env.example` as a non-secret reference. Shell environment variables take precedence over the file. There are no public email-preview pages: users read the registration code in their mailbox. Profile, password and MFA changes generate account-security notifications to the account address; contact-email changes notify the old and new addresses.

**Gmail SMTP (default)** sends to any address, including `+` aliases:

```text
PORTAL_MAIL_MODE=smtp
SMTP_USER=you@gmail.com
SMTP_PASSWORD=<16-character Google app password>
```

Create the app password under Google Account → Security → App passwords (2-Step Verification must be on). It is not your normal Gmail password. The connection uses STARTTLS with certificate verification (the `certifi` CA bundle, because some Python builds such as MSYS2 ship without one). A free Gmail account can send about 500 emails per day; messages may land in Spam at first.

**Resend (optional)** uses the HTTPS API instead:

```text
PORTAL_MAIL_MODE=resend
RESEND_API_KEY=<your private key>
PORTAL_MAIL_FROM="Campus <onboarding@resend.dev>"
```

`onboarding@resend.dev` is Resend's testing sender: it only delivers to the Resend account's own email (other recipients get HTTP 403). Delivery to anyone else requires a verified sending domain. Do not commit `.env` or share passwords or API keys. Replace one if it has been exposed. Changes to `.env` trigger the development reloader.

No separate test email has been sent by the assistant. Runtime registration requests trigger delivery. Provider acceptance is recorded in the private `email_outbox` table; it does not prove inbox delivery. The adapter uses a fixed HTTPS endpoint and idempotency keys. Verification codes are omitted from the live outbox record, and only HMAC digests are stored in the pending registration record. Each email has an HTML and a plain-text version. Failed sends are recorded without logging the password, API key or provider response body. Users can retry after the resend cooldown.

The automated tests explicitly use an internal non-delivery mode or mock the SMTP/Resend senders. They do not send messages, use real credentials or expose code previews through HTTP.

## Malware scanning configuration

**ClamAV must be installed and its `clamd` service running before new uploads can succeed.**

On Windows this project was set up with:

```powershell
winget install --id Cisco.ClamAV -e      # one-time install
.\start-clamav.bat                        # each session: update signatures, start clamd on 127.0.0.1:3310
```

`start-clamav.bat` reads `%LOCALAPPDATA%\ClamAV\clamd.conf` and `freshclam.conf` (TCP 127.0.0.1:3310, 10 MB stream limit); signatures and logs are stored in the same folder. Keep its window open while testing uploads. The Python adapter is included, but this project does not install an antivirus engine or its signature database.

Configure ClamAV with updated signatures and a local TCP listener (normally `127.0.0.1:3310`). Ensure its `StreamMaxLength` supports at least 5 MB. The application sends the file via `INSTREAM` and saves it only after an explicit, complete `stream: OK` result. Detection, timeout, malformed response and an unavailable service all reject the upload. See [ClamAV scanning](https://docs.clamav.net/manual/Usage/Scanning.html) and the [ClamD protocol](https://docs.clamav.net/manual/Usage/ClamdProtocol.html).

```powershell
$env:CLAMAV_HOST = '127.0.0.1'
$env:CLAMAV_PORT = '3310'
.\run.bat
```

Keep the scanner listener on a trusted host/interface: ClamD TCP is not authenticated or encrypted. If running the application inside Kali, configure ClamAV there; if the portal stays on Windows, configure a Windows-accessible scanner. There is no environment switch that silently accepts unscanned uploads. Existing historical uploads are not retroactively scanned by this change.

## Messaging and limits

Students can message lecturers of their enrolled courses; lecturers can message students enrolled in their courses. Same-role and unrelated-course recipients are rejected. Messages and grading feedback allow only valid HTTP/HTTPS URL schemes, and displayed text is escaped. HTTP/HTTPS validation does not prove a destination is trustworthy.

| Operation | Limit |
| --- | --- |
| Profile update | 5 per user / 10 minutes; 20 per source IP / 10 minutes |
| Messages | 10 per user / 5 minutes; 30 per source IP / 5 minutes |
| Grades and feedback | 20 per lecturer / 5 minutes; 60 per source IP / 5 minutes |
| Registration | 10 per source IP / 10 minutes; 3 per email / hour |
| Registration OTP | 5 attempts per code; ten-minute expiry |
| Resend (send a new) verification code | At least 60 seconds apart; additional hourly limits |
| MFA | 5 attempts per challenge; 10 verification requests per account / 5 minutes; source limits also apply |

Rate counters persist in SQLite across server reloads. A blocked request returns 429. General login failure limits still apply. Shared lab IPs may share a source limit.

## Demonstration for your homework

1. Initialize the demo and sign in as **student**. Show the dashboard, two courses, assignments and own profile.
2. With ClamAV configured and running (see below), submit a small PDF or Word (.docx) file. A second submission replaces the first after a 10-second cooldown.
3. Sign out and sign in as **lecturer**. Open the assignment, download the work, then enter a grade and feedback.
4. Sign back in as **student** and show the result on **My grades**.
5. Sign in as **student2** and try `/submissions/1/download` (adjust the ID if needed). It returns 404 because the file belongs to another student.
6. Change a student's password through My profile and verify that their other sessions lose access. Open `data/portal.db` in SQLite Viewer and inspect the `audit` table.
7. Demonstrate five failed logins. Even the correct password is then rejected for five minutes. Both the account and source IP are limited, so users sharing a local browser/IP may also be temporarily blocked. All failures use the same message.

See [SECURITY.md](SECURITY.md) for the design-principle mapping, STRIDE analysis and project limitations.

## Run verification

```powershell
.\.venv\bin\python.exe -m unittest discover -s tests -v
```

For a standard Windows Python installation, replace `bin` with `Scripts`. Tests use temporary databases and do not change your portal data.

## Project layout

```text
src/
  app.py                  Core portal routes, database and launcher
  security.py             Registration, MFA, messages, limits and notifications
  integrations.py         ClamAV, safe URL validation, Gmail SMTP and Resend senders
  templates/              Server-rendered pages and email template
  static/                 Styles and favicon
tests/test_portal.py      All regression tests
data/                     Local database, session secret and uploads (ignored)
.env                      Private email settings: SMTP app password / Resend key (ignored)
.env.example              Non-secret configuration reference
requirements.txt          Python dependencies (includes requests for the Resend API)
run.bat                   Windows launcher
README.md                 Setup and usage
SECURITY.md               Lab mapping and design principles
```

## Deployment boundary

The launcher binds to localhost with debugging disabled. `PORTAL_HOST` can change the listening address for your lab network. For an HTTPS deployment, set `PORTAL_HTTPS=1` before starting so cookies receive `Secure` and the app sends HSTS. Links in emails use `PORTAL_PUBLIC_URL` (for example `https://portal.example.edu`); when it is unset they default to `http://PORTAL_HOST:PORTAL_PORT`. They are never built from the request's `Host` header, so a forged header cannot redirect users to another site. Set `PORTAL_SECRET` to a strong secret through your deployment environment if you do not want to use the generated local secret. Terminate TLS at a correctly configured reverse proxy; the application does not provide TLS itself. Keep `data/` private and excluded from source control. This coursework app has not undergone a production security review.

## Testing from Kali Linux

Docker is not required. You can run the application with Python in Kali itself, or keep it on Windows and access it from a Kali virtual machine.

### Option A: Run directly in Kali

Copy this project folder, including `src/`, to Kali, excluding the Windows `.venv` folder. Create a Linux virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python src/app.py init-demo
.venv/bin/python src/app.py
```

If Python reports that venv/ensurepip is missing, install your distribution's `python3-venv` package first. Browse to **http://127.0.0.1:5050** inside Kali. If you copy `data/` as well, it reuses your existing accounts; otherwise initialization prints fresh passwords. Stop the Windows server before copying its data.

### Option B: Kali VM tests the portal running on Windows

Use a VM host-only network and identify the Windows adapter IP reachable from Kali. In Windows PowerShell, allow the application to listen on that interface:

```powershell
$env:PORTAL_HOST = 'YOUR_WINDOWS_HOST_ONLY_IP'
.\run.bat
```

Then in Kali open **http://YOUR_WINDOWS_HOST_ONLY_IP:5050**. `127.0.0.1` in Kali refers to Kali, not Windows. If Windows Firewall prompts, permit the portal on your lab/private network; if needed, allow TCP 5050 only from the Kali VM's IP. No router port forwarding is needed for a host-only network.

Replace the placeholder with the actual Windows host-only adapter IP. Keep the portal accessible only within your own lab network. With your browser or proxy in Kali, use the homework demonstration above to check role boundaries, ownership, upload validation and failed-login limits.

Older databases may retain inactive legacy-role records for history. They cannot sign in, and their authentication sessions are removed when the application starts. Fresh demo databases contain only student and lecturer accounts.
