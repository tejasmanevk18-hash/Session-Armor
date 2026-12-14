# Session Armor - Session Hijacking Defense System

*Every Session. Every Threat. Under Control.*

A Flask + SQLite cybersecurity application that defends against session hijacking by binding each login
session to a cryptographic device key held in the browser, and by rejecting replayed, expired and revoked
credentials. It includes an Attack Simulation Lab so you can demonstrate every defence live against your own
local copy.

## 1. Project overview

A normal cookie session can be stolen and reused from another machine. Session Armor adds three layers:

1. **Server-side sessions** with random opaque identifiers. The database stores only an HMAC verifier of the
   cookie secret, never the secret. Sessions expire, idle out and can be revoked.
2. **Device verification** (Web Crypto API). The browser makes an ECDSA P-256 key pair; the private key is
   non-extractable and lives in IndexedDB. The server keeps the public key, sends a fresh random challenge, and
   trusts the session only after the browser signs it.
3. **Signed requests with replay protection.** Protected requests carry a timestamp, a unique nonce and a
   signature over method + path + body hash. Each nonce is accepted once (enforced by a UNIQUE database
   constraint); old or future-dated requests are refused.

Rejections are logged as security events; serious ones open incidents an administrator can review, and the
affected session can be revoked from the incident.

**Honest limits.** IP address and User-Agent are logged as *advisory context only*, never as proof of identity.
A changed browser context creates a possible-session-reuse alert, not a confirmed-hijacking verdict. A device
key does not protect a browser or computer that is already compromised (malware inside a trusted browser can
ask it to sign). The Chrome extension reports permitted browser/page-risk signals; it cannot read or detect
the theft of third-party HttpOnly cookies. This is a final-year project demonstration, not a certified
production product.

## 2. Features

- Registration, login, logout, password hashing (Werkzeug scrypt), account lockout, login activity log
- Session rotation at login (anti-fixation), expiry, idle timeout, revocation, masked IDs in the UI
- CSRF protection on every state-changing request; HttpOnly + SameSite=Strict cookie (+ Secure in production)
- Device registration (needs your password), challenge-response verification, rename / revoke trust / remove
- Signed-request replay protection with nonce store and timestamp window
- Detection engine: expired / revoked / forged sessions, unregistered or mismatched devices, invalid proofs,
  replays, burst of rejected requests, and advisory browser-context changes; de-duplicated incidents
- **Attack Simulation Lab:** Session Replay, Unauthorized Device, Token Replay, Expired Session, Revoked Session,
  plus Stale Request and Suspicious Request Pattern. Each runs real requests against the real endpoints.
- Five main sections: Dashboard, Protection, Security Alerts, Activity History, Settings
- Browser extension pairing, device management, session monitoring and history, detection analysis, Attack Lab and PDF reports
- Branded sign-in, sign-up and password-help pages, one shield-and-padlock logo used on every page, favicon and PDF
- Automated tests cover authentication, device verification, protection, reports and security simulations

## 3. Technology stack

HTML5, CSS3, Bootstrap 5, JavaScript, Chart.js - Python, Flask - SQLite - `cryptography` (signature
verification), Web Crypto API (browser), ReportLab (PDF).

Bootstrap, Bootstrap Icons and Chart.js are served from the project's local `static/vendor/` assets. The interface
uses system fonts, so the core app does not need an external CDN or internet access to render its pages. When
Firebase notifications are configured, the optional messaging module loads the Firebase Web SDK from `gstatic`.

## 4. Installation on Windows 11 with VS Code

### 4.1 Prerequisites
- Python 3.10 or newer from https://www.python.org/downloads/ (tick **Add python.exe to PATH**)
- Visual Studio Code with the **Python** extension

### 4.2 Open the project
The project is already open in VS Code; continue using this existing `Session-Armor` folder. No ZIP or duplicate
project folder is needed. To reopen it later, choose **File > Open Folder...** and select the existing project
folder, then open a terminal with **Terminal > New Terminal** (PowerShell).

### 4.3 Virtual environment
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```
If PowerShell blocks the script, run this once and try again:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```
(Command Prompt users: `.venv\Scripts\activate.bat`.) In VS Code press **Ctrl+Shift+P > Python: Select
Interpreter** and pick the `.venv` one.

### 4.4 Install dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4.5 Configuration (optional)
```powershell
copy .env.example .env
```
You can leave everything empty: a secret key is generated into `instance\.secret_key` on first run.

### 4.6 Database initialisation
Automatic. With no `SA_DATABASE_URL`, the first start creates `instance\session_armor.db` with all tables,
indexes and default settings. To create it without starting the server: `python -c "from app import app"`.
Open the file with **DB Browser for SQLite** at any time. SQLite is local-development storage only.

### 4.7 Start the application
```powershell
python app.py
```
Open **http://127.0.0.1:5000** (use the same address every time: browser keys are stored per origin, so
`localhost` and `127.0.0.1` do not share device keys).

### 4.8 Run the tests
```powershell
python -m pytest -q
```

## 5. Demo login instructions

There are **no built-in demo credentials** (nothing is hardcoded). Create your own:

1. Click **Sign Up** and register with your **full name, email address and a password**. **The first account
   becomes the administrator**; later ones are standard users. (A sign-in handle is derived from your email
   automatically, for example `tejas@example.com` becomes `tejas`.)
2. Sign in with your **email address** and password. Tick **Remember Me** to keep the browser signed in after it
   is closed; leave it unticked and the cookie disappears when the browser closes. The server-side session
   lifetime and idle timeout apply either way.
3. Go to **Devices > Create key and register**, enter your password, and the browser registers its key and
   verifies itself. The banner disappears once the session is bound.
4. Click **Send signed request**, then **Replay last request** and watch the replay get rejected.

For a two-user demo, register a second account in a private window.

## 6. Attack Simulation instructions

Open **Attack Lab**. Click **Run simulation** on a card, or **Run all simulations**. Each run shows the
simulation name, attack status, detection result, prevention result, timestamp, a plain-language explanation
and every request that was sent with the server's answer. Labels: BLOCKED / DETECTED / REJECTED, plus a
pass/fail self-test.

Safety: simulations run inside the server process against Session Armor only, using throw-away test sessions
and keys created for your account (documentation-range IP 198.51.100.23 as the "attacker"). Nothing is sent to
any other host. Test sessions and devices are deleted after each run, but the events and incidents stay
(labelled *Simulated*) so you can show them on the Dashboard, Security Alerts and Activity History pages. Use **Include
simulation data** switches to hide them.

Suggested presentation order: register + verify a device, run the signed-request checks, Attack Lab
> Run all, review Security Alerts, then download a report from Settings.

## 7. Burp Suite Community Edition testing

1. In Burp: **Proxy > Proxy settings**, listener `127.0.0.1:8080`. Open Burp's browser (**Proxy > Open browser**)
   and visit `http://127.0.0.1:5000`. Styles and scripts are served locally by the app.
2. Sign in, register and verify your device in that browser, turn **Intercept on**.
3. **Replay test:** click *Send signed request*. In **Proxy > HTTP history** find `POST /api/secure/ping`,
   **Send to Repeater**, press **Send** twice. First: `200 OK`; second: `409` `REPLAY_DETECTED`.
4. **Tamper test:** in Repeater change one character of the body and Send: `403 INVALID_DEVICE_PROOF`.
   Change `X-SA-Timestamp` to an old value: `REQUEST_EXPIRED`.
5. **Stolen cookie test:** remove the four `X-SA-*` headers and keep the cookie: `401 DEVICE_PROOF_MISSING`.
6. **Revocation test:** open Activity History > Session Monitoring, revoke the session, resend: `401 SESSION_REVOKED_REUSE`.
7. Every attempt appears in **Activity History** and, for serious ones, **Security Alerts**.

(The API returns rejection codes to make these demos readable; hide them in a real deployment.)

## 8. Project folder explanation

```
Session-Armor/
├── app.py              application factory + request pipeline (authenticate -> CSRF -> view -> headers)
├── config.py           environment-driven configuration and the editable settings list
├── database.py         centralized SQLite/PostgreSQL schema, indexes and helpers
├── requirements.txt    Python dependencies
├── .env.example        configuration template
├── security/
│   ├── session_manager.py     create / validate / expire / revoke sessions, cookie + CSRF helpers
│   ├── detection_engine.py    rejection reasons, severity policy, events, incidents, burst detector
│   ├── device_verification.py ECDSA P-256 verification, registration, challenge flow
│   ├── replay_protection.py   signed-request verification, timestamp window, nonce store
│   ├── simulations.py         Attack Simulation Lab engine (local, in-process)
│   ├── stats.py               dashboard / threat statistics from SQLite
│   ├── reporting.py           PDF report (ReportLab)
│   └── security_utils.py      hashing, validation, canonical message formats
├── routes/             Flask endpoints grouped by capability: auth/dashboard, protection/devices,
│                       alerts/events, sessions, account, reports and simulations
├── templates/          shared base + five primary navigation pages + contextual detail/auth screens
├── static/             shared design system, page-specific JavaScript, and locally served vendor assets
├── extension/          Chrome MV3 worker, content script, popup, analyzer and required icons
├── instance/           runtime SQLite database and generated secret key; preserve this user data
└── tests/              pytest and browser-risk vectors for routes, protection and security behavior
```

The five sidebar destinations are **Dashboard**, **Protection**, **Security Alerts**, **Activity History** and
**Settings**. Device management, session monitoring/history, detection analysis, account profile, reports and the
Attack Simulation Lab remain contextual detail screens under those sections. `.venv/`, `__pycache__/` and
`.pytest_cache/` are local environment/test artifacts, ignored by Git and not application source; keep the virtual
environment if it is being used to run the project.

## 9. Resetting a forgotten password

The Login page links to a separate OTP reset flow. Set `BREVO_API_KEY`, `BREVO_SENDER_EMAIL` and
`BREVO_SENDER_NAME` in the root `.env` file, and verify the sender address/domain in Brevo. The app sends a
6-digit code through Brevo Transactional Email; the code expires after five minutes, is stored only as an HMAC
verifier, and is accepted once. Requests are rate-limited, and password reset revokes the user's active sessions.
Never email an existing password.

Welcome emails use the Login page's existing `static/images/logo.svg`. Set `SA_PUBLIC_URL` in the root `.env` to
the public HTTPS base URL for this app so Gmail can fetch the logo and the Dashboard link resolves correctly.

If the user cannot access the registered email, use the existing **Profile > Change password** option while signed
in, or contact the system administrator for account recovery.

## 10. Brand and design notes

- **Logo:** `static/images/logo.svg` (shield + padlock mark). The sidebar, footer, sign-in/up pages, error page,
  favicon (`favicon.svg`, `favicon-32.png`, `apple-touch-icon.png`) and the PDF report all use it. The wordmark is
  live text, so it is styled in one place (`.brand-lockup` in `static/css/app.css`).
- **Sign-in artwork:** `static/images/hero-shield.svg` is an original illustration with no external dependency.
- **Palette:** navy `#0B1628` / `#152741`, royal blue `#1668FF`, cyan `#19D3F3`. Sign-in pages: `static/css/auth.css`;
  app pages: `static/css/app.css`.
- **Social sign-in:** the reference artwork shows Google and GitHub buttons. They are not included because this
  project has no OAuth backend, and a button that does nothing would break the "no placeholder buttons" rule.

## 11. Production notes

For Render, set `SA_DATABASE_URL` to the Aiven PostgreSQL connection URL in the Render environment. The application
uses psycopg and writes every route/module's data to that PostgreSQL database. Do not put the URL in Git or source
code. Leave `SA_DATABASE_URL` unset for local SQLite development.

Run behind HTTPS with a real WSGI server (for example `waitress` on Windows), set `SA_ENV=production`, set
`SA_SECRET_KEY`, back up the database, and restrict who can reach the app. Hide the detailed rejection codes.
These steps and independent testing are required before calling any deployment production-ready.

## 12. Device Protection Connect (new)

- **Protection** page and dashboard panel: START / STOP PROTECTION. START signs a request with the browser's
  device key (`/api/secure/protection/connect`); CONNECTED shows only after the server confirms. Signed
  heartbeats every 15 s keep it alive; without heartbeats (or an enabled paired extension) the server closes it
  as `heartbeat_lost`. Topbar chip shows the state on every page.
- **Chrome extension** (`extension/`, Manifest V3): see `docs/EXTENSION_INSTALL.md`. Pairing uses a one-time
  code (needs your password) to create an unverified device record and a revocable bearer token (stored only as
  an HMAC). The dashboard verifies the device with a fresh challenge signed by the extension-held key before
  binding the session or allowing protection to start.
- **VPN / device-wide protection:** not implemented, see `docs/NATIVE_VPN_ASSESSMENT.md`.
- Additive protection tables (`protection_sessions`, `extension_pairings`, `extension_clients`, `web_threat_reports`)
  and a nullable `extension_clients.device_id` association for existing databases; existing records are retained.
  No new Python dependencies.
- Optional env: `SA_EXTENSION_ORIGINS` (extra CORS origins for `/api/ext/*`).
- Tests: `python -m pytest -q` and `node tests/node/analyzer_vectors.js`.

## 13. Firebase Web Push Notifications

The app uses Firebase Web Messaging with Firebase Installation IDs (FIDs), the current Firebase-recommended
target identifier, plus the Firebase Admin Python SDK for delivery. FIDs are registered to the authenticated
Session Armor user and current server session; browser-supplied user IDs are ignored. Logout removes that
session's association without revoking the browser's Firebase installation, so it can be associated again on
the next sign-in. A FID already owned by another account cannot be claimed.

### Firebase setup

1. In Firebase Console, create a Firebase project and register a **Web App**. Copy its Web App config object.
2. In **Project settings > Cloud Messaging**, generate a Web Push certificate key pair and copy its public VAPID
   key. Enable the Firebase Cloud Messaging and FCM Registration APIs if they are not already enabled.
3. In **Project settings > Service accounts**, generate a private key JSON file. Store it outside this repository
   (for example, `C:\Users\you\Documents\firebase\session-armor-admin.json`). Do not put its contents in `.env`,
   frontend code, or source control. `.gitignore` also excludes common service-account filenames.
4. In the PowerShell terminal that will run Flask, set the values below (replace each example):

   ```powershell
   $env:SA_FIREBASE_WEB_CONFIG = '{"apiKey":"...","authDomain":"your-project.firebaseapp.com","projectId":"your-project","storageBucket":"your-project.appspot.com","messagingSenderId":"...","appId":"..."}'
   $env:SA_FIREBASE_VAPID_KEY = 'YOUR_PUBLIC_VAPID_KEY'
   $env:SA_FIREBASE_CREDENTIALS = 'C:\Users\you\Documents\firebase\session-armor-admin.json'
   ```

   These settings are needed for every new PowerShell process. Alternatively, place them in the ignored local
   `.env` file. The Web config and VAPID key are public; the service-account path is only read by Flask.
5. Install dependencies and start the app:

   ```powershell
   python -m pip install -r requirements.txt
   python app.py
   ```

6. Open the app, sign in, open the account dropdown, and click **Enable security notifications**. Grant browser
   permission. The Firebase SDK registers/refreshes the FID when an authenticated page loads with permission
   already granted. Registration, login, new-browser-context login, account lockout, relevant session/device
   security events, protection start/stop, and logout notify the user's registered installations. Browser
   context alerts are advisory and do not establish that a session was hijacked.
   The first registration/login notifications cannot reach a browser that has not opted in yet.

Notification permission is requested only after the user clicks the opt-in button. The FID endpoint is protected
by the existing session authentication and CSRF middleware. Message payloads contain only a generic title/body,
event identifier, and an internal page path—never passwords, cookies, IP addresses, or session secrets. Simulated
events do not send pushes. Rejected/unregistered FIDs are removed; other Firebase errors are logged and retained
for troubleshooting.

### Browser testing

- **Windows Chrome / Edge:** use the same origin consistently. For local testing, open
  `http://localhost:5000` (localhost is treated as a secure context by modern browsers). Confirm that
  `/firebase-messaging-sw.js` registers, then opt in from the account dropdown. Use Chrome DevTools >
  Application > Service Workers and the browser site settings to inspect permission/worker status. Keep one
  browser signed in and trigger a login or security event from another browser/device to verify delivery.
- **Android Chrome:** run Flask on the PC, start an HTTPS tunnel such as `ngrok http 5000`, then open the tunnel's
  `https://` URL in Android Chrome. In the Flask PowerShell terminal, set
  `$env:SA_COOKIE_SECURE = 'true'` before `python app.py`; in a second terminal run `ngrok http 5000`.
  Sign in, opt in, and keep the tab/background app available for the test. Use the same HTTPS tunnel URL for all
  app access; a tunnel URL change creates a different browser origin and requires re-registration.
- **Installed apps / iOS:** install from the HTTPS origin using the browser's install/Add to Home Screen flow.
  Web Push requires browser Push API support; iOS Home Screen Web Push requires iOS/iPadOS 16.4 or later and
  installation to the Home Screen. Actual platform and OS notification settings can still suppress delivery.
- **Localhost caveat:** plain HTTP works only for loopback development origins such as `localhost`; Android
  devices cannot use a PC's `localhost`. Use the HTTPS tunnel for mobile testing. Do not expose Flask's
  development server directly to the internet.

Firebase delivery requires a real Firebase project, valid VAPID key, and service-account file. Without these
credentials the app keeps its existing behavior, hides the opt-in control, and reports Firebase delivery as
unconfigured rather than pretending notifications were sent.
