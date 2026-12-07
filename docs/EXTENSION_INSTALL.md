# Session Armor Browser Extension (Chrome, Manifest V3)

## Install (developer mode)
1. Start Session Armor: `python app.py` and open http://127.0.0.1:5000
2. Chrome: open `chrome://extensions`, switch on **Developer mode**.
3. Click **Load unpacked** and choose the `extension/` folder of this project.

## Pair it with your account
1. In Session Armor sign in and go to **Protection**.
2. Click **Generate pairing code**, enter your password, and copy the one-time code (valid 10 minutes, works once).
3. Click the extension icon, enter the server address (`http://127.0.0.1:5000`) and the code, then click **Pair**.
   Chrome asks for permission to contact that specific server origin; allow it to complete pairing. The extension
   requests access only to the server you enter, not to all websites.
4. In Session Armor go to **Devices** and click **Verify paired extension**. Pairing registers an unverified device
   key; verification requires a fresh server challenge signed by the key held by the extension.
5. After verification binds this session to the device, go to **Protection** and click **Start protection**.

## How it behaves
- Active only when: paired AND the extension switch is ON AND protection is CONNECTED in the dashboard.
  Pressing STOP PROTECTION in the dashboard pauses the extension; the popup says so.
- It checks the hostname/scheme of each page and, on the page itself, whether a password field exists and
  whether its form posts to another domain. A warning banner appears on suspicious/dangerous sites.
- Only the **hostname** of flagged sites is sent to your server. Never passwords, cookies, form values,
  page text, paths or query strings. The server re-scores each report itself.
- Revoke an extension any time from **Protection > Browser extension > Revoke**.

## Limits
Heuristic warnings only (look-alike domains, HTTP logins, raw IPs, odd login pages). It cannot detect
malicious page content and cannot prevent every kind of session hijacking. A site with no warning is not
thereby proven safe. Server addresses must be https (http only for localhost/private networks).
