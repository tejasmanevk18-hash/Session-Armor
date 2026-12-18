# SessionArmor - Session Hijacking Defense System Browser Extension (Chrome, Manifest V3)

## Chrome Web Store (normal users)
1. Open SessionArmor and go to **Protection**.
2. If the listing is configured, select **Add to Chrome** and complete the Chrome Web Store installation.
3. Return to SessionArmor and select **Connect Browser**.
4. Re-enter your account password when prompted.
5. Confirm **Chrome Connected Successfully**. If protection is not active, use **Start Protection**.

The Store listing URL and Store/extension ID are not placeholders in this project. Until they are provided by deployment
configuration, the Protection page clearly shows that the Store listing is not configured.

## Install (developer mode)
1. Start SessionArmor and open `https://session-armor.onrender.com`. The external-connection flow is restricted to
   that production website origin.
2. Chrome: open `chrome://extensions`, switch on **Developer mode**.
3. Click **Load unpacked** and choose the `extension/` folder of this project.
4. Set `SA_CHROME_EXTENSION_ID` to the installed unpacked extension ID and set `SA_PUBLIC_URL` to the exact
   production website origin.

## Pair it with your account
1. In SessionArmor sign in and go to **Protection**.
2. Select **Connect Browser**, enter your password, and approve the browser connection. The existing one-time
   secure authorization is created and exchanged automatically.
3. For the popup/manual fallback, open the extension and use **Pair this browser**.
4. In SessionArmor go to **Devices** and click **Verify paired extension**. Pairing registers an unverified device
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
