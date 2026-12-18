# Device-wide / VPN protection: assessment

**Status: NOT implemented. SessionArmor - Session Hijacking Defense System never shows "VPN connected".** The Protection panel lists the
VPN tunnel as "unavailable".

A Flask web app and a browser extension cannot create an OS-level VPN tunnel. The ZIP contained no native
app and no VPN server, so nothing real could be built or tested here. Required components:

1. **Android:** a native app (Kotlin/Java) using `android.net.VpnService` (user consent dialog, TUN interface,
   foreground service). Needs Android Studio/SDK. Link it to the account with the same device-key + signed
   request scheme used by `/api/secure/protection/*`.
2. **VPN endpoint:** a server that terminates the tunnel (e.g. WireGuard or OpenVPN) with per-device keys
   issued by the SessionArmor backend. Without it, a VpnService app has nowhere to send traffic.
3. **Desktop (Windows/macOS/Linux):** a native client using WireGuard (wintun / NetworkExtension / kernel
   module) with admin privileges, and an installer/signing process.
4. **Backend additions:** device-key issuance for the tunnel, a tunnel-status report endpoint, and showing
   CONNECTED only when the tunnel endpoint confirms a live handshake.

Until those exist, only the web dashboard connection and the browser extension are real.
