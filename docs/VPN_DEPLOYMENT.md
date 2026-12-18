# Genuine WireGuard traffic forwarding deployment

`VpnService` alone is not a complete VPN. SessionArmor uses a WireGuard tunnel:
Android sends device traffic to a real WireGuard server, and the server forwards
traffic to the Internet.

## Required external infrastructure

1. A public VPS with UDP 51820 reachable from mobile networks.
2. Kernel or module WireGuard support.
3. IPv4 forwarding enabled.
4. Firewall/NAT forwarding enabled.
5. An HTTPS control-plane endpoint restricted to the Flask backend.
6. A strong random control-plane bearer token.
7. DNS/egress policy chosen for the deployment.

The VPS should run `/vpn_server/wg0.conf.example` as the base interface
configuration and `/vpn_server/control_api.py` through Docker Compose.

```powershell
cd vpn_server
$env:SESSIONARMOR_WG_CONTROL_TOKEN="<random-long-token>"
docker compose up -d --build
```

Configure Flask environment:

```text
SA_MOBILE_TUNNEL_ENDPOINT=vps.example.com:51820
SA_MOBILE_TUNNEL_PUBLIC_KEY=<base64-wireguard-server-public-key>
SA_MOBILE_TUNNEL_CONTROL_URL=https://control.example.com
SA_MOBILE_TUNNEL_CONTROL_TOKEN=<same-random-token>
SA_MOBILE_TUNNEL_ALLOWED_IPS=0.0.0.0/0, ::/0
SA_MOBILE_TUNNEL_DNS=1.1.1.1
```

The Flask backend adds/removes peers on the control plane and stores peer metadata
in MySQL. The VPS is responsible for kernel forwarding and NAT. Do not expose the
control API publicly without TLS and network/IP allowlisting.

DNS malicious-domain policy and Android traffic forwarding require independent
physical-device validation. No claim of full device-wide protection is made until
handshake, Internet forwarding, network switching, and Always-on behavior are
verified.
