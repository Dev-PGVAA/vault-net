package vps

import "fmt"

// DeployOptions configures the idempotent Ubuntu/Debian personal VPS bootstrap script.
type DeployOptions struct {
	ServerHost string `json:"server_host"`
	RealitySNI string `json:"reality_sni"` // e.g. www.cloudflare.com or same-ASN corporate domain
	VLESSPort  int    `json:"vless_port"`  // default 443
	Hy2Port    int    `json:"hy2_port"`    // default 8443
	NodeName   string `json:"node_name"`
}

// GenerateBootstrapScript returns a ready-to-run, idempotent Ubuntu/Debian setup script
// installing sing-box (VLESS-XTLS-Vision-REALITY + Hysteria2), BBR, UFW, and chrony NTP sync.
func GenerateBootstrapScript(opts DeployOptions) string {
	if opts.VLESSPort <= 0 {
		opts.VLESSPort = 443
	}
	if opts.Hy2Port <= 0 {
		opts.Hy2Port = 8443
	}
	if opts.RealitySNI == "" {
		opts.RealitySNI = "www.cloudflare.com"
	}
	if opts.NodeName == "" {
		opts.NodeName = "VaultNet-VPS"
	}
	serverPlaceholder := opts.ServerHost
	if serverPlaceholder == "" {
		serverPlaceholder = "$(curl -4 -sS https://api.ipify.org)"
	}

	return fmt.Sprintf(`#!/usr/bin/env bash
# VaultNet Personal VPS Bootstrap (Ubuntu/Debian)
# Installs sing-box with VLESS+XTLS-Vision+REALITY (TCP/%d) + Hysteria2 (UDP/%d), BBR, chrony, and UFW.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl jq ufw chrony openssl ca-certificates

# 1. Time sync (<500ms drift required for REALITY and 2FA)
systemctl enable --now chrony

# 2. Enable TCP BBR
cat >/etc/sysctl.d/99-vaultnet-bbr.conf <<'SYSCTL'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
SYSCTL
sysctl --system >/dev/null

# 3. Install official sing-box
if ! command -v sing-box >/dev/null 2>&1; then
  curl -fsSL https://sing-box.app/deb-install.sh | bash
fi

# 4. Generate cryptographic keys (idempotent if /etc/sing-box/.vaultnet-keys exists)
mkdir -p /etc/sing-box
if [ ! -f /etc/sing-box/.vaultnet-keys ]; then
  UUID="$(sing-box generate uuid)"
  KP="$(sing-box generate reality-keypair)"
  PRIV="$(echo "$KP" | awk '/PrivateKey/{print $2}')"
  PUB="$(echo "$KP" | awk '/PublicKey/{print $2}')"
  SID="$(openssl rand -hex 4)"
  HY2_PASS="$(openssl rand -hex 16)"
  OBFS_PASS="$(openssl rand -hex 12)"
  cat >/etc/sing-box/.vaultnet-keys <<KEYS
UUID=$UUID
PRIV=$PRIV
PUB=$PUB
SID=$SID
HY2_PASS=$HY2_PASS
OBFS_PASS=$OBFS_PASS
KEYS
  chmod 600 /etc/sing-box/.vaultnet-keys
fi
source /etc/sing-box/.vaultnet-keys

# Self-signed cert for Hysteria2
if [ ! -f /etc/sing-box/hy2.key ]; then
  openssl req -x509 -nodes -newkey ec:<(openssl ecparam -name prime256v1) \
    -keyout /etc/sing-box/hy2.key -out /etc/sing-box/hy2.crt \
    -subj "/CN=%s" -days 3650
  chmod 600 /etc/sing-box/hy2.key
fi

# 5. Write modern sing-box 1.14+ server config
cat >/etc/sing-box/config.json <<JSON
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-reality-in",
      "listen": "::",
      "listen_port": %d,
      "users": [
        { "uuid": "${UUID}", "flow": "xtls-rprx-vision" }
      ],
      "tls": {
        "enabled": true,
        "server_name": "%s",
        "reality": {
          "enabled": true,
          "handshake": { "server": "%s", "server_port": 443 },
          "private_key": "${PRIV}",
          "short_id": ["${SID}"]
        }
      }
    },
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": "::",
      "listen_port": %d,
      "obfs": { "type": "salamander", "password": "${OBFS_PASS}" },
      "users": [
        { "password": "${HY2_PASS}" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": "/etc/sing-box/hy2.crt",
        "key_path": "/etc/sing-box/hy2.key"
      }
    }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ]
}
JSON
chmod 600 /etc/sing-box/config.json
sing-box check -c /etc/sing-box/config.json

# 6. Firewall (UFW)
ufw allow OpenSSH >/dev/null 2>&1 || true
ufw allow %d/tcp >/dev/null 2>&1 || true
ufw allow %d/udp >/dev/null 2>&1 || true
ufw --force enable >/dev/null 2>&1 || true

systemctl enable --now sing-box
systemctl restart sing-box

SERVER_IP="%s"
echo ""
echo "=== VaultNet Import URIs (paste into VaultNet -> Nodes -> Import) ==="
echo "vless://${UUID}@${SERVER_IP}:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=${PUB}&sid=${SID}&type=tcp#%s-REALITY"
echo "hy2://${HY2_PASS}@${SERVER_IP}:%d?obfs=salamander&obfs-password=${OBFS_PASS}&sni=%s&insecure=1#%s-HY2"
`, opts.VLESSPort, opts.Hy2Port, opts.RealitySNI, opts.VLESSPort, opts.RealitySNI, opts.RealitySNI, opts.Hy2Port, opts.VLESSPort, opts.Hy2Port, serverPlaceholder, opts.VLESSPort, opts.RealitySNI, opts.NodeName, opts.Hy2Port, opts.RealitySNI, opts.NodeName)
}
