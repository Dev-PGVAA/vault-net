package proxy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"vaultnet/internal/types"
)

var quotaPlaceholderNameRe = regexp.MustCompile(`(?i)(剩余流量|套餐到期|重置|官网|expire|traffic|remaining|bandwidth|website|channel|telegram|tg群|订阅|更新|остаток|трафик|истекает)`)

// ParseInput imports proxy nodes from URIs, base64 subscriptions, Clash/Mihomo YAML, or Surge INI configs.
// Returns accepted nodes and a sanitized ImportAudit (stripping DIRECT/local rules and placeholder info nodes).
func ParseInput(raw string) ([]types.ProxyNode, int, error) {
	nodes, audit, err := ParseInputWithAudit(raw, "Manual")
	return nodes, audit.StrippedDirects, err
}

// LooksLikeSubscriptionURL detects when a user pasted an http(s):// subscription URL rather than a proxy node URI.
func LooksLikeSubscriptionURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "\n") {
		return false
	}
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, "https://") && !strings.HasPrefix(low, "http://") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return false
	}
	if u.User != nil && u.User.Username() != "" {
		return false
	}
	// HTTP proxy URIs have no path (or "/") and usually an explicit non-80/443 port.
	// Subscription URLs carry a path (/sub/..., /api/..., /link/...) or query token.
	path := strings.TrimSpace(u.Path)
	if (path != "" && path != "/") || u.RawQuery != "" {
		return true
	}
	return false
}

// ParseInputWithAudit imports proxy nodes with full transparent skip/sanitization audit.
func ParseInputWithAudit(raw, source string) ([]types.ProxyNode, types.ImportAudit, error) {
	audit := types.ImportAudit{Source: source}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, audit, errors.New("empty input")
	}

	// Detect Xray / V2Ray / sing-box JSON config or JSON subscription array
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) &&
		(strings.Contains(trimmed, `"outbounds"`) || strings.Contains(trimmed, `"protocol"`)) {
		return parseJSONOutbounds(trimmed, source)
	}

	// Detect Clash / Mihomo YAML
	if strings.Contains(trimmed, "proxies:") {
		return parseClashYAML(trimmed, source)
	}

	// Detect Surge INI config ([Proxy])
	if strings.Contains(trimmed, "[Proxy]") {
		return parseSurgeConf(trimmed, source)
	}

	// Detect raw WireGuard INI config ([Interface] + [Peer])
	if strings.Contains(trimmed, "[Interface]") && strings.Contains(trimmed, "[Peer]") {
		return parseWireGuardConf(trimmed, source)
	}

	// If no scheme found, attempt base64 subscription decode
	if !strings.Contains(trimmed, "://") {
		if decoded, err := decodeLooseBase64(trimmed); err == nil && strings.Contains(decoded, "://") {
			trimmed = decoded
		}
	}

	var nodes []types.ProxyNode
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		node, skipReason, isPlaceholder, err := parseURIDetailed(line, source)
		if isPlaceholder {
			audit.PlaceholdersSkipped++
			audit.Skipped = append(audit.Skipped, types.SkippedItem{
				Name:   node.Name,
				Reason: "Subscription info placeholder node (skipped)",
			})
			continue
		}
		if err != nil {
			reason := skipReason
			if reason == "" {
				reason = err.Error()
			}
			audit.Skipped = append(audit.Skipped, types.SkippedItem{
				Name:   safeDisplayName(line),
				Reason: reason,
			})
			continue
		}
		nodes = append(nodes, node)
	}
	audit.ImportedCount = len(nodes)
	if len(nodes) == 0 {
		if len(audit.Skipped) > 0 {
			return nil, audit, fmt.Errorf("no valid nodes imported (%s)", audit.Skipped[0].Reason)
		}
		return nil, audit, errors.New("no supported proxy URIs or Clash/Surge configs found")
	}
	return nodes, audit, nil
}

// ParseURI parses a single proxy URI.
func ParseURI(raw string) (types.ProxyNode, error) {
	node, _, isPlaceholder, err := parseURIDetailed(raw, "Manual")
	if isPlaceholder {
		return types.ProxyNode{}, errors.New("skipped subscription info placeholder node")
	}
	return node, err
}

func parseURIDetailed(raw, source string) (types.ProxyNode, string, bool, error) {
	raw = strings.TrimSpace(raw)
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd <= 0 {
		return types.ProxyNode{}, "missing URI scheme", false, errors.New("missing URI scheme")
	}
	scheme := strings.ToLower(raw[:schemeEnd])

	switch scheme {
	case "vmess":
		return parseVMessURI(raw, source)
	case "ss":
		return parseShadowsocksURI(raw, source)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return types.ProxyNode{}, "malformed URI", false, fmt.Errorf("invalid URI: %w", err)
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	q := u.Query()

	name, _ := url.QueryUnescape(strings.TrimSpace(u.Fragment))
	if name == "" {
		name = firstNonEmpty(q.Get("remarks"), fmt.Sprintf("%s (%s)", strings.ToUpper(scheme), host))
	}

	if isPlaceholderNode(name, host, port) {
		return types.ProxyNode{Name: name}, "", true, nil
	}
	if host == "" {
		return types.ProxyNode{}, fmt.Sprintf("%s: missing server host", scheme), false, fmt.Errorf("%s: missing server host", scheme)
	}
	if isForbiddenLocalHost(host) {
		return types.ProxyNode{}, fmt.Sprintf("%s: forbidden loopback/local host %q", scheme, host), false, fmt.Errorf("%s: forbidden local host %q", scheme, host)
	}

	node := types.ProxyNode{
		ID:        newNodeID(),
		Name:      name,
		Server:    host,
		Port:      port,
		SNI:       firstNonEmpty(q.Get("sni"), q.Get("servername"), q.Get("peer")),
		Country:   inferCountryFromName(name),
		Source:    source,
		SourceURI: raw,
		CreatedAt: time.Now().UTC(),
	}

	switch scheme {
	case "vless":
		node.Protocol = types.ProtoVLESS
		if node.Port == 0 {
			node.Port = 443
		}
		node.UUID = firstNonEmpty(u.User.Username(), q.Get("uid"))
		if node.UUID == "" {
			return types.ProxyNode{}, "vless: missing UUID", false, errors.New("vless: missing UUID")
		}
		node.Flow = q.Get("flow")
		if node.Flow == "" && q.Get("xtls") == "2" {
			node.Flow = "xtls-rprx-vision"
		}
		node.Security = strings.ToLower(strings.TrimSpace(q.Get("security")))
		node.Fingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"), "chrome")
		node.PublicKey = firstNonEmpty(rawBase64QueryParam(u.RawQuery, "pbk"), q.Get("pbk"))
		node.ShortID = strings.TrimSpace(q.Get("sid"))
		node.SpiderX = q.Get("spx")
		node.MLDSA65Verify = firstNonEmpty(rawBase64QueryParam(u.RawQuery, "pqv"), q.Get("pqv"))
		node.ALPN = q.Get("alpn")
		node.Transport = normalizeTransport(firstNonEmpty(q.Get("type"), q.Get("obfs"), "tcp"))
		node.TransportPath = firstNonEmpty(q.Get("path"), q.Get("serviceName"))
		node.TransportHost = firstNonEmpty(q.Get("host"), q.Get("authority"), q.Get("obfsParam"))
		node.XHTTPMode = strings.TrimSpace(q.Get("mode"))
		node.XHTTPExtra = strings.TrimSpace(q.Get("extra"))
		node.Insecure = q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")
	case "hysteria2", "hy2":
		node.Protocol = types.ProtoHysteria2
		if node.Port == 0 {
			node.Port = 443
		}
		node.Password = u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			node.Password = node.Password + ":" + p
		}
		if node.Password == "" {
			return types.ProxyNode{}, "hysteria2: missing password", false, errors.New("hysteria2: missing password")
		}
		node.Obfs = strings.TrimSpace(q.Get("obfs"))
		node.ObfsPassword = firstNonEmpty(rawBase64QueryParam(u.RawQuery, "obfs-password"), q.Get("obfs-password"))
		node.ALPN = firstNonEmpty(q.Get("alpn"), "h3")
		node.Fingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"), "chrome")
		node.Insecure = q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") || strings.EqualFold(q.Get("allowInsecure"), "true")
		if node.SNI == "" {
			node.SNI = node.Server
		}
		node.UpMbps, _ = strconv.Atoi(q.Get("upmbps"))
		node.DownMbps, _ = strconv.Atoi(q.Get("downmbps"))
	case "trojan":
		node.Protocol = types.ProtoTrojan
		if node.Port == 0 {
			node.Port = 443
		}
		node.Password = u.User.Username()
		if node.Password == "" {
			return types.ProxyNode{}, "trojan: missing password", false, errors.New("trojan: missing password")
		}
		node.Fingerprint = firstNonEmpty(q.Get("fp"), "chrome")
		node.Transport = normalizeTransport(firstNonEmpty(q.Get("type"), "tcp"))
		node.TransportPath = q.Get("path")
		node.TransportHost = q.Get("host")
		node.Insecure = q.Get("allowInsecure") == "1" || q.Get("insecure") == "1"
	case "tuic":
		node.Protocol = types.ProtoTUIC
		if node.Port == 0 {
			node.Port = 443
		}
		node.UUID = u.User.Username()
		node.Password, _ = u.User.Password()
		if node.UUID == "" {
			return types.ProxyNode{}, "tuic: missing UUID", false, errors.New("tuic: missing UUID")
		}
		node.CongestionCtrl = firstNonEmpty(q.Get("congestion_control"), "bbr")
		node.Insecure = q.Get("allow_insecure") == "1" || q.Get("insecure") == "1"
	case "socks5", "socks":
		node.Protocol = types.ProtoSOCKS5
		if node.Port == 0 {
			node.Port = 1080
		}
		if u.User != nil {
			node.Username = u.User.Username()
			node.Password, _ = u.User.Password()
		}
	case "http", "https":
		if LooksLikeSubscriptionURL(raw) {
			return types.ProxyNode{}, "subscription URL (add under Subscriptions to fetch its nodes)", false, errors.New("subscription URL requires Subscriptions fetch")
		}
		node.Protocol = types.ProtoHTTP
		if node.Port == 0 {
			if scheme == "https" {
				node.Port = 443
			} else {
				node.Port = 8080
			}
		}
		if u.User != nil {
			node.Username = u.User.Username()
			node.Password, _ = u.User.Password()
		}
	case "ssh":
		node.Protocol = types.ProtoSSH
		if node.Port == 0 {
			node.Port = 22
		}
		if u.User != nil {
			node.Username = u.User.Username()
			node.Password, _ = u.User.Password()
		}
	case "wg", "wireguard":
		node.Protocol = types.ProtoWireGuard
		if node.Port == 0 {
			node.Port = 51820
		}
		node.PrivateKey = firstNonEmpty(u.User.Username(), rawBase64QueryParam(u.RawQuery, "privatekey"), q.Get("private_key"), q.Get("privateKey"))
		node.PublicKey = firstNonEmpty(rawBase64QueryParam(u.RawQuery, "publickey"), q.Get("public_key"), q.Get("publicKey"), q.Get("peer_public_key"))
		node.Password = firstNonEmpty(rawBase64QueryParam(u.RawQuery, "presharedkey"), q.Get("preshared_key"), q.Get("psk"))
		node.LocalAddress = firstNonEmpty(q.Get("address"), q.Get("ip"), "10.0.0.2/32")
		if node.PrivateKey == "" || node.PublicKey == "" {
			return types.ProxyNode{}, "wireguard: missing private_key or public_key", false, errors.New("wireguard: missing private_key or public_key")
		}
	default:
		return types.ProxyNode{}, fmt.Sprintf("unsupported protocol %q", scheme), false, fmt.Errorf("unsupported protocol %q", scheme)
	}

	return node, "", false, nil
}

func parseWireGuardConf(raw, source string) ([]types.ProxyNode, types.ImportAudit, error) {
	audit := types.ImportAudit{Source: source}
	var section, privKey, addr, pubKey, psk, endpoint, name string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if name == "" {
				cand := strings.TrimSpace(strings.TrimLeft(line, "#"))
				if cand != "" && len(cand) <= 64 {
					name = cand
				}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				privKey = val
			case "address":
				addr = val
			}
		case "peer":
			switch key {
			case "publickey":
				pubKey = val
			case "presharedkey":
				psk = val
			case "endpoint":
				endpoint = val
			}
		}
	}
	if privKey == "" || pubKey == "" || endpoint == "" {
		return nil, audit, errors.New("wireguard config requires PrivateKey, PublicKey, and Endpoint")
	}
	host := endpoint
	port := 51820
	if h, p, err := splitHostPortFlexible(endpoint); err == nil {
		host = h
		if p > 0 {
			port = p
		}
	}
	if isForbiddenLocalHost(host) {
		return nil, audit, fmt.Errorf("wireguard: forbidden local host %q", host)
	}
	if name == "" {
		name = fmt.Sprintf("WireGuard (%s)", host)
	}
	node := types.ProxyNode{
		ID:           newNodeID(),
		Name:         name,
		Protocol:     types.ProtoWireGuard,
		Server:       host,
		Port:         port,
		PrivateKey:   privKey,
		PublicKey:    pubKey,
		Password:     psk,
		LocalAddress: firstNonEmpty(addr, "10.0.0.2/32"),
		Country:      inferCountryFromName(name),
		Source:       source,
		CreatedAt:    time.Now().UTC(),
	}
	audit.ImportedCount = 1
	return []types.ProxyNode{node}, audit, nil
}

func splitHostPortFlexible(endpoint string) (string, int, error) {
	if idx := strings.LastIndex(endpoint, ":"); idx > 0 {
		h := strings.Trim(endpoint[:idx], "[]")
		p, err := strconv.Atoi(strings.TrimSpace(endpoint[idx+1:]))
		if err == nil && h != "" {
			return h, p, nil
		}
	}
	return endpoint, 0, errors.New("no port")
}

func parseVMessURI(raw, source string) (types.ProxyNode, string, bool, error) {
	payload := strings.TrimPrefix(raw, "vmess://")
	decoded, err := decodeLooseBase64(payload)
	if err != nil {
		return types.ProxyNode{}, "vmess: invalid base64 payload", false, errors.New("vmess: invalid base64")
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(decoded), &obj); err != nil {
		return types.ProxyNode{}, "vmess: invalid JSON payload", false, errors.New("vmess: invalid JSON")
	}
	host := strVal(obj["add"])
	port := intVal(obj["port"])
	name := firstNonEmpty(strVal(obj["ps"]), fmt.Sprintf("VMess (%s)", host))
	if isPlaceholderNode(name, host, port) {
		return types.ProxyNode{Name: name}, "", true, nil
	}
	if host == "" || port <= 0 || isForbiddenLocalHost(host) {
		return types.ProxyNode{}, "vmess: invalid or local server host", false, errors.New("vmess: invalid host")
	}
	uuid := firstNonEmpty(strVal(obj["id"]), strVal(obj["uid"]))
	if uuid == "" {
		return types.ProxyNode{}, "vmess: missing UUID", false, errors.New("vmess: missing UUID")
	}
	tlsEnabled := strings.EqualFold(strVal(obj["tls"]), "tls")
	sni := ""
	if tlsEnabled {
		sni = firstNonEmpty(strVal(obj["sni"]), strVal(obj["host"]), host)
	}
	return types.ProxyNode{
		ID:            newNodeID(),
		Name:          name,
		Protocol:      types.ProtoVMess,
		Server:        host,
		Port:          port,
		UUID:          uuid,
		AlterID:       intVal(obj["aid"]),
		Method:        firstNonEmpty(strVal(obj["scy"]), "auto"),
		SNI:           sni,
		Fingerprint:   firstNonEmpty(strVal(obj["fp"]), "chrome"),
		Transport:     normalizeTransport(firstNonEmpty(strVal(obj["net"]), "tcp")),
		TransportPath: strVal(obj["path"]),
		TransportHost: strVal(obj["host"]),
		Source:        source,
		SourceURI:     raw,
		CreatedAt:     time.Now().UTC(),
	}, "", false, nil
}

func parseShadowsocksURI(raw, source string) (types.ProxyNode, string, bool, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return types.ProxyNode{}, "ss: malformed URI", false, err
	}
	name, _ := url.QueryUnescape(strings.TrimSpace(u.Fragment))
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())

	var method, password string
	if u.User != nil && host != "" {
		// SIP002: ss://base64(method:pass)@host:port#name OR ss://method:pass@host:port#name
		if p, ok := u.User.Password(); ok {
			method = u.User.Username()
			password = p
		} else if dec, err := decodeLooseBase64(u.User.Username()); err == nil {
			method, password, _ = strings.Cut(dec, ":")
		}
	} else {
		// Legacy whole-body base64: ss://base64(method:pass@host:port)#name
		body := strings.TrimPrefix(raw, "ss://")
		body, _, _ = strings.Cut(body, "#")
		if dec, err := decodeLooseBase64(body); err == nil {
			cred, addr, ok := strings.Cut(dec, "@")
			if ok {
				method, password, _ = strings.Cut(cred, ":")
				h, pStr, _ := strings.Cut(addr, ":")
				host = h
				port, _ = strconv.Atoi(pStr)
			}
		}
	}
	if name == "" {
		name = fmt.Sprintf("SS (%s)", host)
	}
	if isPlaceholderNode(name, host, port) {
		return types.ProxyNode{Name: name}, "", true, nil
	}
	if host == "" || port <= 0 || isForbiddenLocalHost(host) || method == "" || password == "" {
		return types.ProxyNode{}, "ss: missing method/password or local host", false, errors.New("ss: invalid node")
	}
	return types.ProxyNode{
		ID:        newNodeID(),
		Name:      name,
		Protocol:  types.ProtoShadowsocks,
		Server:    host,
		Port:      port,
		Method:    method,
		Password:  password,
		Source:    source,
		SourceURI: raw,
		CreatedAt: time.Now().UTC(),
	}, "", false, nil
}

type clashConfig struct {
	Proxies []map[string]any `yaml:"proxies"`
	Rules   []string         `yaml:"rules"`
}

func parseClashYAML(raw, source string) ([]types.ProxyNode, types.ImportAudit, error) {
	audit := types.ImportAudit{Source: source}
	var cfg clashConfig
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		return nil, audit, fmt.Errorf("Clash YAML parse error: %w", err)
	}

	for _, r := range cfg.Rules {
		upper := strings.ToUpper(r)
		if strings.Contains(upper, ",DIRECT") || strings.Contains(upper, "127.0.0.1") {
			audit.StrippedDirects++
		}
	}

	var nodes []types.ProxyNode
	for _, p := range cfg.Proxies {
		typ := strings.ToLower(strVal(p["type"]))
		server := strVal(p["server"])
		port := intVal(p["port"])
		name := firstNonEmpty(strVal(p["name"]), fmt.Sprintf("%s (%s)", strings.ToUpper(typ), server))

		if isPlaceholderNode(name, server, port) {
			audit.PlaceholdersSkipped++
			audit.Skipped = append(audit.Skipped, types.SkippedItem{
				Name:   name,
				Reason: "Subscription info placeholder node (skipped)",
			})
			continue
		}
		if server == "" || port <= 0 || isForbiddenLocalHost(server) {
			audit.StrippedDirects++
			audit.Skipped = append(audit.Skipped, types.SkippedItem{
				Name:   name,
				Reason: "Forbidden loopback/local host or missing port",
			})
			continue
		}

		n := types.ProxyNode{
			ID:              newNodeID(),
			Name:            name,
			Server:          server,
			Port:            port,
			SNI:             firstNonEmpty(strVal(p["servername"]), strVal(p["sni"])),
			Fingerprint:     firstNonEmpty(strVal(p["client-fingerprint"]), "chrome"),
			Insecure:        boolVal(p["skip-cert-verify"]),
			Source:          source,
			UnderlyingProxy: strVal(p["dialer-proxy"]),
			CreatedAt:       time.Now().UTC(),
			StrippedDirects: audit.StrippedDirects,
		}

		switch typ {
		case "vless":
			n.Protocol = types.ProtoVLESS
			n.UUID = firstNonEmpty(strVal(p["uuid"]), strVal(p["uid"]))
			n.Flow = strVal(p["flow"])
			n.Transport = normalizeTransport(firstNonEmpty(strVal(p["network"]), "tcp"))
			if ro, ok := p["reality-opts"].(map[string]any); ok {
				n.PublicKey = strVal(ro["public-key"])
				n.ShortID = strVal(ro["short-id"])
			}
			if ws, ok := p["ws-opts"].(map[string]any); ok {
				n.TransportPath = strVal(ws["path"])
				if hdrs, ok := ws["headers"].(map[string]any); ok {
					n.TransportHost = strVal(hdrs["Host"])
				}
			}
			if grpc, ok := p["grpc-opts"].(map[string]any); ok {
				n.TransportPath = strVal(grpc["grpc-service-name"])
			}
		case "hysteria2", "hy2":
			n.Protocol = types.ProtoHysteria2
			n.Password = strVal(p["password"])
			n.Obfs = strVal(p["obfs"])
			n.ObfsPassword = strVal(p["obfs-password"])
		case "trojan":
			n.Protocol = types.ProtoTrojan
			n.Password = strVal(p["password"])
			n.Transport = normalizeTransport(firstNonEmpty(strVal(p["network"]), "tcp"))
		case "vmess":
			n.Protocol = types.ProtoVMess
			n.UUID = firstNonEmpty(strVal(p["uuid"]), strVal(p["uid"]))
			n.AlterID = intVal(p["alterId"])
			n.Method = firstNonEmpty(strVal(p["cipher"]), "auto")
			n.Transport = normalizeTransport(firstNonEmpty(strVal(p["network"]), "tcp"))
			if boolVal(p["tls"]) && n.SNI == "" {
				n.SNI = server
			}
		case "ss", "shadowsocks":
			n.Protocol = types.ProtoShadowsocks
			n.Method = strVal(p["cipher"])
			n.Password = strVal(p["password"])
		case "tuic":
			n.Protocol = types.ProtoTUIC
			n.UUID = strVal(p["uuid"])
			n.Password = strVal(p["password"])
			n.CongestionCtrl = firstNonEmpty(strVal(p["congestion-controller"]), "bbr")
		case "wireguard":
			n.Protocol = types.ProtoWireGuard
			n.PrivateKey = strVal(p["private-key"])
			n.PublicKey = strVal(p["public-key"])
			n.LocalAddress = strVal(p["ip"])
		case "socks5":
			n.Protocol = types.ProtoSOCKS5
			n.Username = strVal(p["username"])
			n.Password = strVal(p["password"])
		case "http":
			n.Protocol = types.ProtoHTTP
			n.Username = strVal(p["username"])
			n.Password = strVal(p["password"])
		default:
			audit.Skipped = append(audit.Skipped, types.SkippedItem{
				Name:   name,
				Reason: fmt.Sprintf("Unsupported proprietary or unknown protocol %q", typ),
			})
			continue
		}
		nodes = append(nodes, n)
	}
	audit.ImportedCount = len(nodes)
	if len(nodes) == 0 {
		return nil, audit, errors.New("no supported proxy nodes found in Clash YAML")
	}
	return nodes, audit, nil
}

// parseSurgeConf parses Surge [Proxy] sections, converting supported nodes and underlying-proxy hints.
func parseSurgeConf(raw, source string) ([]types.ProxyNode, types.ImportAudit, error) {
	audit := types.ImportAudit{Source: source}
	inProxy := false
	var nodes []types.ProxyNode

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inProxy = strings.EqualFold(line, "[Proxy]")
			continue
		}
		if !inProxy {
			continue
		}
		name, rhs, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		fields := splitCSVTrim(rhs)
		if len(fields) == 0 {
			continue
		}
		kind := strings.ToLower(fields[0])
		if kind == "direct" || kind == "reject" || kind == "reject-tinygif" {
			audit.StrippedDirects++
			continue
		}
		if len(fields) < 3 {
			audit.Skipped = append(audit.Skipped, types.SkippedItem{Name: name, Reason: "Incomplete Surge proxy entry"})
			continue
		}
		host := fields[1]
		port, _ := strconv.Atoi(fields[2])
		if isPlaceholderNode(name, host, port) {
			audit.PlaceholdersSkipped++
			continue
		}
		if isForbiddenLocalHost(host) || port <= 0 {
			audit.StrippedDirects++
			continue
		}
		kv := parseKVFields(fields[3:])
		n := types.ProxyNode{
			ID:              newNodeID(),
			Name:            name,
			Server:          host,
			Port:            port,
			SNI:             kv["sni"],
			Insecure:        kv["skip-cert-verify"] == "true",
			UnderlyingProxy: kv["underlying-proxy"],
			Source:          source,
			CreatedAt:       time.Now().UTC(),
		}
		switch kind {
		case "socks5", "socks5-tls":
			n.Protocol = types.ProtoSOCKS5
			if len(fields) >= 5 && !strings.Contains(fields[3], "=") {
				n.Username = fields[3]
				n.Password = fields[4]
			} else {
				n.Username = kv["username"]
				n.Password = kv["password"]
			}
		case "http", "https":
			n.Protocol = types.ProtoHTTP
			n.Username = kv["username"]
			n.Password = kv["password"]
		case "trojan":
			n.Protocol = types.ProtoTrojan
			n.Password = kv["password"]
		case "ss", "shadowsocks":
			n.Protocol = types.ProtoShadowsocks
			n.Method = kv["encrypt-method"]
			n.Password = kv["password"]
		case "vmess":
			n.Protocol = types.ProtoVMess
			n.UUID = kv["username"]
		case "hysteria2":
			n.Protocol = types.ProtoHysteria2
			n.Password = kv["password"]
		default:
			audit.Skipped = append(audit.Skipped, types.SkippedItem{
				Name:   name,
				Reason: fmt.Sprintf("Unsupported Surge protocol %q", kind),
			})
			continue
		}
		nodes = append(nodes, n)
	}
	audit.ImportedCount = len(nodes)
	if len(nodes) == 0 {
		return nil, audit, errors.New("no supported proxy entries found in Surge config")
	}
	return nodes, audit, nil
}

func isPlaceholderNode(name, host string, port int) bool {
	h := strings.TrimSpace(host)
	if (h == "8.8.8.8" && port == 8) || (h == "1.1.1.1" && port == 1) || h == "0.0.0.0" {
		return true
	}
	if quotaPlaceholderNameRe.MatchString(name) && (h == "8.8.8.8" || h == "1.1.1.1" || port <= 10) {
		return true
	}
	return false
}

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "websocket":
		return "ws"
	case "none", "":
		return "tcp"
	default:
		return strings.ToLower(strings.TrimSpace(t))
	}
}

func safeDisplayName(uri string) string {
	if idx := strings.LastIndex(uri, "#"); idx != -1 && idx+1 < len(uri) {
		if decoded, err := url.QueryUnescape(uri[idx+1:]); err == nil && strings.TrimSpace(decoded) != "" {
			return strings.TrimSpace(decoded)
		}
	}
	if idx := strings.Index(uri, "://"); idx != -1 {
		return uri[:idx] + "://<redacted>"
	}
	return "<entry>"
}

func splitCSVTrim(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseKVFields(fields []string) map[string]string {
	m := make(map[string]string)
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, "="); ok {
			m[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return m
}

func isForbiddenLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func decodeLooseBase64(s string) (string, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return string(b), nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(clean); err == nil {
		return string(b), nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(clean); err == nil {
		return string(b), nil
	}
	return "", errors.New("not base64")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func intVal(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	default:
		return 0
	}
}

func boolVal(v any) bool {
	b, _ := v.(bool)
	return b
}

func newNodeID() string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return "node-" + hex.EncodeToString(b[:])
}

// rawBase64QueryParam extracts a query value preserving literal '+' characters in base64 keys
// (since url.Values.Get converts unescaped '+' into ' ').
func rawBase64QueryParam(rawQuery, key string) string {
	for _, part := range strings.Split(rawQuery, "&") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || k != key {
			continue
		}
		safe := strings.ReplaceAll(v, "+", "%2B")
		if dec, err := url.QueryUnescape(safe); err == nil {
			return strings.TrimSpace(dec)
		}
		return strings.TrimSpace(v)
	}
	return ""
}

// parseJSONOutbounds imports Xray-core / V2Ray JSON configs (including Happ connectedConfigJson and JSON subscription arrays).
func parseJSONOutbounds(raw, source string) ([]types.ProxyNode, types.ImportAudit, error) {
	audit := types.ImportAudit{Source: source}
	var configs []map[string]any

	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &configs); err != nil {
			return nil, audit, fmt.Errorf("JSON subscription parse error: %w", err)
		}
	} else {
		var single map[string]any
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, audit, fmt.Errorf("JSON config parse error: %w", err)
		}
		configs = []map[string]any{single}
	}

	var nodes []types.ProxyNode
	for _, cfg := range configs {
		topRemarks := strVal(cfg["remarks"])
		rawOutbounds, _ := cfg["outbounds"].([]any)
		if len(rawOutbounds) == 0 && strVal(cfg["protocol"]) != "" {
			rawOutbounds = []any{cfg}
		}
		for idx, item := range rawOutbounds {
			ob, ok := item.(map[string]any)
			if !ok {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(strVal(ob["protocol"])))
			tag := strVal(ob["tag"])
			switch proto {
			case "freedom", "direct", "blackhole", "block", "dns", "loopback":
				audit.StrippedDirects++
				continue
			}

			n, skipReason, err := parseXrayOutboundMap(ob, topRemarks, tag, idx, source)
			if err != nil {
				if skipReason == "local" {
					audit.StrippedDirects++
					continue
				}
				audit.Skipped = append(audit.Skipped, types.SkippedItem{
					Name:   firstNonEmpty(tag, topRemarks, proto),
					Reason: err.Error(),
				})
				continue
			}
			nodes = append(nodes, n)
		}
	}

	audit.ImportedCount = len(nodes)
	if len(nodes) == 0 {
		return nil, audit, errors.New("no supported proxy outbounds found in JSON config")
	}
	return nodes, audit, nil
}

func parseXrayOutboundMap(ob map[string]any, remarks, tag string, idx int, source string) (types.ProxyNode, string, error) {
	proto := strings.ToLower(strings.TrimSpace(strVal(ob["protocol"])))
	settings, _ := ob["settings"].(map[string]any)
	ss, _ := ob["streamSettings"].(map[string]any)

	network := normalizeTransport(firstNonEmpty(strVal(ss["network"]), "tcp"))
	security := strings.ToLower(strings.TrimSpace(strVal(ss["security"])))

	n := types.ProxyNode{
		ID:        newNodeID(),
		Transport: network,
		Security:  security,
		Source:    source,
		CreatedAt: time.Now().UTC(),
	}

	// Stream security (REALITY / TLS)
	if security == "reality" {
		if rs, ok := ss["realitySettings"].(map[string]any); ok {
			n.SNI = firstNonEmpty(strVal(rs["serverName"]), strVal(rs["sni"]))
			n.Fingerprint = firstNonEmpty(strVal(rs["fingerprint"]), "chrome")
			n.PublicKey = strVal(rs["publicKey"])
			n.ShortID = strVal(rs["shortId"])
			n.SpiderX = strVal(rs["spiderX"])
			n.MLDSA65Verify = strVal(rs["mldsa65Verify"])
		}
	} else if security == "tls" {
		if ts, ok := ss["tlsSettings"].(map[string]any); ok {
			n.SNI = strVal(ts["serverName"])
			n.Fingerprint = firstNonEmpty(strVal(ts["fingerprint"]), "chrome")
			n.Insecure = boolVal(ts["allowInsecure"])
			if alpns, ok := ts["alpn"].([]any); ok && len(alpns) > 0 {
				parts := make([]string, 0, len(alpns))
				for _, a := range alpns {
					if s := strings.TrimSpace(strVal(a)); s != "" {
						parts = append(parts, s)
					}
				}
				n.ALPN = strings.Join(parts, ",")
			} else if alpnStr := strings.TrimSpace(strVal(ts["alpn"])); alpnStr != "" {
				n.ALPN = alpnStr
			}
		}
	}

	// Xray 26 finalmask / udpmasks (e.g. Hysteria2 Salamander UDP obfuscation)
	if fm, ok := ss["finalmask"].(map[string]any); ok {
		if udpMasks, ok := fm["udp"].([]any); ok {
			for _, item := range udpMasks {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				mType := strings.ToLower(strings.TrimSpace(strVal(m["type"])))
				if mType == "salamander" {
					n.Obfs = "salamander"
					if ms, ok := m["settings"].(map[string]any); ok {
						n.ObfsPassword = firstNonEmpty(strVal(ms["password"]), strVal(ms["auth"]))
					}
					if n.ObfsPassword == "" {
						n.ObfsPassword = strVal(m["password"])
					}
				}
			}
		}
	}
	if n.Obfs == "" {
		if udpMasks, ok := ss["udpmasks"].([]any); ok {
			for _, item := range udpMasks {
				if m, ok := item.(map[string]any); ok && strings.EqualFold(strVal(m["type"]), "salamander") {
					n.Obfs = "salamander"
					if ms, ok := m["settings"].(map[string]any); ok {
						n.ObfsPassword = firstNonEmpty(strVal(ms["password"]), strVal(ms["auth"]))
					}
				}
			}
		}
	}

	// Transport options
	if network == "xhttp" || network == "splithttp" {
		n.Transport = "xhttp"
		xs, ok := ss["xhttpSettings"].(map[string]any)
		if !ok {
			xs, _ = ss["splithttpSettings"].(map[string]any)
		}
		if xs != nil {
			n.TransportPath = strVal(xs["path"])
			n.TransportHost = strVal(xs["host"])
			n.XHTTPMode = strVal(xs["mode"])
			if extra, hasExtra := xs["extra"]; hasExtra && extra != nil {
				if b, err := json.Marshal(extra); err == nil && string(b) != "null" && string(b) != "{}" {
					n.XHTTPExtra = string(b)
				}
			}
		}
	} else if ws, ok := ss["wsSettings"].(map[string]any); ok && network == "ws" {
		n.TransportPath = strVal(ws["path"])
		n.TransportHost = strVal(ws["host"])
		if n.TransportHost == "" {
			if hdrs, ok := ws["headers"].(map[string]any); ok {
				n.TransportHost = firstNonEmpty(strVal(hdrs["Host"]), strVal(hdrs["host"]))
			}
		}
	} else if gs, ok := ss["grpcSettings"].(map[string]any); ok && network == "grpc" {
		n.TransportPath = strVal(gs["serviceName"])
	} else if hu, ok := ss["httpupgradeSettings"].(map[string]any); ok && network == "httpupgrade" {
		n.TransportPath = strVal(hu["path"])
		n.TransportHost = strVal(hu["host"])
	}

	switch proto {
	case "vless", "vmess":
		vnext, _ := settings["vnext"].([]any)
		if len(vnext) == 0 {
			return types.ProxyNode{}, "", fmt.Errorf("%s outbound missing vnext", proto)
		}
		srv, _ := vnext[0].(map[string]any)
		n.Server = strVal(srv["address"])
		n.Port = intVal(srv["port"])
		users, _ := srv["users"].([]any)
		if len(users) == 0 {
			return types.ProxyNode{}, "", fmt.Errorf("%s outbound missing user", proto)
		}
		u0, _ := users[0].(map[string]any)
		n.UUID = strVal(u0["id"])
		if proto == "vless" {
			n.Protocol = types.ProtoVLESS
			n.Flow = strVal(u0["flow"])
		} else {
			n.Protocol = types.ProtoVMess
			n.Method = firstNonEmpty(strVal(u0["security"]), "auto")
			n.AlterID = intVal(u0["alterId"])
		}
	case "trojan", "shadowsocks":
		servers, _ := settings["servers"].([]any)
		if len(servers) == 0 {
			return types.ProxyNode{}, "", fmt.Errorf("%s outbound missing servers", proto)
		}
		srv, _ := servers[0].(map[string]any)
		n.Server = strVal(srv["address"])
		n.Port = intVal(srv["port"])
		n.Password = strVal(srv["password"])
		if proto == "trojan" {
			n.Protocol = types.ProtoTrojan
		} else {
			n.Protocol = types.ProtoShadowsocks
			n.Method = strVal(srv["method"])
		}
	case "hysteria", "hysteria2", "hy2":
		n.Protocol = types.ProtoHysteria2
		if srvAddr := strVal(settings["address"]); srvAddr != "" {
			n.Server = srvAddr
			n.Port = intVal(settings["port"])
		} else if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
			if srv, ok2 := servers[0].(map[string]any); ok2 {
				n.Server = strVal(srv["address"])
				n.Port = intVal(srv["port"])
				n.Password = strVal(srv["password"])
			}
		}
		if hs, ok := ss["hysteriaSettings"].(map[string]any); ok {
			if n.Password == "" {
				n.Password = firstNonEmpty(strVal(hs["auth"]), strVal(hs["password"]))
			}
			if n.Obfs == "" {
				if obfsObj, ok := hs["obfs"].(map[string]any); ok {
					n.Obfs = strings.ToLower(strings.TrimSpace(strVal(obfsObj["type"])))
					n.ObfsPassword = firstNonEmpty(strVal(obfsObj["password"]), strVal(obfsObj["salamander"]))
				}
			}
		}
		if n.ALPN == "" {
			n.ALPN = "h3"
		}
		if n.Password == "" {
			n.Password = firstNonEmpty(strVal(settings["auth"]), strVal(settings["password"]))
		}
		if n.SNI == "" {
			n.SNI = n.Server
		}
	case "socks", "http":
		servers, _ := settings["servers"].([]any)
		if len(servers) == 0 {
			return types.ProxyNode{}, "", fmt.Errorf("%s outbound missing servers", proto)
		}
		srv, _ := servers[0].(map[string]any)
		n.Server = strVal(srv["address"])
		n.Port = intVal(srv["port"])
		if users, ok := srv["users"].([]any); ok && len(users) > 0 {
			if u0, ok := users[0].(map[string]any); ok {
				n.Username = strVal(u0["user"])
				n.Password = strVal(u0["pass"])
			}
		}
		if proto == "socks" {
			n.Protocol = types.ProtoSOCKS5
		} else {
			n.Protocol = types.ProtoHTTP
		}
	default:
		return types.ProxyNode{}, "", fmt.Errorf("unsupported JSON outbound protocol %q", proto)
	}

	if n.Server == "" || n.Port <= 0 || isForbiddenLocalHost(n.Server) {
		return types.ProxyNode{}, "local", errors.New("local or invalid outbound host")
	}

	label := strings.TrimSpace(remarks)
	if label != "" && idx > 0 {
		label = fmt.Sprintf("%s (%s)", label, strings.ToUpper(n.Transport))
	} else if label == "" {
		if tag != "" && tag != "proxy" {
			label = tag
		} else {
			label = fmt.Sprintf("%s · %s (%s)", strings.ToUpper(string(n.Protocol)), strings.ToUpper(n.Transport), n.Server)
		}
	}
	n.Name = label
	n.Country = inferCountryFromName(label)
	return n, "", nil
}

// inferCountryFromName extracts a 2-letter ISO country code from regional flag emojis or common tags in a node name.
func inferCountryFromName(name string) string {
	runes := []rune(name)
	for i := 0; i+1 < len(runes); i++ {
		r1, r2 := runes[i], runes[i+1]
		if r1 >= 0x1F1E6 && r1 <= 0x1F1FF && r2 >= 0x1F1E6 && r2 <= 0x1F1FF {
			return string([]rune{'A' + (r1 - 0x1F1E6), 'A' + (r2 - 0x1F1E6)})
		}
	}
	low := strings.ToLower(name)
	keywords := []struct {
		kw string
		cc string
	}{
		{"amsterdam", "NL"}, {"netherlands", "NL"}, {"нидерланды", "NL"},
		{"frankfurt", "DE"}, {"germany", "DE"}, {"германия", "DE"}, {"berlin", "DE"},
		{"helsinki", "FI"}, {"finland", "FI"}, {"финляндия", "FI"},
		{"vilnius", "LT"}, {"lithuania", "LT"}, {"литва", "LT"},
		{"riga", "LV"}, {"latvia", "LV"},
		{"tallinn", "EE"}, {"estonia", "EE"},
		{"warsaw", "PL"}, {"poland", "PL"}, {"польша", "PL"},
		{"stockholm", "SE"}, {"sweden", "SE"}, {"швеция", "SE"},
		{"london", "GB"}, {"uk ", "GB"}, {"британия", "GB"},
		{"paris", "FR"}, {"france", "FR"}, {"франция", "FR"},
		{"zurich", "CH"}, {"switzerland", "CH"},
		{"vienna", "AT"}, {"austria", "AT"},
		{"istanbul", "TR"}, {"turkey", "TR"}, {"турция", "TR"},
		{"new york", "US"}, {"usa", "US"}, {"сша", "US"}, {"ashburn", "US"}, {"los angeles", "US"},
		{"tokyo", "JP"}, {"japan", "JP"}, {"япония", "JP"},
		{"singapore", "SG"}, {"сингапур", "SG"},
	}
	for _, item := range keywords {
		if strings.Contains(low, item.kw) {
			return item.cc
		}
	}
	return ""
}
