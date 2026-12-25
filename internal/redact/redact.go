package redact

import (
	"net/netip"
	"regexp"
	"strings"
)

var (
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(vless|trojan|hysteria2|hy2|ss|socks5|http|https)://[^\s"']+`),
		regexp.MustCompile(`(?i)(password|passwd|secret|token|apikey|api_key|pbk|public_key|private_key|uuid|auth)\s*[:=]\s*["']?[^\s"',;}{]+["']?`),
		regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`),
		regexp.MustCompile(`/Users/[^/\s"']+`),
	}
)

// Text scrubs proxy URIs, credentials, UUIDs, and local macOS usernames from logs/diagnostics.
func Text(in string) string {
	out := in
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			if strings.HasPrefix(m, "/Users/") {
				return "/Users/<redacted>"
			}
			if idx := strings.Index(m, "://"); idx != -1 {
				return m[:idx+3] + "<redacted>"
			}
			if idx := strings.IndexAny(m, ":="); idx != -1 {
				return m[:idx+1] + "<redacted>"
			}
			return "<redacted-uuid>"
		})
	}
	return out
}

// MaskIP masks an IPv4 or IPv6 address for safe screenshot sharing ("Скрыть IP").
func MaskIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "•••.•••.•••.•••"
	}
	if addr.Is4() {
		b := addr.As4()
		return strings.Join([]string{itoa(int(b[0])), "•••", "•••", itoa(int(b[3]))}, ".")
	}
	s := addr.String()
	parts := strings.Split(s, ":")
	if len(parts) >= 2 {
		last := parts[len(parts)-1]
		if last == "" {
			return parts[0] + ":••••::"
		}
		return parts[0] + ":••••:••••:" + last
	}
	return "••••:••••"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [4]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
