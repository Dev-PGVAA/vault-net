package aggregator

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vaultnet/internal/proxy"
	"vaultnet/internal/types"
)

// SubscriptionMeta holds quota, expiry, title, and refresh interval headers parsed from a VPN panel response.
type SubscriptionMeta struct {
	Title         string
	HasUserinfo   bool
	UploadBytes   int64
	DownloadBytes int64
	TotalBytes    int64
	ExpireUnix    int64
	QuotaNote     string
	UpdateHours   int
	SupportURL    string
	HostHint      string
}

// FetchSubscription downloads a remote subscription URL (optionally through an existing proxy)
// and parses sanitized nodes with transparent ImportAudit.
func FetchSubscription(ctx context.Context, sub types.Subscription, viaProxyURL string) ([]types.ProxyNode, types.ImportAudit, error) {
	nodes, _, audit, err := FetchSubscriptionWithMeta(ctx, sub, viaProxyURL)
	return nodes, audit, err
}

// FetchSubscriptionWithMeta downloads a remote subscription URL, negotiates User-Agent so modern XHTTP/VLESS/HY2
// nodes are never stripped by panel UA filters, and extracts Subscription-Userinfo traffic/expiry metadata.
func FetchSubscriptionWithMeta(ctx context.Context, sub types.Subscription, viaProxyURL string) ([]types.ProxyNode, SubscriptionMeta, types.ImportAudit, error) {
	var meta SubscriptionMeta
	rawURL := strings.TrimSpace(sub.URL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, meta, types.ImportAudit{Source: sub.Name}, errors.New("subscription URL must be a valid http(s) URL")
	}
	meta.HostHint = u.Hostname()

	tr := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	defer tr.CloseIdleConnections()
	if viaProxyURL != "" {
		if pu, err := url.Parse(viaProxyURL); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second}

	// Many modern panels (Remnawave, Marzban, 3x-ui, Happ) strip Xray XHTTP nodes or omit Subscription-Userinfo
	// when User-Agent looks unfamiliar or says "clash", so request with Happ/v2rayNG UA first, then fall back.
	userAgents := []string{
		"Happ/6.2.0 v2rayNG/1.9.5",
		"v2rayNG/1.9.5",
		"clash-verge/v2.0.0 mihomo/1.19.0",
	}

	var (
		lastErr   error
		lastAudit = types.ImportAudit{Source: sub.Name}
	)

	for idx, ua := range userAgents {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if rErr != nil {
			return nil, meta, lastAudit, rErr
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "*/*")

		resp, dErr := client.Do(req)
		if dErr != nil {
			lastErr = fmt.Errorf("fetch subscription: %w", dErr)
			break
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("subscription returned HTTP %d", resp.StatusCode)
			continue
		}
		if readErr != nil {
			lastErr = readErr
			continue
		}

		parsedMeta := parseSubscriptionHeaders(resp.Header, u.Hostname())
		if hasAnySubMeta(parsedMeta) {
			meta = mergeSubMeta(meta, parsedMeta)
		}

		subLabel := strings.TrimSpace(sub.Name)
		if (subLabel == "" || subLabel == "Subscription") && meta.Title != "" {
			subLabel = meta.Title
		}
		if subLabel == "" {
			subLabel = u.Hostname()
		}

		sourceLabel := "Sub: " + subLabel
		nodes, audit, pErr := proxy.ParseInputWithAudit(string(body), sourceLabel)
		lastAudit = audit
		if pErr != nil || len(nodes) == 0 {
			lastErr = pErr
			continue
		}

		// Supplement metadata from inline body comments (#subscription-userinfo:, #profile-title:)
		// and skipped quota placeholder node names when HTTP headers didn't provide them.
		bodyMeta := parseSubscriptionBodyMeta(string(body), audit)
		if hasAnySubMeta(bodyMeta) {
			meta = mergeSubMeta(meta, bodyMeta)
		}

		// If the panel returned nodes without Subscription-Userinfo on the first UA,
		// try one quick Clash/Happ probe purely for Subscription-Userinfo headers.
		if !meta.HasUserinfo && meta.QuotaNote == "" {
			probeUA := "clash-verge/v2.0.0"
			if idx == len(userAgents)-1 {
				probeUA = "Happ/6.2.0"
			}
			probeCtx, probeCancel := context.WithTimeout(ctx, 4*time.Second)
			if pReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, rawURL, nil); err == nil {
				pReq.Header.Set("User-Agent", probeUA)
				pReq.Header.Set("Accept", "*/*")
				if pResp, err := client.Do(pReq); err == nil {
					pBody, _ := io.ReadAll(io.LimitReader(pResp.Body, 512<<10))
					pResp.Body.Close()
					if pResp.StatusCode == http.StatusOK {
						pMeta := parseSubscriptionHeaders(pResp.Header, u.Hostname())
						if !pMeta.HasUserinfo {
							pMeta = mergeSubMeta(pMeta, parseSubscriptionBodyMeta(string(pBody), types.ImportAudit{}))
						}
						if hasAnySubMeta(pMeta) {
							meta = mergeSubMeta(meta, pMeta)
						}
					}
				}
			}
			probeCancel()
		}

		if strings.TrimSpace(sub.IncludeFilter) != "" || strings.TrimSpace(sub.ExcludeFilter) != "" {
			filtered, skipped, fErr := FilterNodesBySmartRules(nodes, sub.IncludeFilter, sub.ExcludeFilter)
			audit.Skipped = append(audit.Skipped, skipped...)
			audit.ImportedCount = len(filtered)
			lastAudit = audit
			if fErr != nil {
				lastErr = fErr
				continue
			}
			nodes = filtered
		}
		for i := range nodes {
			nodes[i].SubscriptionID = sub.ID
		}
		return nodes, meta, audit, nil
	}

	if lastErr == nil {
		lastErr = errors.New("subscription returned no usable proxy nodes")
	}
	return nil, meta, lastAudit, lastErr
}

func parseSubscriptionHeaders(h http.Header, hostHint string) SubscriptionMeta {
	support := strings.TrimSpace(h.Get("Support-Url"))
	if support == "" {
		support = strings.TrimSpace(h.Get("Profile-Web-Page-Url"))
	}
	meta := SubscriptionMeta{
		HostHint:   hostHint,
		SupportURL: support,
	}
	// Profile-Title (plain or base64:...)
	rawTitle := strings.TrimSpace(h.Get("Profile-Title"))
	if rawTitle == "" {
		rawTitle = strings.TrimSpace(h.Get("X-Profile-Title"))
	}
	if strings.HasPrefix(strings.ToLower(rawTitle), "base64:") {
		b64 := strings.TrimSpace(rawTitle[7:])
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if dec, err := enc.DecodeString(b64); err == nil && len(dec) > 0 {
				rawTitle = strings.TrimSpace(string(dec))
				break
			}
		}
	}
	if rawTitle == "" {
		// Fallback to Content-Disposition filename*=UTF-8''... or filename="..."
		cd := h.Get("Content-Disposition")
		if idx := strings.Index(strings.ToLower(cd), "filename*=utf-8''"); idx != -1 {
			encName := cd[idx+len("filename*=utf-8''"):]
			encName, _, _ = strings.Cut(encName, ";")
			if unesc, err := url.QueryUnescape(strings.TrimSpace(encName)); err == nil {
				rawTitle = strings.TrimSuffix(strings.TrimSuffix(unesc, ".yaml"), ".yml")
			}
		}
	}
	meta.Title = rawTitle

	if hrs, err := strconv.Atoi(strings.TrimSpace(h.Get("Profile-Update-Interval"))); err == nil && hrs > 0 {
		meta.UpdateHours = hrs
	}

	// Subscription-Userinfo (or X-Subscription-Userinfo):
	// upload=1234; download=5678; total=107374182400; expire=1799999999
	ui := strings.TrimSpace(h.Get("Subscription-Userinfo"))
	if ui == "" {
		ui = strings.TrimSpace(h.Get("X-Subscription-Userinfo"))
	}
	if ui != "" {
		parseUserinfoString(ui, &meta)
	}
	return meta
}

func hasAnySubMeta(m SubscriptionMeta) bool {
	return m.Title != "" || m.HasUserinfo || m.TotalBytes > 0 || m.DownloadBytes > 0 || m.UploadBytes > 0 || m.ExpireUnix > 0 || m.QuotaNote != "" || m.UpdateHours > 0 || m.SupportURL != ""
}

func mergeSubMeta(dst, src SubscriptionMeta) SubscriptionMeta {
	if dst.HostHint == "" {
		dst.HostHint = src.HostHint
	}
	if dst.Title == "" && src.Title != "" {
		dst.Title = src.Title
	}
	if dst.SupportURL == "" && src.SupportURL != "" {
		dst.SupportURL = src.SupportURL
	}
	if dst.UpdateHours <= 0 && src.UpdateHours > 0 {
		dst.UpdateHours = src.UpdateHours
	}
	if !dst.HasUserinfo && src.HasUserinfo {
		dst.HasUserinfo = true
		dst.UploadBytes = src.UploadBytes
		dst.DownloadBytes = src.DownloadBytes
		dst.TotalBytes = src.TotalBytes
		if src.ExpireUnix > 0 {
			dst.ExpireUnix = src.ExpireUnix
		}
	} else {
		if dst.TotalBytes <= 0 && src.TotalBytes > 0 {
			dst.TotalBytes = src.TotalBytes
			dst.HasUserinfo = true
		}
		if dst.DownloadBytes <= 0 && dst.UploadBytes <= 0 && (src.DownloadBytes > 0 || src.UploadBytes > 0) {
			dst.DownloadBytes = src.DownloadBytes
			dst.UploadBytes = src.UploadBytes
			dst.HasUserinfo = true
		}
		if dst.ExpireUnix <= 0 && src.ExpireUnix > 0 {
			dst.ExpireUnix = src.ExpireUnix
			dst.HasUserinfo = true
		}
	}
	if dst.QuotaNote == "" && src.QuotaNote != "" {
		dst.QuotaNote = src.QuotaNote
	}
	return dst
}

func decodeProfileTitle(rawTitle string) string {
	rawTitle = strings.TrimSpace(rawTitle)
	if strings.HasPrefix(strings.ToLower(rawTitle), "base64:") {
		b64 := strings.TrimSpace(rawTitle[7:])
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if dec, err := enc.DecodeString(b64); err == nil && len(dec) > 0 {
				return strings.TrimSpace(string(dec))
			}
		}
	}
	return rawTitle
}

func parseUserinfoString(ui string, meta *SubscriptionMeta) {
	// Accept semicolon or comma separated key=value pairs.
	normalized := strings.ReplaceAll(ui, ",", ";")
	for _, part := range strings.Split(normalized, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		vStr := strings.TrimSpace(v)
		val, err := strconv.ParseInt(vStr, 10, 64)
		if err != nil {
			if fv, fErr := strconv.ParseFloat(vStr, 64); fErr == nil && fv >= 0 {
				val = int64(fv)
			} else {
				continue
			}
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			meta.HasUserinfo = true
			meta.UploadBytes = val
		case "download":
			meta.HasUserinfo = true
			meta.DownloadBytes = val
		case "total":
			meta.HasUserinfo = true
			meta.TotalBytes = val
		case "expire":
			meta.HasUserinfo = true
			meta.ExpireUnix = val
		}
	}
}

var (
	quotaPairRe   = regexp.MustCompile(`(?i)(\d+(?:[.,]\d+)?)\s*(tb|tib|gb|gib|mb|mib|kb|kib|тб|гб|мб|кб)?\s*(?:/|of|из)\s*(\d+(?:[.,]\d+)?)\s*(tb|tib|gb|gib|mb|mib|kb|kib|тб|гб|мб|кб)`)
	quotaSingleRe = regexp.MustCompile(`(?i)(?:remaining|left|остат[а-я]*|осталось|剩余流量|трафик|traffic|лимит|limit|bandwidth)[^0-9]{0,20}(\d+(?:[.,]\d+)?)\s*(tb|tib|gb|gib|mb|mib|тб|гб|мб)`)
	expireISORe   = regexp.MustCompile(`(?i)(?:expire[ds]?|until|valid|истека[а-я]*|до|действ[а-я]*|срок|套餐到期)[^0-9]{0,16}(\d{4})[./-](\d{1,2})[./-](\d{1,2})`)
	expireDMYRe   = regexp.MustCompile(`(?i)(?:expire[ds]?|until|valid|истека[а-я]*|до|действ[а-я]*|срок)[^0-9]{0,16}(\d{1,2})[./-](\d{1,2})[./-](\d{4})`)
)

func parseByteUnit(numRaw, unitRaw string) int64 {
	numRaw = strings.ReplaceAll(strings.TrimSpace(numRaw), ",", ".")
	val, err := strconv.ParseFloat(numRaw, 64)
	if err != nil || val < 0 {
		return 0
	}
	u := strings.ToLower(strings.TrimSpace(unitRaw))
	switch u {
	case "tb", "tib", "тб":
		return int64(val * 1024 * 1024 * 1024 * 1024)
	case "gb", "gib", "гб":
		return int64(val * 1024 * 1024 * 1024)
	case "mb", "mib", "мб":
		return int64(val * 1024 * 1024)
	case "kb", "kib", "кб":
		return int64(val * 1024)
	default:
		return 0
	}
}

func tryDecodeBase64Text(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "://") || strings.Contains(trimmed, "proxies:") {
		return ""
	}
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, trimmed)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if dec, err := enc.DecodeString(clean); err == nil && len(dec) > 0 {
			s := string(dec)
			if strings.Contains(s, "://") || strings.Contains(strings.ToLower(s), "subscription-userinfo") {
				return s
			}
		}
	}
	return ""
}

// parseSubscriptionBodyMeta extracts inline comment headers (#subscription-userinfo:, #profile-title:,
// #profile-update-interval:, #support-url:) and fallback quota/expiry hints from placeholder nodes.
func parseSubscriptionBodyMeta(body string, audit types.ImportAudit) SubscriptionMeta {
	var meta SubscriptionMeta
	sources := []string{body}
	if dec := tryDecodeBase64Text(body); dec != "" {
		sources = append(sources, dec)
	}

	for _, text := range sources {
		lines := strings.Split(text, "\n")
		limit := len(lines)
		if limit > 80 {
			limit = 80
		}
		for _, line := range lines[:limit] {
			t := strings.TrimSpace(line)
			if !strings.HasPrefix(t, "#") {
				continue
			}
			kv := strings.TrimSpace(strings.TrimLeft(t, "#"))
			key, val, ok := strings.Cut(kv, ":")
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "subscription-userinfo", "x-subscription-userinfo":
				parseUserinfoString(val, &meta)
			case "profile-title", "x-profile-title":
				if meta.Title == "" {
					meta.Title = decodeProfileTitle(val)
				}
			case "profile-update-interval":
				if hrs, err := strconv.Atoi(val); err == nil && hrs > 0 && meta.UpdateHours <= 0 {
					meta.UpdateHours = hrs
				}
			case "support-url", "profile-web-page-url":
				if meta.SupportURL == "" && (strings.HasPrefix(val, "https://") || strings.HasPrefix(val, "http://")) {
					meta.SupportURL = val
				}
			}
		}
	}

	// Fallback: inspect skipped quota placeholder node names (e.g. "Traffic: 12.4 GB / 100 GB",
	// "Remaining Traffic: 84 GB", "Expire: 2027-01-15") when HTTP/comment userinfo wasn't present.
	for _, sk := range audit.Skipped {
		name := strings.TrimSpace(sk.Name)
		if name == "" {
			continue
		}
		if !meta.HasUserinfo {
			if m := quotaPairRe.FindStringSubmatch(name); len(m) == 5 {
				totalUnit := m[4]
				leftUnit := m[2]
				if leftUnit == "" {
					leftUnit = totalUnit
				}
				leftBytes := parseByteUnit(m[1], leftUnit)
				totalBytes := parseByteUnit(m[3], totalUnit)
				if totalBytes > 0 {
					low := strings.ToLower(name)
					if strings.Contains(low, "remain") || strings.Contains(low, "left") || strings.Contains(low, "остат") || strings.Contains(low, "осталось") || strings.Contains(low, "剩余") {
						if leftBytes <= totalBytes {
							meta.DownloadBytes = totalBytes - leftBytes
						}
					} else {
						meta.DownloadBytes = leftBytes
					}
					meta.TotalBytes = totalBytes
					meta.HasUserinfo = true
				}
			} else if meta.QuotaNote == "" {
				if m := quotaSingleRe.FindStringSubmatch(name); len(m) == 3 {
					unit := strings.ToUpper(strings.ReplaceAll(strings.ToLower(m[2]), "гб", "GB"))
					unit = strings.ReplaceAll(unit, "ТБ", "TB")
					unit = strings.ReplaceAll(unit, "МБ", "MB")
					low := strings.ToLower(name)
					if strings.Contains(low, "remain") || strings.Contains(low, "left") || strings.Contains(low, "остат") || strings.Contains(low, "осталось") || strings.Contains(low, "剩余") {
						meta.QuotaNote = fmt.Sprintf("Remaining: %s %s", strings.ReplaceAll(m[1], ",", "."), unit)
					} else {
						meta.QuotaNote = fmt.Sprintf("Traffic: %s %s", strings.ReplaceAll(m[1], ",", "."), unit)
					}
				}
			}
		}
		if meta.ExpireUnix <= 0 {
			if m := expireISORe.FindStringSubmatch(name); len(m) == 4 {
				if y, err1 := strconv.Atoi(m[1]); err1 == nil {
					if mo, err2 := strconv.Atoi(m[2]); err2 == nil {
						if d, err3 := strconv.Atoi(m[3]); err3 == nil && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 {
							meta.ExpireUnix = time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC).Unix()
							meta.HasUserinfo = true
						}
					}
				}
			} else if m := expireDMYRe.FindStringSubmatch(name); len(m) == 4 {
				if d, err1 := strconv.Atoi(m[1]); err1 == nil {
					if mo, err2 := strconv.Atoi(m[2]); err2 == nil {
						if y, err3 := strconv.Atoi(m[3]); err3 == nil && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 {
							meta.ExpireUnix = time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC).Unix()
							meta.HasUserinfo = true
						}
					}
				}
			}
		}
	}
	return meta
}

// MergeSubscriptionNodes replaces old nodes belonging to subID while protecting any pinned
// Final Exit node currently referenced by a Safebox or System Routing (fail-safe retention).
func MergeSubscriptionNodes(
	state *types.AppState,
	subID string,
	fresh []types.ProxyNode,
) (protectedKept int, err error) {
	if len(fresh) == 0 {
		return 0, errors.New("refusing subscription refresh that yields 0 usable nodes")
	}

	pinnedIDs := make(map[string]bool)
	if state.Routing.ExitHopNodeID != "" {
		pinnedIDs[state.Routing.ExitHopNodeID] = true
	}
	for _, v := range state.Vaults {
		if v.ExitHopNodeID != "" {
			pinnedIDs[v.ExitHopNodeID] = true
		}
	}

	next := make([]types.ProxyNode, 0, len(state.Nodes)+len(fresh))
	oldByID := make(map[string]types.ProxyNode)
	for _, existing := range state.Nodes {
		if existing.SubscriptionID != subID {
			next = append(next, existing)
			continue
		}
		oldByID[existing.ID] = existing
		if pinnedIDs[existing.ID] {
			// Retain pinned static exit node so active Safeboxes never drift or lose their anchor.
			next = append(next, existing)
			protectedKept++
		}
	}
	next = append(next, fresh...)
	state.Nodes = next

	// Seamlessly remap ActiveNodeID, TransitNodeIDs, and Vault NodeIDs to their refreshed counterparts
	remapID := func(oldID string) string {
		if oldID == "" || pinnedIDs[oldID] {
			return oldID
		}
		oldNode, wasSubNode := oldByID[oldID]
		if !wasSubNode {
			return oldID
		}
		for _, fn := range fresh {
			if strings.EqualFold(fn.Name, oldNode.Name) {
				return fn.ID
			}
		}
		for _, fn := range fresh {
			if strings.EqualFold(fn.Server, oldNode.Server) && fn.Port == oldNode.Port && fn.Protocol == oldNode.Protocol {
				return fn.ID
			}
		}
		return fresh[0].ID
	}

	state.Routing.ActiveNodeID = remapID(state.Routing.ActiveNodeID)
	for i, tid := range state.Routing.TransitNodeIDs {
		state.Routing.TransitNodeIDs[i] = remapID(tid)
	}
	for i := range state.Vaults {
		state.Vaults[i].NodeID = remapID(state.Vaults[i].NodeID)
		for j, tid := range state.Vaults[i].TransitNodeIDs {
			state.Vaults[i].TransitNodeIDs[j] = remapID(tid)
		}
	}

	return protectedKept, nil
}

// NewSubscriptionID creates a stable subscription identifier.
func NewSubscriptionID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "sub-" + hex.EncodeToString(b[:])
}

// FilterNodesBySmartRules applies optional case-insensitive regex or comma/pipe keyword include/exclude rules.
func FilterNodesBySmartRules(nodes []types.ProxyNode, includeRaw, excludeRaw string) ([]types.ProxyNode, []types.SkippedItem, error) {
	incRe, err := compileSmartFilter(includeRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid include filter: %w", err)
	}
	excRe, err := compileSmartFilter(excludeRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid exclude filter: %w", err)
	}

	var kept []types.ProxyNode
	var skipped []types.SkippedItem
	for _, n := range nodes {
		haystack := strings.Join([]string{n.Name, n.Country, string(n.Protocol), n.Transport, n.Server}, " ")
		if incRe != nil && !incRe.MatchString(haystack) {
			skipped = append(skipped, types.SkippedItem{
				Name:   n.Name,
				Reason: "filtered out by smart include rule",
			})
			continue
		}
		if excRe != nil && excRe.MatchString(haystack) {
			skipped = append(skipped, types.SkippedItem{
				Name:   n.Name,
				Reason: "excluded by smart exclude rule",
			})
			continue
		}
		kept = append(kept, n)
	}
	if len(kept) == 0 && len(nodes) > 0 {
		return nil, skipped, fmt.Errorf("smart filters excluded all %d nodes — adjust Include/Exclude rules", len(nodes))
	}
	return kept, skipped, nil
}

func compileSmartFilter(raw string) (*regexp.Regexp, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.Contains(trimmed, ",") && !strings.ContainsAny(trimmed, "|()[]\\^$*+?") {
		parts := strings.Split(trimmed, ",")
		escaped := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				escaped = append(escaped, regexp.QuoteMeta(p))
			}
		}
		if len(escaped) == 0 {
			return nil, nil
		}
		trimmed = strings.Join(escaped, "|")
	}
	return regexp.Compile("(?i)" + trimmed)
}
