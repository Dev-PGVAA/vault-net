package scanner

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"vaultnet/internal/redact"
	"vaultnet/internal/types"
)

// Options configures a single scan execution.
type Options struct {
	Target           string // "host" or "vault:<id>"
	TargetLabel      string
	ProxyURL         string // Optional socks5:// or http:// proxy (for scanning inside a Safebox)
	ExpectedAnchorIP string
	ExpectedCountry  string
	ExpectedTimezone string
	Targets          []ServiceTarget
	Timeout          time.Duration
	OnProgress       func(event ProgressEvent)
}

// ProgressEvent streams scan progress over SSE or CLI.
type ProgressEvent struct {
	Stage   string                    `json:"stage"` // "service", "intel", "leaks", "done"
	Done    int                       `json:"done"`
	Total   int                       `json:"total"`
	Message string                    `json:"message"`
	Service *types.ServiceProbeResult `json:"service,omitempty"`
}

// Run executes a full leak, multi-IP, and service visibility scan.
func Run(ctx context.Context, opts Options) (types.ScanReport, error) {
	started := time.Now().UTC()
	if opts.Target == "" {
		opts.Target = "host"
	}
	if opts.TargetLabel == "" {
		opts.TargetLabel = "Host System (Current Network)"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 7 * time.Second
	}
	targets := opts.Targets
	if len(targets) == 0 {
		targets = DefaultServiceTargets
	}

	client, err := buildHTTPClient(opts.ProxyURL, opts.Timeout, "")
	if err != nil {
		return types.ScanReport{}, fmt.Errorf("create scanner http client: %w", err)
	}

	report := types.ScanReport{
		ID:            newID(),
		Target:        opts.Target,
		TargetLabel:   opts.TargetLabel,
		ProxyURL:      redact.Text(opts.ProxyURL),
		StartedAt:     started,
		Services:      make([]types.ServiceProbeResult, len(targets)),
		IPIntel:       make(map[string]types.IPIntel),
		MethodVersion: 2,
		Limitations:   scanLimitations(),
	}

	// 1. Concurrent service probes
	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		completed   int
		clockDrifts []int64
		sem         = make(chan struct{}, 8)
	)
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t ServiceTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res, drift, hasDrift := probeService(ctx, client, t)

			mu.Lock()
			report.Services[idx] = res
			if hasDrift {
				clockDrifts = append(clockDrifts, drift)
			}
			completed++
			done := completed
			mu.Unlock()

			if opts.OnProgress != nil {
				opts.OnProgress(ProgressEvent{
					Stage:   "service",
					Done:    done,
					Total:   len(targets),
					Message: fmt.Sprintf("Probed %s", t.Name),
					Service: &res,
				})
			}
		}(i, target)
	}
	wg.Wait()

	// 2. Collect unique IPs for IP intelligence lookup
	uniqueIPs := collectUniqueServiceIPs(report.Services)
	if opts.OnProgress != nil {
		opts.OnProgress(ProgressEvent{
			Stage:   "intel",
			Done:    0,
			Total:   len(uniqueIPs),
			Message: "Checking ASN and reputation for observed IPs",
		})
	}

	var intelWG sync.WaitGroup
	for _, ip := range uniqueIPs {
		intelWG.Add(1)
		go func(addr string) {
			defer intelWG.Done()
			intel := lookupIPIntel(ctx, client, addr)
			mu.Lock()
			report.IPIntel[addr] = intel
			mu.Unlock()
		}(ip)
	}
	intelWG.Wait()

	// Fill missing country on Google/non-CF probes from IPIntel
	for i := range report.Services {
		svc := &report.Services[i]
		if svc.Country == "" && observedExit(*svc) {
			if intel, ok := report.IPIntel[svc.IP]; ok && intel.Country != "" {
				svc.Country = intel.Country
				for _, t := range targets {
					if t.Key == svc.Key {
						svc.Allowed = IsCountryAllowed(t.RegionPolicy, svc.Country)
						break
					}
				}
			}
		}
	}

	// 3. Classify Multi-IP behavior ("VPN выпускает вас через 2 адреса")
	report.MultiIP = ClassifyMultiIP(report.Services, report.IPIntel)
	report.PrimaryIP, report.PrimaryCountry = selectPrimaryExit(report.Services, report.IPIntel)

	// 4. Leak checks: IPv6, System DNS, WebRTC STUN, Clock Drift, Local TZ/Locale, Exit Anchor
	if opts.OnProgress != nil {
		opts.OnProgress(ProgressEvent{
			Stage:   "leaks",
			Done:    1,
			Total:   1,
			Message: "Checking IPv6, system DNS, WebRTC STUN, clock, and timezone",
		})
	}
	report.Leaks = runLeakChecks(ctx, client, opts, report.Services, clockDrifts, report.PrimaryIP, report.PrimaryCountry)

	// 5. Score & generate Simple + Technical findings
	report.Score, report.Grade, report.Findings = evaluateFindings(report, opts)

	report.CompletedAt = time.Now().UTC()
	report.DurationMs = report.CompletedAt.Sub(started).Milliseconds()

	if opts.OnProgress != nil {
		opts.OnProgress(ProgressEvent{
			Stage:   "done",
			Done:    len(targets),
			Total:   len(targets),
			Message: fmt.Sprintf("Completed: %d/100", report.Score),
		})
	}
	return report, nil
}

func buildHTTPClient(proxyRaw string, timeout time.Duration, forceNetwork string) (*http.Client, error) {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 2 * time.Second,
	}
	if proxyRaw != "" {
		u, err := url.Parse(proxyRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy url: %w", err)
		}
		tr.Proxy = http.ProxyURL(u)
		tr.DialContext = dialer.DialContext
	} else {
		// Bypass ambient HTTP_PROXY/HTTPS_PROXY when scanning raw host behavior unless proxy explicitly requested?
		// Keep ProxyFromEnvironment nil so host scan reflects real OS/TUN path cleanly.
		tr.Proxy = nil
		if forceNetwork != "" {
			tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, forceNetwork, addr)
			}
		} else {
			tr.DialContext = dialer.DialContext
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}, nil
}

func probeService(ctx context.Context, client *http.Client, target ServiceTarget) (types.ServiceProbeResult, int64, bool) {
	res := types.ServiceProbeResult{
		Key:       target.Key,
		Name:      target.Name,
		Host:      target.Host,
		Vendor:    target.Vendor,
		Category:  target.Category,
		ProbeType: target.ProbeType,
	}

	switch target.ProbeType {
	case "cf_trace":
		res.Endpoint = fmt.Sprintf("https://%s/cdn-cgi/trace", target.Host)
		return probeCFTrace(ctx, client, target, res)
	case "google_dns_txt":
		res.Endpoint = "https://dns.google/resolve?name=o-o.myaddr.l.google.com&type=TXT"
		return probeGoogleTXT(ctx, client, target, res)
	default:
		res.Endpoint = fmt.Sprintf("https://%s/", target.Host)
		return probeHTTPStatus(ctx, client, target, res)
	}
}

func probeCFTrace(ctx context.Context, client *http.Client, target ServiceTarget, res types.ServiceProbeResult) (types.ServiceProbeResult, int64, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, res.Endpoint, nil)
	if err != nil {
		res.Error = err.Error()
		return res, 0, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/plain,*/*;q=0.8")

	t0 := time.Now()
	resp, err := client.Do(req)
	res.RTTMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = shortErr(err)
		return res, 0, false
	}
	defer resp.Body.Close()

	res.HTTPStatus = resp.StatusCode
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	kv := ParseCFTrace(string(bodyBytes))

	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d from trace endpoint", resp.StatusCode)
	} else if addr, ok := traceAddress(kv["ip"]); ok {
		res.IP = addr.String()
		res.IPVersion = ipVersion(res.IP)
		res.Country = strings.ToUpper(kv["loc"])
		res.Colo = strings.ToUpper(kv["colo"])
		res.Allowed = IsCountryAllowed(target.RegionPolicy, res.Country)
	}

	var drift int64
	var hasDrift bool
	if dateHdr := resp.Header.Get("Date"); dateHdr != "" {
		if serverTime, err := http.ParseTime(dateHdr); err == nil {
			localMid := t0.Add(time.Duration(res.RTTMs/2) * time.Millisecond).UTC()
			drift = localMid.Sub(serverTime).Milliseconds()
			hasDrift = true
		}
	}
	return res, drift, hasDrift
}

// ParseCFTrace parses Cloudflare /cdn-cgi/trace key=value lines.
func ParseCFTrace(body string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func probeGoogleTXT(ctx context.Context, client *http.Client, target ServiceTarget, res types.ServiceProbeResult) (types.ServiceProbeResult, int64, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, res.Endpoint, nil)
	if err != nil {
		res.Error = err.Error()
		return res, 0, false
	}
	req.Header.Set("Accept", "application/dns-json")
	t0 := time.Now()
	resp, err := client.Do(req)
	res.RTTMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = shortErr(err)
		return res, 0, false
	}
	defer resp.Body.Close()

	res.HTTPStatus = resp.StatusCode
	var dnsResp struct {
		Status *int `json:"Status"`
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&dnsResp); err != nil {
		res.Error = "invalid dns.google json"
		return res, 0, false
	}

	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d from Google DoH", resp.StatusCode)
		return res, 0, false
	}
	if dnsResp.Status == nil || *dnsResp.Status != 0 {
		res.Error = "Google DoH did not return a successful DNS response"
		return res, 0, false
	}

	for _, ans := range dnsResp.Answer {
		clean := strings.Trim(strings.TrimSpace(ans.Data), `"`)
		if prefix, ok := strings.CutPrefix(clean, "edns0-client-subnet "); ok {
			if parsed, err := netip.ParsePrefix(strings.TrimSpace(prefix)); err == nil {
				res.EDNSSubnet = parsed.Masked().String()
			}
		} else if addr, ok := traceAddress(clean); ok {
			res.DoHResolverIP = addr.String()
		}
	}
	return res, 0, false
}

func traceAddress(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	addr = addr.Unmap()
	return addr, err == nil && addr.Zone() == "" && addr.IsGlobalUnicast() && !addr.IsPrivate()
}

func observedExit(svc types.ServiceProbeResult) bool {
	_, valid := traceAddress(svc.IP)
	return valid && svc.Error == "" && svc.Category != "control_ru" &&
		svc.Key != "google-gemini" && svc.ProbeType != "google_dns_txt" && svc.EDNSSubnet == ""
}

func probeHTTPStatus(ctx context.Context, client *http.Client, target ServiceTarget, res types.ServiceProbeResult) (types.ServiceProbeResult, int64, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, res.Endpoint, nil)
	if err != nil {
		res.Error = err.Error()
		return res, 0, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	t0 := time.Now()
	resp, err := client.Do(req)
	res.RTTMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = shortErr(err)
		return res, 0, false
	}
	defer resp.Body.Close()
	res.HTTPStatus = resp.StatusCode
	if resp.StatusCode >= 400 {
		res.Error = fmt.Sprintf("HTTP %d from control endpoint", resp.StatusCode)
	}
	return res, 0, false
}

func lookupIPIntel(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	// Query independent geo, VPN/hosting, and DNSBL blacklist providers in parallel
	// so real abuse/VPN/datacenter signals and cross-DB mismatches are surfaced honestly.
	type res struct {
		idx   int
		intel types.IPIntel
		obs   types.IPProviderObservation
	}
	lookups := []struct {
		name string
		fn   func(context.Context, *http.Client, string) types.IPIntel
	}{
		{"api.ipapi.is", lookupIPAPIIs},
		{"api.ipquery.io", lookupIPQuery},
		{"proxycheck.io", lookupProxyCheck},
		{"ip-api.com", lookupIPApiCom},
		{"dnsbl", lookupDNSBL},
		{"ipwho.is", lookupIPWhoIs},
		{"get.geojs.io", lookupGeoJS},
	}
	ch := make(chan res, len(lookups))
	for i, l := range lookups {
		go func(idx int, name string, fn func(context.Context, *http.Client, string) types.IPIntel) {
			pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			got := fn(pCtx, client, ip)
			obs := types.IPProviderObservation{
				Provider:  name,
				Status:    "ok",
				Country:   got.Country,
				Timezone:  got.Timezone,
				ASN:       got.ASN,
				Org:       got.Org,
				RiskScore: got.RiskScore,
				IsHosting: got.IsHosting,
				IsVPN:     got.IsVPN,
				IsProxy:   got.IsProxy,
				IsTor:     got.IsTor,
				IsAbuser:  got.IsAbuser,
			}
			if got.Error != "" || (got.Country == "" && len(got.KnownFlags) == 0) {
				obs.Status = "error"
				obs.Error = got.Error
			}
			ch <- res{idx: idx, intel: got, obs: obs}
		}(i, l.name, l.fn)
	}

	results := make([]res, len(lookups))
	for range lookups {
		r := <-ch
		results[r.idx] = r
	}

	merged := types.IPIntel{IP: ip}
	flagSet := make(map[string]struct{})
	countries := make(map[string]struct{})
	timezones := make(map[string]struct{})
	maxRisk := 0
	repSource := ""

	for _, r := range results {
		merged.Providers = append(merged.Providers, r.obs)
		if r.obs.Status != "ok" {
			continue
		}
		it := r.intel
		if repSource == "" && len(it.KnownFlags) > 0 {
			repSource = it.Source
		}
		if merged.Country == "" && it.Country != "" {
			merged.Country = it.Country
			merged.CountryName = it.CountryName
			merged.Region = it.Region
			merged.City = it.City
			merged.GeoSource = it.Source
		}
		if merged.Timezone == "" && it.Timezone != "" {
			merged.Timezone = it.Timezone
		}
		if merged.ASN == "" && it.ASN != "" {
			merged.ASN = it.ASN
			merged.Org = it.Org
		}
		if it.Country != "" {
			countries[strings.ToUpper(it.Country)] = struct{}{}
		}
		if it.Timezone != "" {
			timezones[it.Timezone] = struct{}{}
		}
		if it.RiskScore > maxRisk {
			maxRisk = it.RiskScore
		}
		for _, fl := range it.KnownFlags {
			flagSet[fl] = struct{}{}
		}
		merged.IsHosting = merged.IsHosting || it.IsHosting
		merged.IsVPN = merged.IsVPN || it.IsVPN
		merged.IsProxy = merged.IsProxy || it.IsProxy
		merged.IsTor = merged.IsTor || it.IsTor
		merged.IsAbuser = merged.IsAbuser || it.IsAbuser
	}

	for fl := range flagSet {
		merged.KnownFlags = append(merged.KnownFlags, fl)
	}
	sort.Strings(merged.KnownFlags)
	for cc := range countries {
		merged.ObservedCountries = append(merged.ObservedCountries, cc)
	}
	sort.Strings(merged.ObservedCountries)
	for tz := range timezones {
		merged.ObservedTimezones = append(merged.ObservedTimezones, tz)
	}
	sort.Strings(merged.ObservedTimezones)
	merged.CountryMismatch = len(merged.ObservedCountries) > 1
	merged.TimezoneMismatch = len(merged.ObservedTimezones) > 1
	merged.RiskScore = maxRisk
	if repSource != "" {
		merged.Source = repSource
	} else if merged.GeoSource != "" {
		merged.Source = merged.GeoSource
	} else {
		merged.Source = "api.ipapi.is"
		merged.Error = results[0].intel.Error
		if merged.Error == "" {
			merged.Error = "all IP intelligence providers failed"
		}
	}
	return merged
}

func lookupProxyCheck(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	intel := types.IPIntel{IP: ip, Source: "proxycheck.io"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://proxycheck.io/v2/"+url.PathEscape(ip)+"?vpn=1&asn=1&risk=1", nil)
	if err != nil {
		intel.Error = err.Error()
		return intel
	}
	resp, err := client.Do(req)
	if err != nil {
		intel.Error = shortErr(err)
		return intel
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		intel.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return intel
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&raw); err != nil {
		intel.Error = "decode error"
		return intel
	}
	entryRaw, ok := raw[ip]
	if !ok {
		intel.Error = "missing ip entry"
		return intel
	}
	var entry struct {
		ASN          string `json:"asn"`
		Provider     string `json:"provider"`
		Organisation string `json:"organisation"`
		ISOCode      string `json:"isocode"`
		Country      string `json:"country"`
		Region       string `json:"region"`
		City         string `json:"city"`
		Timezone     string `json:"timezone"`
		Proxy        string `json:"proxy"`
		Type         string `json:"type"`
		Risk         int    `json:"risk"`
	}
	if err := json.Unmarshal(entryRaw, &entry); err != nil {
		intel.Error = "entry decode error"
		return intel
	}
	intel.GeoSource = intel.Source
	intel.Country = strings.ToUpper(strings.TrimSpace(entry.ISOCode))
	intel.CountryName = entry.Country
	intel.Region = entry.Region
	intel.City = entry.City
	intel.Timezone = entry.Timezone
	intel.ASN = entry.ASN
	intel.Org = entry.Organisation
	if intel.Org == "" {
		intel.Org = entry.Provider
	}
	intel.RiskScore = entry.Risk
	lowType := strings.ToLower(entry.Type)
	isProxy := strings.EqualFold(entry.Proxy, "yes")
	intel.KnownFlags = []string{"proxy", "vpn", "hosting"}
	intel.IsProxy = isProxy
	intel.IsVPN = strings.Contains(lowType, "vpn")
	intel.IsHosting = strings.Contains(lowType, "hosting") || strings.Contains(lowType, "datacenter")
	intel.IsTor = strings.Contains(lowType, "tor")
	return intel
}

func lookupIPAPIIs(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	intel := types.IPIntel{
		IP:     ip,
		Source: "api.ipapi.is",
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipapi.is/?q="+url.QueryEscape(ip), nil)
	if err != nil {
		intel.Error = err.Error()
		return intel
	}
	resp, err := client.Do(req)
	if err != nil {
		intel.Error = shortErr(err)
		return intel
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		intel.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return intel
	}

	var payload struct {
		Error        string          `json:"error"`
		IsDatacenter *bool           `json:"is_datacenter"`
		IsVPN        *bool           `json:"is_vpn"`
		IsProxy      *bool           `json:"is_proxy"`
		IsTor        *bool           `json:"is_tor"`
		IsAbuser     *bool           `json:"is_abuser"`
		Company      json.RawMessage `json:"company"`
		City         string          `json:"city"`
		Region       string          `json:"region"`
		Country      string          `json:"country"`
		CountryCode  string          `json:"country_code"`
		Timezone     string          `json:"timezone"`
		ASN          json.RawMessage `json:"asn"`
		Location     struct {
			CountryCode string `json:"country_code"`
			Country     string `json:"country"`
			State       string `json:"state"`
			City        string `json:"city"`
			Timezone    string `json:"timezone"`
		} `json:"location"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&payload); err != nil {
		intel.Error = "decode error"
		return intel
	}
	if payload.Error != "" {
		intel.Error = "ipapi.is lookup failed"
		return intel
	}
	cc := firstNonEmpty(payload.Location.CountryCode, payload.CountryCode)
	intel.Country = strings.ToUpper(cc)
	intel.CountryName = firstNonEmpty(payload.Location.Country, payload.Country)
	intel.Region = firstNonEmpty(payload.Location.State, payload.Region)
	intel.City = firstNonEmpty(payload.Location.City, payload.City)
	intel.Timezone = firstNonEmpty(payload.Location.Timezone, payload.Timezone)
	if intel.Country != "" || intel.CountryName != "" {
		intel.GeoSource = intel.Source
	}

	// Handle both legacy paid object {"asn":13335,"org":"..."} and current free-tier string "AS13335 Cloudflare, Inc."
	if len(payload.ASN) > 0 {
		var asnObj struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
		}
		if err := json.Unmarshal(payload.ASN, &asnObj); err == nil && (asnObj.ASN > 0 || asnObj.Org != "") {
			if asnObj.ASN > 0 {
				intel.ASN = fmt.Sprintf("AS%d", asnObj.ASN)
			}
			intel.Org = asnObj.Org
		} else {
			var asnStr string
			if err := json.Unmarshal(payload.ASN, &asnStr); err == nil && strings.TrimSpace(asnStr) != "" {
				parts := strings.SplitN(strings.TrimSpace(asnStr), " ", 2)
				intel.ASN = parts[0]
				if len(parts) == 2 {
					intel.Org = strings.TrimSpace(parts[1])
				}
			}
		}
	}
	if intel.Org == "" && len(payload.Company) > 0 {
		var compStr string
		if err := json.Unmarshal(payload.Company, &compStr); err == nil && strings.TrimSpace(compStr) != "" {
			intel.Org = strings.TrimSpace(compStr)
		} else {
			var compObj struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(payload.Company, &compObj); err == nil {
				intel.Org = strings.TrimSpace(compObj.Name)
			}
		}
	}

	for _, flag := range []struct {
		name  string
		value *bool
		dst   *bool
	}{
		{"hosting", payload.IsDatacenter, &intel.IsHosting},
		{"vpn", payload.IsVPN, &intel.IsVPN},
		{"proxy", payload.IsProxy, &intel.IsProxy},
		{"tor", payload.IsTor, &intel.IsTor},
		{"abuse", payload.IsAbuser, &intel.IsAbuser},
	} {
		if flag.value != nil {
			intel.KnownFlags = append(intel.KnownFlags, flag.name)
			*flag.dst = *flag.value
		}
	}
	return intel
}

func lookupIPQuery(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	intel := types.IPIntel{IP: ip, Source: "api.ipquery.io"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipquery.io/"+url.PathEscape(ip), nil)
	if err != nil {
		intel.Error = err.Error()
		return intel
	}
	resp, err := client.Do(req)
	if err != nil {
		intel.Error = shortErr(err)
		return intel
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		intel.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return intel
	}
	var payload struct {
		ISP struct {
			ASN string `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"isp"`
		Location struct {
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			State       string `json:"state"`
			City        string `json:"city"`
			Timezone    string `json:"timezone"`
		} `json:"location"`
		Risk *struct {
			IsVPN        bool `json:"is_vpn"`
			IsTor        bool `json:"is_tor"`
			IsProxy      bool `json:"is_proxy"`
			IsDatacenter bool `json:"is_datacenter"`
			RiskScore    int  `json:"risk_score"`
		} `json:"risk"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&payload); err != nil || payload.Risk == nil {
		intel.Error = "ipquery unavailable"
		return intel
	}
	intel.GeoSource = intel.Source
	intel.Country = strings.ToUpper(strings.TrimSpace(payload.Location.CountryCode))
	intel.CountryName = payload.Location.Country
	intel.Region = payload.Location.State
	intel.City = payload.Location.City
	intel.Timezone = payload.Location.Timezone
	intel.ASN = payload.ISP.ASN
	intel.Org = firstNonEmpty(payload.ISP.Org, payload.ISP.ISP)
	intel.KnownFlags = []string{"hosting", "vpn", "proxy", "tor"}
	intel.IsHosting = payload.Risk.IsDatacenter
	intel.IsVPN = payload.Risk.IsVPN
	intel.IsProxy = payload.Risk.IsProxy
	intel.IsTor = payload.Risk.IsTor
	intel.RiskScore = payload.Risk.RiskScore
	return intel
}

func lookupIPApiCom(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	intel := types.IPIntel{IP: ip, Source: "ip-api.com"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ip-api.com/json/"+url.PathEscape(ip)+"?fields=status,countryCode,country,regionName,city,timezone,isp,org,as,hosting,proxy", nil)
	if err != nil {
		intel.Error = err.Error()
		return intel
	}
	resp, err := client.Do(req)
	if err != nil {
		intel.Error = shortErr(err)
		return intel
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		intel.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return intel
	}
	var payload struct {
		Status      string `json:"status"`
		CountryCode string `json:"countryCode"`
		Country     string `json:"country"`
		RegionName  string `json:"regionName"`
		City        string `json:"city"`
		Timezone    string `json:"timezone"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Hosting     bool   `json:"hosting"`
		Proxy       bool   `json:"proxy"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&payload); err != nil || payload.Status != "success" {
		intel.Error = "ip-api.com unavailable"
		return intel
	}
	intel.GeoSource = intel.Source
	intel.Country = strings.ToUpper(strings.TrimSpace(payload.CountryCode))
	intel.CountryName = payload.Country
	intel.Region = payload.RegionName
	intel.City = payload.City
	intel.Timezone = payload.Timezone
	if parts := strings.SplitN(strings.TrimSpace(payload.AS), " ", 2); len(parts) > 0 {
		intel.ASN = parts[0]
	}
	intel.Org = firstNonEmpty(payload.Org, payload.ISP)
	intel.IsHosting = payload.Hosting

	// ip-api.com lumps consumer VPNs (such as Cloudflare WARP) into "proxy": true;
	// classify known VPN orgs (WARP / VPN) as IsVPN rather than open proxy.
	lowOrg := strings.ToLower(intel.Org + " " + payload.ISP)
	if payload.Proxy && (strings.Contains(lowOrg, "warp") || strings.Contains(lowOrg, "vpn")) {
		intel.KnownFlags = []string{"vpn", "hosting"}
		intel.IsVPN = true
	} else {
		intel.KnownFlags = []string{"proxy", "hosting"}
		intel.IsProxy = payload.Proxy
	}
	return intel
}

// lookupDNSBL checks public abuse blacklists (SpamCop + DroneBL) over Google DoH
// so IPv4 addresses listed in real anti-abuse feeds are flagged honestly.
func lookupDNSBL(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	intel := types.IPIntel{IP: ip, Source: "dnsbl"}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		intel.Error = "ipv4 only"
		return intel
	}
	b := addr.As4()
	rev := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	zones := []string{"bl.spamcop.net", "dnsbl.dronebl.org"}

	checked := 0
	listed := false
	for _, zone := range zones {
		qName := rev + "." + zone
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, "https://dns.google/resolve?name="+url.QueryEscape(qName)+"&type=A", nil)
		if rErr != nil {
			continue
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			continue
		}
		var dnsResp struct {
			Status   int `json:"Status"`
			Question []struct {
				Name string `json:"name"`
			} `json:"Question"`
			Answer []struct {
				Data string `json:"data"`
			} `json:"Answer"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&dnsResp)
		resp.Body.Close()
		if decErr != nil || len(dnsResp.Question) == 0 {
			continue
		}
		checked++
		if dnsResp.Status == 0 {
			for _, ans := range dnsResp.Answer {
				// Standard DNSBL listing codes are in 127.0.0.x (ignore 127.255.255.x query-refused codes)
				if strings.HasPrefix(ans.Data, "127.0.") {
					listed = true
				}
			}
		}
	}
	if checked == 0 {
		intel.Error = "dnsbl check unavailable"
		return intel
	}
	intel.KnownFlags = []string{"abuse"}
	intel.IsAbuser = listed
	return intel
}

func lookupIPWhoIs(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	intel := types.IPIntel{IP: ip, Source: "ipwho.is"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/"+url.PathEscape(ip), nil)
	if err != nil {
		intel.Error = err.Error()
		return intel
	}
	resp, err := client.Do(req)
	if err != nil {
		intel.Error = shortErr(err)
		return intel
	}
	defer resp.Body.Close()
	var payload struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		Region      string `json:"region"`
		City        string `json:"city"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
		Timezone struct {
			ID string `json:"id"`
		} `json:"timezone"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&payload); err != nil || !payload.Success {
		intel.Error = "ipwho.is failed"
		return intel
	}
	intel.GeoSource = intel.Source
	intel.Country = strings.ToUpper(payload.CountryCode)
	intel.CountryName = payload.Country
	intel.Region = payload.Region
	intel.City = payload.City
	intel.Timezone = payload.Timezone.ID
	if payload.Connection.ASN > 0 {
		intel.ASN = fmt.Sprintf("AS%d", payload.Connection.ASN)
	}
	intel.Org = payload.Connection.Org
	if intel.Org == "" {
		intel.Org = payload.Connection.ISP
	}
	return intel
}

func lookupGeoJS(ctx context.Context, client *http.Client, ip string) types.IPIntel {
	intel := types.IPIntel{IP: ip, Source: "get.geojs.io"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://get.geojs.io/v1/ip/geo/"+url.PathEscape(ip)+".json", nil)
	if err != nil {
		intel.Error = err.Error()
		return intel
	}
	resp, err := client.Do(req)
	if err != nil {
		intel.Error = shortErr(err)
		return intel
	}
	defer resp.Body.Close()
	var payload struct {
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		Region      string `json:"region"`
		City        string `json:"city"`
		Timezone    string `json:"timezone"`
		ASN         int    `json:"asn"`
		Org         string `json:"organization_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&payload); err != nil {
		intel.Error = "geojs decode failed"
		return intel
	}
	intel.GeoSource = intel.Source
	intel.Country = strings.ToUpper(payload.CountryCode)
	intel.CountryName = payload.Country
	intel.Region = payload.Region
	intel.City = payload.City
	intel.Timezone = payload.Timezone
	if payload.ASN > 0 {
		intel.ASN = fmt.Sprintf("AS%d", payload.ASN)
	}
	intel.Org = payload.Org
	return intel
}

// ClassifyMultiIP detects when services see 2+ different exit IPs and diagnoses the most likely cause.
func ClassifyMultiIP(services []types.ServiceProbeResult, intel map[string]types.IPIntel) types.MultiIPDiagnosis {
	groups := make(map[string][]string)
	ipCountries := make(map[string]string)
	hasV4 := false
	hasV6 := false
	hasCFIP := false
	cfIPs := make(map[string]bool)
	nonCFIPs := make(map[string]bool)

	for _, svc := range services {
		if !observedExit(svc) {
			continue
		}
		groups[svc.IP] = append(groups[svc.IP], svc.Name)
		if svc.Country != "" {
			ipCountries[svc.IP] = strings.ToUpper(svc.Country)
		} else if info, ok := intel[svc.IP]; ok && info.Country != "" {
			ipCountries[svc.IP] = strings.ToUpper(info.Country)
		}
		switch ipVersion(svc.IP) {
		case 4:
			hasV4 = true
		case 6:
			hasV6 = true
		}
		if svc.Colo != "" {
			cfIPs[svc.IP] = true
			if info, ok := intel[svc.IP]; ok && strings.Contains(strings.ToLower(info.Org), "cloudflare") {
				hasCFIP = true
			}
		} else {
			nonCFIPs[svc.IP] = true
		}
	}

	ips := make([]string, 0, len(groups))
	for ip := range groups {
		ips = append(ips, ip)
		sort.Strings(groups[ip])
	}
	sort.Strings(ips)

	diag := types.MultiIPDiagnosis{
		UniqueIPs:   ips,
		UniqueCount: len(ips),
		Cause:       types.MultiIPNone,
		IPGroups:    groups,
	}

	if len(ips) <= 1 {
		if len(ips) == 1 {
			diag.SummarySimple = "The endpoints that returned a trace reported one exit address."
			diag.SummaryTech = fmt.Sprintf("%d endpoints returned the same exit address.", len(groups[ips[0]]))
		} else {
			diag.SummarySimple = "Could not observe an external IP from any endpoint."
			diag.SummaryTech = "0 endpoints returned an observable exit IP."
		}
		return diag
	}

	// Determine root cause in priority order
	hasDirectLeak := false
	for _, ip := range ips {
		c := ipCountries[ip]
		if c == "RU" || c == "BY" {
			hasDirectLeak = true
			break
		}
	}

	switch {
	case hasDirectLeak:
		diag.Cause = types.MultiIPDirectLeak
		diag.SummarySimple = "At least one observed exit is geolocated to RU/BY."
		diag.SummaryTech = "Trace addresses and geolocation alone cannot identify the route."
	case hasV4 && hasV6:
		diag.Cause = types.MultiIPDualStackV4V6
		diag.SummarySimple = "Trace endpoints reported both IPv4 and IPv6 addresses."
		diag.SummaryTech = "Check address families when comparing exits."
	case hasCFIP && len(nonCFIPs) > 0:
		diag.Cause = types.MultiIPWarpCFSplit
		diag.SummarySimple = "Observed exits include a Cloudflare address."
		diag.SummaryTech = "The organization field is a clue about the network."
	default:
		diag.Cause = types.MultiIPPoolRotation
		diag.SummarySimple = "Trace endpoints reported different exit addresses."
		diag.SummaryTech = "The probes identify the reported addresses."

	}
	return diag
}

func runLeakChecks(
	ctx context.Context,
	client *http.Client,
	opts Options,
	services []types.ServiceProbeResult,
	clockDrifts []int64,
	primaryIP string,
	primaryCountry string,
) types.LeakCheckSummary {
	summary := types.LeakCheckSummary{
		LocalTimezone:    detectLocalTimezone(),
		LocalLocale:      detectLocalLocale(),
		ExpectedTimezone: opts.ExpectedTimezone,
		AnchorExpectedIP: opts.ExpectedAnchorIP,
	}
	if strings.HasPrefix(opts.Target, "vault:") && opts.ExpectedTimezone != "" {
		// Safebox launcher & AGY cages override TZ inside the isolated workspace environment.
		summary.LocalTimezone = opts.ExpectedTimezone
	} else if opts.Target == "host" {
		// Apps (browsers included) inherit TZ from the per-user launchd domain, which VaultNet
		// points at the exit region while System VPN is up; the system clock stays local.
		if out, err := exec.Command("launchctl", "getenv", "TZ").Output(); err == nil {
			if tz := strings.TrimSpace(string(out)); tz != "" {
				summary.LocalTimezone = tz
			}
		}
	}

	// Clock drift (median of observed Cloudflare Date headers)
	if len(clockDrifts) > 0 {
		sort.Slice(clockDrifts, func(i, j int) bool { return clockDrifts[i] < clockDrifts[j] })
		summary.ClockDriftMs = clockDrifts[len(clockDrifts)/2]
		summary.ClockChecked = true
	}

	// IPv6 reachability probe (also mark reachable if any service probe itself connected over IPv6)
	for _, svc := range services {
		if observedExit(svc) && svc.IPVersion == 6 {
			summary.IPv6Reachable = true
			summary.IPv6Address = svc.IP
			break
		}
	}

	var leakWG sync.WaitGroup
	var leakMu sync.Mutex

	if !summary.IPv6Reachable {
		leakWG.Add(1)
		go func() {
			defer leakWG.Done()
			v6Timeout := 3 * time.Second
			if opts.Timeout > 0 && opts.Timeout < v6Timeout {
				v6Timeout = opts.Timeout
			}
			v6Client, err := buildHTTPClient(opts.ProxyURL, v6Timeout, "tcp6")
			if err != nil {
				return
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://[2606:4700:4700::1111]/cdn-cgi/trace", nil)
			if req == nil {
				return
			}
			if resp, err := v6Client.Do(req); err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
				resp.Body.Close()
				kv := ParseCFTrace(string(body))
				if addr, ok := traceAddress(kv["ip"]); resp.StatusCode == http.StatusOK && ok && addr.Is6() {
					leakMu.Lock()
					summary.IPv6Reachable = true
					summary.IPv6Address = addr.String()
					leakMu.Unlock()
				}
			}
		}()
	}

	// On host scans, run real OS system DNS & WebRTC UDP STUN leak probes in parallel.
	if opts.Target == "host" && opts.ProxyURL == "" {
		leakWG.Add(2)
		go func() {
			defer leakWG.Done()
			res := probeSystemDNS(ctx, client)
			if res.checked {
				leakMu.Lock()
				summary.DNSChecked = true
				summary.DNSResolverIP = res.ip
				summary.DNSCountry = res.country
				summary.DNSOrg = res.org
				summary.DNSAnycast = res.anycast
				if !res.anycast && res.country == "RU" && primaryCountry != "" && primaryCountry != "RU" {
					summary.DNSLeakSuspected = true
				}
				leakMu.Unlock()
			}
		}()
		go func() {
			defer leakWG.Done()
			res := probeWebRTCSTUN(ctx, client)
			if res.checked {
				leakMu.Lock()
				summary.WebRTCChecked = true
				summary.WebRTCBlocked = res.blocked
				summary.WebRTCIP = res.ip
				summary.WebRTCCountry = res.country
				leakMu.Unlock()
			}
		}()
	}
	leakWG.Wait()

	// Timezone consistency check
	if primaryCountry != "" {
		if prefixes, ok := CountryTimezonePrefixes[strings.ToUpper(primaryCountry)]; ok {
			match := false
			for _, p := range prefixes {
				if strings.HasPrefix(summary.LocalTimezone, p) {
					match = true
					break
				}
			}
			summary.TimezoneMatch = &match
		}
	} else if opts.ExpectedTimezone != "" {
		match := strings.EqualFold(summary.LocalTimezone, opts.ExpectedTimezone)
		summary.TimezoneMatch = &match
	}

	// Exit Anchor check
	if opts.ExpectedAnchorIP != "" && primaryIP != "" {
		matched := primaryIP == opts.ExpectedAnchorIP
		summary.AnchorMatched = &matched
	}

	return summary
}

type systemDNSProbeResult struct {
	checked bool
	ip      string
	country string
	org     string
	anycast bool
}

func isAnycastDNSOrg(org string) bool {
	low := strings.ToLower(strings.TrimSpace(org))
	if low == "" {
		return false
	}
	for _, kw := range []string{
		"cloudflare", "google", "quad9", "opendns", "cisco",
		"nextdns", "adguard", "controld", "mullvad", "woodynet",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// probeSystemDNS tests which recursive DNS resolver the host OS actually uses by fetching
// a unique single-use subdomain over the OS resolver (identical to macOS browsers).
func probeSystemDNS(ctx context.Context, client *http.Client) systemDNSProbeResult {
	var rawTok [16]byte
	_, _ = rand.Read(rawTok[:])
	tok := hex.EncodeToString(rawTok[:])

	pCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()

	// 1. Primary HTTPS probe: Surfshark wildcard DNS detector
	if req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "https://"+tok+".ipv4.surfsharkdns.com/", nil); err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
		if resp, err := client.Do(req); err == nil {
			var m map[string]struct {
				ISP         string `json:"ISP"`
				CountryCode string `json:"CountryCode"`
				IP          string `json:"IP"`
			}
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&m)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil {
				for k, v := range m {
					ip := firstNonEmpty(v.IP, k)
					if addr, ok := traceAddress(ip); ok {
						cc := strings.ToUpper(strings.TrimSpace(v.CountryCode))
						org := strings.TrimSpace(v.ISP)
						return systemDNSProbeResult{
							checked: true,
							ip:      addr.String(),
							country: cc,
							org:     org,
							anycast: isAnycastDNSOrg(org),
						}
					}
				}
			}
		}
	}

	// 2. Fallback probe: ip-api.com EDNS wildcard detector
	if req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "http://"+tok+".edns.ip-api.com/json", nil); err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
		if resp, err := client.Do(req); err == nil {
			var payload struct {
				DNS struct {
					Geo string `json:"geo"`
					IP  string `json:"ip"`
				} `json:"dns"`
			}
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&payload)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil {
				if addr, ok := traceAddress(payload.DNS.IP); ok {
					res := systemDNSProbeResult{
						checked: true,
						ip:      addr.String(),
						org:     strings.TrimSpace(payload.DNS.Geo),
					}
					if _, after, ok := strings.Cut(payload.DNS.Geo, " - "); ok {
						res.org = strings.TrimSpace(after)
					}
					geo := lookupGeoJS(pCtx, client, addr.String())
					if geo.Country != "" {
						res.country = geo.Country
					}
					if geo.Org != "" {
						res.org = geo.Org
					}
					res.anycast = isAnycastDNSOrg(res.org)
					return res
				}
			}
		}
	}

	return systemDNSProbeResult{}
}

type stunProbeResult struct {
	checked bool
	blocked bool
	ip      string
	country string
}

const stunMagicCookie = 0x2112A442

// buildSTUNBindingRequest encodes a 20-byte RFC 5389 STUN Binding Request.
func buildSTUNBindingRequest(txID [12]byte) []byte {
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000) // Length 0
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt
}

// parseSTUNBindingResponse extracts the reflexive public IP from a STUN Binding Success Response.
func parseSTUNBindingResponse(resp []byte, expectedTxID [12]byte) (string, bool) {
	if len(resp) < 20 {
		return "", false
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x0101 { // Binding Success Response
		return "", false
	}
	if binary.BigEndian.Uint32(resp[4:8]) != stunMagicCookie {
		return "", false
	}
	for i := 0; i < 12; i++ {
		if resp[8+i] != expectedTxID[i] {
			return "", false
		}
	}
	msgLen := int(binary.BigEndian.Uint16(resp[2:4]))
	if 20+msgLen > len(resp) {
		msgLen = len(resp) - 20
	}
	off := 20
	end := 20 + msgLen
	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(resp[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(resp[off+2 : off+4]))
		off += 4
		if off+attrLen > end {
			break
		}
		val := resp[off : off+attrLen]
		if (attrType == 0x0020 || attrType == 0x0001) && len(val) >= 8 {
			family := val[1]
			if family == 0x01 && len(val) >= 8 { // IPv4
				var ip4 [4]byte
				copy(ip4[:], val[4:8])
				if attrType == 0x0020 {
					var cookie [4]byte
					binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
					for i := 0; i < 4; i++ {
						ip4[i] ^= cookie[i]
					}
				}
				addr := netip.AddrFrom4(ip4)
				if addr.IsGlobalUnicast() && !addr.IsPrivate() {
					return addr.String(), true
				}
			} else if family == 0x02 && len(val) >= 20 { // IPv6
				var ip6 [16]byte
				copy(ip6[:], val[4:20])
				if attrType == 0x0020 {
					var mask [16]byte
					binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
					copy(mask[4:16], expectedTxID[:])
					for i := 0; i < 16; i++ {
						ip6[i] ^= mask[i]
					}
				}
				addr := netip.AddrFrom16(ip6)
				if addr.IsGlobalUnicast() && !addr.IsPrivate() {
					return addr.String(), true
				}
			}
		}
		// Attributes are padded to 4-byte boundaries
		pad := (4 - (attrLen % 4)) % 4
		off += attrLen + pad
	}
	return "", false
}

func probeWebRTCSTUN(ctx context.Context, client *http.Client) stunProbeResult {
	servers := []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}
	for _, srv := range servers {
		var txID [12]byte
		_, _ = rand.Read(txID[:])
		reqPkt := buildSTUNBindingRequest(txID)

		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		conn, err := d.DialContext(ctx, "udp4", srv)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		_, wErr := conn.Write(reqPkt)
		if wErr != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 512)
		n, rErr := conn.Read(buf)
		_ = conn.Close()
		if rErr != nil {
			continue
		}
		if ip, ok := parseSTUNBindingResponse(buf[:n], txID); ok {
			res := stunProbeResult{checked: true, blocked: false, ip: ip}
			gCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			geo := lookupGeoJS(gCtx, client, ip)
			cancel()
			res.country = geo.Country
			return res
		}
	}
	return stunProbeResult{checked: true, blocked: true}
}

func evaluateFindings(report types.ScanReport, opts Options) (int, string, []types.ScanFinding) {
	score := 100
	var findings []types.ScanFinding

	add := func(f types.ScanFinding) {
		score -= f.Penalty
		findings = append(findings, f)
	}

	observed, expected, responded := 0, 0, 0
	for _, svc := range report.Services {
		if svc.ProbeType != "cf_trace" && (svc.ProbeType != "" || svc.Category == "control_ru" || svc.Key == "google-gemini") {
			continue
		}
		expected++
		if svc.HTTPStatus > 0 {
			responded++
		}
		if observedExit(svc) {
			observed++
		}
	}
	coverage := fmt.Sprintf("%d of %d trace probes returned an exit IP. %d received an HTTP response.", observed, expected, responded)
	severity, penalty := types.SeverityInfo, 0
	switch {
	case expected > 0 && observed == 0 && responded == 0:
		severity, penalty = types.SeverityBad, 100
	case expected >= 4 && observed*2 < expected:
		severity, penalty = types.SeverityWarn, 35
	case observed == 0 || observed < expected:
		severity = types.SeverityWarn
	}
	add(types.ScanFinding{
		ID: "trace-coverage", Category: "connectivity", Severity: severity, Penalty: penalty,
		TitleSimple: "HTTP trace coverage", TitleTech: "Cloudflare trace coverage", DetailSimple: coverage, DetailTech: coverage,
	})

	for _, svc := range report.Services {
		if svc.Error == "" || (svc.ProbeType != "http_status" && svc.ProbeType != "google_dns_txt") {
			continue
		}
		title := svc.Name + " probe failed"
		add(types.ScanFinding{
			ID: "probe-error-" + svc.Key, Category: "connectivity", Severity: types.SeverityWarn,
			TitleSimple: title, TitleTech: title, DetailSimple: svc.Error, DetailTech: svc.Error,
		})
	}

	// 1. Region access checks for OpenAI / Anthropic / Google
	blockedAI := []string{}
	allowedAI := 0
	for _, svc := range report.Services {
		if !observedExit(svc) {
			continue
		}
		if svc.Allowed != nil {
			if !*svc.Allowed {
				blockedAI = append(blockedAI, fmt.Sprintf("%s (%s)", svc.Name, svc.Country))
			} else {
				allowedAI++
			}
		}
	}
	if len(blockedAI) > 0 {
		add(types.ScanFinding{
			ID:           "region-blocked",
			Category:     "region",
			Severity:     types.SeverityBad,
			Penalty:      50,
			TitleSimple:  "Unsupported region for AI services",
			DetailSimple: fmt.Sprintf("Observed a country flagged by the scanner policy for %s.", strings.Join(blockedAI, ", ")),
			TitleTech:    "Geo-restricted exit country detected",
			DetailTech:   fmt.Sprintf("Blocked endpoints: %s", strings.Join(blockedAI, ", ")),
			ActionHint:   "Switch to a supported exit country (e.g., NL, DE, LT, FI, US) and enable the pf Kill Switch.",
		})
	} else if allowedAI > 0 {
		add(types.ScanFinding{
			ID:           "region-ok",
			Category:     "region",
			Severity:     types.SeverityOK,
			Penalty:      0,
			TitleSimple:  "Observed countries match the scanner policy",
			DetailSimple: "This check compares trace geolocation with the configured vendor country lists.",
			TitleTech:    "Country policy matched on observed traces",
			DetailTech:   fmt.Sprintf("%d traces matched the country policy.", allowedAI),
		})
	}

	// 2. Multi-IP check
	if report.MultiIP.UniqueCount > 1 {
		sev := types.SeverityWarn
		pen := 10
		if report.MultiIP.Cause == types.MultiIPDirectLeak {
			sev = types.SeverityBad
			pen = 30
		} else if report.MultiIP.Cause == types.MultiIPDualStackV4V6 {
			sev = types.SeverityInfo
			pen = 0
		}
		add(types.ScanFinding{
			ID:           "multi-ip",
			Category:     "multi_ip",
			Severity:     sev,
			Penalty:      pen,
			TitleSimple:  fmt.Sprintf("Traces report %d different exit addresses", report.MultiIP.UniqueCount),
			DetailSimple: report.MultiIP.SummarySimple,
			TitleTech:    fmt.Sprintf("Multi-IP exit detected (%s, count=%d)", report.MultiIP.Cause, report.MultiIP.UniqueCount),
			DetailTech:   report.MultiIP.SummaryTech,
			ActionHint:   report.MultiIP.Recommendation,
		})
	} else if report.MultiIP.UniqueCount == 1 {
		add(types.ScanFinding{
			ID:           "single-ip-ok",
			Category:     "multi_ip",
			Severity:     types.SeverityOK,
			Penalty:      0,
			TitleSimple:  "One exit address in the available traces",
			DetailSimple: "The trace endpoints that reported an address agreed.",
			TitleTech:    "One address in the available traces",
			DetailTech:   "The traces with a valid address agreed.",
		})
	}

	info := report.IPIntel[report.PrimaryIP]
	flagSources := func(match func(types.IPProviderObservation) bool) string {
		var names []string
		for _, p := range info.Providers {
			if p.Status == "ok" && match(p) {
				names = append(names, p.Provider)
			}
		}
		if len(names) > 0 {
			return strings.Join(names, ", ")
		}
		return firstNonEmpty(info.Source, "IP intelligence")
	}
	for _, flag := range []struct {
		active   bool
		id       string
		label    string
		severity types.FindingSeverity
		penalty  int
		match    func(types.IPProviderObservation) bool
	}{
		{info.IsTor, "rep-tor", "Tor", types.SeverityBad, 40, func(p types.IPProviderObservation) bool { return p.IsTor }},
		{info.IsProxy, "rep-proxy", "proxy", types.SeverityBad, 25, func(p types.IPProviderObservation) bool { return p.IsProxy }},
		{info.IsAbuser, "rep-abuse", "abuse / blacklists", types.SeverityBad, 25, func(p types.IPProviderObservation) bool { return p.IsAbuser }},
		{info.IsHosting, "rep-hosting", "hosting / datacenter", types.SeverityWarn, 15, func(p types.IPProviderObservation) bool { return p.IsHosting }},
		{info.IsVPN, "rep-vpn", "VPN", types.SeverityWarn, 15, func(p types.IPProviderObservation) bool { return p.IsVPN }},
	} {
		if !flag.active {
			continue
		}
		penalty := flag.penalty
		src := flagSources(flag.match)
		title := fmt.Sprintf("%s flagged the primary exit for %s", src, flag.label)
		add(types.ScanFinding{ID: flag.id, Category: "reputation", Severity: flag.severity, Penalty: penalty, TitleSimple: title, TitleTech: title})
	}
	if len(info.KnownFlags) < 5 {
		add(types.ScanFinding{
			ID: "rep-incomplete", Category: "reputation", Severity: types.SeverityWarn,
			TitleSimple: "Primary exit reputation is incomplete", TitleTech: "Incomplete reputation coverage",
			DetailSimple: fmt.Sprintf("The lookup provided %d of 5 flags.", len(info.KnownFlags)),
			DetailTech:   fmt.Sprintf("Known flags: %s. Geolocation source: %s.", strings.Join(info.KnownFlags, ", "), info.GeoSource),
		})
	}

	// 4. System DNS leak check (host OS resolver)
	if report.Leaks.DNSChecked && report.Leaks.DNSResolverIP != "" {
		dnsLabel := firstNonEmpty(report.Leaks.DNSOrg, report.Leaks.DNSResolverIP)
		switch {
		case !report.Leaks.DNSAnycast && report.Leaks.DNSCountry == "RU" && report.PrimaryCountry != "" && report.PrimaryCountry != "RU":
			add(types.ScanFinding{
				ID:           "system-dns-ru-leak",
				Category:     "dns",
				Severity:     types.SeverityBad,
				Penalty:      10,
				TitleSimple:  "System DNS queries leak to Russia",
				DetailSimple: fmt.Sprintf("Your DNS lookups are resolved by %s (%s) in Russia instead of the VPN tunnel.", dnsLabel, report.Leaks.DNSResolverIP),
				TitleTech:    fmt.Sprintf("OS DNS leak to RU (%s / %s)", dnsLabel, report.Leaks.DNSResolverIP),
				DetailTech:   "Observed via live OS wildcard DNS probe. Reconnect VaultNet System VPN so macOS DNS routes through utun99 DoH.",
				ActionHint:   "Enable 'Use tunnel DNS for direct sites' and reconnect System VPN.",
			})
		case !report.Leaks.DNSAnycast && report.Leaks.DNSCountry != "" && report.PrimaryCountry != "" && report.Leaks.DNSCountry != report.PrimaryCountry:
			add(types.ScanFinding{
				ID:           "system-dns-country",
				Category:     "dns",
				Severity:     types.SeverityWarn,
				Penalty:      5,
				TitleSimple:  fmt.Sprintf("System DNS resolver is in %s (exit is %s)", report.Leaks.DNSCountry, report.PrimaryCountry),
				DetailSimple: fmt.Sprintf("DNS is resolved by %s (%s).", dnsLabel, report.Leaks.DNSResolverIP),
				TitleTech:    fmt.Sprintf("DNS country mismatch: %s (%s) vs exit %s", report.Leaks.DNSCountry, report.Leaks.DNSResolverIP, report.PrimaryCountry),
				DetailTech:   "Non-anycast resolver country differs from observed exit country.",
			})
		default:
			detail := fmt.Sprintf("Resolved by %s (%s)", dnsLabel, report.Leaks.DNSResolverIP)
			if report.Leaks.DNSAnycast {
				detail += " · anycast over tunnel"
			} else if report.Leaks.DNSCountry != "" {
				detail += " · " + report.Leaks.DNSCountry
			}
			add(types.ScanFinding{
				ID:           "system-dns-ok",
				Category:     "dns",
				Severity:     types.SeverityOK,
				Penalty:      0,
				TitleSimple:  "System DNS does not leak",
				DetailSimple: detail + ".",
				TitleTech:    "OS DNS clean (" + dnsLabel + ")",
				DetailTech:   detail + ".",
			})
		}
	}

	// 5. WebRTC / UDP STUN check (host UDP path)
	if report.Leaks.WebRTCChecked {
		switch {
		case report.Leaks.WebRTCBlocked || report.Leaks.WebRTCIP == "":
			add(types.ScanFinding{
				ID:           "webrtc-stun-ok",
				Category:     "webrtc",
				Severity:     types.SeverityOK,
				Penalty:      0,
				TitleSimple:  "WebRTC STUN blocked — no UDP IP leak",
				DetailSimple: "UDP probes to Cloudflare & Google STUN servers did not expose an external address.",
				TitleTech:    "UDP STUN (3478/19302) blocked",
				DetailTech:   "No reflexive IP returned by STUN Binding requests.",
			})
		case report.Leaks.WebRTCIP == report.PrimaryIP:
			add(types.ScanFinding{
				ID:           "webrtc-stun-match",
				Category:     "webrtc",
				Severity:     types.SeverityOK,
				Penalty:      0,
				TitleSimple:  "WebRTC STUN matches VPN exit",
				DetailSimple: fmt.Sprintf("STUN observed %s — same as the primary exit.", report.Leaks.WebRTCIP),
				TitleTech:    "UDP STUN matches primary exit (" + report.Leaks.WebRTCIP + ")",
				DetailTech:   "No secondary IP leaked over UDP STUN.",
			})
		case report.Leaks.WebRTCCountry == "RU" || (report.PrimaryCountry != "" && report.Leaks.WebRTCCountry != "" && report.Leaks.WebRTCCountry != report.PrimaryCountry):
			add(types.ScanFinding{
				ID:           "webrtc-stun-country-leak",
				Category:     "webrtc",
				Severity:     types.SeverityBad,
				Penalty:      15,
				TitleSimple:  "WebRTC STUN leaks another country",
				DetailSimple: fmt.Sprintf("UDP STUN exposed %s (%s), which differs from your exit (%s).", report.Leaks.WebRTCIP, firstNonEmpty(report.Leaks.WebRTCCountry, "unknown"), report.PrimaryCountry),
				TitleTech:    fmt.Sprintf("UDP STUN country leak: %s (%s) vs exit %s", report.Leaks.WebRTCIP, report.Leaks.WebRTCCountry, report.PrimaryCountry),
				DetailTech:   "Enable Block QUIC & WebRTC STUN rule pack and reconnect System VPN.",
				ActionHint:   "Enable the 'Block QUIC & WebRTC STUN' pack in Routing & Rules.",
			})
		default:
			add(types.ScanFinding{
				ID:           "webrtc-stun-extra-ip",
				Category:     "webrtc",
				Severity:     types.SeverityWarn,
				Penalty:      5,
				TitleSimple:  "WebRTC STUN exposes an extra address",
				DetailSimple: fmt.Sprintf("UDP STUN reported %s, which differs from the primary HTTP exit (%s).", report.Leaks.WebRTCIP, report.PrimaryIP),
				TitleTech:    fmt.Sprintf("UDP STUN secondary IP: %s (primary=%s)", report.Leaks.WebRTCIP, report.PrimaryIP),
				DetailTech:   "Enable Block QUIC & WebRTC STUN rule pack so browsers cannot see a secondary WARP/UDP IP.",
				ActionHint:   "Enable 'Block QUIC & WebRTC STUN' and reconnect System VPN.",
			})
		}
	}

	ipv6 := "No IPv6 exit address observed"
	if report.Leaks.IPv6Reachable {
		ipv6 = "An IPv6 exit address was observed"
	}
	add(types.ScanFinding{
		ID: "ipv6-observation", Category: "ipv6", Severity: types.SeverityInfo,
		TitleSimple: ipv6, TitleTech: ipv6, DetailSimple: "Based on the scanner's HTTP probes.",
		DetailTech: "The probes do not establish which route the traffic took.",
	})
	// 6. Clock drift
	if report.Leaks.ClockChecked {
		absDrift := report.Leaks.ClockDriftMs
		if absDrift < 0 {
			absDrift = -absDrift
		}
		if absDrift > 1500 {
			add(types.ScanFinding{
				ID:           "clock-drift",
				Category:     "clock",
				Severity:     types.SeverityWarn,
				Penalty:      5,
				TitleSimple:  fmt.Sprintf("System clock drift is %.1fs", float64(absDrift)/1000),
				DetailSimple: "Clock skew breaks VLESS-REALITY handshakes, 2FA, and anti-fraud checks.",
				TitleTech:    fmt.Sprintf("Clock drift %d ms vs Cloudflare HTTP Date header", report.Leaks.ClockDriftMs),
				DetailTech:   "Threshold: < 500 ms recommended (1500 ms tolerance for HTTP Date 1s granularity).",
				ActionHint:   "Enable macOS automatic time sync (sntp).",
			})
		}
	}

	// 7. Timezone mismatch
	if report.Leaks.TimezoneMatch != nil && !*report.Leaks.TimezoneMatch {
		pen := 5
		if opts.Target == "host" {
			// Informational on daily-driver host OS; enforced inside Safeboxes & AGY Cages.
			pen = 0
		}
		add(types.ScanFinding{
			ID:           "tz-mismatch",
			Category:     "env",
			Severity:     types.SeverityInfo,
			Penalty:      pen,
			TitleSimple:  fmt.Sprintf("Timezone (%s) differs from exit country (%s)", report.Leaks.LocalTimezone, report.PrimaryCountry),
			DetailSimple: "Apps and browsers launched while System VPN is connected get the exit region's timezone automatically; restart already-open browsers to apply.",
			TitleTech:    fmt.Sprintf("Local TZ=%s vs Exit country=%s", report.Leaks.LocalTimezone, report.PrimaryCountry),
			DetailTech:   "Safebox launcher sets TZ/LC_ALL automatically per vault.",
			ActionHint:   "Reconnect System VPN, then restart your browser.",
		})
	}

	// 8. Exit Anchor drift (for Safebox)
	if report.Leaks.AnchorMatched != nil && !*report.Leaks.AnchorMatched {
		add(types.ScanFinding{
			ID:           "anchor-drift",
			Category:     "anchor",
			Severity:     types.SeverityBad,
			Penalty:      35,
			TitleSimple:  "Safebox exit IP drifted from pinned anchor",
			DetailSimple: fmt.Sprintf("Expected %s, observed %s.", report.Leaks.AnchorExpectedIP, report.PrimaryIP),
			TitleTech:    fmt.Sprintf("Exit anchor mismatch: expected=%s actual=%s", report.Leaks.AnchorExpectedIP, report.PrimaryIP),
			DetailTech:   "EgressGate static anchor policy triggered.",
			ActionHint:   "Verify your VPS/node and explicitly re-pin the anchor only if the IP change was intentional.",
		})
	}

	if score < 0 {
		score = 0
	}
	grade := "ok"
	if score < 85 || !report.Leaks.ClockChecked || report.PrimaryCountry == "" {
		grade = "warn"
	}
	for _, finding := range findings {
		if finding.Severity == types.SeverityBad {
			grade = "bad"
			break
		}
		if finding.Severity == types.SeverityWarn {
			grade = "warn"
		}
	}
	return score, grade, findings
}

func scanLimitations() []string {
	return []string{
		"VaultNet starts at 100 and subtracts penalties from HTTP trace, multi-provider IP reputation + DNSBL, host system DNS, and host UDP STUN findings.",
		"Cloudflare traces report the address seen by each responding endpoint. Region checks use those locations and a country list. Service login and account access are outside the scan.",
		"Google DoH TXT reports the resolver or EDNS client subnet seen by Google. Host scans also run an OS wildcard DNS probe and a UDP STUN probe.",
		"Browser-specific overrides (such as browser-internal Secure DNS, extensions, or full WebRTC JS ICE candidate gathering) are outside this CLI scan.",
		"An unobserved IPv6 address may reflect the tested route or endpoint. A reported address does not establish a bypass.",
	}
}

var (
	addressInText = regexp.MustCompile(`[0-9A-Fa-f:.]+(?:%[0-9A-Za-z_-]+)?`)
	ipv4InText    = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}`)
)

// FormatMarkdown formats the scan for sharing.
func FormatMarkdown(report types.ScanReport, hideIP bool) string {
	var b strings.Builder
	b.WriteString("# VaultNet HTTP Scan\n\n")
	current := report.MethodVersion == 2
	if current {
		fmt.Fprintf(&b, "**Probe score: %d/100** (100 minus deductions, minimum 0)\n\n", report.Score)
		partial := report.PrimaryCountry == "" || !report.Leaks.ClockChecked || len(report.IPIntel[report.PrimaryIP].KnownFlags) < 5
		for _, svc := range report.Services {
			partial = partial || svc.Error != "" || (svc.ProbeType == "cf_trace" && svc.IP == "")
		}
		if partial {
			b.WriteString("**Partial results.** Some observations or reputation flags are unavailable.\n\n")
		}
	} else {
		b.WriteString("This report uses an older method. Run the scan again for a current score and findings.\n\n")
	}
	fmt.Fprintf(&b, "- **Target:** %s\n", report.TargetLabel)
	fmt.Fprintf(&b, "- **Completed:** %s (%d ms)\n", report.CompletedAt.UTC().Format("2006-01-02 15:04:05 UTC"), report.DurationMs)
	if current {
		if report.PrimaryIP != "" {
			fmt.Fprintf(&b, "- **Primary trace address:** `%s` (%s)\n", report.PrimaryIP, report.PrimaryCountry)
			info := report.IPIntel[report.PrimaryIP]
			fmt.Fprintf(&b, "- **IP metadata:** geo from %s. Reputation flags from %s (%d/5 available).\n", info.GeoSource, info.Source, len(info.KnownFlags))
		}
		fmt.Fprintf(&b, "- **Unique trace addresses:** %d\n\n", report.MultiIP.UniqueCount)
		b.WriteString("## Findings\n")
		for _, f := range report.Findings {
			points := ""
			if f.Penalty > 0 {
				points = fmt.Sprintf(" (−%d)", f.Penalty)
			}
			fmt.Fprintf(&b, "- **%s%s**. %s\n", f.TitleSimple, points, f.DetailSimple)
		}
	}
	b.WriteString("\n## Probe Results\n\n")
	b.WriteString("| Probe | Trace address | Country | Result | RTT |\n|---|---|---|---|---|\n")
	for _, svc := range report.Services {
		ip, country := svc.IP, svc.Country
		name := svc.Name
		result := fmt.Sprintf("HTTP %d", svc.HTTPStatus)
		switch {
		case svc.Error != "":
			result = svc.Error
		case svc.HTTPStatus == 0:
			result = "No HTTP response recorded"
		}
		switch {
		case svc.ProbeType == "google_dns_txt" || svc.Key == "google-gemini" || svc.EDNSSubnet != "":
			name, ip, country = "Google DoH (TXT)", "", ""
			if current && svc.DoHResolverIP != "" {
				result += " · resolver " + svc.DoHResolverIP
			}
			if current && svc.EDNSSubnet != "" {
				result += " · EDNS client subnet " + svc.EDNSSubnet
			}
		case svc.Category == "control_ru":
			name, ip, country = "Yandex (HTTP Control)", "", ""
		case ip == "":
			result += " · No trace address"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d ms |\n", name, ip, country, result, svc.RTTMs)
	}
	b.WriteString("\n## Scope\n")
	for _, limitation := range scanLimitations() {
		fmt.Fprintf(&b, "- %s\n", limitation)
	}
	output := redact.Text(b.String())
	if hideIP {
		output = addressInText.ReplaceAllStringFunc(output, func(candidate string) string {
			raw := strings.TrimRight(candidate, ".")
			if addr, err := netip.ParseAddr(raw); err == nil {
				return redact.MaskIP(addr.Unmap().String()) + strings.TrimPrefix(candidate, raw)
			}
			// A label ending in a colon can be adjacent to an IPv6 literal.
			if _, suffix, ok := strings.Cut(raw, ":"); ok {
				if addr, err := netip.ParseAddr(suffix); err == nil && addr.Is6() {
					return redact.MaskIP(addr.Unmap().String()) + strings.TrimPrefix(candidate, raw)
				}
			}
			// A transport port or adjacent label may prevent parsing the whole token.
			return ipv4InText.ReplaceAllStringFunc(candidate, func(ip string) string {
				if _, err := netip.ParseAddr(ip); err == nil {
					return redact.MaskIP(ip)
				}
				return ip
			})
		})
	}
	return output
}

func collectUniqueServiceIPs(services []types.ServiceProbeResult) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, 4)
	for _, svc := range services {
		if !observedExit(svc) || seen[svc.IP] {
			continue
		}
		seen[svc.IP] = true
		out = append(out, svc.IP)
	}
	sort.Strings(out)
	return out
}

func selectPrimaryExit(services []types.ServiceProbeResult, intel map[string]types.IPIntel) (string, string) {
	counts := make(map[string]int)
	countryByIP := make(map[string]string)
	for _, svc := range services {
		if !observedExit(svc) {
			continue
		}
		counts[svc.IP]++
		if svc.Country != "" {
			countryByIP[svc.IP] = svc.Country
		} else if info, ok := intel[svc.IP]; ok && info.Country != "" {
			countryByIP[svc.IP] = info.Country
		}
	}
	bestIP := ""
	bestN := -1
	for ip, n := range counts {
		if n > bestN || (n == bestN && ip < bestIP) {
			bestN = n
			bestIP = ip
		}
	}
	return bestIP, countryByIP[bestIP]
}

func ipVersion(raw string) int {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	if addr.Is4() {
		return 4
	}
	return 6
}

func detectLocalTimezone() string {
	if tz := os.Getenv("TZ"); tz != "" {
		return tz
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		if _, after, ok := strings.Cut(target, "zoneinfo/"); ok {
			return filepath.Clean(after)
		}
	}
	name, _ := time.Now().Zone()
	return name
}

func detectLocalLocale() string {
	for _, k := range []string{"LC_ALL", "LANG"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "C"
}

func shortErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "context deadline exceeded") || strings.Contains(s, "Client.Timeout"):
		return "timeout"
	case strings.Contains(s, "connection refused"):
		return "connection refused"
	case strings.Contains(s, "no such host"):
		return "DNS not found"
	case strings.Contains(s, "EOF"):
		return "connection reset (EOF)"
	default:
		if len(s) > 72 {
			return s[:72] + "…"
		}
		return s
	}
}

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// ProbeFastExit verifies proxy/sidecar egress in ~250-400ms via Cloudflare /cdn-cgi/trace
// using a single sequential probe first (1.1.1.1 IPv4 literal = zero DNS detour = 1 single upstream connection)
// so rapid protocol switches never trigger VPS anti-scanner or ISP/TSPU connection-burst limits.
func ProbeFastExit(ctx context.Context, proxyURL string) (ip, country string, err error) {
	return ProbeFastExitPreferIPv6(ctx, proxyURL, false)
}

// ProbeFastExitPreferIPv6 resolves the exit IP/country through proxyURL, probing domain endpoints
// first when preferIPv6 is enabled so dual-stack IPv6 exits report their real IPv6 address.
func ProbeFastExitPreferIPv6(ctx context.Context, proxyURL string, preferIPv6 bool) (ip, country string, err error) {
	client, cErr := buildHTTPClient(proxyURL, 5*time.Second, "")
	if cErr != nil {
		return "", "", cErr
	}
	endpoints := []string{
		"https://1.1.1.1/cdn-cgi/trace",
		"https://1.0.0.1/cdn-cgi/trace",
		"https://chatgpt.com/cdn-cgi/trace",
	}
	if preferIPv6 {
		endpoints = []string{
			"https://www.cloudflare.com/cdn-cgi/trace",
			"https://chatgpt.com/cdn-cgi/trace",
			"https://1.1.1.1/cdn-cgi/trace",
		}
	}

	var lastErr error
	for idx, rawURL := range endpoints {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if idx > 0 {
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(180 * time.Millisecond):
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, rErr := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if rErr != nil {
			cancel()
			lastErr = rErr
			continue
		}
		req.Header.Set("User-Agent", "curl/8.7.1")
		resp, dErr := client.Do(req)
		if dErr != nil {
			cancel()
			lastErr = fmt.Errorf("%s", shortErr(dErr))
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()

		var obsIP, obsCC string
		for _, line := range strings.Split(string(body), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "ip":
				if addr, ok := traceAddress(strings.TrimSpace(v)); ok {
					obsIP = addr.String()
				}
			case "loc":
				obsCC = strings.ToUpper(strings.TrimSpace(v))
			}
		}
		if resp.StatusCode == http.StatusOK && obsIP != "" {
			return obsIP, obsCC, nil
		}
		lastErr = fmt.Errorf("HTTP %d without trace IP", resp.StatusCode)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no exit IP observed through proxy")
	}
	return "", "", lastErr
}
