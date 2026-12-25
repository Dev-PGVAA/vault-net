package channeltest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"vaultnet/internal/scanner"
	"vaultnet/internal/types"
)

// BatchTarget describes one proxy target inside a concurrent batch benchmark.
type BatchTarget struct {
	NodeID      string
	NodeName    string
	Protocol    types.NodeProtocol
	Country     string
	ProxyURL    string
	TargetLabel string
}

// RunBatch benchmarks multiple proxy targets concurrently with bounded parallelism.
func RunBatch(ctx context.Context, targets []BatchTarget, concurrency, sampleCount int) []types.ChannelBatchItem {
	if concurrency <= 0 {
		concurrency = 3
	}
	if sampleCount <= 0 {
		sampleCount = 8
	}
	results := make([]types.ChannelBatchItem, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t BatchTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			item := types.ChannelBatchItem{
				NodeID:   t.NodeID,
				NodeName: t.NodeName,
				Protocol: t.Protocol,
				Country:  t.Country,
			}
			bCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			rep, err := Run(bCtx, Options{
				Target:       "node:" + t.NodeID,
				TargetLabel:  firstNonEmpty(t.TargetLabel, t.NodeName),
				ProxyURL:     t.ProxyURL,
				SampleCount:  sampleCount,
				IncludeSpeed: false,
				Timeout:      6 * time.Second,
			})
			cancel()
			if err != nil {
				item.Error = err.Error()
			} else {
				cp := rep
				item.Report = &cp
			}
			results[idx] = item
		}(i, tgt)
	}
	wg.Wait()
	return results
}

// Options controls a Channel Quality Benchmark ("Test Канала").
type Options struct {
	Target       string // "host" or "vault:<id>" or "node:<id>"
	TargetLabel  string
	ProxyURL     string
	SampleCount  int  // default 24 (max 64 for dot-matrix pulse)
	IncludeSpeed bool // on-demand download/upload Mbps test
	Timeout      time.Duration
	OnProgress   func(ProgressEvent)
}

// ProgressEvent streams live benchmark updates over SSE or CLI.
type ProgressEvent struct {
	Stage        string               `json:"stage"` // "stages", "burst", "pq_tls", "sse", "speed", "done"
	Done         int                  `json:"done"`
	Total        int                  `json:"total"`
	Message      string               `json:"message"`
	Sample       *types.ChannelSample `json:"sample,omitempty"`
	SpeedPoint   *types.SpeedPoint    `json:"speed_point,omitempty"`
	DownloadMbps float64              `json:"download_mbps,omitempty"`
	UploadMbps   float64              `json:"upload_mbps,omitempty"`
}

// Run executes stage latency, RTT/jitter/loss burst, PQ-TLS EOF check, streaming stability check,
// and optional Download/Upload throughput measurement.
func Run(ctx context.Context, opts Options) (types.ChannelTestReport, error) {
	started := time.Now().UTC()
	if opts.Target == "" {
		opts.Target = "host"
	}
	if opts.TargetLabel == "" {
		opts.TargetLabel = "Host System (Current Network)"
	}
	if opts.SampleCount <= 0 {
		opts.SampleCount = 24
	}
	if opts.SampleCount > 64 {
		opts.SampleCount = 64
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}

	report := types.ChannelTestReport{
		ID:          newID(),
		Target:      opts.Target,
		TargetLabel: opts.TargetLabel,
		StartedAt:   started,
		Samples:     make([]types.ChannelSample, 0, opts.SampleCount),
	}

	emit := func(ev ProgressEvent) {
		if opts.OnProgress != nil {
			opts.OnProgress(ev)
		}
	}

	// 1. Stage timing breakdown (DNS -> TCP -> TLS -> TTFB)
	emit(ProgressEvent{Stage: "stages", Done: 0, Total: 1, Message: "Measuring DNS, TCP, TLS 1.3, and HTTP/2 TTFB"})
	stages, exitIP, exitCountry := probeStages(ctx, opts.ProxyURL, opts.Timeout)
	report.Stages = stages
	report.ExitIP = exitIP
	report.ExitCountry = exitCountry

	// 2. Burst stability probe (RTT, P95, Jitter, Loss)
	burstClient, err := buildClient(opts.ProxyURL, opts.Timeout, false, false)
	if err != nil {
		return report, err
	}
	defer burstClient.CloseIdleConnections()
	var okRTTs []int64
	for i := 1; i <= opts.SampleCount; i++ {
		if ctx.Err() != nil {
			break
		}
		sample := probeOneRTT(ctx, burstClient, i)
		report.Samples = append(report.Samples, sample)
		if sample.OK {
			okRTTs = append(okRTTs, sample.RTTMs)
		}
		emit(ProgressEvent{
			Stage:   "burst",
			Done:    i,
			Total:   opts.SampleCount,
			Message: fmt.Sprintf("Stability burst %d/%d (%d ms)", i, opts.SampleCount, sample.RTTMs),
			Sample:  &sample,
		})
	}
	report.MinRTTMs, report.MedianRTTMs, report.P95RTTMs, report.MaxRTTMs, report.AvgRTTMs, report.JitterMs, report.LossPct = ComputeFullStats(report.Samples)

	// 3. Post-Quantum TLS (X25519MLKEM768) large ClientHello EOF check
	emit(ProgressEvent{Stage: "pq_tls", Done: 0, Total: 1, Message: "Testing Post-Quantum TLS ClientHello (ML-KEM)"})
	pqOK, pqErr := probePostQuantumTLS(ctx, opts.ProxyURL, opts.Timeout)
	report.PQTLSOK = pqOK
	report.PQTLSError = pqErr
	if !pqOK && len(okRTTs) > 0 && strings.Contains(strings.ToLower(pqErr), "eof") {
		report.RecommendSplit = true
	}

	// 4. Chunked AI SSE-style stream hold probe
	emit(ProgressEvent{Stage: "sse", Done: 0, Total: 1, Message: "Checking chunked streaming stability"})
	sseOK, sseMs, sseErr := probeStreamStability(ctx, opts.ProxyURL, opts.Timeout)
	report.SSEStreamOK = sseOK
	report.SSEStreamMs = sseMs
	report.SSEStreamError = sseErr

	// 5. Optional On-Demand Speed Test (Download 10MB + Upload 4MB via Cloudflare speed)
	if opts.IncludeSpeed {
		emit(ProgressEvent{Stage: "speed", Done: 0, Total: 2, Message: "Measuring download speed (10 MB)…"})
		dl, dlBytes, dlMs, dlPts, errDL := measureDownloadMbps(ctx, opts.ProxyURL, func(pt types.SpeedPoint) {
			emit(ProgressEvent{
				Stage:        "speed",
				Done:         0,
				Total:        2,
				Message:      fmt.Sprintf("Downloading… %.1f Mbps", pt.Mbps),
				SpeedPoint:   &pt,
				DownloadMbps: pt.Mbps,
			})
		})
		if errDL == nil {
			report.DownloadMbps = round1(dl)
			report.DownloadBytes = dlBytes
			report.DownloadMs = dlMs
			report.SpeedSamples = append(report.SpeedSamples, dlPts...)
		}
		emit(ProgressEvent{
			Stage:        "speed",
			Done:         1,
			Total:        2,
			Message:      "Measuring upload speed (4 MB)…",
			DownloadMbps: report.DownloadMbps,
		})
		ul, ulBytes, ulMs, ulPts, errUL := measureUploadMbps(ctx, opts.ProxyURL, func(pt types.SpeedPoint) {
			emit(ProgressEvent{
				Stage:        "speed",
				Done:         1,
				Total:        2,
				Message:      fmt.Sprintf("Uploading… %.1f Mbps", pt.Mbps),
				SpeedPoint:   &pt,
				DownloadMbps: report.DownloadMbps,
				UploadMbps:   pt.Mbps,
			})
		})
		if errUL == nil {
			report.UploadMbps = round1(ul)
			report.UploadBytes = ulBytes
			report.UploadMs = ulMs
			report.SpeedSamples = append(report.SpeedSamples, ulPts...)
		}
		report.SpeedTested = errDL == nil || errUL == nil
		if errDL != nil && errUL != nil {
			report.SpeedError = fmt.Sprintf("download: %v; upload: %v", errDL, errUL)
		} else if errDL != nil {
			report.SpeedError = fmt.Sprintf("download: %v", errDL)
		} else if errUL != nil {
			report.SpeedError = fmt.Sprintf("upload: %v", errUL)
		}
	}

	// Verdict synthesis
	report.Verdict, report.SummarySimple, report.SummaryTech = evaluateVerdict(report)
	report.CompletedAt = time.Now().UTC()
	report.DurationMs = report.CompletedAt.Sub(started).Milliseconds()

	emit(ProgressEvent{Stage: "done", Done: 1, Total: 1, Message: "Channel benchmark complete"})
	return report, nil
}

// ComputeStats calculates median RTT, P95 RTT, mean jitter, and packet loss percentage.
func ComputeStats(samples []types.ChannelSample) (medianMs, p95Ms int64, jitterMs, lossPct float64) {
	_, medianMs, p95Ms, _, _, jitterMs, lossPct = ComputeFullStats(samples)
	return medianMs, p95Ms, jitterMs, lossPct
}

// ComputeFullStats calculates min, median, P95, max, average RTT, mean jitter, and packet loss percentage.
func ComputeFullStats(samples []types.ChannelSample) (minMs, medianMs, p95Ms, maxMs int64, avgMs, jitterMs, lossPct float64) {
	if len(samples) == 0 {
		return 0, 0, 0, 0, 0, 0, 100
	}
	var okRTTs []int64
	var diffs []float64
	var sumRTT int64
	prevOK := false
	var prevRTT int64

	for _, s := range samples {
		if !s.OK {
			prevOK = false
			continue
		}
		okRTTs = append(okRTTs, s.RTTMs)
		sumRTT += s.RTTMs
		if prevOK {
			diffs = append(diffs, math.Abs(float64(s.RTTMs-prevRTT)))
		}
		prevOK = true
		prevRTT = s.RTTMs
	}

	lossPct = round1(float64(len(samples)-len(okRTTs)) * 100 / float64(len(samples)))
	if len(okRTTs) == 0 {
		return 0, 0, 0, 0, 0, 0, lossPct
	}

	sorted := append([]int64(nil), okRTTs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	minMs = sorted[0]
	maxMs = sorted[len(sorted)-1]
	medianMs = sorted[len(sorted)/2]
	avgMs = round1(float64(sumRTT) / float64(len(okRTTs)))
	p95Idx := int(math.Ceil(float64(len(sorted))*0.95)) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(sorted) {
		p95Idx = len(sorted) - 1
	}
	p95Ms = sorted[p95Idx]

	if len(diffs) > 0 {
		sum := 0.0
		for _, d := range diffs {
			sum += d
		}
		jitterMs = round1(sum / float64(len(diffs)))
	}
	return minMs, medianMs, p95Ms, maxMs, avgMs, jitterMs, lossPct
}

func probeStages(ctx context.Context, proxyURL string, timeout time.Duration) (types.ChannelStageTiming, string, string) {
	var timing types.ChannelStageTiming
	client, err := buildClient(proxyURL, timeout, true, false)
	if err != nil {
		timing.FailureCode = "CLIENT_INIT_FAILED"
		timing.Error = err.Error()
		return timing, "", ""
	}

	var dnsStart, connStart, tlsStart, gotConn time.Time
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone: func(httptrace.DNSDoneInfo) {
			if !dnsStart.IsZero() {
				timing.DNSMs = time.Since(dnsStart).Milliseconds()
			}
		},
		ConnectStart: func(_, _ string) { connStart = time.Now() },
		ConnectDone: func(_, _ string, _ error) {
			if !connStart.IsZero() {
				timing.TCPMs = time.Since(connStart).Milliseconds()
			}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(cs tls.ConnectionState, _ error) {
			if !tlsStart.IsZero() {
				timing.TLSMs = time.Since(tlsStart).Milliseconds()
			}
			switch cs.Version {
			case tls.VersionTLS13:
				timing.TLSVersion = "TLS 1.3"
			case tls.VersionTLS12:
				timing.TLSVersion = "TLS 1.2"
			}
		},
		GotConn: func(httptrace.GotConnInfo) { gotConn = time.Now() },
		GotFirstResponseByte: func() {
			if !gotConn.IsZero() {
				timing.TTFBMs = time.Since(gotConn).Milliseconds()
			}
		},
	}

	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	t0 := time.Now()
	resp, err := client.Do(req)
	timing.TotalMs = time.Since(t0).Milliseconds()
	if err != nil {
		timing.FailureCode = ClassifyFailureCode(err)
		timing.Error = err.Error()
		return timing, "", ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	kv := scanner.ParseCFTrace(string(body))
	return timing, kv["ip"], strings.ToUpper(kv["loc"])
}

func probeOneRTT(ctx context.Context, client *http.Client, seq int) types.ChannelSample {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://cp.cloudflare.com/generate_204", nil)
	t0 := time.Now()
	resp, err := client.Do(req)
	rtt := time.Since(t0).Milliseconds()
	if err != nil {
		return types.ChannelSample{Seq: seq, RTTMs: rtt, OK: false, Error: ClassifyFailureCode(err)}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return types.ChannelSample{Seq: seq, RTTMs: rtt, OK: resp.StatusCode >= 200 && resp.StatusCode < 400}
}

func probePostQuantumTLS(ctx context.Context, proxyURL string, timeout time.Duration) (bool, string) {
	client, err := buildClient(proxyURL, timeout, true, true)
	if err != nil {
		return false, err.Error()
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK, ""
}

func probeStreamStability(ctx context.Context, proxyURL string, timeout time.Duration) (bool, int64, string) {
	client, err := buildClient(proxyURL, timeout+10*time.Second, true, false)
	if err != nil {
		return false, 0, err.Error()
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=524288", nil)
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return false, time.Since(t0).Milliseconds(), ClassifyFailureCode(err)
	}
	defer resp.Body.Close()

	// Sustained chunked read across ~2 seconds to mimic an AI SSE token stream and catch mid-stream resets.
	buf := make([]byte, 32*1024)
	var total int64
	chunks := 0
	for total < 524288 {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			chunks++
			// Pace reads softly up to 2.2s total so the TCP/TLS stream stays open across multiple intervals.
			if chunks <= 8 && time.Since(t0) < 2200*time.Millisecond {
				select {
				case <-ctx.Done():
					return false, time.Since(t0).Milliseconds(), "cancelled"
				case <-time.After(180 * time.Millisecond):
				}
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			return false, time.Since(t0).Milliseconds(), ClassifyFailureCode(rErr)
		}
	}
	elapsed := time.Since(t0).Milliseconds()
	if total < 65536 {
		return false, elapsed, "stream truncated or reset"
	}
	return true, elapsed, ""
}

func measureDownloadMbps(ctx context.Context, proxyURL string, onPoint func(types.SpeedPoint)) (float64, int64, int64, []types.SpeedPoint, error) {
	client, err := buildClient(proxyURL, 25*time.Second, true, false)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	dlCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(dlCtx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=10485760", nil)
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, 0, 0, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	t0 := time.Now()
	lastEmit := t0
	buf := make([]byte, 64*1024)
	var total int64
	var pts []types.SpeedPoint
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			now := time.Now()
			if now.Sub(lastEmit) >= 150*time.Millisecond {
				secs := now.Sub(t0).Seconds()
				if secs > 0 {
					pt := types.SpeedPoint{
						Phase:     "download",
						ElapsedMs: now.Sub(t0).Milliseconds(),
						Mbps:      round1((float64(total) * 8) / (secs * 1_000_000)),
						Bytes:     total,
					}
					pts = append(pts, pt)
					if onPoint != nil {
						onPoint(pt)
					}
				}
				lastEmit = now
			}
			// On slower links, finish cleanly after 8s once >= 1 MB received so we still report accurate throughput.
			if now.Sub(t0) >= 8*time.Second && total >= 1<<20 {
				break
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			if total >= 512<<10 {
				break
			}
			return 0, total, time.Since(t0).Milliseconds(), pts, rErr
		}
	}
	elapsed := time.Since(t0)
	secs := elapsed.Seconds()
	if secs <= 0 || total == 0 {
		return 0, 0, 0, pts, fmt.Errorf("download failed")
	}
	finalMbps := (float64(total) * 8) / (secs * 1_000_000)
	finalPt := types.SpeedPoint{
		Phase:     "download",
		ElapsedMs: elapsed.Milliseconds(),
		Mbps:      round1(finalMbps),
		Bytes:     total,
	}
	pts = append(pts, finalPt)
	if onPoint != nil {
		onPoint(finalPt)
	}
	return finalMbps, total, elapsed.Milliseconds(), pts, nil
}

type progressReader struct {
	r        io.Reader
	started  time.Time
	lastEmit time.Time
	sent     int64
	pts      *[]types.SpeedPoint
	onPoint  func(types.SpeedPoint)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		if p.started.IsZero() {
			p.started = time.Now()
			p.lastEmit = p.started
		}
		p.sent += int64(n)
		now := time.Now()
		if now.Sub(p.lastEmit) >= 150*time.Millisecond {
			secs := now.Sub(p.started).Seconds()
			if secs > 0 {
				pt := types.SpeedPoint{
					Phase:     "upload",
					ElapsedMs: now.Sub(p.started).Milliseconds(),
					Mbps:      round1((float64(p.sent) * 8) / (secs * 1_000_000)),
					Bytes:     p.sent,
				}
				*p.pts = append(*p.pts, pt)
				if p.onPoint != nil {
					p.onPoint(pt)
				}
			}
			p.lastEmit = now
		}
	}
	return n, err
}

func measureUploadMbps(ctx context.Context, proxyURL string, onPoint func(types.SpeedPoint)) (float64, int64, int64, []types.SpeedPoint, error) {
	client, err := buildClient(proxyURL, 25*time.Second, true, false)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	ulCtx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()

	const uploadSize = 4 * 1024 * 1024
	payload := bytes.Repeat([]byte("V"), uploadSize)
	var pts []types.SpeedPoint
	pr := &progressReader{
		r:       bytes.NewReader(payload),
		pts:     &pts,
		onPoint: onPoint,
	}
	req, _ := http.NewRequestWithContext(ulCtx, http.MethodPost, "https://speed.cloudflare.com/__up", pr)
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, pr.sent, time.Since(t0).Milliseconds(), pts, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, pr.sent, time.Since(t0).Milliseconds(), pts, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	elapsed := time.Since(t0)
	secs := elapsed.Seconds()
	if secs <= 0 {
		return 0, 0, 0, pts, fmt.Errorf("upload failed")
	}
	finalMbps := (float64(len(payload)) * 8) / (secs * 1_000_000)
	finalPt := types.SpeedPoint{
		Phase:     "upload",
		ElapsedMs: elapsed.Milliseconds(),
		Mbps:      round1(finalMbps),
		Bytes:     int64(len(payload)),
	}
	pts = append(pts, finalPt)
	if onPoint != nil {
		onPoint(finalPt)
	}
	return finalMbps, int64(len(payload)), elapsed.Milliseconds(), pts, nil
}

// ClassifyFailureCode maps transport errors into actionable diagnostic codes.
func ClassifyFailureCode(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "eof"):
		return "TLS_EOF_PQ_CLIENTHELLO"
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		return "TIMEOUT"
	case strings.Contains(s, "connection refused"):
		return "CONN_REFUSED"
	case strings.Contains(s, "no such host"):
		return "DNS_FAILED"
	case strings.Contains(s, "auth") || strings.Contains(s, "407"):
		return "AUTH_FAILED"
	case strings.Contains(s, "certificate") || strings.Contains(s, "tls"):
		return "TLS_HANDSHAKE_FAILED"
	default:
		return "TRANSPORT_ERROR"
	}
}

func evaluateVerdict(r types.ChannelTestReport) (verdict, simple, tech string) {
	switch {
	case r.LossPct >= 20 || r.Stages.FailureCode != "":
		verdict = "bad"
		simple = fmt.Sprintf("Channel unstable (%s, %.1f%% loss). Switch transit node or enable failover pool.", firstNonEmpty(r.Stages.FailureCode, "high packet loss"), r.LossPct)
	case r.LossPct > 2 || r.MedianRTTMs > 280 || r.JitterMs > 45 || !r.PQTLSOK || !r.SSEStreamOK:
		verdict = "warn"
		if r.RecommendSplit {
			simple = "Post-quantum TLS ClientHello reset detected. Enable TLS ClientHello Splitting on this Safebox."
		} else {
			simple = fmt.Sprintf("Usable with latency/jitter (median %d ms, ±%.1f ms jitter, %.1f%% loss).", r.MedianRTTMs, r.JitterMs, r.LossPct)
		}
	default:
		verdict = "ok"
		simple = fmt.Sprintf("Healthy channel: %d ms median RTT, ±%.1f ms jitter, 0%% loss, PQ-TLS & streaming OK.", r.MedianRTTMs, r.JitterMs)
	}
	tech = fmt.Sprintf("stages(dns=%dms tcp=%dms tls=%dms ttfb=%dms %s) burst(med=%dms p95=%dms jit=%.1fms loss=%.1f%%) pq_tls=%v sse=%v",
		r.Stages.DNSMs, r.Stages.TCPMs, r.Stages.TLSMs, r.Stages.TTFBMs, r.Stages.TLSVersion,
		r.MedianRTTMs, r.P95RTTMs, r.JitterMs, r.LossPct, r.PQTLSOK, r.SSEStreamOK)
	return verdict, simple, tech
}

func buildClient(proxyRaw string, timeout time.Duration, disableKeepAlive, preferPQ bool) (*http.Client, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if preferPQ {
		tlsCfg.MinVersion = tls.VersionTLS13
		tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	}
	tr := &http.Transport{
		DisableKeepAlives:     disableKeepAlive,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext:           dialer.DialContext,
	}
	if proxyRaw != "" {
		u, err := url.Parse(proxyRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy url: %w", err)
		}
		tr.Proxy = http.ProxyURL(u)
	} else {
		tr.Proxy = nil
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func newID() string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return "ch-" + hex.EncodeToString(b[:])
}
