import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  Gauge,
  GitCompare,
  Play,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import {
  compareHostVsSafebox,
  exportScanMarkdown,
  maskIP,
  runBatchChannelTest,
  runVaultSelfCheck11,
  startVault,
  streamChannelTest,
  streamScan,
} from '../api'
import { scanIsPartial, scanScore } from '../types'
import type { Tab } from '../App'
import type {
  AppStateResponse,
  ChannelBatchItem,
  ChannelProgressEvent,
  ChannelSample,
  ChannelTestReport,
  IPIntel,
  MultiIPDiagnosis,
  ScanCompareReport,
  ScanProgressEvent,
  ScanReport,
  SelfCheckReport,
  ServiceProbeResult,
} from '../types'
import { CountryBadge } from './primitives/CountryBadge'
import { DropdownSelect } from './primitives/DropdownSelect'
import { WindowToolbar } from './primitives/WindowToolbar'

interface Props {
  state: AppStateResponse
  initialTarget?: string
  hideIP: boolean
  onToggleHideIP: () => void
  onNavigate: (tab: Tab) => void
  onRefreshState: () => Promise<void>
}

interface ExitGroupCard {
  key: string
  ip?: string
  isDirectControl: boolean
  isFailed: boolean
  isPrimary: boolean
  intel?: IPIntel
  services: ServiceProbeResult[]
}

function formatSplitCause(cause: MultiIPDiagnosis['cause'], uniqueCount: number): string {
  if (uniqueCount === 0) return 'No Trace Address'
  if (uniqueCount === 1 || cause === 'none') return 'One Observed Exit'
  switch (cause) {
    case 'ipv4_ipv6_split':
      return 'Dual-Stack Split (IPv4 & IPv6)'
    case 'warp_cf_split':
      return 'Includes Cloudflare Address'
    case 'multi_exit_pool':
      return 'Multiple Exit Addresses'
    case 'direct_leak':
      return 'RU/BY Address Observed'
    default:
      return 'Multiple Exit Addresses'
  }
}

const reputationFlags = [
  ['hosting', 'is_hosting'],
  ['vpn', 'is_vpn'],
  ['proxy', 'is_proxy'],
  ['tor', 'is_tor'],
  ['abuse', 'is_abuser'],
] as const

function reputationLabel(intel?: IPIntel) {
  const reported = reputationFlags.filter(([, field]) => intel?.[field]).map(([label]) => label)
  const known = intel?.known_flags?.length ?? 0
  if (known === 0 && reported.length === 0) return 'Reputation unavailable'
  return [reported.length > 0 ? reported.join(', ') : 'No flags reported', `${known}/5 flags checked`].join(' · ')
}

function serviceStatus(s: ServiceProbeResult) {
  if (s.error) return s.http_status ? `HTTP ${s.http_status} · probe error` : 'Request failed'
  if (s.probe_type === 'google_dns_txt') return 'DoH response'
  if (s.category === 'control_ru' && s.http_status) return `HTTP ${s.http_status} · control response`
  if (!s.ip) return s.http_status ? `HTTP ${s.http_status} · no exit IP` : 'No response recorded'
  return s.allowed === false ? 'Country flagged by policy' : 'Trace address observed'
}

const AUDIT_VECTORS_PREVIEW: Array<{ index: number; id: string; title: string; summary: string }> = [
  { index: 1, id: 'egress_policy', title: 'LAN & Cloud Metadata Block', summary: 'Blocks 192.168/16, 127.0.0.1, 169.254.169.254, CGNAT, and NAT64 bypasses.' },
  { index: 2, id: 'proxy_transport', title: 'Gate Status & Network Interface', summary: 'Reports gate state and the configured or detected interface.' },
  { index: 3, id: 'dns_transport', title: 'Google DoH & DNS Coverage', summary: 'Sends a TXT request to Google DoH. System and browser DNS are outside this check.' },
  { index: 4, id: 'fail_closed', title: 'Live Fail-Closed Fault Injection', summary: 'Checks whether the gate rejects the test request while locked.' },
  { index: 5, id: 'ipv6_policy', title: 'IPv6 Observation', summary: 'Records IPv6 addresses returned by HTTP probes.' },
  { index: 6, id: 'udp_webrtc_policy', title: 'SOCKS5 UDP & Browser Flags', summary: 'Checks the UDP response and generated Chromium arguments.' },
  { index: 7, id: 'exit_consistency', title: 'HTTP Trace Address Consistency', summary: 'Compares addresses returned by the Cloudflare trace endpoints.' },
  { index: 8, id: 'exit_anchor', title: 'Exit Anchor Comparison', summary: 'Compares the primary trace address with the pinned address when available.' },
  { index: 9, id: 'ip_purity_asn', title: 'Primary Exit Reputation', summary: 'Shows the reputation flags available for the primary exit IP.' },
  { index: 10, id: 'clock_and_os_env', title: 'Clock Drift, TZ & Env Isolation', summary: 'Checks NTP drift and isolated TZ / BROWSER OAuth environment hooks.' },
  { index: 11, id: 'browser_worker_env', title: 'Browser ICU Timezone Check', summary: 'Launches headless Chromium to verify DOM Intl timezone matches exit region.' },
]

function computeClientRTTStats(samples: ChannelSample[]) {
  const ok = samples.filter((s) => s.ok).map((s) => s.rtt_ms)
  if (ok.length === 0) return { min: 0, avg: 0, med: 0, p95: 0, max: 0 }
  const sorted = [...ok].sort((a, b) => a - b)
  const sum = ok.reduce((acc, v) => acc + v, 0)
  const p95Idx = Math.max(0, Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1))
  return {
    min: sorted[0],
    avg: Math.round((sum / ok.length) * 10) / 10,
    med: sorted[Math.floor(sorted.length / 2)],
    p95: sorted[p95Idx],
    max: sorted[sorted.length - 1],
  }
}

export function ChannelLeakTestView({
  state,
  initialTarget = 'host',
  hideIP,
  onToggleHideIP,
  onNavigate,
  onRefreshState,
}: Props) {
  const fmtIP = (ip?: string) => (hideIP ? maskIP(ip) : ip || '—')
  const safeText = (value: string) => hideIP
    ? value.replace(/(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]*(?:%[\w.-]+)?/gi, (ip) => maskIP(ip))
    : value

  const [subTab, setSubTab] = useState<'leak' | 'channel' | 'vectors'>('leak')
  const [target, setTarget] = useState(initialTarget)
  const [detailMode, setDetailMode] = useState<'simple' | 'tech'>('simple')
  const [serviceView, setServiceView] = useState<'cards' | 'table'>('cards')
  const [serviceFilter, setServiceFilter] = useState<'all' | 'ai' | 'google' | 'control_ru' | 'diff'>('all')

  const [auditResult, setVectorReport] = useState<SelfCheckReport | null>(null)
  const [vectorRunning, setVectorRunning] = useState(false)
  const [vectorVaultID, setVectorVaultID] = useState<string>('')

  // Leak scanner state
  const [scanRunning, setScanRunning] = useState(false)
  const [scanProg, setScanProg] = useState<ScanProgressEvent | null>(null)
  const [liveServices, setLiveServices] = useState<ServiceProbeResult[]>([])
  const [scanResults, setScanResults] = useState<Record<string, ScanReport>>({})
  const report = scanResults[target] ?? state.last_scans?.find((result) => result.target === target)
  const score = scanScore(report)
  const partial = scanIsPartial(report)
  const [comparison, setComparison] = useState<{ target: string; report: ScanCompareReport } | null>(null)
  const compare = comparison?.target === target ? comparison.report : undefined
  const [comparing, setComparing] = useState(false)

  // Channel benchmark state (initialized from user preferences)
  const [chanRunning, setChanRunning] = useState(false)
  const [includeSpeed, setIncludeSpeed] = useState(state.preferences?.default_bench_speed ?? true)
  const [sampleCount, setSampleCount] = useState(state.preferences?.default_bench_probes ?? 24)
  const [chanProg, setChanProg] = useState<ChannelProgressEvent | null>(null)
  const [liveSamples, setLiveSamples] = useState<ChannelSample[]>([])
  const [liveDownloadMbps, setLiveDownloadMbps] = useState<number>(0)
  const [liveUploadMbps, setLiveUploadMbps] = useState<number>(0)
  const [channelResults, setChannelResults] = useState<Record<string, ChannelTestReport>>({})
  const chanReport = channelResults[target] ?? state.last_channels?.find((result) => result.target === target)
  const [hoverProbe, setHoverProbe] = useState<ChannelSample | null>(null)

  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  const scanStopRef = useRef<(() => void) | null>(null)
  const chanStopRef = useRef<(() => void) | null>(null)

  useEffect(() => {
    setTarget(initialTarget)
  }, [initialTarget])

  useEffect(() => {
    return () => {
      scanStopRef.current?.()
      scanStopRef.current = null
      chanStopRef.current?.()
      chanStopRef.current = null
    }
  }, [])

  const activeVaults = useMemo(
    () => state.vaults.filter((v) => state.runtimes[v.id]?.state === 'ACTIVE_GUARDED'),
    [state.vaults, state.runtimes],
  )

  const selectedAuditVault = useMemo(() => {
    if (vectorVaultID) {
      const found = state.vaults.find((v) => v.id === vectorVaultID)
      if (found) return found
    }
    if (target.startsWith('vault:')) {
      const found = state.vaults.find((v) => v.id === target.slice(6))
      if (found) return found
    }
    return activeVaults[0] ?? state.vaults[0] ?? null
  }, [vectorVaultID, target, state.vaults, activeVaults])

  const vectorReport = auditResult?.vault_id === selectedAuditVault?.id ? auditResult : null

  const selectedAuditVaultActive = selectedAuditVault
    ? state.runtimes[selectedAuditVault.id]?.state === 'ACTIVE_GUARDED'
    : false

  const [batchRunning, setBatchRunning] = useState(false)
  const [batchItems, setBatchItems] = useState<ChannelBatchItem[]>([])

  async function runBatchNodes() {
    setBatchRunning(true)
    setError('')
    try {
      const res = await runBatchChannelTest({ samples: 8, concurrency: 3 })
      setBatchItems(res.items ?? [])
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Batch benchmark failed')
    } finally {
      setBatchRunning(false)
    }
  }

  function cancelLeakScan() {
    scanStopRef.current?.()
    scanStopRef.current = null
    setScanRunning(false)
    setScanProg(null)
  }

  function runLeakScan() {
    scanStopRef.current?.()
    setScanRunning(true)
    setError('')
    setLiveServices([])
    setScanProg({
      stage: 'service',
      done: 0,
      total: 21,
      message: 'Checking 21 AI and regional endpoints…',
    })

    scanStopRef.current = streamScan(
      target,
      (ev) => {
        setScanProg(ev)
        if (ev.service) {
          setLiveServices((prev) => {
            const next = prev.filter((x) => x.key !== ev.service!.key)
            next.push(ev.service!)
            return next
          })
        }
      },
      async (rep) => {
        scanStopRef.current = null
        setScanResults((results) => ({ ...results, [rep.target]: rep }))
        setScanRunning(false)
        setScanProg(null)
        await onRefreshState()
      },
      (msg) => {
        scanStopRef.current = null
        setError(msg)
        setScanRunning(false)
        setScanProg(null)
      },
    )
  }

  function cancelChannelBench() {
    chanStopRef.current?.()
    chanStopRef.current = null
    setChanRunning(false)
    setChanProg(null)
  }

  function runChannelBench() {
    chanStopRef.current?.()
    setChanRunning(true)
    setError('')
    setLiveSamples([])
    setLiveDownloadMbps(0)
    setLiveUploadMbps(0)
    setChanProg({
      stage: 'stages',
      done: 0,
      total: sampleCount,
      message: 'Measuring handshake and latency probes…',
    })

    chanStopRef.current = streamChannelTest(
      target,
      sampleCount,
      includeSpeed,
      (ev) => {
        setChanProg(ev)
        if (ev.sample) {
          setLiveSamples((prev) => [...prev, ev.sample!])
        }
        if (ev.download_mbps && ev.download_mbps > 0) {
          setLiveDownloadMbps(ev.download_mbps)
        }
        if (ev.upload_mbps && ev.upload_mbps > 0) {
          setLiveUploadMbps(ev.upload_mbps)
        }
      },
      async (rep) => {
        chanStopRef.current = null
        setChannelResults((results) => ({ ...results, [rep.target]: rep }))
        setChanRunning(false)
        setChanProg(null)
        await onRefreshState()
      },
      (msg) => {
        chanStopRef.current = null
        setError(msg)
        setChanRunning(false)
        setChanProg(null)
      },
    )
  }

  async function runHostVsVaultDiff() {
    const vaultId = target.startsWith('vault:') ? target.slice(6) : activeVaults[0]?.id
    if (!vaultId) {
      setError('Connect a Safebox workspace first to compare Host vs Safebox.')
      return
    }
    setComparing(true)
    setError('')
    try {
      const res = await compareHostVsSafebox(vaultId)
      setComparison({ target, report: res })
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Comparison failed')
    } finally {
      setComparing(false)
    }
  }

  async function run11VectorCheck(autoStart = false) {
    const chosen = selectedAuditVault
    if (!chosen) {
      onNavigate('safeboxes')
      return
    }
    setVectorRunning(true)
    setError('')
    try {
      const isAlreadyOpen = state.runtimes[chosen.id]?.state === 'ACTIVE_GUARDED'
      if (!isAlreadyOpen) {
        if (!autoStart) {
          setError(`Start "${chosen.name}" first or click "Start & Run Audit".`)
          return
        }
        await startVault(chosen.id)
        await onRefreshState()
      }
      const res = await runVaultSelfCheck11(chosen.id)
      setVectorReport(res)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Security audit failed')
    } finally {
      setVectorRunning(false)
    }
  }

  async function copyMD() {
    if (!report) return
    const { markdown } = await exportScanMarkdown(report, hideIP)
    await navigator.clipboard.writeText(markdown)
    setCopied(true)
    setTimeout(() => setCopied(false), 1600)
  }

  const displayedServices = useMemo(() => (scanRunning ? liveServices : report?.services ?? []).map((s) =>
    s.key === 'google-gemini' || s.edns_subnet || s.probe_type === 'google_dns_txt'
      ? { ...s, name: 'Google DoH (TXT)', probe_type: 'google_dns_txt', ip: undefined, ip_version: undefined, country: undefined, allowed: undefined }
      : s.category === 'control_ru'
        ? { ...s, name: 'Yandex (HTTP Control)', ip: undefined, ip_version: undefined, country: undefined, allowed: undefined }
        : s), [scanRunning, liveServices, report])
  const displayedSamples = chanRunning ? liveSamples : chanReport?.samples ?? []

  // Group services by observed Exit IP
  const exitGroups = useMemo<ExitGroupCard[]>(() => {
    const map = new Map<string, ExitGroupCard>()
    for (const s of displayedServices) {
      if (!s.ip) {
        const failed = s.error !== undefined || !s.http_status
        const k = failed ? 'failed' : s.probe_type === 'google_dns_txt' ? 'doh' : 'no-ip'
        const cur = map.get(k) ?? {
          key: k,
          isDirectControl: false,
          isFailed: failed,
          isPrimary: false,
          services: [],
        }
        cur.services.push(s)
        map.set(k, cur)
        continue
      }
      const isCtrl = s.category === 'control_ru'
      const k = `${isCtrl ? 'ctrl:' : 'tun:'}${s.ip}`
      const cur = map.get(k) ?? {
        key: k,
        ip: s.ip,
        isDirectControl: isCtrl,
        isFailed: false,
        isPrimary: !isCtrl && s.ip === report?.primary_ip,
        intel: report?.ip_intel?.[s.ip],
        services: [],
      }
      cur.services.push(s)
      map.set(k, cur)
    }
    return Array.from(map.values()).sort((a, b) => {
      if (a.isPrimary !== b.isPrimary) return a.isPrimary ? -1 : 1
      if (a.isDirectControl !== b.isDirectControl) return a.isDirectControl ? 1 : -1
      if (a.isFailed !== b.isFailed) return a.isFailed ? 1 : -1
      return b.services.length - a.services.length
    })
  }, [displayedServices, report])

  const filteredServices = useMemo(() => {
    return displayedServices.filter((s) => {
      if (serviceFilter === 'all') return true
      if (serviceFilter === 'diff') {
        return (
          s.category !== 'control_ru' &&
          Boolean(s.ip) &&
          Boolean(report?.primary_ip) &&
          s.ip !== report?.primary_ip
        )
      }
      return s.category === serviceFilter
    })
  }, [displayedServices, serviceFilter, report?.primary_ip])

  const sortedFindings = useMemo(() => {
    if (!report || score === undefined) return []
    const weight = (sev: string) => (sev === 'bad' ? 0 : sev === 'warn' ? 1 : sev === 'info' ? 2 : 3)
    return [...(report.findings ?? [])].sort((a, b) => weight(a.severity) - weight(b.severity))
  }, [report, score])

  const primaryIntel = report?.primary_ip ? report.ip_intel?.[report.primary_ip] : undefined

  const ringColor = sortedFindings.some((f) => f.severity === 'bad') || report?.grade === 'bad'
    ? 'var(--vn-bad-fill)'
    : report?.grade === 'warn' ? 'var(--vn-warn-fill)' : 'var(--vn-text)'
  const penalties = sortedFindings.filter((f) => f.penalty > 0)
  const traceResults = displayedServices.filter((s) => s.probe_type === 'cf_trace')
  const traceCount = traceResults.filter((s) => s.ip).length

  // Swift Charts Y-axis scale (clean round ceiling: 100, 200, 300, 500...)
  const chartMaxMs = useMemo(() => {
    const raw = Math.max(120, ...displayedSamples.filter((s) => s.ok).map((s) => s.rtt_ms))
    return Math.ceil(raw / 100) * 100
  }, [displayedSamples])

  return (
    <>
      <WindowToolbar
        title="Diagnostics"
        center={
          <div className="segmented" role="tablist" aria-label="Diagnostic views">
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'leak'}
              className={subTab === 'leak' ? 'active' : ''}
              onClick={() => setSubTab('leak')}
            >
              Visibility &amp; Leaks
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'channel'}
              className={subTab === 'channel' ? 'active' : ''}
              onClick={() => setSubTab('channel')}
            >
              Speed &amp; Stability
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'vectors'}
              className={subTab === 'vectors' ? 'active' : ''}
              onClick={() => setSubTab('vectors')}
            >
              Security Audit
            </button>
          </div>
        }
        trailing={
          <>
            <DropdownSelect
              size="sm"
              style={{ width: 160 }}
              ariaLabel="Scan target"
              value={target}
              disabled={scanRunning || chanRunning || vectorRunning || comparing}
              options={[
                { value: 'host', label: 'Host Network' },
                ...activeVaults.map((v) => ({
                  value: `vault:${v.id}`,
                  label: v.name,
                  meta: v.country_code,
                })),
              ]}
              onChange={(v) => {
                setError('')
                setHoverProbe(null)
                setTarget(v)
              }}
            />

            <button
              type="button"
              className={`toolbar-icon-btn ${hideIP ? 'is-active' : ''}`}
              onClick={onToggleHideIP}
              title={hideIP ? 'Show IP addresses' : 'Hide IP addresses'}
              aria-label="Toggle IP masking"
            >
              {hideIP ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>

            {subTab === 'leak' && report && (
              <button
                type="button"
                className="toolbar-icon-btn"
                onClick={copyMD}
                title={copied ? 'Copied Markdown report' : 'Copy Markdown report'}
                aria-label="Copy Markdown report"
              >
                {copied ? (
                  <span key="copied" className="td-icon-pop">
                    <Check size={15} color="var(--emerald)" />
                  </span>
                ) : (
                  <Copy size={15} />
                )}
              </button>
            )}

            {subTab === 'leak' ? (
              scanRunning ? (
                <button type="button" className="btn btn-danger" onClick={cancelLeakScan}>
                  Cancel Check
                </button>
              ) : (
                <button type="button" className="btn btn-primary" onClick={runLeakScan}>
                  Run Check
                </button>
              )
            ) : subTab === 'channel' ? (
              chanRunning ? (
                <button type="button" className="btn btn-danger" onClick={cancelChannelBench}>
                  Cancel Test
                </button>
              ) : (
                <button type="button" className="btn btn-primary" onClick={runChannelBench}>
                  {includeSpeed ? 'Run Speed Test' : 'Run Ping Test'}
                </button>
              )
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void run11VectorCheck(true)}
                disabled={vectorRunning}
              >
                {vectorRunning
                  ? 'Auditing…'
                  : !selectedAuditVault
                    ? 'Open Safeboxes'
                    : selectedAuditVaultActive
                      ? 'Run Audit'
                      : 'Start & Audit'}
              </button>
            )}
          </>
        }
      />

      <div className="canvas-body canvas-wide">
        {error && <div className="notice notice-bad">{safeText(error)}</div>}

        {/* ==================================================================
            VIEW 1: VISIBILITY & LEAKS (Apple Health / Network Quality Style)
           ================================================================== */}
        {subTab === 'leak' && (
          <>
            {scanRunning && scanProg && (
              <div className="card" style={{ padding: '14px 18px', marginBottom: 16 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5 }}>
                  <span>{scanProg.message}</span>
                  <span className="tabular" style={{ color: 'var(--vn-text-2)' }}>
                    {scanProg.done} of {scanProg.total}
                  </span>
                </div>
                <div className="progress-line">
                  <div
                    style={{
                      width: `${Math.min(
                        100,
                        Math.round((scanProg.done / Math.max(1, scanProg.total)) * 100),
                      )}%`,
                    }}
                  />
                </div>
              </div>
            )}

            {compare && (
              <div className="notice">
                <span>
                  <strong>Host vs {safeText(compare.safebox.target_label)}:</strong> {compare.host.primary_ip && compare.safebox.primary_ip
                    ? compare.ips_isolated ? 'Different primary trace addresses' : 'Same primary trace address'
                    : 'At least one scan did not return a trace address'} — Host{' '}
                  <span className="mono">{fmtIP(compare.host.primary_ip)}</span> vs Safebox{' '}
                  <span className="mono">{fmtIP(compare.safebox.primary_ip)}</span>
                </span>
              </div>
            )}

            {report ? (
              <>
                {/* Editorial Summary Header Card */}
                <section className="diag-summary-card" aria-label="Diagnostic Summary">
                  <div className="diag-summary-top">
                    <div>
                      <div className="nx-score-num">
                        <span className="nx-score-big" style={{ color: ringColor }}>{score ?? '—'}</span>
                        {score !== undefined && <span className="nx-score-denom">of 100</span>}
                      </div>
                      {score !== undefined ? (
                        <>
                          <div>HTTP probe score</div>
                          <div style={{ fontSize: 12, color: 'var(--muted)' }}>Starts at 100. Minimum 0.</div>
                          {partial && <span className="tag tag-warn">Partial results</span>}
                        </>
                      ) : <div>Earlier scan method. Run a new scan for the current score.</div>}
                    </div>

                    <div>
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 10,
                          marginBottom: 8,
                          flexWrap: 'wrap',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          {score !== undefined && (
                            <span className="tag tag-neutral">
                              {formatSplitCause(report.multi_ip.cause, report.multi_ip.unique_count)}
                            </span>
                          )}
                          <span style={{ fontSize: 12, color: 'var(--vn-text-3)' }}>
                            {safeText(report.target_label)} · {(report.duration_ms / 1000).toFixed(1)}s
                          </span>
                        </div>

                        {activeVaults.length > 0 && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={runHostVsVaultDiff}
                            disabled={comparing}
                          >
                            <GitCompare size={12} />{' '}
                            {comparing ? 'Comparing…' : 'Compare Host vs Safebox'}
                          </button>
                        )}
                      </div>

                      <h2 className="diag-verdict-title">
                        {score === undefined ? 'Saved probe results' : `${traceCount} of ${traceResults.length} HTTP trace probes reported an exit IP`}
                      </h2>
                      <p className="diag-verdict-desc">
                        Checks 19 AI service traces, multi-provider IP reputation &amp; DNSBL blacklists, host OS DNS, UDP STUN, and IPv6.
                        Browser-only overrides (internal DoH or JS fingerprints) remain outside this check.
                      </p>

                      {score !== undefined && (
                        penalties.length > 0 ? (
                          <ul style={{ paddingLeft: 18, fontSize: 12, margin: '6px 0 0' }}>
                            {penalties.map((f) => <li key={f.id}>−{f.penalty} · {safeText(f.title_simple)}</li>)}
                          </ul>
                        ) : <div style={{ fontSize: 12 }}>0 points deducted</div>
                      )}
                    </div>
                  </div>

                  {/* 4-Column Hairline Property Strip */}
                  <div className="diag-props-strip">
                    <div className="diag-prop">
                      <div className="diag-prop-k">Primary HTTP Trace</div>
                      <div className="diag-prop-v mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
                        <CountryBadge code={report.primary_country} size="xs" />
                        <span>{score === undefined ? '—' : fmtIP(report.primary_ip)}</span>
                      </div>
                    </div>

                    <div className="diag-prop">
                      <div className="diag-prop-k">Exit Reputation</div>
                      <div className="diag-prop-v" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                        {score === undefined ? 'Run a new scan' : reputationLabel(primaryIntel)}
                        {score !== undefined && primaryIntel?.known_flags?.length ? ` · ${primaryIntel.source}` : ''}
                      </div>
                      {score !== undefined && primaryIntel?.geo_source && (
                        <div style={{ fontSize: 12, overflowWrap: 'anywhere' }}>IP metadata location from {primaryIntel.geo_source}</div>
                      )}
                    </div>

                    <div className="diag-prop">
                      <div className="diag-prop-k">System DNS, STUN &amp; IPv6</div>
                      <div className="diag-prop-v" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                        {score === undefined
                          ? 'Unverified'
                          : [
                              report.leaks.dns_checked
                                ? report.leaks.dns_leak_suspected
                                  ? `DNS leak (${report.leaks.dns_country || 'RU'})`
                                  : `DNS clean (${report.leaks.dns_org || report.leaks.dns_country || 'tunnel'})`
                                : 'DNS untested',
                              report.leaks.webrtc_checked
                                ? report.leaks.webrtc_blocked
                                  ? 'STUN blocked'
                                  : `STUN ${fmtIP(report.leaks.webrtc_ip)}`
                                : null,
                              `IPv6 ${report.leaks.ipv6_reachable ? 'via VPN' : 'off'}`,
                            ]
                              .filter(Boolean)
                              .join(' · ')}
                      </div>
                    </div>

                    <div className="diag-prop">
                      <div className="diag-prop-k">Timezone &amp; Clock</div>
                      <div className="diag-prop-v tabular">
                        {report.leaks.local_timezone} · {report.leaks.clock_checked ? `${report.leaks.clock_drift_ms} ms` : 'Clock estimate unavailable'}
                      </div>
                    </div>
                  </div>
                </section>

                {/* HOW SERVICES SEE YOU */}
                <div className="section-header" style={{ marginTop: 26 }}>
                  <div>
                    <h3 className="section-title">How Services See You</h3>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    {serviceView === 'table' && (
                      <div className="segmented">
                        {(
                          [
                            ['all', 'All'],
                            ['ai', 'AI'],
                            ['google', 'Google'],
                            ['control_ru', 'Local'],
                            ['diff', 'Mismatches'],
                          ] as const
                        ).map(([k, label]) => (
                          <button
                            key={k}
                            type="button"
                            className={serviceFilter === k ? 'active' : ''}
                            onClick={() => setServiceFilter(k)}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    )}

                    <div className="segmented">
                      <button
                        type="button"
                        className={serviceView === 'cards' ? 'active' : ''}
                        onClick={() => setServiceView('cards')}
                      >
                        By Exit IP
                      </button>
                      <button
                        type="button"
                        className={serviceView === 'table' ? 'active' : ''}
                        onClick={() => setServiceView('table')}
                      >
                        All {displayedServices.length} Endpoints
                      </button>
                    </div>
                  </div>
                </div>

                {serviceView === 'cards' ? (
                  <div className="exit-topology-list">
                    {exitGroups.map((g) => {
                      const cc = g.intel?.country || g.services[0]?.country

                      // Pad to multiple of 3 so the 3-column grid has clean hairlines
                      const remainder = g.services.length % 3
                      const padCount = remainder === 0 ? 0 : 3 - remainder

                      return (
                        <div key={g.key} className="exit-route-card">
                          <div className="exit-route-head">
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                <span className="exit-route-ip" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                                  {g.isFailed ? (
                                    'Probe Errors'
                                  ) : !g.ip ? (
                                    g.key === 'doh' ? 'Google DoH' : 'HTTP Responses Without a Trace Address'
                                  ) : (
                                    <>
                                      <CountryBadge code={cc} size="xs" />
                                      <span>{fmtIP(g.ip)}</span>
                                    </>
                                  )}
                                </span>
                                <span
                                  className={`tag ${
                                    g.isFailed
                                      ? 'tag-bad'
                                      : g.isDirectControl
                                        ? 'tag-neutral'
                                        : g.isPrimary
                                          ? 'tag-neutral'
                                          : 'tag-warn'
                                  }`}
                                >
                                  {g.isFailed
                                    ? 'Probe Error'
                                    : !g.ip ? 'No trace address'
                                    : g.isDirectControl
                                      ? 'Direct Local Route'
                                      : g.isPrimary
                                        ? 'Primary Exit'
                                        : 'Split Exit'}
                                </span>
                              </div>
                              <div className="exit-route-geo">
                                {g.isFailed
                                  ? 'See each probe result below'
                                  : !g.ip ? undefined : [
                                      g.intel?.country_name || cc,
                                      g.intel?.city,
                                      g.intel?.org || g.intel?.asn,
                                    ]
                                      .filter(Boolean)
                                      .join(' · ') || 'External Network'}
                              </div>
                            </div>

                            <div className="exit-share-box">
                              <div
                                className="tabular mono"
                                style={{ fontSize: 12, color: 'var(--vn-text-2)' }}
                              >
                                {g.services.length} / {displayedServices.length}
                              </div>
                            </div>
                          </div>

                          <div className="exit-services-grid">
                            {g.services.map((s, idx) => {
                              const totalRows = Math.ceil(g.services.length / 3)
                              const curRow = Math.floor(idx / 3) + 1
                              const isLastRow = curRow === totalRows
                              return (
                                <div
                                  key={s.key}
                                  className="exit-service-cell"
                                  style={isLastRow ? { borderBottom: 0 } : undefined}
                                  title={safeText(s.host)}
                                >
                                  <span style={{ fontWeight: 450 }}>{s.name}</span>
                                  {s.error ? (
                                    <span className="tag tag-warn">{serviceStatus(s)}</span>
                                  ) : !s.ip || s.allowed === false ? (
                                    <span className="tag tag-neutral">{serviceStatus(s)}</span>
                                  ) : (
                                    <span
                                      className="tabular"
                                      style={{ fontSize: 11.5, color: 'var(--vn-text-3)' }}
                                    >
                                      {s.rtt_ms} ms
                                    </span>
                                  )}
                                </div>
                              )
                            })}
                            {Array.from({ length: padCount }, (_, pIdx) => (
                              <div
                                key={`pad-${pIdx}`}
                                className="exit-service-cell"
                                style={{ borderBottom: 0 }}
                                aria-hidden="true"
                              />
                            ))}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                ) : (
                  <div className="card">
                    <div className="table-wrap">
                      <table className="mac-table">
                        <thead>
                          <tr>
                            <th>Service</th>
                            <th>Host</th>
                            <th>Exit IP</th>
                            <th>Location</th>
                            <th>Status</th>
                            <th style={{ textAlign: 'right' }}>Latency</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredServices.map((s) => {
                            const isDiff =
                              s.category !== 'control_ru' &&
                              Boolean(s.ip) &&
                              Boolean(report.primary_ip) &&
                              s.ip !== report.primary_ip
                            return (
                              <tr key={s.key} className={isDiff ? 'is-anomaly' : ''}>
                                <td style={{ fontWeight: 500 }}>{s.name}</td>
                                <td className="mono" style={{ color: 'var(--vn-text-2)' }}>
                                  {safeText(s.host)}
                                </td>
                                <td className="mono">
                                  {fmtIP(s.ip)}
                                  {isDiff && (
                                    <span className="tag tag-warn" style={{ marginLeft: 6 }}>
                                      Split
                                    </span>
                                  )}
                                </td>
                                <td>
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                                    <CountryBadge code={s.country} size="xs" />
                                    <span>
                                      {s.country || '—'}
                                      {s.colo ? ` (${s.colo})` : ''}
                                    </span>
                                  </span>
                                </td>
                                <td>
                                  <span className={`tag ${s.error || s.allowed === false ? 'tag-warn' : 'tag-neutral'}`}>
                                    {serviceStatus(s)}
                                  </span>
                                </td>
                                <td className="tabular" style={{ textAlign: 'right', color: 'var(--vn-text-2)' }}>
                                  {s.rtt_ms} ms
                                </td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* DIAGNOSTIC CHECKS (Clean Inset List) */}
                <div className="section-header" style={{ marginTop: 26 }}>
                  <h3 className="section-title">Diagnostic Checks</h3>
                  <div className="segmented">
                    <button
                      type="button"
                      className={detailMode === 'simple' ? 'active' : ''}
                      onClick={() => setDetailMode('simple')}
                    >
                      Summary
                    </button>
                    <button
                      type="button"
                      className={detailMode === 'tech' ? 'active' : ''}
                      onClick={() => setDetailMode('tech')}
                    >
                      Technical
                    </button>
                  </div>
                </div>

                <div className="inset-group">
                  {sortedFindings.map((f) => (
                    <div key={f.id} className="inset-row">
                      <div className="row-leading" style={{ alignItems: 'flex-start' }}>
                        <div
                          className={`row-glyph ${
                            f.severity === 'ok'
                              ? 'green'
                              : f.severity === 'bad'
                                ? 'red'
                                : f.severity === 'warn'
                                  ? 'orange'
                                  : 'blue'
                          }`}
                          style={{ marginTop: 1 }}
                        >
                          {f.severity === 'ok' ? (
                            <CheckCircle2 size={14} />
                          ) : f.severity === 'bad' ? (
                            <XCircle size={14} />
                          ) : (
                            <AlertTriangle size={14} />
                          )}
                        </div>
                        <div>
                          <div className="row-title">
                            {safeText(detailMode === 'simple' ? f.title_simple : f.title_tech)}
                          </div>
                          <div className="row-sub">
                            {safeText(detailMode === 'simple' ? f.detail_simple : f.detail_tech)}
                          </div>
                          {f.action_hint && (
                            <div
                              style={{
                                fontSize: 12,
                                color: 'var(--vn-text)',
                                marginTop: 4,
                              }}
                            >
                              Fix: {safeText(f.action_hint)}
                            </div>
                          )}
                        </div>
                      </div>
                      <div className="row-trailing">
                        {f.penalty > 0 ? (
                          <span
                            className={`tag tabular ${
                              f.severity === 'bad' ? 'tag-bad' : 'tag-warn'
                            }`}
                          >
                            −{f.penalty} pts
                          </span>
                        ) : (
                          <span style={{ fontSize: 12, color: 'var(--vn-text-3)' }}>0 pts</span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
                {/* EXPANDED TECHNICAL TELEMETRY SUITE (only in Technical mode — 4x deeper than Summary) */}
                {detailMode === 'tech' && score !== undefined && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 22 }}>
                    <div className="section-header">
                      <h3 className="section-title">Probe Details</h3>
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                        scan_id={report.id} · target={report.target} · {report.duration_ms}ms
                      </span>
                    </div>

                    {/* 1. Deep Environment & Leak Vector Grid */}
                    <div className="nx-tech-grid">
                      <div className="nx-tech-cell">
                        <span className="nx-tech-k">System DNS Resolver</span>
                        <span className="nx-tech-v mono">
                          {report.leaks.dns_checked
                            ? report.leaks.dns_resolver_ip
                              ? fmtIP(report.leaks.dns_resolver_ip)
                              : 'No resolver returned'
                            : 'Not tested on proxy target'}
                        </span>
                        <span className="nx-tech-sub">
                          {report.leaks.dns_checked
                            ? [
                                report.leaks.dns_org,
                                report.leaks.dns_country,
                                report.leaks.dns_anycast ? 'anycast' : null,
                                report.leaks.dns_leak_suspected ? 'LEAK' : 'clean',
                              ]
                                .filter(Boolean)
                                .join(' · ')
                            : 'Host scan tests live OS resolver'}
                        </span>
                      </div>
                      <div className="nx-tech-cell">
                        <span className="nx-tech-k">WebRTC UDP STUN</span>
                        <span className="nx-tech-v mono">
                          {report.leaks.webrtc_checked
                            ? report.leaks.webrtc_blocked
                              ? 'Blocked (no leak)'
                              : fmtIP(report.leaks.webrtc_ip)
                            : 'Not tested on proxy target'}
                        </span>
                        <span className="nx-tech-sub">
                          {report.leaks.webrtc_checked
                            ? report.leaks.webrtc_blocked
                              ? 'UDP 3478/19302 rejected'
                              : `country=${report.leaks.webrtc_country || 'unknown'}`
                            : 'Host scan probes UDP STUN'}
                        </span>
                      </div>
                      <div className="nx-tech-cell">
                        <span className="nx-tech-k">IPv6 Stack</span>
                        <span className="nx-tech-v mono">
                          {report.leaks.ipv6_reachable ? fmtIP(report.leaks.ipv6_address) : 'No IPv6 address observed'}
                        </span>
                        <span className="nx-tech-sub">
                          ipv6_reachable={String(report.leaks.ipv6_reachable)}
                        </span>
                      </div>
                      <div className="nx-tech-cell">
                        <span className="nx-tech-k">Clock &amp; NTP Drift</span>
                        <span className="nx-tech-v mono">{report.leaks.clock_checked ? `${report.leaks.clock_drift_ms} ms` : 'Unavailable'}</span>
                        <span className="nx-tech-sub">
                          checked={String(report.leaks.clock_checked)} (REALITY limit ±60000ms)
                        </span>
                      </div>
                      <div className="nx-tech-cell">
                        <span className="nx-tech-k">Timezone / Locale</span>
                        <span className="nx-tech-v mono">{report.leaks.local_timezone || '—'}</span>
                        <span className="nx-tech-sub">
                          locale={report.leaks.local_locale || '—'} · match={report.leaks.timezone_match === undefined ? 'n/a' : String(report.leaks.timezone_match)}
                        </span>
                      </div>
                      <div className="nx-tech-cell">
                        <span className="nx-tech-k">Exit Anchor</span>
                        <span className="nx-tech-v mono">
                          {report.leaks.anchor_expected_ip ? fmtIP(report.leaks.anchor_expected_ip) : 'Unpinned'}
                        </span>
                        <span className="nx-tech-sub">
                          matched={report.leaks.anchor_matched === undefined ? 'n/a' : String(report.leaks.anchor_matched)}
                        </span>
                      </div>
                      <div className="nx-tech-cell">
                        <span className="nx-tech-k">Multi-IP Classifier</span>
                        <span className="nx-tech-v mono">{report.multi_ip.cause}</span>
                        <span className="nx-tech-sub">
                          unique_ips={report.multi_ip.unique_count} · primary={fmtIP(report.primary_ip)}
                        </span>
                      </div>
                    </div>

                    {/* 2. Per-IP ASN, Geo & Reputation Breakdown Table */}
                    {Object.keys(report.ip_intel || {}).length > 0 && (
                      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                        <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border)', fontWeight: 600, fontSize: 13 }}>
                          Observed Exit IP Intelligence ({Object.keys(report.ip_intel).length})
                        </div>
                        <div className="table-wrap">
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>IP Address</th>
                                <th>ASN / Organization</th>
                                <th>Geolocation &amp; TZ</th>
                                <th>Risk Flags</th>
                                <th>Source</th>
                              </tr>
                            </thead>
                            <tbody>
                              {Object.entries(report.ip_intel).map(([ipKey, intel]) => (
                                <tr key={ipKey}>
                                  <td className="mono">{fmtIP(intel.ip || ipKey)}</td>
                                  <td>
                                    <div className="mono" style={{ fontSize: 11.5 }}>{intel.asn || '—'}</div>
                                    <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>{safeText(intel.org || intel.error || '—')}</div>
                                  </td>
                                  <td style={{ fontSize: 12 }}>
                                    {[intel.country, intel.region, intel.city].filter(Boolean).join(' · ') || '—'}
                                    {intel.timezone && <div className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>{intel.timezone}</div>}
                                    {(intel.country_mismatch || intel.timezone_mismatch) && (
                                      <div style={{ fontSize: 11, color: 'var(--amber)', marginTop: 3 }}>
                                        {intel.country_mismatch && (
                                          <span>Geo mismatch ({intel.observed_countries?.join('/')}) </span>
                                        )}
                                        {intel.timezone_mismatch && (
                                          <span>TZ drift ({intel.observed_timezones?.join(' vs ')})</span>
                                        )}
                                      </div>
                                    )}
                                  </td>
                                  <td className="mono" style={{ fontSize: 11 }}>
                                    <div>{reputationLabel(intel)}</div>
                                    {typeof intel.risk_score === 'number' && intel.risk_score > 0 && (
                                      <div style={{ color: intel.risk_score >= 50 ? 'var(--rose)' : 'var(--amber)', marginTop: 2 }}>
                                        Risk score {intel.risk_score}/100
                                      </div>
                                    )}
                                  </td>
                                  <td className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                                    {intel.providers && intel.providers.length > 0 ? (
                                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                                        {intel.providers.map((p) => (
                                          <span
                                            key={p.provider}
                                            title={p.error || `${p.country || ''} ${p.timezone || ''}`}
                                            style={{
                                              padding: '1px 5px',
                                              borderRadius: 4,
                                              border: '1px solid var(--border)',
                                              color: p.status === 'ok' ? 'var(--text)' : 'var(--muted)',
                                              opacity: p.status === 'ok' ? 0.92 : 0.45,
                                            }}
                                          >
                                            {p.provider}
                                            {p.country ? `:${p.country}` : ''}
                                          </span>
                                        ))}
                                      </div>
                                    ) : (
                                      <>
                                        {intel.geo_source ? `Geo · ${intel.geo_source}` : 'Geo unavailable'}
                                        {intel.known_flags?.length ? <div>Reputation · {intel.source}</div> : null}
                                      </>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {/* 3. Full Raw Endpoint Telemetry Table */}
                    <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                      <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border)', fontWeight: 600, fontSize: 13 }}>
                        Raw Probe Ledger ({report.services.length} endpoints)
                      </div>
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Host</th>
                              <th>Cat</th>
                              <th>IP (v4/6)</th>
                              <th>Country / Colo</th>
                              <th>HTTP</th>
                              <th>Error</th>
                              <th style={{ textAlign: 'right' }}>RTT</th>
                            </tr>
                          </thead>
                          <tbody>
                            {displayedServices.map((s) => (
                              <tr key={s.key}>
                                <td className="mono" style={{ fontSize: 11.5 }}>{safeText(s.host)}</td>
                                <td className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>{s.category}</td>
                                <td className="mono" style={{ fontSize: 11.5 }}>
                                  {s.probe_type === 'google_dns_txt' ? (
                                    <>
                                      {s.doh_resolver_ip && <div>Resolver {fmtIP(s.doh_resolver_ip)}</div>}
                                      {s.edns_subnet && <div>EDNS subnet {fmtIP(s.edns_subnet.split('/')[0])}/{s.edns_subnet.split('/')[1]}</div>}
                                      {!s.doh_resolver_ip && !s.edns_subnet && 'No TXT address data'}
                                    </>
                                  ) : <>{fmtIP(s.ip)} {s.ip_version ? `(v${s.ip_version})` : ''}</>}
                                </td>
                                <td className="mono" style={{ fontSize: 11.5 }}>
                                  {s.country || '—'}{s.colo ? ` / ${s.colo}` : ''}
                                </td>
                                <td className="mono" style={{ fontSize: 11.5 }}>{s.http_status || '—'}</td>
                                <td className="mono" style={{ fontSize: 11, color: s.error ? 'var(--rose)' : 'var(--muted)' }}>
                                  {s.error ? safeText(s.error) : '—'}
                                </td>
                                <td className="mono tabular" style={{ textAlign: 'right', fontSize: 11.5 }}>
                                  {s.rtt_ms}ms
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {/* 4. Limitations & Methodology */}
                    {report.limitations && report.limitations.length > 0 && (
                      <div className="card" style={{ padding: '14px 16px' }}>
                        <div style={{ fontWeight: 600, fontSize: 12.5, marginBottom: 8 }}>
                          Audit Scope &amp; Limitations
                        </div>
                        <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12, color: 'var(--muted)' }}>
                          {report.limitations.map((lim, i) => (
                            <li key={i}>{lim}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </>
            ) : (
              <div className="card" style={{ textAlign: 'center', padding: '48px 24px' }}>
                <h2 style={{ margin: 0, fontSize: 17, fontWeight: 600 }}>
                  Check AI Visibility &amp; Exit Consistency
                </h2>
                <p
                  style={{
                    color: 'var(--vn-text-2)',
                    maxWidth: 440,
                    margin: '6px auto 18px',
                    lineHeight: 1.45,
                  }}
                >
                  Runs Cloudflare trace probes, a Google DoH TXT request, and a Yandex HTTP control from the selected target. The scan does not run a browser.
                </p>
                <button type="button" className="btn btn-primary btn-lg" onClick={runLeakScan}>
                  Run Check
                </button>
              </div>
            )}
          </>
        )}

        {/* ==================================================================
            VIEW 2: SPEED & STABILITY (Precision Telemetry Instrument)
           ================================================================== */}
        {subTab === 'channel' && (() => {
          const clientStats = computeClientRTTStats(displayedSamples)
          const minRtt = chanReport?.min_rtt_ms ?? clientStats.min
          const avgRtt = chanReport?.avg_rtt_ms ?? clientStats.avg
          const medRtt = chanReport?.median_rtt_ms ?? clientStats.med
          const p95Rtt = chanReport?.p95_rtt_ms ?? clientStats.p95
          const maxRtt = chanReport?.max_rtt_ms ?? clientStats.max
          const jitterVal = chanReport?.jitter_ms ?? 0
          const lossVal = chanReport?.loss_pct ?? 0
          const shownDown = chanRunning
            ? liveDownloadMbps
            : chanReport?.speed_tested
              ? chanReport.download_mbps ?? 0
              : 0
          const shownUp = chanRunning
            ? liveUploadMbps
            : chanReport?.speed_tested
              ? chanReport.upload_mbps ?? 0
              : 0
          const hasData = Boolean(chanReport || displayedSamples.length > 0 || chanRunning)

          const qualityReady = (chanReport && !chanRunning)
            ? [
                {
                  label: '4K Video',
                  ok: (!chanReport.speed_tested || (chanReport.download_mbps ?? 0) >= 25) && lossVal < 1,
                },
                {
                  label: 'Video Calls',
                  ok: medRtt > 0 && medRtt <= 120 && jitterVal <= 30 && lossVal < 1,
                },
                {
                  label: 'AI Agents',
                  ok: chanReport.sse_stream_ok && lossVal < 2,
                },
                {
                  label: 'Low-Ping Gaming',
                  ok: medRtt > 0 && medRtt <= 65 && jitterVal <= 15 && lossVal === 0,
                },
              ]
            : []

          const svgW = 720
          const svgH = 148
          const padL = 8
          const padR = 46
          const padT = 14
          const padB = 14
          const plotW = svgW - padL - padR
          const plotH = svgH - padT - padB
          const totalCols = Math.max(displayedSamples.length, sampleCount, 2)
          const xFor = (idx: number) =>
            padL + (totalCols <= 1 ? 0 : (idx / (totalCols - 1)) * plotW)
          const yFor = (ms: number) =>
            padT + plotH - Math.max(0, Math.min(1, ms / chartMaxMs)) * plotH

          const okPoints = displayedSamples
            .map((s, idx) => (s.ok ? { x: xFor(idx), y: yFor(s.rtt_ms), s, idx } : null))
            .filter((p): p is { x: number; y: number; s: ChannelSample; idx: number } => Boolean(p))
          const linePath = okPoints
            .map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`)
            .join(' ')
          const areaPath =
            okPoints.length > 1
              ? `${linePath} L${okPoints[okPoints.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)} L${okPoints[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} Z`
              : ''
          const medianY = medRtt > 0 ? yFor(medRtt) : null

          const stageSteps = [
            { key: 'stages', label: 'Handshake' },
            { key: 'burst', label: 'Ping Burst' },
            { key: 'pq_tls', label: 'TLS' },
            { key: 'sse', label: 'Stream' },
            ...(includeSpeed ? [{ key: 'speed', label: 'Speed' }] : []),
          ]
          const activeStageIdx = chanProg
            ? stageSteps.findIndex((st) => st.key === chanProg.stage)
            : -1

          return (
            <div className="spd-stack">
              {/* Compact Controls Strip */}
              <div className="spd-controls-bar">
                <div className="segmented" role="group" aria-label="Benchmark scope">
                  <button
                    type="button"
                    className={includeSpeed ? 'active' : ''}
                    disabled={chanRunning}
                    onClick={() => setIncludeSpeed(true)}
                  >
                    Full Speed &amp; Ping
                  </button>
                  <button
                    type="button"
                    className={!includeSpeed ? 'active' : ''}
                    disabled={chanRunning}
                    onClick={() => setIncludeSpeed(false)}
                  >
                    Ping Only
                  </button>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span style={{ fontSize: 11.5, color: 'var(--muted)' }}>Samples</span>
                  <div className="segmented">
                    {[16, 24, 48].map((cnt) => (
                      <button
                        key={cnt}
                        type="button"
                        className={sampleCount === cnt ? 'active' : ''}
                        disabled={chanRunning}
                        onClick={() => setSampleCount(cnt)}
                      >
                        {cnt}
                      </button>
                    ))}
                  </div>
                  {state.nodes.length > 0 && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={batchRunning || chanRunning}
                      onClick={() => void runBatchNodes()}
                    >
                      <RefreshCw size={12} className={batchRunning ? 'ws-spin' : ''} />
                      {batchRunning ? 'Benchmarking nodes…' : `Batch Test (${Math.min(state.nodes.length, 8)})`}
                    </button>
                  )}
                </div>
              </div>

              {batchItems.length > 0 && (
                <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                  <div style={{ padding: '11px 16px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>
                      Batch Node Comparison ({batchItems.length} nodes)
                    </span>
                    <button type="button" className="btn btn-sm" onClick={() => setBatchItems([])}>
                      Clear
                    </button>
                  </div>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Node</th>
                          <th>Proto</th>
                          <th>Exit</th>
                          <th>Median / P95</th>
                          <th>Jitter / Loss</th>
                          <th>PQ-TLS / SSE</th>
                          <th>Verdict</th>
                        </tr>
                      </thead>
                      <tbody>
                        {[...batchItems]
                          .sort((a, b) => {
                            const ra = a.report ? a.report.median_rtt_ms + a.report.loss_pct * 20 : 99999
                            const rb = b.report ? b.report.median_rtt_ms + b.report.loss_pct * 20 : 99999
                            return ra - rb
                          })
                          .map((it) => (
                            <tr key={it.node_id}>
                              <td style={{ fontWeight: 500 }}>{it.node_name}</td>
                              <td className="mono" style={{ fontSize: 11 }}>{it.protocol.toUpperCase()}</td>
                              <td className="mono" style={{ fontSize: 11 }}>
                                {it.report?.exit_country || it.country || '—'}
                              </td>
                              <td className="mono" style={{ fontSize: 11.5 }}>
                                {it.report ? `${it.report.median_rtt_ms} ms / ${it.report.p95_rtt_ms} ms` : '—'}
                              </td>
                              <td className="mono" style={{ fontSize: 11.5 }}>
                                {it.report ? `±${it.report.jitter_ms} ms · ${it.report.loss_pct}%` : '—'}
                              </td>
                              <td className="mono" style={{ fontSize: 11 }}>
                                {it.report
                                  ? `${it.report.pq_tls_ok ? 'PQ OK' : 'PQ EOF'} · ${it.report.sse_stream_ok ? 'SSE OK' : 'SSE Drop'}`
                                  : it.error || 'Failed'}
                              </td>
                              <td>
                                <span
                                  className={`status-badge ${
                                    it.report?.verdict === 'ok'
                                      ? 'ok'
                                      : it.report?.verdict === 'warn'
                                        ? 'warn'
                                        : 'bad'
                                  }`}
                                >
                                  {it.report?.verdict?.toUpperCase() || 'ERR'}
                                </span>
                              </td>
                            </tr>
                          ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {hasData ? (
                <>
                  {/* Hero Telemetry Instrument Card */}
                  <section className="spd-hero-card">
                    <div className="spd-hero-grid">
                      {/* Download */}
                      <div className="spd-hero-metric">
                        <div className="spd-metric-eyebrow">
                          <ArrowDown size={13} className="spd-ico-down" />
                          <span>Download</span>
                        </div>
                        <div className="spd-metric-figure mono tabular">
                          {shownDown > 0 ? (
                            <>
                              {shownDown.toFixed(1)}
                              <span className="spd-metric-unit">Mbps</span>
                            </>
                          ) : chanRunning && includeSpeed ? (
                            <span className="spd-metric-pending">…</span>
                          ) : (
                            <span className="spd-metric-pending">—</span>
                          )}
                        </div>
                        <div className="spd-metric-meta mono">
                          {chanReport?.download_bytes
                            ? `${(chanReport.download_bytes / (1024 * 1024)).toFixed(1)} MB · ${((chanReport.download_ms || 0) / 1000).toFixed(2)}s`
                            : includeSpeed
                              ? chanRunning
                                ? 'Cloudflare 10 MB stream'
                                : 'Run speed test to measure'
                              : 'Skipped (Ping Only mode)'}
                        </div>
                      </div>

                      {/* Upload */}
                      <div className="spd-hero-metric">
                        <div className="spd-metric-eyebrow">
                          <ArrowUp size={13} className="spd-ico-up" />
                          <span>Upload</span>
                        </div>
                        <div className="spd-metric-figure mono tabular">
                          {shownUp > 0 ? (
                            <>
                              {shownUp.toFixed(1)}
                              <span className="spd-metric-unit">Mbps</span>
                            </>
                          ) : chanRunning && includeSpeed ? (
                            <span className="spd-metric-pending">…</span>
                          ) : (
                            <span className="spd-metric-pending">—</span>
                          )}
                        </div>
                        <div className="spd-metric-meta mono">
                          {chanReport?.upload_bytes
                            ? `${(chanReport.upload_bytes / (1024 * 1024)).toFixed(1)} MB · ${((chanReport.upload_ms || 0) / 1000).toFixed(2)}s`
                            : includeSpeed
                              ? chanRunning
                                ? 'Cloudflare 4 MB uplink'
                                : 'Run speed test to measure'
                              : 'Skipped (Ping Only mode)'}
                        </div>
                      </div>

                      {/* Ping */}
                      <div className="spd-hero-metric">
                        <div className="spd-metric-eyebrow">
                          <Gauge size={13} />
                          <span>Ping (Median)</span>
                        </div>
                        <div className="spd-metric-figure mono tabular">
                          {medRtt > 0 ? (
                            <>
                              {medRtt}
                              <span className="spd-metric-unit">ms</span>
                            </>
                          ) : (
                            <span className="spd-metric-pending">—</span>
                          )}
                        </div>
                        <div className="spd-metric-meta mono">
                          ±{jitterVal} ms jitter · {lossVal}% loss
                        </div>
                      </div>
                    </div>

                    {/* Live Progress Bar during test */}
                    {chanRunning && chanProg && (
                      <div className="spd-live-bar">
                        <div className="spd-stage-pills">
                          {stageSteps.map((st, i) => (
                            <span
                              key={st.key}
                              className={`spd-stage-pill ${
                                i < activeStageIdx ? 'done' : i === activeStageIdx ? 'active' : ''
                              }`}
                            >
                              {st.label}
                            </span>
                          ))}
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--muted)' }}>
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            <RefreshCw size={12} className="vn-spin-ico" />
                            {chanProg.message}
                          </span>
                          <span className="mono tabular">
                            {chanProg.done}/{chanProg.total}
                          </span>
                        </div>
                        <div className="progress-line">
                          <div
                            style={{
                              width: `${Math.min(
                                100,
                                Math.round((chanProg.done / Math.max(1, chanProg.total)) * 100),
                              )}%`,
                            }}
                          />
                        </div>
                      </div>
                    )}

                    {/* Status & Suitability Footer */}
                    {chanReport && !chanRunning && (
                      <div className="spd-hero-footer">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                          <span
                            className={`tag ${
                              chanReport.verdict === 'ok'
                                ? 'tag-ok'
                                : chanReport.verdict === 'warn'
                                  ? 'tag-warn'
                                  : 'tag-bad'
                            }`}
                          >
                            {chanReport.verdict === 'ok'
                              ? 'Optimal'
                              : chanReport.verdict === 'warn'
                                ? 'Fair'
                                : 'Degraded'}
                          </span>
                          <span className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--muted)' }}>
                            <CountryBadge code={chanReport.exit_country} size="xs" />
                            <span>{fmtIP(chanReport.exit_ip)}</span>
                            <span>·</span>
                            <span>{chanReport.target_label}</span>
                          </span>
                        </div>

                        <div className="spd-suitability-row">
                          {qualityReady.map((q) => (
                            <span key={q.label} className={`spd-suit-item ${q.ok ? 'ok' : 'no'}`}>
                              <span className={`dot ${q.ok ? 'ok' : ''}`} />
                              {q.label}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </section>

                  {chanReport?.speed_error && (
                    <div className="notice notice-warn">
                      <span>Throughput test partial/failed: {chanReport.speed_error}</span>
                    </div>
                  )}

                  {/* Precision SVG Latency Telemetry Chart + 6-stat Ping Distribution */}
                  <section className="spd-chart-card">
                    <div className="spd-chart-head">
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 13.5 }}>Latency &amp; Jitter Trace</div>
                        <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 1 }}>
                          {hoverProbe
                            ? hoverProbe.ok
                              ? `Probe #${hoverProbe.seq} · ${hoverProbe.rtt_ms} ms (${
                                  hoverProbe.rtt_ms - medRtt >= 0 ? '+' : ''
                                }${hoverProbe.rtt_ms - medRtt} ms vs median)`
                              : `Probe #${hoverProbe.seq} · Dropped (${hoverProbe.error || 'timeout'})`
                            : `${displayedSamples.filter((s) => s.ok).length}/${displayedSamples.length || sampleCount} HTTP/2 keep-alive RTT probes`}
                        </div>
                      </div>
                      {medRtt > 0 && (
                        <span className="mono" style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                          MED {medRtt} ms · P95 {p95Rtt} ms
                        </span>
                      )}
                    </div>

                    <div className="spd-svg-wrap" onMouseLeave={() => setHoverProbe(null)}>
                      <svg
                        viewBox={`0 0 ${svgW} ${svgH}`}
                        className="spd-svg"
                        role="img"
                        aria-label="Latency probe time series"
                      >
                        <defs>
                          <linearGradient id="vnRttArea" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="var(--emerald)" stopOpacity="0.22" />
                            <stop offset="100%" stopColor="var(--emerald)" stopOpacity="0.01" />
                          </linearGradient>
                        </defs>

                        {/* Horizontal Hairline Grid */}
                        {[0, 0.5, 1].map((frac) => {
                          const y = padT + plotH * (1 - frac)
                          const val = Math.round(chartMaxMs * frac)
                          return (
                            <g key={frac}>
                              <line
                                x1={padL}
                                x2={svgW - padR}
                                y1={y}
                                y2={y}
                                className="spd-grid-line"
                              />
                              <text
                                x={svgW - padR + 6}
                                y={y + 3.5}
                                className="spd-axis-text"
                              >
                                {val} ms
                              </text>
                            </g>
                          )
                        })}

                        {/* Median Reference Line */}
                        {medianY !== null && (
                          <line
                            x1={padL}
                            x2={svgW - padR}
                            y1={medianY}
                            y2={medianY}
                            className="spd-median-line"
                          />
                        )}

                        {/* Area Fill & Stroke */}
                        {areaPath && <path d={areaPath} fill="url(#vnRttArea)" />}
                        {linePath && <path d={linePath} fill="none" className="spd-rtt-line" />}

                        {/* Probe Markers & Invisible Hover Columns */}
                        {displayedSamples.map((s, idx) => {
                          const cx = xFor(idx)
                          const cy = s.ok ? yFor(s.rtt_ms) : padT + 4
                          const isHovered = hoverProbe?.seq === s.seq
                          const colW = Math.max(8, plotW / Math.max(1, totalCols))
                          const toneClass = !s.ok
                            ? 'bad'
                            : s.rtt_ms > 260
                              ? 'warn'
                              : 'ok'
                          return (
                            <g key={s.seq} onMouseEnter={() => setHoverProbe(s)}>
                              {isHovered && (
                                <line
                                  x1={cx}
                                  x2={cx}
                                  y1={padT}
                                  y2={padT + plotH}
                                  className="spd-hover-rule"
                                />
                              )}
                              <circle
                                cx={cx}
                                cy={cy}
                                r={isHovered ? 4.5 : !s.ok ? 3.5 : 2.3}
                                className={`spd-dot ${toneClass} ${isHovered ? 'hovered' : ''}`}
                              />
                              <rect
                                x={cx - colW / 2}
                                y={0}
                                width={colW}
                                height={svgH}
                                fill="transparent"
                                style={{ cursor: 'crosshair' }}
                              />
                            </g>
                          )
                        })}
                      </svg>
                    </div>

                    {/* 6-Column Ping Statistics Strip */}
                    <div className="spd-ping-strip">
                      <div className="spd-ping-cell">
                        <span className="spd-ping-k">Min</span>
                        <span className="spd-ping-v mono">{minRtt || '—'} ms</span>
                      </div>
                      <div className="spd-ping-cell">
                        <span className="spd-ping-k">Average</span>
                        <span className="spd-ping-v mono">{avgRtt || '—'} ms</span>
                      </div>
                      <div className="spd-ping-cell">
                        <span className="spd-ping-k">Median</span>
                        <span className="spd-ping-v mono">{medRtt || '—'} ms</span>
                      </div>
                      <div className="spd-ping-cell">
                        <span className="spd-ping-k">P95</span>
                        <span className="spd-ping-v mono">{p95Rtt || '—'} ms</span>
                      </div>
                      <div className="spd-ping-cell">
                        <span className="spd-ping-k">Max</span>
                        <span className="spd-ping-v mono">{maxRtt || '—'} ms</span>
                      </div>
                      <div className="spd-ping-cell">
                        <span className="spd-ping-k">Jitter / Loss</span>
                        <span className="spd-ping-v mono">
                          ±{jitterVal} ms · {lossVal}%
                        </span>
                      </div>
                    </div>
                  </section>

                  {/* Handshake Timing + Tunnel Capabilities (2-Column Editorial Split) */}
                  {chanReport && (
                    <div className="spd-bottom-grid">
                      {/* Left: Connection Handshake Breakdown (Refined Tonal Bars) */}
                      <div className="card" style={{ padding: '16px 18px' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', marginBottom: 12 }}>
                          <span style={{ fontSize: 13.5, fontWeight: 600 }}>Connection Handshake</span>
                          <span className="mono tabular" style={{ fontSize: 12, color: 'var(--muted)' }}>
                            {chanReport.stages.total_ms} ms · {chanReport.stages.tls_version || 'TLS 1.3'}
                          </span>
                        </div>

                        {(() => {
                          const total = Math.max(
                            1,
                            chanReport.stages.dns_ms +
                              chanReport.stages.tcp_ms +
                              chanReport.stages.tls_ms +
                              chanReport.stages.ttfb_ms,
                          )
                          const stages = [
                            { label: 'DNS Lookup', ms: chanReport.stages.dns_ms, shade: 'var(--spd-seg-1)' },
                            { label: 'TCP Connect', ms: chanReport.stages.tcp_ms, shade: 'var(--spd-seg-2)' },
                            { label: 'TLS 1.3', ms: chanReport.stages.tls_ms, shade: 'var(--spd-seg-3)' },
                            { label: 'First Byte (TTFB)', ms: chanReport.stages.ttfb_ms, shade: 'var(--spd-seg-4)' },
                          ]
                          return (
                            <>
                              <div className="waterfall-bar">
                                {stages.map((st) => (
                                  <div
                                    key={st.label}
                                    style={{
                                      width: `${Math.max(4, Math.round((st.ms / total) * 100))}%`,
                                      background: st.shade,
                                    }}
                                    title={`${st.label}: ${st.ms} ms`}
                                  />
                                ))}
                              </div>
                              <div className="spd-handshake-rows">
                                {stages.map((st) => (
                                  <div key={st.label} className="spd-handshake-row">
                                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, color: 'var(--muted)' }}>
                                      <span className="spd-swatch" style={{ background: st.shade }} />
                                      {st.label}
                                    </span>
                                    <span className="mono tabular" style={{ fontWeight: 550 }}>
                                      {st.ms} ms
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </>
                          )
                        })()}
                      </div>

                      {/* Right: Tunnel Capabilities */}
                      <div className="card" style={{ padding: '16px 18px', display: 'flex', flexDirection: 'column', gap: 10 }}>
                        <div style={{ fontSize: 13.5, fontWeight: 600 }}>Tunnel Capabilities</div>
                        <div className="spd-cap-list">
                          <div className="spd-cap-row">
                            <div>
                              <div style={{ fontSize: 12.5, fontWeight: 550 }}>Post-Quantum TLS (ML-KEM)</div>
                              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                                {chanReport.recommend_tls_split
                                  ? 'Large ClientHello reset — enable TLS Split'
                                  : 'X25519MLKEM768 handshake passed cleanly'}
                              </div>
                            </div>
                            <span className={`tag ${chanReport.pq_tls_ok ? 'tag-ok' : 'tag-warn'}`}>
                              {chanReport.pq_tls_ok ? 'Passed' : 'Split Needed'}
                            </span>
                          </div>

                          <div className="spd-cap-row">
                            <div>
                              <div style={{ fontSize: 12.5, fontWeight: 550 }}>AI Streaming Hold (SSE)</div>
                              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                                {chanReport.sse_stream_ok
                                  ? `256 KB chunked stream held in ${chanReport.sse_stream_ms} ms`
                                  : chanReport.sse_stream_error || 'Stream interrupted'}
                              </div>
                            </div>
                            <span className={`tag ${chanReport.sse_stream_ok ? 'tag-ok' : 'tag-bad'}`}>
                              {chanReport.sse_stream_ok ? 'Stable' : 'Reset'}
                            </span>
                          </div>

                          <div className="spd-cap-row" style={{ borderBottom: 0, paddingBottom: 0 }}>
                            <div>
                              <div style={{ fontSize: 12.5, fontWeight: 550 }}>Benchmark Summary</div>
                              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                                {chanReport.summary_simple}
                              </div>
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <div className="card" style={{ textAlign: 'center', padding: '44px 24px' }}>
                  <Gauge size={26} style={{ color: 'var(--muted)', marginBottom: 8 }} />
                  <h2 style={{ margin: 0, fontSize: 17, fontWeight: 600 }}>
                    Internet Speed, Ping &amp; Stability Test
                  </h2>
                  <p
                    style={{
                      color: 'var(--vn-text-2)',
                      maxWidth: 460,
                      margin: '6px auto 18px',
                      lineHeight: 1.5,
                    }}
                  >
                    Measures real Download &amp; Upload speed (Mbps), Min/Avg/Median/P95/Max ping, jitter, packet loss, TLS 1.3 handshake timing, and AI streaming stability.
                  </p>
                  <button type="button" className="btn btn-primary btn-lg" onClick={runChannelBench}>
                    Run Speed &amp; Ping Test
                  </button>
                </div>
              )}
            </div>
          )
        })()}

        {/* ==================================================================
            VIEW 3: 11-VECTOR SECURITY AUDIT (Crystal-Clear Guided Flow)
           ================================================================== */}
        {subTab === 'vectors' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {/* Plain-Language Explainer + Direct Action Header */}
            <section className="card" style={{ padding: '18px 20px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, flexWrap: 'wrap' }}>
                <div style={{ maxWidth: 560 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <ShieldCheck size={18} style={{ color: 'var(--emerald)' }} />
                    <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 650 }}>
                      Safebox Audit (11 Checks)
                    </h2>
                  </div>
                  <p style={{ margin: '6px 0 0', fontSize: 13, color: 'var(--muted)', lineHeight: 1.5 }}>
                    Checks a <strong>Safebox</strong> with HTTP probes, gate tests, and generated browser settings. It does not measure live browser DNS or WebRTC traffic.
                  </p>
                </div>

                {vectorReport && (
                  <span className={`tag ${vectorReport.all_passed ? 'tag-ok' : 'tag-bad'}`}>
                    {vectorReport.passed_count}/{vectorReport.total_count}{' '}
                    {vectorReport.all_passed ? 'All Checks Passed' : 'Review Findings'}
                  </span>
                )}
              </div>

              {/* 3-Step Plain-Language Guide */}
              <div className="audit-steps-row">
                <div className="audit-step-box">
                  <span className="audit-step-num mono">01</span>
                  <div>
                    <div className="audit-step-title">What is a Safebox?</div>
                    <div className="audit-step-desc">
                      An isolated proxy gate + profile pinned to one Exit IP, separate from System VPN.
                    </div>
                  </div>
                </div>
                <div className="audit-step-box">
                  <span className="audit-step-num mono">02</span>
                  <div>
                    <div className="audit-step-title">Select or Start</div>
                    <div className="audit-step-desc">
                      Pick a Safebox below — VaultNet can start it automatically before running checks.
                    </div>
                  </div>
                </div>
                <div className="audit-step-box">
                  <span className="audit-step-num mono">03</span>
                  <div>
                    <div className="audit-step-title">Verify 11 Vectors</div>
                    <div className="audit-step-desc">
                      Checks gate rejection, HTTP exit addresses, IP reputation, and browser timezone.
                    </div>
                  </div>
                </div>
              </div>

              {/* Actionable Target Selector Bar */}
              <div className="audit-action-bar">
                {state.vaults.length === 0 ? (
                  <>
                    <div style={{ fontSize: 12.5, color: 'var(--muted)' }}>
                      No Safeboxes or cages created yet. Create one first to run the 11-vector isolation audit.
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => onNavigate('safeboxes')}
                    >
                      Open Cages &amp; Safeboxes <ArrowUpRight size={13} />
                    </button>
                  </>
                ) : (
                  <>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', flex: 1 }}>
                      <span style={{ fontSize: 12, color: 'var(--muted)', fontWeight: 500 }}>Target Safebox</span>
                      <DropdownSelect
                        size="sm"
                        style={{ width: 250 }}
                        ariaLabel="Target Safebox"
                        disabled={vectorRunning}
                        value={selectedAuditVault?.id || ''}
                        options={state.vaults.map((v) => {
                          const open = state.runtimes[v.id]?.state === 'ACTIVE_GUARDED'
                          return {
                            value: v.id,
                            label: v.name,
                            meta: open ? 'Running' : 'Stopped',
                          }
                        })}
                        onChange={setVectorVaultID}
                      />
                      <span className={`tag ${selectedAuditVaultActive ? 'tag-ok' : 'tag-neutral'}`}>
                        {selectedAuditVaultActive ? 'Active' : 'Stopped — will auto-start'}
                      </span>
                    </div>

                    <div style={{ display: 'flex', gap: 8 }}>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => onNavigate('safeboxes')}
                      >
                        Manage <ArrowUpRight size={12} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={vectorRunning}
                        onClick={() => void run11VectorCheck(true)}
                      >
                        <Play size={12} />
                        {vectorRunning
                          ? 'Running 11 Checks…'
                          : selectedAuditVaultActive
                            ? 'Run 11-Vector Audit'
                            : 'Start & Run Audit'}
                      </button>
                    </div>
                  </>
                )}
              </div>
            </section>

            {/* Result Banner when Audit Completed */}
            {vectorReport && (
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">
                        <span>{vectorReport.vault_name}</span>
                        <span className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--muted)' }}>
                          <CountryBadge code={vectorReport.exit_country} size="xs" />
                          <span>{fmtIP(vectorReport.exit_ip)}</span>
                        </span>
                      </div>
                      <div className="row-sub">
                        {vectorReport.passed_count} of {vectorReport.total_count} isolation vectors passed in {vectorReport.duration_ms} ms
                      </div>
                    </div>
                  </div>
                  <span className={`tag ${vectorReport.all_passed ? 'tag-ok' : 'tag-bad'}`}>
                    {vectorReport.all_passed ? 'All Checks Passed' : 'Review Findings'}
                  </span>
                </div>
              </div>
            )}

            {/* Upfront 11-Vector Checklist (Live Results OR Pending Preview) */}
            <div className="inset-group">
              {(vectorReport ? vectorReport.vectors : AUDIT_VECTORS_PREVIEW).map((item) => {
                const isResult = 'status' in item
                return (
                  <div key={item.id} className="inset-row">
                    <div className="row-leading">
                      {isResult ? (
                        <div
                          className={`row-glyph ${
                            item.status === 'pass' ? 'green' : item.status === 'warn' ? 'orange' : 'red'
                          }`}
                        >
                          {item.status === 'pass' ? (
                            <CheckCircle2 size={14} />
                          ) : (
                            <AlertTriangle size={14} />
                          )}
                        </div>
                      ) : (
                        <div className="row-glyph mono" style={{ fontSize: 11, fontWeight: 600 }}>
                          {String(item.index).padStart(2, '0')}
                        </div>
                      )}
                      <div>
                        <div className="row-title">{item.title}</div>
                        <div className="row-sub">
                          {isResult ? safeText(item.detail) : item.summary}
                        </div>
                      </div>
                    </div>
                    <div className="row-trailing">
                      {isResult ? (
                        <>
                          <span className="tabular mono" style={{ fontSize: 11.5, color: 'var(--vn-text-3)' }}>
                            {item.duration_ms} ms
                          </span>
                          <span
                            className={`tag ${
                              item.status === 'pass'
                                ? 'tag-ok'
                                : item.status === 'warn'
                                  ? 'tag-warn'
                                  : 'tag-bad'
                            }`}
                          >
                            {item.status === 'pass' ? 'Passed' : item.status === 'warn' ? 'Warning' : 'Failed'}
                          </span>
                        </>
                      ) : (
                        <span className="tag tag-neutral">Pending</span>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </>
  )
}
