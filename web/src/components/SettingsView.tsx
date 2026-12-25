import { useEffect, useRef, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BookOpen,
  Check,
  Copy,
  FileCheck2,
  ImageOff,
  OctagonPause,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Trash2,
} from 'lucide-react'
import {
  clearDiagnosticHistory,
  disablePFKillSwitch,
  enablePFKillSwitch,
  fetchSystemLogs,
  panicPauseAllVaults,
  pingNodes,
  refreshAllSubscriptions,
  resetPreferences,
  startSystemTUN,
  stripImageEXIF,
  syncGoogleCIDRs,
  triggerSystemWake,
  updateKillSwitchMode,
  updatePreferences,
  updateRouting,
  updateSubscriptionSettings,
} from '../api'
import type { AppearancePref } from '../App'
import type {
  AppPreferences,
  AppStateResponse,
  KillSwitchMode,
  RoutingMode,
  Subscription,
  TransitStrategy,
} from '../types'
import { DropdownSelect } from './primitives/DropdownSelect'
import { ToggleSwitch } from './primitives/ToggleSwitch'
import { WindowToolbar } from './primitives/WindowToolbar'

interface Props {
  state: AppStateResponse
  appearance: AppearancePref
  onChangeAppearance: (next: AppearancePref) => void
  hideIP: boolean
  onToggleHideIP: () => void
  guideDismissed: boolean
  onOpenGuide: () => void
  onResetGuide: () => void
  onRefreshState: () => Promise<void>
}

const DEFAULT_PREFS: AppPreferences = {
  launch_at_login: false,
  auto_connect_on_start: false,
  disconnect_on_quit: true,
  auto_arm_kill_switch: false,
  sync_app_timezone: true,
  auto_heal_keys: true,
  auto_sync_subs: true,
  default_sub_hours: 6,
  scan_timeout_sec: 7,
  default_bench_probes: 24,
  default_bench_speed: true,
  default_anchor_policy: 'static',
  default_tls_split: true,
  poll_interval_sec: 3,
  default_start_tab: 'deck',
}

const DOH_PRESETS = [
  { label: 'Cloudflare', value: '1.1.1.1' },
  { label: 'Quad9', value: '9.9.9.9' },
  { label: 'Google', value: '8.8.8.8' },
  { label: 'AdGuard', value: 'dns.adguard-dns.com' },
]

const SHORTCUTS = [
  { label: 'Overview', keys: '⌘1' },
  { label: 'Subscriptions & Nodes', keys: '⌘2' },
  { label: 'Routing Rules', keys: '⌘3' },
  { label: 'Diagnostics', keys: '⌘4' },
  { label: 'Cages & Safeboxes', keys: '⌘5' },
  { label: 'VPS & Tools', keys: '⌘6' },
  { label: 'Settings', keys: '⌘,' },
  { label: 'Command Palette', keys: '⌘K' },
]

type SettingsSection = 'general' | 'connection' | 'network' | 'security' | 'system'

export function SettingsView({
  state,
  appearance,
  onChangeAppearance,
  hideIP,
  onToggleHideIP,
  guideDismissed,
  onOpenGuide,
  onResetGuide,
  onRefreshState,
}: Props) {
  const [section, setSection] = useState<SettingsSection>('general')

  const prefs: AppPreferences = {
    ...DEFAULT_PREFS,
    ...(state.preferences ?? {}),
  }

  // Network & Tunnel form state
  const [mode, setMode] = useState<RoutingMode>(state.routing.mode)
  const [tunInterface, setTunInterface] = useState(state.routing.tun_interface || 'utun99')
  const [physicalNIC, setPhysicalNIC] = useState(state.routing.physical_nic || '')
  const [strictRoute, setStrictRoute] = useState(state.routing.strict_route ?? true)
  const [transitStrategy, setTransitStrategy] = useState<TransitStrategy>(
    state.routing.transit_strategy || 'urltest',
  )
  const [dnsStrategy, setDnsStrategy] = useState(state.routing.dns?.strategy || 'ipv4_only')
  const [remoteDoH, setRemoteDoH] = useState(
    state.routing.dns?.remote_doh || state.routing.remote_doh || '1.1.1.1',
  )
  const [bootstrapDNS, setBootstrapDNS] = useState(
    (state.routing.dns?.bootstrap_servers || ['77.88.8.8', '9.9.9.9']).join(', '),
  )
  const [fakeIP, setFakeIP] = useState(Boolean(state.routing.dns?.fake_ip))
  const [blockDoT853, setBlockDoT853] = useState(state.routing.dns?.block_dot_853 ?? true)

  // Live logs viewer state
  const [logs, setLogs] = useState<{ tun_log: string; xray_log: string } | null>(null)
  const [logTab, setLogTab] = useState<'tun' | 'xray'>('tun')
  const [loadingLogs, setLoadingLogs] = useState(false)

  const [busy, setBusy] = useState('')
  const [banner, setBanner] = useState('')
  const [error, setError] = useState('')
  const [exifMsg, setExifMsg] = useState('')
  const [copiedKey, setCopiedKey] = useState('')

  const lastSyncedRoutingSig = useRef<string>('')
  useEffect(() => {
    const r = state.routing
    const sig = JSON.stringify({
      mode: r.mode,
      tun: r.tun_interface || 'utun99',
      nic: r.physical_nic || '',
      strict: r.strict_route ?? true,
      ts: r.transit_strategy || 'urltest',
      ds: r.dns?.strategy || 'ipv4_only',
      doh: r.dns?.remote_doh || r.remote_doh || '1.1.1.1',
      bs: (r.dns?.bootstrap_servers || ['77.88.8.8', '9.9.9.9']).join(', '),
      fip: Boolean(r.dns?.fake_ip),
      dot: r.dns?.block_dot_853 ?? true,
    })
    if (sig === lastSyncedRoutingSig.current) return
    lastSyncedRoutingSig.current = sig
    setMode(r.mode)
    setTunInterface(r.tun_interface || 'utun99')
    setPhysicalNIC(r.physical_nic || '')
    setStrictRoute(r.strict_route ?? true)
    setTransitStrategy(r.transit_strategy || 'urltest')
    setDnsStrategy(r.dns?.strategy || 'ipv4_only')
    setRemoteDoH(r.dns?.remote_doh || r.remote_doh || '1.1.1.1')
    setBootstrapDNS((r.dns?.bootstrap_servers || ['77.88.8.8', '9.9.9.9']).join(', '))
    setFakeIP(Boolean(r.dns?.fake_ip))
    setBlockDoT853(r.dns?.block_dot_853 ?? true)
  }, [state.routing])

  // Load redacted logs automatically when user switches to System tab
  useEffect(() => {
    if (section === 'system' && !logs && !loadingLogs) {
      void loadLogs()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [section])

  const tunRunning = Boolean(state.system?.tun_running)
  const pfArmed = Boolean(state.system?.pf_enabled)
  const ksMode: KillSwitchMode = state.kill_switch.mode === 'targeted' ? 'targeted' : 'strict'

  async function patchPref(patch: Partial<AppPreferences>, label?: string) {
    setBusy(`pref:${Object.keys(patch)[0]}`)
    setError('')
    setBanner('')
    try {
      await updatePreferences({ ...prefs, ...patch })
      if (label) setBanner(label)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to save preference')
    } finally {
      setBusy('')
    }
  }

  async function handleResetPrefs() {
    setBusy('reset')
    setError('')
    setBanner('')
    try {
      await resetPreferences()
      setBanner('All application preferences restored to defaults.')
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to reset preferences')
    } finally {
      setBusy('')
    }
  }

  async function loadLogs() {
    setLoadingLogs(true)
    setError('')
    try {
      const res = await fetchSystemLogs()
      setLogs(res)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to fetch live logs')
    } finally {
      setLoadingLogs(false)
    }
  }

  async function saveNetworkSettings(reloadTunnel = false) {
    setBusy(reloadTunnel ? 'reload' : 'save')
    setError('')
    setBanner('')
    try {
      const nextDoH = remoteDoH.trim() || '1.1.1.1'
      const parsedBootstrap = bootstrapDNS
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      await updateRouting({
        ...state.routing,
        mode,
        tun_interface: tunInterface.trim() || 'utun99',
        strict_route: strictRoute,
        physical_nic: physicalNIC.trim() || undefined,
        transit_strategy: transitStrategy,
        remote_doh: nextDoH,
        dns: {
          bootstrap_servers: parsedBootstrap.length > 0 ? parsedBootstrap : ['77.88.8.8', '9.9.9.9'],
          remote_doh: nextDoH,
          backup_dohs: state.routing.dns?.backup_dohs || ['9.9.9.9'],
          strategy: dnsStrategy,
          tunnel_direct_queries: state.routing.dns?.tunnel_direct_queries,
          fake_ip: fakeIP,
          block_dot_853: blockDoT853,
          blocked_domains: state.routing.dns?.blocked_domains || [],
          static_hosts: state.routing.dns?.static_hosts || {},
        },
      })
      if (reloadTunnel && tunRunning && mode !== 'proxy_only') {
        await startSystemTUN()
        setBanner('Saved network settings and reloaded active VPN tunnel.')
      } else {
        setBanner('Network settings saved.')
      }
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to save network settings')
    } finally {
      setBusy('')
    }
  }

  async function handleTogglePF(enable: boolean) {
    setBusy('pf')
    setError('')
    setBanner('')
    try {
      if (enable) {
        const res = await enablePFKillSwitch()
        setBanner(`Kill Switch armed (${res.anchor}).`)
      } else {
        await disablePFKillSwitch()
        setBanner('Kill Switch disarmed.')
      }
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Kill Switch toggle failed')
    } finally {
      setBusy('')
    }
  }

  async function handleKSMode(nextMode: KillSwitchMode) {
    setBusy('ksmode')
    setError('')
    setBanner('')
    try {
      await updateKillSwitchMode(nextMode)
      setBanner(
        nextMode === 'strict'
          ? 'Kill Switch set to Full Internet Lock.'
          : 'Kill Switch set to AI & Google CIDRs Only.',
      )
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to switch Kill Switch mode')
    } finally {
      setBusy('')
    }
  }

  async function handleSyncCIDRs() {
    setBusy('cidrs')
    setError('')
    setBanner('')
    try {
      const res = await syncGoogleCIDRs()
      setBanner(`Synced ${res.prefix_count} protected Google/AI IP ranges into pf table.`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'CIDR sync failed')
    } finally {
      setBusy('')
    }
  }

  async function handleUpdateSub(sub: Subscription, patch: { auto_update?: boolean; update_hours?: number }) {
    setError('')
    try {
      await updateSubscriptionSettings(sub.id, patch)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to update subscription settings')
    }
  }

  async function handleSyncAllSubs() {
    setBusy('subs')
    setError('')
    setBanner('')
    try {
      const res = await refreshAllSubscriptions()
      setBanner(`Updated ${res.updated}/${res.total} subscription(s).`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Subscription sync failed')
    } finally {
      setBusy('')
    }
  }

  async function handlePingAllNodes() {
    setBusy('ping')
    setError('')
    setBanner('')
    try {
      const res = await pingNodes()
      const reachable = Object.values(res.latencies).filter((ms) => ms > 0).length
      setBanner(`Latency test finished: ${reachable}/${state.nodes.length} node(s) responded.`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Node latency test failed')
    } finally {
      setBusy('')
    }
  }

  async function handleFileStrip(file: File) {
    const buf = await file.arrayBuffer()
    let binary = ''
    const bytes = new Uint8Array(buf)
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i])
    try {
      const res = await stripImageEXIF(btoa(binary))
      const cleanBin = atob(res.clean_base64)
      const out = new Uint8Array(cleanBin.length)
      for (let i = 0; i < cleanBin.length; i++) out[i] = cleanBin.charCodeAt(i)
      const blob = new Blob([out], { type: res.mime })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `clean-${file.name}`
      a.click()
      URL.revokeObjectURL(url)
      setExifMsg(`Removed ${res.removed_segments} metadata block(s) and saved clean-${file.name}.`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'EXIF strip failed')
    }
  }

  async function handleClearHistory() {
    setBusy('clear')
    setError('')
    setBanner('')
    try {
      await clearDiagnosticHistory()
      setBanner('Cleared saved leak scan and speed test history.')
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to clear history')
    } finally {
      setBusy('')
    }
  }

  async function handleWakeGuard() {
    setBusy('wake')
    setError('')
    setBanner('')
    try {
      await triggerSystemWake()
      setBanner('Triggered Sleep/Wake Guard — active Safebox exit leases re-verifying.')
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Wake Guard trigger failed')
    } finally {
      setBusy('')
    }
  }

  async function handlePanicPause() {
    setBusy('panic')
    setError('')
    setBanner('')
    try {
      const res = await panicPauseAllVaults()
      setBanner(`Panic Pause froze ${res.frozen_count} active Safebox(es).`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Panic Pause failed')
    } finally {
      setBusy('')
    }
  }

  function copy(key: string, val: string) {
    void navigator.clipboard?.writeText(val)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(''), 1500)
  }

  const activeLogText = logTab === 'tun' ? logs?.tun_log || '' : logs?.xray_log || ''

  return (
    <>
      <WindowToolbar
        title="Settings"
        center={
          <div className="segmented" role="tablist" aria-label="Settings sections">
            {(
              [
                ['general', 'General'],
                ['connection', 'Connection'],
                ['network', 'Network & DNS'],
                ['security', 'Security'],
                ['system', 'System'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={section === id}
                className={section === id ? 'active' : ''}
                onClick={() => setSection(id)}
              >
                {label}
              </button>
            ))}
          </div>
        }
      />

      <div className="canvas-body canvas-form settings-grid">
        {error && <div className="notice notice-bad">{error}</div>}
        {banner && <div className="notice notice-ok">{banner}</div>}

        {/* ================================================================
            SECTION 1: GENERAL (Startup, Lifecycle, Behavior, Interface)
           ================================================================ */}
        {section === 'general' && (
          <>
            <div>
              <h3 className="settings-section-title">Startup &amp; Lifecycle</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Launch at Login (macOS)</div>
                      <div className="row-sub">
                        Registers a macOS LaunchAgent so VaultNet starts automatically when you sign in
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.launch_at_login}
                    busy={busy === 'pref:launch_at_login'}
                    ariaLabel="Launch at Login"
                    onChange={(v) =>
                      void patchPref(
                        { launch_at_login: v },
                        v ? 'Enabled Launch at Login (macOS LaunchAgent).' : 'Disabled Launch at Login.',
                      )
                    }
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Auto-Connect VPN on Launch</div>
                      <div className="row-sub">
                        Automatically brings up System VPN on your selected server when VaultNet opens
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.auto_connect_on_start}
                    busy={busy === 'pref:auto_connect_on_start'}
                    ariaLabel="Auto-Connect VPN on Launch"
                    onChange={(v) => void patchPref({ auto_connect_on_start: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Disconnect VPN on App Quit</div>
                      <div className="row-sub">
                        Cleanly shuts down <span className="mono">{state.routing.tun_interface || 'utun99'}</span> and restores direct macOS routing when quitting
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.disconnect_on_quit}
                    busy={busy === 'pref:disconnect_on_quit'}
                    ariaLabel="Disconnect VPN on App Quit"
                    onChange={(v) => void patchPref({ disconnect_on_quit: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Auto-Arm Kill Switch on Connect</div>
                      <div className="row-sub">
                        Automatically activates the macOS <span className="mono">pf</span> firewall anchor whenever System VPN starts
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.auto_arm_kill_switch}
                    busy={busy === 'pref:auto_arm_kill_switch'}
                    ariaLabel="Auto-Arm Kill Switch on Connect"
                    onChange={(v) => void patchPref({ auto_arm_kill_switch: v })}
                  />
                </div>
              </div>
            </div>

            <div>
              <h3 className="settings-section-title">Workspace &amp; Behavior</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Sync macOS App Timezone</div>
                      <div className="row-sub">
                        Runs <span className="mono">launchctl setenv TZ</span> to match your VPN exit region for GUI apps like Antigravity &amp; Claude
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.sync_app_timezone}
                    busy={busy === 'pref:sync_app_timezone'}
                    ariaLabel="Sync macOS App Timezone"
                    onChange={(v) => void patchPref({ sync_app_timezone: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Default Startup View</div>
                      <div className="row-sub">Which tab opens first when you launch VaultNet</div>
                    </div>
                  </div>
                  <DropdownSelect
                    size="sm"
                    style={{ width: 185 }}
                    value={prefs.default_start_tab}
                    ariaLabel="Default Startup View"
                    options={[
                      { value: 'deck', label: 'Overview' },
                      { value: 'aggregator', label: 'Subscriptions & Nodes' },
                      { value: 'routing', label: 'Routing Rules' },
                      { value: 'tests', label: 'Diagnostics' },
                      { value: 'safeboxes', label: 'Cages & Safeboxes' },
                      { value: 'setup', label: 'VPS & Tools' },
                      { value: 'settings', label: 'Settings' },
                    ]}
                    onChange={(v) => void patchPref({ default_start_tab: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Live Telemetry Refresh</div>
                      <div className="row-sub">How often the UI polls daemon tunnel, Kill Switch, and Cage status</div>
                    </div>
                  </div>
                  <div className="segmented">
                    {[1, 3, 5, 10].map((sec) => (
                      <button
                        key={sec}
                        type="button"
                        className={prefs.poll_interval_sec === sec ? 'active' : ''}
                        onClick={() => void patchPref({ poll_interval_sec: sec })}
                      >
                        {sec}s
                      </button>
                    ))}
                  </div>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Interactive Walkthrough Tour</div>
                      <div className="row-sub">
                        {guideDismissed
                          ? 'Completed — replay the spotlight tour anytime or re-enable on next launch'
                          : 'Active on startup until you click "Got it"'}
                      </div>
                    </div>
                  </div>
                  <div className="row-trailing">
                    {guideDismissed && (
                      <button type="button" className="btn-sm" onClick={onResetGuide}>
                        <RotateCcw size={12} /> Show on Startup
                      </button>
                    )}
                    <button type="button" className="btn btn-sm" onClick={onOpenGuide}>
                      <BookOpen size={12} /> Replay Tour
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <div>
              <h3 className="settings-section-title">Appearance &amp; Display</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Appearance Mode</div>
                      <div className="row-sub">
                        Follow macOS System automatically, or lock Dark OLED / Light Alabaster
                      </div>
                    </div>
                  </div>
                  <div className="segmented">
                    {(
                      [
                        ['system', 'System'],
                        ['dark', 'Dark'],
                        ['light', 'Light'],
                      ] as const
                    ).map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={appearance === val ? 'active' : ''}
                        onClick={() => onChangeAppearance(val)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Mask Exit IP Addresses</div>
                      <div className="row-sub">
                        Hides visible IPv4/IPv6 addresses in Overview, Diagnostics, and Menu Bar for screen sharing
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={hideIP}
                    ariaLabel="Mask Exit IP Addresses"
                    onChange={onToggleHideIP}
                  />
                </div>
              </div>
            </div>
          </>
        )}

        {/* ================================================================
            SECTION 2: CONNECTION & DIAGNOSTICS DEFAULTS
           ================================================================ */}
        {section === 'connection' && (
          <>
            <div>
              <h3 className="settings-section-title">Tunnel &amp; Subscription Automation</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Auto-Heal Rotated Keys (REALITY / XHTTP)</div>
                      <div className="row-sub">
                        If a node fails pre-flight verification, automatically refreshes its subscription and retries with the updated key
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.auto_heal_keys}
                    busy={busy === 'pref:auto_heal_keys'}
                    ariaLabel="Auto-Heal Rotated Keys"
                    onChange={(v) => void patchPref({ auto_heal_keys: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Background Subscription Auto-Sync</div>
                      <div className="row-sub">
                        Master switch for periodic background subscription updates
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.auto_sync_subs}
                    busy={busy === 'pref:auto_sync_subs'}
                    ariaLabel="Background Subscription Auto-Sync"
                    onChange={(v) => void patchPref({ auto_sync_subs: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Default Subscription Refresh Cadence</div>
                      <div className="row-sub">Default sync interval assigned to newly added subscription URLs</div>
                    </div>
                  </div>
                  <DropdownSelect
                    size="sm"
                    style={{ width: 145 }}
                    value={String(prefs.default_sub_hours)}
                    ariaLabel="Default Subscription Refresh Cadence"
                    options={[
                      { value: '1', label: 'Every 1 hour' },
                      { value: '3', label: 'Every 3 hours' },
                      { value: '6', label: 'Every 6 hours' },
                      { value: '12', label: 'Every 12 hours' },
                      { value: '24', label: 'Every 24 hours' },
                    ]}
                    onChange={(v) => void patchPref({ default_sub_hours: Number(v) })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Quick Node Maintenance</div>
                      <div className="row-sub">
                        {state.nodes.length} node(s) across {state.subscriptions.length} subscription(s)
                      </div>
                    </div>
                  </div>
                  <div className="row-trailing">
                    <button
                      type="button"
                      className="btn-sm"
                      disabled={busy !== '' || state.nodes.length === 0}
                      onClick={() => void handlePingAllNodes()}
                    >
                      <Activity size={12} /> {busy === 'ping' ? 'Pinging…' : 'Ping All Nodes'}
                    </button>
                    {state.subscriptions.length > 0 && (
                      <button
                        type="button"
                        className="btn-sm"
                        disabled={busy !== ''}
                        onClick={() => void handleSyncAllSubs()}
                      >
                        <RefreshCw size={12} className={busy === 'subs' ? 'vn-spin-ico' : ''} />
                        {busy === 'subs' ? 'Syncing…' : 'Sync All Subs'}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {state.subscriptions.length > 0 && (
              <div>
                <h3 className="settings-section-title">
                  Per-Subscription Schedules ({state.subscriptions.length})
                </h3>
                <div className="inset-group">
                  {state.subscriptions.map((sub) => (
                    <div key={sub.id} className="inset-row">
                      <div className="row-leading">
                        <div>
                          <div className="row-title">
                            <span>{sub.name}</span>
                            <span className="tag tag-neutral">{sub.node_count} nodes</span>
                          </div>
                          <div className="row-sub mono">{sub.host_hint || sub.url}</div>
                        </div>
                      </div>
                      <div className="row-trailing">
                        <DropdownSelect
                          size="xs"
                          style={{ width: 108 }}
                          value={String(sub.update_hours || 6)}
                          ariaLabel={`Sync interval for ${sub.name}`}
                          options={[
                            { value: '1', label: 'Every 1h' },
                            { value: '3', label: 'Every 3h' },
                            { value: '6', label: 'Every 6h' },
                            { value: '12', label: 'Every 12h' },
                            { value: '24', label: 'Every 24h' },
                          ]}
                          onChange={(v) => void handleUpdateSub(sub, { update_hours: Number(v) })}
                        />
                        <ToggleSwitch
                          size="sm"
                          checked={sub.auto_update ?? true}
                          ariaLabel={`Auto-update ${sub.name}`}
                          onChange={(v) => void handleUpdateSub(sub, { auto_update: v })}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <h3 className="settings-section-title">Diagnostics &amp; Speed Test Defaults</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Include Download &amp; Upload Speed Test</div>
                      <div className="row-sub">
                        Measures real Mbps throughput alongside ping &amp; jitter in Diagnostics by default
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.default_bench_speed}
                    busy={busy === 'pref:default_bench_speed'}
                    ariaLabel="Include Download and Upload Speed Test"
                    onChange={(v) => void patchPref({ default_bench_speed: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Default Ping Sample Count</div>
                      <div className="row-sub">Number of HTTP/2 RTT probes per Speed &amp; Stability benchmark</div>
                    </div>
                  </div>
                  <div className="segmented">
                    {[16, 24, 48, 64].map((n) => (
                      <button
                        key={n}
                        type="button"
                        className={prefs.default_bench_probes === n ? 'active' : ''}
                        onClick={() => void patchPref({ default_bench_probes: n })}
                      >
                        {n}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Leak Scanner Probe Timeout</div>
                      <div className="row-sub">Per-endpoint timeout when probing 21 AI &amp; regional services</div>
                    </div>
                  </div>
                  <div className="segmented">
                    {[5, 7, 10, 15].map((sec) => (
                      <button
                        key={sec}
                        type="button"
                        className={prefs.scan_timeout_sec === sec ? 'active' : ''}
                        onClick={() => void patchPref({ scan_timeout_sec: sec })}
                      >
                        {sec}s
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </>
        )}

        {/* ================================================================
            SECTION 3: NETWORK & DNS
           ================================================================ */}
        {section === 'network' && (
          <>
            <div>
              <h3 className="settings-section-title">Tunnel &amp; Interfaces</h3>
              <div className="inset-group">
                <div className="inset-row" style={{ flexWrap: 'wrap', gap: 10 }}>
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Default Routing Mode</div>
                      <div className="row-sub">Controls how System VPN splits local vs international traffic</div>
                    </div>
                  </div>
                  <div className="segmented">
                    {(
                      [
                        ['smart_split', 'RU Direct + VPN'],
                        ['selective_vpn', 'Selected Only'],
                        ['full_tunnel', 'Full VPN'],
                        ['proxy_only', 'Cages Only'],
                      ] as const
                    ).map(([m, label]) => (
                      <button
                        key={m}
                        type="button"
                        className={mode === m ? 'active' : ''}
                        onClick={() => setMode(m)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Strict Route (macOS DNS Capture)</div>
                      <div className="row-sub">
                        Captures macOS system DNS and all non-excluded routes cleanly inside <span className="mono">{tunInterface || 'utun99'}</span> — recommended for AI tools
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={strictRoute}
                    ariaLabel="Strict Route"
                    onChange={setStrictRoute}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">TUN Interface Name</div>
                      <div className="row-sub">macOS utun device pinned by sing-box and pf Kill Switch</div>
                    </div>
                  </div>
                  <input
                    className="input mono"
                    style={{ width: 140 }}
                    value={tunInterface}
                    onChange={(e) => setTunInterface(e.target.value)}
                    placeholder="utun99"
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Physical Network Interface</div>
                      <div className="row-sub">
                        Leave blank for auto-detect (currently <span className="mono">{state.environment.physical_nic || 'en0'}</span>)
                      </div>
                    </div>
                  </div>
                  <input
                    className="input mono"
                    style={{ width: 140 }}
                    value={physicalNIC}
                    onChange={(e) => setPhysicalNIC(e.target.value)}
                    placeholder={state.environment.physical_nic || 'en0'}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Multi-Node Transit Strategy</div>
                      <div className="row-sub">How VaultNet selects from multiple transit pool nodes</div>
                    </div>
                  </div>
                  <div className="segmented">
                    <button
                      type="button"
                      className={transitStrategy === 'urltest' ? 'active' : ''}
                      onClick={() => setTransitStrategy('urltest')}
                    >
                      Lowest Latency
                    </button>
                    <button
                      type="button"
                      className={transitStrategy === 'fallback' ? 'active' : ''}
                      onClick={() => setTransitStrategy('fallback')}
                    >
                      Priority Failover
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <div>
              <h3 className="settings-section-title">Encrypted DNS &amp; Anti-Leak</h3>
              <div className="inset-group">
                <div className="inset-row" style={{ alignItems: 'flex-start' }}>
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Remote DoH Resolver</div>
                      <div className="row-sub">Encrypted DNS-over-HTTPS server routed inside the VPN tunnel</div>
                      <div className="settings-preset-chips">
                        {DOH_PRESETS.map((p) => (
                          <button
                            key={p.value}
                            type="button"
                            className={`settings-preset-chip ${remoteDoH.trim() === p.value ? 'active' : ''}`}
                            onClick={() => setRemoteDoH(p.value)}
                          >
                            {p.label} ({p.value})
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                  <input
                    className="input mono"
                    style={{ width: 210 }}
                    value={remoteDoH}
                    onChange={(e) => setRemoteDoH(e.target.value)}
                    placeholder="1.1.1.1"
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Direct Bootstrap DNS</div>
                      <div className="row-sub">Comma-separated UDP resolvers for VPN server lookups and legacy direct-site DNS</div>
                    </div>
                  </div>
                  <input
                    className="input mono"
                    style={{ width: 210 }}
                    value={bootstrapDNS}
                    onChange={(e) => setBootstrapDNS(e.target.value)}
                    placeholder="77.88.8.8, 9.9.9.9"
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">IP Stack Strategy</div>
                      <div className="row-sub">IPv4 Only prevents dual-stack IPv6 leaks on Google &amp; AI APIs</div>
                    </div>
                  </div>
                  <DropdownSelect
                    size="sm"
                    style={{ width: 175 }}
                    ariaLabel="DNS IP strategy"
                    value={dnsStrategy}
                    options={[
                      { value: 'ipv4_only', label: 'IPv4 Only (Safe)' },
                      { value: 'prefer_ipv4', label: 'Prefer IPv4' },
                      { value: 'prefer_ipv6', label: 'Prefer IPv6' },
                    ]}
                    onChange={setDnsStrategy}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Block DNS-over-TLS (Port 853)</div>
                      <div className="row-sub">Rejects port 853 traffic handled by System VPN. Browser DoH usually uses port 443.</div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={blockDoT853}
                    ariaLabel="Block DoT Port 853"
                    onChange={setBlockDoT853}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">FakeIP Mode (198.18.0.0/15)</div>
                      <div className="row-sub">Experimental instant DNS responses inside TUN</div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={fakeIP}
                    ariaLabel="Toggle FakeIP Mode"
                    onChange={setFakeIP}
                  />
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button
                type="button"
                className="btn"
                disabled={busy !== ''}
                onClick={() => void saveNetworkSettings(false)}
              >
                {busy === 'save' ? 'Saving…' : 'Save Settings'}
              </button>
              {tunRunning && mode !== 'proxy_only' && (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy !== ''}
                  onClick={() => void saveNetworkSettings(true)}
                >
                  {busy === 'reload' ? 'Applying…' : 'Save & Reload Active VPN'}
                </button>
              )}
            </div>
          </>
        )}

        {/* ================================================================
            SECTION 4: SECURITY & PRIVACY
           ================================================================ */}
        {section === 'security' && (
          <>
            <div>
              <h3 className="settings-section-title">Kernel Firewall &amp; Emergency Controls</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">
                        <span>macOS pf Kill Switch</span>
                        <span className={`tag ${pfArmed ? 'tag-ok' : 'tag-neutral'}`}>
                          {pfArmed ? `Armed · ${state.system?.pf_rule_count || 0} rules` : 'Disarmed'}
                        </span>
                      </div>
                      <div className="row-sub">
                        Kernel anchor <span className="mono">{state.kill_switch.anchor_name}</span> pinned to{' '}
                        <span className="mono">{state.kill_switch.tun_interface || 'utun99'}</span>
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={pfArmed}
                    busy={busy === 'pf'}
                    ariaLabel="Toggle macOS pf Kill Switch"
                    onChange={(v) => void handleTogglePF(v)}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Kill Switch Scope</div>
                      <div className="row-sub">
                        {ksMode === 'strict'
                          ? 'Full Internet Lock — blocks all non-tunnel traffic when VPN disconnects'
                          : 'Targeted — blocks direct leaks to Google, OpenAI & Anthropic CIDRs only'}
                      </div>
                    </div>
                  </div>
                  <div className="segmented">
                    <button
                      type="button"
                      disabled={busy === 'ksmode'}
                      className={ksMode === 'strict' ? 'active' : ''}
                      onClick={() => void handleKSMode('strict')}
                    >
                      Full Lock
                    </button>
                    <button
                      type="button"
                      disabled={busy === 'ksmode'}
                      className={ksMode === 'targeted' ? 'active' : ''}
                      onClick={() => void handleKSMode('targeted')}
                    >
                      AI &amp; Google Only
                    </button>
                  </div>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Protected AI &amp; Google IP Ranges</div>
                      <div className="row-sub">
                        {state.kill_switch.protected_ranges || state.system?.pf_cidr_count || 0} CIDR prefixes loaded in pf table
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn-sm"
                    disabled={busy === 'cidrs'}
                    onClick={() => void handleSyncCIDRs()}
                  >
                    <RefreshCw size={12} className={busy === 'cidrs' ? 'vn-spin-ico' : ''} />
                    {busy === 'cidrs' ? 'Syncing…' : 'Sync CIDRs'}
                  </button>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Sleep / Wake Lease Guard</div>
                      <div className="row-sub">
                        Forces immediate Exit Anchor re-verification on all active Safeboxes
                        {state.system?.last_wake_at ? ` · Last wake: ${state.system.last_wake_at}` : ''}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy === 'wake'}
                    onClick={() => void handleWakeGuard()}
                  >
                    <ShieldAlert size={12} /> {busy === 'wake' ? 'Checking…' : 'Re-Verify Leases'}
                  </button>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Panic Pause All Safeboxes</div>
                      <div className="row-sub">Immediately severs and freezes all active isolated Safebox sockets</div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    disabled={busy === 'panic'}
                    onClick={() => void handlePanicPause()}
                  >
                    <OctagonPause size={12} /> {busy === 'panic' ? 'Freezing…' : 'Panic Pause'}
                  </button>
                </div>
              </div>
            </div>

            <div>
              <h3 className="settings-section-title">New Safebox Security Defaults</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Default Exit Anchor Policy</div>
                      <div className="row-sub">
                        Strictness when verifying a Safebox&apos;s pinned Exit IP against upstream drift
                      </div>
                    </div>
                  </div>
                  <DropdownSelect
                    size="sm"
                    style={{ width: 180 }}
                    value={prefs.default_anchor_policy}
                    ariaLabel="Default Exit Anchor Policy"
                    options={[
                      { value: 'static', label: 'Static IP (Strict)' },
                      { value: 'same_city', label: 'Same City' },
                      { value: 'same_region', label: 'Same Region' },
                      { value: 'same_country', label: 'Same Country' },
                      { value: 'any', label: 'Any (Unpinned)' },
                    ]}
                    onChange={(v) => void patchPref({ default_anchor_policy: v })}
                  />
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Default TLS ClientHello Split</div>
                      <div className="row-sub">
                        Enables anti-DPI TLS fragmentation by default when creating new Safeboxes
                      </div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={prefs.default_tls_split}
                    busy={busy === 'pref:default_tls_split'}
                    ariaLabel="Default TLS ClientHello Split"
                    onChange={(v) => void patchPref({ default_tls_split: v })}
                  />
                </div>
              </div>
            </div>

            <div>
              <h3 className="settings-section-title">Privacy Tools &amp; Local Data</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Lossless EXIF &amp; GPS Cleaner</div>
                      <div className="row-sub">
                        Strips GPS coordinates, camera serials, and XMP tags from JPEG/PNG locally without re-encoding
                      </div>
                      {exifMsg && (
                        <div style={{ fontSize: 12, color: 'var(--vn-ok)', marginTop: 4 }}>{exifMsg}</div>
                      )}
                    </div>
                  </div>
                  <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
                    <ImageOff size={13} /> Clean Image…
                    <input
                      type="file"
                      accept="image/jpeg,image/png"
                      style={{ display: 'none' }}
                      onChange={(e) => {
                        const file = e.target.files?.[0]
                        if (file) void handleFileStrip(file)
                      }}
                    />
                  </label>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Export Redacted Diagnostics Bundle</div>
                      <div className="row-sub">
                        {hideIP
                          ? 'Downloads summary metrics without IP addresses or node names.'
                          : 'Downloads network details and the latest audit with proxy credentials removed. The file may include IP addresses and node names.'}
                      </div>
                    </div>
                  </div>
                  <a
                    className="btn btn-sm"
                    href={hideIP ? '/api/diagnostics/export?hide_ip=1' : '/api/diagnostics/export'}
                    download="vaultnet-diagnostics.json"
                  >
                    <FileCheck2 size={13} /> Export JSON
                  </a>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Clear Diagnostic History</div>
                      <div className="row-sub">
                        Removes {state.last_scans.length} saved leak scan(s) and {state.last_channels.length} speed report(s)
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy === 'clear' || (state.last_scans.length === 0 && state.last_channels.length === 0)}
                    onClick={() => void handleClearHistory()}
                  >
                    <Trash2 size={12} /> {busy === 'clear' ? 'Clearing…' : 'Clear History'}
                  </button>
                </div>
              </div>
            </div>
          </>
        )}

        {/* ================================================================
            SECTION 5: SYSTEM, LIVE LOGS & RESET
           ================================================================ */}
        {section === 'system' && (
          <>
            {state.system?.conflicting_vpn && (
              <div className="notice notice-warn" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <AlertTriangle size={15} />
                <span>
                  Another active VPN detected (<strong className="mono">{state.system.conflicting_vpn}</strong>). Disable it to avoid routing or geo-location conflicts.
                </span>
              </div>
            )}

            <div>
              <h3 className="settings-section-title">Local Engines &amp; Privileged Helper</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">sing-box Core</div>
                      <div className="row-sub mono">
                        {state.environment.sing_box_path || 'Not found in PATH'}
                      </div>
                    </div>
                  </div>
                  <span className={`tag ${state.environment.sing_box_path ? 'tag-ok' : 'tag-bad'}`}>
                    {state.environment.sing_box_version || (state.environment.sing_box_path ? 'Installed' : 'Missing')}
                  </span>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Xray Core (VLESS REALITY / XHTTP / HY2)</div>
                      <div className="row-sub mono">
                        {state.environment.xray_path || 'Not found — install via brew install xray'}
                      </div>
                    </div>
                  </div>
                  <span className={`tag ${state.environment.xray_path ? 'tag-ok' : 'tag-warn'}`}>
                    {state.environment.xray_version
                      ? state.environment.xray_version.split('(')[0].trim()
                      : state.environment.xray_path
                        ? 'Installed'
                        : 'Optional'}
                  </span>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Privileged Helper Daemon (vaultnet-helper)</div>
                      <div className="row-sub">
                        Passwordless <span className="mono">utun99</span> TUN and <span className="mono">pf</span> Kill Switch control via LaunchDaemon
                      </div>
                    </div>
                  </div>
                  <span className={`tag ${state.environment.helper_installed ? 'tag-ok' : 'tag-warn'}`}>
                    {state.environment.helper_installed
                      ? `Installed${state.environment.helper_version ? ` · v${state.environment.helper_version}` : ''}`
                      : 'Prompt Mode'}
                  </span>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Cage Container Runtime</div>
                      <div className="row-sub">
                        {state.container_engine?.orbstack_running
                          ? `OrbStack active · Docker ${state.container_engine.version || ''}`
                          : state.container_engine?.docker_available
                            ? `Docker ${state.container_engine.version || ''}`
                            : 'Docker offline — Native process isolation available'}
                      </div>
                    </div>
                  </div>
                  <span className={`tag ${state.container_engine?.docker_available ? 'tag-ok' : 'tag-neutral'}`}>
                    {state.container_engine?.docker_available ? 'Ready' : 'Native Mode'}
                  </span>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Configuration Directory</div>
                      <div className="row-sub mono">{state.environment.data_dir}</div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn-sm"
                    onClick={() => copy('datadir', state.environment.data_dir)}
                  >
                    {copiedKey === 'datadir' ? <Check size={12} /> : <Copy size={12} />}
                    {copiedKey === 'datadir' ? 'Copied' : 'Copy Path'}
                  </button>
                </div>

                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Detected Browsers &amp; Physical NIC</div>
                      <div className="row-sub">
                        NIC <span className="mono">{state.environment.physical_nic || 'en0'}</span> ·{' '}
                        {state.environment.browsers.length > 0
                          ? state.environment.browsers.map((b) => b.name).join(', ')
                          : 'No Chromium browser detected'}
                      </div>
                    </div>
                  </div>
                  <span className="tag tag-neutral">
                    {state.nodes.length} nodes · {state.vaults.length} safeboxes
                  </span>
                </div>
              </div>
            </div>

            <div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
                <h3 className="settings-section-title" style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <Terminal size={12} /> Live Redacted Tunnel Logs
                </h3>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <div className="segmented">
                    <button
                      type="button"
                      className={logTab === 'tun' ? 'active' : ''}
                      onClick={() => setLogTab('tun')}
                    >
                      sing-box TUN
                    </button>
                    <button
                      type="button"
                      className={logTab === 'xray' ? 'active' : ''}
                      onClick={() => setLogTab('xray')}
                    >
                      Xray Bridge
                    </button>
                  </div>
                  <button
                    type="button"
                    className="btn-sm"
                    disabled={loadingLogs}
                    onClick={() => void loadLogs()}
                  >
                    <RefreshCw size={12} className={loadingLogs ? 'vn-spin-ico' : ''} />
                    {loadingLogs ? 'Loading…' : 'Refresh'}
                  </button>
                  {activeLogText && (
                    <button
                      type="button"
                      className="btn-sm"
                      onClick={() => copy('log', activeLogText)}
                    >
                      {copiedKey === 'log' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedKey === 'log' ? 'Copied' : 'Copy'}
                    </button>
                  )}
                </div>
              </div>
              <pre className="settings-log-box">
                {loadingLogs
                  ? 'Reading redacted tunnel logs…'
                  : activeLogText.trim() || 'No log output yet — connect System VPN to populate live logs.'}
              </pre>
            </div>

            <div>
              <h3 className="settings-section-title">Maintenance</h3>
              <div className="inset-group">
                <div className="inset-row">
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Reset Preferences to Defaults</div>
                      <div className="row-sub">
                        Restores all startup, automation, diagnostics, and Safebox defaults without deleting your nodes or subscriptions
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    disabled={busy === 'reset'}
                    onClick={() => void handleResetPrefs()}
                  >
                    <RotateCcw size={12} /> {busy === 'reset' ? 'Resetting…' : 'Reset Preferences'}
                  </button>
                </div>
              </div>
            </div>

            <div>
              <h3 className="settings-section-title">Keyboard Shortcuts</h3>
              <div className="card">
                <div className="settings-shortcut-list">
                  {SHORTCUTS.map((sc) => (
                    <div key={sc.label} className="settings-shortcut-item">
                      <span>{sc.label}</span>
                      <span className="kbd">{sc.keys}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </>
  )
}
