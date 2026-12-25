import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import {
  Activity,
  Box,
  Command,
  Eye,
  EyeOff,
  Globe,
  Home,
  Moon,
  RefreshCw,
  Server,
  Settings,
  Shield,
  Sun,
} from 'lucide-react'
import {
  fetchState,
  refreshAllSubscriptions,
  startSystemTUN,
  startVault,
  stopVault,
} from './api'
import { scanIsPartial, scanScore } from './types'
import type { AppStateResponse } from './types'
import { CommandDeckView } from './components/CommandDeckView'
import { MenuBarHUD } from './components/MenuBarHUD'
import { ErrorBoundary } from './components/primitives/ErrorBoundary'
import { triggerMacWindowDrag } from './components/primitives/WindowToolbar'
import { isAppVisible, subscribeAppVisibility } from './lib/visibility'

const AggregatorView = lazy(() =>
  import('./components/AggregatorView').then((m) => ({ default: m.AggregatorView })),
)
const SafeboxesView = lazy(() =>
  import('./components/SafeboxesView').then((m) => ({ default: m.SafeboxesView })),
)
const ChannelLeakTestView = lazy(() =>
  import('./components/ChannelLeakTestView').then((m) => ({ default: m.ChannelLeakTestView })),
)
const RoutingKillSwitchView = lazy(() =>
  import('./components/RoutingKillSwitchView').then((m) => ({ default: m.RoutingKillSwitchView })),
)
const SetupScriptsView = lazy(() =>
  import('./components/SetupScriptsView').then((m) => ({ default: m.SetupScriptsView })),
)
const SettingsView = lazy(() =>
  import('./components/SettingsView').then((m) => ({ default: m.SettingsView })),
)
const CommandPalette = lazy(() =>
  import('./components/primitives/CommandPalette').then((m) => ({ default: m.CommandPalette })),
)
const OnboardingGuide = lazy(() =>
  import('./components/primitives/OnboardingGuide').then((m) => ({ default: m.OnboardingGuide })),
)

function sameJSON<T>(a: T, b: T): boolean {
  if (a === b) return true
  try {
    return JSON.stringify(a) === JSON.stringify(b)
  } catch {
    return false
  }
}

/** Preserves unchanged top-level sub-object references across polls so forms & memoized subtrees don't churn. */
function stabilizeAppState(prev: AppStateResponse | null, next: AppStateResponse): AppStateResponse {
  if (!prev) return next
  const out: AppStateResponse = {
    preferences: sameJSON(prev.preferences, next.preferences) ? prev.preferences : next.preferences,
    nodes: sameJSON(prev.nodes, next.nodes) ? prev.nodes : next.nodes,
    subscriptions: sameJSON(prev.subscriptions, next.subscriptions) ? prev.subscriptions : next.subscriptions,
    vaults: sameJSON(prev.vaults, next.vaults) ? prev.vaults : next.vaults,
    cages: sameJSON(prev.cages, next.cages) ? prev.cages : next.cages,
    cage_folders: sameJSON(prev.cage_folders, next.cage_folders) ? prev.cage_folders : next.cage_folders,
    cage_statuses: sameJSON(prev.cage_statuses, next.cage_statuses) ? prev.cage_statuses : next.cage_statuses,
    idle_statuses: sameJSON(prev.idle_statuses, next.idle_statuses) ? prev.idle_statuses : next.idle_statuses,
    vault_counts: sameJSON(prev.vault_counts, next.vault_counts) ? prev.vault_counts : next.vault_counts,
    container_engine: sameJSON(prev.container_engine, next.container_engine)
      ? prev.container_engine
      : next.container_engine,
    accounts: sameJSON(prev.accounts, next.accounts) ? prev.accounts : next.accounts,
    runtimes: sameJSON(prev.runtimes, next.runtimes) ? prev.runtimes : next.runtimes,
    routing: sameJSON(prev.routing, next.routing) ? prev.routing : next.routing,
    kill_switch: sameJSON(prev.kill_switch, next.kill_switch) ? prev.kill_switch : next.kill_switch,
    system: sameJSON(prev.system, next.system) ? prev.system : next.system,
    last_scans: sameJSON(prev.last_scans, next.last_scans) ? prev.last_scans : next.last_scans,
    last_channels: sameJSON(prev.last_channels, next.last_channels) ? prev.last_channels : next.last_channels,
    environment: sameJSON(prev.environment, next.environment) ? prev.environment : next.environment,
  }
  const unchanged =
    out.preferences === prev.preferences &&
    out.nodes === prev.nodes &&
    out.subscriptions === prev.subscriptions &&
    out.vaults === prev.vaults &&
    out.cages === prev.cages &&
    out.cage_folders === prev.cage_folders &&
    out.cage_statuses === prev.cage_statuses &&
    out.idle_statuses === prev.idle_statuses &&
    out.vault_counts === prev.vault_counts &&
    out.container_engine === prev.container_engine &&
    out.accounts === prev.accounts &&
    out.runtimes === prev.runtimes &&
    out.routing === prev.routing &&
    out.kill_switch === prev.kill_switch &&
    out.system === prev.system &&
    out.last_scans === prev.last_scans &&
    out.last_channels === prev.last_channels &&
    out.environment === prev.environment
  return unchanged ? prev : out
}

export type Tab = 'deck' | 'aggregator' | 'safeboxes' | 'tests' | 'routing' | 'setup' | 'settings'
export type AppearancePref = 'system' | 'dark' | 'light'

const TAB_ITEMS: { id: Tab; label: string; icon: typeof Home }[] = [
  { id: 'deck', label: 'Overview', icon: Home },
  { id: 'aggregator', label: 'Subscriptions & Nodes', icon: Globe },
  { id: 'routing', label: 'Routing Rules', icon: Shield },
  { id: 'tests', label: 'Diagnostics', icon: Activity },
  { id: 'safeboxes', label: 'Cages', icon: Box },
  { id: 'setup', label: 'VPS & Tools', icon: Server },
  { id: 'settings', label: 'Settings', icon: Settings },
]

const GUIDE_ACK_KEY = 'vaultnet_guide_acked_v1'
const HIDE_IP_KEY = 'vaultnet_hide_ip'

export default function App() {
  const initParams = new URLSearchParams(window.location.search)
  const isMenuBarMode = initParams.get('mode') === 'menubar'
  const hasExplicitTabParam = Boolean(initParams.get('tab'))
  const appliedStartPrefsRef = useRef(false)

  const [tab, setTabState] = useState<Tab>(() => {
    const q = initParams.get('tab') as Tab | null
    if (q && ['deck', 'aggregator', 'safeboxes', 'tests', 'routing', 'setup', 'settings'].includes(q)) {
      return q
    }
    return 'deck'
  })
  const [navDir, setNavDir] = useState<'forward' | 'backward'>('forward')
  const setTab = useCallback((next: Tab) => {
    setTabState((prev) => {
      if (prev === next) return prev
      const prevIdx = TAB_ITEMS.findIndex((item) => item.id === prev)
      const nextIdx = TAB_ITEMS.findIndex((item) => item.id === next)
      setNavDir(nextIdx >= prevIdx ? 'forward' : 'backward')
      return next
    })
  }, [])
  const activeTabIdx = Math.max(0, TAB_ITEMS.findIndex((item) => item.id === tab))
  const [scanTarget, setScanTarget] = useState('host')
  const [hideIP, setHideIP] = useState(() => {
    if (initParams.get('hide_ip') === '1') return true
    try {
      return localStorage.getItem(HIDE_IP_KEY) === '1'
    } catch {
      return false
    }
  })
  const [guideDismissed, setGuideDismissed] = useState(() => {
    try {
      return localStorage.getItem(GUIDE_ACK_KEY) === '1'
    } catch {
      return false
    }
  })
  const [guideOpen, setGuideOpen] = useState(() => {
    if (isMenuBarMode) return false
    try {
      return localStorage.getItem(GUIDE_ACK_KEY) !== '1'
    } catch {
      return true
    }
  })
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [state, setState] = useState<AppStateResponse | null>(null)
  const [loadErr, setLoadErr] = useState('')
  const [busyMaster, setBusyMaster] = useState(false)
  const [syncingSubs, setSyncingSubs] = useState(false)
  const [appearance, setAppearance] = useState<AppearancePref>(() => {
    try {
      const saved = localStorage.getItem('vaultnet_theme') as AppearancePref | null
      if (saved === 'light' || saved === 'dark' || saved === 'system') return saved
    } catch {
      /* ignore */
    }
    return 'dark'
  })

  useEffect(() => {
    const resolve = (): 'light' | 'dark' => {
      if (appearance === 'light' || appearance === 'dark') return appearance
      return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
    }
    const apply = () => {
      const theme = resolve()
      document.documentElement.setAttribute('data-theme', theme)
      const wk = (
        window as unknown as {
          webkit?: { messageHandlers?: { vaultnet?: { postMessage: (m: string) => void } } }
        }
      ).webkit
      wk?.messageHandlers?.vaultnet?.postMessage(`theme:${theme}`)
    }
    apply()
    try {
      localStorage.setItem('vaultnet_theme', appearance)
    } catch {
      /* ignore */
    }
    const mq = window.matchMedia?.('(prefers-color-scheme: light)')
    mq?.addEventListener?.('change', apply)
    return () => mq?.removeEventListener?.('change', apply)
  }, [appearance])

  const fetchSeqRef = useRef(0)
  const inFlightRef = useRef(false)
  const [appVisible, setAppVisible] = useState(() => isAppVisible())

  const refresh = useCallback(async (force = true) => {
    if (!force && inFlightRef.current) return
    const seq = ++fetchSeqRef.current
    inFlightRef.current = true
    try {
      const next = await fetchState()
      if (seq < fetchSeqRef.current) return
      setState((prev) => stabilizeAppState(prev, next))
      setLoadErr('')
    } catch (e) {
      if (seq < fetchSeqRef.current) return
      setLoadErr(e instanceof Error ? e.message : 'Unable to connect to local VaultNet service')
    } finally {
      if (seq === fetchSeqRef.current) {
        inFlightRef.current = false
      }
    }
  }, [])

  useEffect(() => {
    void refresh(true)
    const onManualRefresh = () => void refresh(true)
    window.addEventListener('vaultnet:refresh', onManualRefresh)
    const unsubVis = subscribeAppVisibility((vis) => {
      setAppVisible(vis)
      if (vis) void refresh(true)
    })
    return () => {
      window.removeEventListener('vaultnet:refresh', onManualRefresh)
      unsubVis()
    }
  }, [refresh])

  const pollIntervalSec = Math.max(1, Math.min(30, state?.preferences?.poll_interval_sec ?? 3))
  useEffect(() => {
    if (!appVisible) return
    const timer = setInterval(() => void refresh(false), pollIntervalSec * 1000)
    return () => clearInterval(timer)
  }, [refresh, pollIntervalSec, appVisible])

  // Apply startup preferences (default start tab & auto-connect VPN) once on initial state load
  useEffect(() => {
    if (!state || appliedStartPrefsRef.current || isMenuBarMode) return
    appliedStartPrefsRef.current = true
    const prefs = state.preferences
    if (!prefs) return

    if (!hasExplicitTabParam && !guideOpen && prefs.default_start_tab) {
      const validTabs: Tab[] = ['deck', 'aggregator', 'safeboxes', 'tests', 'routing', 'setup', 'settings']
      if (validTabs.includes(prefs.default_start_tab as Tab)) {
        setTab(prefs.default_start_tab as Tab)
      }
    }

    if (
      prefs.auto_connect_on_start &&
      !state.system?.tun_running &&
      state.nodes.length > 0 &&
      state.routing.mode !== 'proxy_only'
    ) {
      void startSystemTUN()
        .then(() => refresh())
        .catch(() => {
          /* user will see standby state if upstream is unreachable */
        })
    }
  }, [state, isMenuBarMode, hasExplicitTabParam, guideOpen, refresh])

  useEffect(() => {
    try {
      localStorage.setItem(HIDE_IP_KEY, hideIP ? '1' : '0')
    } catch {
      /* ignore */
    }
  }, [hideIP])

  function handleAcknowledgeGuide() {
    setGuideDismissed(true)
    setGuideOpen(false)
    try {
      localStorage.setItem(GUIDE_ACK_KEY, '1')
    } catch {
      /* ignore */
    }
  }

  function handleResetGuide() {
    setGuideDismissed(false)
    setGuideOpen(true)
    try {
      localStorage.removeItem(GUIDE_ACK_KEY)
    } catch {
      /* ignore */
    }
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
      if ((e.metaKey || e.ctrlKey) && e.key === ',') {
        e.preventDefault()
        setTab('settings')
      }
      if ((e.metaKey || e.ctrlKey) && ['1', '2', '3', '4', '5', '6', '7'].includes(e.key)) {
        const idx = Number(e.key) - 1
        if (TAB_ITEMS[idx]) {
          e.preventDefault()
          setTab(TAB_ITEMS[idx].id)
        }
      }
    }
    const onNativeMenu = (e: Event) => {
      const detail = (e as CustomEvent<string>).detail
      if (detail === 'palette') {
        setPaletteOpen(true)
      } else if (detail?.startsWith('tab:')) {
        setTab(detail.slice(4) as Tab)
      }
    }
    window.addEventListener('keydown', onKey)
    window.addEventListener('vaultnet:menu', onNativeMenu)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('vaultnet:menu', onNativeMenu)
    }
  }, [setTab])

  const activeVaults = state
    ? state.vaults.filter((v) => state.runtimes[v.id]?.state === 'ACTIVE_GUARDED')
    : []
  const activeVaultCount = activeVaults.length
  const tunRunning = Boolean(state?.system?.tun_running)
  const isProtected = activeVaultCount > 0 || tunRunning

  useEffect(() => {
    const wk = (
      window as unknown as {
        webkit?: { messageHandlers?: { vaultnet?: { postMessage: (m: string) => void } } }
      }
    ).webkit
    wk?.messageHandlers?.vaultnet?.postMessage(isProtected ? 'status:connected' : 'status:disconnected')
  }, [isProtected])

  const latestScan = state?.last_scans?.find((scan) => scan.target === 'host')
  const cages = state?.cages ?? []
  const cageStatuses = state?.cage_statuses ?? {}
  const runningCages = cages.filter((c) => cageStatuses[c.id]?.running).length
  const isDark =
    appearance === 'dark' ||
    (appearance === 'system' &&
      typeof window !== 'undefined' &&
      !window.matchMedia?.('(prefers-color-scheme: light)').matches)

  async function handleTogglePrimary() {
    if (!state) return
    if (state.vaults.length === 0) {
      setTab(state.nodes.length === 0 ? 'aggregator' : 'safeboxes')
      return
    }
    const primary =
      state.vaults.find((v) => state.runtimes[v.id]?.state === 'ACTIVE_GUARDED') ?? state.vaults[0]
    if (!primary) return
    const isOpen = state.runtimes[primary.id]?.state === 'ACTIVE_GUARDED'
    setBusyMaster(true)
    try {
      if (isOpen) await stopVault(primary.id)
      else await startVault(primary.id)
      await refresh()
    } catch (e) {
      setLoadErr(e instanceof Error ? e.message : 'Connection toggle failed')
    } finally {
      setBusyMaster(false)
    }
  }

  async function handleQuickSyncSubscriptions() {
    if (!state || state.subscriptions.length === 0) {
      setTab('aggregator')
      return
    }
    setSyncingSubs(true)
    try {
      await refreshAllSubscriptions()
      await refresh()
    } catch (e) {
      setLoadErr(e instanceof Error ? e.message : 'Subscription sync failed')
    } finally {
      setSyncingSubs(false)
    }
  }

  function jumpToVaultScan(vaultId: string) {
    setScanTarget(`vault:${vaultId}`)
    setTab('tests')
  }

  if (isMenuBarMode && state) {
    return (
      <ErrorBoundary label="Menu Bar HUD" onReset={() => void refresh(true)}>
        <MenuBarHUD
          state={state}
          hideIP={hideIP}
          busy={busyMaster}
          onTogglePrimary={handleTogglePrimary}
          onRefreshState={refresh}
          onOpenFullApp={() => {
            window.location.search = ''
          }}
        />
      </ErrorBoundary>
    )
  }

  return (
    <div className="nx-app">
      <div className="nx-mac-dragbar" onMouseDown={triggerMacWindowDrag} />

      {/* Left Navigation Rail */}
      <div className="nx-rail-wrap">
        <aside className="nx-rail" aria-label="Primary navigation">
          <button
            type="button"
            className={`nx-brand-orb ${isProtected ? 'live' : ''}`}
            onClick={() => setTab('deck')}
            title="VaultNet"
          >
            <Shield size={16} />
          </button>

          <nav className="nx-rail-nav">
            <span
              className="nx-rail-indicator"
              aria-hidden="true"
              style={{ transform: `translateY(${activeTabIdx * 48}px)` }}
            />
            {TAB_ITEMS.map((item) => {
              const Icon = item.icon
              const isActive = tab === item.id
              const badge =
                item.id === 'safeboxes' && runningCages > 0
                  ? String(runningCages)
                  : item.id === 'tests' && scanScore(latestScan) !== undefined
                    ? `${scanScore(latestScan)}${scanIsPartial(latestScan) ? '*' : ''}`
                    : null
              const badgeOk =
                item.id === 'safeboxes' && runningCages > 0
              return (
                <button
                  key={item.id}
                  type="button"
                  data-tip={item.id === 'tests' && scanIsPartial(latestScan) ? 'Diagnostics · Partial results' : item.label}
                  data-tour={`rail-${item.id}`}
                  className={`nx-rail-btn ${isActive ? 'active' : ''}`}
                  onClick={() => {
                    if (item.id === 'tests') setScanTarget('host')
                    setTab(item.id)
                  }}
                  aria-label={item.label}
                >
                  <Icon size={18} strokeWidth={1.9} />
                  {badge && (
                    <span className={`nx-rail-badge ${badgeOk ? 'ok' : ''}`}>
                      {badge}
                    </span>
                  )}
                </button>
              )
            })}
          </nav>

          <div className="nx-rail-foot">
            <button
              type="button"
              data-tip={isDark ? 'Light Theme' : 'Dark Theme'}
              className="nx-rail-btn"
              onClick={() => setAppearance(isDark ? 'light' : 'dark')}
              aria-label="Toggle color theme"
            >
              {isDark ? <Sun size={17} /> : <Moon size={17} />}
            </button>
            <button
              type="button"
              data-tip={hideIP ? 'Show IPs' : 'Mask IPs'}
              className={`nx-rail-btn ${hideIP ? 'active' : ''}`}
              onClick={() => setHideIP((v) => !v)}
              aria-label="Toggle IP masking"
            >
              {hideIP ? <EyeOff size={17} /> : <Eye size={17} />}
            </button>
            <button
              type="button"
              data-tip="Commands (⌘K)"
              data-tour="rail-palette"
              className="nx-rail-btn"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open Command Palette"
            >
              <Command size={17} />
            </button>
          </div>
        </aside>
      </div>

      {/* Main Workspace */}
      <main className="nx-center">
        <header className="nx-topbar" onMouseDown={triggerMacWindowDrag}>
          <div className="nx-title-lockup">
            <span key={tab} className="nx-page-title td-text-swap">
              {TAB_ITEMS.find((t) => t.id === tab)?.label || 'VaultNet'}
            </span>
            <span className="nx-inline-badge">
              <span className={`nx-pulse-dot sm ${isProtected ? 'ok' : ''}`} />
              <span key={isProtected ? 'conn' : 'idle'} className="td-text-swap">
                {isProtected ? 'Connected' : 'Standby'}
              </span>
            </span>
          </div>

          <div className="nx-topbar-actions">
            {state && state.subscriptions.length > 0 && tab === 'deck' && (
              <button
                type="button"
                className="btn-sm"
                disabled={syncingSubs}
                onClick={() => void handleQuickSyncSubscriptions()}
                title="Refresh all VPN subscriptions"
              >
                <RefreshCw size={12} className={syncingSubs ? 'vn-spin-ico' : ''} />
                <span>{syncingSubs ? 'Syncing…' : 'Sync Subs'}</span>
              </button>
            )}
          </div>
        </header>

        {loadErr && <div className="notice notice-bad">{loadErr}</div>}

        {!state ? (
          <div className="nx-card" style={{ color: 'var(--muted)' }}>
            Connecting to local VaultNet service…
          </div>
        ) : (
          <div key={tab} data-dir={navDir} className={`nx-view-stage ${tab === 'safeboxes' ? 'is-workspace' : ''}`}>
            <ErrorBoundary
              key={tab}
              label={TAB_ITEMS.find((t) => t.id === tab)?.label}
              onReset={() => void refresh(true)}
            >
              <Suspense
                fallback={
                  <div className="nx-card" style={{ color: 'var(--muted)' }}>
                    Loading view…
                  </div>
                }
              >
                {tab === 'deck' ? (
                  <CommandDeckView
                    state={state}
                    hideIP={hideIP}
                    onToggleHideIP={() => setHideIP((v) => !v)}
                    onNavigate={setTab}
                    onRefreshState={refresh}
                    onScanVault={jumpToVaultScan}
                    onArmPrimary={handleTogglePrimary}
                    busyMaster={busyMaster}
                  />
                ) : tab === 'tests' ? (
                  <ChannelLeakTestView
                    state={state}
                    initialTarget={scanTarget}
                    hideIP={hideIP}
                    onToggleHideIP={() => setHideIP((v) => !v)}
                    onNavigate={setTab}
                    onRefreshState={refresh}
                  />
                ) : tab === 'safeboxes' ? (
                  <SafeboxesView
                    state={state}
                    hideIP={hideIP}
                    onRefreshState={refresh}
                    onScanVault={jumpToVaultScan}
                  />
                ) : tab === 'aggregator' ? (
                  <AggregatorView state={state} onRefreshState={refresh} />
                ) : tab === 'routing' ? (
                  <RoutingKillSwitchView state={state} onRefreshState={refresh} />
                ) : tab === 'settings' ? (
                  <SettingsView
                    state={state}
                    appearance={appearance}
                    onChangeAppearance={setAppearance}
                    hideIP={hideIP}
                    onToggleHideIP={() => setHideIP((v) => !v)}
                    guideDismissed={guideDismissed}
                    onOpenGuide={() => setGuideOpen(true)}
                    onResetGuide={handleResetGuide}
                    onRefreshState={refresh}
                  />
                ) : (
                  <SetupScriptsView
                    state={state}
                    onRefreshState={refresh}
                  />
                )}
              </Suspense>
            </ErrorBoundary>
          </div>
        )}
      </main>

      {paletteOpen && (
        <Suspense fallback={null}>
          <CommandPalette
            open={paletteOpen}
            state={state}
            onClose={() => setPaletteOpen(false)}
            onNavigate={setTab}
            onTogglePrimary={handleTogglePrimary}
            onToggleHideIP={() => setHideIP((v) => !v)}
            onOpenGuide={() => setGuideOpen(true)}
          />
        </Suspense>
      )}

      {guideOpen && (
        <Suspense fallback={null}>
          <OnboardingGuide
            open={guideOpen}
            state={state}
            activeTab={tab}
            onAcknowledge={handleAcknowledgeGuide}
            onRemindLater={() => setGuideOpen(false)}
            onNavigate={setTab}
          />
        </Suspense>
      )}
    </div>
  )
}
