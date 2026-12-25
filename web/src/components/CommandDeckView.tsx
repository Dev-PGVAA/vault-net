import { useEffect, useState } from 'react'
import {
  Activity,
  ArrowUpRight,
  Check,
  Globe,
  Plus,
  Power,
  RefreshCw,
  Shield,
} from 'lucide-react'
import {
  disablePFKillSwitch,
  enablePFKillSwitch,
  maskIP,
  pingNodes,
  refreshAllSubscriptions,
  startSystemTUN,
  stopSystemTUN,
  updateRouting,
  updateVaultNode,
} from '../api'
import { scanIsPartial, scanScore } from '../types'
import type { AppStateResponse, RoutingMode } from '../types'
import type { Tab } from '../App'
import { DotGlobe, type GlobeBeacon } from './primitives/DotGlobe'
import { ToggleSwitch } from './primitives/ToggleSwitch'
import { NodePicker } from './primitives/NodePicker'
import { CountryBadge, stripLeadingFlag } from './primitives/CountryBadge'
import {
  SubscriptionQuotaBar,
  formatSyncStamp,
  hasSubscriptionQuotaInfo,
} from './primitives/SubscriptionQuotaBar'

interface Props {
  state: AppStateResponse
  hideIP: boolean
  onToggleHideIP: () => void
  onNavigate: (tab: Tab) => void
  onRefreshState: () => Promise<void>
  onScanVault: (vaultId: string) => void
  onArmPrimary: () => void
  busyMaster: boolean
}

export function CommandDeckView({
  state,
  hideIP,
  onNavigate,
  onRefreshState,
  onArmPrimary,
  busyMaster,
}: Props) {
  const [busyID, setBusyID] = useState<string | null>(null)
  const [pendingNodeID, setPendingNodeID] = useState<string | null>(null)
  const [copiedID, setCopiedID] = useState<string | null>(null)
  const [toast, setToast] = useState<{ kind: 'ok' | 'bad'; text: string } | null>(null)

  useEffect(() => {
    setPendingNodeID(null)
  }, [state.routing.active_node_id])

  const tunRunning = Boolean(state.system?.tun_running)
  const pfArmed = Boolean(state.system?.pf_enabled)
  const activeVaults = state.vaults.filter((v) => state.runtimes[v.id]?.state === 'ACTIVE_GUARDED')
  const primaryVault = activeVaults[0] ?? state.vaults[0]
  const primaryRT = primaryVault ? state.runtimes[primaryVault.id] : undefined
  const isProtected = tunRunning || activeVaults.length > 0
  const isArming = busyID === 'connect' || busyMaster || primaryRT?.state === 'ARMING_VERIFYING'

  const cages = state.cages ?? []
  const cageStatuses = state.cage_statuses ?? {}
  const latestScan = state.last_scans?.find((scan) => scan.target === 'host')

  const effectiveActiveNodeID = pendingNodeID || state.routing.active_node_id || state.nodes[0]?.id || ''
  const activeNode =
    state.nodes.find((n) => n.id === effectiveActiveNodeID) ?? state.nodes[0]
  const activeSub =
    state.subscriptions.find((s) => activeNode?.subscription_id && s.id === activeNode.subscription_id) ??
    state.subscriptions.find((s) => hasSubscriptionQuotaInfo(s)) ??
    state.subscriptions[0]

  const observedIP = primaryRT?.exit_ip || latestScan?.primary_ip
  const observedIntel = observedIP && latestScan?.ip_intel ? latestScan.ip_intel[observedIP] : undefined
  const observedCountry =
    primaryRT?.exit_country ||
    observedIntel?.country ||
    activeNode?.country ||
    latestScan?.primary_country ||
    'NL'
  const observedCity = observedIntel?.city || undefined
  const fmtIP = (ip?: string) => (hideIP ? maskIP(ip) : ip || '—')

  const ruDirectEnabled = state.routing.rule_packs?.ru_direct ?? true
  const ipv6Preferred = state.routing.dns?.strategy === 'prefer_ipv6'

  const globeBeacons: GlobeBeacon[] = []
  if (isProtected) {
    globeBeacons.push({
      id: 'primary',
      label: activeNode?.name || 'System VPN',
      country: observedCountry || 'NL',
      color: '#34d399',
      active: true,
    })
  }
  cages.forEach((c, idx) => {
    const st = cageStatuses[c.id]
    if (st?.running) {
      globeBeacons.push({
        id: c.id,
        label: c.provider_name,
        country: st.exit_country || (idx === 0 ? 'NL' : 'US'),
        color: '#fafafa',
        active: true,
      })
    }
  })

  async function handleMainConnect() {
    if (state.nodes.length === 0) {
      onNavigate('aggregator')
      return
    }
    setBusyID('connect')
    setToast(null)
    try {
      if (state.vaults.length > 0 && !tunRunning && state.routing.mode === 'proxy_only') {
        onArmPrimary()
        return
      }
      if (!tunRunning) {
        if (!state.routing.active_node_id && state.nodes[0]) {
          await updateRouting({ ...state.routing, active_node_id: state.nodes[0].id })
        }
        await startSystemTUN()
      } else {
        await stopSystemTUN()
      }
      await onRefreshState()
    } catch (e) {
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'Connection failed' })
    } finally {
      setBusyID(null)
    }
  }

  async function handleSelectNode(nodeID: string) {
    setToast(null)
    setPendingNodeID(nodeID)
    try {
      await updateRouting({
        ...state.routing,
        active_node_id: nodeID,
        transit_node_ids: [nodeID],
      })
      const chosen = state.nodes.find((n) => n.id === nodeID)
      const protoSuffix = chosen
        ? ` (${chosen.protocol.toUpperCase()}${chosen.transport && chosen.transport !== 'tcp' ? `/${chosen.transport.toUpperCase()}` : ''})`
        : ''
      if (tunRunning) {
        setBusyID('connect')
        await startSystemTUN()
        if (chosen) {
          setToast({
            kind: 'ok',
            text: `Switched active tunnel to ${chosen.name}${protoSuffix}.`,
          })
        }
      } else if (state.routing.mode === 'proxy_only' && activeVaults[0]) {
        setBusyID('connect')
        await updateVaultNode(activeVaults[0].id, nodeID)
        if (chosen) {
          setToast({
            kind: 'ok',
            text: `Switched active Safebox "${activeVaults[0].name}" to ${chosen.name}${protoSuffix}.`,
          })
        }
      }
      await onRefreshState()
    } catch (e) {
      setPendingNodeID(null)
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'Node switch failed' })
    } finally {
      setBusyID(null)
    }
  }

  async function handleModeSwitch(nextMode: RoutingMode) {
    try {
      await updateRouting({ ...state.routing, mode: nextMode })
      if (tunRunning && nextMode !== 'proxy_only') {
        setBusyID('mode')
        await startSystemTUN()
      }
      await onRefreshState()
    } catch (e) {
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'Mode update failed' })
    } finally {
      setBusyID(null)
    }
  }

  async function handleToggleRUDirect(nextVal: boolean) {
    try {
      const nextPacks = { ...(state.routing.rule_packs || {}), ru_direct: nextVal }
      await updateRouting({ ...state.routing, rule_packs: nextPacks })
      if (tunRunning) {
        await startSystemTUN()
      }
      await onRefreshState()
    } catch (e) {
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'Rule update failed' })
    }
  }

  async function handleToggleIPv6(enable: boolean) {
    setBusyID('ipv6')
    setToast(null)
    try {
      const nextStrategy = enable ? 'prefer_ipv6' : 'ipv4_only'
      const prevDNS = state.routing.dns
      await updateRouting({
        ...state.routing,
        dns: {
          bootstrap_servers: prevDNS?.bootstrap_servers ?? ['1.1.1.1', '9.9.9.9', '223.5.5.5'],
          remote_doh: prevDNS?.remote_doh ?? state.routing.remote_doh ?? '1.1.1.1',
          backup_dohs: prevDNS?.backup_dohs ?? state.routing.backup_dohs ?? [],
          fake_ip: prevDNS?.fake_ip ?? false,
          block_dot_853: prevDNS?.block_dot_853 ?? false,
          blocked_domains: prevDNS?.blocked_domains ?? [],
          static_hosts: prevDNS?.static_hosts ?? {},
          tunnel_direct_queries: prevDNS?.tunnel_direct_queries,
          strategy: nextStrategy,
        },
      })
      if (tunRunning) {
        await startSystemTUN()
      }
      setToast({
        kind: 'ok',
        text: enable
          ? 'IPv6 preferred for AI & tunnel traffic (dual-stack fallback active).'
          : 'IPv4-only mode enabled (IPv6 suppressed).',
      })
      await onRefreshState()
    } catch (e) {
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'IPv6 switch failed' })
    } finally {
      setBusyID(null)
    }
  }

  async function handleTogglePF(enable: boolean) {
    setBusyID('pf')
    setToast(null)
    try {
      if (enable) await enablePFKillSwitch()
      else await disablePFKillSwitch()
      await onRefreshState()
    } catch (e) {
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'Kill Switch toggle failed' })
    } finally {
      setBusyID(null)
    }
  }

  async function handleQuickPingAll() {
    setBusyID('ping')
    setToast(null)
    try {
      await pingNodes({ mode: 'tcp' })
      await onRefreshState()
    } catch (e) {
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'Ping failed' })
    } finally {
      setBusyID(null)
    }
  }

  async function handleSyncSubs() {
    if (state.subscriptions.length === 0) {
      onNavigate('aggregator')
      return
    }
    setBusyID('subs')
    setToast(null)
    try {
      const res = await refreshAllSubscriptions()
      setToast({ kind: 'ok', text: `Updated ${res.updated}/${res.total} subscription(s).` })
      await onRefreshState()
    } catch (e) {
      setToast({ kind: 'bad', text: e instanceof Error ? e.message : 'Subscription update failed' })
    } finally {
      setBusyID(null)
    }
  }

  function copyText(id: string, val: string) {
    void navigator.clipboard?.writeText(val)
    setCopiedID(id)
    setTimeout(() => setCopiedID(null), 1600)
  }

  return (
    <div className="nx-deck-stack">
      {state.system?.conflicting_vpn && tunRunning && (
        <div className="notice notice-warn">
          <span>
            Another VPN tunnel (<span className="mono">{state.system.conflicting_vpn}</span>) is active at the same time as VaultNet. Disconnect the other VPN client so macOS routes AI traffic cleanly through VaultNet.
          </span>
        </div>
      )}
      {toast && (
        <div className={`notice ${toast.kind === 'ok' ? 'notice-ok' : 'notice-bad'}`}>
          {toast.text}
        </div>
      )}

      {/* HERO: Full-Curvature 3D Globe + Clean Connect Controls */}
      <section className={`nx-hero-globe-card ${isProtected ? 'is-live' : ''}`}>
        <div className="nx-globe-stage">
          <DotGlobe
            connected={isProtected}
            arming={isArming}
            primaryCountry={observedCountry}
            primaryCity={observedCity}
            beacons={globeBeacons}
            size={268}
          />
          <div className="nx-globe-float-pill">
            <span className={`nx-pulse-dot ${isProtected ? 'ok' : isArming ? 'warn' : ''}`} />
            {isProtected ? (
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <CountryBadge code={observedCountry} size="xs" />
                <span>{observedCity ? `${observedCity}, ${observedCountry}` : observedCountry}</span>
              </span>
            ) : (
              <span>Standby</span>
            )}
          </div>
        </div>

        <div className="nx-connect-panel">
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              width: '100%',
              gap: 10,
              flexWrap: 'wrap',
            }}
          >
            <div className="nx-connect-eyebrow">
              <span className={`nx-status-chip ${isProtected ? 'live' : ''}`}>
                <span className={`nx-pulse-dot ${isProtected ? 'ok' : isArming ? 'warn' : ''}`} />
                <span
                  key={isArming ? 'arm' : isProtected ? 'live' : 'off'}
                  className={isArming ? 'td-status-shimmer' : 'td-text-swap'}
                >
                  {isArming ? 'Connecting…' : isProtected ? 'Connected' : 'Disconnected'}
                </span>
              </span>

              {observedIP && (
                <button
                  type="button"
                  className="nx-ip-copy"
                  onClick={() => copyText('main-ip', observedIP)}
                  title="Copy observed Exit IP"
                >
                  <Globe size={12} />
                  <span className="mono">{fmtIP(observedIP)}</span>
                  {copiedID === 'main-ip' && (
                    <span key="ok" className="td-icon-pop">
                      <Check size={12} color="var(--emerald)" />
                    </span>
                  )}
                </button>
              )}
            </div>

            <label
              data-tour="kill-switch"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                fontSize: 12,
                color: 'var(--muted)',
                cursor: 'pointer',
              }}
              title="macOS pf firewall kill switch"
            >
              <Shield size={13} />
              <span>Kill Switch</span>
              <ToggleSwitch
                size="sm"
                checked={pfArmed}
                busy={busyID === 'pf'}
                ariaLabel="Toggle pf Kill Switch"
                onChange={(v) => void handleTogglePF(v)}
              />
            </label>
          </div>

          <div className="nx-connect-headline" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {activeNode && (
              <CountryBadge code={activeNode.country} name={activeNode.name} size="md" />
            )}
            <span style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' }}>
              {isProtected
                ? stripLeadingFlag(activeNode?.name) || primaryVault?.name || 'VPN Tunnel'
                : state.nodes.length > 0
                  ? stripLeadingFlag(activeNode?.name) || 'Ready to Connect'
                  : 'Add a Subscription or Node'}
            </span>
          </div>

          {state.nodes.length > 0 && (
            <div data-tour="node-picker" className="nx-node-picker" style={{ display: 'flex', gap: 8 }}>
              <NodePicker
                nodes={state.nodes}
                value={effectiveActiveNodeID}
                disabled={isArming}
                onChange={(id) => void handleSelectNode(id)}
              />
              <button
                type="button"
                className="btn"
                style={{ height: 40, padding: '0 11px' }}
                disabled={busyID === 'ping'}
                onClick={() => void handleQuickPingAll()}
                title="Ping all VPN servers"
              >
                <Activity size={14} className={busyID === 'ping' ? 'vn-spin-ico' : ''} />
              </button>
              <button
                type="button"
                className="btn"
                style={{ height: 40, padding: '0 13px' }}
                onClick={() => onNavigate('aggregator')}
                title="Manage Subscriptions & Nodes"
              >
                <Plus size={14} /> Subs
              </button>
            </div>
          )}

          <button
            type="button"
            data-tour="connect-btn"
            className={`nx-connect-btn ${isProtected ? 'connected' : ''} ${isArming ? 'arming' : ''}`}
            disabled={isArming}
            onClick={() => void handleMainConnect()}
          >
            <span className="nx-connect-btn-ring">
              <Power size={18} strokeWidth={2.3} />
            </span>
            <span
              key={isArming ? 'arm' : isProtected ? 'live' : state.nodes.length === 0 ? 'add' : 'idle'}
              className="td-text-swap"
            >
              {isArming
                ? 'Verifying Tunnel…'
                : isProtected
                  ? 'Disconnect VPN'
                  : state.nodes.length === 0
                    ? 'Add Subscription or Nodes'
                    : 'Connect VPN'}
            </span>
          </button>

          {/* 1-Click Routing Policy Switcher right on Home */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              width: '100%',
              gap: 8,
              flexWrap: 'wrap',
            }}
          >
            <div data-tour="routing-mode" className="segmented" style={{ flex: 1, display: 'flex' }}>
              {(
                [
                  ['smart_split', 'RU Direct + VPN'],
                  ['selective_vpn', 'Selected Only'],
                  ['full_tunnel', 'Full VPN'],
                ] as const
              ).map(([m, label]) => (
                <button
                  key={m}
                  type="button"
                  style={{ flex: 1 }}
                  disabled={busyID === 'mode'}
                  className={state.routing.mode === m ? 'active' : ''}
                  onClick={() => void handleModeSwitch(m)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* COMPACT 2-COLUMN OPERATIONAL ROW: Split Rules & Subscriptions (Left) + Cages & Audit (Right) */}
      <div className="nx-bento-2">
        {/* Card 1: Quick Routing & Subscriptions */}
        <section className="nx-card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div className="nx-card-head">
            <span style={{ fontWeight: 650, fontSize: 14.5 }}>Routing &amp; Subscriptions</span>
            <button
              type="button"
              className="btn-sm"
              onClick={() => onNavigate('routing')}
            >
              Rules <ArrowUpRight size={12} />
            </button>
          </div>

          <div className="nx-right-row" style={{ paddingTop: 0 }}>
            <div>
              <div style={{ fontSize: 13, fontWeight: 550 }}>Russia Direct (.ru, .рф, Banks)</div>
              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                Sber, T-Bank, Yandex, VK, Ozon, WB bypass VPN
              </div>
            </div>
            <ToggleSwitch
              size="sm"
              checked={ruDirectEnabled}
              ariaLabel="Toggle Russia Direct routing"
              onChange={(v) => void handleToggleRUDirect(v)}
            />
          </div>

          <div className="nx-right-row">
            <div>
              <div style={{ fontSize: 13, fontWeight: 550 }}>Prefer IPv6 (AI &amp; Dual-Stack)</div>
              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                {ipv6Preferred
                  ? 'IPv6 preferred for AI services & tunnel (IPv4 fallback)'
                  : 'Currently IPv4-only — turn on to route AI over IPv6'}
              </div>
            </div>
            <ToggleSwitch
              size="sm"
              checked={ipv6Preferred}
              busy={busyID === 'ipv6'}
              ariaLabel="Toggle Prefer IPv6 for AI and System VPN"
              onChange={(v) => void handleToggleIPv6(v)}
            />
          </div>

          <div className="nx-right-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 13, fontWeight: 550, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {activeSub
                    ? stripLeadingFlag(activeSub.name) || activeSub.name
                    : `${state.nodes.length} Node(s) Configured`}
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                  {activeSub
                    ? `${formatSyncStamp(activeSub.last_updated_at)} · Autoupdate - ${activeSub.update_hours || 6} h.`
                    : 'Add a subscription URL to track GB limit, expiry & auto-sync keys'}
                </div>
              </div>
              <button
                type="button"
                className="btn-sm"
                disabled={busyID === 'subs'}
                onClick={() => void handleSyncSubs()}
              >
                {state.subscriptions.length > 0 ? (
                  <>
                    <RefreshCw size={11} className={busyID === 'subs' ? 'vn-spin-ico' : ''} /> Update
                  </>
                ) : (
                  <>
                    <Plus size={12} /> Add Sub
                  </>
                )}
              </button>
            </div>
            {activeSub ? (
              <SubscriptionQuotaBar sub={activeSub} compact showEmptyState />
            ) : (
              <button
                type="button"
                className="vn-sub-quota-cta"
                onClick={() => onNavigate('aggregator')}
              >
                <span className="vn-sub-quota-track">
                  <span className="vn-sub-quota-label">No subscription URL — click to add &amp; view GB limit</span>
                </span>
              </button>
            )}
          </div>

          <div className="nx-right-row" style={{ borderBottom: 0, paddingBottom: 0 }}>
            <div>
              <div style={{ fontSize: 13, fontWeight: 550 }}>
                {scanScore(latestScan) !== undefined ? `HTTP scan · ${scanScore(latestScan)}/100${scanIsPartial(latestScan) ? ' · Partial' : ''}` : 'Visibility & Leak Check'}
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>
                {scanScore(latestScan) !== undefined && latestScan
                  ? `${latestScan.services.filter((s) => s.probe_type === 'cf_trace' && s.ip).length} trace responses with an exit IP`
                  : 'Check HTTP exit addresses and connection quality'}
              </div>
            </div>
            <button
              type="button"
              className="btn-sm"
              onClick={() => onNavigate('tests')}
            >
              <Activity size={12} /> Check
            </button>
          </div>
        </section>

        <section className="nx-card">
          <div className="nx-card-head">
            <div style={{ fontWeight: 650 }}>Cages &amp; Safeboxes</div>
            <button type="button" className="btn-sm" onClick={() => onNavigate('safeboxes')}>
              {cages.length ? 'Manage' : 'Set Up'} <ArrowUpRight size={12} />
            </button>
          </div>
          <div className="cages-muted">
            {cages.length
              ? `${cages.length} configured · ${cages.filter((cage) => cage.runtime_mode === 'container' && cageStatuses[cage.id]?.running).length} running containers`
              : 'Set up a program with its own home folder and a Safebox proxy.'}
          </div>
        </section>
      </div>
    </div>
  )
}
