import { useEffect, useRef, useState } from 'react'
import { Activity, ArrowUpRight, Box, Play, Power, Shield, Square } from 'lucide-react'
import {
  disablePFKillSwitch,
  enablePFKillSwitch,
  maskIP,
  oneClickStartCage,
  startSystemTUN,
  stopCage,
  stopSystemTUN,
  updateRouting,
} from '../api'
import { scanIsPartial, scanScore } from '../types'
import type { AppStateResponse } from '../types'
import { DropdownSelect } from './primitives/DropdownSelect'
import { SubscriptionQuotaBar, hasSubscriptionQuotaInfo } from './primitives/SubscriptionQuotaBar'
import { ToggleSwitch } from './primitives/ToggleSwitch'
import { stripLeadingFlag } from './primitives/CountryBadge'

interface Props {
  state: AppStateResponse
  hideIP: boolean
  busy: boolean
  onTogglePrimary: () => void
  onRefreshState: () => Promise<void>
  onOpenFullApp: () => void
}

function postToMac(msg: string): boolean {
  const wk = (
    window as unknown as {
      webkit?: { messageHandlers?: { vaultnet?: { postMessage: (m: string) => void } } }
    }
  ).webkit
  if (wk?.messageHandlers?.vaultnet) {
    wk.messageHandlers.vaultnet.postMessage(msg)
    return true
  }
  return false
}

export function MenuBarHUD({ state, hideIP, busy, onRefreshState, onOpenFullApp }: Props) {
  const rootRef = useRef<HTMLDivElement | null>(null)
  const [sysBusy, setSysBusy] = useState<string | null>(null)
  const [errMsg, setErrMsg] = useState('')

  const tunRunning = Boolean(state.system?.tun_running)
  const pfArmed = Boolean(state.system?.pf_enabled)
  const activeVaults = state.vaults.filter((v) => state.runtimes[v.id]?.state === 'ACTIVE_GUARDED')
  const primaryRT = activeVaults[0] ? state.runtimes[activeVaults[0].id] : undefined
  const isProtected = tunRunning || activeVaults.length > 0

  const cages = state.cages ?? []
  const cageStatuses = state.cage_statuses ?? {}
  const runningCages = cages.filter((c) => c.runtime_mode === 'container' && cageStatuses[c.id]?.running).length
  const latestScan = state.last_scans?.find((scan) => scan.target === 'host')
  const latestChan = state.last_channels?.[0]
  const activeNode =
    state.nodes.find((n) => n.id === state.routing.active_node_id) ?? state.nodes[0]
  const activeSub =
    state.subscriptions.find((s) => activeNode?.subscription_id && s.id === activeNode.subscription_id) ??
    state.subscriptions.find((s) => hasSubscriptionQuotaInfo(s)) ??
    state.subscriptions[0]

  const observedIP = primaryRT?.exit_ip || latestScan?.primary_ip
  const fmtIP = (ip?: string) => (hideIP ? maskIP(ip) : ip || 'Not connected')

  useEffect(() => {
    postToMac(isProtected ? 'status:connected' : 'status:disconnected')
  }, [isProtected])

  // Dynamically resize macOS NSPopover to exact content height (zero empty void or clipping)
  useEffect(() => {
    document.documentElement.classList.add('nx-menubar-page')
    const el = rootRef.current
    if (!el) return
    const syncHeight = () => {
      const h = Math.ceil(el.scrollHeight)
      if (h > 80) postToMac(`resizePopover:${h}`)
    }
    syncHeight()
    const raf = requestAnimationFrame(syncHeight)
    const ro = new ResizeObserver(syncHeight)
    ro.observe(el)
    return () => {
      cancelAnimationFrame(raf)
      ro.disconnect()
      document.documentElement.classList.remove('nx-menubar-page')
    }
  }, [cages.length, isProtected])

  function openMain() {
    if (!postToMac('showMain')) onOpenFullApp()
  }

  async function handleToggleVPN() {
    if (state.nodes.length === 0) {
      openMain()
      return
    }
    setSysBusy('vpn')
    setErrMsg('')
    try {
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
      setErrMsg(e instanceof Error ? e.message : 'Connection failed')
    } finally {
      setSysBusy(null)
    }
  }

  async function handleSelectMenuNode(nodeId: string) {
    setSysBusy('vpn')
    setErrMsg('')
    try {
      await updateRouting({
        ...state.routing,
        active_node_id: nodeId,
        transit_node_ids: [nodeId],
      })
      if (tunRunning) {
        await startSystemTUN()
      }
      await onRefreshState()
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : 'Protocol switch failed')
    } finally {
      setSysBusy(null)
    }
  }

  return (
    <div ref={rootRef} className="nx-mb-root">
      {/* Compact Header */}
      <div className="nx-mb-header">
        <div className="nx-mb-brand">
          <span className={`nx-pulse-dot sm ${isProtected ? 'ok' : ''}`} />
          <span>VaultNet</span>
        </div>
        <button type="button" className="nx-mb-open-pill" onClick={openMain}>
          <span>Open</span>
          <ArrowUpRight size={12} />
        </button>
      </div>

      {/* Main VPN Hero Power Card */}
      <div className={`nx-mb-hero ${isProtected ? 'live' : ''}`}>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div
            style={{
              fontSize: 13.5,
              fontWeight: 650,
              letterSpacing: '-0.01em',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
            }}
          >
            {isProtected
              ? stripLeadingFlag(activeNode?.name) || 'VPN Protected'
              : state.nodes.length > 0
                ? 'VPN Standby'
                : 'No Nodes Yet'}
          </div>
          <div className="mono nx-mb-ip-line" title={observedIP}>
            {isProtected
              ? `${fmtIP(observedIP)} · ${state.routing.mode === 'full_tunnel' ? 'Full' : 'Split'}`
              : state.nodes.length > 0
                ? `${state.nodes.length} nodes ready`
                : 'Import in VaultNet'}
          </div>
        </div>

        <button
          type="button"
          className={`nx-mb-power-btn ${isProtected ? 'live' : ''}`}
          disabled={sysBusy === 'vpn' || busy}
          onClick={() => void handleToggleVPN()}
          title={isProtected ? 'Disconnect VPN' : 'Connect VPN'}
          aria-label="Toggle VPN"
        >
          <Power size={17} strokeWidth={2.3} />
        </button>
      </div>

      {activeSub && hasSubscriptionQuotaInfo(activeSub) && (
        <SubscriptionQuotaBar sub={activeSub} compact />
      )}

      {state.nodes.length > 1 && (
        <DropdownSelect
          size="sm"
          disabled={sysBusy === 'vpn' || busy}
          value={state.routing.active_node_id || state.nodes[0]?.id || ''}
          ariaLabel="Switch VPN protocol or node"
          options={state.nodes.map((n) => ({
            value: n.id,
            label: stripLeadingFlag(n.name),
            meta: `${n.protocol.toUpperCase()}${
              n.transport && n.transport !== 'tcp' ? `/${n.transport.toUpperCase()}` : ''
            }`,
          }))}
          onChange={(v) => void handleSelectMenuNode(v)}
        />
      )}

      {errMsg && (
        <div className="notice notice-bad" style={{ padding: '7px 10px', fontSize: 11 }}>
          {errMsg}
        </div>
      )}

      {/* 2-Column Control Center Quick Tiles */}
      <div className="nx-mb-tiles">
        <div className="nx-mb-tile">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <Shield size={14} color={pfArmed ? 'var(--emerald)' : 'var(--muted)'} />
            <ToggleSwitch
              checked={pfArmed}
              busy={sysBusy === 'pf'}
              ariaLabel="Toggle Kill Switch"
              onChange={async (next) => {
                setSysBusy('pf')
                setErrMsg('')
                try {
                  if (next) await enablePFKillSwitch()
                  else await disablePFKillSwitch()
                  await onRefreshState()
                } catch (e) {
                  setErrMsg(e instanceof Error ? e.message : 'Kill Switch toggle failed')
                } finally {
                  setSysBusy(null)
                }
              }}
            />
          </div>
          <div>
            <div style={{ fontSize: 12, fontWeight: 600 }}>Kill Switch</div>
            <div style={{ fontSize: 10.5, color: 'var(--muted)' }}>
              {pfArmed
                ? 'pf Armed'
                : state.kill_switch.mode === 'targeted'
                  ? `${state.kill_switch.protected_ranges} CIDRs`
                  : 'Full Internet Lock'}
            </div>
          </div>
        </div>

        <button
          type="button"
          className="nx-mb-tile"
          style={{ textAlign: 'left', cursor: 'pointer' }}
          onClick={openMain}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <Box size={14} color={runningCages > 0 ? 'var(--emerald)' : 'var(--muted)'} />
            <ArrowUpRight size={13} color="var(--muted)" />
          </div>
          <div>
            <div style={{ fontSize: 12, fontWeight: 600 }}>Cages &amp; Safeboxes</div>
            <div style={{ fontSize: 10.5, color: 'var(--muted)' }}>
              {cages.length > 0 ? `${cages.length} configured` : 'Set up a cage'}
            </div>
          </div>
        </button>
      </div>

      {/* Cage quick controls */}
      {cages.length > 0 && (
        <div className="nx-mb-cages">
          {cages.slice(0, 3).map((c) => {
            const st = cageStatuses[c.id]
            const vrt = state.runtimes[c.vault_id]
            const live =
              c.runtime_mode === 'container'
                ? Boolean(st?.running)
                : vrt?.state === 'ACTIVE_GUARDED'
            const status =
              c.runtime_mode === 'native'
                ? live
                  ? 'Native · Safebox active'
                  : 'Native · Standby'
                : st?.running
                  ? 'Running'
                  : 'Stopped'
            const rowKey = 'cage-' + c.id
            return (
              <div key={c.id} className="nx-mb-cage-row">
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div
                    style={{
                      fontSize: 12,
                      fontWeight: 600,
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                    }}
                  >
                    {c.name || c.provider_name}
                  </div>
                  <div className="mono" style={{ fontSize: 10.5, color: 'var(--muted)' }}>
                    {status}
                    {vrt?.exit_country ? ` · ${vrt.exit_country}` : ''}
                  </div>
                </div>
                <button
                  type="button"
                  className="nx-mb-open-pill"
                  style={{ height: 22, padding: '0 8px' }}
                  disabled={sysBusy !== null || busy}
                  onClick={async () => {
                    setSysBusy(rowKey)
                    setErrMsg('')
                    try {
                      if (live) {
                        await stopCage(c.id)
                      } else {
                        await oneClickStartCage(c.id)
                      }
                      await onRefreshState()
                    } catch (e) {
                      setErrMsg(e instanceof Error ? e.message : 'Cage toggle failed')
                    } finally {
                      setSysBusy(null)
                    }
                  }}
                >
                  {live ? <Square size={10} /> : <Play size={10} />}
                  <span>{sysBusy === rowKey ? '…' : live ? 'Stop' : 'Start'}</span>
                </button>
              </div>
            )
          })}
        </div>
      )}

      {/* Tight Metric Footer Bar */}
      <div className="nx-mb-footer">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span>
            <span style={{ color: 'var(--muted)' }}>HTTP scan </span>
            <strong className="mono">{scanScore(latestScan) !== undefined ? `${scanScore(latestScan)}/100${scanIsPartial(latestScan) ? ' · Partial' : ''}` : '—'}</strong>
          </span>
          <span style={{ opacity: 0.25 }}>|</span>
          <span>
            <span style={{ color: 'var(--muted)' }}>RTT </span>
            <strong className="mono">{latestChan ? `${latestChan.median_rtt_ms}ms` : '—'}</strong>
          </span>
        </div>
        <button type="button" className="nx-mb-open-pill" style={{ height: 22, padding: '0 8px' }} onClick={openMain}>
          <Activity size={11} />
          <span>Check</span>
        </button>
      </div>
    </div>
  )
}
