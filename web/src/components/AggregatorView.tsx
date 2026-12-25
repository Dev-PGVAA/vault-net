import { useEffect, useMemo, useState } from 'react'
import {
  Activity,
  ArrowUpDown,
  Check,
  FileSearch,
  Pin,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  Zap,
} from 'lucide-react'
import {
  activateBestSubscriptionNode,
  addSubscription,
  deleteNode,
  deleteSubscription,
  discoverLocalClients,
  importLocalClient,
  importNodes,
  pingNodes,
  pingSubscription,
  refreshAllSubscriptions,
  refreshSubscription,
  startSystemTUN,
  updateRouting,
  updateSubscriptionSettings,
} from '../api'
import type { AppStateResponse, ImportAudit, LocalClientSource, PingNodeDetail, Subscription } from '../types'
import { CountryBadge, stripLeadingFlag } from './primitives/CountryBadge'
import { DropdownSelect } from './primitives/DropdownSelect'
import { InspectorDrawer } from './primitives/InspectorDrawer'
import {
  SubscriptionQuotaBar,
  formatSyncStamp,
} from './primitives/SubscriptionQuotaBar'
import { ToggleSwitch } from './primitives/ToggleSwitch'
import { WindowToolbar } from './primitives/WindowToolbar'

interface Props {
  state: AppStateResponse
  onRefreshState: () => Promise<void>
}

export function AggregatorView({ state, onRefreshState }: Props) {
  const [importTab, setImportTab] = useState<'subs' | 'local' | 'paste'>('subs')
  const [localSources, setLocalSources] = useState<LocalClientSource[]>([])
  const [scanningLocal, setScanningLocal] = useState(false)

  const [subName, setSubName] = useState('')
  const [subURL, setSubURL] = useState('')
  const [subSmart, setSubSmart] = useState(true)
  const [subStrategy, setSubStrategy] = useState<'lowest_latency' | 'failover'>('lowest_latency')
  const [subHours, setSubHours] = useState(state.preferences?.default_sub_hours ?? 6)
  const [subInclude, setSubInclude] = useState('')
  const [subExclude, setSubExclude] = useState('')
  const [subAutoPing, setSubAutoPing] = useState(true)
  const [subAutoSelect, setSubAutoSelect] = useState(false)
  const [subViaProxy, setSubViaProxy] = useState(false)
  const [editingSubID, setEditingSubID] = useState<string | null>(null)
  const [editSubDraft, setEditSubDraft] = useState<{
    name: string
    update_hours: number
    smart_enabled: boolean
    smart_strategy: string
    include_filter: string
    exclude_filter: string
    auto_ping_on_sync: boolean
    auto_select_best: boolean
    via_proxy: boolean
  } | null>(null)

  const [importText, setImportText] = useState('')
  const [searchQuery, setSearchQuery] = useState('')
  const [sourceFilter, setSourceFilter] = useState<string>('all')
  const [sortByLatency, setSortByLatency] = useState(false)
  const [lastAudit, setLastAudit] = useState<ImportAudit | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const [banner, setBanner] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [busySubID, setBusySubID] = useState<string | null>(null)
  const [pingingSubID, setPingingSubID] = useState<string | null>(null)
  const [pinging, setPinging] = useState(false)
  const [pingingNodeIDs, setPingingNodeIDs] = useState<Record<string, 'tcp' | 'proxy'>>({})
  const [pingDetails, setPingDetails] = useState<Record<string, PingNodeDetail>>({})

  async function scanLocal() {
    setScanningLocal(true)
    try {
      const res = await discoverLocalClients()
      setLocalSources(res.sources || [])
    } catch {
      /* ignore background scan errors */
    } finally {
      setScanningLocal(false)
    }
  }

  useEffect(() => {
    void scanLocal()
  }, [])

  async function handleImportLocal(src: LocalClientSource) {
    setBusy(true)
    setError('')
    setBanner('')
    try {
      const res = await importLocalClient(src.id)
      setLastAudit(res.audit)
      setBanner(`Synced ${res.audit.imported_count} node(s) from ${src.app_name}.`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Local import failed')
    } finally {
      setBusy(false)
    }
  }

  async function handleAddSub(e: React.FormEvent) {
    e.preventDefault()
    if (!subURL.trim()) return
    setBusy(true)
    setError('')
    setBanner('')
    try {
      const res = await addSubscription(
        subName.trim(),
        subURL.trim(),
        state.preferences?.auto_sync_subs ?? true,
        subHours,
        {
          smart_enabled: subSmart,
          smart_strategy: subStrategy,
          include_filter: subInclude.trim(),
          exclude_filter: subExclude.trim(),
          auto_ping_on_sync: subAutoPing,
          auto_select_best: subAutoSelect,
          via_proxy: subViaProxy,
        },
      )
      setSubName('')
      setSubURL('')
      setSubInclude('')
      setSubExclude('')
      setLastAudit(res.audit)
      const bestHint =
        res.subscription.best_node_name && res.subscription.best_latency_ms
          ? ` · Fastest: ${stripLeadingFlag(res.subscription.best_node_name)} (${res.subscription.best_latency_ms} ms)`
          : ''
      setBanner(
        `${res.subscription.smart_enabled ? 'Smart subscription' : 'Subscription'} "${res.subscription.name}" added (${res.audit.imported_count} nodes)${bestHint}.`,
      )
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Subscription fetch failed')
    } finally {
      setBusy(false)
    }
  }

  async function handlePingSub(sub: Subscription, mode: 'tcp' | 'proxy' = 'tcp') {
    setPingingSubID(sub.id)
    setError('')
    try {
      const res = await pingSubscription(sub.id, mode)
      if (res.details) {
        setPingDetails((prev) => ({ ...prev, ...res.details }))
      }
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Subscription ping failed')
    } finally {
      setPingingSubID(null)
    }
  }

  async function handleActivateBestSub(sub: Subscription) {
    setBusySubID(sub.id)
    setError('')
    setBanner('')
    try {
      const res = await activateBestSubscriptionNode(sub.id, {
        use_pool: Boolean(sub.smart_enabled),
        reping: !sub.best_latency_ms,
      })
      const poolText =
        res.transit_node_ids.length > 1
          ? ` (Smart Pool: ${res.transit_node_ids.length} nodes)`
          : ''
      setBanner(
        `Activated fastest node from "${sub.name}": ${stripLeadingFlag(res.best_node_name)}${res.best_latency_ms > 0 ? ` (${res.best_latency_ms} ms)` : ''}${poolText}${res.restarted_tun ? ' · TUN reloaded' : ''}.`,
      )
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to activate fastest node')
    } finally {
      setBusySubID(null)
    }
  }

  function openEditSub(sub: Subscription) {
    if (editingSubID === sub.id) {
      setEditingSubID(null)
      setEditSubDraft(null)
      return
    }
    setEditingSubID(sub.id)
    setEditSubDraft({
      name: sub.name,
      update_hours: sub.update_hours || 6,
      smart_enabled: Boolean(sub.smart_enabled),
      smart_strategy: sub.smart_strategy || 'lowest_latency',
      include_filter: sub.include_filter || '',
      exclude_filter: sub.exclude_filter || '',
      auto_ping_on_sync: Boolean(sub.auto_ping_on_sync ?? sub.smart_enabled),
      auto_select_best: Boolean(sub.auto_select_best),
      via_proxy: Boolean(sub.via_proxy),
    })
  }

  async function handleSaveEditSub(sub: Subscription) {
    if (!editSubDraft) return
    setBusySubID(sub.id)
    setError('')
    try {
      await updateSubscriptionSettings(sub.id, editSubDraft)
      setEditingSubID(null)
      setEditSubDraft(null)
      setBanner(`Saved settings for "${editSubDraft.name}". Click Update to re-apply filters.`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to save subscription settings')
    } finally {
      setBusySubID(null)
    }
  }

  async function handlePingSingleNode(nodeId: string, _nodeName: string, mode: 'tcp' | 'proxy' = 'tcp') {
    setPingingNodeIDs((prev) => ({ ...prev, [nodeId]: mode }))
    setError('')
    try {
      const res = await pingNodes({ node_id: nodeId, mode })
      if (res.details) {
        setPingDetails((prev) => ({ ...prev, ...res.details }))
      }
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Node ping failed')
    } finally {
      setPingingNodeIDs((prev) => {
        const next = { ...prev }
        delete next[nodeId]
        return next
      })
    }
  }

  async function handleRefreshSub(sub: Subscription) {
    setBusySubID(sub.id)
    setError('')
    setBanner('')
    try {
      const res = await refreshSubscription(sub.id)
      setLastAudit(res.audit)
      setBanner(`Updated "${sub.name}" (${res.audit.imported_count} nodes).`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Subscription update failed')
    } finally {
      setBusySubID(null)
    }
  }

  async function handleRefreshAllSubs() {
    setBusy(true)
    setError('')
    setBanner('')
    try {
      const res = await refreshAllSubscriptions()
      if (res.errors && res.errors.length > 0) {
        setError(res.errors.join(' · '))
      }
      setBanner(`Updated ${res.updated}/${res.total} subscription(s).`)
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Refresh failed')
    } finally {
      setBusy(false)
    }
  }

  async function handleToggleSubAuto(sub: Subscription, nextAuto: boolean) {
    try {
      await updateSubscriptionSettings(sub.id, { auto_update: nextAuto })
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to update setting')
    }
  }

  async function handleManualImport(e: React.FormEvent) {
    e.preventDefault()
    if (!importText.trim()) return
    setBusy(true)
    setError('')
    setBanner('')
    try {
      const res = await importNodes(importText, 'Manual')
      setImportText('')
      setLastAudit(res.audit)
      if (res.subscription) {
        setImportTab('subs')
        setBanner(`Detected subscription URL — added "${res.subscription.name}" (${res.audit.imported_count} nodes).`)
      } else {
        setBanner(`Imported ${res.audit.imported_count} node(s).`)
      }
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Import failed')
    } finally {
      setBusy(false)
    }
  }

  async function handlePingAll(nodeIds?: string[]) {
    setPinging(true)
    setError('')
    try {
      const res = await pingNodes(nodeIds && nodeIds.length > 0 ? { node_ids: nodeIds, mode: 'tcp' } : { mode: 'tcp' })
      if (res.details) {
        setPingDetails((prev) => ({ ...prev, ...res.details }))
      }
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Latency check failed')
    } finally {
      setPinging(false)
    }
  }

  async function selectActiveNode(nodeId: string) {
    setBusy(true)
    setError('')
    setBanner('')
    try {
      await updateRouting({
        ...state.routing,
        active_node_id: nodeId,
        transit_node_ids: [nodeId],
      })
      const chosen = state.nodes.find((n) => n.id === nodeId)
      if (state.system?.tun_running) {
        await startSystemTUN()
        if (chosen) {
          setBanner(`Switched active VPN tunnel to "${chosen.name}".`)
        }
      } else if (chosen) {
        setBanner(`Selected "${chosen.name}" as active VPN node.`)
      }
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Protocol switch failed')
    } finally {
      setBusy(false)
    }
  }

  const transitSet = useMemo(
    () =>
      new Set(
        state.routing.transit_node_ids && state.routing.transit_node_ids.length > 0
          ? state.routing.transit_node_ids
          : state.routing.active_node_id
            ? [state.routing.active_node_id]
            : [],
      ),
    [state.routing.transit_node_ids, state.routing.active_node_id],
  )

  async function toggleTransitPool(nodeId: string) {
    const current = new Set(transitSet)
    if (current.has(nodeId)) current.delete(nodeId)
    else current.add(nodeId)
    const list = Array.from(current)
    await updateRouting({
      ...state.routing,
      active_node_id: list[0] || '',
      transit_node_ids: list,
    })
    await onRefreshState()
  }

  async function pinFinalExit(nodeId: string) {
    const nextExit = state.routing.exit_hop_node_id === nodeId ? '' : nodeId
    await updateRouting({
      ...state.routing,
      exit_hop_node_id: nextExit,
    })
    await onRefreshState()
  }

  const sourceGroups = useMemo(() => {
    const groups: Array<{ key: string; label: string; count: number }> = [
      { key: 'all', label: 'All', count: state.nodes.length },
    ]
    for (const sub of state.subscriptions) {
      const cnt = state.nodes.filter((n) => n.subscription_id === sub.id).length
      groups.push({ key: `sub:${sub.id}`, label: sub.name, count: cnt })
    }
    const nonSubSources = new Map<string, number>()
    for (const n of state.nodes) {
      if (!n.subscription_id) {
        const src = n.source || 'Manual'
        nonSubSources.set(src, (nonSubSources.get(src) || 0) + 1)
      }
    }
    for (const [src, cnt] of nonSubSources.entries()) {
      groups.push({ key: `src:${src}`, label: src, count: cnt })
    }
    return groups
  }, [state.nodes, state.subscriptions])

  const filteredNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    const list = state.nodes.filter((n) => {
      if (sourceFilter.startsWith('sub:')) {
        if (n.subscription_id !== sourceFilter.slice(4)) return false
      } else if (sourceFilter.startsWith('src:')) {
        if (n.subscription_id || (n.source || 'Manual') !== sourceFilter.slice(4)) return false
      }
      if (!q) return true
      return (
        n.name.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q) ||
        (n.transport || '').toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        (n.source || '').toLowerCase().includes(q)
      )
    })
    if (!sortByLatency) return list
    return [...list].sort((a, b) => {
      const la = a.last_latency_ms && a.last_latency_ms > 0 ? a.last_latency_ms : 999999
      const lb = b.last_latency_ms && b.last_latency_ms > 0 ? b.last_latency_ms : 999999
      return la - lb
    })
  }, [state.nodes, searchQuery, sourceFilter, sortByLatency])

  const activeNodeID = state.routing.active_node_id || state.nodes[0]?.id || ''

  return (
    <>
      <WindowToolbar
        title="Subscriptions & Nodes"
        center={
          <div className="segmented" role="tablist" aria-label="VPN sources">
            <button
              type="button"
              role="tab"
              aria-selected={importTab === 'subs'}
              className={importTab === 'subs' ? 'active' : ''}
              onClick={() => setImportTab('subs')}
            >
              Subscriptions ({state.subscriptions.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={importTab === 'local'}
              className={importTab === 'local' ? 'active' : ''}
              onClick={() => setImportTab('local')}
            >
              Local Apps ({localSources.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={importTab === 'paste'}
              className={importTab === 'paste' ? 'active' : ''}
              onClick={() => setImportTab('paste')}
            >
              Paste Links
            </button>
          </div>
        }
        trailing={
          <>
            {lastAudit && (
              <button type="button" className="btn btn-sm" onClick={() => setDrawerOpen(true)}>
                <FileSearch size={12} /> Log
              </button>
            )}
            {state.subscriptions.length > 0 && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void handleRefreshAllSubs()}
                disabled={busy}
              >
                <RefreshCw size={12} className={busy ? 'vn-spin-ico' : ''} /> Update All
              </button>
            )}
            {state.nodes.length > 0 && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void handlePingAll()}
                disabled={pinging}
              >
                <Activity size={12} /> {pinging ? 'Testing…' : 'Ping Nodes'}
              </button>
            )}
          </>
        }
      />

      <div className="canvas-body canvas-wide">
        {error && <div className="notice notice-bad">{error}</div>}
        {banner && <div className="notice notice-ok">{banner}</div>}

        {/* Discovered Local Client Quick Sync Banner (e.g. Happ on macOS) */}
        {importTab === 'subs' && localSources.length > 0 && (
          <div
            className="inset-group"
            style={{ marginBottom: 14, borderColor: 'rgba(52, 211, 153, 0.25)' }}
          >
            {localSources.slice(0, 2).map((src) => (
              <div key={src.id} className="inset-row">
                <div className="row-leading">
                  <div>
                    <div className="row-title">
                      <span style={{ fontWeight: 600 }}>{src.app_name} detected on this Mac</span>
                      <span className="tag tag-ok">{src.estimated_nodes} live node(s)</span>
                    </div>
                    <div className="row-sub">
                      {src.profile_name} — sync active node (paste the subscription URL below to track GB limit &amp; expiry)
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busy || src.encrypted}
                  onClick={() => void handleImportLocal(src)}
                >
                  <RefreshCw size={12} /> Sync from {src.app_name}
                </button>
              </div>
            ))}
          </div>
        )}

        {/* Primary Source Management Card */}
        <div className="inset-group" style={{ marginBottom: 22 }}>
          {importTab === 'subs' ? (
            <>
              <form
                onSubmit={handleAddSub}
                className="inset-row"
                style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}
              >
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  <input
                    className="input mono"
                    style={{ flex: '2 1 250px' }}
                    placeholder="Paste subscription URL (https://...)"
                    value={subURL}
                    onChange={(e) => setSubURL(e.target.value)}
                    required
                  />
                  <input
                    className="input"
                    style={{ flex: '0 1 155px' }}
                    placeholder="Name (optional)"
                    value={subName}
                    onChange={(e) => setSubName(e.target.value)}
                  />
                  <button
                    type="button"
                    className={`btn btn-sm ${subSmart ? 'btn-emerald' : ''}`}
                    style={{ height: 32 }}
                    onClick={() => setSubSmart((v) => !v)}
                    title="Enable Smart Subscription (auto-ping, regex filters, fastest auto-pool)"
                  >
                    <Sparkles size={13} /> {subSmart ? 'Smart ON' : 'Smart'}
                  </button>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={busy || !subURL.trim()}
                  >
                    <Plus size={14} /> {busy ? 'Fetching…' : subSmart ? 'Add Smart Sub' : 'Add Subscription'}
                  </button>
                </div>

                {subSmart && (
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
                      gap: 8,
                      paddingTop: 8,
                      borderTop: '1px solid var(--border)',
                    }}
                  >
                    <div>
                      <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>
                        Smart Strategy
                      </span>
                      <DropdownSelect
                        size="md"
                        ariaLabel="Smart Strategy"
                        value={subStrategy}
                        options={[
                          { value: 'lowest_latency', label: 'Fastest (URLTest Pool)' },
                          { value: 'failover', label: 'Priority Failover' },
                        ]}
                        onChange={(v) => setSubStrategy(v as 'lowest_latency' | 'failover')}
                      />
                    </div>
                    <div>
                      <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>
                        Sync Interval
                      </span>
                      <DropdownSelect
                        size="md"
                        ariaLabel="Sync Interval"
                        value={String(subHours)}
                        options={[
                          { value: '1', label: 'Every 1h' },
                          { value: '3', label: 'Every 3h' },
                          { value: '6', label: 'Every 6h' },
                          { value: '12', label: 'Every 12h' },
                          { value: '24', label: 'Every 24h' },
                        ]}
                        onChange={(v) => setSubHours(Number(v))}
                      />
                    </div>
                    <label>
                      <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>
                        Include Filter (optional)
                      </span>
                      <input
                        className="input mono"
                        placeholder="DE, NL, US or Reality"
                        value={subInclude}
                        onChange={(e) => setSubInclude(e.target.value)}
                      />
                    </label>
                    <label>
                      <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>
                        Exclude Filter (optional)
                      </span>
                      <input
                        className="input mono"
                        placeholder="RU|Info|Expire"
                        value={subExclude}
                        onChange={(e) => setSubExclude(e.target.value)}
                      />
                    </label>
                    <div
                      style={{
                        gridColumn: '1 / -1',
                        display: 'flex',
                        gap: 16,
                        flexWrap: 'wrap',
                        alignItems: 'center',
                        fontSize: 12,
                        color: 'var(--muted)',
                        paddingTop: 2,
                      }}
                    >
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                        <ToggleSwitch size="sm" checked={subAutoPing} ariaLabel="Auto-ping after sync" onChange={setSubAutoPing} />
                        <span>Auto-ping on sync</span>
                      </label>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                        <ToggleSwitch size="sm" checked={subAutoSelect} ariaLabel="Auto-switch to fastest node" onChange={setSubAutoSelect} />
                        <span>Auto-select fastest</span>
                      </label>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                        <ToggleSwitch size="sm" checked={subViaProxy} ariaLabel="Fetch subscription via active VPN" onChange={setSubViaProxy} />
                        <span>Fetch via active VPN</span>
                      </label>
                    </div>
                  </div>
                )}
              </form>

              {state.subscriptions.length === 0 ? (
                <div style={{ padding: '16px 20px', fontSize: 12.5, color: 'var(--vn-text-2)' }}>
                  No subscriptions added yet. Paste any panel URL above (Remnawave, Marzban, 3x-ui, Happ, Clash, or Base64) to create a Smart Subscription with auto-ping, filtering, and fastest-node failover.
                </div>
              ) : (
                state.subscriptions.map((sub) => {
                  const isUpdating = busySubID === sub.id
                  const isPingingSub = pingingSubID === sub.id
                  const isEditing = editingSubID === sub.id && editSubDraft !== null
                  const subNodes = state.nodes.filter((n) => n.subscription_id === sub.id)
                  const firstCountry = subNodes.find((n) => n.country)?.country

                  return (
                    <div
                      key={sub.id}
                      className="inset-row vn-sub-card"
                      style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: 12,
                          flexWrap: 'wrap',
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div className="row-title" style={{ flexWrap: 'wrap', gap: 7 }}>
                            <CountryBadge code={firstCountry} name={sub.name} size="sm" />
                            <span style={{ fontWeight: 650, fontSize: 14 }}>
                              {stripLeadingFlag(sub.name) || sub.name}
                            </span>
                            {sub.smart_enabled && (
                              <span className="tag tag-ok" style={{ display: 'inline-flex', alignItems: 'center', gap: 3 }}>
                                <Sparkles size={10} /> Smart · {sub.smart_strategy === 'failover' ? 'Failover' : 'Fastest'}
                              </span>
                            )}
                            <span className="tag tag-neutral">{sub.node_count} nodes</span>
                            {sub.best_node_name && sub.best_latency_ms && sub.best_latency_ms > 0 ? (
                              <span className="tag tag-ok mono">
                                Best: {stripLeadingFlag(sub.best_node_name)} · {sub.best_latency_ms}ms
                              </span>
                            ) : null}
                          </div>
                          <div className="row-sub" style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginTop: 3 }}>
                            <span className="tabular">{formatSyncStamp(sub.last_updated_at)}</span>
                            <span>|</span>
                            <span>
                              {sub.auto_update ?? true
                                ? `Autoupdate - ${sub.update_hours || 6} h.`
                                : 'Manual update'}
                            </span>
                            {sub.host_hint && (
                              <>
                                <span>·</span>
                                <span className="mono">{sub.host_hint}</span>
                              </>
                            )}
                            {sub.include_filter ? <span className="mono">· +{sub.include_filter}</span> : null}
                            {sub.exclude_filter ? <span className="mono">· -{sub.exclude_filter}</span> : null}
                          </div>
                          {sub.last_error && (
                            <div style={{ fontSize: 11.5, color: 'var(--vn-bad)', marginTop: 3 }}>
                              {sub.last_error}
                            </div>
                          )}
                        </div>

                        <div className="row-trailing" style={{ flexWrap: 'wrap' }}>
                          <label
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 6,
                              fontSize: 11.5,
                              color: 'var(--vn-text-2)',
                              cursor: 'pointer',
                            }}
                            title="Automatically refresh nodes & rotated REALITY keys in background"
                          >
                            <span>Auto</span>
                            <ToggleSwitch
                              size="sm"
                              checked={sub.auto_update ?? true}
                              ariaLabel={`Auto-update ${sub.name}`}
                              onChange={(val) => void handleToggleSubAuto(sub, val)}
                            />
                          </label>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy || isUpdating || isPingingSub}
                            onClick={() => void handlePingSub(sub, 'tcp')}
                            title="Ping all servers in this subscription"
                          >
                            <Activity size={12} className={isPingingSub ? 'vn-spin-ico' : ''} />
                            <span>{isPingingSub ? 'Pinging…' : 'Ping'}</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-emerald"
                            disabled={busy || isUpdating || isPingingSub || sub.node_count === 0}
                            onClick={() => void handleActivateBestSub(sub)}
                            title={
                              sub.smart_enabled
                                ? 'Switch VPN to top fastest servers from this Smart Subscription'
                                : 'Switch VPN to the fastest reachable server in this subscription'
                            }
                          >
                            <Zap size={12} />
                            <span>{sub.smart_enabled ? 'Smart Best' : 'Fastest'}</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy || isUpdating}
                            onClick={() => void handleRefreshSub(sub)}
                          >
                            <RefreshCw size={12} className={isUpdating ? 'vn-spin-ico' : ''} />
                            <span>{isUpdating ? 'Updating…' : 'Update'}</span>
                          </button>
                          <button
                            type="button"
                            className={`toolbar-icon-btn ${isEditing ? 'is-active' : ''}`}
                            disabled={busy || isUpdating}
                            onClick={() => openEditSub(sub)}
                            title="Smart Subscription settings"
                            aria-label={`Settings for ${sub.name}`}
                          >
                            <SlidersHorizontal size={13} />
                          </button>
                          <button
                            type="button"
                            className="toolbar-icon-btn"
                            disabled={busy || isUpdating}
                            onClick={async () => {
                              await deleteSubscription(sub.id)
                              await onRefreshState()
                            }}
                            aria-label={`Delete ${sub.name}`}
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </div>

                      <SubscriptionQuotaBar sub={sub} showEmptyState />

                      {isEditing && editSubDraft && (
                        <div
                          style={{
                            display: 'grid',
                            gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
                            gap: 8,
                            padding: 10,
                            borderRadius: 8,
                            border: '1px solid var(--border)',
                            background: 'var(--surface-elevated)',
                          }}
                        >
                          <label>
                            <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>Name</span>
                            <input
                              className="input"
                              value={editSubDraft.name}
                              onChange={(e) => setEditSubDraft({ ...editSubDraft, name: e.target.value })}
                            />
                          </label>
                          <div>
                            <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>Smart Strategy</span>
                            <DropdownSelect
                              size="sm"
                              ariaLabel="Edit smart strategy"
                              value={editSubDraft.smart_strategy}
                              options={[
                                { value: 'lowest_latency', label: 'Fastest (URLTest Pool)' },
                                { value: 'failover', label: 'Priority Failover' },
                              ]}
                              onChange={(v) => setEditSubDraft({ ...editSubDraft, smart_strategy: v })}
                            />
                          </div>
                          <div>
                            <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>Interval</span>
                            <DropdownSelect
                              size="sm"
                              ariaLabel="Edit sync interval"
                              value={String(editSubDraft.update_hours)}
                              options={[
                                { value: '1', label: '1 hour' },
                                { value: '3', label: '3 hours' },
                                { value: '6', label: '6 hours' },
                                { value: '12', label: '12 hours' },
                                { value: '24', label: '24 hours' },
                              ]}
                              onChange={(v) => setEditSubDraft({ ...editSubDraft, update_hours: Number(v) })}
                            />
                          </div>
                          <label>
                            <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>Include Filter</span>
                            <input
                              className="input mono"
                              placeholder="DE, NL, US"
                              value={editSubDraft.include_filter}
                              onChange={(e) => setEditSubDraft({ ...editSubDraft, include_filter: e.target.value })}
                            />
                          </label>
                          <label>
                            <span style={{ display: 'block', fontSize: 11, color: 'var(--muted)', marginBottom: 3 }}>Exclude Filter</span>
                            <input
                              className="input mono"
                              placeholder="RU|Info"
                              value={editSubDraft.exclude_filter}
                              onChange={(e) => setEditSubDraft({ ...editSubDraft, exclude_filter: e.target.value })}
                            />
                          </label>
                          <div
                            style={{
                              gridColumn: '1 / -1',
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              flexWrap: 'wrap',
                              gap: 10,
                              paddingTop: 4,
                            }}
                          >
                            <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', fontSize: 12, color: 'var(--muted)' }}>
                              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                                <ToggleSwitch
                                  size="sm"
                                  checked={editSubDraft.smart_enabled}
                                  ariaLabel="Enable Smart mode"
                                  onChange={(v) => setEditSubDraft({ ...editSubDraft, smart_enabled: v })}
                                />
                                <span>Smart</span>
                              </label>
                              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                                <ToggleSwitch
                                  size="sm"
                                  checked={editSubDraft.auto_ping_on_sync}
                                  ariaLabel="Auto-ping on update"
                                  onChange={(v) => setEditSubDraft({ ...editSubDraft, auto_ping_on_sync: v })}
                                />
                                <span>Auto-ping</span>
                              </label>
                              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                                <ToggleSwitch
                                  size="sm"
                                  checked={editSubDraft.auto_select_best}
                                  ariaLabel="Auto-select fastest on update"
                                  onChange={(v) => setEditSubDraft({ ...editSubDraft, auto_select_best: v })}
                                />
                                <span>Auto-fastest</span>
                              </label>
                              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                                <ToggleSwitch
                                  size="sm"
                                  checked={editSubDraft.via_proxy}
                                  ariaLabel="Fetch via active VPN"
                                  onChange={(v) => setEditSubDraft({ ...editSubDraft, via_proxy: v })}
                                />
                                <span>Via VPN</span>
                              </label>
                            </div>
                            <div style={{ display: 'flex', gap: 6 }}>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => {
                                  setEditingSubID(null)
                                  setEditSubDraft(null)
                                }}
                              >
                                Cancel
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                onClick={() => void handleSaveEditSub(sub)}
                              >
                                Save
                              </button>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  )
                })
              )}
            </>
          ) : importTab === 'local' ? (
            <>
              <div className="inset-row">
                <span style={{ fontSize: 12.5, color: 'var(--vn-text-2)' }}>
                  Read-only discovery of installed macOS clients (Happ, Clash Verge, Mihomo, FlClash, Surge, Hiddify, sing-box). Local sync imports server nodes only — apps like Happ encrypt subscription URLs and GB counters on disk, so paste your subscription URL in the Subscriptions tab to track GB traffic limits.
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void scanLocal()}
                  disabled={scanningLocal}
                >
                  <RefreshCw size={12} className={scanningLocal ? 'vn-spin-ico' : ''} /> Rescan
                </button>
              </div>
              {localSources.length === 0 ? (
                <div style={{ padding: '16px 20px', color: 'var(--vn-text-2)', fontSize: 12.5 }}>
                  No local client profiles found in standard macOS directories.
                </div>
              ) : (
                localSources.map((s) => (
                  <div key={s.id} className="inset-row">
                    <div className="row-leading">
                      <div>
                        <div className="row-title">
                          <span style={{ fontWeight: 600 }}>{s.app_name}</span>
                          <span className="tag tag-neutral">
                            {s.encrypted ? 'Encrypted' : `${s.estimated_nodes} nodes`}
                          </span>
                        </div>
                        <div className="row-sub mono">{s.profile_name}</div>
                        {s.warning && (
                          <div style={{ fontSize: 11.5, color: 'var(--vn-warn)', marginTop: 2 }}>
                            <ShieldAlert size={11} style={{ verticalAlign: -1, marginRight: 4 }} />
                            {s.warning}
                          </div>
                        )}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busy || s.encrypted}
                      onClick={() => void handleImportLocal(s)}
                    >
                      Sync Nodes
                    </button>
                  </div>
                ))
              )}
            </>
          ) : (
            <form onSubmit={handleManualImport} style={{ padding: 16 }}>
              <textarea
                className="textarea mono"
                rows={4}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder="Paste subscription URL (https://...), vless://, hy2://, trojan://, vmess://, ss://, tuic://, Xray JSON, Base64, or Clash YAML…"
              />
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginTop: 10,
                  gap: 10,
                  flexWrap: 'wrap',
                }}
              >
                <span style={{ fontSize: 12, color: 'var(--vn-text-3)' }}>
                  Subscription URLs are automatically saved as refreshable subscriptions.
                </span>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={busy || !importText.trim()}
                >
                  Import
                </button>
              </div>
            </form>
          )}
        </div>

        {/* Node Pool Header + Subscription Filter Chips + Search */}
        <div className="section-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <h2 className="section-title" style={{ marginRight: 4 }}>
              Nodes ({filteredNodes.length})
            </h2>
            {sourceGroups.length > 2 &&
              sourceGroups.map((g) => (
                <button
                  key={g.key}
                  type="button"
                  className={`btn-sm ${sourceFilter === g.key ? 'btn-primary' : ''}`}
                  onClick={() => setSourceFilter(g.key)}
                >
                  {g.label} ({g.count})
                </button>
              ))}
          </div>

          {state.nodes.length > 0 && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className={`btn btn-sm ${sortByLatency ? 'btn-primary' : ''}`}
                onClick={() => setSortByLatency((v) => !v)}
                title="Sort servers by lowest latency"
              >
                <ArrowUpDown size={12} /> {sortByLatency ? 'Sorted: Fastest' : 'Sort Ping'}
              </button>
              {filteredNodes.length > 0 && (
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={pinging}
                  onClick={() =>
                    void handlePingAll(
                      filteredNodes.length < state.nodes.length
                        ? filteredNodes.map((n) => n.id)
                        : undefined,
                    )
                  }
                >
                  <Activity size={12} className={pinging ? 'vn-spin-ico' : ''} />
                  <span>
                    {pinging
                      ? 'Pinging…'
                      : filteredNodes.length < state.nodes.length
                        ? `Ping Filtered (${filteredNodes.length})`
                        : 'Ping All'}
                  </span>
                </button>
              )}
              <div style={{ position: 'relative', width: 205 }}>
                <Search
                  size={13}
                  style={{
                    position: 'absolute',
                    left: 9,
                    top: '50%',
                    transform: 'translateY(-50%)',
                    color: 'var(--vn-text-3)',
                  }}
                />
                <input
                  className="input"
                  style={{ paddingLeft: 28 }}
                  placeholder="Filter nodes…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
              </div>
            </div>
          )}
        </div>

        {/* Clean Node Pool Table */}
        <div className="card">
          {state.nodes.length === 0 ? (
            <div style={{ padding: '34px 20px', textAlign: 'center', color: 'var(--vn-text-2)' }}>
              No proxy nodes yet. Add a subscription URL or sync from an installed app above.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="mac-table">
                <thead>
                  <tr>
                    <th style={{ width: 84 }}>Active</th>
                    <th>Node</th>
                    <th>Transport</th>
                    <th>Latency</th>
                    <th>Source</th>
                    <th>Multi-Hop</th>
                    <th style={{ width: 82 }} />
                  </tr>
                </thead>
                <tbody>
                  {filteredNodes.map((n) => {
                    const isPrimary = activeNodeID === n.id
                    const inTransit = transitSet.has(n.id)
                    const isExit = state.routing.exit_hop_node_id === n.id
                    const rowPingMode = pingingNodeIDs[n.id]
                    const detail = pingDetails[n.id]
                    const protoLabel = [
                      n.protocol.toUpperCase(),
                      n.transport && n.transport !== 'tcp' ? n.transport.toUpperCase() : null,
                      n.has_reality ? 'REALITY' : null,
                    ]
                      .filter(Boolean)
                      .join(' · ')

                    return (
                      <tr key={n.id}>
                        <td>
                          <button
                            type="button"
                            className={`btn btn-sm ${isPrimary ? 'btn-primary' : ''}`}
                            onClick={() => void selectActiveNode(n.id)}
                          >
                            {isPrimary ? (
                              <>
                                <Check size={11} /> Active
                              </>
                            ) : (
                              'Use'
                            )}
                          </button>
                        </td>
                        <td>
                          <div style={{ fontWeight: 550, display: 'inline-flex', alignItems: 'center', gap: 7 }}>
                            <CountryBadge code={n.country} name={n.name} size="xs" />
                            <span>{stripLeadingFlag(n.name)}</span>
                          </div>
                          <div className="mono" style={{ fontSize: 11.5, color: 'var(--vn-text-3)' }}>
                            {n.server}:{n.port}
                          </div>
                        </td>
                        <td>
                          <span className="tag tag-neutral">{protoLabel}</span>
                        </td>
                        <td className="tabular mono">
                          <button
                            type="button"
                            className="btn btn-sm"
                            style={{ minWidth: 74, justifyContent: 'center' }}
                            disabled={Boolean(rowPingMode) || pinging}
                            onClick={() => void handlePingSingleNode(n.id, n.name, 'tcp')}
                            title={
                              detail?.error
                                ? `${detail.error} — click to ping again`
                                : 'Click to ping this server (TCP/ICMP wire RTT)'
                            }
                          >
                            {rowPingMode ? (
                              <>
                                <Activity size={11} className="vn-spin-ico" />
                                <span>{rowPingMode === 'proxy' ? 'Test…' : '…'}</span>
                              </>
                            ) : n.last_latency_ms && n.last_latency_ms > 0 ? (
                              <span
                                style={{
                                  color:
                                    n.last_latency_ms < 180
                                      ? 'var(--vn-ok)'
                                      : n.last_latency_ms < 450
                                        ? 'var(--vn-text)'
                                        : 'var(--vn-warn)',
                                }}
                              >
                                {n.last_latency_ms} ms
                              </span>
                            ) : n.last_latency_ms && n.last_latency_ms < 0 ? (
                              <span style={{ color: 'var(--vn-bad)' }}>Timeout</span>
                            ) : (
                              <>
                                <Activity size={11} />
                                <span>Ping</span>
                              </>
                            )}
                          </button>
                        </td>
                        <td style={{ color: 'var(--vn-text-2)', fontSize: 12 }}>
                          {n.source || 'Manual'}
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <ToggleSwitch
                              size="sm"
                              checked={inTransit}
                              ariaLabel={`Include ${n.name} in Transit Pool`}
                              onChange={() => void toggleTransitPool(n.id)}
                            />
                            <button
                              type="button"
                              className={`btn btn-sm ${isExit ? 'btn-primary' : ''}`}
                              onClick={() => void pinFinalExit(n.id)}
                              title="Pin as second-hop static Final Exit"
                            >
                              <Pin size={11} /> {isExit ? 'Exit' : 'Hop 2'}
                            </button>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'inline-flex', gap: 4 }}>
                            <button
                              type="button"
                              className="toolbar-icon-btn"
                              disabled={Boolean(rowPingMode) || pinging}
                              onClick={() => void handlePingSingleNode(n.id, n.name, 'proxy')}
                              title="Real Tunnel Test (end-to-end sing-box/Xray HTTP 204)"
                              aria-label={`Test real tunnel for ${n.name}`}
                            >
                              <Zap size={13} className={rowPingMode === 'proxy' ? 'vn-spin-ico' : ''} />
                            </button>
                            <button
                              type="button"
                              className="toolbar-icon-btn"
                              onClick={async () => {
                                await deleteNode(n.id)
                                await onRefreshState()
                              }}
                              aria-label={`Delete ${n.name}`}
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <InspectorDrawer
        open={drawerOpen && !!lastAudit}
        title={lastAudit ? `Import Summary — ${lastAudit.source}` : 'Import Summary'}
        onClose={() => setDrawerOpen(false)}
      >
        {lastAudit && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="inset-group">
              <div className="inset-row">
                <span>Imported Nodes</span>
                <strong className="tabular" style={{ color: 'var(--vn-ok)' }}>
                  {lastAudit.imported_count}
                </strong>
              </div>
              <div className="inset-row">
                <span>DIRECT / Local Rules Stripped</span>
                <strong className="tabular">{lastAudit.stripped_directs}</strong>
              </div>
              <div className="inset-row">
                <span>Quota Placeholders Skipped</span>
                <strong className="tabular">{lastAudit.placeholders_skipped}</strong>
              </div>
            </div>

            {lastAudit.skipped && lastAudit.skipped.length > 0 && (
              <>
                <div className="section-title">Skipped Entries</div>
                <div className="inset-group">
                  {lastAudit.skipped.map((item, i) => (
                    <div key={i} className="inset-row">
                      <div>
                        <div className="mono" style={{ fontSize: 12, fontWeight: 500 }}>
                          {item.name}
                        </div>
                        <div className="row-sub">{item.reason}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}
      </InspectorDrawer>
    </>
  )
}
