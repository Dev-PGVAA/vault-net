import { useEffect, useRef, useState } from 'react'
import {
  Activity,
  AppWindow,
  ChevronDown,
  ChevronUp,
  Copy,
  Globe,
  OctagonPause,
  Pin,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react'
import {
  createAccount,
  createVault,
  deleteAccount,
  deleteVault,
  launchVaultBrowser,
  launchVaultDesktopApp,
  launchVaultTerminal,
  loginAccount,
  maskIP,
  panicPauseAllVaults,
  repinVaultAnchor,
  runVaultFaultTest,
  startVault,
  stopVault,
  updateVaultIPv6,
  updateVaultNode,
} from '../api'
import type { AppStateResponse, GateState } from '../types'
import { CountryBadge } from './primitives/CountryBadge'
import { CagesWorkspace } from './CagesWorkspace'
import { DropdownSelect } from './primitives/DropdownSelect'
import { ToggleSwitch } from './primitives/ToggleSwitch'

interface Props {
  state: AppStateResponse
  hideIP: boolean
  onRefreshState: () => Promise<void>
  onScanVault: (vaultId: string) => void
}

const TZ_PRESETS = [
  { label: 'United States · New York', tz: 'America/New_York', cc: 'US', locale: 'en_US.UTF-8' },
  { label: 'Netherlands · Amsterdam', tz: 'Europe/Amsterdam', cc: 'NL', locale: 'en_US.UTF-8' },
  { label: 'Germany · Frankfurt', tz: 'Europe/Berlin', cc: 'DE', locale: 'en_US.UTF-8' },
  { label: 'Lithuania · Vilnius', tz: 'Europe/Vilnius', cc: 'LT', locale: 'en_US.UTF-8' },
  { label: 'Finland · Helsinki', tz: 'Europe/Helsinki', cc: 'FI', locale: 'en_US.UTF-8' },
  { label: 'United Kingdom · London', tz: 'Europe/London', cc: 'GB', locale: 'en_GB.UTF-8' },
]

export function SafeboxesView({ state, hideIP, onRefreshState, onScanVault }: Props) {
  const fmtIP = (ip?: string) => (hideIP ? maskIP(ip) : ip || '—')

  const [showCreate, setShowCreate] = useState(state.vaults.length === 0)
  const safeboxForm = useRef<HTMLFormElement>(null)
  const [createForCage, setCreateForCage] = useState(false)
  const [newSafeboxID, setNewSafeboxID] = useState<string>()
  const [creating, setCreating] = useState(false)
  const [createError, setCreateError] = useState('')
  const [launchErrors, setLaunchErrors] = useState<Record<string, string>>({})
  const [deleteErrors, setDeleteErrors] = useState<Record<string, string>>({})
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [expandedID, setExpandedID] = useState<string | null>(null)

  const [name, setName] = useState('')
  const [accountLabel, setAccountLabel] = useState('')
  const [presetIdx, setPresetIdx] = useState(0)
  const [nodeID, setNodeID] = useState(state.nodes[0]?.id ?? '')
  const [exitHopID, setExitHopID] = useState('')
  const [anchorPolicy, setAnchorPolicy] = useState(state.preferences?.default_anchor_policy || 'static')
  const [tlsSplit, setTlsSplit] = useState(state.preferences?.default_tls_split ?? true)
  const [allowIPv6, setAllowIPv6] = useState(state.routing.dns?.strategy === 'prefer_ipv6')
  const [autoSyncTZ, setAutoSyncTZ] = useState(true)
  const [disposable, setDisposable] = useState(false)
  const [customRemoteDoH, setCustomRemoteDoH] = useState('')

  // Account binding
  const [acctName, setAcctName] = useState('')
  const [acctProvider, setAcctProvider] = useState('claude')
  const [acctVaultID, setAcctVaultID] = useState(state.vaults[0]?.id ?? '')

  const [busyID, setBusyID] = useState<string | null>(null)
  const [banner, setBanner] = useState('')
  const [error, setError] = useState('')

  const activeCount = Object.values(state.runtimes).filter(
    (r) => r.state === 'ACTIVE_GUARDED',
  ).length

  useEffect(() => {
    if (showCreate && createForCage) {
      safeboxForm.current?.scrollIntoView({ block: 'nearest' })
      safeboxForm.current?.querySelector('input')?.focus({ preventScroll: true })
    }
  }, [showCreate, createForCage])

  function closeCreateForm() {
    setShowCreate(false)
    setCreateForCage(false)
    setCreateError('')
  }

  async function handleCreateVault(e: React.FormEvent) {
    e.preventDefault()
    if (creating) return
    setCreating(true)
    setCreateError('')
    setBanner('')
    const preset = TZ_PRESETS[presetIdx]
    const primary = nodeID || state.nodes[0]?.id || ''
    try {
      const vault = await createVault({
        name,
        account_label: accountLabel,
        country_code: preset.cc,
        timezone: preset.tz,
        auto_sync_tz: autoSyncTZ,
        locale: preset.locale,
        badge_color: '#30D158',
        node_id: primary,
        transit_node_ids: primary ? [primary] : [],
        transit_strategy: 'urltest',
        exit_hop_node_id: exitHopID || undefined,
        tls_split: tlsSplit,
        allow_ipv6: allowIPv6,
        disposable,
        custom_remote_doh: customRemoteDoH.trim() || undefined,
        anchor_policy: anchorPolicy,
        target_apps: ['claude-code', 'antigravity', 'cursor', 'chromium'],
      })
      await onRefreshState()
      setBanner(`Created Safebox "${vault.name}".`)
      if (createForCage) setNewSafeboxID(vault.id)
      closeCreateForm()
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : 'Could not create the Safebox.')
    } finally {
      setCreating(false)
    }
  }

  async function toggleVault(id: string, currentlyOpen: boolean) {
    setBusyID(id)
    setError('')
    setBanner('')
    try {
      if (currentlyOpen) {
        await stopVault(id)
      } else {
        await startVault(id)
      }
      await onRefreshState()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to toggle workspace')
    } finally {
      setBusyID(null)
    }
  }

  async function launchFromSafebox(id: string, launch: () => Promise<unknown>) {
    setLaunchErrors((current) => ({ ...current, [id]: '' }))
    try {
      await launch()
    } catch (err) {
      setLaunchErrors((current) => ({ ...current, [id]: err instanceof Error ? err.message : 'Could not open the app.' }))
    }
  }

  async function handleFaultTest(id: string) {
    setBusyID(id)
    setError('')
    setBanner('')
    try {
      const res = await runVaultFaultTest(id)
      if (res.passed) {
        setBanner('Fail-closed fault test passed: zero bytes escaped during simulated upstream drop.')
      } else {
        setError('Fault test did not confirm clean drop.')
      }
      await onRefreshState()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Fault test failed')
    } finally {
      setBusyID(null)
    }
  }

  async function handleCreateAccount(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    setBanner('')
    const vid = acctVaultID || state.vaults[0]?.id || ''
    try {
      await createAccount({ name: acctName, provider: acctProvider, vault_id: vid })
      setAcctName('')
      setBanner(`Bound "${acctName}" to isolated workspace.`)
      await onRefreshState()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to bind account')
    }
  }

  const safeboxesPanel = (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
        <span className="ws-muted">
          Bound to <code className="mono">{state.environment.physical_nic || 'en0'}</code>
        </span>
        <div className="ws-row-actions">
          {activeCount > 0 && (
            <button
              type="button"
              className="btn btn-danger"
              onClick={async () => {
                const res = await panicPauseAllVaults()
                setBanner(`Paused ${res.frozen_count} active workspace(s).`)
                await onRefreshState()
              }}
            >
              <OctagonPause size={13} /> Panic Pause
            </button>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={creating}
            onClick={() => (showCreate ? closeCreateForm() : setShowCreate(true))}
          >
            {showCreate ? 'Done' : 'New Safebox…'}
          </button>
        </div>
      </div>

      {error && <div className="notice notice-bad">{error}</div>}
      {banner && <div className="notice notice-ok">{banner}</div>}

      {showCreate && (
        <form ref={safeboxForm} onSubmit={handleCreateVault} className="cages-safebox-form">
            <div className="section-header">
              <h2 className="section-title">New Safebox</h2>
            </div>

            <div className="card" style={{ padding: 16 }}>
              <div className="cages-grid" style={{ marginBottom: 12 }}>
                <div>
                  <label className="field-label">Name</label>
                  <input
                    className="input"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <label className="field-label">Account Tag</label>
                  <input
                    className="input mono"
                    value={accountLabel}
                    onChange={(e) => setAccountLabel(e.target.value)}
                    placeholder="claude-main"
                  />
                </div>
                <div>
                  <label className="field-label">Proxy Node</label>
                  <DropdownSelect
                    size="md"
                    ariaLabel="Proxy Node"
                    value={nodeID || state.nodes[0]?.id || ''}
                    placeholder="Import a node in Nodes first"
                    options={state.nodes.map((n) => ({
                      value: n.id,
                      label: n.name,
                      meta: n.protocol.toUpperCase(),
                    }))}
                    onChange={setNodeID}
                  />
                </div>
                <div>
                  <label className="field-label">Region &amp; Timezone</label>
                  <DropdownSelect
                    size="md"
                    ariaLabel="Region and Timezone"
                    value={String(presetIdx)}
                    options={TZ_PRESETS.map((p, i) => ({
                      value: String(i),
                      label: p.label,
                      meta: p.cc,
                    }))}
                    onChange={(v) => setPresetIdx(Number(v))}
                  />
                </div>
              </div>

              <div className="inset-group" style={{ boxShadow: 'none', background: 'var(--vn-surface-2)' }}>
                <div className="inset-row" style={{ minHeight: 38 }}>
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Split Large TLS ClientHello</div>
                      <div className="row-sub">Prevents resets on post-quantum ML-KEM handshakes</div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={tlsSplit}
                    ariaLabel="Toggle TLS ClientHello Split"
                    onChange={setTlsSplit}
                  />
                </div>

                <div className="inset-row" style={{ minHeight: 38 }}>
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Match Timezone &amp; Locale to Exit</div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={autoSyncTZ}
                    ariaLabel="Toggle Auto-Sync Timezone"
                    onChange={setAutoSyncTZ}
                  />
                </div>

                <div className="inset-row" style={{ minHeight: 38 }}>
                  <div className="row-leading">
                    <div>
                      <div className="row-title">Disposable Profile</div>
                      <div className="row-sub">Clears cookies and local storage when disconnected</div>
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={disposable}
                    ariaLabel="Toggle Disposable Profile"
                    onChange={setDisposable}
                  />
                </div>
              </div>

              <div style={{ marginTop: 12 }}>
                <button
                  type="button"
                  className="link-btn"
                  onClick={() => setShowAdvanced((v) => !v)}
                >
                  {showAdvanced ? 'Hide Advanced Options' : 'Advanced Chain & Anchor Options…'}
                </button>

                {showAdvanced && (
                  <div className="grid-3" style={{ marginTop: 10 }}>
                    <div>
                      <label className="field-label">Pinned Final Exit</label>
                      <DropdownSelect
                        size="md"
                        ariaLabel="Pinned Final Exit"
                        value={exitHopID}
                        options={[
                          { value: '', label: 'Single Hop' },
                          ...state.nodes.map((n) => ({
                            value: n.id,
                            label: n.name,
                            meta: n.protocol.toUpperCase(),
                          })),
                        ]}
                        onChange={setExitHopID}
                      />
                    </div>
                    <div>
                      <label className="field-label">Exit Anchor Policy</label>
                      <DropdownSelect
                        size="md"
                        ariaLabel="Exit Anchor Policy"
                        value={anchorPolicy}
                        options={[
                          { value: 'static', label: 'Static IP' },
                          { value: 'dynamic:city', label: 'Same City' },
                          { value: 'dynamic:region', label: 'Same Region' },
                          { value: 'dynamic:country', label: 'Same Country' },
                          { value: 'dynamic:any', label: 'Any Exit' },
                        ]}
                        onChange={setAnchorPolicy}
                      />
                    </div>
                    <div>
                      <label className="field-label">Custom Remote DoH</label>
                      <input
                        className="input mono"
                        value={customRemoteDoH}
                        onChange={(e) => setCustomRemoteDoH(e.target.value)}
                        placeholder="1.1.1.1"
                      />
                    </div>
                  </div>
                )}
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 10 }}>
                  <ToggleSwitch
                    size="sm"
                    checked={allowIPv6}
                    ariaLabel="Prefer IPv6 for new Safebox"
                    onChange={setAllowIPv6}
                  />
                  <span style={{ fontSize: 12.5 }}>
                    Prefer IPv6 (Dual-Stack for AI exits)
                  </span>
                </div>
              </div>

              {createError && <div className="notice notice-bad" role="alert">{createError}</div>}
              <div className="cages-actions" style={{ justifyContent: 'flex-end', marginTop: 14 }}>
                <button type="button" className="btn" disabled={creating} onClick={closeCreateForm}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={creating || state.nodes.length === 0}
                >
                  {creating ? 'Creating…' : 'Create Safebox'}
                </button>
              </div>
            </div>
          </form>
        )}

        {/* Workspaces List */}
        <div className="section-header">
          <h2 className="section-title">Configured Safeboxes</h2>
          <span className="section-note">
            Each workspace isolates cookies, config directory, and local SOCKS/HTTP port
          </span>
        </div>

        <div className="inset-group">
          {state.vaults.length === 0 ? (
            <div style={{ padding: '28px 20px', textAlign: 'center', color: 'var(--vn-text-2)' }}>
              No Safeboxes yet. Choose <strong>New Safebox…</strong> to get started.
            </div>
          ) : (
            state.vaults.map((v) => {
              const rt = state.runtimes[v.id] ?? {
                vault_id: v.id,
                state: 'LOCKED_IDLE' as GateState,
                lease_secs_left: 0,
                active_conns: 0,
                held_conns: 0,
                blocked_conns: 0,
              }
              const isOpen = rt.state === 'ACTIVE_GUARDED'
              const isTripped = rt.state === 'FROZEN_PAUSED'
              const busy = busyID === v.id
              const node = state.nodes.find((n) => n.id === v.node_id)
              const hop = state.nodes.find((n) => n.id === v.exit_hop_node_id)
              const expanded = expandedID === v.id
              const cc = rt.exit_country || v.country_code

              return (
                <div key={v.id} className="inset-row" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 10 }}>
                  <div className="cages-between">
                    <div style={{ minWidth: 0 }}>
                      <div className="row-title">
                        <span className={`dot ${isOpen ? 'ok' : isTripped ? 'bad' : ''}`} />
                        <span style={{ fontWeight: 550, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                          <CountryBadge code={cc} size="xs" />
                          <span>{v.name}</span>
                        </span>
                        {v.account_label && <span className="tag tag-blue">{v.account_label}</span>}
                        {isOpen && (
                          <span className="tag tag-ok tabular">{rt.lease_secs_left}s</span>
                        )}
                      </div>
                      <div className="row-sub">
                        {node ? node.name : 'No node'}
                        {hop ? ` → ${hop.name}` : ''} ·{' '}
                        <span className="mono">{fmtIP(rt.exit_ip || v.anchor.expected_ip)}</span> ·{' '}
                        <span className="mono">:{v.listen_port}</span>
                      </div>
                      {rt.last_error && (
                        <div style={{ fontSize: 12, color: 'var(--vn-bad)', marginTop: 3 }}>
                          {rt.last_error}
                        </div>
                      )}
                    </div>

                    <div className="row-trailing">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={!isOpen}
                        onClick={() => void launchFromSafebox(v.id, () => launchVaultBrowser(v.id))}
                      >
                        <Globe size={12} /> Browser
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={!isOpen}
                        onClick={() => void launchFromSafebox(v.id, () => launchVaultTerminal(v.id))}
                      >
                        <Terminal size={12} /> Terminal
                      </button>
                      <button
                        type="button"
                        className="toolbar-icon-btn"
                        onClick={() => setExpandedID(expanded ? null : v.id)}
                        aria-label={`Details for ${v.name}`}
                        aria-expanded={expanded}
                      >
                        {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                      </button>
                      <ToggleSwitch
                        checked={isOpen}
                        busy={busy}
                        tone="ok"
                        disabled={!node}
                        ariaLabel={`Toggle ${v.name}`}
                        onChange={() => toggleVault(v.id, isOpen)}
                      />
                    </div>
                  </div>

                  {launchErrors[v.id] && <div className="notice notice-bad" role="alert">{launchErrors[v.id]}</div>}
                  {deleteErrors[v.id] && <div className="notice notice-bad" role="alert">{deleteErrors[v.id]}</div>}

                  {expanded && (
                    <div
                      style={{
                        paddingTop: 10,
                        borderTop: '1px solid var(--vn-separator)',
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: 8,
                      }}
                    >
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                        {state.nodes.length > 0 && (
                          <DropdownSelect
                            size="sm"
                            style={{ width: 225 }}
                            minMenuWidth={280}
                            disabled={busy}
                            value={v.node_id || state.nodes[0]?.id || ''}
                            ariaLabel={`Select protocol for ${v.name}`}
                            options={state.nodes.map((n) => ({
                              value: n.id,
                              label: n.name,
                              meta: `${n.protocol.toUpperCase()}${
                                n.transport && n.transport !== 'tcp' ? `/${n.transport.toUpperCase()}` : ''
                              }`,
                            }))}
                            onChange={async (nextNode) => {
                              setBusyID(v.id)
                              setError('')
                              setBanner('')
                              try {
                                const res = await updateVaultNode(v.id, nextNode)
                                const chosen = state.nodes.find((n) => n.id === nextNode)
                                setBanner(
                                  res.restarted
                                    ? `Hot-switched "${v.name}" to ${chosen?.name || nextNode}.`
                                    : `Updated "${v.name}" node to ${chosen?.name || nextNode}.`,
                                )
                                await onRefreshState()
                              } catch (err) {
                                setError(
                                  err instanceof Error ? err.message : 'Protocol switch failed',
                                )
                              } finally {
                                setBusyID(null)
                              }
                            }}
                          />
                        )}
                        {(state.environment.desktop_apps || []).map((app) => (
                          <button
                            key={app.id}
                            type="button"
                            className="btn btn-sm"
                            disabled={!isOpen}
                            onClick={() => void launchFromSafebox(v.id, async () => {
                              await launchVaultDesktopApp(v.id, app.id)
                              setBanner(`Opened ${app.name} via ${v.name}.`)
                            })}
                          >
                            <AppWindow size={12} /> {app.name}
                          </button>
                        ))}
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!isOpen}
                          onClick={() => onScanVault(v.id)}
                        >
                          <Activity size={12} /> Check Exit
                        </button>
                      </div>

                      <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                        <label
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 6,
                            fontSize: 12,
                            color: 'var(--muted)',
                            marginRight: 4,
                            cursor: 'pointer',
                          }}
                          title="Allow and prefer IPv6 egress for this Safebox"
                        >
                          <span>IPv6</span>
                          <ToggleSwitch
                            size="sm"
                            checked={Boolean(v.allow_ipv6)}
                            busy={busy}
                            ariaLabel={`Toggle IPv6 for ${v.name}`}
                            onChange={async (nextV6) => {
                              setBusyID(v.id)
                              setError('')
                              try {
                                const res = await updateVaultIPv6(v.id, nextV6)
                                setBanner(
                                  nextV6
                                    ? `Enabled IPv6 preference on "${v.name}"${res.restarted ? ' (restarted)' : ''}.`
                                    : `Switched "${v.name}" to IPv4-only${res.restarted ? ' (restarted)' : ''}.`,
                                )
                                await onRefreshState()
                              } catch (err) {
                                setError(err instanceof Error ? err.message : 'IPv6 toggle failed')
                              } finally {
                                setBusyID(null)
                              }
                            }}
                          />
                        </label>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            repinVaultAnchor(v.id)
                              .then((r) => {
                                setBanner(
                                  r.expected_ip
                                    ? `Pinned anchor to ${r.expected_ip}.`
                                    : 'Reset anchor — next connect locks new IP.',
                                )
                                void onRefreshState()
                              })
                              .catch((e) =>
                                setError(e instanceof Error ? e.message : 'Re-pin failed'),
                              )
                          }
                        >
                          <Pin size={12} /> Re-Pin IP
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!isOpen || busy}
                          onClick={() => handleFaultTest(v.id)}
                        >
                          <ShieldCheck size={12} /> Fault Test
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busy}
                          onClick={async () => {
                            setBusyID(v.id)
                            setDeleteErrors((current) => ({ ...current, [v.id]: '' }))
                            try {
                              await deleteVault(v.id)
                              await onRefreshState()
                            } catch (err) {
                              setDeleteErrors((current) => ({ ...current, [v.id]: err instanceof Error ? err.message : 'Could not delete the Safebox.' }))
                            } finally {
                              setBusyID(null)
                            }
                          }}
                        >
                          <Trash2 size={12} /> Delete
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )
            })
          )}
        </div>

        {/* Per-Account CLI & OAuth Profiles */}
        <div className="section-header" style={{ marginTop: 26 }}>
          <h2 className="section-title">CLI Account Bindings</h2>
          <span className="section-note">Pin separate accounts to separate workspaces</span>
        </div>

        <div className="inset-group">
          <form
            onSubmit={handleCreateAccount}
            className="inset-row"
            style={{ gap: 8, flexWrap: 'wrap' }}
          >
            <input
              className="input mono"
              style={{ flex: '1 1 150px' }}
              placeholder="Account slug (e.g. claude-pro)"
              value={acctName}
              onChange={(e) => setAcctName(e.target.value)}
              required
            />
            <DropdownSelect
              size="md"
              style={{ width: 155 }}
              ariaLabel="Account provider"
              value={acctProvider}
              options={[
                { value: 'claude', label: 'Claude' },
                { value: 'antigravity', label: 'Antigravity' },
                { value: 'openai', label: 'OpenAI / Codex' },
                { value: 'cursor', label: 'Cursor' },
              ]}
              onChange={setAcctProvider}
            />
            <DropdownSelect
              size="md"
              style={{ width: 185 }}
              ariaLabel="Safebox workspace"
              placeholder="Create workspace first"
              value={acctVaultID || state.vaults[0]?.id || ''}
              options={state.vaults.map((v) => ({
                value: v.id,
                label: v.name,
                meta: v.country_code,
              }))}
              onChange={setAcctVaultID}
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={state.vaults.length === 0 || !acctName.trim()}
            >
              Bind
            </button>
          </form>

          {state.accounts.map((a) => {
            const v = state.vaults.find((x) => x.id === a.vault_id)
            const cliCmd = `vaultnet claude --account ${a.name}`
            return (
              <div key={a.id} className="inset-row">
                <div className="row-leading">
                  <div>
                    <div className="row-title">
                      <span className="mono">{a.name}</span>
                      <span className="tag tag-neutral">{a.provider}</span>
                      <span style={{ fontSize: 12, color: 'var(--vn-text-2)' }}>
                        → {v ? v.name : 'Unlinked'}
                      </span>
                    </div>
                    <div className="row-sub mono">{cliCmd}</div>
                  </div>
                </div>
                <div className="row-trailing">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      loginAccount(a.id).then(() =>
                        setBanner(`Opened login browser for ${a.name}.`),
                      )
                    }
                  >
                    Sign In…
                  </button>
                  <button
                    type="button"
                    className="toolbar-icon-btn"
                    title="Copy CLI command"
                    onClick={() =>
                      navigator.clipboard
                        .writeText(cliCmd)
                        .then(() => setBanner(`Copied: ${cliCmd}`))
                    }
                  >
                    <Copy size={14} />
                  </button>
                  <button
                    type="button"
                    className="toolbar-icon-btn"
                    aria-label={`Delete ${a.name}`}
                    onClick={async () => {
                      await deleteAccount(a.id)
                      await onRefreshState()
                    }}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            )
          })}
        </div>
    </div>
  )

  return (
    <CagesWorkspace
      state={state}
      hideIP={hideIP}
      onRefreshState={onRefreshState}
      onScanVault={onScanVault}
      onCreateSafebox={() => {
        setCreateForCage(true)
        setShowCreate(true)
        window.setTimeout(() => safeboxForm.current?.scrollIntoView({ block: 'nearest' }), 50)
      }}
      newSafeboxID={newSafeboxID}
      safeboxesPanel={safeboxesPanel}
    />
  )
}
