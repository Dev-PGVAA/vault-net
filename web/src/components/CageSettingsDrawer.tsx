import { useEffect, useRef, useState } from 'react'
import {
  Activity,
  AppWindow,
  Ban,
  Bot,
  Check,
  Clock,
  Compass,
  Copy,
  CopyPlus,
  Cpu,
  Download,
  Globe,
  KeyRound,
  Lock,
  Maximize2,
  Minimize2,
  Pin,
  Plus,
  RefreshCw,
  ScrollText,
  ShieldCheck,
  Sliders,
  Trash2,
  X,
} from 'lucide-react'
import {
  blockVaultHost,
  clearVaultJournal,
  cloneCage,
  connectCageToT3,
  createCage,
  deleteCageVault,
  fetchCageHarnesses,
  fetchCageT3Status,
  fetchCageVault,
  fetchVaultJournal,
  installCageHarness,
  installCageWrapper,
  launchVaultBrowser,
  launchVaultDesktopApp,
  maskIP,
  oneClickStartCage,
  openCageURL,
  probeCage,
  repinVaultAnchor,
  revealCageVault,
  runVaultFaultTest,
  unblockVaultHost,
  updateCageMeta,
  updateVaultIPv6,
  updateVaultNode,
  upsertCageVault,
  verifyCage,
} from '../api'
import { DropdownSelect } from './primitives/DropdownSelect'
import { ToggleSwitch } from './primitives/ToggleSwitch'
import type {
  AGYCageConfig,
  AppStateResponse,
  CageModules,
  HarnessStatus,
  JournalEntry,
  ProbeReport,
  T3IntegrationStatus,
  VaultConfig,
  VaultEntrySummary,
} from '../types'
import { CageEditor, isBlankShellProgram } from './CageEditor'
import { isAppVisible } from '../lib/visibility'

export type DrawerSection = 'network' | 'agents' | 'browser' | 'vault' | 'device' | 'journal' | 'modules'

const SECTIONS: { id: DrawerSection; label: string; icon: typeof Bot }[] = [
  { id: 'agents', label: 'AI Agents', icon: Bot },
  { id: 'network', label: 'Network & Exit', icon: Globe },
  { id: 'browser', label: 'Browser', icon: Compass },
  { id: 'vault', label: 'Vault & 2FA', icon: Lock },
  { id: 'device', label: 'Device & Isolation', icon: Cpu },
  { id: 'journal', label: 'Request Journal', icon: ScrollText },
  { id: 'modules', label: 'Manage Modules', icon: Sliders },
]

interface Props {
  cage: AGYCageConfig
  vault?: VaultConfig
  state: AppStateResponse
  hideIP: boolean
  section: DrawerSection
  expanded: boolean
  onSectionChange: (s: DrawerSection) => void
  onExpandedChange: (v: boolean) => void
  onClose: () => void
  onRefreshState: () => Promise<void>
  onScanVault: (vaultId: string) => void
  onOpenSignIn: () => void
  onCreateSafebox: () => void
  onOpenExportBundle?: () => void
  onCloned?: (newId: string) => void
}

export function CageSettingsDrawer({
  cage,
  vault,
  state,
  hideIP,
  section,
  expanded,
  onSectionChange,
  onExpandedChange,
  onClose,
  onRefreshState,
  onScanVault,
  onOpenSignIn,
  onCreateSafebox,
  onOpenExportBundle,
  onCloned,
}: Props) {
  const gateway = vault ? state.runtimes[vault.id] : undefined
  const gateOpen = gateway?.state === 'ACTIVE_GUARDED'
  const status = state.cage_statuses?.[cage.id]
  const running = cage.runtime_mode === 'container' ? Boolean(status?.running) : gateOpen

  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState<{ ok?: boolean; text: string } | null>(null)
  const [editingCage, setEditingCage] = useState(false)
  const [customURL, setCustomURL] = useState('')
  const [probe, setProbe] = useState<ProbeReport | null>(null)
  const [journal, setJournal] = useState<JournalEntry[]>([])
  const [blockedHosts, setBlockedHosts] = useState<string[]>(cage.blocked_hosts ?? [])
  const [blockInput, setBlockInput] = useState('')

  // Vault & TOTP state
  const [vaultItems, setVaultItems] = useState<VaultEntrySummary[]>([])
  const [vaultTick, setVaultTick] = useState(0)
  const [addingVault, setAddingVault] = useState(false)
  const [vLabel, setVLabel] = useState('')
  const [vUrl, setVUrl] = useState('')
  const [vUser, setVUser] = useState('')
  const [vPass, setVPass] = useState('')
  const [vTotp, setVTotp] = useState('')
  const [copiedId, setCopiedId] = useState('')

  // CLI Harnesses state
  const [harnesses, setHarnesses] = useState<HarnessStatus[]>([])
  const [harnessLog, setHarnessLog] = useState('')
  const [t3Status, setT3Status] = useState<T3IntegrationStatus | null>(null)

  const modules: CageModules = cage.modules ?? {
    agents: true,
    browser: true,
    vault: true,
    device: true,
    journal: true,
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  useEffect(() => {
    if (section !== 'vault') return
    let live = true
    const loadVault = () => {
      void fetchCageVault(cage.id)
        .then((res) => {
          if (live) {
            setVaultItems(res.items)
            setVaultTick(0)
          }
        })
        .catch(() => {})
    }
    loadVault()
    const secTimer = window.setInterval(() => {
      setVaultTick((prev) => prev + 1)
    }, 1000)
    return () => {
      live = false
      window.clearInterval(secTimer)
    }
  }, [section, cage.id])

  // Auto-refresh TOTP codes whenever any live countdown rolls past 0 (guarded against retry storms)
  const totpRotatingRef = useRef(false)
  const totpLastAttemptRef = useRef(0)
  useEffect(() => {
    if (section !== 'vault' || vaultItems.length === 0) return
    const needsRotate = vaultItems.some(
      (it) => it.has_totp && (it.totp_remaining_secs ?? 30) - vaultTick <= 0,
    )
    if (!needsRotate || totpRotatingRef.current) return
    const now = Date.now()
    if (now - totpLastAttemptRef.current < 4000) return
    totpRotatingRef.current = true
    totpLastAttemptRef.current = now
    let live = true
    void fetchCageVault(cage.id)
      .then((res) => {
        if (live) {
          setVaultItems(res.items)
          setVaultTick(0)
        }
      })
      .catch(() => {})
      .finally(() => {
        totpRotatingRef.current = false
      })
    return () => {
      live = false
    }
  }, [section, cage.id, vaultItems, vaultTick])

  useEffect(() => {
    if (section !== 'agents') return
    let live = true
    void fetchCageHarnesses(cage.id)
      .then((res) => {
        if (live) setHarnesses(res.harnesses)
      })
      .catch(() => {})
    void fetchCageT3Status(cage.id)
      .then((res) => {
        if (live) setT3Status(res)
      })
      .catch(() => {})
    return () => {
      live = false
    }
  }, [section, cage.id, running])

  function markCopied(key: string) {
    setCopiedId(key)
    window.setTimeout(() => setCopiedId((cur) => (cur === key ? '' : cur)), 1400)
  }

  const vaultID = vault?.id
  useEffect(() => {
    if (section !== 'journal' || !vaultID) return
    let live = true
    let inFlight = false
    const load = () => {
      if (!live || inFlight || !isAppVisible()) return
      inFlight = true
      void fetchVaultJournal(vaultID)
        .then((res) => {
          if (live) {
            setJournal(res.entries)
            setBlockedHosts(res.blocked_hosts)
          }
        })
        .catch(() => {})
        .finally(() => {
          inFlight = false
        })
    }
    load()
    const id = window.setInterval(load, 2500)
    return () => {
      live = false
      window.clearInterval(id)
    }
  }, [section, vaultID])

  async function run(key: string, fn: () => Promise<string>, refresh = true) {
    setBusy(key)
    setNotice(null)
    try {
      const text = await fn()
      setNotice({ ok: true, text })
      if (refresh) await onRefreshState()
    } catch (e) {
      setNotice({ text: e instanceof Error ? e.message : 'Action failed' })
    } finally {
      setBusy('')
    }
  }

  async function toggleModule(field: keyof CageModules) {
    const next: CageModules = { ...modules, [field]: !modules[field] }
    await run('modules', async () => {
      await updateCageMeta(cage.id, { modules: next })
      return 'Updated profile modules.'
    })
  }

  const fmtIP = (ip?: string) => (hideIP ? maskIP(ip) : ip || '—')
  const wrapper = status?.wrapper_path || cage.wrapper_path

  return (
    <div className="ws-drawer-layer">
      {!expanded && <div className="ws-drawer-scrim" onClick={onClose} />}
      <aside className={`ws-drawer-panel ${expanded ? 'is-full' : ''}`} role="dialog" aria-label="Profile settings">
        {expanded && (
          <nav className="ws-drawer-nav" aria-label="Profile settings sections">
            {SECTIONS.map((s) => {
              const Icon = s.icon
              return (
                <button
                  key={s.id}
                  type="button"
                  className={`ws-sb-row ${section === s.id ? 'is-active' : ''}`}
                  onClick={() => onSectionChange(s.id)}
                >
                  <Icon size={14} />
                  <span>{s.label}</span>
                </button>
              )
            })}
          </nav>
        )}

        <div className="ws-drawer-main">
          <header className="ws-drawer-head">
            {!expanded ? (
              <DropdownSelect
                size="xs"
                style={{ width: 205 }}
                minMenuWidth={220}
                ariaLabel="Settings section"
                value={section}
                options={SECTIONS.map((s) => {
                  const Icon = s.icon
                  return { value: s.id, label: s.label, icon: <Icon size={13} /> }
                })}
                onChange={(v) => onSectionChange(v as DrawerSection)}
              />
            ) : (
              <span style={{ fontSize: 13.5, fontWeight: 600 }}>
                {SECTIONS.find((s) => s.id === section)?.label}
              </span>
            )}
            <div className="ws-row-actions">
              <button
                type="button"
                className="ws-icon-btn"
                title={expanded ? 'Dock as side drawer' : 'Expand to full screen'}
                onClick={() => onExpandedChange(!expanded)}
              >
                {expanded ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
              </button>
              <button type="button" className="ws-icon-btn" title="Close (Esc)" onClick={onClose}>
                <X size={15} />
              </button>
            </div>
          </header>

          <div className="ws-drawer-body">
            {notice && (
              <div className={`ws-alert ${notice.ok ? 'ws-alert-ok' : 'ws-alert-bad'}`}>{notice.text}</div>
            )}

            {section === 'agents' && (
              <>
                <div className="ws-connect-box">
                  <div className="ws-section-bar">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                        {isBlankShellProgram(cage.program) ? 'Empty Sandbox (bash)' : cage.program || 'agy'}
                      </div>
                      <p className="ws-muted">
                        {cage.runtime_mode === 'container' ? `Docker · ${cage.image}` : 'Native macOS process'}
                      </p>
                    </div>
                    <div className="ws-row-actions" style={{ flexWrap: 'wrap' }}>
                      {!isBlankShellProgram(cage.program) && (
                        <button
                          type="button"
                          className="ws-btn ws-btn-accent ws-btn-xs"
                          disabled={!gateOpen}
                          onClick={onOpenSignIn}
                        >
                          <KeyRound size={12} /> Sign In
                        </button>
                      )}
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        disabled={busy !== ''}
                        onClick={() => {
                          const nextMode = cage.runtime_mode === 'container' ? 'native' : 'container'
                          void run('switch-rt', async () => {
                            await createCage({
                              id: cage.id,
                              update: true,
                              name: cage.name,
                              provider_name: cage.provider_name,
                              program: cage.program || 'agy',
                              args: cage.args ?? undefined,
                              login_args: cage.login_args ?? undefined,
                              vault_id: cage.vault_id,
                              runtime_mode: nextMode,
                              workspace_root: cage.workspace_root,
                              image: nextMode === 'container' ? cage.image : '',
                              firewall_lock: cage.firewall_lock,
                              disable_telemetry: cage.disable_telemetry,
                              badge_color: cage.badge_color,
                              notes: cage.notes,
                            })
                            if (nextMode === 'native') {
                              await oneClickStartCage(cage.id)
                            }
                            return nextMode === 'native'
                              ? 'Switched cage to Native macOS.'
                              : 'Switched cage to Docker Sandbox.'
                          })
                        }}
                      >
                        {busy === 'switch-rt'
                          ? 'Switching…'
                          : cage.runtime_mode === 'container'
                            ? 'Switch to Native'
                            : 'Switch to Docker'}
                      </button>
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        onClick={() => setEditingCage((v) => !v)}
                      >
                        {editingCage ? 'Hide editor' : 'Edit config'}
                      </button>
                    </div>
                  </div>
                </div>

                {editingCage && (
                  <CageEditor
                    variant="embedded"
                    cage={cage}
                    state={state}
                    hideIP={hideIP}
                    safeboxID={cage.vault_id}
                    onCreateSafebox={onCreateSafebox}
                    onSelectSafebox={() => {}}
                    onRefreshState={onRefreshState}
                    onCancel={() => setEditingCage(false)}
                    onSave={async () => {
                      await onRefreshState()
                      setEditingCage(false)
                      setNotice({ ok: true, text: 'Cage settings updated.' })
                    }}
                  />
                )}

                <div className="ws-connect-box">
                  <div className="ws-section-bar">
                    <span className="ws-section-kicker">
                      CLI Wrapper &amp; T3 Code Path
                      {t3Status?.connected ? ' · Connected' : ''}
                    </span>
                    <div className="ws-row-actions">
                      {t3Status?.supported && (
                        <button
                          type="button"
                          className={`ws-btn ${t3Status.connected ? 'ws-btn-outline' : 'ws-btn-accent'} ws-btn-xs`}
                          disabled={busy !== ''}
                          onClick={() =>
                            void run('t3-sync', async () => {
                              const next = await connectCageToT3(cage.id)
                              setT3Status(next)
                              return `Synced "${next.display_name || cage.name}" into T3 Code.`
                            })
                          }
                        >
                          {busy === 't3-sync'
                            ? 'Syncing…'
                            : t3Status.connected
                              ? 'Sync T3 Code'
                              : 'Add to T3 Code'}
                        </button>
                      )}
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        disabled={busy !== ''}
                        onClick={() =>
                          void run('wrap', async () => {
                            const res = await installCageWrapper(cage.id)
                            return `Wrapper installed at ${res.wrapper_path}`
                          })
                        }
                      >
                        {status?.wrapper_installed ? 'Reinstall Wrapper' : 'Install Wrapper'}
                      </button>
                    </div>
                  </div>
                  {(t3Status?.binary_path || wrapper) && (
                    <div className="ws-copy-line">
                      <code className="mono">{t3Status?.binary_path || wrapper}</code>
                      <button
                        type="button"
                        className="ws-btn ws-btn-ghost ws-btn-xs"
                        onClick={() => void navigator.clipboard.writeText(t3Status?.binary_path || wrapper || '')}
                      >
                        <Copy size={12} /> Copy
                      </button>
                    </div>
                  )}
                  <dl className="ws-kv" style={{ fontSize: 12 }}>
                    <dt>Home directory</dt>
                    <dd className="mono">{cage.home_dir || '—'}</dd>
                    <dt>Provider label</dt>
                    <dd>{cage.provider_name || cage.name}</dd>
                  </dl>
                </div>

                {/* CLI Agent Harnesses Catalog & Safebox-Proxied Installer */}
                <div className="ws-connect-box">
                  <div className="ws-section-bar">
                    <span className="ws-section-kicker">
                      AI CLI Harnesses ({harnesses.filter((h) => h.installed).length}/{harnesses.length || 7} installed)
                    </span>
                    <button
                      type="button"
                      className="ws-btn ws-btn-ghost ws-btn-xs"
                      onClick={() =>
                        void fetchCageHarnesses(cage.id)
                          .then((res) => setHarnesses(res.harnesses))
                          .catch(() => {})
                      }
                    >
                      <RefreshCw size={11} /> Refresh
                    </button>
                  </div>
                  <div className="ws-harness-grid">
                    {harnesses.map((h) => (
                      <div key={h.id} className={`ws-harness-card ${h.installed ? 'is-installed' : ''}`}>
                        <div className="ws-section-bar">
                          <span style={{ fontWeight: 600, fontSize: 12.5 }}>{h.name}</span>
                          {h.installed ? (
                            <span className="ws-pill-ok">Installed</span>
                          ) : cage.runtime_mode === 'container' ? (
                            h.id === 'gh-copilot' ? (
                              <span className="ws-muted" style={{ fontSize: 11 }}>Manual binary</span>
                            ) : (
                              <button
                                type="button"
                                className="ws-btn ws-btn-outline ws-btn-xs"
                                disabled={busy !== ''}
                                onClick={() =>
                                  void run(
                                    'inst-' + h.id,
                                    async () => {
                                      const r = await installCageHarness(cage.id, h.id)
                                      setHarnesses(r.harnesses)
                                      setHarnessLog(r.output)
                                      return `Installed ${h.name} inside container via Safebox.`
                                    },
                                    true,
                                  )
                                }
                              >
                                {busy === 'inst-' + h.id ? 'Installing…' : 'Install'}
                              </button>
                            )
                          ) : (
                            <span className="ws-muted" style={{ fontSize: 11 }}>Not on Mac</span>
                          )}
                        </div>
                        <p className="ws-muted" style={{ fontSize: 11.5 }}>{h.description}</p>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                          {h.installed ? h.version || h.path : h.install_hint}
                        </div>
                      </div>
                    ))}
                  </div>
                  {harnessLog && (
                    <pre className="ws-diff-pre" style={{ maxHeight: 140 }}>
                      {harnessLog}
                    </pre>
                  )}
                </div>
              </>
            )}

            {section === 'network' && (
              <>
                {!vault ? (
                  <div className="ws-alert ws-alert-bad">
                    Linked Safebox is missing. Pick a Safebox in AI Agents → Edit config.
                  </div>
                ) : (
                  <>
                    <div className="ws-connect-box">
                      <div className="ws-section-kicker">Linked Safebox Exit</div>
                      <dl className="ws-kv" style={{ fontSize: 12.5 }}>
                        <dt>Safebox</dt>
                        <dd>{vault.name}</dd>
                        <dt>Status</dt>
                        <dd className="mono">{gateway?.state || 'LOCKED_IDLE'}</dd>
                        <dt>Exit IP</dt>
                        <dd className="mono">
                          {fmtIP(gateway?.exit_ip)} {gateway?.exit_country ? `(${gateway.exit_country})` : ''}
                        </dd>
                        <dt>Anchor policy</dt>
                        <dd className="mono">
                          {vault.anchor.policy}
                          {vault.anchor.expected_ip ? ` · ${fmtIP(vault.anchor.expected_ip)}` : ''}
                        </dd>
                        <dt>Gateway port</dt>
                        <dd className="mono">127.0.0.1:{vault.listen_port}</dd>
                        <dt>IP stack</dt>
                        <dd className="mono">{vault.allow_ipv6 ? 'Prefer IPv6 (Dual-Stack)' : 'IPv4 Only'}</dd>
                      </dl>
                    </div>

                    <div className="ws-connect-box">
                      <div className="ws-section-bar">
                        <div>
                          <div style={{ fontWeight: 600, fontSize: 13 }}>Prefer IPv6 (AI &amp; Dual-Stack)</div>
                          <p className="ws-muted" style={{ fontSize: 12 }}>
                            Allow and prefer IPv6 egress through this Safebox (useful for AI providers on clean IPv6 exits).
                          </p>
                        </div>
                        <ToggleSwitch
                          size="sm"
                          checked={Boolean(vault.allow_ipv6)}
                          busy={busy === 'ipv6'}
                          ariaLabel="Toggle IPv6 for this Safebox"
                          onChange={(nextVal) =>
                            void run('ipv6', async () => {
                              const r = await updateVaultIPv6(vault.id, nextVal)
                              return nextVal
                                ? `Enabled IPv6 preference${r.restarted ? ' and restarted Safebox' : ''}.`
                                : `Switched back to IPv4-only${r.restarted ? ' and restarted Safebox' : ''}.`
                            })
                          }
                        />
                      </div>
                    </div>

                    <div className="ws-connect-box">
                      <span className="ws-label-xs">Switch Exit Node</span>
                      <DropdownSelect
                        size="sm"
                        ariaLabel="Switch exit node"
                        value={vault.node_id}
                        disabled={busy !== ''}
                        options={state.nodes.map((n) => ({
                          value: n.id,
                          label: n.name,
                          meta: n.protocol.toUpperCase(),
                        }))}
                        onChange={(nodeId) => {
                          void run('node', async () => {
                            await updateVaultNode(vault.id, nodeId)
                            return 'Updated Safebox exit node.'
                          })
                        }}
                      />

                      <div className="ws-row-actions" style={{ flexWrap: 'wrap', marginTop: 6 }}>
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          disabled={!gateOpen || busy !== ''}
                          onClick={() => onScanVault(vault.id)}
                        >
                          <Activity size={12} /> 21-Service Exit Scan
                        </button>
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          disabled={!gateOpen || busy !== ''}
                          onClick={() =>
                            void run('repin', async () => {
                              const r = await repinVaultAnchor(vault.id)
                              return `Pinned Exit IP ${fmtIP(r.expected_ip)}.`
                            })
                          }
                        >
                          <Pin size={12} /> Re-Pin IP
                        </button>
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          disabled={!gateOpen || busy !== ''}
                          onClick={() =>
                            void run('fault', async () => {
                              const r = await runVaultFaultTest(vault.id)
                              if (!r.passed) throw new Error('Fail-closed fault test did not confirm 0 bytes.')
                              return 'Fail-closed fault test passed (0 bytes escaped).'
                            })
                          }
                        >
                          <ShieldCheck size={12} /> Fault Test
                        </button>
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {section === 'browser' && (
              <>
                <div className="ws-connect-box">
                  <div className="ws-section-kicker">Isolated Safebox Browser</div>
                  <p className="ws-muted">
                    Runs Chromium with a dedicated profile directory, WebRTC non-proxied UDP disabled, QUIC disabled, and all DNS routed through {vault?.name || 'the Safebox'}.
                  </p>
                  <div className="ws-row-actions">
                    <button
                      type="button"
                      className="ws-btn ws-btn-accent ws-btn-xs"
                      disabled={!vault || !gateOpen || busy !== ''}
                      onClick={() =>
                        vault &&
                        void run(
                          'browser',
                          async () => {
                            await launchVaultBrowser(vault.id)
                            return 'Launched isolated Chromium.'
                          },
                          false,
                        )
                      }
                    >
                      <Compass size={13} /> Open Browser
                    </button>
                  </div>
                </div>

                <div className="ws-connect-box">
                  <span className="ws-label-xs">Open HTTPS URL in this cage’s browser profile</span>
                  <div className="ws-row-actions">
                    <input
                      className="ws-input mono"
                      placeholder="https://claude.ai"
                      value={customURL}
                      onChange={(e) => setCustomURL(e.target.value)}
                    />
                    <button
                      type="button"
                      className="ws-btn ws-btn-outline"
                      disabled={!gateOpen || !customURL.trim() || busy !== ''}
                      onClick={() =>
                        void run(
                          'open-url',
                          async () => {
                            await openCageURL(cage.id, customURL.trim())
                            setCustomURL('')
                            return 'Opened link in isolated cage browser.'
                          },
                          false,
                        )
                      }
                    >
                      Open
                    </button>
                  </div>
                </div>

                {vault && (state.environment.desktop_apps?.length ?? 0) > 0 && (
                  <div className="ws-connect-box">
                    <div className="ws-section-kicker">Launch macOS App through Safebox</div>
                    <div className="ws-app-grid">
                      {state.environment.desktop_apps!.map((app) => (
                        <button
                          key={app.id}
                          type="button"
                          className="ws-app-tile"
                          disabled={!gateOpen || busy !== ''}
                          onClick={() =>
                            void run(
                              'desk-' + app.id,
                              async () => {
                                await launchVaultDesktopApp(vault.id, app.id)
                                return `Launched ${app.name} via ${vault.name}.`
                              },
                              false,
                            )
                          }
                        >
                          <AppWindow size={13} />
                          <span className="ws-app-name">{app.name}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}

            {section === 'vault' && (
              <>
                <div className="ws-connect-box">
                  <div className="ws-section-bar">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13.5 }}>Profile Vault &amp; 2FA Authenticator</div>
                      <p className="ws-muted">
                        Encrypted on host with XChaCha20-Poly1305 + macOS Keychain. Never mounted inside containers.
                      </p>
                    </div>
                    <button
                      type="button"
                      className="ws-btn ws-btn-accent ws-btn-xs"
                      onClick={() => setAddingVault((v) => !v)}
                    >
                      <Plus size={12} /> {addingVault ? 'Cancel' : 'Add item'}
                    </button>
                  </div>

                  {addingVault && (
                    <form
                      className="ws-vault-form"
                      onSubmit={(e) => {
                        e.preventDefault()
                        if (!vLabel.trim() && !vTotp.trim()) return
                        void run(
                          'vault-add',
                          async () => {
                            const r = await upsertCageVault(cage.id, {
                              label: vLabel.trim(),
                              url: vUrl.trim(),
                              username: vUser.trim(),
                              password: vPass,
                              totp_secret: vTotp.trim(),
                            })
                            setVaultItems(r.items)
                            setVaultTick(0)
                            setVLabel('')
                            setVUrl('')
                            setVUser('')
                            setVPass('')
                            setVTotp('')
                            setAddingVault(false)
                            return `Saved "${r.entry.label}" to encrypted Vault.`
                          },
                          true,
                        )
                      }}
                    >
                      <div className="ws-stat-grid" style={{ gridTemplateColumns: '1fr 1fr' }}>
                        <label>
                          <span className="ws-label-xs">Service / Label</span>
                          <input
                            className="ws-input"
                            placeholder="Anthropic Console"
                            value={vLabel}
                            onChange={(e) => setVLabel(e.target.value)}
                          />
                        </label>
                        <label>
                          <span className="ws-label-xs">Login URL (optional)</span>
                          <input
                            className="ws-input mono"
                            placeholder="https://console.anthropic.com"
                            value={vUrl}
                            onChange={(e) => setVUrl(e.target.value)}
                          />
                        </label>
                      </div>
                      <div className="ws-stat-grid" style={{ gridTemplateColumns: '1fr 1fr' }}>
                        <label>
                          <span className="ws-label-xs">Username / Email</span>
                          <input
                            className="ws-input"
                            placeholder="agent@example.com"
                            value={vUser}
                            onChange={(e) => setVUser(e.target.value)}
                          />
                        </label>
                        <label>
                          <span className="ws-label-xs">Password (optional)</span>
                          <input
                            type="password"
                            className="ws-input"
                            placeholder="••••••••••••"
                            value={vPass}
                            onChange={(e) => setVPass(e.target.value)}
                          />
                        </label>
                      </div>
                      <label>
                        <span className="ws-label-xs">2FA TOTP Secret (Base32 or otpauth://totp/…)</span>
                        <input
                          className="ws-input mono"
                          placeholder="JBSWY3DPEHPK3PXP or otpauth://totp/..."
                          value={vTotp}
                          onChange={(e) => setVTotp(e.target.value)}
                        />
                      </label>
                      <div className="ws-row-actions">
                        <button type="submit" className="ws-btn ws-btn-accent ws-btn-xs" disabled={busy !== ''}>
                          Save Encrypted
                        </button>
                      </div>
                    </form>
                  )}
                </div>

                <div className="ws-panel">
                  {vaultItems.length === 0 ? (
                    <p className="ws-muted" style={{ padding: 16 }}>
                      No logins or 2FA codes saved for this profile yet. Add credentials here to copy one-time TOTP codes in a single click.
                    </p>
                  ) : (
                    vaultItems.map((item) => {
                      const rem = Math.max(0, (item.totp_remaining_secs ?? 30) - vaultTick)
                      const pct = Math.min(100, Math.max(0, (rem / 30) * 100))
                      const formattedCode = item.totp_code
                        ? `${item.totp_code.slice(0, 3)} ${item.totp_code.slice(3)}`
                        : ''
                      return (
                        <div key={item.id} className="ws-vault-row">
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                              <span style={{ fontWeight: 600, fontSize: 13 }}>{item.label}</span>
                              {item.url && (
                                <span className="ws-muted mono" style={{ fontSize: 11 }}>
                                  {item.url.replace(/^https?:\/\//, '')}
                                </span>
                              )}
                            </div>
                            {item.username && (
                              <div className="ws-muted" style={{ fontSize: 12, marginTop: 2 }}>
                                {item.username}
                              </div>
                            )}
                          </div>

                          {item.has_totp && formattedCode && (
                            <button
                              type="button"
                              className={`ws-totp-pill ${rem <= 5 ? 'is-expiring' : ''} ${copiedId === 'totp-' + item.id ? 'is-copied' : ''}`}
                              title="Click to copy 6-digit 2FA code"
                              onClick={() => {
                                if (item.totp_code) {
                                  void navigator.clipboard.writeText(item.totp_code)
                                  markCopied('totp-' + item.id)
                                }
                              }}
                            >
                              <span className="ws-totp-code mono">{formattedCode}</span>
                              <span className="ws-totp-rem mono">{rem}s</span>
                              <span className="ws-totp-bar">
                                <span className="ws-totp-fill" style={{ width: `${pct}%` }} />
                              </span>
                            </button>
                          )}

                          <div className="ws-row-actions">
                            {item.username && (
                              <button
                                type="button"
                                className={`ws-btn ws-btn-ghost ws-btn-xs ${copiedId === 'u-' + item.id ? 'is-copied' : ''}`}
                                title="Copy username"
                                onClick={() => {
                                  void navigator.clipboard.writeText(item.username || '')
                                  markCopied('u-' + item.id)
                                }}
                              >
                                {copiedId === 'u-' + item.id ? <Check size={12} /> : <Copy size={12} />} User
                              </button>
                            )}
                            {item.has_password && (
                              <button
                                type="button"
                                className={`ws-btn ws-btn-outline ws-btn-xs ${copiedId === 'p-' + item.id ? 'is-copied' : ''}`}
                                title="Copy decrypted password"
                                onClick={() =>
                                  void revealCageVault(cage.id, item.id, 'password')
                                    .then((r) => {
                                      void navigator.clipboard.writeText(r.value)
                                      markCopied('p-' + item.id)
                                    })
                                    .catch((e) => setNotice({ text: e instanceof Error ? e.message : 'Reveal failed' }))
                                }
                              >
                                {copiedId === 'p-' + item.id ? <Check size={12} /> : <KeyRound size={12} />} Pass
                              </button>
                            )}
                            <button
                              type="button"
                              className="ws-icon-btn"
                              title="Delete item"
                              onClick={() =>
                                void run(
                                  'vdel-' + item.id,
                                  async () => {
                                    const r = await deleteCageVault(cage.id, item.id)
                                    setVaultItems(r.items)
                                    return `Deleted "${item.label}".`
                                  },
                                  true,
                                )
                              }
                            >
                              <Trash2 size={13} />
                            </button>
                          </div>
                        </div>
                      )
                    })
                  )}
                </div>
              </>
            )}

            {section === 'device' && (
              <>
                <div className="ws-connect-box">
                  <div className="ws-section-kicker">Device Identity &amp; Sandbox</div>
                  <dl className="ws-kv" style={{ fontSize: 12.5 }}>
                    <dt>Hostname</dt>
                    <dd className="mono">{cage.hostname || `cage-${cage.id}`}</dd>
                    <dt>Machine ID</dt>
                    <dd className="mono">{cage.machine_id || 'auto'}</dd>
                    <dt>Timezone</dt>
                    <dd className="mono">{vault?.timezone || 'UTC'}</dd>
                    <dt>Locale</dt>
                    <dd className="mono">{vault?.locale || 'en_US.UTF-8'}</dd>
                    <dt>Firewall lock</dt>
                    <dd>
                      {cage.runtime_mode === 'container'
                        ? status?.firewall_locked
                          ? 'Active (iptables OUTPUT DROP)'
                          : cage.firewall_lock
                            ? 'Configured (start container to lock)'
                            : 'Disabled'
                        : 'N/A (Native mode)'}
                    </dd>
                  </dl>
                  <div className="ws-row-actions" style={{ marginTop: 8, flexWrap: 'wrap' }}>
                    {cage.runtime_mode === 'container' && (
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        disabled={!running || !gateOpen || busy !== ''}
                        onClick={() =>
                          void run(
                            'verify',
                            async () => {
                              const r = await verifyCage(cage.id)
                              const ip = fmtIP(r.exit_ip)
                              if (!r.isolated) {
                                throw new Error(`Exit ${ip} · firewall=${r.firewall_locked} · directBlocked=${r.direct_blocked}`)
                              }
                              return `Verified: Exit IP ${ip}, firewall locked, direct traffic blocked.`
                            },
                            false,
                          )
                        }
                      >
                        <ShieldCheck size={12} /> Verify Container Network
                      </button>
                    )}
                    <button
                      type="button"
                      className="ws-btn ws-btn-outline ws-btn-xs"
                      disabled={busy !== ''}
                      onClick={() =>
                        void run(
                          'probe',
                          async () => {
                            const rep = await probeCage(cage.id)
                            setProbe(rep)
                            return rep.ok
                              ? `Isolation probe passed (${rep.markers_checked} host markers checked).`
                              : `Probe reported ${rep.findings?.length ?? 0} finding(s).`
                          },
                          false,
                        )
                      }
                    >
                      <RefreshCw size={12} /> Run Isolation Probe
                    </button>
                  </div>
                </div>

                {/* Smart Idle Auto-Stop & Profile Portability */}
                <div className="ws-connect-box">
                  <div className="ws-section-bar">
                    <span className="ws-section-kicker" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      <Clock size={12} /> Smart Idle Auto-Stop
                    </span>
                    <DropdownSelect
                      size="xs"
                      style={{ width: 150 }}
                      ariaLabel="Idle auto-stop timeout"
                      value={String(cage.idle_stop_minutes ?? 0)}
                      disabled={busy !== '' || cage.runtime_mode !== 'container'}
                      options={[
                        { value: '0', label: 'Disabled' },
                        { value: '15', label: '15 minutes' },
                        { value: '30', label: '30 minutes' },
                        { value: '60', label: '60 minutes' },
                        { value: '120', label: '2 hours' },
                      ]}
                      onChange={(val) => {
                        const mins = Number(val)
                        void run('idle-cfg', async () => {
                          await updateCageMeta(cage.id, { idle_stop_minutes: mins })
                          return mins > 0
                            ? `Auto-stop after ${mins} min idle (+60s grace banner).`
                            : 'Idle auto-stop disabled.'
                        })
                      }}
                    />
                  </div>
                  <p className="ws-muted" style={{ fontSize: 12 }}>
                    Stops idle containers after a 60-second grace banner with 1-click Snooze 30m. Active terminal sessions automatically reset the timer.
                  </p>
                </div>

                <div className="ws-connect-box">
                  <div className="ws-section-kicker">Profile Portability</div>
                  <p className="ws-muted" style={{ fontSize: 12 }}>
                    Clone creates a fresh Machine ID and isolated home without copying Vault secrets. Export creates an Argon2id + XChaCha20-Poly1305 encrypted .vaultnet file.
                  </p>
                  <div className="ws-row-actions" style={{ flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="ws-btn ws-btn-outline ws-btn-xs"
                      disabled={busy !== ''}
                      onClick={() =>
                        void run('clone-' + cage.id, async () => {
                          const r = await cloneCage(cage.id, { name: `${cage.name} Copy` })
                          onCloned?.(r.cage.id)
                          return `Cloned profile as "${r.cage.name}".`
                        })
                      }
                    >
                      <CopyPlus size={12} /> Clone Profile
                    </button>
                    {onOpenExportBundle && (
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        onClick={onOpenExportBundle}
                      >
                        <Download size={12} /> Export Encrypted (.vaultnet)
                      </button>
                    )}
                  </div>
                </div>

                {probe && (
                  <div className="ws-connect-box">
                    <div className="ws-section-bar">
                      <span className="ws-section-kicker">
                        Probe Result — {probe.ok ? 'No host leaks found' : `${probe.findings?.length ?? 0} finding(s)`}
                      </span>
                      <span className="ws-muted" style={{ fontSize: 11 }}>
                        {probe.markers_checked} host markers checked
                      </span>
                    </div>
                    {probe.findings && probe.findings.length > 0 && (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {probe.findings.map((f, i) => (
                          <div key={i} className="ws-alert ws-alert-warn">
                            <strong className="mono">{f.kind}</strong>: {f.detail}
                          </div>
                        ))}
                      </div>
                    )}
                    <dl className="ws-kv" style={{ fontSize: 11.5 }}>
                      {Object.entries(probe.facts).map(([k, v]) => (
                        <div key={k} style={{ display: 'contents' }}>
                          <dt className="mono">{k}</dt>
                          <dd className="mono">{v || '—'}</dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                )}
              </>
            )}

            {section === 'journal' && (
              <>
                <div className="ws-connect-box">
                  <div className="ws-section-bar">
                    <span className="ws-section-kicker">Blocked Hosts ({blockedHosts.length})</span>
                  </div>
                  <form
                    className="ws-row-actions"
                    onSubmit={(e) => {
                      e.preventDefault()
                      if (!vault || !blockInput.trim()) return
                      const host = blockInput.trim()
                      void run(
                        'block',
                        async () => {
                          const r = await blockVaultHost(vault.id, host)
                          setBlockedHosts(r.blocked_hosts ?? [])
                          setBlockInput('')
                          return `Blocked ${r.blocked}.`
                        },
                        false,
                      )
                    }}
                  >
                    <input
                      className="ws-input mono"
                      placeholder="telemetry.example.com"
                      value={blockInput}
                      onChange={(e) => setBlockInput(e.target.value)}
                    />
                    <button type="submit" className="ws-btn ws-btn-outline" disabled={!vault || !blockInput.trim()}>
                      <Ban size={12} /> Block
                    </button>
                  </form>
                  {blockedHosts.length > 0 && (
                    <div className="ws-row-actions" style={{ flexWrap: 'wrap' }}>
                      {blockedHosts.map((h) => (
                        <span key={h} className="ws-chip-btn mono" style={{ height: 24, fontSize: 11.5 }}>
                          {h}
                          <button
                            type="button"
                            className="ws-term-tab-x"
                            aria-label={`Unblock ${h}`}
                            onClick={() =>
                              vault &&
                              void run(
                                'unblock-' + h,
                                async () => {
                                  const r = await unblockVaultHost(vault.id, h)
                                  setBlockedHosts(r.blocked_hosts ?? [])
                                  return `Unblocked ${h}.`
                                },
                                false,
                              )
                            }
                          >
                            <X size={11} />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="ws-panel">
                  <div
                    className="ws-section-bar"
                    style={{ padding: '10px 12px', borderBottom: '1px solid var(--ws-hairline)' }}
                  >
                    <span className="ws-section-kicker">Recent Outbound Requests ({journal.length})</span>
                    <button
                      type="button"
                      className="ws-btn ws-btn-ghost ws-btn-xs"
                      disabled={!vault || journal.length === 0}
                      onClick={() =>
                        vault &&
                        void clearVaultJournal(vault.id).then(() => setJournal([]))
                      }
                    >
                      <Trash2 size={11} /> Clear
                    </button>
                  </div>
                  <div className="ws-journal-table">
                    {journal.length === 0 ? (
                      <p className="ws-muted" style={{ padding: 14 }}>
                        No outbound connections recorded yet for this Safebox.
                      </p>
                    ) : (
                      journal.slice(0, 80).map((entry) => (
                        <div key={entry.seq} className="ws-journal-row">
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                            <span className={`ws-dot ${entry.allowed ? 'is-ok' : 'is-bad'}`} />
                            <span className="mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                              {entry.host}:{entry.port}
                            </span>
                            {entry.reason && (
                              <span className="ws-muted" style={{ fontSize: 11 }}>
                                · {entry.reason}
                              </span>
                            )}
                          </div>
                          {vault && entry.allowed && (
                            <button
                              type="button"
                              className="ws-btn ws-btn-ghost ws-btn-xs"
                              title={`Block ${entry.host}`}
                              onClick={() =>
                                void run(
                                  'blk-' + entry.seq,
                                  async () => {
                                    const r = await blockVaultHost(vault.id, entry.host)
                                    setBlockedHosts(r.blocked_hosts ?? [])
                                    return `Blocked ${r.blocked}.`
                                  },
                                  false,
                                )
                              }
                            >
                              <Ban size={11} /> Block
                            </button>
                          )}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </>
            )}

            {section === 'modules' && (
              <div className="ws-panel">
                {(
                  [
                    ['agents', 'AI Agents', 'Coding CLI harnesses, wrappers, and in-app sign-in'],
                    ['browser', 'Browser', 'Isolated Chromium profile routed through this Safebox'],
                    ['vault', 'Vault & 2FA', 'Encrypted host-side credentials and live TOTP authenticator'],
                    ['device', 'Device Identity', 'Hostname, machine-id, timezone, locale, and isolation probe'],
                    ['journal', 'Request Journal', 'Live outbound connection log and per-profile host blocker'],
                  ] as [keyof CageModules, string, string][]
                ).map(([key, label, desc]) => (
                  <div
                    key={key}
                    className="ws-journal-row"
                    style={{ padding: '12px 14px' }}
                  >
                    <div>
                      <div style={{ fontWeight: 500, fontSize: 13 }}>{label}</div>
                      <p className="ws-muted" style={{ fontSize: 12 }}>{desc}</p>
                    </div>
                    <ToggleSwitch
                      size="sm"
                      checked={Boolean(modules[key])}
                      busy={busy === 'modules'}
                      disabled={busy !== ''}
                      ariaLabel={`Toggle ${label}`}
                      onChange={() => void toggleModule(key)}
                    />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </aside>
    </div>
  )
}
