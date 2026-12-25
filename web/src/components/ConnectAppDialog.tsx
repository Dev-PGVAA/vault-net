import { useCallback, useEffect, useState } from 'react'
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  ExternalLink,
  FolderOpen,
  KeyRound,
  Plug,
  RefreshCw,
  ShieldCheck,
  SquareTerminal,
  Unlink,
  X,
} from 'lucide-react'
import {
  connectCageToT3,
  disconnectCageFromT3,
  fetchCageT3Status,
  fetchExternalApps,
  launchVaultDesktopApp,
  openExternalApp,
} from '../api'
import type { AGYCageConfig, ExternalAppInfo, T3IntegrationStatus, VaultConfig } from '../types'
import { DropdownSelect } from './primitives/DropdownSelect'

interface Props {
  cage: AGYCageConfig
  vault?: VaultConfig
  gateOpen?: boolean
  initialProjectPath?: string
  onClose: () => void
  onOpenTerminal: (cwd?: string) => void
  onOpenSignIn?: () => void
}

const DRIVER_LABELS: Record<string, string> = {
  antigravity: 'Antigravity',
  codex: 'Codex',
  claudeAgent: 'Claude Code',
  opencode: 'OpenCode',
}

export function ConnectAppDialog({
  cage,
  vault,
  gateOpen = false,
  initialProjectPath,
  onClose,
  onOpenTerminal,
  onOpenSignIn,
}: Props) {
  const projects =
    cage.projects && cage.projects.length > 0
      ? cage.projects
      : cage.workspace_root
        ? [{ name: cage.workspace_root.split('/').pop() || 'workspace', host_path: cage.workspace_root, guest_path: cage.workspace_root }]
        : []

  const [selectedPath, setSelectedPath] = useState(initialProjectPath || projects[0]?.host_path || '')
  const [apps, setApps] = useState<ExternalAppInfo[] | null>(null)
  const [t3, setT3] = useState<T3IntegrationStatus | null>(null)
  const [displayName, setDisplayName] = useState(cage.provider_name || cage.name)
  const [showUnavailable, setShowUnavailable] = useState(false)
  const [busyId, setBusyId] = useState('')
  const [copied, setCopied] = useState('')
  const [feedback, setFeedback] = useState<{ ok?: boolean; text: string } | null>(null)

  const loadT3 = useCallback(async () => {
    try {
      const res = await fetchCageT3Status(cage.id)
      setT3(res)
      if (res.display_name) {
        setDisplayName(res.display_name)
      }
    } catch {
      /* ignore */
    }
  }, [cage.id])

  useEffect(() => {
    let live = true
    void fetchExternalApps()
      .then((res) => {
        if (live) setApps(res.apps)
      })
      .catch(() => {
        if (live) setApps([])
      })
    void loadT3()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      live = false
      window.removeEventListener('keydown', onKey)
    }
  }, [onClose, loadT3])

  async function handleConnectT3() {
    setBusyId('t3-connect')
    setFeedback(null)
    try {
      const res = await connectCageToT3(cage.id, displayName.trim() || undefined)
      setT3(res)
      if (res.display_name) setDisplayName(res.display_name)
      const tokenMsg =
        res.driver === 'antigravity'
          ? res.token_linked
            ? ' OAuth token linked automatically.'
            : ' Sign in inside this cage to link your Google OAuth token.'
          : res.driver === 'codex'
            ? res.auth_ready
              ? ' Codex auth linked.'
              : ' Sign in inside this cage to finish Codex auth.'
            : ''
      setFeedback({
        ok: true,
        text: `Synced "${res.display_name || cage.name}" into T3 Code (${res.instance_id}).${tokenMsg}`,
      })
    } catch (err) {
      setFeedback({ text: err instanceof Error ? err.message : 'Failed to connect cage to T3 Code' })
    } finally {
      setBusyId('')
    }
  }

  async function handleDisconnectT3() {
    setBusyId('t3-disconnect')
    setFeedback(null)
    try {
      const res = await disconnectCageFromT3(cage.id)
      setT3(res.status)
      setFeedback({
        ok: true,
        text: res.removed ? 'Removed this cage provider from T3 Code.' : 'Cage was not registered in T3 Code.',
      })
    } catch (err) {
      setFeedback({ text: err instanceof Error ? err.message : 'Failed to unlink from T3 Code' })
    } finally {
      setBusyId('')
    }
  }

  async function handleOpen(app: ExternalAppInfo) {
    setBusyId(app.id)
    setFeedback(null)
    try {
      // Desktop AI apps like Claude Desktop should route through the cage's Safebox when armed.
      if (app.id === 'claude' && vault && gateOpen) {
        await launchVaultDesktopApp(vault.id, 'claude')
        setFeedback({ ok: true, text: `Launched ${app.title} through ${vault.name}.` })
      } else {
        await openExternalApp(app.id, selectedPath)
        setFeedback({ ok: true, text: `Opened ${app.title}.` })
      }
    } catch (err) {
      setFeedback({ text: err instanceof Error ? err.message : `Could not open ${app.title}` })
    } finally {
      setBusyId('')
    }
  }

  async function copyText(key: string, value: string) {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(key)
      window.setTimeout(() => setCopied(''), 1600)
    } catch {
      /* ignore */
    }
  }

  const t3App = (apps ?? []).find((a) => a.id === 't3code')
  const installedEditors = (apps ?? []).filter((a) => a.kind === 'editor' && a.installed)
  const installedOtherManagers = (apps ?? []).filter(
    (a) => a.kind === 'manager' && a.id !== 't3code' && a.installed,
  )
  const unavailableApps = (apps ?? []).filter((a) => a.id !== 't3code' && !a.installed)

  const primaryBinaryPath = t3?.binary_path || cage.wrapper_path
  const driverLabel = t3?.driver ? DRIVER_LABELS[t3.driver] || t3.driver : ''

  return (
    <div className="ws-modal-backdrop" onClick={onClose}>
      <div className="ws-modal ws-modal-lg" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <header className="ws-modal-header">
          <div className="ws-modal-title-row">
            <span className="ws-modal-icon">
              <Plug size={16} />
            </span>
            <div>
              <h2>Connect app to {cage.name}</h2>
              <p className="ws-muted">Register this cage directly in T3 Code or open a mounted folder in your editor</p>
            </div>
          </div>
          <button type="button" className="ws-icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </header>

        <div className="ws-modal-body">
          {feedback && (
            <div className={`ws-alert ${feedback.ok ? 'ws-alert-ok' : 'ws-alert-bad'}`}>{feedback.text}</div>
          )}

          {/* 1-Click T3 Code Provider Registration */}
          <div className="ws-connect-box">
            <div className="ws-section-bar">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="ws-section-kicker" style={{ margin: 0 }}>T3 Code Provider</span>
                {t3?.connected ? (
                  <span className="ws-pill-ok">
                    Connected{driverLabel ? ` · ${driverLabel}` : ''}
                  </span>
                ) : t3?.supported ? (
                  <span className="ws-muted" style={{ fontSize: 11.5 }}>
                    Not registered yet{driverLabel ? ` · ${driverLabel}` : ''}
                  </span>
                ) : null}
              </div>
              {t3App?.installed && (
                <button
                  type="button"
                  className="ws-btn ws-btn-ghost ws-btn-xs"
                  disabled={busyId !== ''}
                  onClick={() => void handleOpen(t3App)}
                >
                  <ExternalLink size={12} /> Open T3 Code
                </button>
              )}
            </div>

            {t3 && !t3.supported ? (
              <p className="ws-muted" style={{ fontSize: 12 }}>
                {t3.unsupported_hint || 'This cage uses a custom program without automatic T3 Code provider registration.'}
              </p>
            ) : (
              <>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    className="ws-input"
                    style={{ flex: '1 1 200px' }}
                    placeholder="Provider label in T3 Code"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                  />
                  <button
                    type="button"
                    className={`ws-btn ${t3?.connected ? 'ws-btn-outline' : 'ws-btn-accent'}`}
                    disabled={busyId !== ''}
                    onClick={() => void handleConnectT3()}
                  >
                    {t3?.connected ? <RefreshCw size={13} /> : <Plug size={13} />}
                    <span>
                      {busyId === 't3-connect'
                        ? 'Syncing…'
                        : t3?.connected
                          ? 'Update in T3 Code'
                          : 'Add to T3 Code'}
                    </span>
                  </button>
                  {t3?.connected && (
                    <button
                      type="button"
                      className="ws-btn ws-btn-ghost ws-btn-xs"
                      disabled={busyId !== ''}
                      title="Remove this cage provider from T3 Code settings"
                      onClick={() => void handleDisconnectT3()}
                    >
                      <Unlink size={12} /> Unlink
                    </button>
                  )}
                </div>

                {t3 && (
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 10,
                      flexWrap: 'wrap',
                      fontSize: 11.5,
                      color: 'var(--muted)',
                    }}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      <ShieldCheck size={12} />
                      {t3.connected
                        ? t3.token_linked
                          ? `Active as "${t3.display_name || t3.instance_id}" · credentials linked`
                          : t3.auth_ready
                            ? `Registered as "${t3.display_name || t3.instance_id}" · click Update to link token`
                            : `Registered as "${t3.display_name || t3.instance_id}" · sign in inside this cage`
                        : 'Automatically writes the named binary symlink & provider entry to ~/.t3/userdata/settings.json.'}
                    </span>
                    {!t3.auth_ready && onOpenSignIn && gateOpen && (
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        onClick={() => {
                          onClose()
                          onOpenSignIn()
                        }}
                      >
                        <KeyRound size={11} /> Sign In first
                      </button>
                    )}
                  </div>
                )}
              </>
            )}
          </div>

          {/* Mounted Folder Picker + Installed Local Editors / Safebox Desktop Apps */}
          {(installedEditors.length > 0 || installedOtherManagers.length > 0) && (
            <div className="ws-connect-section">
              {projects.length > 0 && installedEditors.length > 0 && (
                <div className="ws-field-block" style={{ marginBottom: 10 }}>
                  <span className="ws-label-xs">Folder to open in editor</span>
                  <DropdownSelect
                    size="sm"
                    ariaLabel="Target project folder"
                    value={selectedPath}
                    options={projects.map((p) => ({
                      value: p.host_path,
                      label: `${p.name} — ${p.host_path}`,
                      icon: <FolderOpen size={13} />,
                    }))}
                    onChange={setSelectedPath}
                  />
                </div>
              )}

              <div className="ws-section-kicker">Installed Editors &amp; Apps</div>
              <div className="ws-app-grid">
                {installedEditors.map((app) => (
                  <button
                    key={app.id}
                    type="button"
                    className="ws-app-tile"
                    disabled={busyId !== ''}
                    onClick={() => void handleOpen(app)}
                  >
                    <FolderOpen size={14} />
                    <span className="ws-app-name">{app.title}</span>
                    <span className="ws-app-badge">{busyId === app.id ? 'Opening…' : 'Open folder'}</span>
                  </button>
                ))}
                {installedOtherManagers.map((app) => {
                  const viaSafebox = app.id === 'claude' && Boolean(vault && gateOpen)
                  return (
                    <button
                      key={app.id}
                      type="button"
                      className="ws-app-tile"
                      disabled={busyId !== ''}
                      onClick={() => void handleOpen(app)}
                    >
                      <ExternalLink size={14} />
                      <span className="ws-app-name">{app.title}</span>
                      <span className="ws-app-badge">
                        {busyId === app.id ? 'Launching…' : viaSafebox ? 'Via Safebox' : 'Launch'}
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>
          )}

          {/* Exact Binary Path (T3-compatible basename) & Codex Home */}
          {primaryBinaryPath && (
            <div className="ws-connect-box">
              <div className="ws-section-kicker">Custom Binary Path (Manual Setup / CLI)</div>
              <div className="ws-copy-line">
                <code className="mono">{primaryBinaryPath}</code>
                <button
                  type="button"
                  className="ws-btn ws-btn-outline ws-btn-xs"
                  onClick={() => void copyText('bin', primaryBinaryPath)}
                >
                  {copied === 'bin' ? <Check size={12} /> : <Copy size={12} />}
                  {copied === 'bin' ? 'Copied' : 'Copy'}
                </button>
              </div>
              {t3?.home_path && (
                <div className="ws-copy-line" style={{ marginTop: 6 }}>
                  <code className="mono" title="CODEX_HOME">{t3.home_path}</code>
                  <button
                    type="button"
                    className="ws-btn ws-btn-outline ws-btn-xs"
                    onClick={() => void copyText('home', t3.home_path!)}
                  >
                    {copied === 'home' ? <Check size={12} /> : <Copy size={12} />}
                    {copied === 'home' ? 'Copied' : 'Copy Home'}
                  </button>
                </div>
              )}
            </div>
          )}

          {unavailableApps.length > 0 && (
            <div>
              <button
                type="button"
                className="ws-section-toggle"
                style={{ fontSize: 11.5 }}
                onClick={() => setShowUnavailable((v) => !v)}
              >
                {showUnavailable ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                <span>Other supported apps not installed ({unavailableApps.length})</span>
              </button>
              {showUnavailable && (
                <div className="ws-app-grid" style={{ marginTop: 8 }}>
                  {unavailableApps.map((app) => (
                    <div key={app.id} className="ws-app-tile is-dim" aria-disabled="true">
                      <span className="ws-app-name">{app.title}</span>
                      <span className="ws-app-badge">Not installed</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <footer className="ws-modal-footer">
          <button
            type="button"
            className="ws-btn ws-btn-outline"
            onClick={() => {
              onClose()
              onOpenTerminal(selectedPath || undefined)
            }}
          >
            <SquareTerminal size={13} />
            Open Built-in Terminal
          </button>
          <button type="button" className="ws-btn ws-btn-ghost" onClick={onClose}>
            Close
          </button>
        </footer>
      </div>
    </div>
  )
}
