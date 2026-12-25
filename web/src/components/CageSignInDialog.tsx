import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  KeyRound,
  Laptop,
  LoaderCircle,
  Play,
  RotateCw,
  Settings,
  TerminalSquare,
  X,
} from 'lucide-react'
import { Terminal } from '@xterm/xterm'
import { WebLinksAddon } from '@xterm/addon-web-links'
import '@xterm/xterm/css/xterm.css'
import {
  closeCageTerminal,
  connectCageToT3,
  createCage,
  fetchCageHarnesses,
  fetchCageT3Status,
  installCageHarness,
  oneClickStartCage,
  openCageURL,
  sendCageTerminalInput,
  startCageTerminal,
  streamCageTerminal,
} from '../api'
import type { AGYCageConfig } from '../types'

type Phase = 'provisioning' | 'starting' | 'waiting' | 'browser' | 'sent' | 'done' | 'error'

const STEPS = ['Start login', 'Authenticate', 'Finish']

const INSTALLABLE_CONTAINER_HARNESSES: Record<string, { id: string; label: string }> = {
  agy: { id: 'agy', label: 'Antigravity (agy)' },
  claude: { id: 'claude', label: 'Claude Code' },
  codex: { id: 'codex', label: 'Codex CLI' },
  opencode: { id: 'opencode', label: 'OpenCode' },
  'cursor-agent': { id: 'cursor-agent', label: 'Cursor Agent' },
}

type ErrorKind = 'missing_in_container' | 'gate_closed' | 'missing_on_host' | 'generic'

function classifySignInError(errText: string, program: string): {
  kind: ErrorKind
  title: string
  detail: string
  raw: string
} {
  const cleanRaw = errText.trim().replace(/:\s*$/, '')
  const lower = cleanRaw.toLowerCase()

  if (lower.includes('unavailable in cage image') || lower.includes('install ') && lower.includes('failed')) {
    const installable = INSTALLABLE_CONTAINER_HARNESSES[program]
    if (installable) {
      return {
        kind: 'missing_in_container',
        title: `${installable.label} is not ready in this container`,
        detail: `Install ${installable.label} inside the container via its Safebox proxy (cached permanently in cage home), or switch to Native macOS to use a binary installed on this Mac.`,
        raw: cleanRaw,
      }
    }
    return {
      kind: 'missing_in_container',
      title: `"${program}" is not installed inside this Docker container`,
      detail:
        'Place its Linux executable in the cage home .local/bin directory, or switch this cage to Native macOS to run a host binary.',
      raw: cleanRaw,
    }
  }

  if (
    lower.includes('gate is not open') ||
    lower.includes('gate is unavailable') ||
    lower.includes('activate the linked safebox')
  ) {
    return {
      kind: 'gate_closed',
      title: 'Safebox gateway is not armed',
      detail: 'Arm the linked Safebox first so sign-in traffic stays routed through its isolated exit.',
      raw: cleanRaw,
    }
  }

  if (lower.includes('unavailable on the host') || lower.includes('executable file not found')) {
    return {
      kind: 'missing_on_host',
      title: `"${program}" was not found on this Mac`,
      detail: `Install "${program}" into ~/.local/bin or Homebrew PATH, or point this cage to its full executable path in settings.`,
      raw: cleanRaw,
    }
  }

  return {
    kind: 'generic',
    title: 'Sign-in could not complete',
    detail: cleanRaw || 'The login command exited unexpectedly.',
    raw: cleanRaw,
  }
}

export function CageSignInDialog({
  cage,
  onClose,
  onRefreshState,
  onOpenSettings,
}: {
  cage: AGYCageConfig
  onClose: () => void
  onRefreshState?: () => Promise<void>
  onOpenSettings?: () => void
}) {
  const id = cage.id
  const name = cage.name
  const program = (cage.program || 'agy').trim()
  const installableHarness = INSTALLABLE_CONTAINER_HARNESSES[program]

  const terminalHost = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)
  const sessionRef = useRef<string>('')
  const codeRef = useRef<HTMLInputElement>(null)

  const [attempt, setAttempt] = useState(0)
  const [phase, setPhase] = useState<Phase>('starting')
  const [failedStep, setFailedStep] = useState<number | null>(null)
  const [sessionStarted, setSessionStarted] = useState(false)
  const [link, setLink] = useState<{ url: string; host: string } | null>(null)
  const [error, setError] = useState('')
  const [actionError, setActionError] = useState('')
  const [opening, setOpening] = useState(false)
  const [sending, setSending] = useState(false)
  const [recovering, setRecovering] = useState<'native' | 'install' | 'arm' | ''>('')
  const [consoleOpen, setConsoleOpen] = useState(false)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !recovering && phase !== 'provisioning') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose, recovering, phase])

  useEffect(() => {
    let disposed = false
    let stopStream: (() => void) | null = null
    let inputChain = Promise.resolve()

    setPhase('starting')
    setFailedStep(null)
    setSessionStarted(false)
    setLink(null)
    setError('')
    setActionError('')
    setConsoleOpen(false)

    const term = new Terminal({
      cols: 86,
      rows: 18,
      convertEol: false,
      scrollback: 500,
      cursorBlink: true,
      fontSize: 12.5,
      fontFamily: '"JetBrains Mono Variable", ui-monospace, SFMono-Regular, Menlo, monospace',
      theme: { background: '#0c0c0d', foreground: '#ededed', cursor: '#22c55e' },
    })
    termRef.current = term
    term.loadAddon(
      new WebLinksAddon((_event, uri) => {
        if (uri.startsWith('https://')) {
          try {
            const u = new URL(uri)
            setLink({ url: uri, host: u.host })
          } catch {
            /* ignore */
          }
        }
      }),
    )
    term.onData((data) => {
      const sid = sessionRef.current
      if (!sid || disposed) return
      inputChain = inputChain.then(async () => {
        try {
          await sendCageTerminalInput(id, sid, data)
        } catch {
          /* ignore */
        }
      })
    })

    void (async () => {
      try {
        // In Docker mode, auto-install the selected template CLI if not yet cached in ~/.local/bin
        if (cage.runtime_mode === 'container' && installableHarness) {
          try {
            const res = await fetchCageHarnesses(id)
            const matched = res.harnesses.find((h) => h.id === installableHarness.id)
            if (matched && !matched.installed && !disposed) {
              setPhase('provisioning')
              await installCageHarness(id, installableHarness.id)
              if (disposed) return
              await onRefreshState?.()
              if (disposed) return
              setPhase('starting')
            }
          } catch (instErr) {
            if (!disposed) {
              setError(
                instErr instanceof Error
                  ? instErr.message
                  : `Could not install ${installableHarness.label} inside container.`,
              )
              setFailedStep(0)
              setPhase('error')
            }
            return
          }
        }

        const started = await startCageTerminal(id, { mode: 'login', cols: 86, rows: 18 })
        if (disposed) {
          void closeCageTerminal(id, started.session_id).catch(() => {})
          return
        }
        sessionRef.current = started.session_id
        setSessionStarted(true)
        setPhase('waiting')

        stopStream = streamCageTerminal(
          id,
          started.session_id,
          (ev) => {
            if (disposed) return
            if (ev.type === 'output' && ev.data) {
              term.write(ev.data)
            } else if (ev.type === 'link' && ev.url) {
              setLink({ url: ev.url, host: ev.host || ev.url })
            } else if (ev.type === 'exit') {
              if (ev.exit_code && ev.exit_code !== 0) {
                setError(`Sign-in command exited with code ${ev.exit_code}. Inspect the program console below for details.`)
                setFailedStep(1)
                setPhase('error')
                setConsoleOpen(true)
              } else {
                setPhase('done')
                // If this cage is already wired into T3 Code, refresh its OAuth token symlink automatically.
                void fetchCageT3Status(id)
                  .then((st) => {
                    if (st.connected && st.supported) {
                      return connectCageToT3(id)
                    }
                    return undefined
                  })
                  .catch(() => {})
              }
            }
          },
          () => {
            if (!disposed) {
              setPhase((cur) => (cur === 'done' || cur === 'error' ? cur : 'done'))
            }
          },
        )
      } catch (err) {
        if (!disposed) {
          setError(err instanceof Error ? err.message : 'Unable to start sign-in command.')
          setFailedStep(0)
          setPhase('error')
        }
      }
    })()

    return () => {
      disposed = true
      stopStream?.()
      const sid = sessionRef.current
      sessionRef.current = ''
      if (sid) void closeCageTerminal(id, sid).catch(() => {})
      term.dispose()
      termRef.current = null
    }
  }, [id, attempt, cage.runtime_mode])

  useEffect(() => {
    if (consoleOpen && terminalHost.current && termRef.current) {
      if (!termRef.current.element) {
        termRef.current.open(terminalHost.current)
      }
      termRef.current.focus()
    }
  }, [consoleOpen])

  const active = phase === 'waiting' || phase === 'browser' || phase === 'sent'
  const finished = phase === 'done' || phase === 'error'
  const busyWorking = recovering !== '' || phase === 'provisioning'
  const currentStep =
    phase === 'starting' || phase === 'provisioning'
      ? 0
      : phase === 'done'
        ? 2
        : phase === 'error'
          ? (failedStep ?? 0)
          : 1

  const diag = error ? classifySignInError(error, program) : null

  async function handleOpenLink() {
    if (!link || opening || !active) return
    setOpening(true)
    setActionError('')
    try {
      await openCageURL(id, link.url)
      setPhase((cur) => (cur === 'sent' ? cur : 'browser'))
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to launch isolated browser.')
    } finally {
      setOpening(false)
    }
  }

  async function handleSubmitCode(e: FormEvent) {
    e.preventDefault()
    const val = codeRef.current?.value.trim()
    const sid = sessionRef.current
    if (!val || !sid || !active || sending) return
    setSending(true)
    setActionError('')
    try {
      await sendCageTerminalInput(id, sid, val + '\r')
      if (codeRef.current) codeRef.current.value = ''
      setPhase('sent')
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Could not send code.')
    } finally {
      setSending(false)
    }
  }

  async function handleSwitchToNative() {
    if (busyWorking) return
    setRecovering('native')
    setActionError('')
    try {
      await createCage({
        id: cage.id,
        update: true,
        name: cage.name,
        provider_name: cage.provider_name,
        program: cage.program || 'agy',
        preinstall_harnesses: cage.preinstall_harnesses,
        args: cage.args ?? undefined,
        login_args: cage.login_args ?? undefined,
        vault_id: cage.vault_id,
        runtime_mode: 'native',
        workspace_root: cage.workspace_root,
        image: '',
        firewall_lock: cage.firewall_lock,
        disable_telemetry: cage.disable_telemetry,
        badge_color: cage.badge_color,
        notes: cage.notes,
      })
      await oneClickStartCage(cage.id)
      await onRefreshState?.()
      setAttempt((n) => n + 1)
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Could not switch cage to Native macOS.')
    } finally {
      setRecovering('')
    }
  }

  async function handleInstallInContainer() {
    if (busyWorking || !installableHarness) return
    setRecovering('install')
    setActionError('')
    try {
      await installCageHarness(cage.id, installableHarness.id)
      await onRefreshState?.()
      setAttempt((n) => n + 1)
    } catch (err) {
      setActionError(err instanceof Error ? err.message : `Could not install ${installableHarness.label}.`)
    } finally {
      setRecovering('')
    }
  }

  async function handleArmAndRetry() {
    if (busyWorking) return
    setRecovering('arm')
    setActionError('')
    try {
      await oneClickStartCage(cage.id)
      await onRefreshState?.()
      setAttempt((n) => n + 1)
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Could not arm Safebox.')
    } finally {
      setRecovering('')
    }
  }

  return (
    <div
      className="ws-modal-backdrop"
      onClick={() => {
        if (!busyWorking) onClose()
      }}
    >
      <div
        className="ws-modal ws-signin-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="cage-sign-in-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="ws-modal-header">
          <div className="ws-modal-title-row">
            <span className="ws-modal-icon">
              <KeyRound size={16} />
            </span>
            <div>
              <h2 id="cage-sign-in-title">Sign in to {name}</h2>
              <p className="ws-muted">
                Runs <code className="mono">{program}</code> inside this cage via its armed Safebox — no Terminal.app needed
              </p>
            </div>
          </div>
          <button
            type="button"
            className="ws-icon-btn"
            disabled={busyWorking}
            onClick={onClose}
            aria-label="Close sign-in"
          >
            <X size={16} />
          </button>
        </header>

        {/* Accurate Stepper matching Wizard style */}
        <nav className="cg-stepper" aria-label="Sign-in progress">
          {STEPS.map((label, idx) => {
            const isErrorStep = phase === 'error' && idx === currentStep
            const isDone =
              phase === 'done'
                ? idx <= 2
                : phase === 'error'
                  ? idx < currentStep
                  : idx < currentStep
            const isActive = !isErrorStep && phase !== 'done' && idx === currentStep
            return (
              <div key={label} className="cg-step-item">
                <div
                  className={`cg-step-btn cg-step-static ${isActive ? 'is-active' : ''} ${
                    isDone ? 'is-done' : ''
                  } ${isErrorStep ? 'is-error' : ''}`}
                  aria-current={isActive || isErrorStep ? 'step' : undefined}
                >
                  <span className="cg-step-num" aria-hidden="true">
                    {isErrorStep ? (
                      <X size={12} strokeWidth={2.8} />
                    ) : isDone ? (
                      <Check size={12} strokeWidth={2.6} />
                    ) : (
                      idx + 1
                    )}
                  </span>
                  <span>{label}</span>
                </div>
                {idx < STEPS.length - 1 && (
                  <span
                    className={`cg-step-line ${isDone && !(phase === 'error' && idx === currentStep) ? 'is-done' : ''}`}
                    aria-hidden="true"
                  />
                )}
              </div>
            )
          })}
        </nav>

        <div className="ws-modal-body">
          {diag ? (
            <div className="ws-signin-error-card" role="alert">
              <div className="ws-signin-error-head">
                <span className="ws-signin-error-icon" aria-hidden="true">
                  <AlertCircle size={16} />
                </span>
                <div style={{ minWidth: 0 }}>
                  <div className="ws-signin-error-title">{diag.title}</div>
                  <p className="ws-signin-error-desc">{diag.detail}</p>
                </div>
              </div>

              {diag.kind === 'missing_in_container' && (
                <div className="ws-signin-recovery-actions">
                  {installableHarness && (
                    <button
                      type="button"
                      className="ws-btn ws-btn-accent"
                      disabled={busyWorking}
                      onClick={() => void handleInstallInContainer()}
                    >
                      {recovering === 'install' ? (
                        <LoaderCircle size={13} className="ws-spin" />
                      ) : (
                        <Download size={13} />
                      )}
                      <span>
                        {recovering === 'install'
                          ? `Installing ${installableHarness.label}…`
                          : `Install ${installableHarness.label} & Retry`}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    className={`ws-btn ${installableHarness ? 'ws-btn-outline' : 'ws-btn-accent'}`}
                    disabled={busyWorking}
                    onClick={() => void handleSwitchToNative()}
                  >
                    {recovering === 'native' ? (
                      <LoaderCircle size={13} className="ws-spin" />
                    ) : (
                      <Laptop size={13} />
                    )}
                    <span>
                      {recovering === 'native'
                        ? 'Switching to Native…'
                        : 'Switch to Native macOS'}
                    </span>
                  </button>
                </div>
              )}

              {diag.kind === 'gate_closed' && (
                <div className="ws-signin-recovery-actions">
                  <button
                    type="button"
                    className="ws-btn ws-btn-accent"
                    disabled={busyWorking}
                    onClick={() => void handleArmAndRetry()}
                  >
                    {recovering === 'arm' ? (
                      <LoaderCircle size={13} className="ws-spin" />
                    ) : (
                      <Play size={13} />
                    )}
                    <span>{recovering === 'arm' ? 'Arming Safebox…' : 'Arm Safebox & Retry'}</span>
                  </button>
                </div>
              )}

              {diag.raw && diag.kind !== 'generic' && (
                <details className="ws-signin-raw-details">
                  <summary>
                    <ChevronRight size={12} />
                    <span>Technical details</span>
                  </summary>
                  <code className="mono">{diag.raw}</code>
                </details>
              )}
            </div>
          ) : (
            <div className={`ws-signin-status ${phase === 'done' ? 'is-ok' : ''}`} role="status">
              {phase === 'done' ? (
                <CheckCircle2 size={15} />
              ) : (
                <LoaderCircle size={15} className="ws-spin" />
              )}
              <span>
                {phase === 'provisioning' &&
                  `Installing ${installableHarness?.label || program} inside container via Safebox (first launch only, cached in cage home)…`}
                {phase === 'starting' && `Starting ${program} login inside ${name}…`}
                {phase === 'waiting' &&
                  (link
                    ? 'Sign-in link detected. Open it in this cage’s isolated browser.'
                    : 'Waiting for sign-in prompt. Expand Program console if the CLI expects input.')}
                {phase === 'browser' &&
                  'Complete authentication in the isolated browser. If it displays a code, paste it below.'}
                {phase === 'sent' && 'Verification code sent. Waiting for CLI confirmation…'}
                {phase === 'done' && 'Sign-in finished cleanly. This cage is ready to use.'}
              </span>
            </div>
          )}

          {active && link && (
            <div className="ws-signin-linkcard">
              <div className="ws-signin-linkmeta">
                <span className="ws-label-xs">Provider OAuth page</span>
                <code className="mono">{link.host}</code>
              </div>
              <button
                type="button"
                className="ws-btn ws-btn-accent"
                disabled={opening}
                onClick={() => void handleOpenLink()}
              >
                <ArrowUpRight size={14} />
                {opening ? 'Opening…' : 'Open in Isolated Browser'}
              </button>
            </div>
          )}

          {active && (
            <form className="ws-signin-codeform" onSubmit={(e) => void handleSubmitCode(e)} autoComplete="off">
              <label className="ws-field-grow">
                <span className="ws-label-xs">One-time / verification code (if prompted)</span>
                <input
                  ref={codeRef}
                  type="password"
                  className="ws-input mono"
                  placeholder="Paste code and press Enter"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={sending}
                />
              </label>
              <button type="submit" className="ws-btn ws-btn-outline" disabled={sending}>
                {sending ? 'Sending…' : 'Send code'}
              </button>
            </form>
          )}

          {actionError && <div className="ws-alert ws-alert-bad">{actionError}</div>}

          {sessionStarted && (
            <div className="ws-console-fold">
              <button
                type="button"
                className="ws-console-toggle"
                aria-expanded={consoleOpen}
                onClick={() => setConsoleOpen((v) => !v)}
              >
                <span className="ws-console-toggle-left">
                  {consoleOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                  <TerminalSquare size={14} />
                  <span>{consoleOpen ? 'Hide program console' : 'Show program console'}</span>
                </span>
                <span className="cg-disclosure-pill">Interactive PTY</span>
              </button>
              <div
                className="ws-signin-term"
                ref={terminalHost}
                hidden={!consoleOpen}
                style={consoleOpen ? undefined : { display: 'none' }}
                data-selectable
              />
            </div>
          )}
        </div>

        <footer className="ws-modal-footer">
          <button
            type="button"
            className="ws-btn ws-btn-ghost"
            disabled={busyWorking}
            onClick={onClose}
          >
            {finished ? 'Close' : 'Cancel'}
          </button>
          <div className="ws-row-actions">
            {phase === 'error' && onOpenSettings && (
              <button
                type="button"
                className="ws-btn ws-btn-outline"
                disabled={busyWorking}
                onClick={() => {
                  onClose()
                  onOpenSettings()
                }}
              >
                <Settings size={13} />
                <span>Cage settings</span>
              </button>
            )}
            {phase === 'error' && (
              <button
                type="button"
                className="ws-btn ws-btn-outline"
                disabled={busyWorking}
                onClick={() => setAttempt((n) => n + 1)}
              >
                <RotateCw size={13} />
                <span>Retry</span>
              </button>
            )}
            {phase === 'done' && (
              <button type="button" className="ws-btn ws-btn-accent" onClick={onClose}>
                <Check size={13} />
                <span>Done</span>
              </button>
            )}
          </div>
        </footer>
      </div>
    </div>
  )
}
