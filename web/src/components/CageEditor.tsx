import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import {
  AppWindow,
  ArrowLeft,
  ArrowRight,
  Box,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Container,
  Folder,
  Info,
  Laptop,
  PackageOpen,
  Plus,
  Shield,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Trash2,
  Wrench,
  X,
} from 'lucide-react'
import type { AGYCageConfig, AppStateResponse, CageRuntimeMode } from '../types'
import { createCage, createVault, maskIP } from '../api'
import { CountryBadge } from './primitives/CountryBadge'
import { DropdownSelect } from './primitives/DropdownSelect'
import { ToggleSwitch } from './primitives/ToggleSwitch'

export interface CageTemplate {
  id: string
  label: string
  shortLabel: string
  badge: string
  desc: string
  program: string
  args: string[]
  login: string[]
  preinstall: string[]
  icon: typeof Terminal
}

export const CAGE_TEMPLATES: CageTemplate[] = [
  {
    id: 'agy',
    label: 'Antigravity (AGY)',
    shortLabel: 'Antigravity',
    badge: 'agy',
    desc: 'Google ACP',
    program: 'agy',
    args: ['acp'],
    login: ['acp', '--login'],
    preinstall: ['agy'],
    icon: Sparkles,
  },
  {
    id: 'claude',
    label: 'Claude Code',
    shortLabel: 'Claude Code',
    badge: 'claude',
    desc: 'Anthropic CLI',
    program: 'claude',
    args: [],
    login: ['auth', 'login'],
    preinstall: ['claude'],
    icon: Terminal,
  },
  {
    id: 'codex',
    label: 'Codex',
    shortLabel: 'Codex',
    badge: 'codex',
    desc: 'OpenAI CLI',
    program: 'codex',
    args: [],
    login: ['login'],
    preinstall: ['codex'],
    icon: Code2,
  },
  {
    id: 'blank',
    label: 'Empty / Custom',
    shortLabel: 'Empty / Custom',
    badge: 'blank',
    desc: 'Start clean — pick tools, any binary, or a Mac app yourself',
    program: '/bin/bash',
    args: [],
    login: [],
    preinstall: [],
    icon: PackageOpen,
  },
]

export const OPTIONAL_SANDBOX_TOOLS = [
  { id: 'agy', label: 'Antigravity', cmd: 'agy' },
  { id: 'claude', label: 'Claude Code', cmd: 'claude' },
  { id: 'codex', label: 'Codex', cmd: 'codex' },
  { id: 'opencode', label: 'OpenCode', cmd: 'opencode' },
  { id: 'cursor-agent', label: 'Cursor Agent', cmd: 'cursor-agent' },
]

export function isBlankShellProgram(program?: string): boolean {
  const p = (program ?? '').trim()
  return p === '/bin/bash' || p === 'bash' || p === '/bin/zsh' || p === 'zsh' || p === '/bin/sh' || p === 'sh'
}

const QUICK_TZ_PRESETS = [
  { label: 'Netherlands · Amsterdam', tz: 'Europe/Amsterdam', cc: 'NL', locale: 'en_US.UTF-8' },
  { label: 'United States · New York', tz: 'America/New_York', cc: 'US', locale: 'en_US.UTF-8' },
  { label: 'Germany · Frankfurt', tz: 'Europe/Berlin', cc: 'DE', locale: 'en_US.UTF-8' },
  { label: 'United Kingdom · London', tz: 'Europe/London', cc: 'GB', locale: 'en_GB.UTF-8' },
  { label: 'Finland · Helsinki', tz: 'Europe/Helsinki', cc: 'FI', locale: 'en_US.UTF-8' },
  { label: 'Lithuania · Vilnius', tz: 'Europe/Vilnius', cc: 'LT', locale: 'en_US.UTF-8' },
]

export const defaultCageImage = 'vaultnet/agy-cage:latest'

const STEPS = ['Program', 'Safebox', 'Runtime'] as const

interface Props {
  cage?: AGYCageConfig
  state: AppStateResponse
  safeboxID: string
  initialTemplate?: string
  variant?: 'modal' | 'embedded'
  hideIP?: boolean
  onSelectSafebox: (id: string) => void
  onCreateSafebox: () => void
  onRefreshState?: () => Promise<void>
  onCancel: () => void
  onSave: (cage: AGYCageConfig, wrapperError?: string) => Promise<void>
}

function ArgList({
  label,
  emptyText,
  args,
  onChange,
}: {
  label: string
  emptyText: string
  args: string[]
  onChange: (args: string[]) => void
}) {
  return (
    <div className="cg-arg-col">
      <div className="cg-arg-title">
        <span>{label}</span>
        <button
          type="button"
          className="ws-btn ws-btn-outline ws-btn-xs"
          onClick={() => onChange([...args, ''])}
        >
          <Plus size={11} /> Add
        </button>
      </div>
      {args.length === 0 ? (
        <div className="cg-arg-empty">{emptyText}</div>
      ) : (
        args.map((arg, index) => (
          <div className="cg-arg-row" key={index}>
            <input
              className="cg-input mono"
              aria-label={`${label} ${index + 1}`}
              placeholder={index === 0 ? '--flag' : 'value'}
              value={arg}
              onChange={(e) =>
                onChange(args.map((value, i) => (i === index ? e.target.value : value)))
              }
            />
            <button
              type="button"
              className="ws-icon-btn"
              onClick={() => onChange(args.filter((_, i) => i !== index))}
              aria-label={`Remove ${label.toLowerCase()} ${index + 1}`}
              title="Remove argument"
            >
              <Trash2 size={13} />
            </button>
          </div>
        ))
      )}
    </div>
  )
}

function resolveInitialTemplate(cage?: AGYCageConfig, initialTemplate?: string): CageTemplate | undefined {
  if (cage) {
    if (isBlankShellProgram(cage.program)) {
      return CAGE_TEMPLATES.find((t) => t.id === 'blank')
    }
    const prog = (cage.program || 'agy').trim()
    return CAGE_TEMPLATES.find((t) => t.program && t.program === prog) ?? CAGE_TEMPLATES.find((t) => t.id === 'blank')
  }
  if (initialTemplate) {
    if (initialTemplate === 'custom') return CAGE_TEMPLATES.find((t) => t.id === 'blank')
    return CAGE_TEMPLATES.find((t) => t.id === initialTemplate)
  }
  return undefined
}

export function CageEditor({
  cage,
  state,
  safeboxID,
  initialTemplate,
  variant = 'embedded',
  hideIP = false,
  onSelectSafebox,
  onCreateSafebox,
  onRefreshState,
  onCancel,
  onSave,
}: Props) {
  const initTpl = resolveInitialTemplate(cage, initialTemplate)
  const dockerReady = Boolean(state.container_engine?.docker_available)

  const [step, setStep] = useState(0)
  const [stepDir, setStepDir] = useState<'forward' | 'backward'>('forward')
  const [selectedTpl, setSelectedTpl] = useState<string>(initTpl?.id ?? '')
  const [name, setName] = useState(
    cage?.name ?? (initTpl ? (initTpl.id === 'blank' ? 'My Sandbox' : initTpl.label) : ''),
  )
  const [program, setProgram] = useState(
    cage ? cage.program || 'agy' : initTpl ? initTpl.program : '',
  )
  const [preinstall, setPreinstall] = useState<string[]>(
    cage?.preinstall_harnesses ?? (initTpl ? [...initTpl.preinstall] : []),
  )
  const [args, setArgs] = useState<string[]>(
    cage?.args ?? (cage && !cage.program ? ['acp'] : initTpl ? [...initTpl.args] : []),
  )
  const [loginArgs, setLoginArgs] = useState<string[]>(
    cage?.login_args ??
      (cage && (!cage.program || cage.program === 'agy')
        ? ['acp', '--login']
        : initTpl
          ? [...initTpl.login]
          : []),
  )
  const [argsOpen, setArgsOpen] = useState(
    Boolean(cage && ((cage.args?.length ?? 0) > 0 || (cage.login_args?.length ?? 0) > 0)),
  )
  const [customCmdOpen, setCustomCmdOpen] = useState(
    Boolean(
      cage &&
        !isBlankShellProgram(cage.program) &&
        !CAGE_TEMPLATES.some((t) => t.id !== 'blank' && t.program === (cage.program || 'agy').trim()),
    ),
  )
  const [imageReqsOpen, setImageReqsOpen] = useState(false)

  const [pickedSafeboxID, setPickedSafeboxID] = useState(safeboxID || state.vaults[0]?.id || '')
  const [quickSBOpen, setQuickSBOpen] = useState(state.vaults.length === 0 && state.nodes.length > 0)
  const [quickSBName, setQuickSBName] = useState('')
  const [quickSBNode, setQuickSBNode] = useState(state.nodes[0]?.id ?? '')
  const [quickSBTzIdx, setQuickSBTzIdx] = useState(0)
  const [quickSBCreating, setQuickSBCreating] = useState(false)
  const [quickSBError, setQuickSBError] = useState('')

  const [mode, setMode] = useState<CageRuntimeMode>(
    cage?.runtime_mode ?? (dockerReady ? 'container' : 'native'),
  )
  const [project, setProject] = useState(cage?.workspace_root ?? '')
  const [image, setImage] = useState(cage?.image === defaultCageImage ? '' : cage?.image ?? '')
  const [firewall, setFirewall] = useState(cage?.firewall_lock ?? true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (safeboxID && state.vaults.some((v) => v.id === safeboxID)) {
      setPickedSafeboxID(safeboxID)
    } else if (!pickedSafeboxID && state.vaults[0]?.id) {
      setPickedSafeboxID(state.vaults[0].id)
    }
  }, [safeboxID, state.vaults, pickedSafeboxID])

  useEffect(() => {
    if (variant !== 'modal') return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !saving) onCancel()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [variant, saving, onCancel])

  const installedApps = [...(state.environment.desktop_apps ?? []), ...state.environment.browsers]
  const selectedSafebox = state.vaults.find((vault) => vault.id === pickedSafeboxID)
  const profileChanges = Boolean(
    cage &&
      selectedSafebox &&
      ((cage.program?.trim() || 'agy') !== program.trim() || cage.vault_id !== selectedSafebox.id),
  )
  const running = Boolean(cage?.runtime_mode === 'container' && state.cage_statuses?.[cage.id]?.running)
  const isBlankCardSelected = selectedTpl === 'blank'
  const isBlankMode = isBlankShellProgram(program)

  const step0Valid = Boolean(name.trim() && program.trim())
  const step1Valid = Boolean(selectedSafebox)
  const canContinue =
    (step === 0 && step0Valid) ||
    (step === 1 && step1Valid) ||
    (step === 2 && step0Valid && step1Valid && !running)

  function goToStep(next: number) {
    if (next === step || saving) return
    if (next > 0 && !step0Valid) return
    if (next > 1 && !step1Valid) return
    setStepDir(next > step ? 'forward' : 'backward')
    setStep(next)
  }

  function applyTemplate(tpl: CageTemplate) {
    const prevWasTemplateName =
      !name.trim() ||
      name.trim() === 'My Sandbox' ||
      CAGE_TEMPLATES.some((t) => t.label === name.trim() || t.shortLabel === name.trim())
    setSelectedTpl(tpl.id)
    setProgram(tpl.program)
    setArgs([...tpl.args])
    setLoginArgs([...tpl.login])
    setPreinstall([...tpl.preinstall])
    if (prevWasTemplateName) {
      setName(tpl.id === 'blank' ? 'My Sandbox' : tpl.label)
    }
    if (tpl.id === 'blank') {
      setArgsOpen(false)
      setCustomCmdOpen(false)
    } else {
      setCustomCmdOpen(false)
    }
  }

  function togglePreinstallTool(toolId: string) {
    setPreinstall((prev) => (prev.includes(toolId) ? prev.filter((x) => x !== toolId) : [...prev, toolId]))
  }

  function selectSafebox(id: string) {
    setPickedSafeboxID(id)
    onSelectSafebox(id)
  }

  async function handleQuickCreateSafebox() {
    if (quickSBCreating) return
    const primary = quickSBNode || state.nodes[0]?.id || ''
    if (!primary) {
      setQuickSBError('Import a proxy node in Nodes first.')
      return
    }
    const preset = QUICK_TZ_PRESETS[quickSBTzIdx] ?? QUICK_TZ_PRESETS[0]
    const sbName = quickSBName.trim() || `${name.trim() || 'Cage'} Safebox`
    setQuickSBCreating(true)
    setQuickSBError('')
    try {
      const created = await createVault({
        name: sbName,
        account_label:
          name
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-')
            .replace(/^-|-$/g, '') || undefined,
        country_code: preset.cc,
        timezone: preset.tz,
        auto_sync_tz: true,
        locale: preset.locale,
        badge_color: '#22c55e',
        node_id: primary,
        transit_node_ids: [primary],
        transit_strategy: 'urltest',
        tls_split: state.preferences?.default_tls_split ?? true,
        allow_ipv6: state.routing.dns?.strategy === 'prefer_ipv6',
        disposable: false,
        anchor_policy: state.preferences?.default_anchor_policy || 'static',
        target_apps: ['claude-code', 'antigravity', 'cursor', 'chromium'],
      })
      if (onRefreshState) await onRefreshState()
      selectSafebox(created.id)
      setQuickSBName('')
      setQuickSBOpen(false)
    } catch (err) {
      setQuickSBError(err instanceof Error ? err.message : 'Could not create Safebox.')
    } finally {
      setQuickSBCreating(false)
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (saving) return
    if (step < 2) {
      if (canContinue) goToStep(step + 1)
      return
    }
    if (!selectedSafebox || running || !name.trim() || !program.trim()) return
    setSaving(true)
    setError('')
    try {
      const cleanArgs = args.map((a) => a.trim()).filter(Boolean)
      const cleanLoginArgs = loginArgs.map((a) => a.trim()).filter(Boolean)
      const result = await createCage({
        ...(cage && {
          id: cage.id,
          update: true,
          provider_name: cage.provider_name,
          disable_telemetry: cage.disable_telemetry,
          badge_color: cage.badge_color,
          notes: cage.notes,
        }),
        name: name.trim(),
        program: program.trim(),
        preinstall_harnesses: preinstall,
        args: cleanArgs,
        login_args: cleanLoginArgs,
        vault_id: selectedSafebox.id,
        runtime_mode: mode,
        workspace_root: project.trim(),
        image: mode === 'container' ? image.trim() : '',
        firewall_lock: firewall,
      })
      await onSave(result.cage, result.wrapper_error)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the cage.')
    } finally {
      setSaving(false)
    }
  }

  const cleanLaunch = args.filter((a) => a.trim())
  const cleanLogin = loginArgs.filter((a) => a.trim())
  const argBadgeText =
    cleanLaunch.length === 0 && cleanLogin.length === 0
      ? 'Default'
      : [
          cleanLaunch.length > 0 ? `${cleanLaunch.length} launch` : null,
          cleanLogin.length > 0 ? `${cleanLogin.length} login` : null,
        ]
          .filter(Boolean)
          .join(' · ')

  const effectivePreinstall =
    preinstall.length > 0
      ? preinstall
      : !isBlankMode && OPTIONAL_SANDBOX_TOOLS.some((t) => t.cmd === program.trim())
        ? [OPTIONAL_SANDBOX_TOOLS.find((t) => t.cmd === program.trim())!.id]
        : []

  const preinstallLabels = effectivePreinstall
    .map((id) => OPTIONAL_SANDBOX_TOOLS.find((t) => t.id === id)?.label || id)
    .join(', ')

  const fmtIP = (ip?: string) => (hideIP ? maskIP(ip) : ip || '')

  const formContent = (
    <form
      className={`cg-wiz ${variant === 'modal' ? 'is-modal' : 'is-embedded'}`}
      role={variant === 'modal' ? 'dialog' : undefined}
      aria-modal={variant === 'modal' ? 'true' : undefined}
      aria-labelledby="cg-wiz-heading"
      onClick={(e) => e.stopPropagation()}
      onSubmit={(event) => void submit(event)}
    >
      {/* Header */}
      <header className="cg-wiz-head">
        <div className="cg-wiz-title-group">
          <span className="cg-wiz-badge-icon" aria-hidden="true">
            <Box size={16} />
          </span>
          <div style={{ minWidth: 0 }}>
            <h2 id="cg-wiz-heading" className="cg-wiz-title">
              {cage ? `Edit ${cage.name}` : 'New Cage'}
            </h2>
            <p className="cg-wiz-sub">
              {step === 0 && 'Pick a preinstalled agent type, an Empty Sandbox, or any custom binary.'}
              {step === 1 && 'Bind this cage to a Safebox gateway for dedicated proxy routing.'}
              {step === 2 && 'Choose Docker Sandbox (auto-installs selected CLI) or Native macOS.'}
            </p>
          </div>
        </div>
        {variant === 'modal' && (
          <button
            type="button"
            className="ws-icon-btn"
            aria-label="Close wizard"
            disabled={saving}
            onClick={onCancel}
          >
            <X size={16} />
          </button>
        )}
      </header>

      {/* Interactive 3-Step Stepper */}
      <nav className="cg-stepper" aria-label="Cage setup steps">
        {STEPS.map((label, index) => {
          const isActive = index === step
          const isDone =
            index < step ||
            (index === 0 && step0Valid && step > 0) ||
            (index === 1 && step1Valid && step > 1)
          const disabled =
            saving ||
            (index === 1 && !step0Valid) ||
            (index === 2 && (!step0Valid || !step1Valid))
          return (
            <div key={label} className="cg-step-item">
              <button
                type="button"
                className={`cg-step-btn ${isActive ? 'is-active' : ''} ${isDone ? 'is-done' : ''}`}
                aria-current={isActive ? 'step' : undefined}
                disabled={disabled}
                onClick={() => goToStep(index)}
              >
                <span className="cg-step-num" aria-hidden="true">
                  {isDone && !isActive ? <Check size={12} strokeWidth={2.6} /> : index + 1}
                </span>
                <span>{label}</span>
              </button>
              {index < STEPS.length - 1 && (
                <span className={`cg-step-line ${isDone ? 'is-done' : ''}`} aria-hidden="true" />
              )}
            </div>
          )
        })}
      </nav>

      {/* Step Body */}
      <div className="cg-wiz-body">
        <div key={step} className="cg-step-pane" data-dir={stepDir}>
          {/* ---------- STEP 0: PROGRAM / TYPE ---------- */}
          {step === 0 && (
            <>
              <div>
                <div className="cg-section-head">
                  <span className="cg-section-label">Choose a type</span>
                  <span className="cages-muted" style={{ fontSize: 11.5 }}>
                    Presets auto-install inside Docker
                  </span>
                </div>
                <div className="cg-template-grid" role="radiogroup" aria-label="Agent presets">
                  {CAGE_TEMPLATES.filter((t) => t.id !== 'blank').map((tpl) => {
                    const Icon = tpl.icon
                    const active = selectedTpl === tpl.id
                    return (
                      <button
                        key={tpl.id}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        className={`cg-template-card ${active ? 'is-selected' : ''}`}
                        disabled={saving}
                        onClick={() => applyTemplate(tpl)}
                      >
                        <div className="cg-template-top">
                          <span className="cg-template-icon">
                            <Icon size={13} />
                          </span>
                          <span className="cg-template-cmd">{tpl.badge}</span>
                        </div>
                        <span className="cg-template-name">{tpl.shortLabel}</span>
                        <span className="cg-template-desc">{tpl.desc}</span>
                      </button>
                    )
                  })}
                </div>

                {(() => {
                  const blankTpl = CAGE_TEMPLATES.find((t) => t.id === 'blank')!
                  const active = isBlankCardSelected
                  return (
                    <button
                      type="button"
                      role="radio"
                      aria-checked={active}
                      className={`cg-template-blank-card ${active ? 'is-selected' : ''}`}
                      disabled={saving}
                      onClick={() => applyTemplate(blankTpl)}
                    >
                      <div className="cg-template-blank-left">
                        <span className="cg-template-icon">
                          <PackageOpen size={14} />
                        </span>
                        <div style={{ minWidth: 0 }}>
                          <div className="cg-template-name">{blankTpl.shortLabel}</div>
                          <div className="cg-template-desc">{blankTpl.desc}</div>
                        </div>
                      </div>
                      <span className="cg-template-cmd">blank / custom</span>
                    </button>
                  )
                })()}
              </div>

              {isBlankCardSelected ? (
                <>
                  <label className="cg-field">
                    <span className="cg-field-label">Cage name</span>
                    <input
                      className="cg-input"
                      required
                      placeholder="e.g. My Sandbox"
                      value={name}
                      disabled={saving}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </label>

                  <div className="cg-tool-picker">
                    <div className="cg-section-head" style={{ marginBottom: 0 }}>
                      <span className="cg-section-label">Preinstall tools (optional)</span>
                      <span className="cages-muted" style={{ fontSize: 11.5 }}>
                        {preinstall.length === 0 ? 'None · Clean shell' : `${preinstall.length} selected`}
                      </span>
                    </div>
                    <div className="cg-tool-chips">
                      {OPTIONAL_SANDBOX_TOOLS.map((tool) => {
                        const checked = preinstall.includes(tool.id)
                        return (
                          <button
                            key={tool.id}
                            type="button"
                            className={`cg-tool-chip ${checked ? 'is-checked' : ''}`}
                            aria-pressed={checked}
                            disabled={saving}
                            onClick={() => togglePreinstallTool(tool.id)}
                          >
                            {checked ? <Check size={12} strokeWidth={2.8} /> : <Plus size={12} />}
                            <span>{tool.label}</span>
                            <span className="cg-tool-chip-cmd">{tool.cmd}</span>
                          </button>
                        )
                      })}
                    </div>
                    <p className="cages-muted" style={{ fontSize: 11.5 }}>
                      Leave everything unchecked for a clean empty sandbox, or pick any combination to install automatically via Safebox.
                    </p>
                  </div>

                  <div className="cg-disclosure">
                    <button
                      type="button"
                      className="cg-disclosure-btn"
                      aria-expanded={customCmdOpen}
                      onClick={() => setCustomCmdOpen((v) => !v)}
                    >
                      <span className="cg-disclosure-left">
                        {customCmdOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        <Wrench size={13} style={{ color: 'var(--muted)' }} />
                        <span>Custom executable or Mac app</span>
                      </span>
                      <span className="cg-disclosure-pill">
                        {isBlankShellProgram(program) ? '/bin/bash' : program.trim() || 'custom'}
                      </span>
                    </button>
                    {customCmdOpen && (
                      <div className="cg-disclosure-body">
                        {installedApps.length > 0 && (
                          <div className="cg-app-bar">
                            <span className="cg-app-bar-label">
                              <AppWindow size={13} />
                              <span>Mac app</span>
                            </span>
                            <DropdownSelect
                              variant="ghost"
                              size="xs"
                              ariaLabel="Choose an installed Mac app"
                              placeholder={`Pick from ${installedApps.length} installed apps…`}
                              value=""
                              disabled={saving}
                              options={installedApps.map((app) => ({
                                value: app.path,
                                label: app.name,
                                icon: <AppWindow size={13} />,
                              }))}
                              onChange={(appPath) => {
                                const app = installedApps.find((a) => a.path === appPath)
                                if (!app) return
                                setProgram(app.path)
                                setPreinstall([])
                                setArgs([])
                                setLoginArgs([])
                                setMode('native')
                                if (!name.trim() || name.trim() === 'My Sandbox') {
                                  setName(app.name)
                                }
                              }}
                            />
                          </div>
                        )}
                        <label className="cg-field">
                          <span className="cg-field-label">Executable name or path</span>
                          <input
                            className="cg-input mono"
                            required
                            placeholder="/bin/bash or /usr/local/bin/my-cli"
                            value={program}
                            disabled={saving}
                            onChange={(e) => setProgram(e.target.value)}
                          />
                        </label>
                        {program.includes('.app/Contents/MacOS/') && (
                          <div className="ws-alert ws-alert-warn">
                            Desktop apps may reuse an already-open instance, an existing profile, or their own network settings.
                          </div>
                        )}
                        <div className="cg-field-grid">
                          <ArgList
                            label="Launch arguments"
                            emptyText="No extra flags"
                            args={args}
                            onChange={setArgs}
                          />
                          <ArgList
                            label="Login arguments"
                            emptyText="Empty — reuses launch arguments"
                            args={loginArgs}
                            onChange={setLoginArgs}
                          />
                        </div>
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <>
                  <div className="cg-field-grid">
                    <label className="cg-field">
                      <span className="cg-field-label">Cage name</span>
                      <input
                        className="cg-input"
                        required
                        placeholder="e.g. Claude Work"
                        value={name}
                        disabled={saving}
                        onChange={(e) => setName(e.target.value)}
                      />
                    </label>
                    <label className="cg-field">
                      <span className="cg-field-label">Executable name or path</span>
                      <input
                        className="cg-input mono"
                        required
                        placeholder="e.g. agy, claude, codex"
                        value={program}
                        disabled={saving}
                        onChange={(e) => {
                          const val = e.target.value
                          setProgram(val)
                          const matched = CAGE_TEMPLATES.find((t) => t.id !== 'blank' && t.program === val.trim())
                          setSelectedTpl(matched ? matched.id : 'blank')
                          setPreinstall(matched ? [...matched.preinstall] : [])
                        }}
                      />
                    </label>
                  </div>

                  {program.trim() && (
                    <div className="cg-cmd-preview">
                      <span className="cg-cmd-tag">Run</span>
                      <strong>
                        {program.trim()}
                        {cleanLaunch.length > 0 ? ` ${cleanLaunch.join(' ')}` : ''}
                      </strong>
                      {cleanLogin.length > 0 && (
                        <>
                          <span className="cg-summary-sep">·</span>
                          <span className="cg-cmd-tag">Login</span>
                          <strong>
                            {program.trim()} {cleanLogin.join(' ')}
                          </strong>
                        </>
                      )}
                    </div>
                  )}

                  <div className="cg-disclosure">
                    <button
                      type="button"
                      className="cg-disclosure-btn"
                      aria-expanded={argsOpen}
                      onClick={() => setArgsOpen((v) => !v)}
                    >
                      <span className="cg-disclosure-left">
                        {argsOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        <SlidersHorizontal size={13} style={{ color: 'var(--muted)' }} />
                        <span>Launch &amp; Login Arguments</span>
                      </span>
                      <span className="cg-disclosure-pill">{argBadgeText}</span>
                    </button>
                    {argsOpen && (
                      <div className="cg-disclosure-body">
                        <div className="cg-field-grid">
                          <ArgList
                            label="Launch arguments"
                            emptyText="No extra flags (runs binary directly)"
                            args={args}
                            onChange={setArgs}
                          />
                          <ArgList
                            label="Login arguments"
                            emptyText="Empty — reuses launch arguments"
                            args={loginArgs}
                            onChange={setLoginArgs}
                          />
                        </div>
                        <p className="cages-muted" style={{ fontSize: 11.5 }}>
                          One argument per field; spaces stay inside the same argument. Keep passwords and tokens out of these fields.
                        </p>
                      </div>
                    )}
                  </div>
                </>
              )}
            </>
          )}

          {/* ---------- STEP 1: SAFEBOX ---------- */}
          {step === 1 && (
            <>
              <div>
                <div className="cg-section-head">
                  <span className="cg-section-label">Select Safebox ({state.vaults.length})</span>
                  <div className="ws-row-actions">
                    <button
                      type="button"
                      className="ws-btn ws-btn-outline ws-btn-xs"
                      onClick={() => setQuickSBOpen((v) => !v)}
                    >
                      <Plus size={11} /> {quickSBOpen ? 'Close quick form' : 'Quick Safebox'}
                    </button>
                  </div>
                </div>

                {quickSBOpen && (
                  <div className="cg-quick-safebox" style={{ marginBottom: 12 }}>
                    <div className="cg-section-head" style={{ marginBottom: 0 }}>
                      <span className="cg-section-label">Create Safebox Inline</span>
                      <button
                        type="button"
                        className="ws-btn ws-btn-ghost ws-btn-xs"
                        onClick={onCreateSafebox}
                      >
                        Advanced setup…
                      </button>
                    </div>
                    {state.nodes.length === 0 ? (
                      <p className="cages-muted">
                        No proxy nodes available yet. Add a subscription or proxy node in the <strong>Nodes</strong> tab first.
                      </p>
                    ) : (
                      <>
                        <div className="cg-field-grid">
                          <label className="cg-field">
                            <span className="cg-field-label">Safebox name</span>
                            <input
                              className="cg-input"
                              placeholder={`${name.trim() || 'Agent'} Safebox`}
                              value={quickSBName}
                              onChange={(e) => setQuickSBName(e.target.value)}
                            />
                          </label>
                          <div className="cg-field">
                            <span className="cg-field-label">Exit node</span>
                            <DropdownSelect
                              size="md"
                              ariaLabel="Exit node"
                              value={quickSBNode || state.nodes[0]?.id || ''}
                              options={state.nodes.map((n) => ({
                                value: n.id,
                                label: n.name,
                                meta: n.protocol.toUpperCase(),
                              }))}
                              onChange={setQuickSBNode}
                            />
                          </div>
                        </div>
                        <div className="cg-field-grid" style={{ alignItems: 'end' }}>
                          <div className="cg-field">
                            <span className="cg-field-label">Region &amp; timezone</span>
                            <DropdownSelect
                              size="md"
                              ariaLabel="Region and timezone"
                              value={String(quickSBTzIdx)}
                              options={QUICK_TZ_PRESETS.map((p, idx) => ({
                                value: String(idx),
                                label: p.label,
                                meta: p.cc,
                              }))}
                              onChange={(v) => setQuickSBTzIdx(Number(v))}
                            />
                          </div>
                          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                            <button
                              type="button"
                              className="ws-btn ws-btn-accent"
                              style={{ height: 36 }}
                              disabled={quickSBCreating}
                              onClick={() => void handleQuickCreateSafebox()}
                            >
                              <Plus size={13} />
                              {quickSBCreating ? 'Creating…' : 'Create & Select'}
                            </button>
                          </div>
                        </div>
                        {quickSBError && (
                          <div className="ws-alert ws-alert-bad" role="alert">
                            {quickSBError}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}

                {state.vaults.length === 0 ? (
                  <div className="cg-arg-empty" style={{ padding: '18px 14px', textAlign: 'center' }}>
                    No Safeboxes configured yet. Use <strong>Quick Safebox</strong> above or open{' '}
                    <button type="button" className="link-btn" onClick={onCreateSafebox}>
                      advanced Safebox setup
                    </button>
                    .
                  </div>
                ) : (
                  <div className="cg-safebox-list" role="radiogroup" aria-label="Safebox gateways">
                    {state.vaults.map((vault) => {
                      const active = selectedSafebox?.id === vault.id
                      const rt = state.runtimes[vault.id]
                      const isArmed = rt?.state === 'ACTIVE_GUARDED'
                      const node = state.nodes.find((n) => n.id === vault.node_id)
                      const cc = rt?.exit_country || vault.country_code
                      const exitIP = fmtIP(rt?.exit_ip || vault.anchor.expected_ip)
                      return (
                        <button
                          key={vault.id}
                          type="button"
                          role="radio"
                          aria-checked={active}
                          className={`cg-choice-card ${active ? 'is-selected' : ''}`}
                          disabled={saving}
                          onClick={() => selectSafebox(vault.id)}
                        >
                          <div className="cg-choice-main">
                            <span className="cg-radio-dot" aria-hidden="true">
                              {active && <Check size={11} strokeWidth={3} />}
                            </span>
                            <CountryBadge code={cc} size="sm" />
                            <div style={{ minWidth: 0 }}>
                              <div className="cg-choice-title">
                                <span>{vault.name}</span>
                                {vault.account_label && (
                                  <span className="cg-mini-pill">{vault.account_label}</span>
                                )}
                              </div>
                              <div className="cg-choice-sub">
                                <span>{node ? node.name : 'No node'}</span>
                                <span>·</span>
                                <span className="mono">:{vault.listen_port}</span>
                                {exitIP && (
                                  <>
                                    <span>·</span>
                                    <span className="mono">{exitIP}</span>
                                  </>
                                )}
                              </div>
                            </div>
                          </div>
                          <span className={`cg-mini-pill ${isArmed ? 'is-ok' : ''}`}>
                            <span
                              className={`ws-dot ${isArmed ? 'is-ok' : ''}`}
                              style={{ width: 6, height: 6 }}
                            />
                            {isArmed ? 'Armed' : 'Idle'}
                          </span>
                        </button>
                      )
                    })}
                  </div>
                )}
              </div>

              <p className="cages-muted">
                The Safebox supplies the isolated proxy exit. Multiple cages can share one Safebox while keeping separate home folders.
              </p>
            </>
          )}

          {/* ---------- STEP 2: RUNTIME ---------- */}
          {step === 2 && (
            <>
              <div>
                <div className="cg-section-head">
                  <span className="cg-section-label">Execution Runtime</span>
                </div>
                <div className="cg-runtime-grid" role="radiogroup" aria-label="Cage runtime mode">
                  <button
                    type="button"
                    role="radio"
                    aria-checked={mode === 'container'}
                    className={`cg-runtime-card ${mode === 'container' ? 'is-selected' : ''}`}
                    disabled={saving}
                    onClick={() => setMode('container')}
                  >
                    <div className="cg-runtime-top">
                      <span className="cg-template-icon">
                        <Container size={14} />
                      </span>
                      <span className={`cg-mini-pill ${dockerReady ? 'is-ok' : 'is-warn'}`}>
                        {dockerReady ? 'Docker ready' : 'Docker offline'}
                      </span>
                    </div>
                    <span className="cg-runtime-title">Docker Sandbox</span>
                    <span className="cg-runtime-desc">
                      Isolated Linux container with unique hostname, iptables firewall lock, and automatic CLI provisioning.
                    </span>
                  </button>

                  <button
                    type="button"
                    role="radio"
                    aria-checked={mode === 'native'}
                    className={`cg-runtime-card ${mode === 'native' ? 'is-selected' : ''}`}
                    disabled={saving}
                    onClick={() => setMode('native')}
                  >
                    <div className="cg-runtime-top">
                      <span className="cg-template-icon">
                        <Laptop size={14} />
                      </span>
                      <span className="cg-mini-pill">Direct · Fast</span>
                    </div>
                    <span className="cg-runtime-title">Native macOS</span>
                    <span className="cg-runtime-desc">
                      Runs the local binary on this Mac with Safebox proxy env and a dedicated home folder.
                    </span>
                  </button>
                </div>
              </div>

              {mode === 'container' && (
                <>
                  {effectivePreinstall.length > 0 ? (
                    <div className="cg-info-strip">
                      <CheckCircle2 size={15} style={{ flex: 'none' }} />
                      <span>
                        <strong>{preinstallLabels}</strong> will be automatically installed inside the container via its Safebox on first start and cached permanently in the cage home.
                      </span>
                    </div>
                  ) : isBlankMode ? (
                    <div className="cg-info-strip">
                      <PackageOpen size={15} style={{ flex: 'none' }} />
                      <span>
                        <strong>Empty Sandbox</strong> starts clean with zero preinstalled agents — install any CLI tools later in Terminal or AI Agents.
                      </span>
                    </div>
                  ) : null}

                  {!dockerReady && (
                    <div className="ws-alert ws-alert-warn">
                      Docker is currently offline. You can save this cage now and start Docker before booting it.
                    </div>
                  )}

                  <label className="cg-field">
                    <span className="cg-field-label">
                      <span>Local Docker image</span>
                      <span className="cg-field-opt">Optional</span>
                    </span>
                    <input
                      className="cg-input mono"
                      placeholder={defaultCageImage}
                      value={image}
                      disabled={saving}
                      onChange={(e) => setImage(e.target.value)}
                    />
                  </label>

                  <div className="cg-toggle-row">
                    <div style={{ minWidth: 0 }}>
                      <div className="cg-toggle-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <Shield size={13} style={{ color: 'var(--muted)' }} />
                        <span>Firewall lock (fail-closed egress)</span>
                      </div>
                      <div className="cg-toggle-sub">
                        Drops all non-Safebox outbound traffic inside the container via iptables.
                      </div>
                    </div>
                    <ToggleSwitch
                      size="sm"
                      checked={firewall}
                      disabled={saving}
                      ariaLabel="Request container firewall lock"
                      onChange={setFirewall}
                    />
                  </div>

                  <div className="cg-disclosure">
                    <button
                      type="button"
                      className="cg-disclosure-btn"
                      aria-expanded={imageReqsOpen}
                      onClick={() => setImageReqsOpen((v) => !v)}
                    >
                      <span className="cg-disclosure-left">
                        {imageReqsOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        <Info size={13} style={{ color: 'var(--muted)' }} />
                        <span>Custom image requirements</span>
                      </span>
                    </button>
                    {imageReqsOpen && (
                      <div className="cg-disclosure-body">
                        <p className="cages-muted">
                          Custom images require an <code className="mono">agent</code> user, <code className="mono">gosu</code>, <code className="mono">curl</code>, <code className="mono">/bin/bash</code>, <code className="mono">/usr/bin/env</code>, and <code className="mono">/bin/sleep</code>. Firewall lock also needs <code className="mono">iptables</code> and <code className="mono">ip6tables</code>.
                        </p>
                      </div>
                    )}
                  </div>
                </>
              )}

              <label className="cg-field">
                <span className="cg-field-label">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    <Folder size={12} style={{ color: 'var(--muted)' }} />
                    Project folder
                  </span>
                  <span className="cg-field-opt">Optional</span>
                </span>
                <input
                  className="cg-input mono"
                  placeholder="/Users/you/projects/my-repo"
                  pattern="/.*"
                  value={project}
                  disabled={saving}
                  onChange={(e) => setProject(e.target.value)}
                />
                <span className="cages-muted" style={{ fontSize: 11.5 }}>
                  {mode === 'container'
                    ? 'Mounted at the same path inside the container (you can attach more folders later).'
                    : 'Opened as the default working directory in the built-in Terminal.'}
                </span>
              </label>

              {/* Compact Review Summary */}
              <div className="cg-summary-strip">
                <span className="cg-summary-item">
                  Type:{' '}
                  <strong className={isBlankMode ? '' : 'mono'}>
                    {isBlankMode ? 'Empty Sandbox' : program.trim() || '—'}
                  </strong>
                </span>
                {mode === 'container' && (
                  <>
                    <span className="cg-summary-sep">·</span>
                    <span className="cg-summary-item">
                      Preinstall: <strong>{preinstallLabels || 'None'}</strong>
                    </span>
                  </>
                )}
                <span className="cg-summary-sep">·</span>
                <span className="cg-summary-item">
                  Safebox: <strong>{selectedSafebox?.name || 'None'}</strong>
                </span>
                <span className="cg-summary-sep">·</span>
                <span className="cg-summary-item">
                  Runtime: <strong>{mode === 'container' ? 'Docker' : 'Native macOS'}</strong>
                </span>
              </div>
            </>
          )}
        </div>

        {step === 2 && profileChanges && (
          <div className="ws-alert ws-alert-warn" role="status">
            Changing the program or Safebox creates a fresh profile. Sign in again after saving; the old profile stays on disk.
          </div>
        )}
        {error && (
          <div className="ws-alert ws-alert-bad" role="alert">
            {error}
          </div>
        )}
        {running && (
          <div className="ws-alert ws-alert-warn">
            Stop the running container before saving configuration changes.
          </div>
        )}
      </div>

      {/* Balanced Footer */}
      <footer className="cg-wiz-footer">
        <button type="button" className="ws-btn ws-btn-ghost" disabled={saving} onClick={onCancel}>
          Cancel
        </button>
        <div className="cg-wiz-footer-right">
          {step > 0 && (
            <button
              type="button"
              className="ws-btn ws-btn-outline"
              disabled={saving}
              onClick={() => goToStep(step - 1)}
            >
              <ArrowLeft size={13} />
              <span>Back</span>
            </button>
          )}
          <button type="submit" className="ws-btn ws-btn-accent" disabled={saving || !canContinue}>
            {saving ? (
              'Saving…'
            ) : step < 2 ? (
              <>
                <span>Continue</span>
                <ArrowRight size={13} />
              </>
            ) : cage ? (
              'Save Changes'
            ) : (
              'Create Cage'
            )}
          </button>
        </div>
      </footer>
    </form>
  )

  if (variant === 'modal') {
    return (
      <div
        className="ws-modal-backdrop"
        onClick={() => {
          if (!saving) onCancel()
        }}
      >
        {formContent}
      </div>
    )
  }

  return formContent
}
