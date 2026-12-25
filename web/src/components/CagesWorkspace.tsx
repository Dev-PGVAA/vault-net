import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Bot,
  Box,
  ChevronDown,
  ChevronRight,
  Clock,
  Compass,
  Copy,
  CopyPlus,
  Cpu,
  Download,
  Folder,
  FolderOpen,
  FolderPlus,
  Globe,
  HardDrive,
  Home,
  KeyRound,
  Laptop,
  Lock,
  MemoryStick,
  MoreHorizontal,
  OctagonPause,
  PanelLeft,
  Play,
  Plug,
  Plus,
  ScrollText,
  Search,
  Settings,
  ShieldAlert,
  Square,
  SquareTerminal,
  Trash2,
  Upload,
  Waypoints,
  X,
} from 'lucide-react'
import {
  acceptCageQuarantine,
  buildCageImage,
  cloneCage,
  closeCagePort,
  createCage,
  createDualAGYPreset,
  deleteCage,
  deleteCageFolder,
  exportCageBundle,
  fetchCageHarnesses,
  fetchCageMetrics,
  fetchCageQuarantine,
  importCageBundle,
  installCageHarness,
  launchVaultBrowser,
  maskIP,
  oneClickStartCage,
  openCagePort,
  panicPauseAllVaults,
  revealInFinder,
  revertCageQuarantine,
  snoozeCageIdle,
  stopCage,
  touchCageIdle,
  updateCageMeta,
  updateVaultIPv6,
  upsertCageFolder,
} from '../api'
import type {
  AGYCageConfig,
  AppStateResponse,
  CageMetrics,
  CageProject,
  CageRuntimeMode,
  HarnessStatus,
  ProfileFolder,
  QuarantineItem,
} from '../types'
import { CAGE_TEMPLATES, CageEditor, isBlankShellProgram } from './CageEditor'
import { CageSettingsDrawer, type DrawerSection } from './CageSettingsDrawer'
import { CageSignInDialog } from './CageSignInDialog'
import { ConnectAppDialog } from './ConnectAppDialog'
import { QuarantineReviewDialog } from './QuarantineReviewDialog'
import { TerminalDrawer, type TerminalTabSpec } from './TerminalDrawer'
import { CountryBadge } from './primitives/CountryBadge'
import { DropdownSelect } from './primitives/DropdownSelect'
import { isAppVisible, subscribeAppVisibility } from '../lib/visibility'
import './workspace.css'

interface Props {
  state: AppStateResponse
  hideIP: boolean
  onRefreshState: () => Promise<void>
  onScanVault: (vaultId: string) => void
  onCreateSafebox: () => void
  newSafeboxID?: string
  safeboxesPanel: React.ReactNode
}

const FOLDER_COLORS = ['#38bdf8', '#34d399', '#a78bfa', '#f59e0b', '#f472b6', '#94a3b8']

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`
}

function formatUptime(secs?: number): string {
  if (!secs || secs <= 0) return ''
  const h = Math.floor(secs / 3600)
  const m = Math.floor((secs % 3600) / 60)
  if (h > 0) return `${h} h ${m} min`
  return `${Math.max(1, m)} min`
}

function Sparkline({ values, max = 100 }: { values: number[]; max?: number }) {
  const pts = values.length > 1 ? values : [0, values[0] ?? 0]
  const top = Math.max(max, ...pts, 1)
  const w = 220
  const h = 24
  const d = pts
    .map((v, i) => {
      const x = (i / Math.max(1, pts.length - 1)) * w
      const y = h - Math.max(2, (v / top) * (h - 4))
      return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
  return (
    <svg className="ws-spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true">
      <line x1="0" y1={h - 1} x2={w} y2={h - 1} stroke="var(--ws-hairline)" strokeWidth="1" />
      <path d={d} fill="none" stroke="currentColor" strokeOpacity="0.65" strokeWidth="1.5" />
    </svg>
  )
}

function effectiveProjects(cage: AGYCageConfig): CageProject[] {
  if (cage.projects && cage.projects.length > 0) return cage.projects
  if (!cage.workspace_root) return []
  return [
    {
      name: cage.workspace_root.split('/').pop() || 'workspace',
      host_path: cage.workspace_root,
      guest_path: cage.workspace_root,
    },
  ]
}

export function CagesWorkspace({
  state,
  hideIP,
  onRefreshState,
  onScanVault,
  onCreateSafebox,
  newSafeboxID,
  safeboxesPanel,
}: Props) {
  const cages = state.cages ?? []
  const folders = state.cage_folders ?? []
  const cageStatuses = state.cage_statuses ?? {}

  const [selectedId, setSelectedId] = useState<string | null>(() => cages[0]?.id ?? null)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [collapsedFolders, setCollapsedFolders] = useState<Record<string, boolean>>({})
  const [dragCageId, setDragCageId] = useState<string | null>(null)
  const [dragOverFolder, setDragOverFolder] = useState<string | null>(null)

  const [metricsCollapsed, setMetricsCollapsed] = useState(false)
  const [metrics, setMetrics] = useState<CageMetrics | null>(null)
  const [cpuHistory, setCpuHistory] = useState<number[]>([])
  const [ramHistory, setRamHistory] = useState<number[]>([])
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([])
  const [harnesses, setHarnesses] = useState<HarnessStatus[]>([])

  // Sidebar search
  const [searchQuery, setSearchQuery] = useState('')
  const searchInputRef = useRef<HTMLInputElement>(null)

  // Overlays & drawers
  const [drawerSection, setDrawerSection] = useState<DrawerSection | null>(null)
  const [drawerExpanded, setDrawerExpanded] = useState(false)
  const [openPopover, setOpenPopover] = useState<'exit' | 'mem' | 'ports' | 'more' | null>(null)
  const [signInOpen, setSignInOpen] = useState(false)
  const [connectProject, setConnectProject] = useState<string | null>(null)
  const [reviewItem, setReviewItem] = useState<QuarantineItem | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<AGYCageConfig | null>(null)

  // Encrypted .vaultnet bundle export/import modals
  const [exportModalOpen, setExportModalOpen] = useState(false)
  const [exportPass, setExportPass] = useState('')
  const [importModalOpen, setImportModalOpen] = useState(false)
  const [importPass, setImportPass] = useState('')
  const [importName, setImportName] = useState('')
  const [importVaultId, setImportVaultId] = useState('')
  const [importB64, setImportB64] = useState('')
  const [importFileName, setImportFileName] = useState('')

  // Creation dialogs
  const [creatingCage, setCreatingCage] = useState(false)
  const [creatingTemplate, setCreatingTemplate] = useState<string | undefined>(undefined)
  const [safeboxesOpen, setSafeboxesOpen] = useState(state.vaults.length === 0)
  const [creatingFolder, setCreatingFolder] = useState(false)
  const [newFolderName, setNewFolderName] = useState('')
  const [addingProject, setAddingProject] = useState(false)
  const [newProjPath, setNewProjPath] = useState('')
  const [newProjName, setNewProjName] = useState('')
  const [expandedProjects, setExpandedProjects] = useState<Record<string, boolean>>({})

  // Terminal tabs per cage
  const [termOpenByCage, setTermOpenByCage] = useState<Record<string, boolean>>({})
  const [termTabsByCage, setTermTabsByCage] = useState<Record<string, TerminalTabSpec[]>>({})
  const [activeTermKeyByCage, setActiveTermKeyByCage] = useState<Record<string, string>>({})
  const termCounter = useRef(1)

  // Overview helpers
  const [busy, setBusy] = useState('')
  const [banner, setBanner] = useState<{ ok?: boolean; warn?: boolean; text: string } | null>(null)
  const [node1, setNode1] = useState('')
  const [node2, setNode2] = useState('')
  const [presetMode, setPresetMode] = useState<CageRuntimeMode>(
    state.container_engine?.docker_available ? 'container' : 'native',
  )
  const [customPort, setCustomPort] = useState('')

  // Keep selection valid if a cage is deleted or first one is created
  useEffect(() => {
    if (selectedId && !cages.some((c) => c.id === selectedId)) {
      setSelectedId(cages[0]?.id ?? null)
    }
  }, [cages, selectedId])

  const selectedCage = useMemo(
    () => (selectedId ? cages.find((c) => c.id === selectedId) ?? null : null),
    [cages, selectedId],
  )
  const selectedVault = useMemo(
    () => (selectedCage ? state.vaults.find((v) => v.id === selectedCage.vault_id) : undefined),
    [selectedCage, state.vaults],
  )
  const selectedGateway = selectedVault ? state.runtimes[selectedVault.id] : undefined
  const selectedStatus = selectedCage ? cageStatuses[selectedCage.id] : undefined
  const selectedGateOpen = selectedGateway?.state === 'ACTIVE_GUARDED'
  const selectedContainerUp = Boolean(
    selectedCage && selectedCage.runtime_mode === 'container' && selectedStatus?.running,
  )
  const containerNeedsSafebox = Boolean(selectedContainerUp && !selectedGateOpen)
  const selectedRunning = selectedCage
    ? selectedCage.runtime_mode === 'container'
      ? selectedContainerUp && selectedGateOpen
      : selectedGateOpen
    : false

  const activeVaultCount = Object.values(state.runtimes).filter((r) => r.state === 'ACTIVE_GUARDED').length
  const runningCageCount = cages.filter((c) => {
    const gateLive = state.runtimes[c.vault_id]?.state === 'ACTIVE_GUARDED'
    return c.runtime_mode === 'container' ? Boolean(cageStatuses[c.id]?.running) && gateLive : gateLive
  }).length

  // Poll live metrics & quarantine for the active profile (visibility-aware + in-flight guarded)
  useEffect(() => {
    if (!selectedCage) {
      setMetrics(null)
      setQuarantine([])
      return
    }
    let live = true
    let metricsInFlight = false
    let quarantineInFlight = false
    setCpuHistory([])
    setRamHistory([])

    const loadMetrics = () => {
      if (!live || metricsInFlight || !isAppVisible()) return
      metricsInFlight = true
      void fetchCageMetrics(selectedCage.id)
        .then((m) => {
          if (!live) return
          setMetrics(m)
          setCpuHistory((prev) => [...prev.slice(-29), m.cpu_percent])
          setRamHistory((prev) => [...prev.slice(-29), m.mem_used_bytes])
        })
        .catch(() => {})
        .finally(() => {
          metricsInFlight = false
        })
    }
    const loadQuarantine = () => {
      if (!live || quarantineInFlight || !isAppVisible()) return
      quarantineInFlight = true
      void fetchCageQuarantine(selectedCage.id)
        .then((res) => {
          if (live) setQuarantine(res.items)
        })
        .catch(() => {})
        .finally(() => {
          quarantineInFlight = false
        })
    }
    const loadHarnesses = () => {
      void fetchCageHarnesses(selectedCage.id)
        .then((res) => {
          if (live) setHarnesses(res.harnesses)
        })
        .catch(() => {})
    }
    loadMetrics()
    loadQuarantine()
    loadHarnesses()
    const mTimer = selectedRunning ? window.setInterval(loadMetrics, 4000) : null
    const qTimer = window.setInterval(loadQuarantine, 12000)
    const unsubVis = subscribeAppVisibility((vis) => {
      if (vis) {
        loadMetrics()
        loadQuarantine()
      }
    })
    return () => {
      live = false
      if (mTimer !== null) window.clearInterval(mTimer)
      window.clearInterval(qTimer)
      unsubVis()
    }
  }, [selectedCage?.id, selectedRunning])

  // Keyboard shortcut Ctrl+~ toggles TerminalDrawer for active profile
  const openTerminalForCage = useCallback(
    (cage: AGYCageConfig, cwd?: string) => {
      const existing = termTabsByCage[cage.id] ?? []
      if (existing.length === 0 || cwd) {
        const key = `${cage.id}-${termCounter.current++}`
        const title = cwd ? cwd.split('/').pop() || 'Terminal' : `Terminal ${existing.length + 1}`
        const tab: TerminalTabSpec = { key, title, cwd, mode: 'shell' }
        setTermTabsByCage((prev) => ({ ...prev, [cage.id]: [...(prev[cage.id] ?? []), tab] }))
        setActiveTermKeyByCage((prev) => ({ ...prev, [cage.id]: key }))
      }
      setTermOpenByCage((prev) => ({ ...prev, [cage.id]: true }))
    },
    [termTabsByCage],
  )

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      const typing =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      if (!typing && e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault()
        setSidebarCollapsed(false)
        window.setTimeout(() => searchInputRef.current?.focus(), 30)
        return
      }
      if (e.ctrlKey && e.key === '`' && selectedCage && selectedGateOpen) {
        e.preventDefault()
        const isOpen = Boolean(termOpenByCage[selectedCage.id])
        if (isOpen) {
          setTermOpenByCage((prev) => ({ ...prev, [selectedCage.id]: false }))
        } else {
          openTerminalForCage(selectedCage)
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [selectedCage, selectedGateOpen, termOpenByCage, openTerminalForCage])

  async function runAction(key: string, fn: () => Promise<{ ok?: boolean; warn?: boolean; text: string }>, refresh = true) {
    setBusy(key)
    setBanner(null)
    try {
      const msg = await fn()
      setBanner(msg)
      if (refresh) await onRefreshState()
    } catch (e) {
      setBanner({ text: e instanceof Error ? e.message : 'Action failed' })
    } finally {
      setBusy('')
    }
  }

  async function handleOneClickStart(cage: AGYCageConfig) {
    await runAction('start-' + cage.id, async () => {
      const res = await oneClickStartCage(cage.id)
      if (res.warning) {
        return { warn: true, text: `Started ${cage.name}. ${res.warning}` }
      }
      if (res.installed_harnesses && res.installed_harnesses.length > 0) {
        return {
          ok: true,
          text: `${cage.name} is ready — auto-installed ${res.installed_harnesses.join(', ')} inside container via Safebox.`,
        }
      }
      return { ok: true, text: `${cage.name} is running through its Safebox.` }
    })
  }

  async function handleStop(cage: AGYCageConfig) {
    await runAction('stop-' + cage.id, async () => {
      await stopCage(cage.id)
      setTermOpenByCage((prev) => ({ ...prev, [cage.id]: false }))
      return { ok: true, text: `Stopped ${cage.name}.` }
    })
  }

  async function handleSwitchRuntime(cage: AGYCageConfig, nextMode: CageRuntimeMode) {
    await runAction('runtime-' + cage.id, async () => {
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
      return {
        ok: true,
        text:
          nextMode === 'native'
            ? `Switched ${cage.name} to Native macOS (ready for Sign In & T3 Code).`
            : `Switched ${cage.name} to Docker Sandbox.`,
      }
    })
  }

  async function handleCreateFolder(e: React.FormEvent) {
    e.preventDefault()
    if (!newFolderName.trim()) return
    const color = FOLDER_COLORS[folders.length % FOLDER_COLORS.length]
    await runAction('folder', async () => {
      await upsertCageFolder({ name: newFolderName.trim(), color })
      setNewFolderName('')
      setCreatingFolder(false)
      return { ok: true, text: 'Folder created.' }
    })
  }

  async function handleAssignFolder(cageId: string, folderId: string) {
    setDragCageId(null)
    setDragOverFolder(null)
    await runAction('move-' + cageId, async () => {
      await updateCageMeta(cageId, { folder_id: folderId })
      return { ok: true, text: folderId ? 'Moved profile to folder.' : 'Removed profile from folder.' }
    })
  }

  async function handleAddProject(e: React.FormEvent) {
    e.preventDefault()
    if (!selectedCage || !newProjPath.trim()) return
    const hostPath = newProjPath.trim()
    const name = newProjName.trim() || hostPath.split('/').pop() || 'project'
    const current = effectiveProjects(selectedCage)
    if (current.some((p) => p.host_path === hostPath)) {
      setBanner({ text: 'This project folder is already attached.' })
      return
    }
    await runAction('add-proj', async () => {
      await updateCageMeta(selectedCage.id, {
        projects: [...current, { name, host_path: hostPath, guest_path: hostPath }],
      })
      setNewProjPath('')
      setNewProjName('')
      setAddingProject(false)
      return {
        ok: true,
        text:
          selectedCage.runtime_mode === 'container' && selectedRunning
            ? `Attached ${name} (Read & Write) and reloaded container mounts.`
            : `Attached project ${name} (Read & Write).`,
      }
    })
  }

  async function handleRemoveProject(hostPath: string) {
    if (!selectedCage) return
    const next = effectiveProjects(selectedCage).filter((p) => p.host_path !== hostPath)
    await runAction('rm-proj', async () => {
      await updateCageMeta(selectedCage.id, { projects: next })
      return {
        ok: true,
        text:
          selectedCage.runtime_mode === 'container' && selectedRunning
            ? 'Project detached and container mounts reloaded (files on disk stay untouched).'
            : 'Project detached (files on disk stay untouched).',
      }
    })
  }

  const fmtIP = (ip?: string) => (hideIP ? maskIP(ip) : ip || '—')

  // Group cages by folder (respecting live sidebar search)
  const filteredCages = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    if (!q) return cages
    return cages.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.id.toLowerCase().includes(q) ||
        (c.program || '').toLowerCase().includes(q),
    )
  }, [cages, searchQuery])

  const grouped = useMemo(() => {
    const map = new Map<string, AGYCageConfig[]>()
    for (const f of folders) map.set(f.id, [])
    const ungrouped: AGYCageConfig[] = []
    for (const c of filteredCages) {
      if (c.folder_id && map.has(c.folder_id)) {
        map.get(c.folder_id)!.push(c)
      } else {
        ungrouped.push(c)
      }
    }
    return { map, ungrouped }
  }, [filteredCages, folders])

  const projects = selectedCage ? effectiveProjects(selectedCage) : []
  const modules = {
    agents: true,
    browser: true,
    vault: true,
    device: true,
    journal: true,
    ...(selectedCage?.modules ?? {}),
  }
  const selectedVaultCounts = selectedCage ? state.vault_counts?.[selectedCage.id] : undefined
  const selectedIdle = selectedCage ? state.idle_statuses?.[selectedCage.id] : undefined
  const installedHarnesses = harnesses.filter((h) => h.installed)
  const selectedIsBlank = selectedCage ? isBlankShellProgram(selectedCage.program) : false
  const selectedProgram = selectedCage ? (selectedCage.program || 'agy').trim() : ''
  const selectedProgramHarness = selectedIsBlank
    ? undefined
    : harnesses.find((h) => h.binary === selectedProgram)
  const containerProgramMissing = Boolean(
    selectedCage &&
      !selectedIsBlank &&
      selectedCage.runtime_mode === 'container' &&
      selectedContainerUp &&
      selectedProgramHarness &&
      !selectedProgramHarness.installed,
  )
  const canInstallContainerHarness = Boolean(
    selectedProgramHarness &&
      ['agy', 'claude', 'codex', 'opencode', 'cursor-agent'].includes(selectedProgramHarness.id),
  )
  const openPorts = (metrics?.ports ?? []).filter((p) => p.host_port)
  const hasPresetIDs =
    cages.some((c) => c.id === 'agy-1' || c.id === 'agy-2') ||
    state.vaults.some((v) => v.id === 'vault-agy-1' || v.id === 'vault-agy-2')

  function renderSidebarRow(c: AGYCageConfig, indented = false) {
    const st = cageStatuses[c.id]
    const vrt = state.runtimes[c.vault_id]
    const gateLive = vrt?.state === 'ACTIVE_GUARDED'
    const containerUp = c.runtime_mode === 'container' && Boolean(st?.running)
    const live = c.runtime_mode === 'container' ? containerUp && gateLive : gateLive
    const dotCls = live
      ? 'is-ok'
      : containerUp || vrt?.state === 'DEGRADED_HOLD'
        ? 'is-warn'
        : vrt?.state === 'FROZEN_PAUSED'
          ? 'is-bad'
          : ''
    return (
      <button
        key={c.id}
        type="button"
        draggable
        onDragStart={() => setDragCageId(c.id)}
        onDragEnd={() => {
          setDragCageId(null)
          setDragOverFolder(null)
        }}
        className={`ws-sb-row ${indented ? 'ws-sb-row-sub' : ''} ${selectedId === c.id ? 'is-active' : ''}`}
        onClick={() => {
          setSelectedId(c.id)
          setDrawerSection(null)
          setOpenPopover(null)
          setCreatingCage(false)
        }}
      >
        <span className={`ws-dot ${dotCls}`} />
        <span className="ws-sb-row-name">{c.name}</span>
        {st?.exit_country && <span className="ws-sb-row-meta">{st.exit_country}</span>}
      </button>
    )
  }

  return (
    <div className="ws-shell" onClick={() => openPopover && setOpenPopover(null)}>
      {/* ---------- Left Persistent Profile Sidebar ---------- */}
      <aside className={`ws-sidebar ${sidebarCollapsed ? 'is-collapsed' : ''}`} aria-label="Profiles sidebar">
        <div className="ws-sb-header">
          <div className="ws-sb-brand">
            <button
              type="button"
              className="ws-icon-btn"
              title="Collapse sidebar"
              onClick={() => setSidebarCollapsed(true)}
            >
              <PanelLeft size={14} />
            </button>
            <Box size={14} />
            <span>Cages</span>
          </div>
          <button
            type="button"
            className="ws-icon-btn"
            title="New Cage"
            onClick={() => {
              setCreatingTemplate(undefined)
              setCreatingCage(true)
            }}
          >
            <Plus size={15} />
          </button>
        </div>

        <div className="ws-sb-scroll">
          <button
            type="button"
            className={`ws-sb-row ${selectedId === null ? 'is-active' : ''}`}
            onClick={() => {
              setSelectedId(null)
              setDrawerSection(null)
              setCreatingCage(false)
            }}
          >
            <Home size={14} />
            <span className="ws-sb-row-name">Overview</span>
          </button>

          <div className="ws-sb-section-head">
            <span>
              Cages <span className="ws-sb-section-count">{cages.length}</span>
            </span>
            <button
              type="button"
              className="ws-icon-btn"
              style={{ width: 22, height: 22 }}
              title="New folder"
              onClick={() => setCreatingFolder((v) => !v)}
            >
              <FolderPlus size={13} />
            </button>
          </div>

          {creatingFolder && (
            <form onSubmit={(e) => void handleCreateFolder(e)} style={{ padding: '4px 6px', display: 'flex', gap: 4 }}>
              <input
                className="ws-input"
                style={{ height: 26, fontSize: 12 }}
                placeholder="Agents, Privacy…"
                value={newFolderName}
                onChange={(e) => setNewFolderName(e.target.value)}
                autoFocus
              />
              <button type="submit" className="ws-btn ws-btn-outline ws-btn-xs">
                Add
              </button>
            </form>
          )}

          {folders.map((folder: ProfileFolder) => {
            const list = grouped.map.get(folder.id) ?? []
            const isCollapsed = Boolean(collapsedFolders[folder.id])
            return (
              <div
                key={folder.id}
                className={`ws-folder-group ${dragOverFolder === folder.id ? 'is-dragover' : ''}`}
                onDragOver={(e) => {
                  if (!dragCageId) return
                  e.preventDefault()
                  setDragOverFolder(folder.id)
                }}
                onDragLeave={() => setDragOverFolder(null)}
                onDrop={(e) => {
                  e.preventDefault()
                  if (dragCageId) void handleAssignFolder(dragCageId, folder.id)
                }}
              >
                <div
                  className="ws-folder-row"
                  onClick={() => setCollapsedFolders((p) => ({ ...p, [folder.id]: !p[folder.id] }))}
                >
                  {isCollapsed ? (
                    <Folder size={14} style={{ color: folder.color || '#38bdf8', flex: 'none' }} />
                  ) : (
                    <FolderOpen size={14} style={{ color: folder.color || '#38bdf8', flex: 'none' }} />
                  )}
                  <span className="ws-sb-row-name">{folder.name}</span>
                  <span className="ws-sb-row-meta">{list.length}</span>
                  <button
                    type="button"
                    className="ws-term-tab-x"
                    title="Delete folder"
                    onClick={(e) => {
                      e.stopPropagation()
                      void runAction('del-f-' + folder.id, async () => {
                        await deleteCageFolder(folder.id)
                        return { ok: true, text: `Removed folder ${folder.name}.` }
                      })
                    }}
                  >
                    <Trash2 size={11} />
                  </button>
                </div>
                {!isCollapsed && (
                  <div className="ws-folder-children">
                    {list.length > 0 ? (
                      list.map((c) => renderSidebarRow(c, true))
                    ) : (
                      <span className="ws-muted" style={{ fontSize: 11, padding: '3px 26px' }}>
                        Drag a profile here
                      </span>
                    )}
                  </div>
                )}
              </div>
            )
          })}

          <div
            onDragOver={(e) => {
              if (!dragCageId) return
              e.preventDefault()
              setDragOverFolder('__ungrouped__')
            }}
            onDrop={(e) => {
              e.preventDefault()
              if (dragCageId) void handleAssignFolder(dragCageId, '')
            }}
          >
            {grouped.ungrouped.map((c) => renderSidebarRow(c, false))}
          </div>
        </div>

        <div className="ws-sb-footer">
          <div className="ws-sb-search">
            <Search size={13} style={{ color: 'var(--muted)', flex: 'none' }} />
            <input
              ref={searchInputRef}
              className="ws-sb-search-input"
              placeholder="Search profiles…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            {searchQuery ? (
              <button
                type="button"
                className="ws-term-tab-x"
                aria-label="Clear search"
                onClick={() => setSearchQuery('')}
              >
                <X size={11} />
              </button>
            ) : (
              <span className="ws-kbd">/</span>
            )}
          </div>
          {activeVaultCount > 0 && (
            <button
              type="button"
              className="ws-btn ws-btn-danger ws-btn-xs"
              style={{ width: '100%' }}
              onClick={() =>
                void runAction('panic', async () => {
                  const res = await panicPauseAllVaults()
                  return { ok: true, text: `Paused ${res.frozen_count} active Safebox(es).` }
                })
              }
            >
              <OctagonPause size={12} /> Panic Pause ({activeVaultCount})
            </button>
          )}
          <div className="ws-sb-row" style={{ cursor: 'default', opacity: 0.78, fontSize: 11.5 }}>
            <Globe size={13} />
            <span className="ws-sb-row-name">NIC {state.environment.physical_nic || 'en0'}</span>
            <span className="ws-sb-row-meta">{state.vaults.length} SB</span>
          </div>
        </div>
      </aside>

      {/* ---------- Main Workspace Column ---------- */}
      <div className="ws-main">
        {/* ---------- 44px Unified TopBar ---------- */}
        <header className="ws-topbar">
          <div className="ws-topbar-left">
            {sidebarCollapsed && (
              <button
                type="button"
                className="ws-icon-btn"
                title="Show sidebar"
                onClick={() => setSidebarCollapsed(false)}
              >
                <PanelLeft size={15} />
              </button>
            )}

            {selectedCage ? (
              <>
                <button
                  type="button"
                  className="ws-topbar-name"
                  onClick={() => {
                    setDrawerSection(null)
                    setOpenPopover(null)
                  }}
                >
                  <span
                    className={`ws-dot ${
                      selectedRunning ? 'is-ok' : selectedGateOpen || selectedContainerUp ? 'is-warn' : ''
                    }`}
                  />
                  <span>{selectedCage.name}</span>
                </button>

                {/* More Menu */}
                <div className="ws-popover-wrap" onClick={(e) => e.stopPropagation()}>
                  <button
                    type="button"
                    className="ws-icon-btn"
                    title="Profile actions"
                    onClick={() => setOpenPopover((p) => (p === 'more' ? null : 'more'))}
                  >
                    <MoreHorizontal size={14} />
                  </button>
                  {openPopover === 'more' && (
                    <div className="ws-popover" style={{ minWidth: 190, gap: 4 }}>
                      {selectedContainerUp && selectedCage.runtime_mode === 'container' && (
                        <button
                          type="button"
                          className="ws-sb-row"
                          onClick={() => {
                            setOpenPopover(null)
                            void handleStop(selectedCage)
                          }}
                        >
                          <Square size={13} /> Stop container
                        </button>
                      )}
                      <button
                        type="button"
                        className="ws-sb-row"
                        onClick={() => {
                          setOpenPopover(null)
                          setDrawerSection('agents')
                        }}
                      >
                        <Settings size={13} /> Edit configuration
                      </button>
                      <button
                        type="button"
                        className="ws-sb-row"
                        onClick={() => {
                          setOpenPopover(null)
                          void runAction('clone-' + selectedCage.id, async () => {
                            const r = await cloneCage(selectedCage.id, { name: `${selectedCage.name} Copy` })
                            setSelectedId(r.cage.id)
                            return { ok: true, text: `Cloned profile as "${r.cage.name}".` }
                          })
                        }}
                      >
                        <CopyPlus size={13} /> Clone profile
                      </button>
                      <button
                        type="button"
                        className="ws-sb-row"
                        onClick={() => {
                          setOpenPopover(null)
                          setExportPass('')
                          setExportModalOpen(true)
                        }}
                      >
                        <Download size={13} /> Export encrypted (.vaultnet)
                      </button>
                      <button
                        type="button"
                        className="ws-sb-row ws-sb-row-danger"
                        onClick={() => {
                          setOpenPopover(null)
                          setDeleteTarget(selectedCage)
                        }}
                      >
                        <Trash2 size={13} /> Delete cage…
                      </button>
                    </div>
                  )}
                </div>

                {/* Exit Country Fact */}
                <div className="ws-popover-wrap" onClick={(e) => e.stopPropagation()}>
                  <button
                    type="button"
                    className={`ws-fact-btn ${openPopover === 'exit' ? 'is-open' : ''}`}
                    title={selectedVault?.name ? `Safebox exit: ${selectedVault.name}` : 'Safebox exit'}
                    onClick={() => setOpenPopover((p) => (p === 'exit' ? null : 'exit'))}
                  >
                    {selectedGateway?.exit_country || selectedVault?.country_code ? (
                      <CountryBadge
                        code={selectedGateway?.exit_country || selectedVault?.country_code}
                        size="sm"
                      />
                    ) : (
                      <span>No exit</span>
                    )}
                  </button>
                  {openPopover === 'exit' && (
                    <div className="ws-popover">
                      <div className="ws-section-kicker">Safebox Network Exit</div>
                      <dl className="ws-kv" style={{ fontSize: 12 }}>
                        <dt>Gateway</dt>
                        <dd>{selectedVault?.name || 'Unlinked'}</dd>
                        <dt>Exit IP</dt>
                        <dd className="mono">{fmtIP(selectedGateway?.exit_ip)}</dd>
                        <dt>State</dt>
                        <dd className="mono">{selectedGateway?.state || 'LOCKED_IDLE'}</dd>
                        <dt>IP stack</dt>
                        <dd className="mono">{selectedVault?.allow_ipv6 ? 'Prefer IPv6' : 'IPv4 Only'}</dd>
                      </dl>
                      <div className="ws-row-actions" style={{ flexWrap: 'wrap' }}>
                        {selectedVault && (
                          <button
                            type="button"
                            className={`ws-btn ws-btn-xs ${selectedVault.allow_ipv6 ? 'ws-btn-accent' : 'ws-btn-outline'}`}
                            disabled={busy !== ''}
                            onClick={() =>
                              void runAction('v6-' + selectedVault.id, async () => {
                                const nextVal = !selectedVault.allow_ipv6
                                const r = await updateVaultIPv6(selectedVault.id, nextVal)
                                return {
                                  ok: true,
                                  text: nextVal
                                    ? `IPv6 preferred on ${selectedVault.name}${r.restarted ? ' (restarted)' : ''}.`
                                    : `IPv4-only on ${selectedVault.name}${r.restarted ? ' (restarted)' : ''}.`,
                                }
                              })
                            }
                          >
                            {selectedVault.allow_ipv6 ? 'IPv6: ON' : 'IPv6: OFF'}
                          </button>
                        )}
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          onClick={() => {
                            setOpenPopover(null)
                            setDrawerSection('network')
                          }}
                        >
                          Network settings
                        </button>
                        {selectedVault && selectedGateOpen && (
                          <button
                            type="button"
                            className="ws-btn ws-btn-ghost ws-btn-xs"
                            onClick={() => {
                              setOpenPopover(null)
                              onScanVault(selectedVault.id)
                            }}
                          >
                            Check Exit
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                <span className="ws-fact-sep">·</span>
                <button
                  type="button"
                  className="ws-fact-btn"
                  onClick={() => setDrawerSection('agents')}
                  title="Runtime mode (click to configure)"
                >
                  {selectedCage.runtime_mode === 'container' ? <Box size={12} /> : <Laptop size={12} />}
                  <span>{selectedCage.runtime_mode === 'container' ? 'Docker' : 'Native'}</span>
                </button>

                {selectedRunning && metrics && (
                  <>
                    <span className="ws-fact-sep">·</span>
                    <button
                      type="button"
                      className="ws-fact-btn"
                      onClick={() => setDrawerSection('device')}
                      title="Live memory usage"
                    >
                      {formatBytes(metrics.mem_used_bytes)}
                    </button>
                  </>
                )}

                {/* Forwarded Ports Chip */}
                {selectedCage.runtime_mode === 'container' && (
                  <div className="ws-popover-wrap" onClick={(e) => e.stopPropagation()}>
                    <button
                      type="button"
                      className={`ws-fact-btn ${openPopover === 'ports' ? 'is-open' : ''}`}
                      onClick={() => setOpenPopover((p) => (p === 'ports' ? null : 'ports'))}
                      title="Forwarded localhost ports"
                    >
                      <Waypoints size={12} />
                      <span>
                        {openPorts.length > 0
                          ? `:${openPorts[0].host_port}${openPorts.length > 1 ? ` +${openPorts.length - 1}` : ''}`
                          : `${metrics?.ports?.length ?? 0} ports`}
                      </span>
                    </button>
                    {openPopover === 'ports' && (
                      <div className="ws-popover">
                        <div className="ws-section-kicker">Container Port Bridge (127.0.0.1)</div>
                        {(metrics?.ports ?? []).length === 0 ? (
                          <p className="ws-muted" style={{ fontSize: 12 }}>
                            No listening TCP ports detected inside the container yet.
                          </p>
                        ) : (
                          metrics!.ports!.map((p) => (
                            <div key={p.guest_port} className="ws-section-bar" style={{ fontSize: 12 }}>
                              <span className="mono">
                                :{p.guest_port} {p.host_port ? `→ 127.0.0.1:${p.host_port}` : ''}
                              </span>
                              <button
                                type="button"
                                className="ws-btn ws-btn-outline ws-btn-xs"
                                onClick={() =>
                                  void runAction('port-' + p.guest_port, async () => {
                                    if (p.host_port) {
                                      await closeCagePort(selectedCage.id, p.guest_port, true)
                                      return { ok: true, text: `Closed port :${p.guest_port}` }
                                    }
                                    const r = await openCagePort(selectedCage.id, p.guest_port, true)
                                    return { ok: true, text: `Forwarded to ${r.url}` }
                                  }, false).then(() => fetchCageMetrics(selectedCage.id).then(setMetrics))
                                }
                              >
                                {p.host_port ? 'Close' : 'Forward'}
                              </button>
                            </div>
                          ))
                        )}
                        <form
                          className="ws-row-actions"
                          onSubmit={(e) => {
                            e.preventDefault()
                            const gp = Number(customPort)
                            if (!gp || gp < 1 || gp > 65535) return
                            void runAction('open-port', async () => {
                              const r = await openCagePort(selectedCage.id, gp, true)
                              setCustomPort('')
                              return { ok: true, text: `Forwarded :${gp} → ${r.url}` }
                            }, false).then(() => fetchCageMetrics(selectedCage.id).then(setMetrics))
                          }}
                        >
                          <input
                            className="ws-input mono"
                            style={{ height: 26 }}
                            placeholder="Port e.g. 3000"
                            value={customPort}
                            onChange={(e) => setCustomPort(e.target.value)}
                          />
                          <button type="submit" className="ws-btn ws-btn-outline ws-btn-xs" disabled={!selectedRunning}>
                            Open
                          </button>
                        </form>
                      </div>
                    )}
                  </div>
                )}
              </>
            ) : (
              <span style={{ fontSize: 13, fontWeight: 600 }}>Cages Overview</span>
            )}
          </div>

          {/* Center Mode Switcher */}
          {selectedCage && (
            <div className="ws-topbar-modes">
              <button
                type="button"
                className={`ws-mode-btn ${drawerSection ? 'is-active' : ''}`}
                title="Profile settings"
                onClick={() => setDrawerSection((s) => (s ? null : 'agents'))}
              >
                <Settings size={14} />
              </button>
              <span className="ws-vdivider" />
              <button
                type="button"
                className={`ws-mode-btn ${termOpenByCage[selectedCage.id] ? 'is-active' : ''}`}
                disabled={!selectedGateOpen}
                title={selectedGateOpen ? 'Open built-in terminal (⌃~)' : 'Start profile first'}
                onClick={() => {
                  if (termOpenByCage[selectedCage.id]) {
                    setTermOpenByCage((p) => ({ ...p, [selectedCage.id]: false }))
                  } else {
                    openTerminalForCage(selectedCage)
                  }
                }}
              >
                <SquareTerminal size={14} />
                <span>Terminal</span>
                <span className="ws-kbd">⌃~</span>
              </button>
              <button
                type="button"
                className="ws-mode-btn"
                disabled={!selectedVault || !selectedGateOpen}
                title="Open isolated browser on this profile's exit"
                onClick={() =>
                  selectedVault &&
                  void runAction(
                    'browser',
                    async () => {
                      await launchVaultBrowser(selectedVault.id)
                      return { ok: true, text: `Opened isolated browser via ${selectedVault.name}.` }
                    },
                    false,
                  )
                }
              >
                <Compass size={14} />
                <span>Browser</span>
              </button>
              {selectedIsBlank ? (
                <button
                  type="button"
                  className={`ws-mode-btn ${drawerSection === 'agents' ? 'is-active' : ''}`}
                  title="Pick & install CLI tools into this Empty Sandbox"
                  onClick={() => setDrawerSection('agents')}
                >
                  <Bot size={14} />
                  <span>Tools</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="ws-mode-btn"
                  disabled={!selectedGateOpen}
                  title="Sign in inside the app without Terminal.app"
                  onClick={() => setSignInOpen(true)}
                >
                  <KeyRound size={14} />
                  <span>Sign In</span>
                </button>
              )}
            </div>
          )}

          {/* Right Primary CTA */}
          <div className="ws-topbar-right">
            {selectedCage ? (
              selectedRunning ? (
                <button
                  type="button"
                  className="ws-btn ws-btn-accent"
                  onClick={() => setConnectProject(projects[0]?.host_path ?? '')}
                >
                  <Plug size={13} />
                  <span>Connect app</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="ws-btn ws-btn-accent"
                  disabled={busy !== ''}
                  onClick={() => void handleOneClickStart(selectedCage)}
                >
                  <Play size={13} />
                  <span>
                    {busy === 'start-' + selectedCage.id
                      ? 'Starting…'
                      : containerNeedsSafebox
                        ? 'Arm Safebox'
                        : 'Start'}
                  </span>
                </button>
              )
            ) : (
              <button
                type="button"
                className="ws-btn ws-btn-accent"
                onClick={() => {
                  setCreatingTemplate(undefined)
                  setCreatingCage(true)
                }}
              >
                <Plus size={14} />
                <span>New Cage</span>
              </button>
            )}
          </div>
        </header>

        {/* ---------- Workspace Body ---------- */}
        <div className="ws-workspace-body">
          <div className="ws-scroll">
            <div className="ws-hub">
              {banner && (
                <div
                  className={`ws-alert ${
                    banner.warn ? 'ws-alert-warn' : banner.ok ? 'ws-alert-ok' : 'ws-alert-bad'
                  }`}
                >
                  {banner.text}
                </div>
              )}

              {/* ========== OVERVIEW VIEW ========== */}
              {!selectedCage && (
                <>
                  {/* 4 KPI cards */}
                  <div className="ws-stat-grid cols-4">
                    <div className="ws-stat-card">
                      <div className="ws-stat-head">
                        <span>Cages</span>
                        <Box size={14} />
                      </div>
                      <div className="ws-stat-val">{cages.length}</div>
                      <div className="ws-stat-note">
                        <span className={`ws-dot ${runningCageCount > 0 ? 'is-ok' : ''}`} />
                        <span>{runningCageCount} active</span>
                      </div>
                    </div>
                    <div className="ws-stat-card">
                      <div className="ws-stat-head">
                        <span>Safeboxes</span>
                        <Globe size={14} />
                      </div>
                      <div className="ws-stat-val">{state.vaults.length}</div>
                      <div className="ws-stat-note">
                        <span className={`ws-dot ${activeVaultCount > 0 ? 'is-ok' : ''}`} />
                        <span>{activeVaultCount} armed</span>
                      </div>
                    </div>
                    <div className="ws-stat-card">
                      <div className="ws-stat-head">
                        <span>Docker Engine</span>
                        <Cpu size={14} />
                      </div>
                      <div className="ws-stat-val" style={{ fontSize: 18 }}>
                        {state.container_engine?.docker_available ? 'Ready' : 'Offline'}
                      </div>
                      <div className="ws-stat-note">
                        {state.container_engine?.image_built ? 'Base image built' : 'Image not built yet'}
                      </div>
                    </div>
                    <div className="ws-stat-card">
                      <div className="ws-stat-head">
                        <span>Physical NIC</span>
                        <HardDrive size={14} />
                      </div>
                      <div className="ws-stat-val mono" style={{ fontSize: 18 }}>
                        {state.environment.physical_nic || 'en0'}
                      </div>
                      <div className="ws-stat-note">Direct bypass binding</div>
                    </div>
                  </div>

                  {/* Continue Strip */}
                  {cages.length > 0 && (
                    <div className="ws-continue-strip">
                      <span className="ws-muted" style={{ fontSize: 12 }}>Continue</span>
                      {cages.slice(0, 4).map((c) => {
                        const live =
                          c.runtime_mode === 'container'
                            ? Boolean(cageStatuses[c.id]?.running)
                            : state.runtimes[c.vault_id]?.state === 'ACTIVE_GUARDED'
                        return (
                          <button
                            key={c.id}
                            type="button"
                            className="ws-chip-btn"
                            onClick={() => setSelectedId(c.id)}
                          >
                            <span className={`ws-dot ${live ? 'is-ok' : ''}`} />
                            <span>{c.name}</span>
                          </button>
                        )
                      })}
                    </div>
                  )}

                  {/* Unified Cages List */}
                  <section className="ws-section">
                    <div className="ws-section-bar">
                      <span className="ws-section-kicker">All Cages ({cages.length})</span>
                      <div className="ws-row-actions">
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          disabled={busy !== '' || !state.container_engine?.docker_available}
                          onClick={() =>
                            void runAction('build-img', async () => {
                              const r = await buildCageImage()
                              return { ok: true, text: `Built container image ${r.image}.` }
                            })
                          }
                        >
                          {busy === 'build-img'
                            ? 'Building image…'
                            : state.container_engine?.image_built
                              ? 'Rebuild Base Image'
                              : 'Build Base Image'}
                        </button>
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          onClick={() => {
                            setImportPass('')
                            setImportName('')
                            setImportB64('')
                            setImportFileName('')
                            setImportVaultId(state.vaults[0]?.id ?? '')
                            setImportModalOpen(true)
                          }}
                        >
                          <Upload size={12} /> Import .vaultnet
                        </button>
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          onClick={() => {
                            setCreatingTemplate(undefined)
                            setCreatingCage(true)
                          }}
                        >
                          <Plus size={12} /> New Cage
                        </button>
                      </div>
                    </div>
                    <div className="ws-panel">
                      {cages.length === 0 ? (
                        <div className="ws-empty-hero">
                          <span className="ws-empty-icon" aria-hidden="true">
                            <Box size={20} />
                          </span>
                          <h3 className="ws-empty-title">No isolated cages yet</h3>
                          <p className="ws-empty-sub">
                            Run Claude Code, Codex, Antigravity, or any CLI tool in its own home folder routed through a dedicated Safebox exit.
                          </p>
                          <div className="ws-empty-templates">
                            {CAGE_TEMPLATES.filter((t) => t.id !== 'blank').map((tpl) => (
                              <button
                                key={tpl.id}
                                type="button"
                                className="ws-chip-btn"
                                onClick={() => {
                                  setCreatingTemplate(tpl.id)
                                  setCreatingCage(true)
                                }}
                              >
                                <Plus size={12} />
                                <span>{tpl.shortLabel}</span>
                              </button>
                            ))}
                            <button
                              type="button"
                              className="ws-btn ws-btn-accent"
                              onClick={() => {
                                setCreatingTemplate('blank')
                                setCreatingCage(true)
                              }}
                            >
                              <Plus size={13} />
                              <span>Empty / Custom</span>
                            </button>
                          </div>
                        </div>
                      ) : (
                        cages.map((c) => {
                          const st = cageStatuses[c.id]
                          const vrt = state.runtimes[c.vault_id]
                          const live =
                            c.runtime_mode === 'container'
                              ? Boolean(st?.running)
                              : vrt?.state === 'ACTIVE_GUARDED'
                          return (
                            <div
                              key={c.id}
                              className="ws-list-item ws-fold-head"
                              onClick={() => setSelectedId(c.id)}
                            >
                              <div className="ws-fold-main">
                                <span className={`ws-dot ${live ? 'is-ok' : ''}`} />
                                <div style={{ minWidth: 0 }}>
                                  <div className="ws-fold-title">{c.name}</div>
                                  <div className="ws-fold-sub">
                                    <span>{isBlankShellProgram(c.program) ? 'Empty Sandbox' : c.program || 'agy'}</span>
                                    <span>·</span>
                                    <span>{c.runtime_mode === 'container' ? 'Docker' : 'Native'}</span>
                                    {vrt?.exit_ip && (
                                      <>
                                        <span>·</span>
                                        <span className="mono">{fmtIP(vrt.exit_ip)}</span>
                                      </>
                                    )}
                                  </div>
                                </div>
                              </div>
                              <div className="ws-row-actions" onClick={(e) => e.stopPropagation()}>
                                {live ? (
                                  <button
                                    type="button"
                                    className="ws-btn ws-btn-outline ws-btn-xs"
                                    disabled={busy !== ''}
                                    onClick={() => void handleStop(c)}
                                  >
                                    <Square size={11} /> Stop
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    className="ws-btn ws-btn-accent ws-btn-xs"
                                    disabled={busy !== ''}
                                    onClick={() => void handleOneClickStart(c)}
                                  >
                                    <Play size={11} /> Start
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="ws-icon-btn"
                                  title={`Delete ${c.name}`}
                                  aria-label={`Delete ${c.name}`}
                                  disabled={busy !== ''}
                                  onClick={() => setDeleteTarget(c)}
                                >
                                  <Trash2 size={13} />
                                </button>
                                <ChevronRight size={14} style={{ color: 'var(--muted)' }} />
                              </div>
                            </div>
                          )
                        })
                      )}
                    </div>
                  </section>

                  {/* Quick Dual AGY Preset */}
                  {!hasPresetIDs && state.nodes.length > 0 && (
                    <details className="ws-disclosure">
                      <summary>
                        <span>Quick Preset: Dual Antigravity Cages for T3 Code</span>
                        <ChevronRight size={14} className="ws-disclosure-chevron" />
                      </summary>
                      <div className="ws-disclosure-body">
                        <div className="ws-stat-grid">
                          <div>
                            <span className="ws-label-xs">First Safebox node</span>
                            <DropdownSelect
                              size="sm"
                              ariaLabel="First Safebox node"
                              value={node1}
                              options={[
                                { value: '', label: 'Auto' },
                                ...state.nodes.map((n) => ({
                                  value: n.id,
                                  label: n.name,
                                  meta: n.protocol.toUpperCase(),
                                })),
                              ]}
                              onChange={setNode1}
                            />
                          </div>
                          <div>
                            <span className="ws-label-xs">Second Safebox node</span>
                            <DropdownSelect
                              size="sm"
                              ariaLabel="Second Safebox node"
                              value={node2}
                              options={[
                                { value: '', label: 'Auto' },
                                ...state.nodes.map((n) => ({
                                  value: n.id,
                                  label: n.name,
                                  meta: n.protocol.toUpperCase(),
                                })),
                              ]}
                              onChange={setNode2}
                            />
                          </div>
                          <div>
                            <span className="ws-label-xs">Runtime</span>
                            <DropdownSelect
                              size="sm"
                              ariaLabel="Preset runtime mode"
                              value={presetMode}
                              options={[
                                { value: 'container', label: 'Docker' },
                                { value: 'native', label: 'Native' },
                              ]}
                              onChange={(v) => setPresetMode(v as CageRuntimeMode)}
                            />
                          </div>
                        </div>
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          style={{ alignSelf: 'start' }}
                          disabled={busy !== ''}
                          onClick={() =>
                            void runAction('dual-agy', async () => {
                              await createDualAGYPreset({ node_1_id: node1, node_2_id: node2, runtime_mode: presetMode })
                              return { ok: true, text: 'Created Dual AGY profiles.' }
                            })
                          }
                        >
                          Create Dual AGY
                        </button>
                      </div>
                    </details>
                  )}

                  {/* Safeboxes & CLI Accounts management panel */}
                  <details
                    className="ws-disclosure"
                    open={safeboxesOpen}
                    onToggle={(e) => setSafeboxesOpen((e.currentTarget as HTMLDetailsElement).open)}
                  >
                    <summary>
                      <span>
                        Safebox Gateways ({state.vaults.length}) &amp; CLI Account Bindings ({state.accounts.length})
                      </span>
                      <ChevronRight size={14} className="ws-disclosure-chevron" />
                    </summary>
                    <div className="ws-disclosure-body">{safeboxesPanel}</div>
                  </details>
                </>
              )}

              {/* ========== ACTIVE PROFILE CONTROL HUB ========== */}
              {selectedCage && (
                <>
                  {/* Alerts-Only Header */}
                  {selectedIdle?.state === 'grace' && (
                    <div className="ws-alert ws-alert-warn ws-grace-banner">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        <Clock size={15} />
                        Idle auto-stop in <strong className="mono">{selectedIdle.grace_secs_left ?? 60}s</strong>
                      </span>
                      <div className="ws-row-actions">
                        <button
                          type="button"
                          className="ws-btn ws-btn-accent ws-btn-xs"
                          onClick={() =>
                            void runAction('snooze-' + selectedCage.id, async () => {
                              await snoozeCageIdle(selectedCage.id, 30)
                              return { ok: true, text: 'Snoozed idle auto-stop for 30 minutes.' }
                            })
                          }
                        >
                          Snooze 30m
                        </button>
                        <button
                          type="button"
                          className="ws-btn ws-btn-outline ws-btn-xs"
                          onClick={() =>
                            void runAction('touch-' + selectedCage.id, async () => {
                              await touchCageIdle(selectedCage.id)
                              return { ok: true, text: 'Reset idle activity timer.' }
                            })
                          }
                        >
                          Keep active
                        </button>
                      </div>
                    </div>
                  )}
                  {selectedGateway?.last_error && (
                    <div className="ws-alert ws-alert-bad">
                      Safebox gateway alert: {selectedGateway.last_error}
                    </div>
                  )}
                  {!selectedRunning && !selectedGateway?.last_error && (
                    <div className="ws-ready-bar">
                      <div className="ws-ready-bar-copy">
                        <span className={`ws-dot ${containerNeedsSafebox ? 'is-warn' : ''}`} />
                        <span>
                          {containerNeedsSafebox ? (
                            <>
                              Container is running, but <strong>{selectedVault?.name || 'Safebox'}</strong> is locked (app restarted) — arm it to restore proxied network access.
                            </>
                          ) : (
                            <>
                              <strong>{selectedVault?.name || 'Safebox'}</strong> is locked — start this cage to unlock Terminal, isolated Browser, and Sign In.
                            </>
                          )}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="ws-btn ws-btn-accent ws-btn-xs"
                        disabled={busy !== ''}
                        onClick={() => void handleOneClickStart(selectedCage)}
                      >
                        <Play size={11} />
                        <span>
                          {busy === 'start-' + selectedCage.id
                            ? 'Starting…'
                            : containerNeedsSafebox
                              ? 'Arm Safebox'
                              : 'Start now'}
                        </span>
                      </button>
                    </div>
                  )}
                  {containerProgramMissing && (
                    <div className="ws-alert ws-alert-warn ws-inline-callout">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        <ShieldAlert size={15} style={{ flex: 'none' }} />
                        <span>
                          <strong className="mono">{selectedProgram}</strong> is not installed inside this container yet.
                        </span>
                      </span>
                      <div className="ws-row-actions">
                        {canInstallContainerHarness && selectedProgramHarness && (
                          <button
                            type="button"
                            className="ws-btn ws-btn-accent ws-btn-xs"
                            disabled={busy !== ''}
                            onClick={() =>
                              void runAction('inst-' + selectedProgramHarness.id, async () => {
                                const res = await installCageHarness(selectedCage.id, selectedProgramHarness.id)
                                setHarnesses(res.harnesses)
                                return {
                                  ok: true,
                                  text: `Installed ${selectedProgramHarness.name} inside container via Safebox.`,
                                }
                              })
                            }
                          >
                            <Download size={12} />
                            <span>
                              {busy === 'inst-' + selectedProgramHarness.id
                                ? 'Installing…'
                                : `Install ${selectedProgramHarness.name}`}
                            </span>
                          </button>
                        )}
                        <button
                          type="button"
                          className={`ws-btn ${canInstallContainerHarness ? 'ws-btn-outline' : 'ws-btn-accent'} ws-btn-xs`}
                          disabled={busy !== ''}
                          onClick={() => void handleSwitchRuntime(selectedCage, 'native')}
                        >
                          <Laptop size={12} />
                          <span>{busy === 'runtime-' + selectedCage.id ? 'Switching…' : 'Switch to Native'}</span>
                        </button>
                      </div>
                    </div>
                  )}
                  {selectedCage.runtime_mode === 'native' && selectedStatus?.container_state === 'missing' && (
                    <div className="ws-alert ws-alert-warn ws-inline-callout">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        <ShieldAlert size={15} style={{ flex: 'none' }} />
                        <span>
                          <strong className="mono">{selectedProgram}</strong> was not found in PATH on this Mac.
                        </span>
                      </span>
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        onClick={() => setDrawerSection('agents')}
                      >
                        <Settings size={12} /> Configure executable
                      </button>
                    </div>
                  )}
                  {quarantine.length > 0 && (
                    <div className="ws-alert ws-alert-warn" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        <ShieldAlert size={15} />
                        {quarantine.length} autorun file change(s) waiting for your review
                      </span>
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        onClick={() => setReviewItem(quarantine[0])}
                      >
                        Review now
                      </button>
                    </div>
                  )}

                  {/* Row 1: Collapsible Resources (CPU / RAM / Disk) */}
                  <section className="ws-section">
                    <div className="ws-section-bar">
                      <button
                        type="button"
                        className="ws-section-toggle"
                        onClick={() => setMetricsCollapsed((v) => !v)}
                      >
                        {metricsCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                        <span>Resources</span>
                        {metricsCollapsed && (
                          <span className="ws-section-summary">
                            CPU {Math.round(metrics?.cpu_percent ?? 0)}% · {formatBytes(metrics?.mem_used_bytes ?? 0)} · {formatBytes(metrics?.disk_used_bytes ?? 0)}
                          </span>
                        )}
                      </button>
                      <button
                        type="button"
                        className="ws-btn ws-btn-ghost ws-btn-xs"
                        onClick={() => setDrawerSection('device')}
                      >
                        System <ChevronRight size={12} />
                      </button>
                    </div>

                    {!metricsCollapsed && (
                      <div className="ws-stat-grid">
                        <div className="ws-stat-card">
                          <div className="ws-stat-head">
                            <span>CPU</span>
                            <Cpu size={14} />
                          </div>
                          <div className="ws-stat-val">
                            {selectedRunning ? `${Math.round(metrics?.cpu_percent ?? 0)} %` : '0 %'}
                          </div>
                          <div className="ws-stat-note">
                            <span>{metrics?.cpu_cores || 4} cores</span>
                            {selectedRunning && formatUptime(metrics?.uptime_secs) && (
                              <>
                                <span>·</span>
                                <span>{formatUptime(metrics?.uptime_secs)}</span>
                              </>
                            )}
                            {!selectedRunning && (
                              <>
                                <span>·</span>
                                <span>Stopped</span>
                              </>
                            )}
                          </div>
                          <Sparkline values={selectedRunning ? cpuHistory : [0, 0]} max={100} />
                        </div>

                        <div className="ws-stat-card">
                          <div className="ws-stat-head">
                            <span>RAM</span>
                            <MemoryStick size={14} />
                          </div>
                          <div className="ws-stat-val">
                            {selectedRunning ? formatBytes(metrics?.mem_used_bytes ?? 0) : '0 B'}
                          </div>
                          <div className="ws-stat-note">
                            of {formatBytes(metrics?.mem_limit_bytes || 4 * 1024 * 1024 * 1024)}
                          </div>
                          <Sparkline
                            values={selectedRunning ? ramHistory : [0, 0]}
                            max={Math.max(metrics?.mem_limit_bytes || 4 * 1024 * 1024 * 1024, 256 * 1024 * 1024)}
                          />
                        </div>

                        <div className="ws-stat-card">
                          <div className="ws-stat-head">
                            <span>Disk</span>
                            <HardDrive size={14} />
                          </div>
                          <div className="ws-stat-val">{formatBytes(metrics?.disk_used_bytes ?? 0)}</div>
                          <div className="ws-stat-note">
                            <span>Cage home</span>
                            {selectedCage.firewall_lock && selectedCage.runtime_mode === 'container' && (
                              <>
                                <span>·</span>
                                <Lock size={11} />
                                <span>Firewall locked</span>
                              </>
                            )}
                          </div>
                          <div className="ws-prop-bar">
                            <div
                              className="ws-prop-fill"
                              style={{
                                width: `${Math.min(100, Math.max(4, ((metrics?.disk_used_bytes ?? 0) / (16 * 1024 * 1024 * 1024)) * 100))}%`,
                              }}
                            />
                          </div>
                        </div>
                      </div>
                    )}
                  </section>

                  {/* Row 2: PROJECTS */}
                  <section className="ws-section">
                    <div className="ws-section-bar">
                      <span className="ws-section-kicker">Projects</span>
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        onClick={() => setAddingProject((v) => !v)}
                      >
                        <Plus size={12} /> Add project
                      </button>
                    </div>

                    {addingProject && (
                      <form className="ws-connect-box" onSubmit={(e) => void handleAddProject(e)}>
                        <div className="ws-stat-grid" style={{ gridTemplateColumns: '1fr 2fr auto' }}>
                          <input
                            className="ws-input"
                            placeholder="Name (optional)"
                            value={newProjName}
                            onChange={(e) => setNewProjName(e.target.value)}
                          />
                          <input
                            className="ws-input mono"
                            placeholder="/Users/you/work/my-repo"
                            value={newProjPath}
                            onChange={(e) => setNewProjPath(e.target.value)}
                            required
                          />
                          <button type="submit" className="ws-btn ws-btn-accent">
                            Attach
                          </button>
                        </div>
                      </form>
                    )}

                    <div className="ws-panel">
                      {projects.length === 0 ? (
                        <div style={{ padding: '14px 16px' }}>
                          <p className="ws-muted">
                            No project folders attached yet. Add a folder to open it in your IDE, run Terminal inside it, and watch autorun hooks.
                          </p>
                        </div>
                      ) : (
                        projects.map((proj) => {
                          const pQuarantine = quarantine.filter((q) => q.project_name === proj.name)
                          const isExpanded = Boolean(expandedProjects[proj.host_path])
                          return (
                            <div key={proj.host_path} className="ws-fold">
                              <div
                                className="ws-fold-head"
                                onClick={() =>
                                  setExpandedProjects((prev) => ({
                                    ...prev,
                                    [proj.host_path]: !prev[proj.host_path],
                                  }))
                                }
                              >
                                <div className="ws-fold-main">
                                  <Folder size={15} style={{ color: 'var(--muted)', flex: 'none' }} />
                                  <div style={{ minWidth: 0 }}>
                                    <div className="ws-fold-title">{proj.name}</div>
                                    <div className="ws-fold-sub">
                                      <span>{selectedCage.runtime_mode === 'container' ? 'Mounted (R/W)' : 'Local (R/W)'}</span>
                                      <span>·</span>
                                      <span className="mono">{proj.host_path}</span>
                                      {pQuarantine.length > 0 && (
                                        <>
                                          <span>·</span>
                                          <span className="ws-review-pill">
                                            {pQuarantine.length} to review
                                          </span>
                                        </>
                                      )}
                                    </div>
                                  </div>
                                </div>

                                <div className="ws-row-actions" onClick={(e) => e.stopPropagation()}>
                                  <button
                                    type="button"
                                    className="ws-icon-btn"
                                    title="Copy path"
                                    onClick={() => void navigator.clipboard.writeText(proj.guest_path)}
                                  >
                                    <Copy size={13} />
                                  </button>
                                  <button
                                    type="button"
                                    className="ws-btn ws-btn-ghost ws-btn-xs"
                                    onClick={() => setConnectProject(proj.host_path)}
                                  >
                                    <Plug size={12} /> Open in…
                                  </button>
                                  <button
                                    type="button"
                                    className="ws-btn ws-btn-ghost ws-btn-xs"
                                    disabled={!selectedGateOpen}
                                    onClick={() => openTerminalForCage(selectedCage, proj.host_path)}
                                  >
                                    <SquareTerminal size={12} /> Terminal
                                  </button>
                                  <button
                                    type="button"
                                    className="ws-icon-btn"
                                    title="Show in Finder"
                                    onClick={() => void revealInFinder(proj.host_path).catch(() => {})}
                                  >
                                    <FolderOpen size={13} />
                                  </button>
                                  {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                                </div>
                              </div>

                              {isExpanded && (
                                <div className="ws-fold-body">
                                  <dl className="ws-kv">
                                    <dt>On this computer</dt>
                                    <dd className="mono">{proj.host_path}</dd>
                                    <dt>In the cage</dt>
                                    <dd className="mono">{proj.guest_path}</dd>
                                  </dl>
                                  {pQuarantine.length > 0 && (
                                    <div className="ws-quarantine-box">
                                      <strong style={{ fontSize: 12 }}>
                                        {pQuarantine.length} autorun file(s) changed — review required
                                      </strong>
                                      {pQuarantine.map((item) => (
                                        <div key={item.rel_path} className="ws-quarantine-row">
                                          <span className="mono">
                                            {item.rel_path} ({item.status})
                                          </span>
                                          <button
                                            type="button"
                                            className="ws-btn ws-btn-outline ws-btn-xs"
                                            onClick={() => setReviewItem(item)}
                                          >
                                            Review diff
                                          </button>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                  <div className="ws-row-actions">
                                    <button
                                      type="button"
                                      className="ws-btn ws-btn-ghost ws-btn-xs"
                                      onClick={() => void revealInFinder(proj.host_path).catch(() => {})}
                                    >
                                      <FolderOpen size={12} /> Show in Finder
                                    </button>
                                    <button
                                      type="button"
                                      className="ws-btn ws-btn-danger ws-btn-xs"
                                      onClick={() => void handleRemoveProject(proj.host_path)}
                                    >
                                      <Trash2 size={12} /> Detach project
                                    </button>
                                  </div>
                                </div>
                              )}
                            </div>
                          )
                        })
                      )}
                    </div>
                  </section>

                  {/* Row 3: CONNECTED MODULES */}
                  <section className="ws-section">
                    <div className="ws-section-bar">
                      <span className="ws-section-kicker">Connected Modules</span>
                      <button
                        type="button"
                        className="ws-btn ws-btn-outline ws-btn-xs"
                        onClick={() => setDrawerSection('modules')}
                      >
                        <Plus size={12} /> Manage modules
                      </button>
                    </div>

                    <div className="ws-panel">
                      {modules.agents && (
                        <button
                          type="button"
                          className="ws-list-item ws-module-row"
                          onClick={() => setDrawerSection('agents')}
                        >
                          <div className="ws-module-left">
                            <Bot size={15} style={{ color: 'var(--muted)', flex: 'none' }} />
                            <span className="ws-module-label">AI Agents</span>
                            <span className="ws-module-summary">
                              {installedHarnesses.length > 0
                                ? `Installed ${installedHarnesses.length} · ${installedHarnesses
                                    .slice(0, 3)
                                    .map((h) => h.name)
                                    .join(', ')}`
                                : selectedIsBlank
                                  ? `Empty Sandbox · pick & install CLI tools`
                                  : `${selectedCage.program || 'agy'} · ${
                                      selectedStatus?.wrapper_installed ? 'Wrapper ready' : 'Setup required'
                                    } · ${selectedCage.runtime_mode === 'container' ? 'Docker' : 'Native'}`}
                            </span>
                          </div>
                          <ChevronRight size={14} style={{ color: 'var(--muted)' }} />
                        </button>
                      )}

                      {modules.browser && (
                        <button
                          type="button"
                          className="ws-list-item ws-module-row"
                          onClick={() => setDrawerSection('browser')}
                        >
                          <div className="ws-module-left">
                            <Compass size={15} style={{ color: 'var(--muted)', flex: 'none' }} />
                            <span className="ws-module-label">Browser</span>
                            <span className="ws-module-summary">
                              {selectedGateOpen ? 'Ready · Isolated Chromium' : 'Ready on start'}
                            </span>
                          </div>
                          <ChevronRight size={14} style={{ color: 'var(--muted)' }} />
                        </button>
                      )}

                      {modules.vault && (
                        <button
                          type="button"
                          className="ws-list-item ws-module-row"
                          onClick={() => setDrawerSection('vault')}
                        >
                          <div className="ws-module-left">
                            <Lock size={15} style={{ color: 'var(--muted)', flex: 'none' }} />
                            <span className="ws-module-label">Vault</span>
                            <span className="ws-module-summary">
                              {selectedVaultCounts && selectedVaultCounts.item_count > 0
                                ? `${selectedVaultCounts.item_count} ${selectedVaultCounts.item_count === 1 ? 'item' : 'items'}${
                                    selectedVaultCounts.totp_count > 0
                                      ? ` · ${selectedVaultCounts.totp_count} 2FA`
                                      : ''
                                  }`
                                : 'Encrypted logins & live TOTP 2FA'}
                            </span>
                          </div>
                          <ChevronRight size={14} style={{ color: 'var(--muted)' }} />
                        </button>
                      )}

                      <button
                        type="button"
                        className="ws-list-item ws-module-row"
                        onClick={() => setDrawerSection('network')}
                      >
                        <div className="ws-module-left">
                          <Globe size={15} style={{ color: 'var(--muted)', flex: 'none' }} />
                          <span className="ws-module-label">Network &amp; Exit</span>
                          <span className="ws-module-summary">
                            {selectedVault
                              ? `${selectedVault.name} · ${selectedGateway?.exit_ip ? fmtIP(selectedGateway.exit_ip) : selectedGateway?.state || 'Idle'} · ${selectedVault.anchor.policy}`
                              : 'No Safebox linked'}
                          </span>
                        </div>
                        <ChevronRight size={14} style={{ color: 'var(--muted)' }} />
                      </button>

                      {modules.device && (
                        <button
                          type="button"
                          className="ws-list-item ws-module-row"
                          onClick={() => setDrawerSection('device')}
                        >
                          <div className="ws-module-left">
                            <Cpu size={15} style={{ color: 'var(--muted)', flex: 'none' }} />
                            <span className="ws-module-label">Device</span>
                            <span className="ws-module-summary">
                              {selectedCage.hostname || `cage-${selectedCage.id}`} ·{' '}
                              {(selectedVault?.locale || 'en_US').replace(/\.UTF-8$/i, '').replace('_', '-')} ·{' '}
                              {selectedVault?.timezone || 'UTC'}
                            </span>
                          </div>
                          <ChevronRight size={14} style={{ color: 'var(--muted)' }} />
                        </button>
                      )}

                      {modules.journal && (
                        <button
                          type="button"
                          className="ws-list-item ws-module-row"
                          onClick={() => setDrawerSection('journal')}
                        >
                          <div className="ws-module-left">
                            <ScrollText size={15} style={{ color: 'var(--muted)', flex: 'none' }} />
                            <span className="ws-module-label">Request Journal</span>
                            <span className="ws-module-summary">
                              {selectedGateway?.blocked_conns
                                ? `${selectedGateway.blocked_conns} blocked · live traffic log`
                                : 'Live outbound log & host blocker'}
                            </span>
                          </div>
                          <ChevronRight size={14} style={{ color: 'var(--muted)' }} />
                        </button>
                      )}
                    </div>
                  </section>
                </>
              )}
            </div>
          </div>

          {/* Slide-Over Settings Drawer <-> Full Screen */}
          {selectedCage && drawerSection && (
            <CageSettingsDrawer
              cage={selectedCage}
              vault={selectedVault}
              state={state}
              hideIP={hideIP}
              section={drawerSection}
              expanded={drawerExpanded}
              onSectionChange={setDrawerSection}
              onExpandedChange={setDrawerExpanded}
              onClose={() => setDrawerSection(null)}
              onRefreshState={onRefreshState}
              onScanVault={onScanVault}
              onOpenSignIn={() => setSignInOpen(true)}
              onCreateSafebox={onCreateSafebox}
              onOpenExportBundle={() => {
                setExportPass('')
                setExportModalOpen(true)
              }}
              onCloned={(newId) => {
                setSelectedId(newId)
                setDrawerSection(null)
              }}
            />
          )}

          {/* Bottom Docked Multi-Tab TerminalDrawer */}
          {selectedCage && (
            <TerminalDrawer
              cageId={selectedCage.id}
              cageName={selectedCage.name}
              open={Boolean(termOpenByCage[selectedCage.id])}
              tabs={termTabsByCage[selectedCage.id] ?? []}
              activeKey={activeTermKeyByCage[selectedCage.id] ?? ''}
              onSelectTab={(key) => setActiveTermKeyByCage((p) => ({ ...p, [selectedCage.id]: key }))}
              onNewTab={(cwd) => openTerminalForCage(selectedCage, cwd)}
              onCloseTab={(key) => {
                const next = (termTabsByCage[selectedCage.id] ?? []).filter((t) => t.key !== key)
                setTermTabsByCage((p) => ({ ...p, [selectedCage.id]: next }))
                if (next.length === 0) {
                  setTermOpenByCage((p) => ({ ...p, [selectedCage.id]: false }))
                } else if (activeTermKeyByCage[selectedCage.id] === key) {
                  setActiveTermKeyByCage((p) => ({ ...p, [selectedCage.id]: next[next.length - 1].key }))
                }
              }}
              onHide={() => setTermOpenByCage((p) => ({ ...p, [selectedCage.id]: false }))}
            />
          )}
        </div>
      </div>

      {/* Modals */}
      {creatingCage && (
        <CageEditor
          variant="modal"
          state={state}
          hideIP={hideIP}
          initialTemplate={creatingTemplate}
          safeboxID={newSafeboxID || state.vaults[0]?.id || ''}
          onCreateSafebox={() => {
            setCreatingCage(false)
            setSelectedId(null)
            setSafeboxesOpen(true)
            onCreateSafebox()
          }}
          onSelectSafebox={() => {}}
          onRefreshState={onRefreshState}
          onCancel={() => {
            setCreatingCage(false)
            setCreatingTemplate(undefined)
          }}
          onSave={async (created) => {
            await onRefreshState()
            setCreatingCage(false)
            setCreatingTemplate(undefined)
            setSelectedId(created.id)
            setBanner({ ok: true, text: `Created ${created.name}. Click Start to arm Safebox and boot.` })
          }}
        />
      )}

      {selectedCage && signInOpen && (
        <CageSignInDialog
          cage={selectedCage}
          onRefreshState={onRefreshState}
          onOpenSettings={() => setDrawerSection('agents')}
          onClose={() => {
            setSignInOpen(false)
            void onRefreshState()
          }}
        />
      )}

      {selectedCage && connectProject !== null && (
        <ConnectAppDialog
          cage={selectedCage}
          vault={selectedVault}
          gateOpen={selectedGateOpen}
          initialProjectPath={connectProject || undefined}
          onClose={() => setConnectProject(null)}
          onOpenTerminal={(cwd) => openTerminalForCage(selectedCage, cwd)}
          onOpenSignIn={() => setSignInOpen(true)}
        />
      )}

      {selectedCage && reviewItem && (
        <QuarantineReviewDialog
          item={reviewItem}
          onClose={() => setReviewItem(null)}
          onAccept={async (it) => {
            const res = await acceptCageQuarantine(selectedCage.id, it.project_name, it.rel_path)
            setQuarantine(res.items)
          }}
          onRevert={async (it) => {
            const res = await revertCageQuarantine(selectedCage.id, it.project_name, it.rel_path)
            setQuarantine(res.items)
          }}
        />
      )}

      {deleteTarget && (
        <div className="ws-modal-backdrop" onClick={() => busy === '' && setDeleteTarget(null)}>
          <div className="ws-modal" role="alertdialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
            <div className="ws-modal-header">
              <div className="ws-modal-title-row">
                <div className="ws-modal-icon">
                  <Trash2 size={16} />
                </div>
                <div>
                  <h2>Delete cage “{deleteTarget.name}”?</h2>
                  <p className="ws-muted" style={{ fontSize: 12 }}>
                    Stops and removes its container and CLI wrapper. Mounted Mac project folders are never modified.
                  </p>
                </div>
              </div>
              <button
                type="button"
                className="ws-icon-btn"
                disabled={busy !== ''}
                onClick={() => setDeleteTarget(null)}
              >
                <X size={15} />
              </button>
            </div>
            <div className="ws-modal-footer">
              <button
                type="button"
                className="ws-btn ws-btn-ghost"
                disabled={busy !== ''}
                onClick={() => setDeleteTarget(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="ws-btn ws-btn-danger"
                disabled={busy !== ''}
                onClick={() => {
                  const target = deleteTarget
                  void runAction('del-' + target.id, async () => {
                    await deleteCage(target.id)
                    if (selectedId === target.id) {
                      setSelectedId(null)
                      setDrawerSection(null)
                    }
                    setDeleteTarget(null)
                    return { ok: true, text: `Deleted ${target.name}.` }
                  })
                }}
              >
                <Trash2 size={13} /> {busy === 'del-' + deleteTarget.id ? 'Deleting…' : 'Delete Cage'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Export Encrypted .vaultnet Bundle Modal */}
      {selectedCage && exportModalOpen && (
        <div className="ws-modal-backdrop" onClick={() => setExportModalOpen(false)}>
          <form
            className="ws-modal"
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault()
              if (exportPass.length < 6) return
              void runAction(
                'export-bundle',
                async () => {
                  const res = await exportCageBundle(selectedCage.id, exportPass)
                  const bin = Uint8Array.from(atob(res.bundle_base64), (c) => c.charCodeAt(0))
                  const blob = new Blob([bin], { type: 'application/octet-stream' })
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url
                  a.download = res.filename
                  a.click()
                  URL.revokeObjectURL(url)
                  setExportModalOpen(false)
                  setExportPass('')
                  return { ok: true, text: `Exported encrypted bundle ${res.filename} (${res.bytes} bytes).` }
                },
                false,
              )
            }}
          >
            <div className="ws-modal-header">
              <div className="ws-modal-title-row">
                <div className="ws-modal-icon">
                  <Download size={16} />
                </div>
                <div>
                  <h2>Export Encrypted Profile</h2>
                  <p className="ws-muted" style={{ fontSize: 12 }}>
                    Argon2id + XChaCha20-Poly1305 · zero proxy keys or Vault secrets included
                  </p>
                </div>
              </div>
              <button type="button" className="ws-icon-btn" onClick={() => setExportModalOpen(false)}>
                <X size={15} />
              </button>
            </div>
            <div className="ws-modal-body">
              <label>
                <span className="ws-label-xs">Bundle passphrase (min 6 characters)</span>
                <input
                  type="password"
                  className="ws-input"
                  placeholder="Enter strong passphrase…"
                  value={exportPass}
                  onChange={(e) => setExportPass(e.target.value)}
                  minLength={6}
                  required
                  autoFocus
                />
              </label>
            </div>
            <div className="ws-modal-footer">
              <button type="button" className="ws-btn ws-btn-ghost" onClick={() => setExportModalOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="ws-btn ws-btn-accent" disabled={exportPass.length < 6 || busy !== ''}>
                <Download size={13} /> Download .vaultnet
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Import Encrypted .vaultnet Bundle Modal */}
      {importModalOpen && (
        <div className="ws-modal-backdrop" onClick={() => setImportModalOpen(false)}>
          <form
            className="ws-modal"
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault()
              if (!importB64 || importPass.length < 6) return
              void runAction('import-bundle', async () => {
                const res = await importCageBundle({
                  bundle_base64: importB64,
                  passphrase: importPass,
                  vault_id: importVaultId || undefined,
                  name: importName.trim() || undefined,
                })
                setImportModalOpen(false)
                setSelectedId(res.cage.id)
                return { ok: true, text: `Imported profile "${res.cage.name}" with a fresh Machine ID.` }
              })
            }}
          >
            <div className="ws-modal-header">
              <div className="ws-modal-title-row">
                <div className="ws-modal-icon">
                  <Upload size={16} />
                </div>
                <div>
                  <h2>Import Encrypted .vaultnet Bundle</h2>
                  <p className="ws-muted" style={{ fontSize: 12 }}>
                    Decrypts blueprint locally and generates a clean identity
                  </p>
                </div>
              </div>
              <button type="button" className="ws-icon-btn" onClick={() => setImportModalOpen(false)}>
                <X size={15} />
              </button>
            </div>
            <div className="ws-modal-body">
              <label>
                <span className="ws-label-xs">Select .vaultnet file</span>
                <input
                  type="file"
                  accept=".vaultnet,application/octet-stream"
                  className="ws-input"
                  style={{ paddingTop: 5 }}
                  onChange={(e) => {
                    const file = e.target.files?.[0]
                    if (!file) return
                    setImportFileName(file.name)
                    const reader = new FileReader()
                    reader.onload = () => {
                      const bytes = new Uint8Array(reader.result as ArrayBuffer)
                      let bin = ''
                      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
                      setImportB64(btoa(bin))
                    }
                    reader.readAsArrayBuffer(file)
                  }}
                />
                {importFileName && (
                  <span className="ws-muted" style={{ fontSize: 11, marginTop: 3, display: 'block' }}>
                    Loaded {importFileName}
                  </span>
                )}
              </label>
              <label>
                <span className="ws-label-xs">Passphrase</span>
                <input
                  type="password"
                  className="ws-input"
                  placeholder="Bundle passphrase…"
                  value={importPass}
                  onChange={(e) => setImportPass(e.target.value)}
                  required
                />
              </label>
              <div className="ws-stat-grid" style={{ gridTemplateColumns: '1fr 1fr' }}>
                <label>
                  <span className="ws-label-xs">Profile name override (optional)</span>
                  <input
                    className="ws-input"
                    placeholder="Keep bundle name"
                    value={importName}
                    onChange={(e) => setImportName(e.target.value)}
                  />
                </label>
                <div>
                  <span className="ws-label-xs">Link to Safebox</span>
                  <DropdownSelect
                    size="sm"
                    ariaLabel="Link to Safebox"
                    value={importVaultId}
                    options={[
                      { value: '', label: 'Auto-pick / create from hint' },
                      ...state.vaults.map((v) => ({
                        value: v.id,
                        label: v.name,
                        meta: v.country_code || 'Any',
                      })),
                    ]}
                    onChange={setImportVaultId}
                  />
                </div>
              </div>
            </div>
            <div className="ws-modal-footer">
              <button type="button" className="ws-btn ws-btn-ghost" onClick={() => setImportModalOpen(false)}>
                Cancel
              </button>
              <button
                type="submit"
                className="ws-btn ws-btn-accent"
                disabled={!importB64 || importPass.length < 6 || busy !== ''}
              >
                <Upload size={13} /> Decrypt &amp; Import
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  )
}
