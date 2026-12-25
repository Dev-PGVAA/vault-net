import type {
  AGYCageConfig,
  AccountProfile,
  AppPreferences,
  AppStateResponse,
  CageMetrics,
  CageModules,
  CageProject,
  CageRuntimeMode,
  ChannelBatchItem,
  ChannelProgressEvent,
  ChannelTestReport,
  ExternalAppInfo,
  HarnessStatus,
  ImportAudit,
  JournalEntry,
  KillSwitchMode,
  KillSwitchPreview,
  LocalClientSource,
  PingNodeDetail,
  ProbeReport,
  ProfileFolder,
  QuarantineItem,
  RouteSimulationResult,
  RoutingConfig,
  ScanCompareReport,
  ScanProgressEvent,
  ScanReport,
  SelfCheckReport,
  SNICandidate,
  SSHConfigHost,
  Subscription,
  SystemRuntime,
  SystemSingBoxResponse,
  T3IntegrationStatus,
  VaultConfig,
  VaultEntrySummary,
  VaultRuntime,
} from './types'

function getSessionToken(): string {
  if (typeof document === 'undefined') return ''
  const meta = document.querySelector('meta[name="vaultnet-token"]')
  return meta?.getAttribute('content')?.trim() || ''
}

function withTokenQuery(url: string): string {
  const tok = getSessionToken()
  if (!tok) return url
  return `${url}${url.includes('?') ? '&' : '?'}token=${encodeURIComponent(tok)}`
}

async function apiJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const tok = getSessionToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(tok ? { 'X-VaultNet-Token': tok } : {}),
  }
  if (init?.headers) {
    Object.assign(headers, init.headers as Record<string, string>)
  }
  const res = await fetch(url, {
    ...init,
    headers,
  })
  const text = await res.text()
  let data: Record<string, unknown> = {}
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>
    } catch {
      if (!res.ok) {
        throw new Error(text.trim().slice(0, 200) || `HTTP ${res.status}`)
      }
    }
  }
  if (!res.ok) {
    throw new Error((typeof data.error === 'string' && data.error) || `HTTP ${res.status}`)
  }
  return data as T
}

export function fetchState(signal?: AbortSignal): Promise<AppStateResponse> {
  return apiJSON<AppStateResponse>('/api/state', signal ? { signal } : undefined)
}

export function streamScan(
  target: string,
  onProgress: (ev: ScanProgressEvent) => void,
  onReport: (rep: ScanReport) => void,
  onError: (msg: string) => void,
): () => void {
  const es = new EventSource(withTokenQuery(`/api/scan/stream?target=${encodeURIComponent(target)}`))
  let closed = false
  const close = () => {
    if (closed) return
    closed = true
    es.close()
  }
  es.addEventListener('progress', (e) => {
    if (closed) return
    try {
      onProgress(JSON.parse((e as MessageEvent).data))
    } catch {
      /* ignore */
    }
  })
  es.addEventListener('report', (e) => {
    if (closed) return
    closed = true
    try {
      onReport(JSON.parse((e as MessageEvent).data))
    } finally {
      es.close()
    }
  })
  es.addEventListener('error', (e) => {
    if (closed) return
    closed = true
    const me = e as MessageEvent
    if (me.data) {
      try {
        onError(JSON.parse(me.data).error || 'Scan failed')
      } catch {
        onError('Scan failed')
      }
    } else {
      onError('Connection to leak scanner stream lost')
    }
    es.close()
  })
  return close
}

export function streamChannelTest(
  target: string,
  samples: number,
  includeSpeed: boolean,
  onProgress: (ev: ChannelProgressEvent) => void,
  onReport: (rep: ChannelTestReport) => void,
  onError: (msg: string) => void,
): () => void {
  const qs = new URLSearchParams({
    target,
    samples: String(samples),
    speed: includeSpeed ? 'true' : 'false',
  })
  const es = new EventSource(withTokenQuery(`/api/channeltest/stream?${qs.toString()}`))
  let closed = false
  const close = () => {
    if (closed) return
    closed = true
    es.close()
  }
  es.addEventListener('progress', (e) => {
    if (closed) return
    try {
      onProgress(JSON.parse((e as MessageEvent).data))
    } catch {
      /* ignore */
    }
  })
  es.addEventListener('report', (e) => {
    if (closed) return
    closed = true
    try {
      onReport(JSON.parse((e as MessageEvent).data))
    } finally {
      es.close()
    }
  })
  es.addEventListener('error', (e) => {
    if (closed) return
    closed = true
    const me = e as MessageEvent
    if (me.data) {
      try {
        onError(JSON.parse(me.data).error || 'Channel test failed')
      } catch {
        onError('Channel test failed')
      }
    } else {
      onError('Connection to channel test stream lost')
    }
    es.close()
  })
  return close
}

export function compareHostVsSafebox(vaultId: string): Promise<ScanCompareReport> {
  return apiJSON('/api/scan/compare', {
    method: 'POST',
    body: JSON.stringify({ vault_id: vaultId }),
  })
}

export function exportScanMarkdown(report: ScanReport, hideIP: boolean): Promise<{ markdown: string }> {
  return apiJSON('/api/scan/markdown', {
    method: 'POST',
    body: JSON.stringify({ report, hide_ip: hideIP }),
  })
}

export function discoverLocalClients(): Promise<{ sources: LocalClientSource[] }> {
  return apiJSON('/api/aggregator/local')
}

export function importLocalClient(sourceId: string): Promise<{ imported: unknown[]; audit: ImportAudit }> {
  return apiJSON('/api/aggregator/import-local', {
    method: 'POST',
    body: JSON.stringify({ source_id: sourceId }),
  })
}

export function addSubscription(
  name: string,
  url: string,
  autoUpdate = true,
  updateHours = 6,
  smart?: {
    smart_enabled?: boolean
    smart_strategy?: string
    include_filter?: string
    exclude_filter?: string
    auto_ping_on_sync?: boolean
    auto_select_best?: boolean
    via_proxy?: boolean
  },
): Promise<{ subscription: Subscription; audit: ImportAudit; latencies?: Record<string, number> }> {
  return apiJSON('/api/subscriptions', {
    method: 'POST',
    body: JSON.stringify({
      name,
      url,
      auto_update: autoUpdate,
      update_hours: updateHours,
      ...(smart ?? {}),
    }),
  })
}

export function refreshSubscription(id: string): Promise<{ audit: ImportAudit; protected_kept: number }> {
  return apiJSON(`/api/subscriptions/${encodeURIComponent(id)}/refresh`, { method: 'POST' })
}

export function pingSubscription(
  id: string,
  mode: 'tcp' | 'proxy' = 'tcp',
): Promise<{
  subscription: Subscription
  latencies: Record<string, number>
  details?: Record<string, PingNodeDetail>
  mode: string
}> {
  return apiJSON(`/api/subscriptions/${encodeURIComponent(id)}/ping`, {
    method: 'POST',
    body: JSON.stringify({ mode }),
  })
}

export function activateBestSubscriptionNode(
  id: string,
  opts?: { use_pool?: boolean; reping?: boolean },
): Promise<{
  best_node_id: string
  best_node_name: string
  best_latency_ms: number
  transit_node_ids: string[]
  restarted_tun: boolean
}> {
  return apiJSON(`/api/subscriptions/${encodeURIComponent(id)}/activate-best`, {
    method: 'POST',
    body: JSON.stringify(opts ?? {}),
  })
}

export function refreshAllSubscriptions(): Promise<{ updated: number; total: number; errors?: string[] }> {
  return apiJSON('/api/subscriptions/refresh-all', { method: 'POST' })
}

export function updateSubscriptionSettings(
  id: string,
  payload: {
    name?: string
    auto_update?: boolean
    update_hours?: number
    smart_enabled?: boolean
    smart_strategy?: string
    include_filter?: string
    exclude_filter?: string
    auto_ping_on_sync?: boolean
    auto_select_best?: boolean
    via_proxy?: boolean
  },
): Promise<Subscription> {
  return apiJSON(`/api/subscriptions/${encodeURIComponent(id)}/settings`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function deleteSubscription(id: string): Promise<void> {
  return apiJSON(`/api/subscriptions/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function importNodes(
  input: string,
  source = 'Manual',
): Promise<{ imported: unknown[]; subscription?: Subscription; stripped_directs: number; audit: ImportAudit }> {
  return apiJSON('/api/nodes/import', {
    method: 'POST',
    body: JSON.stringify({ input, source }),
  })
}

export function pingNodes(
  arg?:
    | string
    | {
        node_id?: string
        node_ids?: string[]
        subscription_id?: string
        mode?: 'tcp' | 'proxy'
      },
): Promise<{ latencies: Record<string, number>; details?: Record<string, PingNodeDetail>; mode?: string }> {
  const payload = typeof arg === 'string' ? { node_id: arg } : arg ?? {}
  return apiJSON('/api/nodes/ping', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function deleteNode(id: string): Promise<void> {
  return apiJSON(`/api/nodes/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function updateRouting(cfg: RoutingConfig): Promise<RoutingConfig> {
  return apiJSON('/api/routing', {
    method: 'POST',
    body: JSON.stringify(cfg),
  })
}

export function fetchSystemSingBoxConfig(): Promise<SystemSingBoxResponse> {
  return apiJSON('/api/routing/singbox-config')
}

export function createVault(payload: {
  name: string
  account_label?: string
  country_code: string
  timezone: string
  auto_sync_tz: boolean
  locale: string
  badge_color: string
  node_id: string
  transit_node_ids?: string[]
  transit_strategy?: string
  exit_hop_node_id?: string
  tls_split: boolean
  allow_ipv6?: boolean
  disposable?: boolean
  custom_remote_doh?: string
  anchor_policy: string
  target_apps: string[]
}): Promise<VaultConfig> {
  return apiJSON('/api/vaults', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function deleteVault(id: string): Promise<void> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function startVault(id: string): Promise<VaultRuntime> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/start`, { method: 'POST' })
}

export function stopVault(id: string): Promise<VaultRuntime> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/stop`, { method: 'POST' })
}

export function updateVaultNode(
  id: string,
  nodeId: string,
): Promise<{ vault: VaultConfig; runtime?: VaultRuntime; restarted: boolean }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/node`, {
    method: 'POST',
    body: JSON.stringify({ node_id: nodeId }),
  })
}

export function updateVaultIPv6(
  id: string,
  allowIPv6: boolean,
): Promise<{ vault: VaultConfig; runtime?: VaultRuntime; restarted: boolean }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/ipv6`, {
    method: 'POST',
    body: JSON.stringify({ allow_ipv6: allowIPv6 }),
  })
}

export function runVaultFaultTest(id: string): Promise<{ passed: boolean; runtime: VaultRuntime }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/fault-test`, { method: 'POST' })
}

export function runVaultSelfCheck11(id: string): Promise<SelfCheckReport> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/selfcheck`, { method: 'POST' })
}

export function repinVaultAnchor(id: string): Promise<{ status: string; expected_ip: string }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/repin-anchor`, { method: 'POST' })
}

export function panicPauseAllVaults(): Promise<{ status: string; frozen_count: number }> {
  return apiJSON('/api/vaults/panic-pause', { method: 'POST' })
}

export function launchVaultDesktopApp(id: string, app: string): Promise<{ pid: number }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/launch-app`, {
    method: 'POST',
    body: JSON.stringify({ app }),
  })
}

export function simulateRoute(query: string, processName = ''): Promise<RouteSimulationResult> {
  return apiJSON('/api/routing/simulate', {
    method: 'POST',
    body: JSON.stringify({ query, process_name: processName }),
  })
}

export function startSystemTUN(): Promise<SystemRuntime> {
  return apiJSON('/api/system/tun/start', { method: 'POST' })
}

export function stopSystemTUN(): Promise<SystemRuntime> {
  return apiJSON('/api/system/tun/stop', { method: 'POST' })
}

export function triggerSystemWake(): Promise<{ status: string }> {
  return apiJSON('/api/system/wake', { method: 'POST' })
}

export function clearDiagnosticHistory(): Promise<{ status: string }> {
  return apiJSON('/api/history/clear', { method: 'POST' })
}

export function updatePreferences(prefs: AppPreferences): Promise<AppPreferences> {
  return apiJSON('/api/preferences', {
    method: 'POST',
    body: JSON.stringify(prefs),
  })
}

export function resetPreferences(): Promise<AppPreferences> {
  return apiJSON('/api/preferences/reset', { method: 'POST' })
}

export function fetchSystemLogs(): Promise<{ tun_log: string; xray_log: string }> {
  return apiJSON('/api/system/logs')
}

export function enablePFKillSwitch(): Promise<{ status: string; anchor: string }> {
  return apiJSON('/api/killswitch/enable', { method: 'POST' })
}

export function disablePFKillSwitch(): Promise<{ status: string; anchor: string }> {
  return apiJSON('/api/killswitch/disable', { method: 'POST' })
}

export function fetchSSHConfigHosts(): Promise<{ hosts: SSHConfigHost[] }> {
  return apiJSON('/api/vps/ssh-hosts')
}

export function stripImageEXIF(base64Payload: string): Promise<{
  mime: string
  removed_segments: number
  clean_base64: string
  original_bytes: number
  clean_bytes: number
}> {
  return apiJSON('/api/privacy/strip-exif', {
    method: 'POST',
    body: JSON.stringify({ base64: base64Payload }),
  })
}

export function launchVaultBrowser(id: string, url?: string): Promise<{ pid: number }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/launch-browser`, {
    method: 'POST',
    body: JSON.stringify({ url: url || '' }),
  })
}

export function launchVaultTerminal(id: string): Promise<{ status: string }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/launch-terminal`, { method: 'POST' })
}

export function fetchVaultShellScript(id: string): Promise<{ command: string }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(id)}/shell-script`)
}

export function createAccount(payload: {
  name: string
  provider: string
  vault_id: string
  notes?: string
}): Promise<AccountProfile> {
  return apiJSON('/api/accounts', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function deleteAccount(id: string): Promise<void> {
  return apiJSON(`/api/accounts/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function loginAccount(id: string): Promise<{ pid: number; url: string }> {
  return apiJSON(`/api/accounts/${encodeURIComponent(id)}/login`, { method: 'POST' })
}

export function fetchKillSwitchPreview(): Promise<KillSwitchPreview> {
  return apiJSON('/api/killswitch/preview')
}

export function syncGoogleCIDRs(): Promise<KillSwitchPreview> {
  return apiJSON('/api/killswitch/sync-google', { method: 'POST' })
}

export function updateKillSwitchMode(mode: KillSwitchMode): Promise<KillSwitchPreview> {
  return apiJSON('/api/killswitch/mode', {
    method: 'POST',
    body: JSON.stringify({ mode }),
  })
}

export function generateVPSScript(opts: {
  server_host: string
  reality_sni: string
  vless_port: number
  hy2_port: number
  node_name: string
}): Promise<{ script: string; ssh_command: string }> {
  return apiJSON('/api/vps/script', {
    method: 'POST',
    body: JSON.stringify(opts),
  })
}

export function scanSameASNSNI(host: string): Promise<{ candidates: SNICandidate[] }> {
  return apiJSON('/api/vps/scan-sni', {
    method: 'POST',
    body: JSON.stringify({ host }),
  })
}

export function probeSSHHostKey(host: string, port = 22): Promise<{ fingerprint: string }> {
  return apiJSON('/api/vps/probe-hostkey', {
    method: 'POST',
    body: JSON.stringify({ host, port }),
  })
}

export function deployVPSOverSSH(payload: {
  host: string
  port: number
  user: string
  key_path?: string
  expected_fingerprint: string
  reality_sni: string
  vless_port: number
  hy2_port: number
  node_name: string
}): Promise<{ status: string; imported_nodes: number; log_tail: string }> {
  return apiJSON('/api/vps/deploy', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function maskIP(raw?: string): string {
  if (!raw) return '—'
  if (raw.includes('.')) {
    const parts = raw.split('.')
    if (parts.length === 4) return `${parts[0]}.•••.•••.${parts[3]}`
  }
  if (raw.includes(':')) {
    const parts = raw.split(':')
    const last = parts[parts.length - 1]
    if (!last) return `${parts[0]}:••••::`
    return `${parts[0]}:••••:••••:${last}`
  }
  return '•••.•••.•••.•••'
}

// --- Cages ---

export function createCage(payload: {
  id?: string
  update?: true
  program?: string
  preinstall_harnesses?: string[]
  args?: string[]
  login_args?: string[]
  image?: string
  name: string
  provider_name?: string
  vault_id: string
  runtime_mode?: CageRuntimeMode
  workspace_root?: string
  disable_telemetry?: boolean
  firewall_lock?: boolean
  badge_color?: string
  notes?: string
}): Promise<{ cage: AGYCageConfig; instructions: string; wrapper_error?: string }> {
  return apiJSON('/api/cages', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function createDualAGYPreset(payload?: {
  node_1_id?: string
  node_2_id?: string
  runtime_mode?: CageRuntimeMode
  workspace_root?: string
}): Promise<{ cages: AGYCageConfig[]; instructions: Record<string, string>; wrapper_error?: string }> {
  return apiJSON('/api/cages/preset-dual-agy', {
    method: 'POST',
    body: JSON.stringify(payload ?? {}),
  })
}

export function deleteCage(id: string): Promise<{ deleted: string }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function buildCageImage(): Promise<{ image: string; output: string }> {
  return apiJSON('/api/cages/build-image', { method: 'POST' })
}

export function startCage(id: string): Promise<{
  cage_id: string
  container_id: string
  wrapper_path: string
  wrapper_error?: string
}> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/start`, { method: 'POST' })
}

export function stopCage(id: string): Promise<{ stopped: string }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/stop`, { method: 'POST' })
}

export function verifyCage(id: string): Promise<{
  cage_id: string
  exit_ip: string
  firewall_locked: boolean
  direct_blocked: boolean
  isolated: boolean
}> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/verify`, { method: 'POST' })
}

export function installCageWrapper(id: string): Promise<{
  wrapper_path: string
  instructions: string
}> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/install-wrapper`, { method: 'POST' })
}

export function oneClickStartCage(id: string): Promise<{
  cage_id: string
  container_id: string
  vault_runtime: VaultRuntime
  wrapper_path: string
  wrapper_error?: string
  installed_harnesses?: string[]
  warning?: string
}> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/one-click-start`, { method: 'POST' })
}

export function updateCageMeta(
  id: string,
  payload: {
    folder_id?: string
    pinned?: boolean
    projects?: CageProject[]
    modules?: CageModules
    pinned_ports?: number[]
    blocked_hosts?: string[]
    idle_stop_minutes?: number
  },
): Promise<AGYCageConfig> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/meta`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function upsertCageFolder(folder: {
  id?: string
  name: string
  color?: string
}): Promise<{ folder: ProfileFolder; folders: ProfileFolder[] }> {
  return apiJSON('/api/cages/folders', {
    method: 'POST',
    body: JSON.stringify(folder),
  })
}

export function deleteCageFolder(id: string): Promise<{ deleted: string; folders: ProfileFolder[] }> {
  return apiJSON(`/api/cages/folders/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export function fetchCageMetrics(id: string): Promise<CageMetrics> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/metrics`)
}

export function openCagePort(
  id: string,
  guestPort: number,
  pin = false,
): Promise<{ guest_port: number; host_port: number; url: string }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/ports/open`, {
    method: 'POST',
    body: JSON.stringify({ guest_port: guestPort, pin }),
  })
}

export function closeCagePort(
  id: string,
  guestPort: number,
  unpin = false,
): Promise<{ closed: number }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/ports/close`, {
    method: 'POST',
    body: JSON.stringify({ guest_port: guestPort, unpin }),
  })
}

export function fetchCageQuarantine(id: string): Promise<{ items: QuarantineItem[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/quarantine`)
}

export function acceptCageQuarantine(
  id: string,
  projectName: string,
  relPath: string,
): Promise<{ items: QuarantineItem[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/quarantine/accept`, {
    method: 'POST',
    body: JSON.stringify({ project_name: projectName, rel_path: relPath }),
  })
}

export function revertCageQuarantine(
  id: string,
  projectName: string,
  relPath: string,
): Promise<{ items: QuarantineItem[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/quarantine/revert`, {
    method: 'POST',
    body: JSON.stringify({ project_name: projectName, rel_path: relPath }),
  })
}

export function probeCage(id: string): Promise<ProbeReport> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/probe`, { method: 'POST' })
}

export function fetchExternalApps(): Promise<{ apps: ExternalAppInfo[] }> {
  return apiJSON('/api/apps/external')
}

export function fetchCageT3Status(id: string): Promise<T3IntegrationStatus> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/t3`)
}

export function connectCageToT3(id: string, displayName?: string): Promise<T3IntegrationStatus> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/t3/connect`, {
    method: 'POST',
    body: JSON.stringify(displayName ? { display_name: displayName } : {}),
  })
}

export function disconnectCageFromT3(
  id: string,
): Promise<{ removed: boolean; status: T3IntegrationStatus }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/t3/connect`, { method: 'DELETE' })
}

export function openExternalApp(appId: string, projectPath = ''): Promise<{ opened: string }> {
  return apiJSON('/api/apps/open', {
    method: 'POST',
    body: JSON.stringify({ app_id: appId, project_path: projectPath }),
  })
}

export function revealInFinder(path: string): Promise<{ revealed: string }> {
  return apiJSON('/api/apps/reveal', {
    method: 'POST',
    body: JSON.stringify({ path }),
  })
}

// --- In-App Interactive PTY Terminal & Sign-In + OAuth Browser ---

export interface CageTerminalEvent {
  type: 'output' | 'link' | 'exit'
  data?: string
  url?: string
  host?: string
  exit_code?: number
  error?: string
}

export function startCageTerminal(
  id: string,
  opts?: { mode?: 'shell' | 'login'; cwd?: string; cols?: number; rows?: number },
): Promise<{ session_id: string; cage_id: string; mode: string }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/terminal/start`, {
    method: 'POST',
    body: JSON.stringify(opts ?? {}),
  })
}

export function streamCageTerminal(
  id: string,
  sessionId: string,
  onEvent: (ev: CageTerminalEvent) => void,
  onError?: (err: string) => void,
): () => void {
  const es = new EventSource(
    withTokenQuery(`/api/cages/${encodeURIComponent(id)}/terminal/${encodeURIComponent(sessionId)}/stream`),
  )
  let closed = false
  const close = () => {
    if (closed) return
    closed = true
    es.close()
  }
  const handle = (e: Event) => {
    if (closed) return
    try {
      const ev = JSON.parse((e as MessageEvent).data) as CageTerminalEvent
      if (ev.type === 'exit') close()
      onEvent(ev)
    } catch {
      /* ignore */
    }
  }
  es.addEventListener('output', handle)
  es.addEventListener('link', handle)
  es.addEventListener('exit', handle)
  es.onerror = () => {
    if (closed) return
    close()
    onError?.('Terminal stream closed')
  }
  return close
}

export function sendCageTerminalInput(id: string, sessionId: string, data: string): Promise<{ ok: boolean }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/terminal/${encodeURIComponent(sessionId)}/input`, {
    method: 'POST',
    body: JSON.stringify({ data }),
  })
}

export function resizeCageTerminal(
  id: string,
  sessionId: string,
  cols: number,
  rows: number,
): Promise<{ ok: boolean }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/terminal/${encodeURIComponent(sessionId)}/resize`, {
    method: 'POST',
    body: JSON.stringify({ cols, rows }),
  })
}

export function closeCageTerminal(id: string, sessionId: string): Promise<{ closed: string }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/terminal/${encodeURIComponent(sessionId)}/close`, {
    method: 'POST',
  })
}

export function openCageURL(id: string, url: string): Promise<{ opened: boolean }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/open-url`, {
    method: 'POST',
    body: JSON.stringify({ url }),
  })
}

// --- Safebox Request Journal & Host Blocker ---

export function fetchVaultJournal(
  vaultId: string,
): Promise<{ entries: JournalEntry[]; blocked_hosts: string[] }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(vaultId)}/journal`)
}

export function clearVaultJournal(vaultId: string): Promise<{ cleared: boolean }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(vaultId)}/journal/clear`, { method: 'POST' })
}

export function blockVaultHost(
  vaultId: string,
  host: string,
): Promise<{ blocked: string; blocked_hosts: string[] }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(vaultId)}/block-host`, {
    method: 'POST',
    body: JSON.stringify({ host }),
  })
}

export function unblockVaultHost(
  vaultId: string,
  host: string,
): Promise<{ unblocked: string; blocked_hosts: string[] }> {
  return apiJSON(`/api/vaults/${encodeURIComponent(vaultId)}/block-host?host=${encodeURIComponent(host)}`, {
    method: 'DELETE',
  })
}

// --- Wave 2: Encrypted Profile Vault + TOTP 2FA ---

export function fetchCageVault(id: string): Promise<{ items: VaultEntrySummary[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/vault`)
}

export function upsertCageVault(
  id: string,
  entry: {
    id?: string
    label: string
    url?: string
    username?: string
    password?: string
    totp_secret?: string
    notes?: string
  },
): Promise<{ entry: VaultEntrySummary; items: VaultEntrySummary[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/vault`, {
    method: 'POST',
    body: JSON.stringify(entry),
  })
}

export function deleteCageVault(id: string, entryId: string): Promise<{ deleted: string; items: VaultEntrySummary[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/vault/${encodeURIComponent(entryId)}`, {
    method: 'DELETE',
  })
}

export function revealCageVault(
  id: string,
  entryId: string,
  field: 'password' | 'totp_secret' | 'totp_code' | 'username' | 'notes',
): Promise<{ field: string; value: string }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/vault/${encodeURIComponent(entryId)}/reveal`, {
    method: 'POST',
    body: JSON.stringify({ field }),
  })
}

// --- Wave 2: AI CLI Harnesses ---

export function fetchCageHarnesses(id: string): Promise<{ harnesses: HarnessStatus[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/harnesses`)
}

export function installCageHarness(
  id: string,
  harnessId: string,
): Promise<{ installed: string; output: string; harnesses: HarnessStatus[] }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/harnesses/install`, {
    method: 'POST',
    body: JSON.stringify({ harness_id: harnessId }),
  })
}

// --- Wave 2: 1-Click Clone, Encrypted .vaultnet Bundles & Idle Snooze ---

export function cloneCage(
  id: string,
  opts?: { name?: string; vault_id?: string },
): Promise<{ cage: AGYCageConfig }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/clone`, {
    method: 'POST',
    body: JSON.stringify(opts ?? {}),
  })
}

export function exportCageBundle(
  id: string,
  passphrase: string,
): Promise<{ filename: string; bundle_base64: string; bytes: number }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/export-bundle`, {
    method: 'POST',
    body: JSON.stringify({ passphrase }),
  })
}

export function importCageBundle(payload: {
  bundle_base64: string
  passphrase: string
  vault_id?: string
  name?: string
}): Promise<{ cage: AGYCageConfig }> {
  return apiJSON('/api/cages/import-bundle', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function snoozeCageIdle(id: string, minutes = 30): Promise<{ cage_id: string; snoozed_until: string }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/idle/snooze`, {
    method: 'POST',
    body: JSON.stringify({ minutes }),
  })
}

export function touchCageIdle(id: string): Promise<{ cage_id: string; ok: boolean }> {
  return apiJSON(`/api/cages/${encodeURIComponent(id)}/idle/touch`, { method: 'POST' })
}

// --- Wave 2: Batch Channel Benchmark & Streaming SSE VPS Deploy ---

export function runBatchChannelTest(opts?: {
  node_ids?: string[]
  samples?: number
  concurrency?: number
}): Promise<{ items: ChannelBatchItem[]; samples: number }> {
  return apiJSON('/api/channeltest/batch', {
    method: 'POST',
    body: JSON.stringify(opts ?? {}),
  })
}

export async function streamDeployVPSOverSSH(
  payload: {
    host: string
    port: number
    user: string
    key_path?: string
    expected_fingerprint: string
    reality_sni: string
    vless_port: number
    hy2_port: number
    node_name: string
  },
  onLog: (line: string) => void,
): Promise<{ status: string; imported_nodes: number; log_tail: string }> {
  const tok = getSessionToken()
  const res = await fetch('/api/vps/deploy/stream', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(tok ? { 'X-VaultNet-Token': tok } : {}),
    },
    body: JSON.stringify(payload),
  })
  if (!res.ok || !res.body) {
    const errData = await res.json().catch(() => ({}))
    throw new Error(errData.error || `HTTP ${res.status}`)
  }

  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buf = ''
  let eventName = ''
  let finalResult: { status: string; imported_nodes: number; log_tail: string } | null = null

  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    buf += decoder.decode(value, { stream: true })
    let idx: number
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).replace(/\r$/, '')
      buf = buf.slice(idx + 1)
      if (line === '') {
        eventName = ''
        continue
      }
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim()
      } else if (line.startsWith('data:')) {
        const raw = line.slice(5).trim()
        try {
          const parsed = JSON.parse(raw)
          if (eventName === 'log' && typeof parsed.line === 'string') {
            onLog(parsed.line)
          } else if (eventName === 'error') {
            throw new Error(parsed.error || 'SSH deployment failed')
          } else if (eventName === 'done') {
            finalResult = parsed
          }
        } catch (e) {
          if (eventName === 'error') throw e
        }
      }
    }
  }
  if (!finalResult) {
    throw new Error('VPS deployment stream ended unexpectedly')
  }
  return finalResult
}
