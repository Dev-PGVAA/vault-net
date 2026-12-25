export type GateState =
  | 'LOCKED_IDLE'
  | 'ARMING_VERIFYING'
  | 'ACTIVE_GUARDED'
  | 'DEGRADED_HOLD'
  | 'FROZEN_PAUSED'

export type SwitchVisualState = 'disarmed' | 'arming' | 'protected' | 'holding' | 'tripped'
export type RoutingMode = 'smart_split' | 'selective_vpn' | 'full_tunnel' | 'proxy_only'
export type TransitStrategy = 'urltest' | 'fallback'

export interface ProxyNode {
  id: string
  name: string
  protocol:
    | 'vless'
    | 'hysteria2'
    | 'trojan'
    | 'vmess'
    | 'shadowsocks'
    | 'tuic'
    | 'wireguard'
    | 'socks5'
    | 'http'
    | 'ssh'
  server: string
  port: number
  sni?: string
  transport?: string
  xhttp_mode?: string
  has_reality: boolean
  has_auth: boolean
  country?: string
  source?: string
  subscription_id?: string
  underlying_proxy?: string
  last_latency_ms?: number
  created_at: string
  stripped_directs?: number
}

export interface SkippedItem {
  name: string
  reason: string
}

export interface ImportAudit {
  source: string
  imported_count: number
  stripped_directs: number
  placeholders_skipped: number
  skipped?: SkippedItem[]
}

export interface LocalClientSource {
  id: string
  app_name: string
  profile_name: string
  config_path: string
  format: string
  estimated_nodes: number
  encrypted: boolean
  warning?: string
}

export interface Subscription {
  id: string
  name: string
  url: string
  host_hint?: string
  auto_update?: boolean
  update_hours?: number
  smart_enabled?: boolean
  smart_strategy?: 'lowest_latency' | 'failover' | string
  include_filter?: string
  exclude_filter?: string
  auto_ping_on_sync?: boolean
  auto_select_best?: boolean
  via_proxy?: boolean
  best_node_id?: string
  best_node_name?: string
  best_latency_ms?: number
  node_count: number
  has_userinfo?: boolean
  upload_bytes?: number
  download_bytes?: number
  total_bytes?: number
  expire_unix?: number
  quota_note?: string
  support_url?: string
  last_updated_at?: string
  last_error?: string
  last_audit?: ImportAudit
  created_at: string
}

export interface PingNodeDetail {
  ms: number
  reachable: boolean
  method: 'tcp' | 'icmp' | 'proxy' | string
  error?: string
}

export interface ExitAnchor {
  policy: 'static' | 'dynamic:city' | 'dynamic:region' | 'dynamic:country' | 'dynamic:any'
  expected_ip?: string
  country?: string
  locked_at?: string
}

export interface VaultConfig {
  id: string
  name: string
  account_label?: string
  badge_color: string
  country_code: string
  timezone: string
  auto_sync_tz: boolean
  locale: string
  listen_port: number
  sidecar_port: number
  node_id: string
  transit_node_ids?: string[]
  transit_strategy?: TransitStrategy
  exit_hop_node_id?: string
  physical_nic?: string
  tls_split: boolean
  allow_ipv6?: boolean
  anchor: ExitAnchor
  profile_dir: string
  disposable?: boolean
  claude_config_dir?: string
  custom_remote_doh?: string
  target_apps?: string[]
  created_at: string
}

export interface VaultRuntime {
  vault_id: string
  state: GateState
  exit_ip?: string
  exit_country?: string
  active_transit?: string
  lease_expires?: string
  lease_secs_left: number
  active_conns: number
  held_conns: number
  blocked_conns: number
  sidecar_pid?: number
  last_error?: string
  last_check_at?: string
}

export interface AccountProfile {
  id: string
  name: string
  provider: string
  vault_id: string
  config_dir: string
  login_url?: string
  notes?: string
  created_at: string
}

export interface DNSConfig {
  tunnel_direct_queries?: boolean
  bootstrap_servers: string[]
  remote_doh: string
  backup_dohs: string[]
  strategy: string
  fake_ip: boolean
  block_dot_853: boolean
  blocked_domains: string[]
  static_hosts: Record<string, string>
}

export interface CustomRouteRule {
  id: string
  name: string
  enabled: boolean
  match_type:
    | 'domain_suffix'
    | 'domain'
    | 'domain_keyword'
    | 'ip_cidr'
    | 'process_name'
    | 'process_path'
    | 'port'
    | 'protocol'
  value: string
  outbound: 'proxy' | 'direct' | 'block'
}

export interface RouteSimulationResult {
  query: string
  process_name?: string
  matched_rule: string
  outbound: 'proxy' | 'direct' | 'block'
  dns_server: string
  explanation: string
}

export interface RoutingConfig {
  mode: RoutingMode
  active_node_id?: string
  transit_node_ids?: string[]
  transit_strategy?: TransitStrategy
  exit_hop_node_id?: string
  tun_interface: string
  strict_route?: boolean
  physical_nic?: string
  remote_doh: string
  backup_dohs?: string[]
  dns?: DNSConfig
  rule_packs?: Record<string, boolean>
  custom_rules?: CustomRouteRule[]
  proxy_domains: string[]
  direct_domains: string[]
}

export interface SystemRuntime {
  tun_running: boolean
  tun_pid?: number
  tun_interface: string
  tun_last_error?: string
  conflicting_vpn?: string
  pf_enabled: boolean
  pf_orphan_detected: boolean
  pf_rule_count: number
  pf_cidr_count: number
  last_wake_at?: string
}

export interface VectorCheckResult {
  index: number
  id: string
  title: string
  status: 'pass' | 'warn' | 'fail'
  detail: string
  duration_ms: number
}

export interface SelfCheckReport {
  schema: string
  vault_id: string
  vault_name: string
  completed_at: string
  duration_ms: number
  passed_count: number
  total_count: number
  all_passed: boolean
  exit_ip?: string
  exit_country?: string
  vectors: VectorCheckResult[]
}

export interface DesktopAppCandidate {
  id: string
  name: string
  path: string
}

export interface SSHConfigHost {
  alias: string
  hostname: string
  user: string
  port: number
  identity_file?: string
}

export type KillSwitchMode = 'strict' | 'targeted'

export interface KillSwitchConfig {
  enabled: boolean
  mode?: KillSwitchMode
  anchor_name: string
  tun_interface: string
  targets: string[]
  auto_rollback: boolean
  protected_ranges: number
}

export interface ServiceProbeResult {
  key: string
  name: string
  host: string
  vendor: string
  category: 'ai' | 'google' | 'control_ru'
  endpoint: string
  probe_type?: string
  doh_resolver_ip?: string
  edns_subnet?: string
  ip?: string
  ip_version?: number
  country?: string
  colo?: string
  allowed?: boolean | null
  http_status?: number
  rtt_ms: number
  error?: string
  is_direct_signal?: boolean
}

export interface MultiIPDiagnosis {
  unique_ips: string[]
  unique_count: number
  cause: 'none' | 'direct_leak' | 'warp_cf_split' | 'multi_exit_pool' | 'ipv4_ipv6_split'
  summary_simple: string
  summary_tech: string
  ip_groups: Record<string, string[]>
  recommendation?: string
}

export interface ScanFinding {
  id: string
  category: string
  severity: 'ok' | 'info' | 'warn' | 'bad'
  penalty: number
  title_simple: string
  detail_simple: string
  title_tech: string
  detail_tech: string
  action_hint?: string
}

export interface IPProviderObservation {
  provider: string
  status: string
  country?: string
  timezone?: string
  asn?: string
  org?: string
  risk_score?: number
  is_hosting?: boolean
  is_vpn?: boolean
  is_proxy?: boolean
  is_tor?: boolean
  is_abuser?: boolean
  error?: string
}

export interface IPIntel {
  ip: string
  country?: string
  country_name?: string
  region?: string
  city?: string
  timezone?: string
  asn?: string
  org?: string
  is_hosting: boolean
  is_vpn: boolean
  is_proxy: boolean
  is_tor: boolean
  is_abuser: boolean
  risk_score?: number
  known_flags?: string[]
  geo_source?: string
  source: string
  country_mismatch?: boolean
  timezone_mismatch?: boolean
  observed_countries?: string[]
  observed_timezones?: string[]
  providers?: IPProviderObservation[]
  error?: string
}

export interface JournalEntry {
  seq: number
  timestamp: string
  protocol: string
  host: string
  port: number
  allowed: boolean
  reason?: string
}

export interface LeakCheckSummary {
  ipv6_reachable: boolean
  ipv6_address?: string
  dns_checked?: boolean
  dns_resolver_ip?: string
  dns_country?: string
  dns_org?: string
  dns_anycast?: boolean
  dns_leak_suspected: boolean
  webrtc_checked?: boolean
  webrtc_blocked?: boolean
  webrtc_ip?: string
  webrtc_country?: string
  clock_drift_ms: number
  clock_checked: boolean
  local_timezone: string
  local_locale: string
  expected_timezone?: string
  timezone_match?: boolean | null
  anchor_matched?: boolean | null
  anchor_expected_ip?: string
  fail_closed_passed?: boolean | null
}

export interface ScanReport {
  method_version?: number
  id: string
  target: string
  target_label: string
  proxy_url?: string
  started_at: string
  completed_at: string
  duration_ms: number
  score: number
  grade: 'ok' | 'warn' | 'bad'
  primary_ip?: string
  primary_country?: string
  services: ServiceProbeResult[]
  multi_ip: MultiIPDiagnosis
  ip_intel: Record<string, IPIntel>
  leaks: LeakCheckSummary
  findings: ScanFinding[]
  limitations: string[]
}

export function scanScore(report?: ScanReport | null): number | undefined {
  return report?.method_version === 2 ? report.score : undefined
}

export function scanIsPartial(report?: ScanReport | null): boolean {
  if (report?.method_version !== 2) return false
  return !report.primary_country || !report.leaks.clock_checked ||
    (report.ip_intel?.[report.primary_ip ?? '']?.known_flags?.length ?? 0) < 5 ||
    report.services.some((service) => service.error || (service.probe_type === 'cf_trace' && !service.ip))
}

export interface ScanCompareReport {
  host: ScanReport
  safebox: ScanReport
  ips_isolated: boolean
  summary: string
}

export interface ChannelStageTiming {
  dns_ms: number
  tcp_ms: number
  tls_ms: number
  ttfb_ms: number
  total_ms: number
  tls_version?: string
  failure_code?: string
  error?: string
}

export interface ChannelSample {
  seq: number
  rtt_ms: number
  ok: boolean
  error?: string
}

export interface SpeedPoint {
  phase: 'download' | 'upload'
  elapsed_ms: number
  mbps: number
  bytes: number
}

export interface ChannelTestReport {
  id: string
  target: string
  target_label: string
  started_at: string
  completed_at: string
  duration_ms: number
  exit_ip?: string
  exit_country?: string
  stages: ChannelStageTiming
  samples: ChannelSample[]
  min_rtt_ms?: number
  avg_rtt_ms?: number
  median_rtt_ms: number
  p95_rtt_ms: number
  max_rtt_ms?: number
  jitter_ms: number
  loss_pct: number
  download_mbps?: number
  upload_mbps?: number
  download_bytes?: number
  download_ms?: number
  upload_bytes?: number
  upload_ms?: number
  speed_samples?: SpeedPoint[]
  speed_tested: boolean
  speed_error?: string
  pq_tls_ok: boolean
  pq_tls_error?: string
  sse_stream_ok: boolean
  sse_stream_ms: number
  sse_stream_error?: string
  recommend_tls_split: boolean
  verdict: 'ok' | 'warn' | 'bad'
  summary_simple: string
  summary_tech: string
}

export interface SNICandidate {
  ip: string
  domain: string
  tls_version: string
  alpn: string
  rtt_ms: number
}

export interface BrowserCandidate {
  name: string
  path: string
}

export interface EnvironmentInfo {
  sing_box_path: string
  sing_box_version: string
  xray_path?: string
  xray_version?: string
  helper_installed?: boolean
  helper_version?: string
  physical_nic: string
  browsers: BrowserCandidate[]
  desktop_apps?: DesktopAppCandidate[]
  data_dir: string
}

export interface AppPreferences {
  launch_at_login: boolean
  auto_connect_on_start: boolean
  disconnect_on_quit: boolean
  auto_arm_kill_switch: boolean
  sync_app_timezone: boolean
  auto_heal_keys: boolean
  auto_sync_subs: boolean
  default_sub_hours: number
  scan_timeout_sec: number
  default_bench_probes: number
  default_bench_speed: boolean
  default_anchor_policy: string
  default_tls_split: boolean
  poll_interval_sec: number
  default_start_tab: string
}

export type CageRuntimeMode = 'container' | 'native'

export interface ProfileFolder {
  id: string
  name: string
  color?: string
}

export interface CageProject {
  name: string
  host_path: string
  guest_path: string
  ignore?: string[]
}

export interface CageModules {
  agents: boolean
  browser: boolean
  vault: boolean
  device: boolean
  journal: boolean
}

export interface VaultEntrySummary {
  id: string
  cage_id: string
  label: string
  url?: string
  username?: string
  has_password: boolean
  has_totp: boolean
  totp_code?: string
  totp_remaining_secs?: number
  notes?: string
  created_at: string
  updated_at: string
}

export interface VaultCageSummary {
  item_count: number
  totp_count: number
}

export interface HarnessStatus {
  id: string
  name: string
  binary: string
  description: string
  install_hint: string
  installed: boolean
  version?: string
  path?: string
}

export interface CageIdleStatus {
  cage_id: string
  enabled: boolean
  state: 'active' | 'idle' | 'grace' | 'stopped' | string
  idle_secs: number
  timeout_secs: number
  grace_secs_left?: number
  snoozed_until?: string
  last_activity_at: string
}

export interface ChannelBatchItem {
  node_id: string
  node_name: string
  protocol: string
  country?: string
  report?: ChannelTestReport
  error?: string
}

export interface CagePort {
  guest_port: number
  host_port?: number
  process?: string
  listening: boolean
  pinned?: boolean
}

export interface CageMetrics {
  cage_id: string
  running: boolean
  cpu_percent: number
  cpu_cores: number
  mem_used_bytes: number
  mem_limit_bytes: number
  disk_used_bytes: number
  disk_limit_bytes?: number
  pids?: number
  uptime_secs?: number
  ports?: CagePort[]
  measured_at: string
}

export interface QuarantineItem {
  project_name: string
  rel_path: string
  category: 'review' | 'host_only' | 'never' | string
  status: 'added' | 'modified' | 'deleted' | string
  diff?: string
}

export interface ProbeFinding {
  kind: string
  detail: string
}

export interface ProbeReport {
  cage_id: string
  ok: boolean
  markers_checked: number
  facts: Record<string, string>
  findings?: ProbeFinding[]
  checked_at: string
}

export interface ExternalAppInfo {
  id: string
  title: string
  kind: 'editor' | 'manager' | string
  installed: boolean
  path?: string
  scheme?: string
}

export interface T3IntegrationStatus {
  supported: boolean
  driver?: 'antigravity' | 'codex' | 'claudeAgent' | 'opencode' | string
  t3_detected: boolean
  t3_installed: boolean
  connected: boolean
  instance_id?: string
  display_name?: string
  binary_path: string
  wrapper_path: string
  home_path?: string
  auth_ready: boolean
  token_linked: boolean
  settings_path?: string
  unsupported_hint?: string
}

export interface AGYCageConfig {
  id: string
  name: string
  folder_id?: string
  pinned?: boolean
  provider_name: string
  vault_id: string
  runtime_mode: CageRuntimeMode
  program?: string
  preinstall_harnesses?: string[]
  args?: string[] | null
  login_args?: string[] | null
  image: string
  container_name: string
  workspace_root: string
  projects?: CageProject[]
  modules?: CageModules
  pinned_ports?: number[]
  blocked_hosts?: string[]
  idle_stop_minutes?: number
  home_dir: string
  machine_id: string
  hostname: string
  wrapper_path: string
  disable_telemetry: boolean
  firewall_lock: boolean
  badge_color: string
  notes?: string
  created_at: string
}

export interface AGYCageStatus {
  cage_id: string
  runtime_mode: CageRuntimeMode
  running: boolean
  container_state: string
  container_id?: string
  wrapper_installed: boolean
  wrapper_path: string
  gate_state: GateState
  exit_ip?: string
  exit_country?: string
  timezone?: string
  firewall_locked: boolean
  uptime_secs?: number
  last_verified_ip?: string
  last_error?: string
}

export interface ContainerEngineInfo {
  docker_available: boolean
  orbstack_running: boolean
  image_built: boolean
  image_name: string
  arch?: string
  version?: string
  error?: string
}

export interface AppStateResponse {
  preferences?: AppPreferences
  nodes: ProxyNode[]
  subscriptions: Subscription[]
  vaults: VaultConfig[]
  cages?: AGYCageConfig[]
  cage_folders?: ProfileFolder[]
  cage_statuses?: Record<string, AGYCageStatus>
  idle_statuses?: Record<string, CageIdleStatus>
  vault_counts?: Record<string, VaultCageSummary>
  container_engine?: ContainerEngineInfo
  accounts: AccountProfile[]
  runtimes: Record<string, VaultRuntime>
  routing: RoutingConfig
  kill_switch: KillSwitchConfig
  system?: SystemRuntime
  last_scans: ScanReport[]
  last_channels: ChannelTestReport[]
  environment: EnvironmentInfo
}

export interface KillSwitchPreview {
  mode?: KillSwitchMode
  anchor_name: string
  tun_interface: string
  table_file: string
  anchor_file: string
  prefix_count: number
  allowed_vpn_ips?: string[]
  anchor_content: string
  enable_command: string
  disable_command: string
  status_command: string
  safety_notes: string[]
}

export interface SystemSingBoxResponse {
  enabled: boolean
  message?: string
  config_path?: string
  config_json?: string
  validated?: boolean
  validation_err?: string
  run_command?: string
}

export interface ScanProgressEvent {
  stage: 'service' | 'intel' | 'leaks' | 'done'
  done: number
  total: number
  message: string
  service?: ServiceProbeResult
}

export interface ChannelProgressEvent {
  stage: 'stages' | 'burst' | 'pq_tls' | 'sse' | 'speed' | 'done'
  done: number
  total: number
  message: string
  sample?: ChannelSample
  speed_point?: SpeedPoint
  download_mbps?: number
  upload_mbps?: number
}
