import { useEffect, useState } from 'react'
import {
  CheckCircle2,
  Copy,
  Download,
  Fingerprint,
  Radar,
  Rocket,
} from 'lucide-react'
import {
  deployVPSOverSSH,
  fetchSSHConfigHosts,
  fetchSystemSingBoxConfig,
  fetchVaultShellScript,
  generateVPSScript,
  probeSSHHostKey,
  scanSameASNSNI,
  streamDeployVPSOverSSH,
} from '../api'
import type {
  AppStateResponse,
  SNICandidate,
  SSHConfigHost,
  SystemSingBoxResponse,
} from '../types'
import { DropdownSelect } from './primitives/DropdownSelect'
import { WindowToolbar } from './primitives/WindowToolbar'

interface Props {
  state: AppStateResponse
  onRefreshState: () => Promise<void>
}

export function SetupScriptsView({
  state,
  onRefreshState,
}: Props) {
  const [subTab, setSubTab] = useState<'vps' | 'configs'>('vps')
  const [showRawScript, setShowRawScript] = useState(false)

  // SSH VPS Deployer
  const [serverHost, setServerHost] = useState('')
  const [sshPort, setSshPort] = useState(22)
  const [sshUser, setSshUser] = useState('root')
  const [sshKeyPath, setSshKeyPath] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  const [realitySNI, setRealitySNI] = useState('www.cloudflare.com')
  const [vlessPort, setVlessPort] = useState(443)
  const [hy2Port, setHy2Port] = useState(8443)
  const [nodeName, setNodeName] = useState('VaultNet-VPS')

  const [sniCandidates, setSniCandidates] = useState<SNICandidate[]>([])
  const [sshHosts, setSshHosts] = useState<SSHConfigHost[]>([])
  const [vpsScript, setVpsScript] = useState('')
  const [sshCmd, setSshCmd] = useState('')
  const [deployLog, setDeployLog] = useState('')
  const [busyAction, setBusyAction] = useState('')

  // sing-box config & CLI recipes
  const [sbConfig, setSbConfig] = useState<SystemSingBoxResponse | null>(null)
  const [sbErr, setSbErr] = useState('')
  const [selectedVaultID, setSelectedVaultID] = useState(state.vaults[0]?.id ?? '')
  const [shellCmd, setShellCmd] = useState('')

  const [copiedKey, setCopiedKey] = useState('')
  const [banner, setBanner] = useState('')
  const [error, setError] = useState('')

  async function refreshVPSScript() {
    try {
      const res = await generateVPSScript({
        server_host: serverHost,
        reality_sni: realitySNI,
        vless_port: vlessPort,
        hy2_port: hy2Port,
        node_name: nodeName,
      })
      setVpsScript(res.script)
      setSshCmd(res.ssh_command)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to build VPS script')
    }
  }

  useEffect(() => {
    fetchSSHConfigHosts()
      .then((r) => setSshHosts(r.hosts || []))
      .catch(() => {})
  }, [])

  useEffect(() => {
    void refreshVPSScript()
    fetchSystemSingBoxConfig()
      .then((sb) => {
        setSbErr('')
        setSbConfig(sb)
      })
      .catch((e) => {
        setSbConfig(null)
        setSbErr(e instanceof Error ? e.message : 'Unable to generate sing-box config')
      })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    state.routing.mode,
    state.routing.active_node_id,
    state.routing.exit_hop_node_id,
    state.routing.tun_interface,
  ])

  useEffect(() => {
    const id = selectedVaultID || state.vaults[0]?.id
    if (!id) {
      setShellCmd('')
      return
    }
    setSelectedVaultID(id)
    fetchVaultShellScript(id)
      .then((r) => setShellCmd(r.command))
      .catch(() => setShellCmd(''))
  }, [selectedVaultID, state.vaults])

  async function handleScanSNI() {
    if (!serverHost.trim()) {
      setError('Enter your VPS IPv4 address first.')
      return
    }
    setBusyAction('sni')
    setError('')
    setBanner('')
    try {
      const res = await scanSameASNSNI(serverHost.trim())
      setSniCandidates(res.candidates || [])
      if (res.candidates?.length > 0) {
        setRealitySNI(res.candidates[0].domain)
        setBanner(`Selected Same-ASN TLS 1.3 domain: ${res.candidates[0].domain}`)
      } else {
        setBanner('No neighboring TLS 1.3 domains found in /24; keeping www.cloudflare.com.')
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'SNI scan failed')
    } finally {
      setBusyAction('')
    }
  }

  async function handleProbeHostKey() {
    if (!serverHost.trim()) {
      setError('Enter VPS IP or hostname first.')
      return
    }
    setBusyAction('fp')
    setError('')
    try {
      const res = await probeSSHHostKey(serverHost.trim(), sshPort)
      setFingerprint(res.fingerprint)
      setBanner(`Pinned SSH host key: ${res.fingerprint}`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Host key probe failed')
    } finally {
      setBusyAction('')
    }
  }

  async function handleDeploySSH() {
    setBusyAction('deploy')
    setError('')
    setBanner('')
    setDeployLog('')
    const payload = {
      host: serverHost.trim(),
      port: sshPort,
      user: sshUser.trim() || 'root',
      key_path: sshKeyPath.trim() || undefined,
      expected_fingerprint: fingerprint.trim(),
      reality_sni: realitySNI.trim() || 'www.cloudflare.com',
      vless_port: vlessPort,
      hy2_port: hy2Port,
      node_name: nodeName.trim() || 'VaultNet-VPS',
    }
    try {
      const res = await streamDeployVPSOverSSH(payload, (line) => {
        setDeployLog((prev) => (prev ? `${prev}\n${line}` : line))
      }).catch(() => deployVPSOverSSH(payload))
      if (res.log_tail) {
        setDeployLog(res.log_tail)
      }
      setBanner(
        `Deployed VPS and imported ${res.imported_nodes} node(s) (VLESS-REALITY + Hysteria2).`,
      )
      await onRefreshState()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'SSH deployment failed')
    } finally {
      setBusyAction('')
    }
  }

  async function copy(key: string, text: string) {
    await navigator.clipboard.writeText(text)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(''), 1500)
  }

  function downloadScript() {
    const blob = new Blob([vpsScript], { type: 'text/x-shellscript' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'vaultnet-vps-setup.sh'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <>
      <WindowToolbar
        title="VPS & Tools"
        center={
          <div className="segmented" role="tablist" aria-label="Tools sections">
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'vps'}
              className={subTab === 'vps' ? 'active' : ''}
              onClick={() => setSubTab('vps')}
            >
              Stealth VPS
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === 'configs'}
              className={subTab === 'configs' ? 'active' : ''}
              onClick={() => setSubTab('configs')}
            >
              Configs &amp; CLI
            </button>
          </div>
        }
      />

      <div className="canvas-body canvas-form">
        {error && <div className="notice notice-bad">{error}</div>}
        {banner && <div className="notice notice-ok">{banner}</div>}

        {subTab === 'vps' && (
          <>
            {sshHosts.length > 0 && (
              <div style={{ marginBottom: 14 }}>
                <div className="field-label">Hosts from ~/.ssh/config</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {sshHosts.map((h) => (
                    <button
                      key={h.alias}
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        setServerHost(h.hostname)
                        setSshUser(h.user)
                        setSshPort(h.port)
                        if (h.identity_file) setSshKeyPath(h.identity_file)
                        setNodeName(`VPS-${h.alias}`)
                      }}
                    >
                      {h.alias}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="card" style={{ padding: 16 }}>
              <div className="grid-2" style={{ marginBottom: 12 }}>
                <div>
                  <label className="field-label">Server IPv4 / Hostname</label>
                  <input
                    className="input mono"
                    value={serverHost}
                    onChange={(e) => setServerHost(e.target.value)}
                    placeholder="203.0.113.10"
                  />
                </div>
                <div>
                  <label className="field-label">SSH User &amp; Port</label>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 80px', gap: 6 }}>
                    <input
                      className="input mono"
                      value={sshUser}
                      onChange={(e) => setSshUser(e.target.value)}
                    />
                    <input
                      className="input mono"
                      type="number"
                      value={sshPort}
                      onChange={(e) => setSshPort(Number(e.target.value))}
                    />
                  </div>
                </div>
                <div>
                  <label className="field-label">SSH Key Path (Optional)</label>
                  <input
                    className="input mono"
                    value={sshKeyPath}
                    onChange={(e) => setSshKeyPath(e.target.value)}
                    placeholder="~/.ssh/id_ed25519"
                  />
                </div>
                <div>
                  <label className="field-label">REALITY Mask Domain (SNI)</label>
                  <input
                    className="input mono"
                    value={realitySNI}
                    onChange={(e) => setRealitySNI(e.target.value)}
                  />
                </div>
                <div>
                  <label className="field-label">VLESS TCP / Hysteria2 UDP Ports</label>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
                    <input
                      className="input mono"
                      type="number"
                      value={vlessPort}
                      onChange={(e) => setVlessPort(Number(e.target.value))}
                    />
                    <input
                      className="input mono"
                      type="number"
                      value={hy2Port}
                      onChange={(e) => setHy2Port(Number(e.target.value))}
                    />
                  </div>
                </div>
                <div>
                  <label className="field-label">Node Label</label>
                  <input
                    className="input"
                    value={nodeName}
                    onChange={(e) => setNodeName(e.target.value)}
                  />
                </div>
              </div>

              <div style={{ paddingTop: 12, borderTop: '1px solid var(--border)', display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div>
                  <label className="field-label">Pinned SSH Host Key Fingerprint</label>
                  <input
                    className="input mono"
                    value={fingerprint}
                    onChange={(e) => setFingerprint(e.target.value)}
                    placeholder="SHA256:... (click Probe Host Key first)"
                  />
                </div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn"
                      onClick={handleScanSNI}
                      disabled={busyAction !== ''}
                    >
                      <Radar size={13} /> {busyAction === 'sni' ? 'Scanning…' : 'Scan Same-ASN SNI'}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={handleProbeHostKey}
                      disabled={busyAction !== ''}
                    >
                      <Fingerprint size={13} /> {busyAction === 'fp' ? 'Probing…' : 'Probe Host Key'}
                    </button>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={handleDeploySSH}
                    disabled={busyAction !== '' || !serverHost.trim() || !fingerprint.trim()}
                  >
                    <Rocket size={13} /> {busyAction === 'deploy' ? 'Deploying…' : 'Deploy Over SSH'}
                  </button>
                </div>
              </div>

              {sniCandidates.length > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
                  {sniCandidates.map((c) => (
                    <button
                      key={c.domain}
                      type="button"
                      className={`btn-sm ${realitySNI === c.domain ? 'btn-primary' : ''}`}
                      onClick={() => setRealitySNI(c.domain)}
                    >
                      {c.domain} ({c.rtt_ms} ms)
                    </button>
                  ))}
                </div>
              )}

              {deployLog && (
                <pre className="code-block" style={{ marginTop: 12 }}>
                  {deployLog}
                </pre>
              )}

              <div className="cmd-row" style={{ marginTop: 12 }}>
                <div className="cmd-text">{sshCmd}</div>
                <button
                  type="button"
                  className="btn-sm"
                  onClick={() => copy('ssh', sshCmd)}
                >
                  <Copy size={12} /> {copiedKey === 'ssh' ? 'Copied' : 'Copy'}
                </button>
                <button type="button" className="btn-sm" onClick={downloadScript}>
                  <Download size={12} /> .sh
                </button>
                <button
                  type="button"
                  className="btn-sm"
                  onClick={() => setShowRawScript((v) => !v)}
                >
                  {showRawScript ? 'Hide Script' : 'Inspect Script'}
                </button>
              </div>

              {showRawScript && (
                <pre className="code-block" style={{ marginTop: 10 }}>
                  {vpsScript}
                </pre>
              )}
            </div>
          </>
        )}

        {subTab === 'configs' && (
          <>
            <div className="section-header">
              <h2 className="section-title">Terminal &amp; CLI Commands</h2>
              {state.vaults.length > 0 && (
                <DropdownSelect
                  size="sm"
                  style={{ width: 220 }}
                  ariaLabel="Safebox for shell script"
                  value={selectedVaultID}
                  options={state.vaults.map((v) => ({
                    value: v.id,
                    label: v.name,
                    meta: `:${v.listen_port}`,
                  }))}
                  onChange={setSelectedVaultID}
                />
              )}
            </div>

            <div className="card" style={{ padding: 14, display: 'grid', gap: 8 }}>
              {shellCmd && (
                <div className="cmd-row">
                  <span className="tag tag-blue">zsh</span>
                  <div className="cmd-text">{shellCmd}</div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => copy('shell', shellCmd)}
                  >
                    <Copy size={12} /> {copiedKey === 'shell' ? 'Copied' : 'Copy'}
                  </button>
                </div>
              )}

              {[
                { k: 'cli-claude', label: 'Claude', cmd: './vaultnet claude --account claude-main' },
                { k: 'cli-scan', label: 'Check', cmd: './vaultnet scan --hide-ip' },
                { k: 'cli-bench', label: 'Bench', cmd: './vaultnet bench --samples 32 --speed' },
              ].map((row) => (
                <div key={row.k} className="cmd-row">
                  <span className="tag tag-neutral" style={{ minWidth: 58, justifyContent: 'center' }}>
                    {row.label}
                  </span>
                  <div className="cmd-text">{row.cmd}</div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => copy(row.k, row.cmd)}
                  >
                    <Copy size={12} /> {copiedKey === row.k ? 'Copied' : 'Copy'}
                  </button>
                </div>
              ))}
            </div>

            <div className="section-header">
              <h2 className="section-title">Compiled sing-box Configuration</h2>
              {sbConfig?.enabled && (
                <span className={`tag ${sbConfig.validated ? 'tag-ok' : 'tag-warn'}`}>
                  <CheckCircle2 size={11} />
                  {sbConfig.validated ? 'Validated' : 'Pending'}
                </span>
              )}
            </div>

            <div className="card" style={{ padding: 14 }}>
              {sbErr ? (
                <div style={{ color: 'var(--vn-text-2)' }}>{sbErr}</div>
              ) : sbConfig && !sbConfig.enabled ? (
                <div style={{ color: 'var(--vn-text-2)' }}>{sbConfig.message}</div>
              ) : sbConfig ? (
                <>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 8 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => copy('sb-json', sbConfig.config_json || '')}
                    >
                      <Copy size={12} /> {copiedKey === 'sb-json' ? 'Copied' : 'Copy JSON'}
                    </button>
                  </div>
                  <pre className="code-block">{sbConfig.config_json}</pre>
                </>
              ) : null}
            </div>
          </>
        )}
      </div>
    </>
  )
}
