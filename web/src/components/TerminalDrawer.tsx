import { useEffect, useRef, useState } from 'react'
import {
  ArrowUpRight,
  Maximize2,
  Minimize2,
  Plus,
  SquareTerminal,
  X,
} from 'lucide-react'
import { Terminal } from '@xterm/xterm'
import { WebLinksAddon } from '@xterm/addon-web-links'
import '@xterm/xterm/css/xterm.css'
import {
  closeCageTerminal,
  openCageURL,
  resizeCageTerminal,
  sendCageTerminalInput,
  startCageTerminal,
  streamCageTerminal,
} from '../api'

export interface TerminalTabSpec {
  key: string
  title: string
  cwd?: string
  mode: 'shell' | 'login'
}

interface Props {
  cageId: string
  cageName: string
  open: boolean
  tabs: TerminalTabSpec[]
  activeKey: string
  onSelectTab: (key: string) => void
  onNewTab: (cwd?: string) => void
  onCloseTab: (key: string) => void
  onHide: () => void
}

function TerminalPane({
  cageId,
  tab,
  visible,
}: {
  cageId: string
  tab: TerminalTabSpec
  visible: boolean
}) {
  const hostRef = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)
  const sessionRef = useRef<string>('')
  const [status, setStatus] = useState<'starting' | 'running' | 'exited' | 'error'>('starting')
  const [errMsg, setErrMsg] = useState('')
  const [detectedLink, setDetectedLink] = useState<{ url: string; host: string } | null>(null)
  const [openingLink, setOpeningLink] = useState(false)

  useEffect(() => {
    const el = hostRef.current
    if (!el) return

    let disposed = false
    let stopStream: (() => void) | null = null
    let inputChain = Promise.resolve()
    let resizeTimer: number | null = null

    const term = new Terminal({
      cols: 100,
      rows: 22,
      convertEol: false,
      scrollback: 2000,
      cursorBlink: true,
      fontSize: 12.5,
      lineHeight: 1.35,
      fontFamily: '"JetBrains Mono Variable", ui-monospace, SFMono-Regular, Menlo, monospace',
      theme: {
        background: '#0c0c0d',
        foreground: '#ededed',
        cursor: '#22c55e',
        selectionBackground: 'rgba(255,255,255,0.18)',
      },
    })
    termRef.current = term

    term.loadAddon(
      new WebLinksAddon((_event, uri) => {
        if (uri.startsWith('https://')) {
          try {
            const u = new URL(uri)
            setDetectedLink({ url: uri, host: u.host })
          } catch {
            /* ignore */
          }
        }
      }),
    )
    term.open(el)

    const fitAndResize = () => {
      if (!hostRef.current || !termRef.current) return
      const rect = hostRef.current.getBoundingClientRect()
      if (rect.width < 120 || rect.height < 60) return
      const cols = Math.max(40, Math.floor((rect.width - 20) / 7.6))
      const rows = Math.max(8, Math.floor((rect.height - 12) / 17.5))
      if (term.cols !== cols || term.rows !== rows) {
        term.resize(cols, rows)
        if (sessionRef.current) {
          if (resizeTimer !== null) window.clearTimeout(resizeTimer)
          const sid = sessionRef.current
          resizeTimer = window.setTimeout(() => {
            resizeTimer = null
            if (!disposed && sessionRef.current === sid) {
              void resizeCageTerminal(cageId, sid, cols, rows).catch(() => {})
            }
          }, 120)
        }
      }
    }

    const ro = new ResizeObserver(() => fitAndResize())
    ro.observe(el)

    term.onData((data) => {
      const sid = sessionRef.current
      if (!sid || disposed) return
      inputChain = inputChain.then(async () => {
        try {
          await sendCageTerminalInput(cageId, sid, data)
        } catch {
          /* ignore */
        }
      })
    })

    void (async () => {
      try {
        fitAndResize()
        const started = await startCageTerminal(cageId, {
          mode: tab.mode,
          cwd: tab.cwd,
          cols: term.cols,
          rows: term.rows,
        })
        if (disposed) {
          void closeCageTerminal(cageId, started.session_id).catch(() => {})
          return
        }
        sessionRef.current = started.session_id
        setStatus('running')
        stopStream = streamCageTerminal(
          cageId,
          started.session_id,
          (ev) => {
            if (disposed) return
            if (ev.type === 'output' && ev.data) {
              term.write(ev.data)
            } else if (ev.type === 'link' && ev.url) {
              setDetectedLink({ url: ev.url, host: ev.host || ev.url })
            } else if (ev.type === 'exit') {
              setStatus('exited')
              term.write(`\r\n\x1b[90m[process exited with code ${ev.exit_code ?? 0}]\x1b[0m\r\n`)
            }
          },
          () => {
            if (!disposed) {
              setStatus((cur) => (cur === 'running' ? 'exited' : cur))
            }
          },
        )
      } catch (err) {
        if (!disposed) {
          setStatus('error')
          setErrMsg(err instanceof Error ? err.message : 'Unable to start terminal')
        }
      }
    })()

    return () => {
      disposed = true
      if (resizeTimer !== null) window.clearTimeout(resizeTimer)
      ro.disconnect()
      stopStream?.()
      const sid = sessionRef.current
      sessionRef.current = ''
      if (sid) void closeCageTerminal(cageId, sid).catch(() => {})
      term.dispose()
      termRef.current = null
    }
  }, [cageId, tab.key, tab.cwd, tab.mode])

  useEffect(() => {
    if (visible && termRef.current) {
      const id = window.setTimeout(() => termRef.current?.focus(), 30)
      return () => window.clearTimeout(id)
    }
  }, [visible])

  async function handleOpenLink() {
    if (!detectedLink || openingLink) return
    setOpeningLink(true)
    try {
      await openCageURL(cageId, detectedLink.url)
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Unable to open browser')
    } finally {
      setOpeningLink(false)
    }
  }

  return (
    <div className={`ws-term-pane ${visible ? '' : 'is-hidden'}`}>
      {detectedLink && (
        <div className="ws-term-linkbar">
          <span className="ws-term-linkbar-text">
            Sign-in link detected: <code className="mono">{detectedLink.host}</code>
          </span>
          <div className="ws-row-actions">
            <button
              type="button"
              className="ws-btn ws-btn-accent ws-btn-xs"
              disabled={openingLink}
              onClick={() => void handleOpenLink()}
            >
              <ArrowUpRight size={12} />
              {openingLink ? 'Opening…' : 'Open in Isolated Browser'}
            </button>
            <button
              type="button"
              className="ws-icon-btn"
              aria-label="Dismiss link"
              onClick={() => setDetectedLink(null)}
            >
              <X size={12} />
            </button>
          </div>
        </div>
      )}
      {status === 'error' && errMsg && (
        <div className="ws-alert ws-alert-bad" style={{ margin: '8px 12px' }}>
          {errMsg}
        </div>
      )}
      <div className="ws-term-host" ref={hostRef} data-selectable />
    </div>
  )
}

export function TerminalDrawer({
  cageId,
  cageName,
  open,
  tabs,
  activeKey,
  onSelectTab,
  onNewTab,
  onCloseTab,
  onHide,
}: Props) {
  const [height, setHeight] = useState(270)
  const [maximized, setMaximized] = useState(false)
  const dragRef = useRef<{ startY: number; startH: number } | null>(null)

  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      if (!dragRef.current) return
      const next = Math.max(160, Math.min(620, dragRef.current.startH + (dragRef.current.startY - e.clientY)))
      setHeight(next)
    }
    const onUp = () => {
      dragRef.current = null
    }
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', onUp)
    return () => {
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup', onUp)
    }
  }, [])

  if (!open || tabs.length === 0) return null

  return (
    <section
      className={`ws-term-drawer ${maximized ? 'is-max' : ''}`}
      style={maximized ? undefined : { height }}
      aria-label={`${cageName} terminal`}
    >
      {!maximized && (
        <div
          className="ws-term-resize"
          role="separator"
          aria-orientation="horizontal"
          onPointerDown={(e) => {
            dragRef.current = { startY: e.clientY, startH: height }
          }}
        />
      )}
      <header className="ws-term-header">
        <div className="ws-term-tabs" role="tablist">
          {tabs.map((tab) => {
            const active = tab.key === activeKey
            return (
              <div
                key={tab.key}
                role="tab"
                aria-selected={active}
                className={`ws-term-tab ${active ? 'is-active' : ''}`}
                onClick={() => onSelectTab(tab.key)}
              >
                <SquareTerminal size={13} />
                <span>{tab.title}</span>
                <button
                  type="button"
                  className="ws-term-tab-x"
                  aria-label={`Close ${tab.title}`}
                  onClick={(e) => {
                    e.stopPropagation()
                    onCloseTab(tab.key)
                  }}
                >
                  <X size={11} />
                </button>
              </div>
            )
          })}
          <button
            type="button"
            className="ws-icon-btn"
            title="New terminal tab"
            aria-label="New terminal tab"
            onClick={() => onNewTab()}
          >
            <Plus size={13} />
          </button>
        </div>

        <div className="ws-term-controls">
          <button
            type="button"
            className="ws-icon-btn"
            title={maximized ? 'Restore height' : 'Maximize terminal'}
            onClick={() => setMaximized((v) => !v)}
          >
            {maximized ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
          </button>
          <button
            type="button"
            className="ws-icon-btn"
            title="Hide terminal (keeps shells running)"
            onClick={onHide}
          >
            <X size={13} />
          </button>
        </div>
      </header>

      <div className="ws-term-body">
        {tabs.map((tab) => (
          <TerminalPane key={tab.key} cageId={cageId} tab={tab} visible={tab.key === activeKey} />
        ))}
      </div>
    </section>
  )
}
