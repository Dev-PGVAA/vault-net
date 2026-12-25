import { useState } from 'react'
import { Check, RotateCcw, ShieldAlert, X } from 'lucide-react'
import type { QuarantineItem } from '../types'

interface Props {
  item: QuarantineItem
  onAccept: (item: QuarantineItem) => Promise<void>
  onRevert: (item: QuarantineItem) => Promise<void>
  onClose: () => void
}

export function QuarantineReviewDialog({ item, onAccept, onRevert, onClose }: Props) {
  const [busy, setBusy] = useState<'accept' | 'revert' | ''>('')
  const [err, setErr] = useState('')

  async function act(kind: 'accept' | 'revert') {
    setBusy(kind)
    setErr('')
    try {
      if (kind === 'accept') await onAccept(item)
      else await onRevert(item)
      onClose()
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Action failed')
    } finally {
      setBusy('')
    }
  }

  return (
    <div className="ws-modal-backdrop" onClick={onClose}>
      <div className="ws-modal ws-modal-lg" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <header className="ws-modal-header">
          <div className="ws-modal-title-row">
            <span className="ws-modal-icon is-warn">
              <ShieldAlert size={16} />
            </span>
            <div>
              <h2>Review autorun file</h2>
              <p className="ws-muted mono">
                {item.project_name}/{item.rel_path} · {item.status} ({item.category})
              </p>
            </div>
          </div>
          <button type="button" className="ws-icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </header>

        <div className="ws-modal-body">
          <p className="ws-muted">
            Host tools (Git hooks, Claude/Cursor/Codex settings, IDE tasks, Cargo/npm configs) execute this file automatically. Inspect the diff before trusting it.
          </p>
          {err && <div className="ws-alert ws-alert-bad">{err}</div>}
          <pre className="ws-diff-pre mono" data-selectable>
            {(item.diff || '(binary or empty diff)').split('\n').map((line, i) => {
              const cls = line.startsWith('+') && !line.startsWith('+++')
                ? 'is-add'
                : line.startsWith('-') && !line.startsWith('---')
                  ? 'is-del'
                  : ''
              return (
                <div key={i} className={`ws-diff-line ${cls}`}>
                  {line || ' '}
                </div>
              )
            })}
          </pre>
        </div>

        <footer className="ws-modal-footer">
          <button
            type="button"
            className="ws-btn ws-btn-danger"
            disabled={busy !== ''}
            onClick={() => void act('revert')}
          >
            <RotateCcw size={13} />
            {busy === 'revert' ? 'Reverting…' : 'Revert file'}
          </button>
          <div className="ws-row-actions">
            <button type="button" className="ws-btn ws-btn-ghost" disabled={busy !== ''} onClick={onClose}>
              Cancel
            </button>
            <button
              type="button"
              className="ws-btn ws-btn-accent"
              disabled={busy !== ''}
              onClick={() => void act('accept')}
            >
              <Check size={13} />
              {busy === 'accept' ? 'Accepting…' : 'Trust & Accept'}
            </button>
          </div>
        </footer>
      </div>
    </div>
  )
}
