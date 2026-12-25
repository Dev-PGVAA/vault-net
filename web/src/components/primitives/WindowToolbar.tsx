import type { ReactNode } from 'react'

export function triggerMacWindowDrag(e: React.MouseEvent<HTMLElement>) {
  if (e.button !== 0) return
  const target = e.target as HTMLElement
  if (target.closest('button, a, input, select, textarea, label, [role="switch"], [role="tab"]')) {
    return
  }
  const wk = (
    window as unknown as {
      webkit?: { messageHandlers?: { vaultnet?: { postMessage: (m: string) => void } } }
    }
  ).webkit
  if (e.detail === 2) {
    wk?.messageHandlers?.vaultnet?.postMessage('zoomWindow')
  } else {
    wk?.messageHandlers?.vaultnet?.postMessage('startDrag')
  }
}

interface WindowToolbarProps {
  title: string
  subtitle?: ReactNode
  center?: ReactNode
  trailing?: ReactNode
}

// Sleek single-row action & segment toolbar (page title lives in App's topbar — zero duplication!)
export function WindowToolbar({ subtitle, center, trailing }: WindowToolbarProps) {
  if (!center && !trailing && !subtitle) return null
  return (
    <div className="nx-sub-toolbar">
      <div className="nx-sub-toolbar-left">
        {center ? center : subtitle ? <span className="nx-sub-toolbar-desc">{subtitle}</span> : null}
      </div>
      {trailing && <div className="nx-sub-toolbar-right">{trailing}</div>}
    </div>
  )
}
