/**
 * Automatically attaches a smoothly gliding Transitions.dev-style active pill
 * (rendered via `.segmented::before` CSS variables --pill-x / --pill-w / --pill-op)
 * to every `.segmented` tab bar in VaultNet without injecting DOM nodes into React trees.
 */
let activeCleanup: (() => void) | null = null

export function initSegmentedGliders(): () => void {
  if (activeCleanup) return activeCleanup
  const initialized = new WeakSet<HTMLElement>()
  const resizeObs =
    typeof ResizeObserver !== 'undefined'
      ? new ResizeObserver((entries) => {
          for (const entry of entries) {
            const el = entry.target as HTMLElement
            const seg = el.classList.contains('segmented') ? el : el.closest<HTMLElement>('.segmented')
            if (seg) syncSegmented(seg, false)
          }
        })
      : null

  const syncSegmented = (seg: HTMLElement, allowAnimate: boolean) => {
    const active = seg.querySelector<HTMLElement>('button.active')
    if (!active || seg.offsetParent === null) {
      seg.style.setProperty('--pill-op', '0')
      return
    }
    const x = active.offsetLeft
    const w = active.offsetWidth
    if (w <= 0) return

    const firstTime = !initialized.has(seg)
    if (firstTime || !allowAnimate) {
      seg.setAttribute('data-glider', 'init')
    }
    seg.style.setProperty('--pill-x', `${x}px`)
    seg.style.setProperty('--pill-w', `${w}px`)
    seg.style.setProperty('--pill-op', '1')

    if (firstTime) {
      initialized.add(seg)
      resizeObs?.observe(seg)
      // Enable smooth transitions on the very next frame after initial snap
      requestAnimationFrame(() => {
        if (seg.isConnected) seg.setAttribute('data-glider', 'ready')
      })
    } else if (!allowAnimate) {
      requestAnimationFrame(() => {
        if (seg.isConnected) seg.setAttribute('data-glider', 'ready')
      })
    }
  }

  let rafPending = false
  const dirtySegs = new Set<HTMLElement>()
  let dirtyAll = false

  const flush = (allowAnimate: boolean) => {
    if (rafPending) return
    rafPending = true
    requestAnimationFrame(() => {
      rafPending = false
      if (dirtyAll) {
        dirtyAll = false
        dirtySegs.clear()
        document.querySelectorAll<HTMLElement>('.segmented').forEach((seg) => syncSegmented(seg, allowAnimate))
        return
      }
      const list = Array.from(dirtySegs)
      dirtySegs.clear()
      for (const seg of list) {
        if (seg.isConnected) syncSegmented(seg, allowAnimate)
      }
    })
  }

  const syncAll = (allowAnimate = true) => {
    dirtyAll = true
    flush(allowAnimate)
  }

  const collectFromNode = (node: Node) => {
    if (!(node instanceof HTMLElement)) return
    if (node.classList.contains('segmented')) {
      dirtySegs.add(node)
      return
    }
    const ancestor = node.closest<HTMLElement>('.segmented')
    if (ancestor) {
      dirtySegs.add(ancestor)
      return
    }
    if (node.childElementCount > 0) {
      node.querySelectorAll<HTMLElement>('.segmented').forEach((seg) => dirtySegs.add(seg))
    }
  }

  const mutObs = new MutationObserver((records) => {
    for (const rec of records) {
      if (rec.type === 'attributes') {
        if (rec.target instanceof HTMLElement) {
          const seg = rec.target.closest<HTMLElement>('.segmented')
          if (seg) dirtySegs.add(seg)
        }
      } else if (rec.type === 'childList') {
        if (rec.target instanceof HTMLElement) {
          const seg = rec.target.closest<HTMLElement>('.segmented')
          if (seg) dirtySegs.add(seg)
        }
        rec.addedNodes.forEach(collectFromNode)
      }
    }
    if (dirtySegs.size > 0) flush(true)
  })
  mutObs.observe(document.body, {
    subtree: true,
    childList: true,
    attributes: true,
    attributeFilter: ['class'],
  })

  const onResize = () => syncAll(false)
  window.addEventListener('resize', onResize)
  // Re-measure once webfonts finish loading so pill width matches final metrics
  document.fonts?.ready?.then(() => syncAll(false)).catch(() => {})
  syncAll(false)

  const cleanup = () => {
    mutObs.disconnect()
    resizeObs?.disconnect()
    window.removeEventListener('resize', onResize)
    activeCleanup = null
  }
  activeCleanup = cleanup
  return cleanup
}
