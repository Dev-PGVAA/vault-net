/**
 * Tracks whether the current WebView / browser tab is actually visible to the user.
 * Combines standard Page Visibility (`document.hidden`) with native macOS AppKit events
 * (`vaultnet:visibility` dispatched by `cocoa_darwin.m` when the main window hides/shows
 * or the MenuBar NSPopover opens/closes).
 */

type Listener = (visible: boolean) => void

let nativeVisible: boolean =
  typeof window !== 'undefined' &&
  (window as unknown as { __vaultnetInitialVisible?: boolean }).__vaultnetInitialVisible === false
    ? false
    : true

let initialized = false
const listeners = new Set<Listener>()

function computeVisible(): boolean {
  if (typeof document === 'undefined') return true
  return nativeVisible && !document.hidden
}

function notify() {
  const v = computeVisible()
  listeners.forEach((fn) => fn(v))
}

function ensureInit() {
  if (initialized || typeof window === 'undefined') return
  initialized = true
  document.addEventListener('visibilitychange', notify)
  window.addEventListener('vaultnet:visibility', (e: Event) => {
    const detail = (e as CustomEvent<{ visible?: boolean }>).detail
    if (typeof detail?.visible === 'boolean') {
      nativeVisible = detail.visible
      notify()
    }
  })
}

export function isAppVisible(): boolean {
  ensureInit()
  return computeVisible()
}

export function subscribeAppVisibility(listener: Listener): () => void {
  ensureInit()
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}
