import { Component, type ErrorInfo, type ReactNode } from 'react'

interface Props {
  children: ReactNode
  label?: string
  onReset?: () => void
}

interface State {
  error: Error | null
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`[VaultNet UI Error${this.props.label ? ` (${this.props.label})` : ''}]`, error, info)
  }

  handleRetry = () => {
    this.setState({ error: null })
    this.props.onReset?.()
  }

  render() {
    if (!this.state.error) return this.props.children

    return (
      <div className="nx-card" role="alert" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ fontWeight: 650, fontSize: 15 }}>
          Something went wrong{this.props.label ? ` in ${this.props.label}` : ''}
        </div>
        <div className="mono" style={{ fontSize: 12, color: 'var(--muted)', wordBreak: 'break-word' }}>
          {this.state.error.message || 'Unexpected rendering error'}
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="btn btn-primary" onClick={this.handleRetry}>
            Try Again
          </button>
          <button type="button" className="btn" onClick={() => window.location.reload()}>
            Reload Interface
          </button>
        </div>
      </div>
    )
  }
}
