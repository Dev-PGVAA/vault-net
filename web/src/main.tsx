import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource-variable/bricolage-grotesque'
import '@fontsource-variable/jetbrains-mono'
import './styles.css'
import './nixtio.css'
import './components/cages.css'
import './transitions.css'
import { initSegmentedGliders } from './lib/segmentedGlider'
import App from './App'

initSegmentedGliders()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
