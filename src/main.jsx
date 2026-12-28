import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App.jsx'
import { SURFACE, applyTheme } from './state/app.js'
import './styles/tokens.css'
import './styles/app.css'

// Before the first paint: the surface sets the popup size (800x600) and the saved theme avoids a flash.
document.documentElement.dataset.surface = SURFACE
try { applyTheme(localStorage.getItem('web_scanner_theme')) } catch {}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
