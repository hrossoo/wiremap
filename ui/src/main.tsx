import React from 'react'
import ReactDOM from 'react-dom/client'
import './index.css'
import { App } from './App'
import { initAuth } from './api'

// Settled before the first render: whether this engine uses a start-up token or signs
// people in. Rendering first and asking afterwards showed the wrong screen to everyone
// who had signed in, for as long as the answer took to arrive.
initAuth().finally(() => {
  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  )
})
