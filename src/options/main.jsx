import React from 'react';
import ReactDOM from 'react-dom/client';
import Options from './Options.jsx';
import '../styles/tokens.css';
import '../styles/app.css';
import '../styles/options.css';

ReactDOM.createRoot(document.getElementById('options-root')).render(
  <React.StrictMode>
    <Options />
  </React.StrictMode>
);
