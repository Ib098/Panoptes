import React from 'react';
import ReactDOM from 'react-dom/client';
import { Shield } from 'lucide-react';

const App: React.FC = () => {
  return (
    <div style={{ padding: '1rem' }}>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '0.5rem',
          marginBottom: '1rem',
          borderBottom: '1px solid #334155',
          paddingBottom: '0.75rem',
        }}
      >
        <Shield style={{ width: '1.5rem', height: '1.5rem', color: '#22d3ee' }} />
        <h1 style={{ margin: 0, fontSize: '1.25rem', fontWeight: 700, letterSpacing: '0.05em' }}>
          PANOPTES
        </h1>
      </div>
      <p style={{ margin: 0, fontSize: '0.875rem', color: '#94a3b8' }}>
        Sistema unificado de auditoria ativo e pronto para varreduras.
      </p>
    </div>
  );
};

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);