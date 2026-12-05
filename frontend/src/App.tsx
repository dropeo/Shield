import { useState } from "react";
import { LoginResponse, loadSession, saveSession } from "./api";
import Login from "./components/Login";
import Dashboard from "./components/Dashboard";
import Simulator from "./components/Simulator";
import Scanner from "./components/Scanner";

type Tab = "dashboard" | "scanner" | "simulator";

export default function App() {
  const [session, setSession] = useState<LoginResponse | null>(loadSession());
  const [tab, setTab] = useState<Tab>("dashboard");
  const [showGuide, setShowGuide] = useState(!sessionStorage.getItem('shield_guide_seen'));

  function handleLogin(s: LoginResponse) {
    saveSession(s);
    setSession(s);
  }

  function handleLogout() {
    saveSession(null);
    setSession(null);
  }

  if (!session) return <Login onLogin={handleLogin} />;

  if (showGuide) return (
    <div className="app">
      <header className="topbar">
        <div className="brand">🛡️ CyberShield</div>
      </header>
      <main className="content" style={{ paddingTop: '2rem' }}>
        <div className="card" style={{ maxWidth: '600px', margin: '0 auto' }}>
          <h1>Bem-vindo ao CyberShield</h1>
          <p>Plataforma de monitorização de segurança com análise de eventos e simulação de cenários.</p>
          <h3 style={{ marginTop: '1.5rem' }}>Como usar:</h3>
          <ol style={{ marginLeft: '1.5rem', lineHeight: '1.8' }}>
            <li><strong>Simulador:</strong> Clique em <em>Simulador</em> para gerar eventos de segurança simulados</li>
            <li><strong>Dashboard:</strong> Visualize alertas, eventos e métricas em tempo real</li>
            <li><strong>Scanner:</strong> Use o scanner para analisar URLs e endpoints</li>
            <li><strong>Resolver:</strong> Clique em "Encerrar" para resolver alertas abertos</li>
          </ol>
          <div style={{ marginTop: '2rem', padding: '1rem', background: '#f0f4f8', borderRadius: '8px' }}>
            <strong>💡 Dica:</strong> Comece pelo Simulador para gerar dados de teste.
          </div>
          <button className="primary" style={{ marginTop: '1.5rem', padding: '0.75rem 2rem' }}
            onClick={() => { sessionStorage.setItem('shield_guide_seen', 'true'); setShowGuide(false); setTab('simulator'); }}>
            Ir para o Simulador
          </button>
        </div>
      </main>
    </div>
  );

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">🛡️ CyberShield</div>
        <nav>
          <button className={tab === "dashboard" ? "tab active" : "tab"} onClick={() => setTab("dashboard")}>
            Dashboard
          </button>
          <button className={tab === "scanner" ? "tab active" : "tab"} onClick={() => setTab("scanner")}>
            Scanner
          </button>
          <button className={tab === "simulator" ? "tab active" : "tab"} onClick={() => setTab("simulator")}>
            Simulador
          </button>
        </nav>
        <div className="user">
          {session.username} <span className="badge role">{session.role}</span>
          <button className="ghost" onClick={handleLogout}>Sair</button>
        </div>
      </header>
      <main className="content">
        {tab === "dashboard" && <Dashboard />}
        {tab === "scanner" && <Scanner />}
        {tab === "simulator" && <Simulator onDone={() => setTab("dashboard")} />}
      </main>
    </div>
  );
}
