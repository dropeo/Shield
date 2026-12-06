import { useState } from "react";
import { LoginResponse, loadSession, saveSession } from "./api";
import Login from "./components/Login";
import { Icon } from "./components/Icon";
import Dashboard from "./components/Dashboard";
import Simulator from "./components/Simulator";
import Scanner from "./components/Scanner";
import LogAnalyzer from "./components/LogAnalyzer";

type Tab = "dashboard" | "logs" | "scanner" | "simulator";

export default function App() {
  const [session, setSession] = useState<LoginResponse | null>(loadSession());
  const [tab, setTab] = useState<Tab>("dashboard");
  const [showGuide, setShowGuide] = useState(!localStorage.getItem("shield_guide_seen"));

  function handleLogin(s: LoginResponse) {
    saveSession(s);
    setSession(s);
  }

  function handleLogout() {
    saveSession(null);
    setSession(null);
  }

  if (!session) return <Login onLogin={handleLogin} />;

  const closeGuide = (next?: Tab) => {
    localStorage.setItem("shield_guide_seen", "1");
    setShowGuide(false);
    if (next) setTab(next);
  };

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand"><Icon name="shield" size={22} /> CyberShield</div>
        <nav>
          <button className={tab === "dashboard" ? "tab active" : "tab"} onClick={() => setTab("dashboard")}>
            Dashboard
          </button>
          <button className={tab === "logs" ? "tab active" : "tab"} onClick={() => setTab("logs")}>
            Logs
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
        {showGuide && (
          <div className="card guide">
            <strong>Como funciona</strong>
            <ol>
              <li><b>Simulador</b> — dispara um ataque (brute force, pico de tráfego, acesso suspeito…).</li>
              <li><b>Dashboard</b> — o motor de regras correlaciona os eventos e abre alertas por severidade.</li>
              <li><b>Resolver</b> — o analista investiga e encerra o alerta; fica registrado quem e quando.</li>
              <li><b>Logs</b> — cole o log de acesso do seu servidor e descubra ataques reais (SQLi, XSS, força bruta…).</li>
              <li><b>Scanner</b> — analisa os headers de segurança de qualquer URL pública.</li>
            </ol>
            <button className="primary" onClick={() => closeGuide("simulator")}>Simular um ataque</button>
            <button className="ghost" onClick={() => closeGuide()}>Fechar</button>
          </div>
        )}
        {tab === "dashboard" && <Dashboard />}
        {tab === "logs" && <LogAnalyzer onSent={() => setTab("dashboard")} />}
        {tab === "scanner" && <Scanner />}
        {tab === "simulator" && <Simulator onDone={() => setTab("dashboard")} />}
      </main>
    </div>
  );
}
