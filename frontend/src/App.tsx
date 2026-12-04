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

  function handleLogin(s: LoginResponse) {
    saveSession(s);
    setSession(s);
  }

  function handleLogout() {
    saveSession(null);
    setSession(null);
  }

  if (!session) return <Login onLogin={handleLogin} />;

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
