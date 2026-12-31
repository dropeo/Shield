import { lazy, Suspense, useEffect, useState } from "react";
import { LoginResponse, loadSession, saveSession } from "./api";
import Login from "./components/Login";
import { Icon } from "./components/Icon";
import LangSwitch from "./components/LangSwitch";
import { tr, useLang } from "./i18n";
import { read, write } from "./storage";

// Cada aba vira um chunk separado: o login abre sem baixar os gráficos
const loadDashboard = () => import("./components/Dashboard");
const Dashboard = lazy(loadDashboard);
const Simulator = lazy(() => import("./components/Simulator"));
const Scanner = lazy(() => import("./components/Scanner"));
const LogAnalyzer = lazy(() => import("./components/LogAnalyzer"));

type Tab = "dashboard" | "logs" | "scanner" | "simulator";
const TABS: { id: Tab; label: [string, string] }[] = [
  { id: "dashboard", label: ["Dashboard", "Dashboard"] },
  { id: "logs", label: ["Logs", "Logs"] },
  { id: "scanner", label: ["Scanner", "Scanner"] },
  { id: "simulator", label: ["Simulador", "Simulator"] },
];

const tabFromUrl = (): Tab => TABS.find((x) => x.id === window.location.hash.slice(1))?.id ?? "dashboard";

export default function App() {
  const lang = useLang();
  const [session, setSession] = useState<LoginResponse | null>(loadSession());
  // A aba fica no endereço: recarregar mantém-na, e o botão de voltar do browser anda entre abas
  const [tab, setTabState] = useState<Tab>(tabFromUrl);
  const setTab = (next: Tab) => { if (next !== tabFromUrl()) window.location.hash = next; setTabState(next); };
  useEffect(() => {
    const onHash = () => setTabState(tabFromUrl());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const [showGuide, setShowGuide] = useState(!read("localStorage", "shield_guide_seen"));

  // Com o login já desenhado, adianta o download do dashboard para ele abrir logo a seguir
  useEffect(() => {
    if (session) return;
    const id = setTimeout(() => { Promise.all([loadDashboard(), import("./components/HourlyChart")]).catch(() => {}); }, 1500);
    return () => clearTimeout(id);
  }, [session]);

  useEffect(() => {
    document.title = session && tab !== "dashboard" ? `${tr(...TABS.find((x) => x.id === tab)!.label)} · CyberShield` : "CyberShield · SIEM";
  }, [lang, session, tab]);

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
    write("localStorage", "shield_guide_seen", "1");
    setShowGuide(false);
    if (next) setTab(next);
  };

  return (
    <div className="app">
      <a className="skip" href="#content" onClick={(e) => { e.preventDefault(); document.getElementById("content")?.focus(); }}>{tr("Saltar para o conteúdo", "Skip to the content")}</a>
      <header className="topbar">
        <div className="brand"><Icon name="shield" size={22} /> CyberShield</div>
        <nav aria-label={tr("Principal", "Main")}>
          {TABS.map((x) => (
            <button key={x.id} className={tab === x.id ? "tab active" : "tab"} aria-current={tab === x.id ? "page" : undefined} onClick={() => setTab(x.id)}>
              {tr(...x.label)}
            </button>
          ))}
        </nav>
        <div className="user">
          <span className="user-name">{session.username}</span> <span className="badge role">{session.role}</span>
          <LangSwitch />
          <button className="ghost" onClick={handleLogout}>{tr("Sair", "Sign out")}</button>
        </div>
      </header>
      <main className="content" id="content" tabIndex={-1}>
        {showGuide && tab === "dashboard" && (
          <div className="card guide">
            <h2>{tr("Como funciona", "How it works")}</h2>
            <ol>
              <li><b>{tr("Simulador", "Simulator")}</b><span>{tr("dispara um ataque (brute force, pico de tráfego, acesso suspeito…).", "launches an attack (brute force, traffic spike, suspicious access…).")}</span></li>
              <li><b>Dashboard</b><span>{tr("o motor de regras correlaciona os eventos e abre alertas por severidade.", "the rules engine correlates the events and opens alerts by severity.")}</span></li>
              <li><b>{tr("Resolver", "Resolve")}</b><span>{tr("o analista investiga e encerra o alerta; fica registrado quem e quando.", "the analyst investigates and closes the alert; who and when is recorded.")}</span></li>
              <li><b>Logs</b><span>{tr("cole o log de acesso do seu servidor e descubra ataques reais (SQLi, XSS, força bruta…).", "paste your server access log and find real attacks (SQLi, XSS, brute force…).")}</span></li>
              <li><b>Scanner</b><span>{tr("analisa os headers de segurança de qualquer URL pública.", "checks the security headers of any public URL.")}</span></li>
            </ol>
            <button className="primary" onClick={() => closeGuide("simulator")}>{tr("Simular um ataque", "Simulate an attack")}</button>
            <button className="ghost" onClick={() => closeGuide()}>{tr("Fechar", "Close")}</button>
          </div>
        )}
        <Suspense fallback={<div className="card skeleton" role="status" aria-label={tr("A carregar", "Loading")} />}>
          {tab === "dashboard" && <Dashboard />}
          {tab === "logs" && <LogAnalyzer onSent={() => setTab("dashboard")} />}
          {tab === "scanner" && <Scanner />}
          {tab === "simulator" && <Simulator onDone={() => setTab("dashboard")} />}
        </Suspense>
      </main>
    </div>
  );
}
