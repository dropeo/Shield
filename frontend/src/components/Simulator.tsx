import { useEffect, useRef, useState } from "react";
import { SimulationResult, simulate } from "../api";

type Line = [actor: "atk" | "srv" | "ids", text: string];
const LOGS: Record<string, Line[]> = {
  "failed-login": [
    ["atk", "POST /login  user=maria.silva  pass=Verao2025"],
    ["srv", "401 Unauthorized  (senha incorreta)"],
    ["ids", "evento FAILED_LOGIN registrado · 1 falha nos últimos 15 s (limite: 5)"],
    ["ids", "abaixo do limite → apenas registrado, sem alerta"],
  ],
  "brute-force": [
    ["atk", "carregando dicionário: senhas-comuns.txt (10 000 entradas)"],
    ["atk", "POST /login  user=admin  pass=123456"], ["srv", "401 Unauthorized"],
    ["atk", "POST /login  user=admin  pass=admin"], ["srv", "401 Unauthorized"],
    ["atk", "POST /login  user=admin  pass=password"], ["srv", "401 Unauthorized"],
    ["atk", "POST /login  user=admin  pass=qwerty"], ["srv", "401 Unauthorized"],
    ["atk", "POST /login  user=admin  pass=admin123"], ["srv", "401 Unauthorized"],
    ["ids", "5 falhas do mesmo IP em 10 s ≥ limite (5 em 15 s)"],
    ["ids", "ALERTA CRÍTICO: possível ataque de força bruta"],
    ["atk", "POST /login  user=admin  pass=letmein"], ["srv", "401 Unauthorized"],
    ["ids", "alerta já aberto para este IP → evento anexado (sem duplicar)"],
  ],
  "abnormal-traffic": [
    ["ids", "linha de base: ~320 pedidos/min (média das últimas medições)"],
    ["atk", "botnet: 1 200 máquinas pedindo GET /api/produtos em paralelo"],
    ["srv", "5 000 pedidos/min · latência p95 subiu de 80 ms para 2,4 s"],
    ["ids", "5 000 > 10 × linha de base → pico anormal"],
    ["ids", "ALERTA ALTO: aumento repentino de tráfego"],
  ],
  "suspicious-access": [
    ["atk", "sessão de usuário comum (role=USER) válida"],
    ["atk", "GET /admin/config   (URL adivinhado, sem link na interface)"],
    ["srv", "403 Forbidden  (permissão ADMIN necessária)"],
    ["ids", "acesso negado a área restrita → SUSPICIOUS_ACCESS"],
    ["ids", "ALERTA MÉDIO: acesso suspeito"],
  ],
  "admin-activity": [
    ["atk", "admin autenticado (192.168.1.5)"],
    ["atk", "PATCH /users/joao.pereira  { role: USER → ADMIN }"],
    ["srv", "200 OK  · permissões atualizadas"],
    ["ids", "ação sensível → ADMIN_ACTIVITY gravado na auditoria (quem, o quê, quando)"],
    ["ids", "ação legítima → sem alerta"],
  ],
};
const ACTOR = { atk: "atacante", srv: "servidor", ids: "shield" };

const SCENARIOS = [
  { id: "failed-login", icon: "🔑", title: "Login falhado", text: "Uma tentativa de autenticação incorreta.",
    how: "Alguém tenta entrar com uma senha errada. Sozinho é normal; só preocupa quando se repete.",
    sample: "POST /login  user=maria.silva  pass=******  → 401" },
  { id: "brute-force", icon: "🔨", title: "Força bruta", text: "6 falhas de login do mesmo IP em 10 segundos. Deve gerar um alerta crítico.",
    how: "Um script testa uma lista de senhas comuns contra a mesma conta, uma atrás da outra.",
    sample: "for p in senhas.txt: POST /login user=admin pass=$p  → 401 ×6" },
  { id: "abnormal-traffic", icon: "📈", title: "Tráfego anormal", text: "Salto repentino para 5000 pedidos/min. Deve gerar um alerta médio.",
    how: "Muitas máquinas (ou um bot) enviam pedidos em massa para sobrecarregar o serviço — padrão de DDoS ou scraping.",
    sample: "GET /api/produtos  ×5000/min  (média normal: ~300/min)" },
  { id: "suspicious-access", icon: "🚪", title: "Acesso suspeito", text: "Tentativa de acesso a uma área restrita. Gera um alerta médio.",
    how: "Um usuário sem permissão tenta abrir diretamente o URL de uma página de administração.",
    sample: "GET /admin/config  role=USER  → 403" },
  { id: "admin-activity", icon: "⚙️", title: "Atividade administrativa", text: "Alteração de permissões. Fica registrada, sem alerta.",
    how: "Ação legítima de um administrador, mas sensível: fica no registro de auditoria para quem precisar rever.",
    sample: "PATCH /users/joao.pereira  role: USER → ADMIN" },
];

export default function Simulator({ onDone }: { onDone: () => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [log, setLog] = useState<{ title: string; lines: [Line[0], string, string][]; shown: number } | null>(null);
  const logRef = useRef<HTMLDivElement>(null);

  // Reveal the transcript line by line, like a live terminal.
  useEffect(() => {
    if (!log || log.shown >= log.lines.length) return;
    const id = setTimeout(() => setLog((l) => l && { ...l, shown: l.shown + 1 }), 260);
    return () => clearTimeout(id);
  }, [log]);
  useEffect(() => { logRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" }); }, [log?.title]);

  async function run(id: string) {
    setBusy(id);
    setError(null);
    setResult(null);
    const start = Date.now();
    const title = SCENARIOS.find((s) => s.id === id)!.title;
    setLog({ title, shown: 0, lines: LOGS[id].map((l, i) => [l[0], l[1], new Date(start + i * 1700).toLocaleTimeString("pt-BR")] as [Line[0], string, string]) });
    try {
      setResult(await simulate(id));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <section className="card">
        <h2>Simulador de eventos</h2>
        <p className="muted">Escolha um ataque e veja o que o sistema detecta.</p>
      </section>

      <section className="scenarios">
        {SCENARIOS.map((s) => (
          <div className="card scenario" key={s.id}>
            <div className="icon">{s.icon}</div>
            <h3>{s.title}</h3>
            <p className="muted">{s.text}</p>
            <details className="how">
              <summary>Como é feito</summary>
              <p>{s.how}</p>
              <code>{s.sample}</code>
            </details>
            <button className="primary" disabled={busy !== null} onClick={() => run(s.id)}>
              {busy === s.id ? "Simulando…" : "Simular evento"}
            </button>
          </div>
        ))}
      </section>

      {error && <p className="error">{error}</p>}

      {log && (
        <section className="card" ref={logRef}>
          <h2>Log do ataque · {log.title}</h2>
          <div className="term">
            {log.lines.slice(0, log.shown).map(([actor, text, t], i) => (
              <div key={i} className={`term-line ${actor}`}>
                <span className="t">{t}</span><span className="who">{ACTOR[actor]}</span><span>{text}</span>
              </div>
            ))}
            {log.shown < log.lines.length && <div className="term-line cursor">▍</div>}
          </div>
        </section>
      )}

      {result && log && log.shown >= log.lines.length && (
        <section className="card">
          <h2>Resultado</h2>
          <p>
            <strong>{result.eventsCreated}</strong> evento(s) criado(s) ·{" "}
            <strong>{result.alertsGenerated}</strong> alerta(s) gerado(s)
            {result.alertTitles.length > 0 && <>: {result.alertTitles.join(", ")}</>}
          </p>
          <button className="primary" onClick={onDone}>Ver no dashboard</button>
        </section>
      )}
    </>
  );
}
