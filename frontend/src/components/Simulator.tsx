import { useState } from "react";
import { SimulationResult, simulate } from "../api";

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

  async function run(id: string) {
    setBusy(id);
    setError(null);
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
        <p className="muted">Ambiente de testes: gera eventos fictícios que passam pelo motor de detecção real.</p>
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

      {result && (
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
