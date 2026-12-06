import { useEffect, useMemo, useRef, useState } from "react";
import { Icon, IconName } from "./Icon";
import { simulate } from "../api";
import { AttackRun, Outcome, loadHistory, newRun, saveHistory } from "../attacks";

const ACTOR = { atk: "atacante", srv: "servidor", ids: "shield" };
const OUTCOME: Record<Outcome, string> = { blocked: "Bloqueado", partial: "Impacto parcial", compromised: "Comprometido", logged: "Registrado" };
const time = (iso: string, plusMs = 0) => new Date(Date.parse(iso) + plusMs).toLocaleTimeString("pt-BR");

const SCENARIOS: { id: string; icon: IconName; title: string; text: string; how: string; sample: string }[] = [
  { id: "failed-login", icon: "key", title: "Login falhado", text: "Uma tentativa de autenticação incorreta.",
    how: "Alguém tenta entrar com uma senha errada. Sozinho é normal; só preocupa quando se repete.",
    sample: "POST /login  user=maria.silva  pass=******  → 401" },
  { id: "brute-force", icon: "hammer", title: "Força bruta", text: "6 falhas de login do mesmo IP em 10 segundos. Deve gerar um alerta crítico.",
    how: "Um script testa uma lista de senhas comuns contra a mesma conta, uma atrás da outra.",
    sample: "for p in senhas.txt: POST /login user=admin pass=$p  → 401 ×6" },
  { id: "abnormal-traffic", icon: "traffic", title: "Tráfego anormal", text: "Salto repentino para 5000 pedidos/min. Deve gerar um alerta médio.",
    how: "Muitas máquinas (ou um bot) enviam pedidos em massa para sobrecarregar o serviço — padrão de DDoS ou scraping.",
    sample: "GET /api/produtos  ×5000/min  (média normal: ~300/min)" },
  { id: "suspicious-access", icon: "door", title: "Acesso suspeito", text: "Tentativa de acesso a uma área restrita. Gera um alerta médio.",
    how: "Um usuário sem permissão tenta abrir diretamente o URL de uma página de administração.",
    sample: "GET /admin/config  role=USER  → 403" },
  { id: "admin-activity", icon: "gear", title: "Atividade administrativa", text: "Alteração de permissões. Fica registrada, sem alerta.",
    how: "Ação legítima de um administrador, mas sensível: fica no registro de auditoria para quem precisar rever.",
    sample: "PATCH /users/joao.pereira  role: USER → ADMIN" },
];

function Terminal({ run, shown }: { run: AttackRun; shown: number }) {
  return (
    <div className="term">
      {run.lines.slice(0, shown).map(([actor, text], i) => (
        <div key={i} className={`term-line ${actor}`}>
          <span className="t">{time(run.startedAt, i * 1700)}</span><span className="who">{ACTOR[actor]}</span><span>{text}</span>
        </div>
      ))}
      {shown < run.lines.length && <div className="term-line cursor">▍</div>}
    </div>
  );
}

function RunFacts({ run }: { run: AttackRun }) {
  return (
    <dl className="facts">
      <dt>Técnica</dt><dd>{run.technique}</dd>
      <dt>Origem</dt><dd className="ip">{run.sourceIp}</dd>
      <dt>Alvo</dt><dd>{run.target}</dd>
      <dt>O que conseguiu</dt><dd>{run.achieved}</dd>
      <dt>Impacto</dt><dd>{run.impact}</dd>
      {run.alerts && <><dt>Alertas</dt><dd>{run.alerts.length ? run.alerts.join(", ") : "nenhum"}</dd></>}
    </dl>
  );
}

export default function Simulator({ onDone }: { onDone: () => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<AttackRun[]>(loadHistory);
  const [current, setCurrent] = useState<string | null>(null);
  const [shown, setShown] = useState(0);
  const [filter, setFilter] = useState("all");
  const [open, setOpen] = useState<string | null>(null);
  const liveRef = useRef<HTMLDivElement>(null);
  const run = history.find((r) => r.id === current) ?? null;

  useEffect(() => { saveHistory(history); }, [history]);
  // Reveal the current run line by line, like a live terminal.
  useEffect(() => {
    if (!run || shown >= run.lines.length) return;
    const id = setTimeout(() => setShown((n) => n + 1), 260);
    return () => clearTimeout(id);
  }, [run, shown]);
  useEffect(() => { liveRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" }); }, [current]);

  async function attack(id: string) {
    setBusy(id);
    setError(null);
    const r = newRun(id, SCENARIOS.find((s) => s.id === id)!.title);
    setHistory((h) => [r, ...h]);
    setCurrent(r.id);
    setShown(0);
    try {
      const res = await simulate(id);
      setHistory((h) => h.map((x) => (x.id === r.id ? { ...x, alerts: res.alertTitles } : x)));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const list = useMemo(() => history.filter((r) => filter === "all" || r.scenario === filter), [history, filter]);
  const counts = useMemo(() => {
    const c: Record<Outcome, number> = { blocked: 0, partial: 0, compromised: 0, logged: 0 };
    history.forEach((r) => c[r.outcome]++);
    return c;
  }, [history]);

  return (
    <>
      <section className="card">
        <h2>Simulador de ataques</h2>
        <p className="muted">Escolha um ataque e veja o que o sistema detecta. Cada execução usa uma variação diferente e fica salva no histórico.</p>
      </section>

      <section className="scenarios">
        {SCENARIOS.map((s) => (
          <div className="card scenario" key={s.id}>
            <div className="icon"><Icon name={s.icon} size={22} /></div>
            <h3>{s.title}</h3>
            <p className="muted">{s.text}</p>
            <details className="how">
              <summary>Como é feito</summary>
              <p>{s.how}</p>
              <code>{s.sample}</code>
            </details>
            <button className="primary" disabled={busy !== null || (run !== null && shown < run.lines.length)} onClick={() => attack(s.id)}>
              {busy === s.id ? "Simulando…" : "Simular ataque"}
            </button>
          </div>
        ))}
      </section>

      {error && <p className="error">{error}</p>}

      {run && (
        <section className="card" ref={liveRef}>
          <h2>Ao vivo · {run.title} <span className="muted small-text">({run.technique})</span></h2>
          <Terminal run={run} shown={shown} />
          {shown >= run.lines.length && (
            <div className={`outcome ${run.outcome}`}>
              <strong>{OUTCOME[run.outcome]}</strong>
              <RunFacts run={run} />
              <button className="primary" onClick={onDone}>Ver no dashboard</button>
            </div>
          )}
        </section>
      )}

      <section className="card">
        <div className="history-head">
          <h2>Histórico de ataques</h2>
          {history.length > 0 && (
            <button className="ghost" onClick={() => { if (confirm("Apagar todo o histórico de ataques?")) { setHistory([]); setCurrent(null); } }}>Limpar histórico</button>
          )}
        </div>
        {history.length === 0 ? (
          <p className="muted">Nenhum ataque ainda. Simule um acima: cada execução fica registrada aqui.</p>
        ) : (
          <>
            <p className="muted">
              {history.length} ataque(s) · <span className="o-compromised">{counts.compromised} comprometido(s)</span> ·{" "}
              <span className="o-partial">{counts.partial} com impacto parcial</span> · <span className="o-blocked">{counts.blocked} bloqueado(s)</span> · {counts.logged} só registrado(s)
            </p>
            <div className="row">
              <select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filtrar por tipo">
                <option value="all">Todos os tipos</option>
                {SCENARIOS.map((s) => <option key={s.id} value={s.id}>{s.title}</option>)}
              </select>
            </div>
            <ul className="history">
              {list.map((r) => (
                <li key={r.id} className={open === r.id ? "open" : ""}>
                  <button className="history-row" onClick={() => setOpen(open === r.id ? null : r.id)} aria-expanded={open === r.id}>
                    <span className="muted">{new Date(r.startedAt).toLocaleString("pt-BR")}</span>
                    <strong>{r.title}</strong>
                    <span>{r.technique}</span>
                    <span className="ip">{r.sourceIp}</span>
                    <span className={`tag o-${r.outcome}`}>{OUTCOME[r.outcome]}</span>
                  </button>
                  {open === r.id && (
                    <div className="history-body">
                      <RunFacts run={r} />
                      <Terminal run={r} shown={r.lines.length} />
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </>
        )}
      </section>
    </>
  );
}
