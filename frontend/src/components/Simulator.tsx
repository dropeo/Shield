import { useEffect, useMemo, useRef, useState } from "react";
import { Icon, IconName } from "./Icon";
import { simulate } from "../api";
import { locale, td, tr } from "../i18n";
import { AttackRun, Outcome, loadHistory, newRun, saveHistory } from "../attacks";

const ACTOR: Record<"atk" | "srv" | "ids", readonly [string, string]> = { atk: ["atacante", "attacker"], srv: ["servidor", "server"], ids: ["shield", "shield"] };
const OUTCOME: Record<Outcome, readonly [string, string]> = { blocked: ["Bloqueado", "Blocked"], partial: ["Impacto parcial", "Partial impact"], compromised: ["Comprometido", "Compromised"], logged: ["Registrado", "Logged"] };
const time = (iso: string, plusMs = 0) => new Date(Date.parse(iso) + plusMs).toLocaleTimeString(locale());

type Txt = [string, string];
const SCENARIOS: { id: string; icon: IconName; title: Txt; text: Txt; how: Txt; sample: string }[] = [
  { id: "failed-login", icon: "key", title: ["Login falhado", "Failed login"], text: ["Uma tentativa de autenticação incorreta.", "One wrong sign-in attempt."],
    how: ["Alguém tenta entrar com uma senha errada. Sozinho é normal; só preocupa quando se repete.", "Someone signs in with a wrong password. On its own it is normal; it only matters when it repeats."],
    sample: "POST /login  user=maria.silva  pass=******  → 401" },
  { id: "brute-force", icon: "hammer", title: ["Força bruta", "Brute force"], text: ["6 falhas de login do mesmo IP em 10 segundos. Deve gerar um alerta crítico.", "6 failed logins from one IP in 10 seconds. Should raise a critical alert."],
    how: ["Um script testa uma lista de senhas comuns contra a mesma conta, uma atrás da outra.", "A script tries a list of common passwords against one account, one after another."],
    sample: "for p in senhas.txt: POST /login user=admin pass=$p  → 401 ×6" },
  { id: "abnormal-traffic", icon: "traffic", title: ["Tráfego anormal", "Abnormal traffic"], text: ["Salto repentino para 5000 pedidos/min. Deve gerar um alerta médio.", "Sudden jump to 5,000 requests/min. Should raise a medium alert."],
    how: ["Muitas máquinas (ou um bot) enviam pedidos em massa para sobrecarregar o serviço — padrão de DDoS ou scraping.", "Many machines (or one bot) flood the service with requests — a DDoS or scraping pattern."],
    sample: "GET /api/produtos  ×5000/min  (média normal: ~300/min)" },
  { id: "suspicious-access", icon: "door", title: ["Acesso suspeito", "Suspicious access"], text: ["Tentativa de acesso a uma área restrita. Gera um alerta médio.", "Attempt to reach a restricted area. Raises a medium alert."],
    how: ["Um usuário sem permissão tenta abrir diretamente o URL de uma página de administração.", "A user without permission opens an admin page URL directly."],
    sample: "GET /admin/config  role=USER  → 403" },
  { id: "admin-activity", icon: "gear", title: ["Atividade administrativa", "Admin activity"], text: ["Alteração de permissões. Fica registrada, sem alerta.", "A permission change. Logged, no alert."],
    how: ["Ação legítima de um administrador, mas sensível: fica no registro de auditoria para quem precisar rever.", "A legitimate but sensitive admin action: kept in the audit log for anyone who needs to review it."],
    sample: "PATCH /users/joao.pereira  role: USER → ADMIN" },
];

function Terminal({ run, shown }: { run: AttackRun; shown: number }) {
  return (
    <div className="term">
      {run.lines.slice(0, shown).map(([actor, text], i) => (
        <div key={i} className={`term-line ${actor}`}>
          <span className="t">{time(run.startedAt, i * 1700)}</span><span className="who">{tr(...ACTOR[actor])}</span><span>{text}</span>
        </div>
      ))}
      {shown < run.lines.length && <div className="term-line cursor">▍</div>}
    </div>
  );
}

function RunFacts({ run }: { run: AttackRun }) {
  return (
    <dl className="facts">
      <dt>{tr("Técnica", "Technique")}</dt><dd>{run.technique}</dd>
      <dt>{tr("Origem", "Source")}</dt><dd className="ip">{run.sourceIp}</dd>
      <dt>{tr("Alvo", "Target")}</dt><dd>{run.target}</dd>
      <dt>{tr("O que conseguiu", "What it got")}</dt><dd>{run.achieved}</dd>
      <dt>{tr("Impacto", "Impact")}</dt><dd>{run.impact}</dd>
      {run.alerts && <><dt>{tr("Alertas", "Alerts")}</dt><dd>{run.alerts.length ? run.alerts.map(td).join(", ") : tr("nenhum", "none")}</dd></>}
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
  useEffect(() => { liveRef.current?.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" }); }, [current]);

  async function attack(id: string) {
    setBusy(id);
    setError(null);
    const r = newRun(id, tr(...SCENARIOS.find((s) => s.id === id)!.title));
    setHistory((h) => [r, ...h]);
    setCurrent(r.id);
    setShown(0);
    try {
      const res = await simulate(id);
      setHistory((h) => h.map((x) => (x.id === r.id ? { ...x, alerts: res.alertTitles } : x)));
    } catch (err) {
      setError(td((err as Error).message));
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
        <h2>{tr("Simulador de ataques", "Attack simulator")}</h2>
        <p className="muted">{tr("Escolha um ataque e veja o que o sistema detecta. Cada execução usa uma variação diferente e fica salva no histórico.", "Pick an attack and see what the system detects. Each run uses a different variation and is saved in the history.")}</p>
      </section>

      <section className="scenarios">
        {SCENARIOS.map((s) => (
          <div className="card scenario" key={s.id}>
            <div className="icon"><Icon name={s.icon} size={22} /></div>
            <h3>{tr(...s.title)}</h3>
            <p className="muted">{tr(...s.text)}</p>
            <details className="how">
              <summary>{tr("Como é feito", "How it is done")}</summary>
              <p>{tr(...s.how)}</p>
              <code>{s.sample}</code>
            </details>
            <button className="primary" disabled={busy !== null || (run !== null && shown < run.lines.length)} onClick={() => attack(s.id)}>
              {busy === s.id ? tr("Simulando…", "Simulating…") : tr("Simular ataque", "Simulate attack")}
            </button>
          </div>
        ))}
      </section>

      {error && <p role="alert" className="error">{error}</p>}

      {run && (
        <section className="card" ref={liveRef}>
          <h2>{tr("Ao vivo", "Live")} · {run.title} <span className="muted small-text">({run.technique})</span></h2>
          <Terminal run={run} shown={shown} />
          {shown >= run.lines.length && (
            <div className={`outcome ${run.outcome}`}>
              <strong>{tr(...OUTCOME[run.outcome])}</strong>
              <RunFacts run={run} />
              <button className="primary" onClick={onDone}>{tr("Ver no dashboard", "See on the dashboard")}</button>
            </div>
          )}
        </section>
      )}

      <section className="card">
        <div className="history-head">
          <h2>{tr("Histórico de ataques", "Attack history")}</h2>
          {history.length > 0 && (
            <button className="ghost" onClick={() => { if (confirm(tr("Apagar todo o histórico de ataques?", "Delete the whole attack history?"))) { setHistory([]); setCurrent(null); } }}>{tr("Limpar histórico", "Clear history")}</button>
          )}
        </div>
        {history.length === 0 ? (
          <p className="muted">{tr("Nenhum ataque ainda. Simule um acima: cada execução fica registrada aqui.", "No attacks yet. Simulate one above: every run is recorded here.")}</p>
        ) : (
          <>
            <p className="muted">
              {history.length} {tr("ataque(s)", "attack(s)")} · <span className="o-compromised">{counts.compromised} {tr("comprometido(s)", "compromised")}</span> ·{" "}
              <span className="o-partial">{counts.partial} {tr("com impacto parcial", "with partial impact")}</span> · <span className="o-blocked">{counts.blocked} {tr("bloqueado(s)", "blocked")}</span> · {counts.logged} {tr("só registrado(s)", "logged only")}
            </p>
            <div className="row">
              <select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label={tr("Filtrar por tipo", "Filter by type")}>
                <option value="all">{tr("Todos os tipos", "All types")}</option>
                {SCENARIOS.map((s) => <option key={s.id} value={s.id}>{tr(...s.title)}</option>)}
              </select>
            </div>
            <ul className="history">
              {list.map((r) => (
                <li key={r.id} className={open === r.id ? "open" : ""}>
                  <button className="history-row" onClick={() => setOpen(open === r.id ? null : r.id)} aria-expanded={open === r.id}>
                    <span className="muted">{new Date(r.startedAt).toLocaleString(locale())}</span>
                    <strong>{r.title}</strong>
                    <span>{r.technique}</span>
                    <span className="ip">{r.sourceIp}</span>
                    <span className={`tag o-${r.outcome}`}>{tr(...OUTCOME[r.outcome])}</span>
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
