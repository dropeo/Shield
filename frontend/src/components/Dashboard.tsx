import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { locale, td, tr } from "../i18n";
import { Alert, SecurityEvent, Severity, Summary, getAlerts, getEvents, getSummary, resolveAlert } from "../api";

// A biblioteca de gráficos é a maior parte do download: os números e os alertas não esperam por ela
const HourlyChart = lazy(() => import("./HourlyChart"));

const SEVERITY_LABEL: Record<Severity, [string, string]> = {
  LOW: ["Baixa", "Low"],
  MEDIUM: ["Média", "Medium"],
  HIGH: ["Alta", "High"],
  CRITICAL: ["Crítica", "Critical"],
};

const TYPE_LABEL: Record<string, [string, string]> = {
  FAILED_LOGIN: ["Login falhado", "Failed login"],
  TRAFFIC: ["Tráfego", "Traffic"],
  SUSPICIOUS_ACCESS: ["Acesso suspeito", "Suspicious access"],
  ADMIN_ACTIVITY: ["Atividade administrativa", "Admin activity"],
};

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity.toLowerCase()}`}>{tr(...SEVERITY_LABEL[severity])}</span>;
}

const fmtTime = (iso: string) => new Date(iso).toLocaleTimeString(locale());

export default function Dashboard() {
  const [summary, setSummary] = useState<Summary | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [error, setError] = useState<string | null>(null);

  const latest = useRef(0);
  const pending = useRef(0);
  const load = useCallback(async () => {
    const run = ++latest.current;
    pending.current++;
    try {
      const [s, a, e] = await Promise.all([getSummary(), getAlerts(), getEvents()]);
      if (run !== latest.current) return; // uma resposta lenta não pode substituir outra mais recente
      setSummary(s);
      setAlerts(a);
      setEvents(e);
      setError(null);
    } catch (err) {
      if (run === latest.current) setError(td((err as Error).message));
    } finally {
      pending.current--;
    }
  }, []);

  useEffect(() => {
    load();
    // Atualiza sozinho de 3 em 3 segundos; com o separador escondido para, e volta a ler assim que reaparece
    // Com o servidor lento, espera pela resposta em vez de juntar mais três pedidos a cada 3 segundos
    const refresh = () => { if (!document.hidden && !pending.current) load(); };
    const id = setInterval(refresh, 3000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      clearInterval(id);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [load]);

  async function handleResolve(id: number) {
    try {
      await resolveAlert(id);
      await load();
    } catch (err) {
      setError(td((err as Error).message));
    }
  }

  return (
    <>
      {error && <p role="alert" className="error">{error}</p>}

      <section className="kpis">
        <div className="card kpi">
          <span className="muted">{tr("Eventos analisados", "Events analysed")}</span>
          <strong>{summary?.totalEvents ?? "–"}</strong>
        </div>
        <div className={`card kpi critical${summary?.openCriticalAlerts === 0 ? " zero" : ""}`}>
          <span className="muted">{tr("Alertas críticos abertos", "Open critical alerts")}</span>
          <strong>{summary?.openCriticalAlerts ?? "–"}</strong>
        </div>
        <div className={`card kpi medium${summary?.openMediumAlerts === 0 ? " zero" : ""}`}>
          <span className="muted">{tr("Alertas médios abertos", "Open medium alerts")}</span>
          <strong>{summary?.openMediumAlerts ?? "–"}</strong>
        </div>
        <div className="card kpi ok">
          <span className="muted">{tr("Incidentes resolvidos", "Resolved incidents")}</span>
          <strong>{summary?.resolvedIncidents ?? "–"}</strong>
        </div>
      </section>

      <section className="card">
        <h2>{tr("Atividade por hora (últimas 24h)", "Activity per hour (last 24h)")}</h2>
        <div className="chart-box">
          <Suspense fallback={null}>
            <HourlyChart hourly={summary?.hourly ?? []} />
          </Suspense>
        </div>
      </section>

      <section className="card">
        <h2>{tr("Alertas e incidentes", "Alerts and incidents")}</h2>
        {alerts.length === 0 ? (
          <p className="muted">{tr("Sem alertas. Vai ao Simulador e gera um cenário.", "No alerts. Go to the Simulator and run a scenario.")}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{tr("Hora", "Time")}</th><th>{tr("Gravidade", "Severity")}</th><th>{tr("Alerta", "Alert")}</th><th>IP</th><th>{tr("Detalhe", "Detail")}</th><th>{tr("Estado", "Status")}</th><th></th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td className="num">{fmtTime(a.createdAt)}</td>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>{td(a.title)}</td>
                    <td className="ip">{a.sourceIp ?? "–"}</td>
                    <td className="muted">{td(a.description)}</td>
                    <td><span className={a.status === "OPEN" ? "state open" : "state"}>{a.status === "OPEN" ? tr("Aberto", "Open") : tr(`Resolvido (${a.resolvedBy})`, `Resolved (${a.resolvedBy})`)}</span></td>
                    <td>
                      {a.status === "OPEN" && (
                        <button className="primary small" onClick={() => handleResolve(a.id)}>{tr("Encerrar", "Close")}</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2>{tr("Últimos eventos", "Latest events")}</h2>
        {events.length === 0 ? (
          <p className="muted">{tr("Ainda não há eventos.", "No events yet.")}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>{tr("Hora", "Time")}</th><th>{tr("Tipo", "Type")}</th><th>{tr("Gravidade", "Severity")}</th><th>{tr("IP de origem", "Source IP")}</th><th>{tr("Mensagem", "Message")}</th></tr>
              </thead>
              <tbody>
                {events.slice(0, 25).map((e) => (
                  <tr key={e.id}>
                    <td className="num">{fmtTime(e.occurredAt)}</td>
                    <td>{TYPE_LABEL[e.type] ? tr(...TYPE_LABEL[e.type]) : e.type}</td>
                    <td><SeverityBadge severity={e.severity} /></td>
                    <td className="ip">{e.sourceIp}</td>
                    <td className="muted">
                      {td(e.message)}
                      {e.requestsPerMinute != null && ` (${e.requestsPerMinute} ${tr("pedidos/min", "requests/min")})`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
