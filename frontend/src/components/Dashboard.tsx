import { useCallback, useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { locale, td, tr } from "../i18n";
import { Alert, SecurityEvent, Severity, Summary, getAlerts, getEvents, getSummary, resolveAlert } from "../api";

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

  const load = useCallback(async () => {
    try {
      const [s, a, e] = await Promise.all([getSummary(), getAlerts(), getEvents()]);
      setSummary(s);
      setAlerts(a);
      setEvents(e);
      setError(null);
    } catch (err) {
      setError(td((err as Error).message));
    }
  }, []);

  useEffect(() => {
    load();
    const id = setInterval(load, 3000); // atualiza sozinho de 3 em 3 segundos
    return () => clearInterval(id);
  }, [load]);

  async function handleResolve(id: number) {
    try {
      await resolveAlert(id);
      await load();
    } catch (err) {
      setError(td((err as Error).message));
    }
  }

  const chartData =
    summary?.hourly.map((h) => ({
      hora: new Date(h.hour).toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" }),
      eventos: h.count,
    })) ?? [];

  return (
    <>
      {error && <p className="error">{error}</p>}

      <section className="kpis">
        <div className="card kpi">
          <span className="muted">{tr("Eventos analisados", "Events analysed")}</span>
          <strong>{summary?.totalEvents ?? "–"}</strong>
        </div>
        <div className="card kpi critical">
          <span className="muted">{tr("Alertas críticos abertos", "Open critical alerts")}</span>
          <strong>{summary?.openCriticalAlerts ?? "–"}</strong>
        </div>
        <div className="card kpi medium">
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
          <ResponsiveContainer>
            <BarChart data={chartData}>
              <CartesianGrid vertical={false} stroke="#1f2e48" />
              <XAxis dataKey="hora" stroke="#8d97a8" fontSize={12} tickLine={false} />
              <YAxis allowDecimals={false} stroke="#8d97a8" fontSize={12} tickLine={false} axisLine={false} />
              <Tooltip cursor={{ fill: "rgba(196,163,106,.08)" }} contentStyle={{ background: "#0f1a2d", border: "1px solid #1f2e48", borderRadius: 6 }} />
              <Bar dataKey="eventos" name={tr("eventos", "events")} fill="#c4a36a" radius={[2, 2, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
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
                    <td>{fmtTime(a.createdAt)}</td>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>{td(a.title)}</td>
                    <td>{a.sourceIp ?? "–"}</td>
                    <td className="muted">{td(a.description)}</td>
                    <td>{a.status === "OPEN" ? tr("Aberto", "Open") : tr(`Resolvido (${a.resolvedBy})`, `Resolved (${a.resolvedBy})`)}</td>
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
                    <td>{fmtTime(e.occurredAt)}</td>
                    <td>{TYPE_LABEL[e.type] ? tr(...TYPE_LABEL[e.type]) : e.type}</td>
                    <td><SeverityBadge severity={e.severity} /></td>
                    <td>{e.sourceIp}</td>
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
