import { useCallback, useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Alert, SecurityEvent, Severity, Summary, getAlerts, getEvents, getSummary, resolveAlert } from "../api";

const SEVERITY_LABEL: Record<Severity, string> = {
  LOW: "Baixa",
  MEDIUM: "Média",
  HIGH: "Alta",
  CRITICAL: "Crítica",
};

const TYPE_LABEL: Record<string, string> = {
  FAILED_LOGIN: "Login falhado",
  TRAFFIC: "Tráfego",
  SUSPICIOUS_ACCESS: "Acesso suspeito",
  ADMIN_ACTIVITY: "Atividade administrativa",
};

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity.toLowerCase()}`}>{SEVERITY_LABEL[severity]}</span>;
}

const fmtTime = (iso: string) => new Date(iso).toLocaleTimeString("pt-BR");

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
      setError((err as Error).message);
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
      setError((err as Error).message);
    }
  }

  const chartData =
    summary?.hourly.map((h) => ({
      hora: new Date(h.hour).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" }),
      eventos: h.count,
    })) ?? [];

  return (
    <>
      {error && <p className="error">{error}</p>}

      <section className="kpis">
        <div className="card kpi">
          <span className="muted">Eventos analisados</span>
          <strong>{summary?.totalEvents ?? "–"}</strong>
        </div>
        <div className="card kpi critical">
          <span className="muted">Alertas críticos abertos</span>
          <strong>{summary?.openCriticalAlerts ?? "–"}</strong>
        </div>
        <div className="card kpi medium">
          <span className="muted">Alertas médios abertos</span>
          <strong>{summary?.openMediumAlerts ?? "–"}</strong>
        </div>
        <div className="card kpi ok">
          <span className="muted">Incidentes resolvidos</span>
          <strong>{summary?.resolvedIncidents ?? "–"}</strong>
        </div>
      </section>

      <section className="card">
        <h2>Atividade por hora (últimas 24h)</h2>
        <div className="chart-box">
          <ResponsiveContainer>
            <BarChart data={chartData}>
              <CartesianGrid vertical={false} stroke="#1f2e48" />
              <XAxis dataKey="hora" stroke="#8d97a8" fontSize={12} tickLine={false} />
              <YAxis allowDecimals={false} stroke="#8d97a8" fontSize={12} tickLine={false} axisLine={false} />
              <Tooltip cursor={{ fill: "rgba(196,163,106,.08)" }} contentStyle={{ background: "#0f1a2d", border: "1px solid #1f2e48", borderRadius: 6 }} />
              <Bar dataKey="eventos" fill="#c4a36a" radius={[2, 2, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      <section className="card">
        <h2>Alertas e incidentes</h2>
        {alerts.length === 0 ? (
          <p className="muted">Sem alertas. Vai ao Simulador e gera um cenário.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Hora</th><th>Gravidade</th><th>Alerta</th><th>IP</th><th>Detalhe</th><th>Estado</th><th></th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td>{fmtTime(a.createdAt)}</td>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>{a.title}</td>
                    <td>{a.sourceIp ?? "–"}</td>
                    <td className="muted">{a.description}</td>
                    <td>{a.status === "OPEN" ? "Aberto" : `Resolvido (${a.resolvedBy})`}</td>
                    <td>
                      {a.status === "OPEN" && (
                        <button className="primary small" onClick={() => handleResolve(a.id)}>Encerrar</button>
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
        <h2>Últimos eventos</h2>
        {events.length === 0 ? (
          <p className="muted">Ainda não há eventos.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Hora</th><th>Tipo</th><th>Gravidade</th><th>IP de origem</th><th>Mensagem</th></tr>
              </thead>
              <tbody>
                {events.slice(0, 25).map((e) => (
                  <tr key={e.id}>
                    <td>{fmtTime(e.occurredAt)}</td>
                    <td>{TYPE_LABEL[e.type] ?? e.type}</td>
                    <td><SeverityBadge severity={e.severity} /></td>
                    <td>{e.sourceIp}</td>
                    <td className="muted">
                      {e.message}
                      {e.requestsPerMinute != null && ` (${e.requestsPerMinute} pedidos/min)`}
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
