// Demo mode (VITE_DEMO=true): an in-browser stand-in for the Spring Boot API, so the dashboard runs
// on static hosting. It mirrors the backend's detection rules (DetectionService) and simulator
// scenarios (SimulatorService); data lives in localStorage. The site scanner still runs for real,
// through a serverless function (frontend/api/scanner/scan.js).
import type { Alert, EventType, LoginResponse, SecurityEvent, Severity } from "./api";

const KEY = "cybershield.demo";
export const DEMO_USERS: Record<string, { password: string; role: LoginResponse["role"] }> = {
  admin: { password: "demo1234", role: "ADMIN" },
  analyst: { password: "demo1234", role: "ANALYST" },
};
const IPS = ["203.0.113.10", "203.0.113.25", "198.51.100.7", "198.51.100.42", "192.0.2.88"];
const BRUTE_FORCE = { threshold: 5, windowMs: 15_000, cooldownMs: 60_000 };
const SPIKE_FACTOR = 10;

interface Db { events: SecurityEvent[]; alerts: Alert[]; seq: number }

const ip = () => IPS[Math.floor(Math.random() * IPS.length)];
const iso = (t: number) => new Date(t).toISOString();

function seed(): Db {
  const db: Db = { events: [], alerts: [], seq: 0 };
  const now = Date.now();
  // A quiet day of background traffic, so the 24h chart and the spike baseline have history.
  for (let h = 23; h >= 0; h--) {
    for (let i = 0, n = 2 + Math.floor(Math.random() * 4); i < n; i++) {
      record(db, "TRAFFIC", "LOW", "192.168.1.10", "Tráfego normal", 80 + Math.floor(Math.random() * 41), now - h * 3_600_000 - i * 600_000);
    }
    if (h % 5 === 0) record(db, "FAILED_LOGIN", "LOW", ip(), "Login falhado para o usuário 'maria.silva'", null, now - h * 3_600_000);
  }
  record(db, "SUSPICIOUS_ACCESS", "MEDIUM", ip(), "Tentativa de acesso a /admin/config sem permissões", null, now - 7_200_000);
  const resolved = db.alerts[0];
  if (resolved) Object.assign(resolved, { status: "RESOLVED", resolvedAt: iso(now - 3_600_000), resolvedBy: "admin" });
  return db;
}

let memory: Db | null = null; // used when storage is blocked or full: the demo then lasts until the page is reloaded
const load = (): Db => { if (memory) return memory; try { return JSON.parse(localStorage.getItem(KEY)!) || seed(); } catch { return seed(); } };
const save = (db: Db) => {
  try {
    localStorage.setItem(KEY, JSON.stringify(db));
    memory = null;
  } catch {
    memory = db;
  }
};

function alert(db: Db, severity: Severity, ruleName: string, title: string, description: string, sourceIp: string): Alert {
  const a: Alert = { id: ++db.seq, severity, ruleName, title, description, sourceIp, status: "OPEN", createdAt: iso(Date.now()), resolvedAt: null, resolvedBy: null };
  db.alerts.push(a);
  return a;
}

// Same rules as the backend's DetectionService.
function record(db: Db, type: EventType, severity: Severity, sourceIp: string, message: string, rpm: number | null, at: number): Alert[] {
  const event: SecurityEvent = { id: ++db.seq, type, severity, sourceIp, message, requestsPerMinute: rpm, occurredAt: iso(at) };
  db.events.push(event);
  if (type === "FAILED_LOGIN") {
    const failures = db.events.filter((e) => e.type === type && e.sourceIp === sourceIp && at - BRUTE_FORCE.windowMs <= Date.parse(e.occurredAt) && Date.parse(e.occurredAt) <= at).length;
    const open = db.alerts.some((a) => a.ruleName === "BRUTE_FORCE" && a.sourceIp === sourceIp && a.status === "OPEN" && Date.now() - Date.parse(a.createdAt) < BRUTE_FORCE.cooldownMs);
    if (failures >= BRUTE_FORCE.threshold && !open) {
      return [alert(db, "CRITICAL", "BRUTE_FORCE", "Possível ataque de força bruta", `${failures} logins falhados em 15 segundos`, sourceIp)];
    }
  }
  if (type === "TRAFFIC" && rpm != null) {
    const history = db.events.filter((e) => e.type === "TRAFFIC" && e.id < event.id && e.requestsPerMinute != null).slice(-20).map((e) => e.requestsPerMinute!).sort((a, b) => a - b);
    if (history.length >= 3) {
      const m = history.length, median = m % 2 ? history[(m - 1) / 2] : (history[m / 2 - 1] + history[m / 2]) / 2;
      const baseline = Math.max(median, 1);
      if (rpm > SPIKE_FACTOR * baseline) {
        return [alert(db, "MEDIUM", "TRAFFIC_SPIKE", "Tráfego anormal", `${rpm} pedidos/min contra uma mediana histórica de ${Math.round(baseline)}`, sourceIp)];
      }
    }
  }
  if (type === "SUSPICIOUS_ACCESS") return [alert(db, "MEDIUM", "SUSPICIOUS_ACCESS", "Acesso suspeito", message, sourceIp)];
  return [];
}

function simulate(db: Db, scenario: string) {
  const now = Date.now();
  const alerts: Alert[] = [];
  let events = 0;
  const add = (...args: Parameters<typeof record> extends [Db, ...infer R] ? R : never) => { events++; alerts.push(...record(db, ...args)); };
  switch (scenario) {
    case "failed-login": add("FAILED_LOGIN", "LOW", ip(), "Login falhado para o usuário 'maria.silva'", null, now); break;
    case "brute-force": { const src = ip(); for (let i = 5; i >= 0; i--) add("FAILED_LOGIN", "MEDIUM", src, "Login falhado para o usuário 'admin'", null, now - i * 2000); break; }
    case "abnormal-traffic": add("TRAFFIC", "HIGH", "192.168.1.10", "Aumento repentino de pedidos HTTP", 5000, now); break;
    case "suspicious-access": add("SUSPICIOUS_ACCESS", "MEDIUM", ip(), "Tentativa de acesso a /admin/config sem permissões", null, now); break;
    case "admin-activity": add("ADMIN_ACTIVITY", "LOW", "192.168.1.5", "Permissões do usuário 'joao.pereira' alteradas para ADMIN", null, now); break;
    default: throw [400, "Cenário desconhecido"];
  }
  return { scenario, eventsCreated: events, alertsGenerated: alerts.length, alertTitles: alerts.map((a) => a.title) };
}

// Findings from the log analyzer become events; MEDIUM and above also open an alert.
function ingest(db: Db, body: Record<string, unknown>) {
  const findings = (Array.isArray(body.findings) ? body.findings : []).slice(0, 100) as { kind: string; severity: Severity; ip: string; count: number; sample: string }[];
  const alerts: Alert[] = [];
  const now = Date.now();
  for (const f of findings) {
    const type: EventType = f.kind === "Força bruta" ? "FAILED_LOGIN" : "SUSPICIOUS_ACCESS";
    const msg = `${f.kind} detectado em log (${f.count}×): ${String(f.sample).slice(0, 120)}`;
    db.events.push({ id: ++db.seq, type, severity: f.severity, sourceIp: String(f.ip).slice(0, 45), message: msg, requestsPerMinute: null, occurredAt: iso(now) });
    if (f.severity !== "LOW") alerts.push(alert(db, f.severity === "CRITICAL" || f.severity === "HIGH" ? "CRITICAL" : "MEDIUM", "LOG_ANALYZER", f.kind, msg, String(f.ip)));
  }
  return { scenario: "log-ingest", eventsCreated: findings.length, alertsGenerated: alerts.length, alertTitles: [...new Set(alerts.map((a) => a.title))] };
}

function summary(db: Db) {
  const start = Math.floor(Date.now() / 3_600_000) * 3_600_000 - 23 * 3_600_000;
  const hourly = Array.from({ length: 24 }, (_, i) => ({ hour: iso(start + i * 3_600_000), count: 0 }));
  for (const e of db.events) {
    const slot = hourly[Math.floor((Date.parse(e.occurredAt) - start) / 3_600_000)];
    if (slot) slot.count++;
  }
  const open = (s: Severity) => db.alerts.filter((a) => a.severity === s && a.status === "OPEN").length;
  return { totalEvents: db.events.length, openCriticalAlerts: open("CRITICAL"), openMediumAlerts: open("MEDIUM"), resolvedIncidents: db.alerts.filter((a) => a.status === "RESOLVED").length, hourly };
}

function route(method: string, path: string, body: Record<string, unknown>, user: string | null): unknown {
  if (path === "/api/auth/login") {
    const u = DEMO_USERS[String(body.username)];
    if (!u || u.password !== body.password) throw [401, "Credenciais inválidas"];
    return { token: "demo." + body.username, username: body.username, role: u.role, expiresInMs: 3_600_000 };
  }
  if (!user) throw [401, "Sessão expirada"];
  const db = load();
  let out: unknown;
  if (path === "/api/dashboard/summary") out = summary(db);
  else if (path === "/api/events") out = [...db.events].reverse().slice(0, 200);
  else if (path === "/api/alerts") out = [...db.alerts].reverse();
  else if (method === "POST" && /^\/api\/alerts\/\d+\/resolve$/.test(path)) {
    const a = db.alerts.find((x) => x.id === Number(path.split("/")[3]));
    if (!a) throw [404, "Alerta não encontrado"];
    // As in the backend: resolving again keeps who closed it first, and when
    if (a.status === "OPEN") Object.assign(a, { status: "RESOLVED", resolvedAt: iso(Date.now()), resolvedBy: user });
    out = a;
  } else if (method === "POST" && path.startsWith("/api/simulator/")) out = simulate(db, path.slice(15));
  else if (method === "POST" && path === "/api/logs/ingest") out = ingest(db, body);
  else throw [404, "Não encontrado"];
  save(db);
  return out;
}

const json = (status: number, data: unknown) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

export async function demoFetch(input: string, init: RequestInit = {}): Promise<Response> {
  if (input.startsWith("/api/scanner/")) return fetch(input, init); // real scan, serverless
  await new Promise((r) => setTimeout(r, 120));
  const auth = new Headers(init.headers).get("Authorization") || "";
  const user = auth.startsWith("Bearer demo.") ? auth.slice(12) : null;
  try {
    return json(200, route((init.method || "GET").toUpperCase(), input, JSON.parse(String(init.body || "{}")), user && DEMO_USERS[user] ? user : null));
  } catch (e) {
    if (Array.isArray(e)) return json(e[0], { error: e[1] });
    throw e;
  }
}
