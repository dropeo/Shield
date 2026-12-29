import { demoFetch } from "./demo";
import { getLang, td } from "./i18n";

export type Role = "ADMIN" | "ANALYST";
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type EventType = "FAILED_LOGIN" | "TRAFFIC" | "SUSPICIOUS_ACCESS" | "ADMIN_ACTIVITY";

export interface LoginResponse {
  token: string;
  username: string;
  role: Role;
  expiresInMs: number;
}

export interface SecurityEvent {
  id: number;
  type: EventType;
  severity: Severity;
  sourceIp: string;
  message: string | null;
  requestsPerMinute: number | null;
  occurredAt: string;
}

export interface Alert {
  id: number;
  severity: Severity;
  ruleName: string;
  title: string;
  description: string | null;
  sourceIp: string | null;
  status: "OPEN" | "RESOLVED";
  createdAt: string;
  resolvedAt: string | null;
  resolvedBy: string | null;
}

export interface Summary {
  totalEvents: number;
  openCriticalAlerts: number;
  openMediumAlerts: number;
  resolvedIncidents: number;
  hourly: { hour: string; count: number }[];
}

export interface SimulationResult {
  scenario: string;
  eventsCreated: number;
  alertsGenerated: number;
  alertTitles: string[];
}

const KEY = "cybershield.session";

// Static demo build (VITE_DEMO=true): the API runs in the browser, see demo.ts.
export const DEMO = import.meta.env.VITE_DEMO === "true";
const http = (path: string, init?: RequestInit) => (DEMO ? demoFetch(path, init) : fetch(path, init));

let memory: LoginResponse | null = null; // usada quando o browser bloqueia o sessionStorage

export function loadSession(): LoginResponse | null {
  if (memory) return memory;
  try {
    const raw = sessionStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as LoginResponse) : null;
  } catch {
    return null;
  }
}

export function saveSession(session: LoginResponse | null): void {
  memory = null;
  try {
    if (session) sessionStorage.setItem(KEY, JSON.stringify(session));
    else sessionStorage.removeItem(KEY);
  } catch {
    memory = session; // sessionStorage indisponível: a sessão dura até recarregar a página
  }
}

async function errorMessage(res: Response): Promise<string> {
  try {
    const body = await res.json();
    if (body && typeof body.error === "string") return td(body.error);
  } catch {
    /* resposta sem JSON */
  }
  return `${getLang() === "pt" ? "Erro" : "Error"} ${res.status}`;
}

// O scanner espera até 8 s por cada URL; 20 s dá margem e evita pedidos pendurados para sempre
const REQUEST_TIMEOUT_MS = 20_000;

/** Um pedido com tempo limite. As falhas de rede do browser ("Failed to fetch") saem com um texto que se percebe. */
async function send(path: string, init: RequestInit): Promise<Response> {
  try {
    return await http(path, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS), ...init });
  } catch (e) {
    if (e instanceof DOMException && e.name === "TimeoutError") {
      throw new Error(getLang() === "pt" ? "O servidor demorou demasiado a responder" : "The server took too long to respond");
    }
    if (e instanceof TypeError) {
      throw new Error(getLang() === "pt" ? "Não foi possível contactar o servidor" : "Could not reach the server");
    }
    throw e;
  }
}

export async function login(username: string, password: string): Promise<LoginResponse> {
  const res = await send("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) {
    // Uma conta bloqueada (429) ou o servidor em baixo não são credenciais erradas
    if (res.status === 401) throw new Error(td("Credenciais inválidas"));
    throw new Error(await errorMessage(res));
  }
  return res.json();
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const session = loadSession();
  const res = await send(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(session ? { Authorization: `Bearer ${session.token}` } : {}),
    },
  });
  if (res.status === 401) {
    saveSession(null);
    window.location.reload();
    throw new Error(td("Sessão expirada"));
  }
  if (!res.ok) {
    throw new Error(await errorMessage(res));
  }
  return res.json() as Promise<T>;
}

export const getSummary = () => request<Summary>("/api/dashboard/summary");
export const getEvents = () => request<SecurityEvent[]>("/api/events");
export const getAlerts = () => request<Alert[]>("/api/alerts");
export const resolveAlert = (id: number) => request<Alert>(`/api/alerts/${id}/resolve`, { method: "POST" });
export const simulate = (scenario: string) =>
  request<SimulationResult>(`/api/simulator/${scenario}`, { method: "POST" });

export interface LogFinding { kind: string; severity: Severity; ip: string; count: number; sample: string }
export const ingestFindings = (findings: LogFinding[]) =>
  request<SimulationResult>("/api/logs/ingest", { method: "POST", body: JSON.stringify({ findings }), headers: { "Content-Type": "application/json" } });

export type FindingSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH";

export interface Finding {
  category: string;
  severity: FindingSeverity;
  title: string;
  description: string;
  recommendation: string;
}

export interface TlsInfo {
  protocol: string | null;
  issuer: string | null;
  expiresAt: string | null;
  daysLeft: number | null;
  error: string | null;
}

export interface ScanResult {
  url: string;
  finalUrl: string;
  statusCode: number;
  redirectChain: string[];
  scannedAt: string;
  score: number;
  grade: string;
  tls: TlsInfo | null;
  findings: Finding[];
  passedChecks: string[];
  headers: Record<string, string>;
}

export const scanSite = (url: string, authorized: boolean) =>
  request<ScanResult>("/api/scanner/scan", { method: "POST", body: JSON.stringify({ url, authorized, lang: getLang() }) });
