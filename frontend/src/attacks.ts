// Attack runs for the simulator: each run picks a technique, source, target and outcome at random,
// so repeated runs look like different real attacks. Runs are kept in localStorage (attack history).
// Texts are written in the language active when the run happens, like a real log.
import { locale, tr } from "./i18n";
import { write } from "./storage";
export type Actor = "atk" | "srv" | "ids";
export type Line = [Actor, string];
export type Outcome = "blocked" | "partial" | "compromised" | "logged";

export interface AttackRun {
  id: string;
  scenario: string;
  title: string;
  technique: string;
  sourceIp: string;
  target: string;
  achieved: string;
  impact: string;
  outcome: Outcome;
  startedAt: string;
  lines: Line[];
  alerts?: string[];
}

const pick = <T,>(a: readonly T[]) => a[Math.floor(Math.random() * a.length)];
const int = (a: number, b: number) => a + Math.floor(Math.random() * (b - a + 1));
const shuffle = <T,>(a: T[]) => a.map((v) => [Math.random(), v] as const).sort((x, y) => x[0] - y[0]).map(([, v]) => v);
const extIp = () => `${pick(["185.220.101", "45.146.165", "103.75.201", "91.240.118", "194.26.192"])}.${int(2, 254)}`;
const USERS = ["admin", "maria.silva", "joao.pereira", "ana.costa", "suporte", "financeiro"];
const COMMON = ["123456", "admin", "password", "qwerty", "admin123", "letmein", "Senha@123", "brasil2026", "welcome1", "iloveyou"];

function failedLogin(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const user = pick(USERS), ip = `10.0.${int(1, 9)}.${int(10, 200)}`;
  return {
    technique: tr("Erro de digitação", "Typo"), sourceIp: ip, target: tr(`conta ${user}`, `account ${user}`), outcome: "logged",
    achieved: tr("Nada — uma tentativa isolada, típica de usuário que errou a senha.", "Nothing — a single attempt, typical of a user who mistyped the password."), impact: tr("Nenhum", "None"),
    lines: [
      ["atk", `POST /login  user=${user}  pass=${pick(["Verao2025", "minhasenha1", "Maria#2026", "senha123"])}`],
      ["srv", tr("401 Unauthorized  (senha incorreta)", "401 Unauthorized  (wrong password)")],
      ["ids", tr("evento FAILED_LOGIN registrado · 1 falha nos últimos 15 s (limite: 5)", "FAILED_LOGIN event logged · 1 failure in the last 15 s (threshold: 5)")],
      ["ids", tr("abaixo do limite → apenas registrado, sem alerta", "below threshold → logged only, no alert")],
    ],
  };
}

function bruteForce(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const ip = extIp(), kind = pick(["dict", "spray", "stuffing"] as const);
  const technique = { dict: tr("Dicionário", "Dictionary"), spray: "Password spraying", stuffing: "Credential stuffing" }[kind];
  const lines: Line[] = [];
  let target: string, tries: [string, string][];
  if (kind === "dict") {
    const user = pick(["admin", "suporte", "financeiro"]);
    target = tr(`conta ${user}`, `account ${user}`);
    lines.push(["atk", tr(`dicionário senhas-comuns.txt (10 000 entradas) contra o usuário ${user}`, `dictionary common-passwords.txt (10,000 entries) against user ${user}`)]);
    tries = shuffle(COMMON).slice(0, int(6, 8)).map((p) => [user, p]);
  } else if (kind === "spray") {
    const pass = pick(["Senha@123", "brasil2026", "Mudar123"]);
    target = tr("várias contas", "many accounts");
    lines.push(["atk", tr(`uma senha comum ("${pass}") testada em muitas contas, para não travar nenhuma`, `one common password ("${pass}") tried on many accounts, so none gets locked`)]);
    tries = shuffle(USERS).slice(0, 6).map((u) => [u, pass]);
  } else {
    target = tr("contas vazadas", "leaked accounts");
    lines.push(["atk", tr("lista de e-mail/senha vazada de outro site, testada aqui (reuso de senha)", "email/password list leaked from another site, tried here (password reuse)")]);
    tries = shuffle(USERS).slice(0, 6).map((u) => [u, `${pick(COMMON)}${int(1, 99)}`]);
  }
  const success = Math.random() < 0.3;
  tries.forEach(([u, p], i) => {
    lines.push(["atk", `POST /login  user=${u}  pass=${p}`]);
    const last = i === tries.length - 1;
    lines.push(["srv", success && last ? tr("200 OK  · sessão criada", "200 OK  · session created") : "401 Unauthorized"]);
    if (i === 4) {
      const secs = int(6, 12);
      lines.push(["ids", tr(`5 falhas do IP ${ip} em ${secs} s ≥ limite (5 em 15 s)`, `5 failures from IP ${ip} in ${secs} s ≥ threshold (5 in 15 s)`)]);
      lines.push(["ids", tr("ALERTA CRÍTICO: possível ataque de força bruta", "CRITICAL ALERT: possible brute-force attack")]);
    }
  });
  const hit = tries[tries.length - 1];
  if (success) lines.push(["ids", tr(`login bem-sucedido logo após o ataque → conta ${hit[0]} marcada como suspeita`, `successful login right after the attack → account ${hit[0]} flagged as suspicious`)]);
  return {
    technique, sourceIp: ip, target, outcome: success ? "compromised" : "blocked",
    achieved: success ? tr(`Entrou na conta ${hit[0]} com a senha fraca "${hit[1]}".`, `Got into account ${hit[0]} with the weak password "${hit[1]}".`) : tr(`Nenhum acesso após ${tries.length} tentativas.`, `No access after ${tries.length} attempts.`),
    impact: success ? tr(`Conta ${hit[0]} comprometida — trocar a senha e encerrar sessões`, `Account ${hit[0]} compromised — change the password and end its sessions`) : tr("Nenhum; IP sinalizado para bloqueio", "None; IP flagged for blocking"),
    lines,
  };
}

function abnormalTraffic(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const kind = pick(["flood", "scrape", "login"] as const);
  const technique = { flood: "HTTP flood (botnet)", scrape: tr("Scraping agressivo", "Aggressive scraping"), login: tr("Flood no login", "Login flood") }[kind];
  const path = kind === "login" ? "/login" : kind === "scrape" ? "/api/produtos?page=*" : pick(["/", "/busca?q=*", "/api/produtos"]);
  const rpm = int(3500, 9000), base = int(250, 400), p95 = (int(18, 45) / 10).toLocaleString(locale(), { minimumFractionDigits: 1 });
  const bots = kind === "scrape" ? int(3, 12) : int(800, 2500);
  const ip = kind === "scrape" ? extIp() : `${bots} IPs (botnet)`;
  const pages = int(4, 20), mins = int(2, 9);
  return {
    technique, sourceIp: ip, target: `GET ${path}`, outcome: "partial",
    achieved: kind === "scrape" ? tr(`Copiou cerca de ${pages} mil páginas de produtos antes do alerta.`, `Copied about ${pages},000 product pages before the alert.`) : tr(`Deixou o site lento (p95 ${p95} s) por cerca de ${mins} min.`, `Slowed the site down (p95 ${p95} s) for about ${mins} min.`),
    impact: kind === "scrape" ? tr("Catálogo e preços copiados por terceiros", "Catalogue and prices copied by a third party") : tr("Disponibilidade degradada para clientes reais", "Degraded availability for real customers"),
    lines: [
      ["ids", tr(`linha de base: ~${base} pedidos/min`, `baseline: ~${base} requests/min`)],
      ["atk", tr(`${bots} ${bots > 50 ? "máquinas" : "processos"} pedindo GET ${path} em paralelo`, `${bots} ${bots > 50 ? "machines" : "processes"} requesting GET ${path} in parallel`)],
      ["srv", tr(`${rpm.toLocaleString(locale())} pedidos/min · latência p95 subiu de 80 ms para ${p95} s`, `${rpm.toLocaleString(locale())} requests/min · p95 latency rose from 80 ms to ${p95} s`)],
      ["ids", tr(`${rpm.toLocaleString(locale())} > 10 × linha de base → pico anormal`, `${rpm.toLocaleString(locale())} > 10 × baseline → abnormal spike`)],
      ["ids", tr("ALERTA ALTO: aumento repentino de tráfego", "HIGH ALERT: sudden traffic surge")],
    ],
  };
}

function suspiciousAccess(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const user = pick(USERS.slice(1)), ip = `10.0.${int(1, 9)}.${int(10, 200)}`;
  const v = pick([
    { technique: "Forced browsing", req: "GET /admin/config", note: tr("URL adivinhado, sem link na interface", "guessed URL, not linked in the UI") },
    { technique: "IDOR", req: `GET /api/contas/${int(1000, 1999)}`, note: tr("troca o número da própria conta pelo de outro cliente", "swaps their own account number for another customer's") },
    { technique: tr("Exportação indevida", "Unauthorised export"), req: "GET /admin/users/export.csv", note: tr("tenta baixar a lista de usuários", "tries to download the user list") },
    { technique: tr("Backup exposto", "Exposed backup"), req: "GET /backup/db-2026-12.sql.gz", note: tr("procura cópias de segurança deixadas no servidor", "looks for backups left on the server") },
  ]);
  return {
    technique: v.technique, sourceIp: ip, target: v.req.slice(4), outcome: "blocked",
    achieved: tr("Nada — o pedido foi negado (403).", "Nothing — the request was denied (403)."), impact: tr(`Nenhum; sessão de ${user} sob observação`, `None; ${user}'s session under watch`),
    lines: [
      ["atk", tr(`sessão válida de usuário comum (${user}, role=USER)`, `valid session of a regular user (${user}, role=USER)`)],
      ["atk", `${v.req}   (${v.note})`],
      ["srv", tr("403 Forbidden  (permissão insuficiente)", "403 Forbidden  (insufficient permission)")],
      ["ids", tr("acesso negado a recurso restrito → SUSPICIOUS_ACCESS", "access denied to a restricted resource → SUSPICIOUS_ACCESS")],
      ["ids", tr("ALERTA MÉDIO: acesso suspeito", "MEDIUM ALERT: suspicious access")],
    ],
  };
}

function adminActivity(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const user = pick(USERS.slice(1));
  const v = pick([
    { req: `PATCH /users/${user}  { role: USER → ADMIN }`, what: tr(`promoveu ${user} a ADMIN`, `promoted ${user} to ADMIN`) },
    { req: `POST /users/${user}/mfa/disable`, what: tr(`desativou o MFA de ${user}`, `turned off MFA for ${user}`) },
    { req: "GET /admin/clientes/export.csv", what: tr("exportou a lista de clientes", "exported the customer list") },
  ]);
  return {
    technique: tr("Ação administrativa", "Admin action"), sourceIp: "192.168.1.5", target: v.req.split("  ")[0].split(" ")[1], outcome: "logged",
    achieved: tr(`O administrador ${v.what} (ação legítima).`, `The administrator ${v.what} (legitimate action).`), impact: tr("Alteração sensível registrada na auditoria", "Sensitive change recorded in the audit log"),
    lines: [
      ["atk", tr("admin autenticado (192.168.1.5)", "admin signed in (192.168.1.5)")],
      ["atk", v.req],
      ["srv", "200 OK"],
      ["ids", tr("ação sensível → ADMIN_ACTIVITY gravado na auditoria (quem, o quê, quando)", "sensitive action → ADMIN_ACTIVITY written to the audit log (who, what, when)")],
      ["ids", tr("ação legítima → sem alerta", "legitimate action → no alert")],
    ],
  };
}

const BUILDERS: Record<string, () => Omit<AttackRun, "id" | "scenario" | "title" | "startedAt">> = {
  "failed-login": failedLogin, "brute-force": bruteForce, "abnormal-traffic": abnormalTraffic,
  "suspicious-access": suspiciousAccess, "admin-activity": adminActivity,
};

// randomUUID only exists on HTTPS and localhost: over plain HTTP on the local network it stopped every simulation
const runId = () => crypto.randomUUID?.() ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;

export function newRun(scenario: string, title: string): AttackRun {
  return { id: runId(), scenario, title, startedAt: new Date().toISOString(), ...BUILDERS[scenario]() };
}

const KEY = "cybershield.history";
/** A damaged value in storage is an empty history, never a page that does not open. */
export const loadHistory = (): AttackRun[] => {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(KEY) ?? "[]");
    return Array.isArray(saved) ? saved.filter((r) => r && Array.isArray(r.lines)) : [];
  } catch {
    return [];
  }
};
export const saveHistory = (runs: AttackRun[]) => write("localStorage", KEY, JSON.stringify(runs.slice(0, 300)));
