// Attack runs for the simulator: each run picks a technique, source, target and outcome at random,
// so repeated runs look like different real attacks. Runs are kept in localStorage (attack history).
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
    technique: "Erro de digitação", sourceIp: ip, target: `conta ${user}`, outcome: "logged",
    achieved: "Nada — uma tentativa isolada, típica de usuário que errou a senha.", impact: "Nenhum",
    lines: [
      ["atk", `POST /login  user=${user}  pass=${pick(["Verao2025", "minhasenha1", "Maria#2026", "senha123"])}`],
      ["srv", "401 Unauthorized  (senha incorreta)"],
      ["ids", "evento FAILED_LOGIN registrado · 1 falha nos últimos 15 s (limite: 5)"],
      ["ids", "abaixo do limite → apenas registrado, sem alerta"],
    ],
  };
}

function bruteForce(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const ip = extIp(), technique = pick(["Dicionário", "Password spraying", "Credential stuffing"] as const);
  const lines: Line[] = [];
  let target: string, tries: [string, string][];
  if (technique === "Dicionário") {
    const user = pick(["admin", "suporte", "financeiro"]);
    target = `conta ${user}`;
    lines.push(["atk", `dicionário senhas-comuns.txt (10 000 entradas) contra o usuário ${user}`]);
    tries = shuffle(COMMON).slice(0, int(6, 8)).map((p) => [user, p]);
  } else if (technique === "Password spraying") {
    const pass = pick(["Senha@123", "brasil2026", "Mudar123"]);
    target = "várias contas";
    lines.push(["atk", `uma senha comum ("${pass}") testada em muitas contas, para não travar nenhuma`]);
    tries = shuffle(USERS).slice(0, 6).map((u) => [u, pass]);
  } else {
    target = "contas vazadas";
    lines.push(["atk", "lista de e-mail/senha vazada de outro site, testada aqui (reuso de senha)"]);
    tries = shuffle(USERS).slice(0, 6).map((u) => [u, `${pick(COMMON)}${int(1, 99)}`]);
  }
  const success = Math.random() < 0.3;
  tries.forEach(([u, p], i) => {
    lines.push(["atk", `POST /login  user=${u}  pass=${p}`]);
    const last = i === tries.length - 1;
    lines.push(["srv", success && last ? "200 OK  · sessão criada" : "401 Unauthorized"]);
    if (i === 4) {
      lines.push(["ids", `5 falhas do IP ${ip} em ${int(6, 12)} s ≥ limite (5 em 15 s)`]);
      lines.push(["ids", "ALERTA CRÍTICO: possível ataque de força bruta"]);
    }
  });
  const hit = tries[tries.length - 1];
  if (success) lines.push(["ids", `login bem-sucedido logo após o ataque → conta ${hit[0]} marcada como suspeita`]);
  return {
    technique, sourceIp: ip, target, outcome: success ? "compromised" : "blocked",
    achieved: success ? `Entrou na conta ${hit[0]} com a senha fraca "${hit[1]}".` : `Nenhum acesso após ${tries.length} tentativas.`,
    impact: success ? `Conta ${hit[0]} comprometida — trocar a senha e encerrar sessões` : "Nenhum; IP sinalizado para bloqueio",
    lines,
  };
}

function abnormalTraffic(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const technique = pick(["HTTP flood (botnet)", "Scraping agressivo", "Flood no login"] as const);
  const path = technique === "Flood no login" ? "/login" : technique === "Scraping agressivo" ? "/api/produtos?page=*" : pick(["/", "/busca?q=*", "/api/produtos"]);
  const rpm = int(3500, 9000), base = int(250, 400), p95 = (int(18, 45) / 10).toFixed(1).replace(".", ",");
  const bots = technique === "Scraping agressivo" ? int(3, 12) : int(800, 2500);
  const ip = technique === "Scraping agressivo" ? extIp() : `${bots} IPs (botnet)`;
  return {
    technique, sourceIp: ip, target: `GET ${path}`, outcome: "partial",
    achieved: technique === "Scraping agressivo" ? `Copiou cerca de ${int(4, 20)} mil páginas de produtos antes do alerta.` : `Deixou o site lento (p95 ${p95} s) por cerca de ${int(2, 9)} min.`,
    impact: technique === "Scraping agressivo" ? "Catálogo e preços copiados por terceiros" : "Disponibilidade degradada para clientes reais",
    lines: [
      ["ids", `linha de base: ~${base} pedidos/min`],
      ["atk", `${bots} ${bots > 50 ? "máquinas" : "processos"} pedindo GET ${path} em paralelo`],
      ["srv", `${rpm.toLocaleString("pt-BR")} pedidos/min · latência p95 subiu de 80 ms para ${p95} s`],
      ["ids", `${rpm.toLocaleString("pt-BR")} > 10 × linha de base → pico anormal`],
      ["ids", "ALERTA ALTO: aumento repentino de tráfego"],
    ],
  };
}

function suspiciousAccess(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const user = pick(USERS.slice(1)), ip = `10.0.${int(1, 9)}.${int(10, 200)}`;
  const v = pick([
    { technique: "Forced browsing", req: "GET /admin/config", note: "URL adivinhado, sem link na interface" },
    { technique: "IDOR", req: `GET /api/contas/${int(1000, 1999)}`, note: "troca o número da própria conta pelo de outro cliente" },
    { technique: "Exportação indevida", req: "GET /admin/users/export.csv", note: "tenta baixar a lista de usuários" },
    { technique: "Backup exposto", req: "GET /backup/db-2026-12.sql.gz", note: "procura cópias de segurança deixadas no servidor" },
  ]);
  return {
    technique: v.technique, sourceIp: ip, target: v.req.slice(4), outcome: "blocked",
    achieved: "Nada — o pedido foi negado (403).", impact: `Nenhum; sessão de ${user} sob observação`,
    lines: [
      ["atk", `sessão válida de usuário comum (${user}, role=USER)`],
      ["atk", `${v.req}   (${v.note})`],
      ["srv", "403 Forbidden  (permissão insuficiente)"],
      ["ids", "acesso negado a recurso restrito → SUSPICIOUS_ACCESS"],
      ["ids", "ALERTA MÉDIO: acesso suspeito"],
    ],
  };
}

function adminActivity(): Omit<AttackRun, "id" | "scenario" | "title" | "startedAt"> {
  const user = pick(USERS.slice(1));
  const v = pick([
    { req: `PATCH /users/${user}  { role: USER → ADMIN }`, what: `promoveu ${user} a ADMIN` },
    { req: `POST /users/${user}/mfa/disable`, what: `desativou o MFA de ${user}` },
    { req: "GET /admin/clientes/export.csv", what: "exportou a lista de clientes" },
  ]);
  return {
    technique: "Ação administrativa", sourceIp: "192.168.1.5", target: v.req.split("  ")[0].split(" ")[1], outcome: "logged",
    achieved: `O administrador ${v.what} (ação legítima).`, impact: "Alteração sensível registrada na auditoria",
    lines: [
      ["atk", "admin autenticado (192.168.1.5)"],
      ["atk", v.req],
      ["srv", "200 OK"],
      ["ids", "ação sensível → ADMIN_ACTIVITY gravado na auditoria (quem, o quê, quando)"],
      ["ids", "ação legítima → sem alerta"],
    ],
  };
}

const BUILDERS: Record<string, () => Omit<AttackRun, "id" | "scenario" | "title" | "startedAt">> = {
  "failed-login": failedLogin, "brute-force": bruteForce, "abnormal-traffic": abnormalTraffic,
  "suspicious-access": suspiciousAccess, "admin-activity": adminActivity,
};

export function newRun(scenario: string, title: string): AttackRun {
  return { id: crypto.randomUUID(), scenario, title, startedAt: new Date().toISOString(), ...BUILDERS[scenario]() };
}

const KEY = "cybershield.history";
export const loadHistory = (): AttackRun[] => { try { return JSON.parse(localStorage.getItem(KEY) ?? "[]"); } catch { return []; } };
export const saveHistory = (runs: AttackRun[]) => localStorage.setItem(KEY, JSON.stringify(runs.slice(0, 300)));
