import type { LogFinding, Severity } from "./api";

// Reads web server access logs (nginx/Apache "combined" format) and flags attack patterns.
// Everything runs in the browser; the file is only read as text, never executed or uploaded.
const LINE = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;

export const MAX_LINES = 50_000; // the analysis runs while typing: more would freeze the page

// A quote alone is not an attack (O'Reilly, Côte d'Or): it has to be followed by SQL
const RULES: { kind: string; severity: Severity; test: (path: string, ua: string) => boolean; why: [string, string] }[] = [
  { kind: "Injeção de SQL", severity: "HIGH", why: ["tenta alterar a consulta ao banco de dados", "tries to change the database query"],
    test: (p) => /(union(\s|\+|%20)+select|'\s*or\s*'?1'?\s*=\s*'?1|'\s*(--|;|\|\||(or|and)\s+\S+\s*(=|<|>|like\b))|sleep\(|information_schema|;\s*drop\s)/i.test(p) },
  { kind: "XSS", severity: "HIGH", why: ["tenta injetar JavaScript na página", "tries to inject JavaScript into the page"],
    test: (p) => /((<|%3c)(script|svg|iframe)\b|javascript:|onerror\s*=|[\s"'\/]on(load|click|focus|toggle|mouse\w+|pointer\w+|animation\w+)\s*=)/i.test(p) },
  { kind: "Path traversal", severity: "HIGH", why: ["tenta ler arquivos fora da pasta pública", "tries to read files outside the public folder"],
    test: (p) => /(\.\.\/|\.\.%2f|%2e%2e|\/etc\/passwd|win\.ini)/i.test(p) },
  { kind: "Arquivo sensível", severity: "MEDIUM", why: ["procura segredos ou painéis expostos", "looks for exposed secrets or admin panels"],
    test: (p) => /(\/\.env|\/\.git|wp-admin|wp-login|phpmyadmin|\/config\.php|\.(bak|sql)(\.(gz|bz2|xz|zip|7z))?(\?|$))/i.test(p) },
  { kind: "Scanner automático", severity: "MEDIUM", why: ["ferramenta conhecida de varredura de vulnerabilidades", "known vulnerability scanning tool"],
    test: (_, ua) => /(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei)/i.test(ua) },
];

// Piece by piece: with decodeURIComponent on the whole path, one invalid %zz left the rest unread and hid the attack
const decodeOnce = (path: string) =>
  path.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try { return decodeURIComponent(run); } catch { return run.replace(/%(..)/g, (_, hex) => String.fromCharCode(parseInt(hex, 16))); }
  });

// Attackers encode twice (%252e%252e%252f) to get past filters that decode once
function decode(path: string): string {
  let out = path;
  for (let i = 0; i < 3; i++) {
    const next = decodeOnce(out);
    if (next === out) break;
    out = next;
  }
  return out;
}

export function analyze(text: string) {
  const findings = new Map<string, LogFinding & { why: [string, string] }>();
  const fails = new Map<string, number>();
  let parsed = 0, skipped = 0;
  const lines = text.split(/\r?\n/);
  const add = (kind: string, severity: Severity, ip: string, sample: string, why: [string, string]) => {
    const k = kind + ip, f = findings.get(k);
    if (f) f.count++; else findings.set(k, { kind, severity, ip, count: 1, sample, why });
  };
  for (const raw of lines.slice(0, MAX_LINES)) {
    const m = LINE.exec(raw.trim());
    if (!m) { if (raw.trim()) skipped++; continue; }
    parsed++;
    const [, ip, , method, path, status, ua = ""] = m;
    const decoded = decode(path.replace(/\+/g, " "));
    for (const r of RULES) if (r.test(path, ua) || r.test(decoded, ua)) add(r.kind, r.severity, ip, `${method} ${decoded}`.slice(0, 160), r.why);
    if (method === "POST" && /login|signin|auth/i.test(path) && (status === "401" || status === "403")) fails.set(ip, (fails.get(ip) ?? 0) + 1);
  }
  fails.forEach((n, ip) => { if (n >= 5) findings.set("bf" + ip, { kind: "Força bruta", severity: "CRITICAL", ip, count: n, sample: `${n} logins recusados seguidos`, why: ["muitas tentativas de senha a partir do mesmo IP", "many password attempts from the same IP"] }); });
  const order: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  return { parsed, skipped, unread: Math.max(0, lines.length - MAX_LINES), list: [...findings.values()].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity) || b.count - a.count) };
}
