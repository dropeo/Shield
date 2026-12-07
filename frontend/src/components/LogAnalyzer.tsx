import { useMemo, useState } from "react";
import { td, tr } from "../i18n";
import { DEMO, LogFinding, Severity, ingestFindings } from "../api";

// Reads web server access logs (nginx/Apache "combined" format) and flags attack patterns.
// Everything runs in the browser; the file is only read as text, never executed or uploaded.
const LINE = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;

const RULES: { kind: string; severity: Severity; test: (path: string, ua: string) => boolean; why: [string, string] }[] = [
  { kind: "Injeção de SQL", severity: "HIGH", why: ["tenta alterar a consulta ao banco de dados", "tries to change the database query"],
    test: (p) => /(union(\s|\+|%20)+select|'\s*or\s*'?1'?\s*=\s*'?1|%27|sleep\(|information_schema|;\s*drop\s)/i.test(p) },
  { kind: "XSS", severity: "HIGH", why: ["tenta injetar JavaScript na página", "tries to inject JavaScript into the page"],
    test: (p) => /(<script|%3cscript|javascript:|onerror=|%3csvg)/i.test(p) },
  { kind: "Path traversal", severity: "HIGH", why: ["tenta ler arquivos fora da pasta pública", "tries to read files outside the public folder"],
    test: (p) => /(\.\.\/|\.\.%2f|%2e%2e|\/etc\/passwd|win\.ini)/i.test(p) },
  { kind: "Arquivo sensível", severity: "MEDIUM", why: ["procura segredos ou painéis expostos", "looks for exposed secrets or admin panels"],
    test: (p) => /(\/\.env|\/\.git|wp-admin|wp-login|phpmyadmin|\/config\.php|\.bak$|\.sql$)/i.test(p) },
  { kind: "Scanner automático", severity: "MEDIUM", why: ["ferramenta conhecida de varredura de vulnerabilidades", "known vulnerability scanning tool"],
    test: (_, ua) => /(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei)/i.test(ua) },
];

const LABEL: Record<Severity, [string, string]> = { CRITICAL: ["Crítico", "Critical"], HIGH: ["Alto", "High"], MEDIUM: ["Médio", "Medium"], LOW: ["Baixo", "Low"] };

const SAMPLE = `203.0.113.10 - - [05/Dec/2026:10:01:02 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"
203.0.113.10 - - [05/Dec/2026:10:01:05 +0000] "GET /produtos?id=7 HTTP/1.1" 200 2048 "-" "Mozilla/5.0"
198.51.100.7 - - [05/Dec/2026:10:02:11 +0000] "GET /produtos?id=7'+OR+'1'='1 HTTP/1.1" 500 312 "-" "sqlmap/1.8"
198.51.100.7 - - [05/Dec/2026:10:02:12 +0000] "GET /produtos?id=7+UNION+SELECT+user,password+FROM+users HTTP/1.1" 500 312 "-" "sqlmap/1.8"
192.0.2.88 - - [05/Dec/2026:10:03:40 +0000] "GET /busca?q=<script>alert(document.cookie)</script> HTTP/1.1" 200 900 "-" "Mozilla/5.0"
192.0.2.88 - - [05/Dec/2026:10:03:52 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 0 "-" "curl/8.4"
198.51.100.42 - - [05/Dec/2026:10:04:01 +0000] "GET /.env HTTP/1.1" 404 0 "-" "Mozilla/5.0"
198.51.100.42 - - [05/Dec/2026:10:04:02 +0000] "GET /.git/config HTTP/1.1" 404 0 "-" "Mozilla/5.0"
198.51.100.42 - - [05/Dec/2026:10:04:03 +0000] "GET /wp-admin HTTP/1.1" 404 0 "-" "Nikto/2.5"
203.0.113.25 - - [05/Dec/2026:10:05:00 +0000] "POST /login HTTP/1.1" 401 120 "-" "python-requests/2.31"
203.0.113.25 - - [05/Dec/2026:10:05:01 +0000] "POST /login HTTP/1.1" 401 120 "-" "python-requests/2.31"
203.0.113.25 - - [05/Dec/2026:10:05:02 +0000] "POST /login HTTP/1.1" 401 120 "-" "python-requests/2.31"
203.0.113.25 - - [05/Dec/2026:10:05:03 +0000] "POST /login HTTP/1.1" 401 120 "-" "python-requests/2.31"
203.0.113.25 - - [05/Dec/2026:10:05:04 +0000] "POST /login HTTP/1.1" 401 120 "-" "python-requests/2.31"
203.0.113.25 - - [05/Dec/2026:10:05:05 +0000] "POST /login HTTP/1.1" 200 640 "-" "python-requests/2.31"
203.0.113.10 - - [05/Dec/2026:10:06:30 +0000] "GET /carrinho HTTP/1.1" 200 1800 "-" "Mozilla/5.0"`;

function analyze(text: string) {
  const findings = new Map<string, LogFinding & { why: [string, string] }>();
  const fails = new Map<string, number>();
  let parsed = 0, skipped = 0;
  const add = (kind: string, severity: Severity, ip: string, sample: string, why: [string, string]) => {
    const k = kind + ip, f = findings.get(k);
    if (f) f.count++; else findings.set(k, { kind, severity, ip, count: 1, sample, why });
  };
  for (const raw of text.split(/\r?\n/).slice(0, 50_000)) {
    const m = LINE.exec(raw.trim());
    if (!m) { if (raw.trim()) skipped++; continue; }
    parsed++;
    const [, ip, , method, path, status, ua = ""] = m;
    let decoded = path;
    try { decoded = decodeURIComponent(path.replace(/\+/g, " ")); } catch { /* keep raw */ }
    for (const r of RULES) if (r.test(path, ua) || r.test(decoded, ua)) add(r.kind, r.severity, ip, `${method} ${decoded}`.slice(0, 160), r.why);
    if (method === "POST" && /login|signin|auth/i.test(path) && (status === "401" || status === "403")) fails.set(ip, (fails.get(ip) ?? 0) + 1);
  }
  fails.forEach((n, ip) => { if (n >= 5) findings.set("bf" + ip, { kind: "Força bruta", severity: "CRITICAL", ip, count: n, sample: `${n} logins recusados seguidos`, why: ["muitas tentativas de senha a partir do mesmo IP", "many password attempts from the same IP"] }); });
  const order: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  return { parsed, skipped, list: [...findings.values()].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity) || b.count - a.count) };
}

export default function LogAnalyzer({ onSent }: { onSent: () => void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState<string | null>(null);
  const result = useMemo(() => (text.trim() ? analyze(text) : null), [text]);

  async function readFile(file?: File) {
    setError(null);
    if (!file) return;
    if (!/\.(log|txt)$/i.test(file.name)) return setError(tr("Envie um arquivo .log ou .txt.", "Upload a .log or .txt file."));
    if (file.size > 2 * 1024 * 1024) return setError(tr("Arquivo acima de 2 MB.", "File is over 2 MB."));
    const buf = new Uint8Array(await file.arrayBuffer());
    if (buf.slice(0, 4096).includes(0)) return setError(tr("O arquivo parece binário, não é um log de texto.", "The file looks binary, not a text log."));
    setText(new TextDecoder().decode(buf));
  }

  async function send() {
    if (!result) return;
    const r = await ingestFindings(result.list.map(({ why: _why, ...f }) => f));
    setSent(tr(`${r.eventsCreated} evento(s) e ${r.alertsGenerated} alerta(s) criados no dashboard.`, `${r.eventsCreated} event(s) and ${r.alertsGenerated} alert(s) created on the dashboard.`));
  }

  const ips = result ? new Set(result.list.map((f) => f.ip)).size : 0;

  return (
    <>
      <section className="card">
        <h2>{tr("Analisador de logs", "Log analyser")}</h2>
        <p className="muted">
          {tr("Cole ou envie um log de acesso do servidor (formato nginx/Apache). O analisador procura injeção de SQL, XSS, path traversal, varredura de arquivos sensíveis, scanners e força bruta. O arquivo é lido como texto, no seu navegador.",
            "Paste or upload a server access log (nginx/Apache format). The analyser looks for SQL injection, XSS, path traversal, sensitive file probing, scanners and brute force. The file is read as text, in your browser.")}
        </p>
        <div className="row">
          <label className="button-like primary">{tr("Enviar arquivo", "Upload file")}<input type="file" accept=".log,.txt" hidden onChange={(e) => { readFile(e.target.files?.[0]); e.target.value = ""; }} /></label>
          <button onClick={() => { setText(SAMPLE); setSent(null); }}>{tr("Carregar log de exemplo", "Load sample log")}</button>
          {text && <button className="ghost" onClick={() => { setText(""); setSent(null); }}>{tr("Limpar", "Clear")}</button>}
        </div>
        <textarea className="logbox" rows={8} value={text} spellCheck={false} placeholder='203.0.113.10 - - [05/Dec/2026:10:01:02 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"' onChange={(e) => { setText(e.target.value); setSent(null); }} />
        {error && <p className="error">{error}</p>}
      </section>

      {result && (
        <section className="card">
          <h2>{tr("Resultado", "Result")}</h2>
          <p className="muted">
            {result.parsed} {tr("linhas analisadas", "lines analysed")}{result.skipped ? tr(` · ${result.skipped} ignoradas (formato desconhecido)`, ` · ${result.skipped} skipped (unknown format)`) : ""} ·{" "}
            <strong>{result.list.length}</strong> {tr("achado(s) de", "finding(s) from")} <strong>{ips}</strong> IP(s)
          </p>
          {result.list.length === 0 ? (
            <p>{tr("Nenhum padrão de ataque encontrado.", "No attack patterns found.")}</p>
          ) : (
            <table>
              <thead><tr><th>{tr("Severidade", "Severity")}</th><th>{tr("Tipo", "Type")}</th><th>IP</th><th>{tr("Ocorrências", "Hits")}</th><th>{tr("Exemplo", "Example")}</th></tr></thead>
              <tbody>
                {result.list.map((f) => (
                  <tr key={f.kind + f.ip}>
                    <td><span className={`badge sev-${f.severity.toLowerCase()}`}>{tr(...LABEL[f.severity])}</span></td>
                    <td><strong>{td(f.kind)}</strong><div className="muted small-text">{tr(...f.why)}</div></td>
                    <td className="ip">{f.ip}</td>
                    <td>{f.count}</td>
                    <td><code className="sample">{td(f.sample)}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {DEMO && result.list.length > 0 && (
            <div className="row mt">
              {sent ? <><span>{sent}</span><button className="primary" onClick={onSent}>{tr("Ver no dashboard", "See on the dashboard")}</button></> : <button className="primary" onClick={send}>{tr("Enviar achados para o dashboard", "Send findings to the dashboard")}</button>}
            </div>
          )}
        </section>
      )}
    </>
  );
}
