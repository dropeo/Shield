import { useDeferredValue, useMemo, useState } from "react";
import { locale, td, tr } from "../i18n";
import { DEMO, Severity, ingestFindings } from "../api";
import { analyze, MAX_LINES } from "../logs";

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

export default function LogAnalyzer({ onSent }: { onSent: () => void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [dragging, setDragging] = useState(false);
  // Adiada: com um log grande, cada tecla esperava pela análise completa antes de aparecer
  const analysed = useDeferredValue(text);
  const result = useMemo(() => (analysed.trim() ? analyze(analysed) : null), [analysed]);

  async function readFile(file?: File) {
    setError(null);
    if (!file) return;
    if (!/\.(log|txt)$/i.test(file.name)) return setError(tr("Envie um arquivo .log ou .txt.", "Upload a .log or .txt file."));
    if (file.size > 2 * 1024 * 1024) return setError(tr("Arquivo acima de 2 MB.", "File is over 2 MB."));
    const buf = new Uint8Array(await file.arrayBuffer());
    if (buf.slice(0, 4096).includes(0)) return setError(tr("O arquivo parece binário, não é um log de texto.", "The file looks binary, not a text log."));
    setText(new TextDecoder().decode(buf));
    setSent(null); // another log: its findings were not sent yet, and the button has to come back
  }

  async function send() {
    if (!result || sending) return;
    setSending(true); // a double click would create every event and alert twice
    setError(null);
    try {
      const r = await ingestFindings(result.list.map(({ why: _why, ...f }) => f));
      setSent(tr(`${r.eventsCreated} evento(s) e ${r.alertsGenerated} alerta(s) criados no dashboard.`, `${r.eventsCreated} event(s) and ${r.alertsGenerated} alert(s) created on the dashboard.`));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSending(false);
    }
  }

  const ips = result ? new Set(result.list.map((f) => f.ip)).size : 0;

  return (
    <>
      <section className={dragging ? "card dragging" : "card"}
        onDragOver={(e) => { if (!e.dataTransfer.types.includes("Files")) return; e.preventDefault(); setDragging(true); }}
        onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false); }}
        onDrop={(e) => { if (!e.dataTransfer.files.length) return; e.preventDefault(); setDragging(false); readFile(e.dataTransfer.files[0]); }}>
        <h2>{tr("Analisador de logs", "Log analyser")}</h2>
        <p className="muted">
          {tr("Cole, envie ou arraste para aqui um log de acesso do servidor (formato nginx/Apache). O analisador procura injeção de SQL, XSS, path traversal, varredura de arquivos sensíveis, scanners e força bruta. O arquivo é lido como texto, no seu navegador.",
            "Paste, upload or drop here a server access log (nginx/Apache format). The analyser looks for SQL injection, XSS, path traversal, sensitive file probing, scanners and brute force. The file is read as text, in your browser.")}
        </p>
        <div className="row">
          <label className="button-like primary">{tr("Enviar arquivo", "Upload file")}<input type="file" accept=".log,.txt" hidden onChange={(e) => { readFile(e.target.files?.[0]); e.target.value = ""; }} /></label>
          <button onClick={() => { setText(SAMPLE); setSent(null); }}>{tr("Carregar log de exemplo", "Load sample log")}</button>
          {text && <button className="ghost" onClick={() => { setText(""); setSent(null); }}>{tr("Limpar", "Clear")}</button>}
        </div>
        <textarea className="logbox" aria-label={tr("Log de acesso", "Access log")} rows={8} value={text} spellCheck={false} placeholder='203.0.113.10 - - [05/Dec/2026:10:01:02 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"' onChange={(e) => { setText(e.target.value); setSent(null); }} />
        {error && <p role="alert" className="error">{error}</p>}
      </section>

      {result && (
        <section className="card">
          <h2>{tr("Resultado", "Result")}</h2>
          <p className="muted">
            {result.parsed} {tr("linhas analisadas", "lines analysed")}{result.skipped ? tr(` · ${result.skipped} ignoradas (formato desconhecido)`, ` · ${result.skipped} skipped (unknown format)`) : ""} ·{" "}
            <strong>{result.list.length}</strong> {tr("achado(s) de", "finding(s) from")} <strong>{ips}</strong> IP(s)
          </p>
          {result.unread > 0 && (
            <p className="error">{tr(`Só as primeiras ${MAX_LINES.toLocaleString(locale())} linhas foram lidas; faltam ${result.unread.toLocaleString(locale())}. Divida o log para analisar o resto.`,
              `Only the first ${MAX_LINES.toLocaleString(locale())} lines were read; ${result.unread.toLocaleString(locale())} are missing. Split the log to analyse the rest.`)}</p>
          )}
          {result.list.length === 0 ? (
            <p>{tr("Nenhum padrão de ataque encontrado.", "No attack patterns found.")}</p>
          ) : (
            <div className="table-wrap">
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
            </div>
          )}
          {DEMO && result.list.length > 0 && (
            <div className="row mt">
              {sent ? <><span>{sent}</span><button className="primary" onClick={onSent}>{tr("Ver no dashboard", "See on the dashboard")}</button></> : <button className="primary" onClick={send} disabled={sending || analysed !== text}>{tr("Enviar achados para o dashboard", "Send findings to the dashboard")}</button>}
            </div>
          )}
        </section>
      )}
    </>
  );
}
