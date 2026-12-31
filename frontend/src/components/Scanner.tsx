import { CSSProperties, FormEvent, useState } from "react";
import { Icon } from "./Icon";
import { locale, tr } from "../i18n";
import { Finding, FindingSeverity, ScanResult, scanSite } from "../api";

const SEV_LABEL: Record<FindingSeverity, [string, string]> = { HIGH: ["Alta", "High"], MEDIUM: ["Média", "Medium"], LOW: ["Baixa", "Low"], INFO: ["Info", "Info"] };

function gradeClass(grade: string) {
  return grade === "A" || grade === "B" ? "ok" : grade === "C" || grade === "D" ? "medium" : "critical";
}

function FindingCard({ f }: { f: Finding }) {
  return (
    <div className={`finding sev-border-${f.severity.toLowerCase()}`}>
      <div className="finding-head">
        <span className={`badge sev-${f.severity.toLowerCase()}`}>{tr(...SEV_LABEL[f.severity])}</span>
        <strong>{f.title}</strong>
        <span className="muted">· {f.category}</span>
      </div>
      <p>{f.description}</p>
      <p className="fix"><strong>{tr("Como corrigir:", "How to fix:")}</strong> {f.recommendation}</p>
    </div>
  );
}

export default function Scanner() {
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      setResult(await scanSite(url, authorized));
    } catch (err) {
      setResult(null);
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  const counts = (sev: FindingSeverity) => result?.findings.filter((f) => f.severity === sev).length ?? 0;

  return (
    <>
      <section className="card">
        <h2>{tr("Scanner de segurança web", "Web security scanner")}</h2>
        <p className="muted">
          {tr("Análise", "A")} <strong>{tr("passiva", "passive")}</strong>{tr(": faz um pedido normal ao site (como um browser) e avalia cabeçalhos de segurança, cookies e certificado TLS. Não ataca, não testa exploits e não varre portas.",
            " check: it sends one normal request to the site (like a browser) and reviews security headers, cookies and the TLS certificate. It does not attack, try exploits or scan ports.")}
        </p>
        <form className="scan-form" onSubmit={handleSubmit}>
          <input
            name="url"
            inputMode="url"
            autoCapitalize="none"
            spellCheck={false}
            aria-label={tr("Endereço do site", "Site address")}
            placeholder={tr("exemplo.pt ou https://exemplo.pt", "example.com or https://example.com")}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <button className="primary" type="submit" disabled={loading || !url.trim() || !authorized}>
            {loading ? tr("Analisando…", "Scanning…") : tr("Analisar", "Scan")}
          </button>
        </form>
        <label className="check">
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          {tr("Confirmo que o site é meu ou que tenho autorização para o analisar.", "I confirm the site is mine or that I am authorised to scan it.")}
        </label>
        <p className="muted small-text">
          {tr("Para treinar legalmente:", "To practise legally:")} <code>https://badssl.com</code> ({tr("ex.:", "e.g.")} <code>https://expired.badssl.com</code>),{" "}
          <code>https://example.com</code> {tr("ou sites teus.", "or your own sites.")}
        </p>
        {error && <p role="alert" className="error">{error}</p>}
      </section>

      {result && (
        <>
          <section className="card result-head">
            <div className={`grade ${gradeClass(result.grade)}`} style={{ "--score": result.score } as CSSProperties}>
              <span>{result.grade}</span>
              <small>{result.score}/100</small>
            </div>
            <div className="result-meta">
              <h2>{result.finalUrl}</h2>
              <p className="muted">
                HTTP {result.statusCode} · {new Date(result.scannedAt).toLocaleString(locale())}
              </p>
              <p>
                <span className="badge sev-high">{counts("HIGH")} {tr("altas", "high")}</span>{" "}
                <span className="badge sev-medium">{counts("MEDIUM")} {tr("médias", "medium")}</span>{" "}
                <span className="badge sev-low">{counts("LOW")} {tr("baixas", "low")}</span>{" "}
                <span className="badge sev-info">{counts("INFO")} info</span>
              </p>
              {result.redirectChain.length > 1 && (
                <details>
                  <summary>{tr("Redirecionamentos", "Redirects")} ({result.redirectChain.length})</summary>
                  <ul>{result.redirectChain.map((r, i) => <li key={i}><code>{r}</code></li>)}</ul>
                </details>
              )}
            </div>
          </section>

          {result.tls && (
            <section className="card">
              <h2>{tr("Certificado TLS", "TLS certificate")}</h2>
              {result.tls.error ? (
                <p className="error">{result.tls.error}</p>
              ) : (
                <p>
                  {tr("Protocolo", "Protocol")} <strong>{result.tls.protocol}</strong> · {tr("emitido por", "issued by")} <strong>{result.tls.issuer}</strong> ·{" "}
                  {tr("expira em", "expires in")} <strong>{result.tls.daysLeft} {tr("dias", "days")}</strong>{" "}
                  ({result.tls.expiresAt && new Date(result.tls.expiresAt).toLocaleDateString(locale())})
                </p>
              )}
            </section>
          )}

          <section className="card">
            <h2>{tr("Vulnerabilidades e más configurações", "Vulnerabilities and misconfigurations")} ({result.findings.length})</h2>
            {result.findings.length === 0 ? (
              <p className="muted">{tr("Nada encontrado nesta análise passiva.", "Nothing found in this passive check.")}</p>
            ) : (
              result.findings.map((f, i) => <FindingCard key={i} f={f} />)
            )}
          </section>

          {result.passedChecks.length > 0 && (
            <section className="card">
              <h2>{tr("O que está bem", "What is fine")} ({result.passedChecks.length})</h2>
              <ul className="passed">{result.passedChecks.map((p, i) => <li key={i}><Icon name="check" size={16} /> {p}</li>)}</ul>
            </section>
          )}

          <section className="card">
            <details>
              <summary>{tr("Cabeçalhos HTTP devolvidos pelo site", "HTTP headers returned by the site")}</summary>
              <div className="table-wrap">
                <table>
                  <tbody>
                    {Object.entries(result.headers).map(([k, v]) => (
                      <tr key={k}><th>{k}</th><td className="muted">{v}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          </section>
        </>
      )}
    </>
  );
}
