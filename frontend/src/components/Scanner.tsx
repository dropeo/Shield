import { FormEvent, useState } from "react";
import { Finding, FindingSeverity, ScanResult, scanSite } from "../api";

const SEV_LABEL: Record<FindingSeverity, string> = { HIGH: "Alta", MEDIUM: "Média", LOW: "Baixa", INFO: "Info" };

function gradeClass(grade: string) {
  return grade === "A" || grade === "B" ? "ok" : grade === "C" || grade === "D" ? "medium" : "critical";
}

function FindingCard({ f }: { f: Finding }) {
  return (
    <div className={`finding sev-border-${f.severity.toLowerCase()}`}>
      <div className="finding-head">
        <span className={`badge sev-${f.severity.toLowerCase()}`}>{SEV_LABEL[f.severity]}</span>
        <strong>{f.title}</strong>
        <span className="muted">· {f.category}</span>
      </div>
      <p>{f.description}</p>
      <p className="fix"><strong>Como corrigir:</strong> {f.recommendation}</p>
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
        <h2>Scanner de segurança web</h2>
        <p className="muted">
          Análise <strong>passiva</strong>: faz um pedido normal ao site (como um browser) e avalia cabeçalhos de
          segurança, cookies e certificado TLS. Não ataca, não testa exploits e não varre portas.
        </p>
        <form className="scan-form" onSubmit={handleSubmit}>
          <input
            placeholder="exemplo.pt ou https://exemplo.pt"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <button className="primary" type="submit" disabled={loading || !url.trim() || !authorized}>
            {loading ? "A analisar…" : "Analisar"}
          </button>
        </form>
        <label className="check">
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          Confirmo que o site é meu ou que tenho autorização para o analisar.
        </label>
        <p className="muted small-text">
          Para treinar legalmente: <code>https://badssl.com</code> (ex.: <code>https://expired.badssl.com</code>),{" "}
          <code>https://example.com</code> ou sites teus.
        </p>
        {error && <p className="error">{error}</p>}
      </section>

      {result && (
        <>
          <section className="card result-head">
            <div className={`grade ${gradeClass(result.grade)}`}>
              <span>{result.grade}</span>
              <small>{result.score}/100</small>
            </div>
            <div className="result-meta">
              <h2>{result.finalUrl}</h2>
              <p className="muted">
                HTTP {result.statusCode} · {new Date(result.scannedAt).toLocaleString("pt-PT")}
              </p>
              <p>
                <span className="badge sev-high">{counts("HIGH")} altas</span>{" "}
                <span className="badge sev-medium">{counts("MEDIUM")} médias</span>{" "}
                <span className="badge sev-low">{counts("LOW")} baixas</span>{" "}
                <span className="badge sev-info">{counts("INFO")} info</span>
              </p>
              {result.redirectChain.length > 1 && (
                <details>
                  <summary>Redirecionamentos ({result.redirectChain.length})</summary>
                  <ul>{result.redirectChain.map((r, i) => <li key={i}><code>{r}</code></li>)}</ul>
                </details>
              )}
            </div>
          </section>

          {result.tls && (
            <section className="card">
              <h2>Certificado TLS</h2>
              {result.tls.error ? (
                <p className="error">{result.tls.error}</p>
              ) : (
                <p>
                  Protocolo <strong>{result.tls.protocol}</strong> · emitido por <strong>{result.tls.issuer}</strong> ·
                  expira em <strong>{result.tls.daysLeft} dias</strong>{" "}
                  ({result.tls.expiresAt && new Date(result.tls.expiresAt).toLocaleDateString("pt-PT")})
                </p>
              )}
            </section>
          )}

          <section className="card">
            <h2>Vulnerabilidades e más configurações ({result.findings.length})</h2>
            {result.findings.length === 0 ? (
              <p className="muted">Nada encontrado nesta análise passiva. 🎉</p>
            ) : (
              result.findings.map((f, i) => <FindingCard key={i} f={f} />)
            )}
          </section>

          {result.passedChecks.length > 0 && (
            <section className="card">
              <h2>O que está bem ({result.passedChecks.length})</h2>
              <ul className="passed">{result.passedChecks.map((p, i) => <li key={i}>✅ {p}</li>)}</ul>
            </section>
          )}

          <section className="card">
            <details>
              <summary>Cabeçalhos HTTP devolvidos pelo site</summary>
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
