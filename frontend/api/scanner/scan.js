// POST /api/scanner/scan: the live demo's site scanner, a serverless port of the backend's
// ScannerService + HeaderAnalyzer + UrlGuard (same checks, scoring and grades).
// Passive only: one GET per hop, no payloads. Private, loopback and link-local targets are refused.
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { request, safeLookup } from "./_request.js";
import { analyze, grade, privateIp, score, tlsTarget, withScheme } from "./_rules.js";

const MAX_REDIRECTS = 5;
const SCAN_MS = 14_000; // every redirect together; with the 5 s of the TLS check it stays under the 20 s the page waits
const hits = new Map();

async function guard(raw, L) {
  let u;
  try { u = new URL(raw); } catch { throw [400, L("URL inválido", "Invalid URL")]; }
  if (!["http:", "https:"].includes(u.protocol)) throw [400, L("Só são aceites URLs http ou https", "Only http or https URLs are accepted")];
  if (u.port && !["80", "443"].includes(u.port)) throw [400, L("Só são aceites as portas 80 e 443", "Only ports 80 and 443 are accepted")];
  if (u.username || u.password) throw [400, L("URLs com credenciais não são aceites", "URLs with credentials are not accepted")];
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const ips = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true }).catch(() => { throw [400, L("Domínio não encontrado", "Domain not found")]; })).map((r) => r.address);
  if (!ips.length || ips.some(privateIp)) throw [400, L("Endereços internos ou privados não podem ser analisados", "Internal or private addresses cannot be scanned")];
  return u;
}

function tlsInfo(hostname) {
  const { host, servername } = tlsTarget(hostname);
  return new Promise((resolve) => {
    const s = tls.connect({ host, port: 443, servername, lookup: safeLookup }, () => {
      const c = s.getPeerCertificate();
      const exp = c.valid_to ? new Date(c.valid_to) : null;
      resolve({ protocol: s.getProtocol(), issuer: c.issuer?.O || c.issuer?.CN || null, expiresAt: exp?.toISOString() ?? null,
        daysLeft: exp ? Math.floor((exp - Date.now()) / 864e5) : null, error: s.authorized ? null : String(s.authorizationError) });
      s.end();
    });
    s.on("error", (e) => resolve({ protocol: null, issuer: null, expiresAt: null, daysLeft: null, error: e.message }));
    const timer = setTimeout(() => s.destroy(new Error("timeout")), 5000);
    s.on("close", () => clearTimeout(timer));
  });
}

export default async function handler(req, res) {
  const fail = (status, error) => res.status(status).json({ error });
  let body = null;
  try { body = req.body; } catch { /* Vercel parses the JSON here and throws when it is broken */ }
  const L = (pt, en) => (body?.lang === "en" ? en : pt);
  if (req.method !== "POST") return fail(405, L("Método não suportado", "Method not allowed"));
  const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0];
  const now = Date.now(), h = hits.get(ip) || { n: 0, reset: now + 60_000 };
  if (now > h.reset) Object.assign(h, { n: 0, reset: now + 60_000 });
  if (hits.size > 5000) for (const [k, v] of hits) if (now > v.reset) hits.delete(k); // bound memory on warm instances
  hits.set(ip, h);
  if (++h.n > 10) return fail(429, L("Demasiados pedidos. Aguarde um minuto.", "Too many requests. Wait a minute."));
  if (!body || typeof body !== "object") return fail(400, L("Pedido inválido", "Invalid request"));
  const { url, authorized } = body;
  if (authorized !== true) return fail(400, L("Confirme que tem autorização para analisar este site", "Confirm you are authorised to scan this site"));
  try {
    let target = await guard(withScheme(url), L);
    const chain = [];
    const deadline = AbortSignal.timeout(SCAN_MS);
    let r;
    for (let hop = 0; ; hop++) {
      chain.push(target.href);
      r = await request(target, deadline);
      const loc = r.headers.get("location");
      if (r.status < 300 || r.status >= 400 || !loc) break;
      if (hop === MAX_REDIRECTS) throw [400, L("Demasiados redirecionamentos", "Too many redirects")];
      target = await guard(new URL(loc, target).href, L);
    }
    const isHttps = target.protocol === "https:";
    const tlsI = isHttps ? await tlsInfo(target.hostname) : null;
    const { f, ok } = analyze(isHttps, r.headers, r.headers.getSetCookie(), tlsI, L);
    const s = score(f);
    res.json({ url: chain[0], finalUrl: target.href, statusCode: r.status, redirectChain: chain, scannedAt: new Date().toISOString(),
      score: s, grade: grade(s), tls: tlsI, findings: f, passedChecks: ok, headers: Object.fromEntries(r.headers) });
  } catch (e) {
    if (Array.isArray(e)) return fail(e[0], e[1]);
    if (e.code === "EPRIVATE") return fail(400, L("Endereços internos ou privados não podem ser analisados", "Internal or private addresses cannot be scanned"));
    fail(502, L("Não foi possível contactar o site: ", "Could not reach the site: ") + (e.code || e.name || L("erro", "error")));
  }
}
