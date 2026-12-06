// POST /api/scanner/scan: the live demo's site scanner, a serverless port of the backend's
// ScannerService + HeaderAnalyzer + UrlGuard (same checks, scoring and grades).
// Passive only: one GET per hop, no payloads. Private, loopback and link-local targets are refused.
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

const MAX_REDIRECTS = 5;
const HSTS_MIN = 15_552_000; // 180 days
const hits = new Map();

const privateIp = (ip) => {
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    if (v.startsWith("::ffff:")) return privateIp(v.slice(7));
    return v === "::1" || v === "::" || /^f[cd]/.test(v) || /^fe[89ab]/.test(v);
  }
  const [a, b] = ip.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 198 && (b === 18 || b === 19));
};

// Resolves and validates at connect time, so a DNS answer that changes between the check in
// guard() and the actual request (DNS rebinding) still cannot reach an internal address.
function safeLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }).then((addrs) => {
    if (!addrs.length || addrs.some((a) => privateIp(a.address))) return cb(Object.assign(new Error("private address"), { code: "EPRIVATE" }));
    opts.all ? cb(null, addrs) : cb(null, addrs[0].address, addrs[0].family);
  }, cb);
}

function request(url) {
  return new Promise((resolve, reject) => {
    const client = url.protocol === "https:" ? https : http;
    const req = client.get(url, { lookup: safeLookup, timeout: 8000, headers: { "User-Agent": "CyberShield-Scanner/1.0 (passive header check)" } }, (res) => {
      res.resume(); // headers only: never read the body
      const headers = new Headers();
      for (const [k, v] of Object.entries(res.headers)) for (const x of [].concat(v)) headers.append(k, x);
      resolve({ status: res.statusCode, headers });
    });
    req.on("timeout", () => req.destroy(Object.assign(new Error("timeout"), { code: "ETIMEDOUT" })));
    req.on("error", reject);
  });
}

async function guard(raw) {
  let u;
  try { u = new URL(raw); } catch { throw [400, "URL inválido"]; }
  if (!["http:", "https:"].includes(u.protocol)) throw [400, "Só são aceites URLs http ou https"];
  if (u.port && !["80", "443"].includes(u.port)) throw [400, "Só são aceites as portas 80 e 443"];
  if (u.username || u.password) throw [400, "URLs com credenciais não são aceites"];
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const ips = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true }).catch(() => { throw [400, "Domínio não encontrado"]; })).map((r) => r.address);
  if (!ips.length || ips.some(privateIp)) throw [400, "Endereços internos ou privados não podem ser analisados"];
  return u;
}

function tlsInfo(host) {
  return new Promise((resolve) => {
    const s = tls.connect({ host, port: 443, servername: host, timeout: 5000, lookup: safeLookup }, () => {
      const c = s.getPeerCertificate();
      const exp = c.valid_to ? new Date(c.valid_to) : null;
      resolve({ protocol: s.getProtocol(), issuer: c.issuer?.O || c.issuer?.CN || null, expiresAt: exp?.toISOString() ?? null,
        daysLeft: exp ? Math.floor((exp - Date.now()) / 864e5) : null, error: s.authorized ? null : String(s.authorizationError) });
      s.end();
    });
    s.on("error", (e) => resolve({ protocol: null, issuer: null, expiresAt: null, daysLeft: null, error: e.message }));
    s.on("timeout", () => { s.destroy(); resolve({ protocol: null, issuer: null, expiresAt: null, daysLeft: null, error: "timeout" }); });
  });
}

function analyze(https, h, cookies, tlsI) {
  const f = [], ok = [];
  const F = (category, severity, title, description, recommendation) => f.push({ category, severity, title, description, recommendation });
  const get = (n) => (h.get(n) || "").trim() || null;
  if (https) ok.push("Ligação cifrada (HTTPS)");
  else F("Transporte", "HIGH", "Site sem HTTPS", "A página é servida em HTTP simples: tudo o que o utilizador envia ou recebe pode ser lido ou alterado por quem estiver no caminho.", "Ativar HTTPS com um certificado válido (por exemplo Let's Encrypt) e redirecionar todo o tráfego HTTP para HTTPS.");
  if (https) {
    const v = get("strict-transport-security");
    if (!v) F("Transporte", "MEDIUM", "HSTS em falta", "Sem Strict-Transport-Security, um atacante na rede pode forçar o browser a usar HTTP (ataque de downgrade).", "Adicionar Strict-Transport-Security: max-age=31536000; includeSubDomains.");
    else { const age = Number(/max-age\s*=\s*(\d+)/i.exec(v)?.[1] || 0); age < HSTS_MIN ? F("Transporte", "LOW", "HSTS com validade curta", `max-age é de ${age} segundos; o recomendado é pelo menos 6 meses.`, "Aumentar max-age para 31536000 (1 ano).") : ok.push("HSTS ativo"); }
  }
  const csp = get("content-security-policy");
  if (!csp) F("Cabeçalhos", "MEDIUM", "Content-Security-Policy em falta", "A CSP é a principal defesa em profundidade contra XSS: define de onde a página pode carregar scripts e recursos.", "Definir uma CSP restritiva, por exemplo default-src 'self', e ir abrindo só o necessário.");
  else if (/unsafe-(inline|eval)/i.test(csp)) F("Cabeçalhos", "LOW", "CSP permite 'unsafe-inline' ou 'unsafe-eval'", "Isto enfraquece muito a proteção contra XSS.", "Remover estas diretivas e usar nonces ou hashes para scripts inline.");
  else ok.push("Content-Security-Policy definida");
  if (get("x-frame-options") || /frame-ancestors/i.test(csp || "")) ok.push("Proteção contra clickjacking");
  else F("Cabeçalhos", "MEDIUM", "Sem proteção contra clickjacking", "Outro site pode embeber esta página num iframe e enganar o utilizador para clicar em coisas escondidas.", "Adicionar X-Frame-Options: DENY ou a diretiva CSP frame-ancestors 'none'.");
  if ((get("x-content-type-options") || "").toLowerCase() === "nosniff") ok.push("X-Content-Type-Options: nosniff");
  else F("Cabeçalhos", "LOW", "X-Content-Type-Options em falta", "Sem 'nosniff', alguns browsers tentam adivinhar o tipo de ficheiro, o que pode transformar uploads em scripts executáveis.", "Adicionar o cabeçalho X-Content-Type-Options: nosniff.");
  if (get("referrer-policy")) ok.push("Referrer-Policy definido");
  else F("Privacidade", "LOW", "Referrer-Policy em falta", "Sem esta política, o browser pode enviar o URL completo (com parâmetros) a sites externos.", "Adicionar Referrer-Policy: strict-origin-when-cross-origin (ou mais restritivo).");
  if (get("permissions-policy")) ok.push("Permissions-Policy definido");
  else F("Cabeçalhos", "INFO", "Permissions-Policy em falta", "Permite limitar o acesso a câmara, microfone, geolocalização, etc.", "Definir uma Permissions-Policy que desative o que o site não usa.");
  const server = get("server"), powered = get("x-powered-by");
  if (server && /\d/.test(server)) F("Informação exposta", "LOW", "Versão do servidor visível", `O cabeçalho Server revela '${server}', o que ajuda atacantes a procurar falhas dessa versão.`, "Ocultar a versão (ex.: server_tokens off no nginx, ServerTokens Prod no Apache).");
  if (powered) F("Informação exposta", "LOW", "Tecnologia visível (X-Powered-By)", `O cabeçalho revela '${powered}'.`, "Remover o cabeçalho X-Powered-By na configuração da aplicação ou do servidor.");
  if (!(server && /\d/.test(server)) && !powered) ok.push("Sem versões de software expostas nos cabeçalhos");
  if (get("access-control-allow-origin") === "*") F("CORS", "INFO", "CORS aberto a qualquer origem", "Access-Control-Allow-Origin: * permite que qualquer site leia as respostas. É normal em APIs públicas, mas arriscado se a resposta for privada.", "Restringir à lista de origens que realmente precisam.");
  if (cookies.length) {
    const miss = (test) => cookies.filter((c) => !test(c.split(";").slice(1).map((a) => a.trim().toLowerCase()))).map((c) => c.split("=")[0].trim());
    const noSecure = https ? miss((a) => a.includes("secure")) : [], noHttp = miss((a) => a.includes("httponly")), noSame = miss((a) => a.some((x) => x.startsWith("samesite")));
    if (noSecure.length) F("Cookies", "MEDIUM", "Cookies sem flag Secure", `Podem ser enviados em ligações não cifradas. Cookies: ${noSecure.join(", ")}.`, "Adicionar o atributo Secure.");
    if (noHttp.length) F("Cookies", "LOW", "Cookies sem flag HttpOnly", `Um script injetado (XSS) consegue lê-los. Cookies: ${noHttp.join(", ")}.`, "Adicionar HttpOnly a cookies que o JavaScript não precisa de ler.");
    if (noSame.length) F("Cookies", "LOW", "Cookies sem SameSite", `Maior exposição a ataques CSRF. Cookies: ${noSame.join(", ")}.`, "Adicionar SameSite=Lax ou Strict.");
    if (!noSecure.length && !noHttp.length && !noSame.length) ok.push("Cookies com flags de segurança");
  }
  if (tlsI) {
    if (tlsI.error) F("TLS", "HIGH", "Falha na verificação do certificado/TLS", "A ligação segura não foi validada: " + tlsI.error, "Verificar se o certificado é válido, não expirou, cobre este domínio e inclui a cadeia completa.");
    else {
      ok.push(`Certificado válido e de confiança (${tlsI.issuer})`);
      const d = tlsI.daysLeft ?? Infinity;
      if (d < 0) F("TLS", "HIGH", "Certificado expirado", `O certificado expirou há ${-d} dia(s).`, "Renovar o certificado imediatamente.");
      else if (d < 14) F("TLS", "MEDIUM", "Certificado perto de expirar", `Faltam ${d} dia(s) para expirar.`, "Renovar já e automatizar a renovação.");
      else if (d < 30) F("TLS", "LOW", "Certificado expira em breve", `Faltam ${d} dias.`, "Confirmar que a renovação automática está a funcionar.");
      else ok.push(`Certificado válido por mais ${d} dias`);
      if (["TLSv1", "TLSv1.1", "SSLv3"].includes(tlsI.protocol)) F("TLS", "HIGH", `Protocolo TLS obsoleto (${tlsI.protocol})`, "Versões antigas têm falhas conhecidas.", "Desativar TLS 1.0/1.1 e usar TLS 1.2 ou 1.3.");
      else if (tlsI.protocol) ok.push("Protocolo moderno: " + tlsI.protocol);
    }
  }
  return { f, ok };
}

const score = (f) => Math.max(0, 100 - f.reduce((s, x) => s + ({ HIGH: 20, MEDIUM: 10, LOW: 4 }[x.severity] || 0), 0));
const grade = (s) => (s >= 90 ? "A" : s >= 80 ? "B" : s >= 65 ? "C" : s >= 50 ? "D" : "F");

export default async function handler(req, res) {
  const fail = (status, error) => res.status(status).json({ error });
  if (req.method !== "POST") return fail(405, "Método não suportado");
  const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0];
  const now = Date.now(), h = hits.get(ip) || { n: 0, reset: now + 60_000 };
  if (now > h.reset) Object.assign(h, { n: 0, reset: now + 60_000 });
  if (hits.size > 5000) for (const [k, v] of hits) if (now > v.reset) hits.delete(k); // bound memory on warm instances
  hits.set(ip, h);
  if (++h.n > 10) return fail(429, "Demasiados pedidos. Aguarde um minuto.");
  const { url, authorized } = req.body || {};
  if (authorized !== true) return fail(400, "Confirme que tem autorização para analisar este site");
  try {
    let target = await guard(String(url || "").trim());
    const chain = [];
    let r;
    for (let hop = 0; ; hop++) {
      chain.push(target.href);
      r = await request(target);
      const loc = r.headers.get("location");
      if (r.status < 300 || r.status >= 400 || !loc) break;
      if (hop === MAX_REDIRECTS) throw [400, "Demasiados redirecionamentos"];
      target = await guard(new URL(loc, target).href);
    }
    const isHttps = target.protocol === "https:";
    const tlsI = isHttps ? await tlsInfo(target.hostname) : null;
    const { f, ok } = analyze(isHttps, r.headers, r.headers.getSetCookie(), tlsI);
    const s = score(f);
    res.json({ url: chain[0], finalUrl: target.href, statusCode: r.status, redirectChain: chain, scannedAt: new Date().toISOString(),
      score: s, grade: grade(s), tls: tlsI, findings: f, passedChecks: ok, headers: Object.fromEntries(r.headers) });
  } catch (e) {
    if (Array.isArray(e)) return fail(e[0], e[1]);
    if (e.code === "EPRIVATE") return fail(400, "Endereços internos ou privados não podem ser analisados");
    fail(502, "Não foi possível contactar o site: " + (e.code || e.name || "erro"));
  }
}
