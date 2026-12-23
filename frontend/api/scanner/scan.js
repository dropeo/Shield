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

// Internal and reserved ranges. BlockList compares addresses, not text, so an IPv4 address written
// as IPv6 is caught however it is spelled (::ffff:127.0.0.1 and ::ffff:7f00:1 are the same address).
const blocked = new net.BlockList();
for (const [ip, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3]]) blocked.addSubnet(ip, bits, "ipv4");
for (const [ip, bits] of [["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8]]) blocked.addSubnet(ip, bits, "ipv6");

const privateIp = (ip) => blocked.check(ip, net.isIPv6(ip) ? "ipv6" : "ipv4");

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

// L(pt, en): findings and errors come back in the language the page sent (pt or en; default pt).
function analyze(https, h, cookies, tlsI, L) {
  const f = [], ok = [];
  const F = (category, severity, title, description, recommendation) => f.push({ category, severity, title, description, recommendation });
  const get = (n) => (h.get(n) || "").trim() || null;
  if (https) ok.push(L("Ligação cifrada (HTTPS)", "Encrypted connection (HTTPS)"));
  else F(L("Transporte", "Transport"), "HIGH", L("Site sem HTTPS", "Site without HTTPS"), L("A página é servida em HTTP simples: tudo o que o utilizador envia ou recebe pode ser lido ou alterado por quem estiver no caminho.", "The page is served over plain HTTP: anything the user sends or receives can be read or changed by anyone on the path."), L("Ativar HTTPS com um certificado válido (por exemplo Let's Encrypt) e redirecionar todo o tráfego HTTP para HTTPS.", "Enable HTTPS with a valid certificate (for example Let's Encrypt) and redirect all HTTP traffic to HTTPS."));
  if (https) {
    const v = get("strict-transport-security");
    if (!v) F(L("Transporte", "Transport"), "MEDIUM", L("HSTS em falta", "Missing HSTS"), L("Sem Strict-Transport-Security, um atacante na rede pode forçar o browser a usar HTTP (ataque de downgrade).", "Without Strict-Transport-Security, an attacker on the network can force the browser onto HTTP (downgrade attack)."), L("Adicionar Strict-Transport-Security: max-age=31536000; includeSubDomains.", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."));
    else { const age = Number(/max-age\s*=\s*"?(\d+)/i.exec(v)?.[1] || 0); age < HSTS_MIN ? F(L("Transporte", "Transport"), "LOW", L("HSTS com validade curta", "Short HSTS lifetime"), L(`max-age é de ${age} segundos; o recomendado é pelo menos 6 meses.`, `max-age is ${age} seconds; at least 6 months is recommended.`), L("Aumentar max-age para 31536000 (1 ano).", "Raise max-age to 31536000 (1 year).")) : ok.push(L("HSTS ativo", "HSTS enabled")); }
  }
  const csp = get("content-security-policy");
  if (!csp) F(L("Cabeçalhos", "Headers"), "MEDIUM", L("Content-Security-Policy em falta", "Missing Content-Security-Policy"), L("A CSP é a principal defesa em profundidade contra XSS: define de onde a página pode carregar scripts e recursos.", "CSP is the main defence in depth against XSS: it sets where the page may load scripts and resources from."), L("Definir uma CSP restritiva, por exemplo default-src 'self', e ir abrindo só o necessário.", "Set a strict CSP, for example default-src 'self', and open up only what is needed."));
  else if (/unsafe-(inline|eval)/i.test(csp)) F(L("Cabeçalhos", "Headers"), "LOW", L("CSP permite 'unsafe-inline' ou 'unsafe-eval'", "CSP allows 'unsafe-inline' or 'unsafe-eval'"), L("Isto enfraquece muito a proteção contra XSS.", "This greatly weakens XSS protection."), L("Remover estas diretivas e usar nonces ou hashes para scripts inline.", "Remove these directives and use nonces or hashes for inline scripts."));
  else ok.push(L("Content-Security-Policy definida", "Content-Security-Policy set"));
  if (get("x-frame-options") || /frame-ancestors/i.test(csp || "")) ok.push(L("Proteção contra clickjacking", "Clickjacking protection"));
  else F(L("Cabeçalhos", "Headers"), "MEDIUM", L("Sem proteção contra clickjacking", "No clickjacking protection"), L("Outro site pode embeber esta página num iframe e enganar o utilizador para clicar em coisas escondidas.", "Another site can embed this page in an iframe and trick the user into clicking hidden things."), L("Adicionar X-Frame-Options: DENY ou a diretiva CSP frame-ancestors 'none'.", "Add X-Frame-Options: DENY or the CSP directive frame-ancestors 'none'."));
  if ((get("x-content-type-options") || "").toLowerCase() === "nosniff") ok.push("X-Content-Type-Options: nosniff");
  else F(L("Cabeçalhos", "Headers"), "LOW", L("X-Content-Type-Options em falta", "Missing X-Content-Type-Options"), L("Sem 'nosniff', alguns browsers tentam adivinhar o tipo de ficheiro, o que pode transformar uploads em scripts executáveis.", "Without 'nosniff', some browsers guess the file type, which can turn uploads into executable scripts."), L("Adicionar o cabeçalho X-Content-Type-Options: nosniff.", "Add the header X-Content-Type-Options: nosniff."));
  if (get("referrer-policy")) ok.push(L("Referrer-Policy definido", "Referrer-Policy set"));
  else F(L("Privacidade", "Privacy"), "LOW", L("Referrer-Policy em falta", "Missing Referrer-Policy"), L("Sem esta política, o browser pode enviar o URL completo (com parâmetros) a sites externos.", "Without this policy, the browser may send the full URL (with parameters) to external sites."), L("Adicionar Referrer-Policy: strict-origin-when-cross-origin (ou mais restritivo).", "Add Referrer-Policy: strict-origin-when-cross-origin (or stricter)."));
  if (get("permissions-policy")) ok.push(L("Permissions-Policy definido", "Permissions-Policy set"));
  else F(L("Cabeçalhos", "Headers"), "INFO", L("Permissions-Policy em falta", "Missing Permissions-Policy"), L("Permite limitar o acesso a câmara, microfone, geolocalização, etc.", "Lets you limit access to camera, microphone, geolocation, etc."), L("Definir uma Permissions-Policy que desative o que o site não usa.", "Set a Permissions-Policy that turns off what the site does not use."));
  const server = get("server"), powered = get("x-powered-by");
  if (server && /\d/.test(server)) F(L("Informação exposta", "Information exposure"), "LOW", L("Versão do servidor visível", "Server version visible"), L(`O cabeçalho Server revela '${server}', o que ajuda atacantes a procurar falhas dessa versão.`, `The Server header reveals '${server}', which helps attackers look for flaws in that version.`), L("Ocultar a versão (ex.: server_tokens off no nginx, ServerTokens Prod no Apache).", "Hide the version (e.g. server_tokens off in nginx, ServerTokens Prod in Apache)."));
  if (powered) F(L("Informação exposta", "Information exposure"), "LOW", L("Tecnologia visível (X-Powered-By)", "Technology visible (X-Powered-By)"), L(`O cabeçalho revela '${powered}'.`, `The header reveals '${powered}'.`), L("Remover o cabeçalho X-Powered-By na configuração da aplicação ou do servidor.", "Remove the X-Powered-By header in the app or server config."));
  if (!(server && /\d/.test(server)) && !powered) ok.push(L("Sem versões de software expostas nos cabeçalhos", "No software versions exposed in headers"));
  if (get("access-control-allow-origin") === "*") F("CORS", "INFO", L("CORS aberto a qualquer origem", "CORS open to any origin"), L("Access-Control-Allow-Origin: * permite que qualquer site leia as respostas. É normal em APIs públicas, mas arriscado se a resposta for privada.", "Access-Control-Allow-Origin: * lets any site read the responses. Normal for public APIs, risky if the response is private."), L("Restringir à lista de origens que realmente precisam.", "Restrict it to the origins that really need it."));
  if (cookies.length) {
    const miss = (test) => cookies.filter((c) => !test(c.split(";").slice(1).map((a) => a.trim().toLowerCase()))).map((c) => c.split("=")[0].trim());
    const noSecure = https ? miss((a) => a.includes("secure")) : [], noHttp = miss((a) => a.includes("httponly")), noSame = miss((a) => a.some((x) => x.startsWith("samesite")));
    if (noSecure.length) F("Cookies", "MEDIUM", L("Cookies sem flag Secure", "Cookies without the Secure flag"), L(`Podem ser enviados em ligações não cifradas. Cookies: ${noSecure.join(", ")}.`, `They can be sent over unencrypted connections. Cookies: ${noSecure.join(", ")}.`), L("Adicionar o atributo Secure.", "Add the Secure attribute."));
    if (noHttp.length) F("Cookies", "LOW", L("Cookies sem flag HttpOnly", "Cookies without the HttpOnly flag"), L(`Um script injetado (XSS) consegue lê-los. Cookies: ${noHttp.join(", ")}.`, `An injected script (XSS) can read them. Cookies: ${noHttp.join(", ")}.`), L("Adicionar HttpOnly a cookies que o JavaScript não precisa de ler.", "Add HttpOnly to cookies JavaScript does not need to read."));
    if (noSame.length) F("Cookies", "LOW", L("Cookies sem SameSite", "Cookies without SameSite"), L(`Maior exposição a ataques CSRF. Cookies: ${noSame.join(", ")}.`, `More exposure to CSRF attacks. Cookies: ${noSame.join(", ")}.`), L("Adicionar SameSite=Lax ou Strict.", "Add SameSite=Lax or Strict."));
    if (!noSecure.length && !noHttp.length && !noSame.length) ok.push(L("Cookies com flags de segurança", "Cookies have security flags"));
  }
  if (tlsI) {
    if (tlsI.error) F("TLS", "HIGH", L("Falha na verificação do certificado/TLS", "Certificate/TLS check failed"), L("A ligação segura não foi validada: ", "The secure connection could not be validated: ") + tlsI.error, L("Verificar se o certificado é válido, não expirou, cobre este domínio e inclui a cadeia completa.", "Check the certificate is valid, not expired, covers this domain and includes the full chain."));
    else {
      ok.push(L(`Certificado válido e de confiança (${tlsI.issuer})`, `Valid, trusted certificate (${tlsI.issuer})`));
      const d = tlsI.daysLeft ?? Infinity;
      if (d < 0) F("TLS", "HIGH", L("Certificado expirado", "Expired certificate"), L(`O certificado expirou há ${-d} dia(s).`, `The certificate expired ${-d} day(s) ago.`), L("Renovar o certificado imediatamente.", "Renew the certificate now."));
      else if (d < 14) F("TLS", "MEDIUM", L("Certificado perto de expirar", "Certificate about to expire"), L(`Faltam ${d} dia(s) para expirar.`, `${d} day(s) left before it expires.`), L("Renovar já e automatizar a renovação.", "Renew now and automate renewal."));
      else if (d < 30) F("TLS", "LOW", L("Certificado expira em breve", "Certificate expires soon"), L(`Faltam ${d} dias.`, `${d} days left.`), L("Confirmar que a renovação automática está a funcionar.", "Check that automatic renewal is working."));
      else ok.push(L(`Certificado válido por mais ${d} dias`, `Certificate valid for ${d} more days`));
      if (["TLSv1", "TLSv1.1", "SSLv3"].includes(tlsI.protocol)) F("TLS", "HIGH", L(`Protocolo TLS obsoleto (${tlsI.protocol})`, `Outdated TLS protocol (${tlsI.protocol})`), L("Versões antigas têm falhas conhecidas.", "Old versions have known flaws."), L("Desativar TLS 1.0/1.1 e usar TLS 1.2 ou 1.3.", "Turn off TLS 1.0/1.1 and use TLS 1.2 or 1.3."));
      else if (tlsI.protocol) ok.push(L("Protocolo moderno: ", "Modern protocol: ") + tlsI.protocol);
    }
  }
  return { f, ok };
}

const score = (f) => Math.max(0, 100 - f.reduce((s, x) => s + ({ HIGH: 20, MEDIUM: 10, LOW: 4 }[x.severity] || 0), 0));
const grade = (s) => (s >= 90 ? "A" : s >= 80 ? "B" : s >= 65 ? "C" : s >= 50 ? "D" : "F");

export default async function handler(req, res) {
  const fail = (status, error) => res.status(status).json({ error });
  const L = (pt, en) => (req.body?.lang === "en" ? en : pt);
  if (req.method !== "POST") return fail(405, L("Método não suportado", "Method not allowed"));
  const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0];
  const now = Date.now(), h = hits.get(ip) || { n: 0, reset: now + 60_000 };
  if (now > h.reset) Object.assign(h, { n: 0, reset: now + 60_000 });
  if (hits.size > 5000) for (const [k, v] of hits) if (now > v.reset) hits.delete(k); // bound memory on warm instances
  hits.set(ip, h);
  if (++h.n > 10) return fail(429, L("Demasiados pedidos. Aguarde um minuto.", "Too many requests. Wait a minute."));
  const { url, authorized } = req.body || {};
  if (authorized !== true) return fail(400, L("Confirme que tem autorização para analisar este site", "Confirm you are authorised to scan this site"));
  try {
    let target = await guard(String(url || "").trim(), L);
    const chain = [];
    let r;
    for (let hop = 0; ; hop++) {
      chain.push(target.href);
      r = await request(target);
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
