// Rules of the site scanner, apart from the network code so they can be tested. The underscore keeps
// Vercel from publishing this file as an endpoint.
import net from "node:net";

const HSTS_MIN = 15_552_000; // 180 days
const REFERRER_POLICIES = new Set(["no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin",
  "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"]);

// Internal and reserved ranges. BlockList compares addresses, not text, so an IPv4 address written
// as IPv6 is caught however it is spelled (::ffff:127.0.0.1 and ::ffff:7f00:1 are the same address).
const blocked = new net.BlockList();
for (const [ip, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.168.0.0", 16], ["192.0.0.0", 24], ["198.18.0.0", 15], ["224.0.0.0", 3]]) blocked.addSubnet(ip, bits, "ipv4");
for (const [ip, bits] of [["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
  // IPv6 ranges that carry an IPv4 address inside: a gateway would turn them into an internal target
  ["::", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["2001::", 32], ["2002::", 16], ["fec0::", 10]]) blocked.addSubnet(ip, bits, "ipv6");

export const privateIp = (ip) => blocked.check(ip, net.isIPv6(ip) ? "ipv6" : "ipv4");

// The URL keeps IPv6 addresses in brackets, which are not part of the address; and SNI only takes names, never IPs.
export function tlsTarget(hostname) {
  const host = hostname.replace(/^\[|\]$/g, "");
  return { host, servername: net.isIP(host) ? "" : host };
}

// "example.com" means "https://example.com", as the page's own placeholder and the Java backend say.
export function withScheme(raw) {
  const s = String(raw ?? "").trim();
  return !s || s.includes("://") ? s : `https://${s}`;
}

// CSP as directive -> values; when a directive is repeated, browsers use the first one.
function directives(csp) {
  const out = new Map();
  for (const part of (csp || "").toLowerCase().split(";")) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name && !out.has(name)) out.set(name, values);
  }
  return out;
}

// A page can send several policies (repeated headers arrive joined by commas) and all of them apply.
const policies = (csp) => (csp || "").split(",").filter((p) => p.trim()).map(directives);

// Sources that match every site: *, a bare scheme, or a scheme with any host (https://*, *:443)
const anySite = (v) => /^(https?:|data:|(https?:\/\/)?\*(:(\d+|\*))?)$/.test(v);

// Only the script rules matter for XSS: "open" lets any script in, "weak" lets inline scripts or eval in.
function scriptRules(d) {
  const base = d.get("script-src") ?? d.get("default-src");
  // <script> tags and onclick-style attributes can have rules of their own, which replace script-src for them
  const tags = d.get("script-src-elem") ?? base;
  const attributes = d.get("script-src-attr") ?? base;
  if (!tags) return "open"; // a CSP with only frame-ancestors, for example, says nothing about scripts
  if (!tags.includes("'strict-dynamic'") && tags.some(anySite)) return "open";
  // Browsers ignore 'unsafe-inline' next to a nonce or a hash, and addresses next to 'strict-dynamic'
  const inline = (v) => !v || (v.includes("'unsafe-inline'") && !v.some((x) => /^'(nonce-|sha(256|384|512)-)/.test(x)));
  return !base || base.includes("'unsafe-eval'") || inline(tags) || inline(attributes) ? "weak" : "strict";
}

// Every policy has to accept a script for it to run, so the strictest one counts.
function scriptsAllowed(csp) {
  const rules = policies(csp).map(scriptRules);
  return ["strict", "weak"].find((r) => rules.includes(r)) ?? "open";
}

// A header that lets everyone in is no protection. frame-ancestors, when present, overrides X-Frame-Options.
function framingBlocked(csp, xfo) {
  const ancestors = policies(csp).map((d) => d.get("frame-ancestors")).filter(Boolean);
  if (ancestors.length) return ancestors.some((list) => !list.some(anySite));
  return !!xfo && xfo.split(",").every((v) => /^(deny|sameorigin)$/i.test(v.trim()));
}

// L(pt, en): findings and errors come back in the language the page sent (pt or en; default pt).
export function analyze(https, h, cookies, tlsI, L) {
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
  else if (scriptsAllowed(csp) === "open") F(L("Cabeçalhos", "Headers"), "MEDIUM", L("CSP não limita os scripts", "CSP does not limit scripts"), L("A política existe, mas deixa carregar scripts de qualquer origem: contra XSS vale o mesmo que não ter CSP.", "The policy exists but lets scripts load from anywhere: against XSS it is worth the same as no CSP."), L("Definir script-src (ou default-src) só com as origens necessárias, sem *, http:, https: nem data:.", "Set script-src (or default-src) to only the origins you need, without *, http:, https: or data:."));
  else if (scriptsAllowed(csp) === "weak") F(L("Cabeçalhos", "Headers"), "LOW", L("CSP permite 'unsafe-inline' ou 'unsafe-eval'", "CSP allows 'unsafe-inline' or 'unsafe-eval'"), L("Isto enfraquece muito a proteção contra XSS.", "This greatly weakens XSS protection."), L("Remover estas diretivas e usar nonces ou hashes para scripts inline.", "Remove these directives and use nonces or hashes for inline scripts."));
  else ok.push(L("Content-Security-Policy definida", "Content-Security-Policy set"));
  if (framingBlocked(csp, get("x-frame-options"))) ok.push(L("Proteção contra clickjacking", "Clickjacking protection"));
  else F(L("Cabeçalhos", "Headers"), "MEDIUM", L("Sem proteção contra clickjacking", "No clickjacking protection"), L("Outro site pode embeber esta página num iframe e enganar o utilizador para clicar em coisas escondidas.", "Another site can embed this page in an iframe and trick the user into clicking hidden things."), L("Adicionar X-Frame-Options: DENY ou a diretiva CSP frame-ancestors 'none'.", "Add X-Frame-Options: DENY or the CSP directive frame-ancestors 'none'."));
  // A proxy can repeat the header ("nosniff, nosniff"); browsers read the first value
  if ((get("x-content-type-options") || "").split(",")[0].trim().toLowerCase() === "nosniff") ok.push("X-Content-Type-Options: nosniff");
  else F(L("Cabeçalhos", "Headers"), "LOW", L("X-Content-Type-Options em falta", "Missing X-Content-Type-Options"), L("Sem 'nosniff', alguns browsers tentam adivinhar o tipo de ficheiro, o que pode transformar uploads em scripts executáveis.", "Without 'nosniff', some browsers guess the file type, which can turn uploads into executable scripts."), L("Adicionar o cabeçalho X-Content-Type-Options: nosniff.", "Add the header X-Content-Type-Options: nosniff."));
  // With a list, browsers use the last policy they know and skip the rest; a misspelt one protects nothing
  const referrer = (get("referrer-policy") || "").toLowerCase().split(",").map((v) => v.trim()).filter((v) => REFERRER_POLICIES.has(v)).at(-1) ?? "";
  if (["unsafe-url", "no-referrer-when-downgrade"].includes(referrer)) F(L("Privacidade", "Privacy"), "LOW", L("Referrer-Policy permissiva", "Permissive Referrer-Policy"), L(`'${referrer}' envia o URL completo (com parâmetros) a sites externos.`, `'${referrer}' sends the full URL (with parameters) to external sites.`), L("Usar strict-origin-when-cross-origin (ou mais restritivo).", "Use strict-origin-when-cross-origin (or stricter)."));
  else if (referrer) ok.push(L("Referrer-Policy definido", "Referrer-Policy set"));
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
    const noSecure = https ? miss((a) => a.includes("secure")) : [], noHttp = miss((a) => a.includes("httponly")), noSame = miss((a) => a.some((x) => /^samesite\s*=\s*(lax|strict)$/.test(x)));
    if (noSecure.length) F("Cookies", "MEDIUM", L("Cookies sem flag Secure", "Cookies without the Secure flag"), L(`Podem ser enviados em ligações não cifradas. Cookies: ${noSecure.join(", ")}.`, `They can be sent over unencrypted connections. Cookies: ${noSecure.join(", ")}.`), L("Adicionar o atributo Secure.", "Add the Secure attribute."));
    if (noHttp.length) F("Cookies", "LOW", L("Cookies sem flag HttpOnly", "Cookies without the HttpOnly flag"), L(`Um script injetado (XSS) consegue lê-los. Cookies: ${noHttp.join(", ")}.`, `An injected script (XSS) can read them. Cookies: ${noHttp.join(", ")}.`), L("Adicionar HttpOnly a cookies que o JavaScript não precisa de ler.", "Add HttpOnly to cookies JavaScript does not need to read."));
    if (noSame.length) F("Cookies", "LOW", L("Cookies sem proteção SameSite", "Cookies without SameSite protection"), L(`Sem SameSite, ou com SameSite=None, há maior exposição a ataques CSRF. Cookies: ${noSame.join(", ")}.`, `Without SameSite, or with SameSite=None, there is more exposure to CSRF attacks. Cookies: ${noSame.join(", ")}.`), L("Adicionar SameSite=Lax ou Strict.", "Add SameSite=Lax or Strict."));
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

export const score = (f) => Math.max(0, 100 - f.reduce((s, x) => s + ({ HIGH: 20, MEDIUM: 10, LOW: 4 }[x.severity] || 0), 0));
export const grade = (s) => (s >= 90 ? "A" : s >= 80 ? "B" : s >= 65 ? "C" : s >= 50 ? "D" : "F");
