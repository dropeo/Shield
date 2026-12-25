import { useSyncExternalStore } from "react";
import { read, write } from "./storage";

// PT/EN sem biblioteca: tr("pt", "en") junto do texto. A App subscreve useLang(), por isso trocar redesenha tudo.
// Cada visita abre em inglês; a escolha de PT só dura enquanto o separador estiver aberto.
export type Lang = "pt" | "en";
const KEY = "shield.lang";
const listeners = new Set<() => void>();

let lang: Lang = read("sessionStorage", KEY) === "pt" ? "pt" : "en";
document.documentElement.lang = lang === "pt" ? "pt-BR" : "en";

export const getLang = () => lang;

export function setLang(next: Lang) {
  lang = next;
  write("sessionStorage", KEY, next);
  document.documentElement.lang = next === "pt" ? "pt-BR" : "en";
  listeners.forEach((l) => l());
}

export function useLang() {
  return useSyncExternalStore((cb) => {
    listeners.add(cb);
    return () => void listeners.delete(cb);
  }, getLang);
}

export const tr = (pt: string, en: string) => (lang === "pt" ? pt : en);
export const locale = () => (lang === "pt" ? "pt-BR" : "en-GB");

// Eventos, alertas e erros da API (demo ou backend) chegam em português; traduzidos só na hora de mostrar.
const DATA: Record<string, string> = {
  "Tráfego normal": "Normal traffic",
  "Tentativa de acesso a /admin/config sem permissões": "Attempt to access /admin/config without permission",
  "Aumento repentino de pedidos HTTP": "Sudden surge in HTTP requests",
  "Possível ataque de força bruta": "Possible brute-force attack",
  "Tráfego anormal": "Abnormal traffic",
  "Acesso suspeito": "Suspicious access",
  "Credenciais inválidas": "Invalid credentials",
  "Sessão expirada": "Session expired",
  "Demasiadas tentativas. Tente mais tarde.": "Too many attempts. Try again later.",
  "Pedido inválido": "Invalid request",
  "Pedido recusado": "Request refused",
  "Tens de confirmar que o site é teu ou que tens autorização para o analisar": "Confirm the site is yours or that you are authorised to scan it",
  "Aguarda alguns segundos entre análises": "Wait a few seconds between scans",
  "Demasiados redirecionamentos": "Too many redirects",
  "Redirecionamento inválido": "Invalid redirect",
  "URL inválido": "Invalid URL",
  "URL sem domínio válido": "URL without a valid domain",
  "Só são permitidos URLs http e https": "Only http and https URLs are allowed",
  "URLs com utilizador/palavra-passe não são permitidos": "URLs with a user name or password are not allowed",
  "Porta não permitida (usa 80, 443, 8080 ou 8443)": "Port not allowed (use 80, 443, 8080 or 8443)",
  "Endereço não permitido: aponta para uma rede interna ou reservada": "Address not allowed: it points to an internal or reserved network",
  "Alerta não encontrado": "Alert not found",
  "Não encontrado": "Not found",
  "Cenário desconhecido": "Unknown scenario",
  "Injeção de SQL": "SQL injection",
  "Arquivo sensível": "Sensitive file",
  "Scanner automático": "Automated scanner",
  "Força bruta": "Brute force",
};

const PATTERNS: [RegExp, (...m: string[]) => string][] = [
  [/^Login falhado para o (?:usuário|utilizador) '(.+)'$/, (_, u) => `Failed login for user '${u}'`],
  [/^Permissões do (?:usuário|utilizador) '(.+)' alteradas para ADMIN$/, (_, u) => `User '${u}' permissions changed to ADMIN`],
  [/^(\d+) logins falhados em 15 segundos$/, (_, n) => `${n} failed logins in 15 seconds`],
  [/^(\d+) pedidos\/min contra uma mediana histórica de (\d+)$/, (_, a, b) => `${a} requests/min against a historical median of ${b}`],
  [/^Não foi possível resolver o domínio: (.+)$/, (_, host) => `Could not resolve the domain: ${host}`],
  [/^Não foi possível ligar ao site \((.+)\)$/, (_, why) => `Could not reach the site (${why})`],
  [/^(\d+) logins recusados seguidos$/, (_, n) => `${n} refused logins in a row`],
  [/^(.+?) detectado em log \((\d+)×\): ([\s\S]*)$/, (_, k, n, s) => `${td(k)} detected in log (${n}×): ${td(s)}`],
];

/** Traduz um texto vindo dos dados; o que não conhece fica como está. */
export function td(text: string | null | undefined): string {
  if (!text || lang === "pt") return text ?? "";
  if (DATA[text]) return DATA[text];
  for (const [re, en] of PATTERNS) {
    const m = re.exec(text);
    if (m) return en(...m);
  }
  return text;
}
