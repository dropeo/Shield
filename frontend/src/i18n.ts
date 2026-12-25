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
  "Alerta não encontrado": "Alert not found",
  "Não encontrado": "Not found",
  "Cenário desconhecido": "Unknown scenario",
  "Injeção de SQL": "SQL injection",
  "Arquivo sensível": "Sensitive file",
  "Scanner automático": "Automated scanner",
  "Força bruta": "Brute force",
};

const PATTERNS: [RegExp, (...m: string[]) => string][] = [
  [/^Login falhado para o usuário '(.+)'$/, (_, u) => `Failed login for user '${u}'`],
  [/^Permissões do usuário '(.+)' alteradas para ADMIN$/, (_, u) => `User '${u}' permissions changed to ADMIN`],
  [/^(\d+) logins falhados em 15 segundos$/, (_, n) => `${n} failed logins in 15 seconds`],
  [/^(\d+) pedidos\/min contra uma mediana histórica de (\d+)$/, (_, a, b) => `${a} requests/min against a historical median of ${b}`],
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
