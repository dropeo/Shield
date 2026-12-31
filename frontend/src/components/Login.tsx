import { FormEvent, useEffect, useRef, useState } from "react";
import { DEMO, login, LoginResponse } from "../api";
import { tilt } from "../tilt";
import LangSwitch from "./LangSwitch";
import { td, tr } from "../i18n";

// Escudo holográfico: o mesmo contorno em camadas de profundidade
const SHIELD = "M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z";

export default function Login({ onLogin }: { onLogin: (s: LoginResponse) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const card = useRef<HTMLFormElement>(null);
  useEffect(() => (card.current ? tilt(card.current, 8) : undefined), []);

  async function signIn(user: string, pass: string) {
    if (busy) return; // um duplo clique contava duas falhas para o bloqueio da conta
    setBusy(true);
    setError(null);
    try {
      onLogin(await login(user, pass));
    } catch (err) {
      setError(td((err as Error).message));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <LangSwitch className="login-lang" />
      <form ref={card} className="card login" onSubmit={(e: FormEvent) => { e.preventDefault(); signIn(username, password); }}>
        <span className="glare" aria-hidden="true" />
        <div className="emblem" aria-hidden="true">
          {[0, 1, 2, 3, 4].map((i) => (
            <svg key={i} viewBox="0 0 24 24" style={{ transform: `translateZ(${i * 14}px)`, opacity: 0.25 + i * 0.18 }}>
              <path d={SHIELD} />
              {i === 4 && <path d="M8.5 12.2l2.4 2.4 4.6-4.8" />}
            </svg>
          ))}
        </div>
        <h1>CyberShield</h1>
        <p className="muted">{tr("Plataforma SIEM · dados simulados", "SIEM platform · simulated data")}</p>
        <input name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} aria-label={tr("Usuário", "Username")} placeholder={tr("Usuário", "Username")} value={username} onChange={(e) => setUsername(e.target.value)} />
        <input
          type="password"
          name="password"
          autoComplete="current-password"
          aria-label={tr("Palavra-passe", "Password")}
          placeholder={tr("Palavra-passe", "Password")}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <button type="submit" className="primary" disabled={busy}>{tr("Entrar", "Sign in")}</button>
        {error && <p role="alert" className="error">{error}</p>}
        {DEMO && (
          <div className="demo-access">
            <span className="muted">{tr("Entrar na demonstração como", "Open the demo as")}</span>
            <div>
              {["admin", "analyst"].map((u) => (
                <button key={u} type="button" className="ghost" disabled={busy} onClick={() => signIn(u, "demo1234")}>{u}</button>
              ))}
            </div>
            <small className="muted">{tr("Senha:", "Password:")} <code>demo1234</code></small>
          </div>
        )}
      </form>
    </div>
  );
}
