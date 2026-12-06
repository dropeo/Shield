import { FormEvent, useState } from "react";
import { DEMO, login, LoginResponse } from "../api";
import { Icon } from "./Icon";

export default function Login({ onLogin }: { onLogin: (s: LoginResponse) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function signIn(user: string, pass: string) {
    setError(null);
    try {
      onLogin(await login(user, pass));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login" onSubmit={(e: FormEvent) => { e.preventDefault(); signIn(username, password); }}>
        <h1><Icon name="shield" size={26} /> CyberShield</h1>
        <p className="muted">Plataforma SIEM · dados simulados</p>
        <input placeholder="Usuário" value={username} onChange={(e) => setUsername(e.target.value)} />
        <input
          type="password"
          placeholder="Palavra-passe"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <button type="submit" className="primary">Entrar</button>
        {error && <p role="alert" className="error">{error}</p>}
        {DEMO && (
          <p className="muted">
            Demo:{" "}
            <a href="#" onClick={(e) => { e.preventDefault(); signIn("admin", "demo1234"); }}>admin</a>
            {" · "}
            <a href="#" onClick={(e) => { e.preventDefault(); signIn("analyst", "demo1234"); }}>analyst</a>
            {" · senha demo1234"}
          </p>
        )}
      </form>
    </div>
  );
}
