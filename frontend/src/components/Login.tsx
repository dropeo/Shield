import { FormEvent, useState } from "react";
import { DEMO, login, LoginResponse } from "../api";
import { Icon } from "./Icon";

export default function Login({ onLogin }: { onLogin: (s: LoginResponse) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      onLogin(await login(username, password));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login" onSubmit={handleSubmit}>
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
            <a href="#" onClick={(e) => { e.preventDefault(); setUsername("admin"); setPassword("demo1234"); }}>admin</a>
            {" · "}
            <a href="#" onClick={(e) => { e.preventDefault(); setUsername("analyst"); setPassword("demo1234"); }}>analyst</a>
            {" · senha demo1234"}
          </p>
        )}
      </form>
    </div>
  );
}
