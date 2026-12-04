# CyberShield

Mini plataforma SIEM (MVP) para monitorizar eventos de segurança. **Dados 100% simulados.**

## Estado
- [x] **Fase 1** – Estrutura e autenticação (JWT, perfis ADMIN/ANALYST)
- [x] **Fase 2** – Eventos, alertas e motor de deteção por regras
- [x] **Fase 3** – Simulador de eventos
- [x] **Fase 4** – Dashboard (KPIs, gráfico por hora, tabelas) e encerramento de incidentes
- [x] **Scanner web passivo** – analisa cabeçalhos de segurança, cookies e TLS de um URL

## Stack
Java 21 · Spring Boot 3.3 · Spring Security · PostgreSQL 16 · React + TypeScript (Vite) · Docker

## Como correr (Docker – recomendado)
Requisitos: Docker Desktop.

```bash
docker compose up --build
```
- Frontend: http://localhost:3000
- API: http://localhost:8080

## Como correr em desenvolvimento
Requisitos: JDK 21, Maven 3.9+, Node 20+, Docker (para a BD).

```bash
docker compose up db                 # só a base de dados (porta 5432 não é exposta por defeito; ver nota)
cd backend && mvn spring-boot:run
cd frontend && npm install && npm run dev   # http://localhost:5173
```
> Nota: para o backend local falar com a BD do Docker, acrescenta `ports: ["5432:5432"]` ao serviço `db`.

## Testes (backend)
```bash
cd backend && mvn test
```
Inclui testes unitários (JUnit + Mockito) e testes de integração com H2 (perfil `test`).

## Utilizadores de demonstração
| Utilizador | Palavra-passe | Perfil  |
|------------|---------------|---------|
| admin      | admin123      | ADMIN   |
| analyst    | analyst123    | ANALYST |

Apenas para desenvolvimento. Em qualquer outro ambiente, define `SEED_ADMIN_PASSWORD`, `SEED_ANALYST_PASSWORD` e `JWT_SECRET`.

## Regras de deteção
| Regra | Condição | Alerta |
|-------|----------|--------|
| BRUTE_FORCE | 5+ logins falhados do mesmo IP em 15 s | CRÍTICO |
| TRAFFIC_SPIKE | pedidos/min > 10x a mediana dos últimos 20 registos de tráfego (mín. 3) | MÉDIO |
| SUSPICIOUS_ACCESS | qualquer evento de acesso suspeito | MÉDIO |

Um ataque de força bruta em curso não gera alertas repetidos: há um intervalo de 60 s por IP enquanto o alerta estiver aberto.

## API
| Método | Rota | Acesso |
|--------|------|--------|
| POST | `/api/auth/login` | público |
| GET  | `/api/auth/me` | autenticado |
| GET/POST | `/api/users` | ADMIN |
| GET/POST | `/api/events` | autenticado |
| GET | `/api/alerts` | autenticado |
| POST | `/api/alerts/{id}/resolve` | autenticado |
| POST | `/api/simulator/{cenario}` | autenticado |
| POST | `/api/scanner/scan` | autenticado |
| GET | `/api/dashboard/summary` | autenticado |

Cenários: `failed-login`, `brute-force`, `abnormal-traffic`, `suspicious-access`, `admin-activity`.

## Scanner web (passivo)
Aba **Scanner**: cola um URL e obtém nota (A–F), lista de problemas com como corrigir, e o que está bem.

**O que verifica:** HTTPS e redirecionamento, HSTS, Content-Security-Policy, clickjacking (X-Frame-Options / frame-ancestors),
X-Content-Type-Options, Referrer-Policy, Permissions-Policy, versões de software expostas (Server / X-Powered-By),
CORS aberto, flags dos cookies (Secure / HttpOnly / SameSite) e certificado TLS (validade, emissor, protocolo).

**O que NÃO faz (de propósito):** não envia payloads, não testa SQL injection/XSS, não varre portas. Faz 1 pedido GET
normal e 1 handshake TLS. Só deves analisar sites teus ou com autorização (a interface pede essa confirmação).

**Proteções do próprio scanner:** recusa localhost, redes privadas e 169.254.169.254 (proteção SSRF, validada também em
cada redirecionamento), só aceita http/https nas portas 80/443/8080/8443, timeout curto e 1 análise a cada 5 s por utilizador.

Sites para treinar legalmente: `https://badssl.com` (ex.: `https://expired.badssl.com`), `https://example.com`.

## Estrutura
```
backend/src/main/java/com/cybershield/
  auth/      login (controller, service, DTOs)
  event/     eventos de segurança
  alert/     alertas / incidentes
  detection/ motor de regras
  simulator/ cenários fictícios
  dashboard/ resumo e estatísticas
  scanner/   scanner web passivo (headers, cookies, TLS, proteção SSRF)
  security/  JWT, filtro, UserDetailsService
  user/      entidade, repositório, serviço, controller
  config/    SecurityConfig, seed, tratamento de erros
frontend/    React + TS: login, dashboard (Recharts) e simulador
```
