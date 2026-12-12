# 🛡️ Shield — Security Event Management & Threat Simulation

**Real-time security monitoring platform with event analysis, threat detection, and scenario simulation.**

> Shield demonstrates enterprise security operations through a production-ready dashboard. Monitor security events, detect threats in real-time, and simulate attack scenarios for training and testing.

---

# 🇬🇧 English

## 📌 About the project

Shield is a cybersecurity platform designed to demonstrate concepts and functionalities related to security monitoring, threat analysis, and digital risk simulation.

The project aims to make information security concepts more accessible through a practical and interactive web application, allowing users to explore different cybersecurity features.

## ✨ Features

- Security monitoring dashboard.
- Metrics and indicators visualization.
- Threat and event analysis.
- Attack simulation, explaining how each attack is carried out, with a live step-by-step log (attacker → server → detection).
- **Attack history:** every run varies (e.g. dictionary brute force, password spraying or credential stuffing; IDOR, forced browsing, exposed backups…) and is saved with technique, source, target, what the attacker achieved, impact, alerts and the full log. Filterable by type.
- **Log analyzer:** paste an nginx/Apache access log to detect SQL injection, XSS, path traversal, sensitive-file probing, scanners (sqlmap, Nikto…) and brute force; findings become events and alerts on the dashboard.
- Interactive interface for exploring security features.

## 🛠️ Tech Stack

- **Frontend:** React, TypeScript and Vite.
- **Backend:** Java and Spring Boot.
- **Infrastructure:** Docker and Docker Compose.
- **Version Control:** Git and GitHub.

## 🖥️ Live Demo

🚀 **[Shield Demo · shield-system.vercel.app](https://shield-system.vercel.app)** — live demo with simulated data (login: `admin` / `analyst`, password: `demo1234`).

## 📷 Screenshots

### 01 — Overview

![Shield Screenshot 1](screenshots/1.png)

### 02 — Platform Features

![Shield Screenshot 2](screenshots/2.png)

### 03 — Monitoring

![Shield Screenshot 3](screenshots/3.png)

### 04 — Security Analysis

![Shield Screenshot 4](screenshots/4.png)

### 05 — Metrics and Indicators

![Shield Screenshot 5](screenshots/5.png)

### 06 — Threat Analysis

![Shield Screenshot 6](screenshots/6.png)

### 07 — Simulation

![Shield Screenshot 7](screenshots/7.png)

### 08 — Security Tools

![Shield Screenshot 8](screenshots/8.png)

### 09 — Testing and Features

![Shield Screenshot 9](screenshots/9.png)

### 10 — Shield Platform

![Shield Screenshot 10](screenshots/10.png)

### 11 — Shield Platform

![Shield Screenshot 11](screenshots/11.png)

## ⚙️ Run Locally

### Prerequisites

- Git
- Node.js and npm
- Java and Maven (if running the backend locally)
- Docker and Docker Compose

### Installation

Clone the repository:

```bash
git clone https://github.com/dropeo/Shield.git
cd Shield
```

### Run with Docker

From the project root directory:

```bash
docker compose up --build
```

The application will be available at:

```text
http://localhost:3000/
```

### Run the frontend separately

```bash
cd frontend
npm install
npm run dev
```

The application will be available at the URL displayed by Vite.

## 🏗️ Architecture

Shield is structured into components that separate the user interface, application logic, and backend services.

The architecture uses React and TypeScript for the frontend, Java and Spring Boot for the backend, and Docker to simplify environment setup.

## 🎯 Learning Objectives

- Full-stack web application development.
- Frontend and backend integration.
- Interactive user interface development.
- Practical application of cybersecurity concepts.
- Software project organization and documentation.
- Modern software development tools and workflows.

## 👨‍💻 Author

**João Pedro de Oliveira** · Full-Stack Developer · Porto, Portugal
[Portfolio](https://dropedev.vercel.app) · [LinkedIn](https://www.linkedin.com/in/dropedev) · [GitHub](https://github.com/dropeo)

---

**Shield — Exploring cybersecurity through practical software development.**

---

# 🇧🇷 Português

## 📌 Sobre o projeto

O Shield é uma plataforma de monitorização de segurança que permite analisar eventos em tempo real, detetar ameaças e simular cenários de cibersegurança. É um sistema completo para operações de segurança, com dashboard, análise de eventos e ferramentas de simulação.

## ✨ Funcionalidades

- Dashboard de monitorização de segurança.
- Visualização de indicadores e métricas.
- Análise de ameaças e eventos.
- Simulação de ataques, com explicação de como cada um é feito e um log ao vivo do passo a passo (atacante → servidor → detecção).
- **Histórico de ataques:** cada execução varia (ex.: força bruta por dicionário, password spraying ou credential stuffing; IDOR, forced browsing, backup exposto…) e fica salva com técnica, origem, alvo, o que o atacante conseguiu, impacto, alertas e o log completo. Dá para filtrar por tipo.
- **Analisador de logs:** cole um log nginx/Apache e detecte injeção de SQL, XSS, path traversal, varredura de arquivos sensíveis, scanners (sqlmap, Nikto…) e força bruta; os achados viram eventos e alertas no dashboard.
- Interface interativa para exploração das funcionalidades.

## 🛠️ Tecnologias utilizadas

- **Frontend:** React, TypeScript e Vite.
- **Backend:** Java e Spring Boot.
- **Infraestrutura:** Docker e Docker Compose.
- **Versionamento:** Git e GitHub.

## 🖥️ Demonstração online

🚀 **[Shield Demo · shield-system.vercel.app](https://shield-system.vercel.app)** — Demonstração ao vivo com dados simulados (login: `admin` / `analyst`, senha: `demo1234`).

## 📷 Exemplos

### 01 — Visão geral

![Shield Screenshot 1](screenshots/1.png)

### 02 — Funcionalidades da plataforma

![Shield Screenshot 2](screenshots/2.png)

### 03 — Monitorização

![Shield Screenshot 3](screenshots/3.png)

### 04 — Análise de segurança

![Shield Screenshot 4](screenshots/4.png)

### 05 — Indicadores e métricas

![Shield Screenshot 5](screenshots/5.png)

### 06 — Análise de ameaças

![Shield Screenshot 6](screenshots/6.png)

### 07 — Simulação

![Shield Screenshot 7](screenshots/7.png)

### 08 — Ferramentas de segurança

![Shield Screenshot 8](screenshots/8.png)

### 09 — Testes e funcionalidades

![Shield Screenshot 9](screenshots/9.png)

### 10 — Plataforma Shield

![Shield Screenshot 10](screenshots/10.png)

### 11 — Plataforma Shield

![Shield Screenshot 11](screenshots/11.png)

## ⚙️ Executar localmente

### Pré-requisitos

- Git
- Node.js e npm
- Java e Maven (caso o backend seja executado localmente)
- Docker e Docker Compose

### Instalação

Clonar o repositório:

```bash
git clone https://github.com/dropeo/Shield.git
cd Shield
```

### Executar com Docker

Na raiz do projeto:

```bash
docker compose up --build
```

A aplicação estará disponível em:

```text
http://localhost:3000/
```

### Executar o frontend separadamente

```bash
cd frontend
npm install
npm run dev
```

A aplicação estará disponível no endereço apresentado pelo Vite.

## 🏗️ Arquitetura

O Shield está organizado em componentes que separam a interface de utilizador, a lógica de aplicação e os serviços de backend.

A arquitetura utiliza React e TypeScript no frontend, Java e Spring Boot no backend, com Docker para facilitar a execução do ambiente.

## 🎯 Objetivos de aprendizagem

- Desenvolvimento de aplicações web full-stack.
- Integração entre frontend e backend.
- Desenvolvimento de interfaces interativas.
- Aplicação de conceitos de cibersegurança.
- Organização e documentação de projetos de software.
- Utilização de ferramentas modernas de desenvolvimento.

## 👨‍💻 Autor

Desenvolvido por **João Pedro Oliveira**.

GitHub: [@dropeo](https://github.com/dropeo)
