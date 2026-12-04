# Shield Architecture

## Overview

Shield is a cybersecurity monitoring and threat analysis platform.

```
┌──────────────────────────────────────────┐
│      React Frontend (TypeScript)         │
│   Dashboard + Threat Analysis + Metrics  │
└───────────────────┬──────────────────────┘
                    │
            ┌───────▼────────┐
            │  Spring Boot   │
            │   /api/*       │
            └───────┬────────┘
                    │
            ┌───────▼────────┐
            │  PostgreSQL    │
            │  (Events Log)  │
            └────────────────┘
```

## Key Features

**Monitoring Dashboard:**
- Real-time security events
- Threat indicators and metrics
- System health overview
- Alert visualization

**Threat Analysis:**
- Event classification
- Risk scoring
- Threat timeline
- Pattern detection

**Scenario Simulation:**
- Create attack scenarios
- Run simulations
- Analyze outcomes
- Generate reports

**Metrics & Analytics:**
- Security KPIs
- Trend analysis
- Compliance reporting
- Risk assessments

## Backend Structure

```
src/main/java/pt/shield/
├── config/           # Security, CORS, database config
├── controller/       # REST endpoints
├── service/          # Business logic
├── entity/          # JPA entities
├── repository/      # Data access
└── dto/             # Data transfer objects
```

## Frontend Structure

```
src/
├── components/      # Reusable UI components
├── pages/          # Route pages
├── api/            # API client
├── types/          # TypeScript interfaces
└── styles/         # CSS styling
```

## Data Model

**Events:** timestamp, type, severity, source, description
**Alerts:** event, threshold, action, status
**Scenarios:** name, description, events, results
**Metrics:** KPI, value, timestamp, category

## Security

- Role-based access control
- Event audit logging
- Input validation
- SQL injection prevention
- CSRF protection

## Deployment

Docker containers:
- Frontend (Nginx)
- Backend (Spring Boot)
- Database (PostgreSQL)

Single docker-compose up for complete stack.
