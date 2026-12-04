# Contributing to Shield

## Setup

```bash
# Backend
cd backend
mvn clean install
mvn spring-boot:run

# Frontend (new terminal)
cd frontend
npm install
npm run dev

# Or Docker
docker compose up --build
```

## Development

### Code Style

**Java:** Google Java Style
```bash
mvn checkstyle:check
mvn com.spotify.fmt:fmt-maven-plugin:format
```

**TypeScript:** ESLint
```bash
npm run lint
npm run lint -- --fix
```

### Testing

**Backend:**
```bash
mvn test
```

**Frontend:**
```bash
npm run test
```

### Commits

```
<type>: <subject>

<body>
```

Types: feat, fix, refactor, test, docs, ci

## Pull Request

1. Create feature branch
2. Make changes with tests
3. Run tests locally
4. Create PR with description
5. Wait for review and merge

## Questions?

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [README.md](README.md)
