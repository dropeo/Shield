# ADR-001: Use Spring Boot for Backend

## Status
Accepted

## Context
Shield needs a robust backend for:
- Real-time event processing
- Database operations
- REST API endpoints
- Security authentication

Options considered:
- Node.js: Lightweight, good for I/O
- Spring Boot: Enterprise-grade, mature ecosystem
- Python/Django: Good for analysis but slower

## Decision
Use Spring Boot 3+ for backend REST API.

## Rationale
1. **Enterprise-Grade:** Production-ready, battle-tested
2. **Ecosystem:** Rich libraries for security, data, testing
3. **Performance:** Compiled language, optimized JVM
4. **Scalability:** Handles high event throughput
5. **Community:** Large community, extensive documentation

## Implementation
- Spring Boot 3+ (latest LTS)
- Spring Data JPA for database
- Spring Security for authentication
- Spring MVC for REST endpoints
- PostgreSQL for event storage

## Consequences
- Positive: Robust, secure, scalable
- Negative: Heavier memory footprint, longer startup time
