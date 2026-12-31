# Security

Shield is a portfolio project. Its live demo holds sample data only: please do not enter real personal data or passwords.

## Reporting a vulnerability

Open an [issue](https://github.com/dropeo/Shield/issues) that says which part is affected, without the steps to
exploit it, and ask for a private contact. The details are then shared in private.

Only the latest version on the default branch is maintained.

## In scope

- The web app in `frontend/`, including the site scanner in `frontend/api/scanner/`.
- The API in `backend/`.
- The Docker files and the CI workflow.

## What already protects the project

- The scanner refuses private, loopback and reserved addresses, checks them again when it connects, and sends one normal request per hop.
- Sign-in locks an IP and user pair for 15 minutes after 5 failures. Passwords are stored with bcrypt.
- Tokens are never signed with a value from this repository: without `JWT_SECRET` a random key is created at each start.
- The browser gets a strict Content Security Policy with Trusted Types, and logs are read as text, never as HTML.
