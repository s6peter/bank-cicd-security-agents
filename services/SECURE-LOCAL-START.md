# Run the secured voting app locally

The app now requires runtime-supplied DB and Flask session secrets. For a **new local development database**, create a private, ignored .env file once (do not regenerate it while an existing database volume still uses the old password):

```bash
umask 077
test -e .env || {
  printf 'BANKSEC_DB_PASSWORD=%s\n' "$(openssl rand -hex 32)"
  printf 'BANKSEC_FLASK_SECRET_KEY=%s\n' "$(openssl rand -hex 32)"
} > .env
docker compose up --build
```

Open http://localhost:3100. The web UI obtains a CSRF token and session through its same-origin API proxy. Submit a vote from the UI; a POST without the associated session and CSRF token is rejected. The local API and web ports are loopback-bound and the database is not published. For an existing development DB, rotate its password deliberately and keep its data; do not delete its volume or expect POSTGRES_PASSWORD to change an already initialized database.

For an isolated QA deployment, supply the database credential and Flask secret through the approved secret manager or Kubernetes workload secret delivery. TLS should terminate at the trusted ingress or reverse proxy and the session cookie must be Secure (the production default); do not use the local HTTP-only setting in QA/production. No public database or API ingress is needed. The database URL password must be URL-safe/encoded; the local generator above uses hex.

The security reporter's defined RFC 6598 tailnet address range moved to a reviewed policy resource, keeping the same network restriction. Tailscale grant and API authentication are still required.
