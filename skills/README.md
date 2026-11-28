# Skills

Skills is an international qualification registry. Organizations issue credentials, users manage portfolios, and federation links support trust and vault recovery.

## Important

Keep dependency updates within the current major version. After changing OpenAPI, SQL queries, or Wire providers, regenerate the derived code and verify that it matches the source of truth.

Backend and preview worker must use the same `PORTFOLIO_ROOT`. The checker uses portfolio preview during normal service checks.

## Accounts

There are no predefined users or hardcoded checker credentials. Create an account through the frontend or `POST /api/v1/auth/register`.

Access JWT is returned in JSON and sent through `Authorization: Bearer`. The rotating refresh token is stored in the `refresh_token` cookie.

## Components

- `backend` - Go API, PostgreSQL migrations, and preview-worker mode
- `frontend` - static HTML, CSS, and JavaScript served by nginx
- `docker-compose.yml` - PostgreSQL, backend, preview worker, and frontend

Business endpoints use `/api/v1`. Healthcheck is available at `/healthz`. Only frontend port `8080` is published. Backend listens on `8081` inside the compose network.

## API and generation

Source of truth:

- `backend/api/openapi.yml`
- `backend/db/queries/*.sql`
- `backend/db/migrations/000001_init.sql`
- `backend/internal/bootstrap/wire.go`
- `backend/codegen/`

Generated output:

- `backend/internal/adapter/primary/http/api/`
- `backend/internal/adapter/secondary/postgres/sqlc/`
- `backend/internal/bootstrap/wire_gen.go`

Do not edit generated output manually.

## First start

```sh
make prepare
```

## Updates during a round

Rebuild only the changed component:

```sh
make backend
make frontend
make preview-worker
```

Rebuild all components:

```sh
make prepare
```

## Diagnostics

```sh
make status
make logs
```

Stop the service:

```sh
make down
```
