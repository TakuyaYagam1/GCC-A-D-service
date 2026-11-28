# Архитектура backend

Backend построен как hexagonal monolith. Доменная логика находится внутри приложения, а HTTP, PostgreSQL, файловая система, криптография и preview worker подключаются через адаптеры.

## Поток HTTP-запроса

```text
nginx -> Ogen router -> domain HTTP handler -> usecase -> outbound port -> secondary adapter
```

- `internal/domain` - сущности, value types, инварианты и доменные ошибки
- `internal/usecase` - прикладные сценарии и правила доступа
- `internal/port/outbound` - интерфейсы хранилищ и внешних механизмов
- `internal/adapter/primary/http/v1` - преобразование API models в доменные команды и ответы
- `internal/adapter/primary/previewworker` - Unix socket server preview worker
- `internal/adapter/secondary/postgres` - PostgreSQL repositories
- `internal/adapter/secondary/filesystem` - portfolio archives и private files
- `internal/adapter/secondary/previewworker` - Unix socket client backend
- `internal/adapter/secondary/bls` - BLS keys, signatures и aggregate verification
- `internal/adapter/secondary/password` - password hashing
- `internal/bootstrap` - сборка dependency graph и lifecycle приложения

HTTP implementation разделен по доменным сущностям: `auth.go`, `organization.go`, `credential.go`, `portfolio.go`, `federation.go` и `vault.go`. Общая композиция router находится в `router.go`. Универсального `handler.go` нет.

## Доменные модули

| Модуль | Ответственность |
| --- | --- |
| Auth | регистрация, login, access JWT, rotation и revoke refresh sessions |
| Organization | организации, memberships, invitations и роли участников |
| Credential | qualification schemas, credentials, Merkle proofs и evidence grants |
| Portfolio | portfolio metadata, private holder message, TAR import и preview |
| Federation | BLS organization keys, peer requests, aggregate attestations и recovery edges |
| Vault | private audit phrase, recovery capsules и восстановление записи |

## Preview worker

```text
backend usecase -> filesystem store -> Unix socket client -> preview worker -> workspace/sample.json
```

Backend и worker используют один named volume. Worker запускается тем же бинарником через `skills preview-worker`, не имеет сети и обрабатывает запросы с ограничением времени. Backend обращается к socket `PORTFOLIO_ROOT/preview.sock`.

## Хранилища

PostgreSQL хранит identities, sessions, organizations, credentials, federation state и vault records. Полная схема находится в одной migration `db/migrations/000001_init.sql`.

Portfolio archives и private files хранятся в `PORTFOLIO_ROOT`. PostgreSQL содержит metadata и идентификаторы portfolio.

## HTTP boundary

`api/openapi.yml` является source of truth. Ogen создает interfaces, request decoders, response encoders, security hooks и API models в `internal/adapter/primary/http/api`.

`v1.Handler` реализует generated interface. `router.go` добавляет request ID, body limits, central error envelope и security headers. Access checks выполняются в usecase, а HTTP layer только преобразует данные и ошибки.

## PostgreSQL boundary

`db/queries/*.sql` являются source of truth для sqlc. Generated methods находятся в `internal/adapter/secondary/postgres/sqlc`. Ручные repositories преобразуют sqlc rows в domain types и переводят PostgreSQL errors в доменные ошибки.

## Dependency injection и lifecycle

`internal/bootstrap/wire.go` описывает providers. Wire создает `wire_gen.go`. При старте `App`:

1. открывает PostgreSQL pool;
2. инициализирует signing и capsule authority keys;
3. запускает HTTP server на `HTTP_ADDR`;
4. при SIGINT или SIGTERM завершает server с timeout и закрывает pool.

`cmd/skills/main.go` является единственным command entrypoint. Он выбирает режим `serve`, `preview-worker`, `migrate` или `migrate-down`.

## Генерация и сборка

```sh
make install-deps
make generate
make generate-check
make build
```

`generate-check` создает generated output во временной директории и сравнивает его с repository state. Docker build собирает один бинарник `skills`; backend и preview-worker images используют разные runtime entrypoints этого бинарника.
