# Skills

Skills - международный реестр квалификаций. Организации выпускают сертификаты, пользователи собирают портфолио, а федерация организаций используется для доверительных связей и восстановления закрытых записей.

## Важно

При обновлении зависимостей оставайтесь в пределах текущей мажорной версии. После изменения OpenAPI, SQL queries или Wire providers перегенерируйте код и проверьте, что generated output соответствует source of truth.

Не отключайте preview worker и не меняйте пути общего volume отдельно для backend и worker. Checker использует portfolio preview как часть штатного сценария.

## Учетные записи

Подготовленных пользователей и захардкоженных checker-аккаунтов нет. Пользователь регистрируется через frontend или `POST /api/v1/auth/register`. Checker создает отдельные случайные учетные записи для каждой проверки и каждого флага.

Access JWT возвращается в JSON и передается через `Authorization: Bearer`. Rotating refresh token хранится в cookie `refresh_token` с `HttpOnly`, `SameSite=Strict` и `Path=/api/v1/auth`.

## Состав сервиса

- `backend` - Go API, PostgreSQL migrations, generated Ogen и sqlc boundary
- `frontend` - статические HTML, CSS и JavaScript под nginx
- `preview-worker` - отдельный режим бинарника `skills`, который работает без сети
- `docker-compose.yml` - PostgreSQL, backend, preview worker и frontend

Все API endpoints находятся под `/api/v1`. Healthcheck доступен по `/healthz`. Наружу публикуется только frontend на порту `8080`. Backend слушает `8081` внутри compose-сети.

## Source of truth и генерация

Ручные источники контракта:

- `backend/api/openapi.yml` - HTTP API
- `backend/db/queries/*.sql` - типизированные PostgreSQL queries
- `backend/db/migrations/000001_init.sql` - полная схема базы данных
- `backend/internal/bootstrap/wire.go` - dependency graph
- `backend/codegen/` - настройки генераторов

Generated output не редактируется вручную:

- `backend/internal/adapter/primary/http/api/`
- `backend/internal/adapter/secondary/postgres/sqlc/`
- `backend/internal/bootstrap/wire_gen.go`

Команды генерации:

```sh
make install-deps
make generate
make generate-check
```

## Первый запуск

```sh
make prepare
```

Команда собирает images, запускает compose и ожидает healthchecks всех компонентов.

## Обновление во время раунда

Пересобирайте только измененный компонент:

```sh
make backend
make frontend
make preview-worker
```

Если изменено несколько компонентов:

```sh
make prepare
```

Состояние и логи:

```sh
make status
make logs
```

Остановка:

```sh
make down
```

PostgreSQL и portfolio-файлы находятся в named volumes и сохраняются при обычном `make down`.

## Backend commands

В `backend/cmd` находится один entrypoint: `backend/cmd/skills/main.go`.

```sh
skills serve
skills preview-worker
skills migrate
skills migrate-down
```

`serve` автоматически применяет Goose migrations перед запуском HTTP server. `preview-worker` открывает Unix socket в `PORTFOLIO_ROOT` и обслуживает preview requests без сетевого интерфейса.

## Environment

| Переменная | Назначение | Значение в compose |
| --- | --- | --- |
| `HTTP_ADDR` | адрес backend HTTP server | `0.0.0.0:8081` |
| `POSTGRES_DSN` | PostgreSQL connection string | `postgres://skills:skills@postgres:5432/skills?sslmode=disable` |
| `PORTFOLIO_ROOT` | абсолютный путь общего portfolio volume | `/var/lib/skills/portfolio` |
| `SESSION_COOKIE_SECURE` | добавляет `Secure` refresh cookie | `false` по умолчанию |
