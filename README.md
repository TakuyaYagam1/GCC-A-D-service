# Skills - A/D сервис

Skills - международный реестр квалификаций. Учебные центры выпускают цифровые сертификаты, владельцы собирают портфолио, организации подтверждают доверительные связи, а закрытые данные можно восстановить через федерацию организаций.

## Состав проекта

- [`skills/`](skills/) - уязвимый сервис
- [`checker/`](checker/) - PFR checker для трех типов флагов
- [`skills/backend/`](skills/backend/) - Go backend, PostgreSQL и preview worker
- [`skills/frontend/`](skills/frontend/) - статические HTML, CSS и JavaScript

Исправленной версии, эксплойтов и writeup в репозитории нет.

## Запуск

```sh
cd skills
make prepare
```

После запуска frontend доступен на `http://127.0.0.1:8081`. Backend также слушает `8081` внутри compose-сети, но напрямую не публикуется.

Инструкции по эксплуатации находятся в [`skills/README.md`](skills/README.md). Архитектура backend описана в [`skills/backend/README.md`](skills/backend/README.md). Параметры checker находятся в [`checker/README.md`](checker/README.md).

## Флаговые места

| Place | Целевое поле | Цепочка |
| --- | --- | --- |
| 1 | `evidence_note` | relabel Merkle claim -> смешивание proof из разных root -> evidence grant |
| 2 | `holder_message` | TAR link -> подмена `sample.json` -> чтение приватного portfolio-файла через preview worker |
| 3 | `audit_phrase` | импорт BLS-ключа без PoP -> peer recovery edge -> перенос recovery capsule |

## Размер исходников

Подсчет выполнен по физическим строкам и непустым строкам. Исключены Markdown, `go.sum`, тесты и generated output:

- `skills/backend/internal/adapter/primary/http/api/`
- `skills/backend/internal/adapter/secondary/postgres/sqlc/`
- `skills/backend/internal/bootstrap/wire_gen.go`

| Категория | Файлы | Физические строки | Непустые строки |
| --- | ---: | ---: | ---: |
| Backend Go | 46 | 7928 | 7289 |
| Checker Python | 3 | 1888 | 1745 |
| Frontend HTML, CSS, JavaScript | 4 | 1115 | 1037 |
| OpenAPI source of truth | 1 | 1266 | 1229 |
| SQL migrations и queries | 8 | 603 | 522 |
| Build и runtime configuration | 10 | 457 | 410 |
| Прикладной код без source of truth | 53 | 10931 | 10071 |
| Source of truth и configuration | 19 | 2326 | 2161 |
| Всего без codegen | 72 | 13257 | 12232 |

Автор: [TakuyaYagam1](https://t.me/TakuyaYagam1)
