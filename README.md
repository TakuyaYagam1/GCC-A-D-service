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
make up
```

После запуска frontend доступен на `http://127.0.0.1:8081`. Backend также слушает `8081` внутри compose-сети, но напрямую не публикуется.

Инструкции по эксплуатации находятся в [`skills/README.md`](skills/README.md). Архитектура backend описана в [`skills/backend/README.md`](skills/backend/README.md). Параметры checker находятся в [`checker/README.md`](checker/README.md).

Автор: [TakuyaYagam1](https://t.me/TakuyaYagam1)
