# Skills checker

Параметры ForcAD:

```yaml
checker: checker/checker.py
checker_type: pfr
checker_timeout: 20
places: 3
puts: 3
gets: 1
```

Флаговые места:

| Place | Поле |
| --- | --- |
| 1 | `evidence_note` |
| 2 | `holder_message` |
| 3 | `audit_phrase` |

Checker использует Python standard library и не требует внешних packages. По умолчанию подключение выполняется к порту `8080`.

Ручной запуск:

```sh
python3 checker.py check 127.0.0.1
python3 checker.py put 127.0.0.1 0000000000000000000000000000000000000001 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= 1
python3 checker.py get 127.0.0.1 '<state from put stderr>' AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= 1
```

`put` печатает public object ID в stdout и retrieval state в stderr. `get` принимает retrieval state вместо private ID.

Exit codes:

| Code | Status |
| ---: | --- |
| 101 | UP |
| 102 | CORRUPT |
| 103 | MUMBLE |
| 104 | DOWN |
| 110 | CHECK_FAILED |
