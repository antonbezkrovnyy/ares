# F07b — ограниченный Rust Runtime (S14)

Реализованный инженерный срез. См. [S14–S17](../engineering/RUNTIME_AND_EXPORT.md), [F05](F05_DOMAINS.md), [IR 1.0.0](F07_IR.md). Это не реализация конечного распределённого Runtime и не результат нагрузочного испытания.

## Запуск

```sh
cargo test --locked --manifest-path runtime/Cargo.toml
cargo build --locked --release --manifest-path runtime/Cargo.toml
runtime/target/release/ares-runtime gate schemas/f07/fixtures/baseline-bundle.json schemas/f05/fixtures/baseline-examples.json
runtime/target/release/ares-runtime gate schemas/f07/fixtures/json-bundle.json schemas/f05/fixtures/json-examples.json
runtime/target/release/ares-runtime evaluate schemas/f07/fixtures/baseline-bundle.json < observations.json
```

Rust 1.85.1 (edition 2021); зависимости закреплены в Cargo.lock. Вход evaluate — массив максимум из 256 объектов, каждый содержит **только**:

```json
[{
  "raw": "2026-03-10T13:15:00+03:00 user=demo-7 op=read object=doc-12 bytes=2048",
  "source": "synthetic.audit",
  "scope": {
    "installation_id": "00000000-0000-4000-8000-00000000000b",
    "tenant_id": "00000000-0000-4000-8000-00000000000c",
    "environment_id": "00000000-0000-4000-8000-00000000000d"
  },
  "observation_id": "00000000-0000-4000-8000-000000000064"
}]
```

Необязательный последний аргумент evaluate — имя файла вместо stdin. stdout — один JSON массив с одним результатом на каждый вход (порядок сохранён). Выход 2 и короткий reason code на stderr — несовместимый комплект, некорректный контекст/документ или ошибка чтения; нельзя трактовать эту ошибку как unknown format. Ошибки предметных полей относятся только к конкретной записи. Неуспешный gate с корректно закреплённым suite возвращает код 0 и `passed:false`; повреждённая привязка suite — код 2, без отчёта.

## Исполнение

- Изолированный immutable bundle загружается один раз на вызов. Context передаётся явно: scope (строгие UUIDv4), source (token), observation ID (UUIDv4), raw строка UTF‑8. Нет часов хоста, внешних справочников, сети, LLM, произвольных выражений/скриптов, чтения других артефактов во время обработки.
- Закрытые типизированные структуры serde отклоняют неизвестные поля и операции. Загрузка проверяет точную версию manifest и расширений, ограничения, hash canonical JSON manifest/artifact, реконструированные исходные F05 rule refs и digest снимка; проверяет семантические ссылки, типы, единицы и обязательность полей, capture schema. SHA-256 подтверждает целостность, не происхождение или полномочия.
- Декодеры — только JSON object и ordered key-value. Полная проверка разрешённых полей и обязательных captures; проверяются все Parser этого source, нет первого совпадения или приоритета. При двух совпадениях `ambiguous_parser`; при нуле `unknown_format`; если до полной проверки кандидата достигнут предел — `parser_error`, а не ложное единственное совпадение.
- Normalization: bounded string, enum, UTC timestamp (явное смещение, целые секунды, валидная дата/offset; leap second и неизвестный offset -00:00 не принимаются), unsigned bytes (строка канонической десятичной формы → integer 0..9007199254740991). Null, missing, empty, type, range и invalid различаются. Optional invalid не создаёт выдуманного поля. Taxonomy требует ровно одно совпадение класса и наличие всех обязательных core/module полей. Внешний реестр типов/классов пока отсутствует.
- Результат: `outcome, matched_parsers, diagnostics, event`. Только complete содержит event; все остальные исходы содержат null, без частичного события. Event соответствует локальной форме F05: scope, source, observation ID, schema_version, rules_digest, parser/capture_schema/normalization/taxonomy refs, core, class_version, modules, lineage; дополнительно bundle_id фиксирует использованную версию IR. Каждое core/module значение сохраняет lineage parser → capture/path → operation/normalization → taxonomy. В диагностике нет исходных значений.
- На входе JSON строгий профиль F01: UTF‑8, duplicate keys запрещены на любой глубине, float и integer вне safe range запрещены, максимальная глубина 64. Ограничения: CLI документ до 8 MiB, canonical bundle до 256 KiB, исходный снимок до 128 KiB, input raw 4096 bytes, 32 rules/domain, 32 fields/rule, gate suite до 256 examples / 2 MiB, bounded массив CLI. Размеры и счётчики — предохранители, не обещание загрузки.

## Gate и проверка

`gate` принимает не результат старого интерпретатора, а замороженный набор F05 примеров с предъявленными expected values. Привязка examples_digest проверяется до исполнения. Для каждого примера вычисляются independently outcome/diagnostics и, только для complete, core/modules. Отчёт: format, bundle_id, artifact_digest, examples_digest, runtime_version, passed и checks (id, category, expected, actual, passed). Компилятор обеспечивает F05 validator/coverage, Runtime независимо исполняет эти ожидания; локальная admission отдельно проверяет обе части, scope/политику и идентичность pinned bundle. Клиент evaluate сам по себе не является API допуска/активации.

Фактически проверено Rust 1.85.1: 7 прямых unit tests, в том числе 12 замороженных ordered-kv + 14 JSON примеров F05 по A66; JCS hashes F01; rejection при изменённом IR/версиях/типах, неизвестной операции, изменённых expectations; duplicate/invalid JSON, lexical -0 (integer) с запретом float; 2 совпадения, предел кандидата, oversized raw, неверная дата/offset/identity. Gate CLI выдал passed=true на обеих сериях. Сравнение с MVP++ или Python Runtime результатов не проводилось.

## Границы

Нет подписанного реестра или доставки комплектов на кластер, native streaming, многопоточного hot swap, оптимизации отбора A73, универсальных парсеров/regex или расширенной семантики времени. Локальная activation, буфер, delivery, export поставлены отдельно от бинарника. Один CLI invocation закрепляет один snapshot; concurrency/pinning состояния относится к вызывающему слою. Сроки, 1M EPS, стоимость/качество пилота и production SLA этим тестом не подтверждаются. Не включать Rust Runtime в ознакомительную публичную поставку согласно A48–A51; этот срез предназначен для закрытой инженерной проверки.
