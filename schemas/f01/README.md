# F01: общий wire-формат, версия 1.0.0

F01 отвечает на три разных вопроса: **допустимо ли сообщение**, **это тот же конверт**, **это та же команда**. Не создаёт исследование, не открывает материалы по ссылке, не принимает решение за Scheduler. Локальная версия формата реализует раздел 1 [базовой спецификации](../../docs/engineering/ARES_V2_CORE_CONTRACTS_F01-F04.md); это не версия всего ARES и не изменение принятых продуктовых решений.

## Использование

Из корня копии с установленным пакетом или с `PYTHONPATH=src`:

~~~python
from pathlib import Path
from ares_core.contracts import load_json, validate_envelope, command_fingerprint, envelope_digest

examples = load_json(Path("schemas/f01/fixtures/contract-vectors.json").read_bytes())["examples"]
envelope = validate_envelope(examples["research.create"])
transport_digest = envelope_digest(envelope)
effect_fingerprint = command_fingerprint(envelope, examples["Principal"])
~~~

В живой системе второй аргумент `command_fingerprint` предоставляет авторизующая сторона, **не** клиентский payload. `validate_contract(name, value)` проверяет конкретную версию и возвращает независимую копию. `Scope`, `Principal`, `EntityRef`, `VersionRef`, `ProtectedRef`, `MessageEnvelope`, `ResearchRequest`, `Observation` также имеют неизменяемую оболочку `.from_dict()` / `.to_dict()`. Библиотека F01 использует только Python stdlib.

- [contracts.schema.json](contracts.schema.json) — JSON Schema draft 2020-12 с локальными `$defs`. Корень — `MessageEnvelope`; другие типы доступны как `#/$defs/ResearchRequest` и т. п. Нет внешних `$ref` или сетевого разрешения схем.
- [contract-vectors.json](fixtures/contract-vectors.json) — синтетический doc-service, две области, 22 примера объектов, контрольные байты JCS, SHA-256, идентичности и ошибочные строки JSON. Для точного input set соединить записи UTF-8 через LF, включая последний LF. Реальных клиентских данных здесь нет.
- Канонический объект: JSON/UTF-8, только целые безопасного диапазона, без float, повторяющихся имён ключей, одиночных суррогатов и нормализации Unicode. Сортировка ключей по UTF-16, не по Unicode code point. Ограничение локального декодера: 8 MiB, глубина 64. Дубли ключей обнаруживаются исключительно **при первичном разборе** `load_json`, не после `json.loads`.
- `digest_bytes` хеширует точные bytes, `contract_digest` проверяет схему до хеширования JCS. Транспортный digest включает все поля. Семантический fingerprint включает `scope`, `message_type`, `schema_version`, `operation_id`, `subject`, `expected_revision`, `payload`, подтверждённые `principal_id`, `principal_kind`, `effective_role`. `message_id` и время повтора его не меняют. Сохранение результата по ключу, CAS и эффекты — F02.
- `EntityRef = {kind, id, scope}`; `VersionRef = {entity, revision, content_digest?}`; `ProtectedRef = {version, content_kind, size_bytes, category, available_until?}`. У immutable refs и всех защищённых материалов digest обязателен. Политика задана `VersionRef` с `kind=policy`. `check_reference(type, ref, authorized_scope, at=now)` отклонит несовпадение любого компонента области и защищённый материал с `now >= available_until`. Даже успешная проверка **не разрешает чтение**: нужны актуальные права и категория от владельца. Если `at` пропущено, это проверка исторической ссылки, не доступности.
- `TypedPayload = {schema_id, schema_version, data}`; каталог типов и версий закрыт. В сообщении `schema_id` соответствует `message_type`. Содержимое `research.create` / `research.revise` не включает `principal`, выданные владельцем `research_id`, `created_at`, `revision`. Идентификатор намерения create и `payload.data.client_operation_id` связаны с `operation_id`. Событие несёт привязанную к субъекту и результату `research_ref`. Остальные формы зафиксированы в каталоге (в т. ч. `task.*`, `requirement.*`, `candidate.*`, `knowledge.*`, `effect.*`). Наличие схемы не означает, что реализован обработчик операции. `bundle.activate` и `output.deliver` отложены за границу фундамента.
- Для файла `file_delivery_key(identity)` строится из `upload_id + record_position`; ключ имеет смысл только вместе с `scope + source_id`. Повтор с другим digest в той же позиции — конфликт, одинаковый текст в другой позиции — другое наблюдение. Выдача и интерпретация имеют собственные статусы/ревизии.
- Ошибки библиотеки имеют конечный `.code` и безопасный `.path` без клиентского содержимого и неизвестных имён полей. `safe_error(code,scope,operation_id)` формирует операторский конверт из каталога. Политический отказ не возвращает refs и фактическую ревизию. Структурная JSON Schema **не заменяет** семантическую валидацию: равенство scope, связность ID/revision/digest, календарную дату, fingerprint и текущие права проверяет получатель. Метаданные ValidationReport/Release не доказывают реальный прогон, наличие трёх групп или допуск на публикацию.
- `fixture.document_read` и `fixture.capability_query` — локальные типы тестового домена, не production-схема Factory, не Parser/IR и не опубликованное знание. Для нового домена регистрируется конкретная закрытая схема, а не разрешается произвольный JSON.

## Воспроизводимая проверка

~~~sh
PYTHONPATH=src python -m unittest discover -s tests -p 'test_contracts*.py' -v
node schemas/f01/verify-jcs.mjs
~~~

Проверки FC01–FC04, FC16, FC20 здесь относятся к **схеме и идентичности**. Отдельный `jsonschema` проверяет опубликованный draft 2020-12 при его наличии. В исходной сборке фактически пройдены проверки Python и независимая сверка ECMAScript шести JCS-векторов и трёх идентичностей. Переэкспорт после согласованного изменения: `PYTHONPATH=src python schemas/f01/export.py`; эталонные хеши автоматически не перезаписываются.

Проверка **Python ↔ Rust остаётся открытой**: в этом окружении нет Cargo/rustc, поэтому не утверждаем успешный Rust-прогон. [Готовый стенд](interop-rust/src/main.rs) читает **тот же** JSON и сверяет байты/хеши с независимой реализацией [serde_json_canonicalizer](https://docs.rs/crate/serde_json_canonicalizer/0.3.2). На машине с Cargo и кэшированными зависимостями:

~~~sh
cargo run --offline --manifest-path schemas/f01/interop-rust/Cargo.toml
~~~

Стенд проверяет положительные векторы, не является Rust Runtime или пограничным декодером. Для production остаются проверка отрицательных случаев на реальном Rust ingress, закрепление зависимостей, интеграционные гейты и тест политики чтения с настоящим владельцем.
