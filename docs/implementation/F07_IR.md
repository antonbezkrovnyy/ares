# F07 — S14: ограниченная компиляция локального снимка F05

Статус: исполняемый инженерный срез, не новый A-проект и не утверждение публикации правил. [Спецификация S14](../engineering/RUNTIME_AND_EXPORT.md), [F05](F05_DOMAINS.md). Компилятор получает конкретный локальный снимок трёх доменов и замороженные контрольные примеры V2. Не ищет `latest`, не читает реестр, не вызывает модель, не выполняет публикацию, admission или активацию.

## Контракт

`ares_core.compiler.compile_bundle(rules: RuleSet, examples, previous_bundle_id=None)` проверяет закрытые форматы F05 и точные зависимости; выполняет предметную проверку `validate_rules` на **предъявленных заранее** ожиданиях (положительные, отрицательные, граничные, покрытие каждого правила и стадии). Неуспешная проверка отклоняет весь кандидат. Выход — отделённый словарь `{"manifest": ..., "artifact": ...}`. Изменение возвращённого словаря не меняет исходные правила, но делает проверки digest обязательными.

IR 1.0.0 сохраняет небольшой набор исполняемых операций F05. Это не произвольный payload для передачи исходного языка правил в Runtime:

- Parser: закрытые `ordered-kv`, `json-object` и расширение `literal-template`; точные discriminator/capture, обязательность, source и предел входа. `literal-template` состоит только из ограниченных ASCII-литералов и режимов capture (`token`, `uint`, `ipv4`, `hex`, фиксированные `words`), без regex, обратного поиска, частичных совпадений или произвольного кода. Значение остаётся исходной строкой, в том числе локальное время без зоны. `capture_schema` только 1.0.0. Для неоднозначности все подходящие Parser остаются в комплекте.
- Normalization: точный Parser ref; ordered fields с явными `capture`, `operation`, `type`, `required`, `unit`, immutable `mapping`. Операции `nonempty-string` и `enum` возвращают string, `utc-timestamp` — timestamp, `uint-bytes` — integer (0…9007199254740991, bytes). Расширение 1.1.0 добавляет `uint-port` (0…65535, без единицы), `uint-count` (0…9007199254740991, без единицы) и `syslog-year-timestamp` (строгая дата/время с обязательным явным `mapping.offset` источника, не предположение зоны). Нестрогие типы, неизвестная операция, несогласованные поля и единицы запрещены.
- Taxonomy: точный Normalization ref, условие класса по enum, четыре core роли, class/module IDs и версии, типизированные module fields. Отсутствующее значение не превращается в выдуманное значение. Class/module версии декларативны; независимый реестр классов и схем ещё не реализован.

Каждая IR запись заменяет F05 поля `format`, `id`, `version` на единый `ref: {id, version, digest}` исходного правила, а Normalization fields получают выходной `type`. Остальные поля F05 сохраняются; структура компилируется без динамических выражений, внешних словарей, часов хоста, импортов, сетевых вызовов или циклов. IR представляет ограниченный линейный путь с конечным набором Parser/Taxonomy кандидатов, а не общий язык инструкций. Стабильность диагностик требует сохранения порядка входных массивов. Компилирование в данном срезе **не** заявляет оптимизацию выбора A73.

## Manifest и привязка проверки

| Поле | Значение |
| --- | --- |
| `format` | `ares.ir.manifest/1.0.0` |
| `bundle_id` | SHA-256 канонического manifest **без** этого поля |
| `artifact_digest` | SHA-256 канонического artifact |
| `rules_digest` | SHA-256 точного исходного снимка F05 |
| `examples_digest` | SHA-256 точного массива замороженных примеров с expected |
| `validation_digest` | SHA-256 отчёта F05 validator (без RAW) |
| `validator_version` | 1.0.0 |
| `compiler_version`, `ir_version`, `runtime_version` | 1.0.0; точная, не предположительная совместимость |
| `input_schema`, `output_schema` | 1.0.0; локальные версии контракта наблюдения и события |
| `extensions` | `parser` = 1.1.0 ровно при наличии `literal-template`, иначе 1.0.0; `normalization` = 1.1.0 ровно при наличии новых операций, иначе 1.0.0; `taxonomy` = 1.0.0. Исторические комплекты неизменны. Runtime проверяет соответствие фактическому artifact; старый runtime отклонит несовместимое расширение. |
| `limits` | `{"max_input_bytes":4096,"max_rules_per_domain":32,"max_fields":32}` |
| `previous_bundle_id` | null или конкретный 64-символьный digest предыдущего комплекта; указание не подтверждает возможность rollback |

Все digest — lowercase hex без префикса, канонизация RFC 8785 в ограниченном профиле F01 (UTF-8, scalar Unicode, UTF-16 порядок ключей, safe integers без float). Хэшируется значение JSON, не отступы/переводы строк файла. Время сборки не входит в идентичность: одинаковый снимок, порядок, suite, версия компилятора и previous дают побитно воспроизводимый canonical bundle. Порядок массивов является частью снимка. Ограничение F05 source: 128 KiB канонического JSON, suite: 256 примеров / 2 MiB; IR envelope: 256 KiB канонического JSON.

Точные ссылки на релизы доменов находятся в IR refs, зависимости — в полях Parser/Normalization и inline class/module/dictionary definitions. Это ссылки **на локальные снимки**, не свидетельство подписанных релизов S10; независимые реестры и внешние словари не входят в подмножество. Аудит времени сборки, scope/права, policy/activation refs и фактическое наличие предыдущей версии относятся к локальной admission и журналу активации, не к компилятору. Manifest не может содержать будущий Runtime gate report: тот относится к данному bundle ID в обратном направлении.

`validate_bundle(bundle)` независимо проверяет версии, закрытые поля, bounds и оба digest. Для контроля точности исходных pins восстанавливает из IR закрытые структуры F05, проверяет их семантику, digest каждого правила, digest снимка и каноническую форму lowering. Возвращает отделённую копию. Даже корректно пересчитанный внешний digest для неподдерживаемого кода не открывает путь исполнения.

`validate_bundle_examples(bundle, examples)` дополнительно проверяет digest предъявленного suite, повторно рассчитывает предметное покрытие и сравнивает digest отчёта F05. Возвращает отчёт или отказ. Это не Rust gate: для admission нужен независимый runtime-прогон **этой же закреплённой** версии и примеров. Ссылка `previous_bundle_id` не заменяет проверку регрессии неизменяемых rule identities при смене bundle; это ответственность admission. Hash обеспечивает целостность, не подпись/доверие к происхождению.

## Диагностический Rust Parser без фиктивного полного события

`compile_parser_preview(parsers)` компилирует конкретный список F05 Parser (1…32) в отдельный закрытый `ares.ir.parser-preview/1.0.0` с `parser_extension`, digest точного исходного списка, digest artifact и всеми Parser refs. Команда `ares-runtime parse-preview <preview.json> [inputs.json]` принимает тот же bounded batch входных observation records, что `evaluate` (или stdin), проверяет формы, digest, совместимость и уникальность IDs, использует **тот же** matcher, что полный Runtime, возвращает `unique_match` и exact string captures с paths, либо неоднозначность/ошибку/unknown без captures. `template:<key>` указывает на фиксированный capture, не структурированное UTC-время или вычисленное значение. Preview не может использоваться как bundle/admission/gate, не активирует и не публикует; это локальный вывод, может содержать исходные значения и не должен загружаться в публичный CI artifact. Для полного события остаются F05 suite, независимый Rust gate, точный Normalization/Taxonomy и политика допуска. Если timezone отсутствует, её нельзя выдумывать.

Пример только с синтетическим входом:

```bash
PYTHONPATH=src python - <<'PY'
from pathlib import Path
from ares_core.compiler import compile_parser_preview
from ares_core.contracts import load_json, canonical_json
rules = load_json(Path('schemas/f05/fixtures/template-rules.json').read_bytes())
examples = load_json(Path('schemas/f05/fixtures/template-examples.json').read_bytes())
Path('/tmp/parser-preview.json').write_bytes(canonical_json(compile_parser_preview(rules['parsers'])))
Path('/tmp/parser-input.json').write_bytes(canonical_json([{k:e[k] for k in ('raw','source','scope','observation_id')} for e in examples]))
PY
runtime/target/release/ares-runtime parse-preview /tmp/parser-preview.json /tmp/parser-input.json
```

Независимая синтетическая suite `template` фиксирует положительный и граничный примеры, отрицательный формат, недопустимые IP/порт/дату и неприменимый класс. Фактическая проверка Rust выполняется `cargo test --locked` в `build-runtime` workflow; в среде без toolchain нельзя выдавать её за уже пройденную. Artifact сборки содержит только бинарник и manifest commit/SHA-256, без журналов или исходных observation.

## Воспроизведение

```bash
PYTHONPATH=src python -m ares_core.compiler \
  schemas/f05/fixtures/baseline-rules.json \
  schemas/f05/fixtures/baseline-examples.json /tmp/baseline-ir.json
PYTHONPATH=src python -m ares_core.compiler \
  schemas/f05/fixtures/json-rules.json \
  schemas/f05/fixtures/json-examples.json /tmp/json-ir.json

PYTHONPATH=src python schemas/f07/export.py
PYTHONPATH=src python -m unittest discover -s tests -p 'test_ir_compiler.py' -v
```

[Структурная схема и зафиксированные синтетические комплекты](../../schemas/f07/) воспроизводятся из F05, не из результатов Runtime. Структурная схема не заменяет семантические/digest проверки. Проверено 11 тестов компилятора: обе грамматики по отдельности и совместно, воспроизводимость, неизменность исходного снимка, неизвестные операции и типы, отсутствие покрытия, ошибочное ожидание, ложные digest, несовместимая capture schema и предыдущая версия. Это не результат нагрузочного испытания, публикации, Rust-проверки или испытания платного пилота.
