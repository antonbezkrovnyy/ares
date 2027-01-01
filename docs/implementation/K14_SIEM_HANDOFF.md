# K14 — локальный handoff для нативной нормализации SIEM

**Статус:** реализованный промежуточный нейтральный артефакт, не генератор
нативного XP/KUMA, не доказательство импорта, не изменение принятых A-решений
и не выдача Community-прав.

## Запустить на синтетическом источнике

    PYTHONPATH=src python -m ares_core.siem_handoff --demo --target mp_siem \
      --output-dir ./private-handoff --runtime <trusted-local-ares-runtime>

Для KUMA меняется только явный target: --target kuma. Можно указать
--requested-product-version, но это **запрошенная**, а не проверенная
версия продукта. Требуется уже собранный доверенный локальный Rust Runtime.
Команда не загружает SDK, не использует LLM и не открывает сеть/tenant.
Без флага --demo команда не выпускает результат. В демо свежая локальная
установка допускает фиксированный новый JSON-источник с замороженными
примерами и реальным Rust gate; активация не нужна. Далее адаптер читает
admitted snapshot в read_export режиме. Результат — один детерминированный
файл <digest>.siem-handoff.json в приватном каталоге, без перезаписи
другого результата. Повтор чтения/экспорта не вызывает gate или модель.

### Точка интеграции со стендом

siem_handoff.export_siem_handoff(registry, pin, policy, stage_controls, directory)
принимает **точный admitted** bundle, в том числе неактивный, и только
явно утверждённый владельцем synthetic-only HandoffPolicy:

- scope/source, digest исходных трёх правил/полного замороженного suite и
  digest независимых stage_controls;
- target vendor и, опционально, точная запрошенная версия продукта;
- отдельное разрешение synthetic_authorized=True; не лицензия и не
  автоматическая классификация чувствительности данных.

Не загружать клиентские RAW, секреты, неизвестные данные или закрытые
сторонние формулы. Утверждение синтетического происхождения принадлежит
доверенному владельцу, не модели. CLI принимает только встроенную
синтетическую выборку. Библиотечный API предназначен для проверенного
локального вызывающего кода, а не для внешнего непроверенного запроса.
Для самостоятельного стенда K06 pin берётся из BundleRegistry; контрольные
ожидания стадии должны быть отдельно зафиксированы владельцем и
согласованы с исходными exact bundle inputs. Нельзя построить их из
результатов того же кандидата и считать независимой проверкой.

### Состав

- Manifest: точные неизменяемые Parser/Normalization refs и зависимости,
  admitted bundle ID и digest правил/полного suite/ожиданий стадии,
  SHA-256 каждого объекта и всего manifest. Scope/observation IDs,
  полные event JSON и правила Taxonomy в handoff не включаются.
- Правила Parser+Normalization в их **исходном формате ARES**, не XP/CEF/
  KUMA resource; нейтральные поля, операции, обязательность, словари, типы,
  единицы и exact source lineage. Для выбора сохранены все Parser peers
  admitted источника, нельзя отдать один и тем скрыть ambiguity.
- Отдельные ожидаемые исходы Parser+Normalization для каждого frozen
  входа admitted bundle, привязаны к ID + SHA-256 сырой строки и digest
  всего stage_controls. Ожидания не получаются запуском эквивалентного
  кандидата. Проверяются exact normalized values/type/unit/source path,
  Parser/Normalization pins, диагностика, положительное/отрицательное/
  граничное покрытие каждого Normalization и parser rejection.
  Нормализованные частичные значения при required failure не выдаются.
- Отчёт local stage validation и точный digest прежнего полного Rust
  gate. Local stage исполняется существующим F05 эталонным Python
  pipeline; это не второй runtime в SIEM. В частности, отсутствующий
  optional actor и действие list нормализуются, хотя затем
  не проходят Taxonomy конкретного полного сценария, и эти случаи
  **не** объявляются неуспешной нормализацией.
- Vendor boundary: blocked_vendor_verification, native_artifact=null,
  sdk_verified=false, product_imported=false, product_behavior_verified=false.
  Отдельная Community delivery недоступна; нет нативного кандидата и
  подтверждения приёма точного трёхдоменного пакета. Для Commercial
  обязательный Exchange не добавляется, но нативная проверка остаётся
  необходимой. Права на распространение/коммерческое применение
  и лицензирование поставки не выводятся из этого артефакта.

Это не S17 source-rule export, не Exchange package, не IR и не экспорт
потока событий. Результат подготовлен для будущего нативного автора/адаптера,
который будет связывать ARES-поля с реальной вендорной таксономией.

## Дальнейший честный путь к импорту

Предлагаю сначала MP SIEM: официальное руководство описывает отдельные
инструменты rcc и normalizer-cli. Первый вендорный эксперимент —
утвердить конкретную версию MP, официальный SDK, taxonomy.json,
schema.json, appendix/macros этой версии и mapping обязательных полей.
Затем сформировать **новый** candidate XP, отдельно проверить compile/replay
с официальными инструментами и пройти import/replay в разрешённом
изолированном tenant. SDK verification и ProductBehaviorVerified
различаются. Не переносить старые MVP++ правила и не выдавать
синтетический handoff за импортируемый файл.

Для KUMA официальная документация 3.0.1 подтверждает ресурс Normalizer,
проверку входов и импорт ресурсов (в том числе зависимости, пароль,
конфликты). В этой работе не установлено наличие поддерживаемого
внешнего формата генерации ресурса: сначала разрешённый test tenant,
создание нового synthetic normalizer, export/import roundtrip,
повторное выполнение и проверка exact полей/типов/отказов. Не применять
изменения к существующим продуктивным ресурсам.

Источники производителя:
- [MP SIEM: утилиты SDK, руководство разработчика](https://static.ptsecurity.com/uploads/files/maxpatrol_siem_develop_guide_f2d794a0d3.pdf#page=183).
- [KUMA 3.0.1: Normalizers](https://support.kaspersky.com/KUMA/3.0.1/en-US/217942.htm).
- [KUMA 3.0.1: импорт ресурсов](https://support.kaspersky.com/KUMA/3.0.1/en-US/242787.htm).

Локальная проверка не обнаружила SDK/таксономию/schema/macros производителя,
Wine или доступный vendor runtime. Доступ к tenant не проверялся. Если
владелец хочет следующий нативный шаг MP — предоставить разрешённый SDK
точной версии и отдельный тестовый контур; покупка/запрос доступа и
изменения в продукте здесь не выполняются.

## Проверка

    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python -m unittest -v \
      test_siem_handoff test_rules_export

Unit fixtures используют явно тестовый registry gate; отдельные
интеграционные тесты выполняют настоящий локальный Rust gate для обеих
целевых меток и CLI. Без локального Rust бинарника эти интеграционные
тесты пропускаются. Результаты подтверждают нейтральный handoff и
локальные stage expectations, **не vendor import/SDK/production**.
