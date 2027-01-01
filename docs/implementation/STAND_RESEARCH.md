# Локальный stand: от неизвестной записи до проверенного воспроизведения

Этот контур дополняет [LOCAL_RUNTIME_STAND.md](LOCAL_RUNTIME_STAND.md), а не заменяет ручной native import. F07 Rust разбирает известные записи без модели. K06 собирает только точные ссылки на сохранённые неуспешные попытки. Работа агента не возникает до утверждённого оператором плана. K03, K05, K01, K04 и F07 остаются разными границами полномочий.

Первый исполнимый вариант: новая семья формата на уже развернутом источнике, один **synthetic fixture** Parser, один независимо предоставленный Normalization и один Taxonomy. Parser может использовать реальный HTTP-совместимый провайдер только после отдельного явного допуска. Потомки в этом варианте **предоставляет владелец**, а не агент: отдельные точные контракты, правила и контрольные примеры K04. Новая версия/семья Parser не совместима автоматически со старой ссылкой Normalization; новое правило Taxonomy тоже закрепляет точную версию Normalization. Обновление уже действующего семейства с зависимостями этим адаптером намеренно запрещено.

## Операторская последовательность

Работать под одним локальным оператором, как в RuntimeStand. `--root` указывает на уже подготовленный и активированный stand. При запуске в Docker передать те же private volume и входные файлы, что и для native-команд. Никакой службы приема HTTP-запросов в ARES эта команда не разворачивает.

```bash
python -m ares_core.runtime_stand --root "$STATE" collect
python -m ares_core.runtime_stand --root "$STATE" pending
python -m ares_core.runtime_stand --root "$STATE" observation --observation-id "$OBS"
```

1. Найти конкретную запись с `unknown_format`, сохранённым RAW и `awaiting_plan`. Владелец создает файл плана согласно [PARSER_OWNER_PLAN.md](PARSER_OWNER_PLAN.md): exact scope/source/operator, observation/attempt, feedback_ref, исходный F07 pin, input_sha256, цель, целевое имя/версия нового Parser, разрешённое обучение, адаптивные и независимые blind примеры.
2. **До запуска модели** подготовить отдельный файл `full-suite.json`: все исходные контрольные примеры текущего рабочего комплекта, без изменений, плюс новые положительные, отрицательные и граничные случаи новой семьи. Это F05/F07 список записей `id, category, raw, source, scope, observation_id, expected`; `expected` — заранее авторское описание итоговых core/module/diagnostics/outcome, не результат кандидата. Случаи обучения в эту проверку не входят. Слепые контроли не передаются модели. K01 Parser gate поддерживает не более 64 суммарных adaptive+blind контролей (ограничение представления, не продуктовая метрика).
3. Утвердить точные байты файлов (SHA-256). Для локальных материалов класса `noncustomer_local_fixture` можно сохранить план без флага model material; данный first path не разрешает их передачу модели. Только синтетические материалы могут получить отдельный флаг разрешения на проекцию K05.

```bash
sha() { sha256sum "$1" | cut -d' ' -f1; }
python -m ares_core.stand_research --root "$STATE" prepare \
  --plan plan.json --plan-sha256 "$(sha plan.json)" \
  --suite full-suite.json --suite-sha256 "$(sha full-suite.json)" \
  --allow-synthetic-model-material
```

Ответ содержит `case_id` (точный K06 feedback ID), `task_id`, `REQUESTED`, хеши плана/слепых контролей/полного набора. Повтор тех же файлов возвращает ту же задачу. Изменение уже утвержденного файла отклоняется. `prepare` не переводит задачу в RUNNING, не формирует запрос провайдеру.

### Явный допуск к модели

Создать `route.json` отдельно от плана. Пример **для локального тестового peer**, не тариф/рекомендованный лимит или готовая модель:

```json
{
  "config": {
    "endpoint": "http://127.0.0.1:8081/chat/completions",
    "model": "local-stand-peer",
    "api_key_env": "ARES_STAND_PROVIDER_KEY",
    "route_kind": "customer_local",
    "payer": "customer",
    "currency": "USD",
    "input_rate": "1",
    "output_rate": "1",
    "timeout_seconds": 10,
    "allow_loopback_http": true
  },
  "admission": {
    "plan": {
      "max_concurrent": 1,
      "requests_per_minute": 120,
      "context_tokens": 138000,
      "max_completion_tokens": 8192
    },
    "calls": 8,
    "input_tokens": 100000,
    "output_tokens": 4096,
    "case_timeout_seconds": 90,
    "io_timeout_seconds": 10,
    "finish_corrections": 0,
    "acceptance_policy": "owner-evidence"
  },
  "max_cost": {"currency": "USD", "amount": "10"},
  "max_call_cost": {"currency": "USD", "amount": "1"},
  "max_input_total": 800000,
  "max_output_total": 32768,
  "customer_authorized": true
}
```

Указать собственные явно подтверждённые модель, ставки, лимиты провайдера, таймауты и бюджеты; эти примерные значения не являются измеренной производительностью или обязательствами коммерческого тарифа. Ключ только в переменной окружения, никогда в плане, route JSON или CLI-аргументах.

```bash
# ARES_STAND_PROVIDER_KEY заранее предоставлен владельцем безопасным способом.
python -m ares_core.stand_research --root "$STATE" run --case-id "$CASE" \
  --route route.json --route-sha256 "$(sha route.json)" --authorize-route
```

Локальная реализация использует K05 ResearchBridge/HTTP transport и StudyRoute/CaseClock, F03 owner tools, F04 scheduler/admission/reservation/settlement, максимальное число инструментов и исправлений, дедлайн случая и обязательный local authorization. Можно добавить `--temporal-address 127.0.0.1:7233` для **уже запущенного** Temporal; это реальный task-specific worker через существующий F02 binding. Никакой автоматической Temporal службы или NATS→модель триггера здесь нет. HTTP по умолчанию только loopback. Для HTTPS требуется дополнительно `--authorize-external-model`, exact approved endpoint/model/payer, environment-only credential, отдельно разрешенный synthetic material, исходная утверждённая запись FixtureIngress journal класса synthetic_fixture с точным RuntimeFlow upload/position/digest, явные цены и лимиты. Прямой programmatic ingest без исходного fixture manifest не допускается к HTTPS; последующая смена метки noncustomer на synthetic не даёт разрешения. Не принимать endpoint из входных журналов или результатов модели. Не допускаются customer data, смена провайдера/автооплата, перенаправление или повтор неизвестного эффекта. HTTPS-путь не проверялся внешним запросом.

Состояние `run.started` фиксируется до отправки. Даже после аварии следующая команда `run` только читает существующий результат; она **не** запускает новый attempt. Оператор видит отдельные состояния F04 calls и измеренные settled/reserved токены/стоимость, если они получены; `null` confirmed cost при неопределённости. Утраченный ответ или незавершённая работа требует отдельного процесса разбора F02/F04/Temporal; неопределённость не обнуляет резерв. Общие лимиты tenant/payer инициализируются только при отсутствии и не сбрасываются на очередной задаче, поэтому исчерпание общего квотного бюджета требует отдельного provisioning-процесса. Здесь нет автономной смены лимита. Локальная база и Temporal сохраняют свои независимые факты; этот первый adapter не реализует восстановление нового HTTP attempt.

### Публикация Parser

```bash
python -m ares_core.stand_research --root "$STATE" status --case-id "$CASE"
python -m ares_core.stand_research --root "$STATE" publish-parser --case-id "$CASE"
```

Только terminal F03 SUCCEEDED с exact candidate и evidence плюс отсутствие unsettled F04 effects. Снова проверяются точное совпадение реального обучающего ввода, адаптивные контроли, отдельный blind набор, с учётом действующего Parser peer set. Независимый K01 gate повторяет объединённый frozen suite и проверяет текущие K01 peer/impact. Публикация фиксирует exact K01 release и K06 task→candidate→release связь; новый комплект еще **не** активирован. Ошибка blind, typed gap, honest defer или F03 failure не являются релизом. Повтор подтвержденной операции дает тот же release. Вывод содержит release reference, не RAW и не готовый prompt.

### Независимые downstream контракты и правила

Если Parser опубликован, но Normalization/Taxonomy для его точного native dependency отсутствуют, `assemble` отклоняется с unresolved descendants. Для первого локального варианта владелец может явно импортировать новые правила через K04. Это не симуляция прохождения задачи агента и не миграция старого правила.

* Файл каталога: `{scope, source, operator_id, owner, catalog}`, owner normalization или taxonomy. Ровно два согласованных типизированных документа K04, например для Normalization capability и enum dictionary, для Taxonomy class и module dictionary. Каждый item: `kind,id,version,title,description,tags,content`. Форма и взаимная согласованность проверяются `check_catalog`; gate принимает только точный independently approved pair. Ссылка возвращается после публикации каждого asset. Изменение действующего catalog head здесь запрещено.
* Файл потомка: `{scope,source,operator_id,case_id,owner,rule,controls}`. `rule` — полное новое нативное правило, в котором уже указан точный native upstream ref из опубликованного артефакта. `controls` — протокол `ares.downstream.controls/1.0.0`: `format,scope,target:{id,version},owner,upstream_ref,catalog_refs,training,frozen`. `upstream_ref` — exact K01 Parser release для Normalization, exact Normalization для Taxonomy; `catalog_refs` — возвращённые K01 refs. Материал K04 — upstream typed stage projections, не RAW. Ожидания положительных/отрицательных/граничных проверок формируются владельцем независимо от поведения предложенного правила. Форматы: [K04_DOMAINS.md](K04_DOMAINS.md). Входные формы и сквозной синтетический пример показаны в `tests/test_stand_research.py`; в generic adapter нет правил такого примера.
* Владелец подтверждает каждый exact файл; gate не доверяет предложенному результату проверки, а повторно исполняет K04 verification. Артефакты должны быть новыми семьями правил относительно действующего комплекта; публикация не перепривязывает текущие зависимости.

```bash
python -m ares_core.stand_research --root "$STATE" publish-catalog \
  --catalog normalization-catalog.json --catalog-sha256 "$(sha normalization-catalog.json)"
python -m ares_core.stand_research --root "$STATE" publish-descendant --case-id "$CASE" \
  --descendant normalization.json --descendant-sha256 "$(sha normalization.json)"
# После получения точной ссылки Normalization — свои два каталога и Taxonomy.
python -m ares_core.stand_research --root "$STATE" publish-catalog \
  --catalog taxonomy-catalog.json --catalog-sha256 "$(sha taxonomy-catalog.json)"
python -m ares_core.stand_research --root "$STATE" publish-descendant --case-id "$CASE" \
  --descendant taxonomy.json --descendant-sha256 "$(sha taxonomy.json)"
```

Составить `releases.json` из **трёх точных K01 refs** (Parser, Normalization, Taxonomy), возвращенных этими командами, а не из имен/версий/«latest». Не менять подписи upstream. Native baseline и его контрольные примеры сохраняются.

### Сборка, CAS, воспроизведение (3 отдельных действия)

```bash
python -m ares_core.stand_research --root "$STATE" assemble --case-id "$CASE" \
  --releases releases.json --releases-sha256 "$(sha releases.json)"
# Получаем новый exact bundle pin. Старый по-прежнему активен.
python -m ares_core.stand_research --root "$STATE" activate --case-id "$CASE" \
  --expected-bundle-id "$OLD_BUNDLE" --operation-id "$ACTIVATE_UUID"
# Только после явной CAS-активации.
python -m ares_core.stand_research --root "$STATE" replay --case-id "$CASE" \
  --expected-bundle-id "$NEW_BUNDLE" --operation-id "$REPLAY_UUID"
```

Сборка читает exact current release closure, проверяет native refs и не разрешает неизвестных зависимостей. Полный набор зафиксирован **до** исследования; Rust gate запускает все прежние и новые контрольные примеры. Для активации используется прежний expected pin и действующие K01 refs. Ни publish, ни assemble не меняют active pointer. Replay идет на той же observation с новым номером attempt. K06 закрывает конкретный feedback только по настоящему complete result, совпавшим exact rule provenance и привязке terminal candidate→release. Неуспех не закрывает. Replay не обращается к модели. После успешного complete runtime освобождает RAW; новая известная запись проходит уже обычным F07 маршрутом. Повтор тех же operation UUID — readback, не дополнительный replay/activation.

## Данные и ограничения

* `research/` — отдельный private local directory под lock RuntimeStand. Исходные утвержденные байты плана хранятся в `plan-<case>.json` (0600), локальные F03/K05 journals и K01 protected evidence в отдельных БД. F02 хранит только ссылки, digest, states и accounting, не plan RAW или held-out labels. Это явное ограниченное исследовательское знание, а не копирование входного потока; срок хранения/удаление этих owner-approved материалов требует отдельной политики владельца. TTL runtime buffer не продлевается.
* Никакого публичного CI trace, external trace upload, customer data или credentials. Protected action/receipt material сохранён локально; вызовы и latency readback в локальных ledger. Доступ к ним сохраняет оператор. Не копировать private volume в публичный архив.
* Отдельные local principals research/publish плюс независимые validators — разделение компонентов/ролей внутри одного доверенного оператора, **не** многопользовательская служба согласования или независимая организация.
* Не добавлены автоматическое обучение на клиентских данных, LLM на normal path, автоматическая покупка квоты, авто-публикация, перепривязка downstream pins, массовый replay, socket/stream intake, распределённая транзакция K01/F07 или постоянный Temporal сервис. Для дальнейшего нормального рабочего процесса нужны полноценные owner Normalization/Taxonomy plans и explicit approved task chains, recovery/administration для неопределенных эффектов, операционное управление retention и реальные опытные измерения.
* Существующий слой ручного native admission/activation/replay не меняется и не считается K01 knowledge release.

## Фактическая проверка

`tests/test_stand_research.py` использует настоящий Rust executable, SQLite K01/F02/F03/F04/F05/F07, K05 actual localhost HTTP transport, независимо утвержденные synthetic owner suites и **конечный scripted test peer (не LLM)**. Проверки включают полный путь до replay/second deterministic input, тот же путь через реальный Temporal dev server, отказ на blind despite F03 SUCCEEDED, отклонение неверных K04 controls, отдельный CLI checksum/approval и отсутствие HTTP retry после 503/reopen. В тесте положительного Parser четыре фактических HTTP-запроса, все settled; никакого вызова на повторной известной записи. HTTPS deny path проверяется без внешних запросов. Не считать это измерением качества реальной модели, производительности или готовности к клиентским данным.
