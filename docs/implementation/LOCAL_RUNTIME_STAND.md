# Локальный операторский стенд: ввод файла → Rust IR → обратная связь

Срез S14–S16 / F07 / K06. Это постоянный **однопользовательский локальный
стенд**, не демонстрация готового кластера, не log manager и не утверждение
пропускной способности. Вход первого стенда — один UTF-8 record на строку
файла; socket/stream ingestion и backpressure брокера для RAW ещё не
специфицированы в этом срезе. Запуск HTTP listener не требуется.

## Компоненты и сохранение состояния

Оператор создаёт отдельный приватный каталог (на Linux UID владельца и 0700);
в контейнере он может быть пустым именованным volume. В нём:

- `stand.json` — фиксированные F01 scope, F05 source, локальный operator UUID,
  явно заданная политика и SHA-256 доверенного Rust-бинарника. Не хранит
  ключи/пароли/endpoint модели. Несовпадение бинарника при повторном открытии
  запрещено; процедура обновления Runtime — отдельное проверяемое решение.
- `bundles.db` — локальные immutable native комплекты, замороженные controls,
  фактический Rust gate, active pointer и операции CAS. K01-backed сборки
  отличаются от начальных операторских native комплектов.
- `runtime.db` — F07 ограниченный RAW-буфер, observation/intake digests, pins,
  attempts, квитанции выдачи и журнал завершённых отказов. Complete RAW
  освобождается, неполное сохраняется только до TTL/буферной политики.
- `state.db` — реальный F02/K06 и (только при запуске подтверждённой задачи)
  F03/F04. Не подменяет предметный реестр и не принимает RAW через NATS.
- `events/` — только подтверждённые полные типизированные JSON-выходы F07;
  оператор может читать exact prior export receipt, не повторяя обработку.
- `.operator.lock` — один локальный операторский процесс за раз, не cluster
  lease или внешний endpoint аутентификации.

RAW-лимиты и лимиты учёта различны. Помимо count/bytes/TTL буфера оператор
явно выбирает максимальное число принятых observation, попыток на observation
и операций выдачи. Новая запись при исчерпании metadata-cap получает
`ack=false, outcome=backpressure, reason=storage.metadata_limit`; повтор той
же загрузки/позиции возвращает исходную квитанцию даже на пределе. Новые
попытки/выдачи после своего cap отклоняются; повтор уже сделанного operation
ID читает его результат. История и provenance **не удаляются молча**, и
повтор не продлевает retention. Полная интерпретация хранится до операторского
решения об экспорте/ротации этого малого стенда; бесконечный append,
производственная политика очистки и непрерывный поток пока не заявлены.

Ограничение 4096 bytes следует из текущего F05/Rust input representation;
8 MiB — граница текущего batch-документа. Все остальные retention/metadata
лимиты выбирает оператор, а не выводятся из числа учебных записей.
Явный `--demo-policy` предлагает только воспроизводимые **fixture** настройки
(100 retained rows / 409600 bytes / 3600 s, 1000 observation, 4 attempts,
32 outputs, 100 batch); это не оценка рабочих лимитов и не production SLA.
Сетевой broker control plane также требует отдельную явную политику.

## Операторский CLI

```sh
# Явно синтетический режим локального примера.
python -m ares_core.runtime_stand --root ./private-stand init \
  --source synthetic.audit --demo-policy
python -m ares_core.runtime_stand --root ./private-stand status
```

Для произвольного локального стенда вместо `--demo-policy` явно задать все
`--buffer-count --buffer-bytes --ttl-seconds --overflow --max-input-bytes
--max-event-bytes --max-batch --max-observations --max-attempts --max-outputs`.
`--scope-json` необязателен: иначе создаются новые UUID. Оператор предоставляет
проверенный Rust через `--runtime` или существующий ARES_RUNTIME_BIN. Вызов
из контейнера использует тот же private volume и бинарник.

До обработки нужно явно предоставить нативные правила F05 и **независимо
утверждённый owner control suite** того же scope/source (положительные,
отрицательные и граничные):

```sh
python -m ares_core.runtime_stand --root ./private-stand admit-native \
  --rules /approved/rules.json --examples /approved/controls.json \
  --previous-bundle-id none
python -m ares_core.runtime_stand --root ./private-stand activate-native \
  --bundle-id <admitted-digest> --expected-bundle-id none --operation-id <uuid>
```

Допуск выполняет настоящую F05 compile+validation и **отдельный Rust gate**;
не берёт отчёт извне и не меняет active pointer. Следующая сборка должна
сохранять весь previous suite; явная активация CAS, отдельный rollback только
на исторически активированный допустимый native комплект. Начальное
operator_native — не сгенерированное/опубликованное K01 знание. Этот путь не
разрешает активировать K06 assembly в обход текущего K01 release closure.

Файл принимается отдельным `ares_core.fixture_ingress` с точной операторской
approval (scope/source/upload ID/sha256, категория локального fixture, предел
байт и строк). Известный input выполняется только Rust по закреплённому
комплекту, без model, F04 gateway или NATS RAW. Незнакомый input получает
явный отказ, не частичное событие. Далее:

```sh
python -m ares_core.runtime_stand --root ./private-stand collect --limit 32
python -m ares_core.runtime_stand --root ./private-stand pending --after 0 --limit 32
python -m ares_core.runtime_stand --root ./private-stand feedback \
  --observation-id <uuid> --attempt 1
python -m ares_core.runtime_stand --root ./private-stand observation --observation-id <uuid>
```

Курсор завершений/awaiting_plan переживает повторное открытие. Не создаётся
фиктивная задача без утверждённого доменного плана. Для локальной проверки
operator-native обновления допускается отдельно:

```sh
python -m ares_core.runtime_stand --root ./private-stand replay-native \
  --observation-id <uuid> --expected-bundle-id <active-digest> --operation-id <uuid>
python -m ares_core.runtime_stand --root ./private-stand export --operation-id <uuid> \
  --observation-id <complete-uuid>
python -m ares_core.runtime_stand --root ./private-stand read-export --operation-id <uuid>
```

Manual native replay создаёт новую попытку того же observation с exact pin.
Complete может быть выдано F07, но **не** подтверждает K06 research closure;
ответ прямо содержит `feedback_resolved:false`. read-export сверяет прежнюю
квитанцию, digest и фактический файл, не пишет новый event.

## Реальные контрольно-управляющие порты

`RuntimeStand.read_failed_input(..., authorize_material=...)` отдельно
разрешает exact пригодный sample. Trusted local owner создаёт настоящий
`ParserResearchDomain` с независимо утверждёнными controls. `bind_parser`
сверяет source/scope и наличие именно исходной retained записи в его
обучающих примерах; `ready_parser` отдельно разрешает старт фактически
привязанной к K06 задачи. Это не интерфейс для произвольного JSON task plan.
Разрешение local processing само по себе не разрешает отправку RAW модели.
Исследование downstream требует отдельного подтверждённого доменного
контракта типизированного upstream, не угадывания из failed raw.

`RuntimeStand.run_temporal_task(task_id, binding, client=...)` принимает
**уже созданное** scoped F02 task и trusted ActivityBackend Binding,
принадлежащий той же сессии. Фактический Temporal workflow/worker использует
стабильный task-specific queue и F02/F04 admit/receipt/readback. Timeout
оператора прекращает только локальное ожидание; не отменяет workflow и не
повторяет неизвестный эффект. Ни этот API, ни сигнал не выбирают provider и
не создают новую модельную задачу. Экзекутор/контекст/route/budget и
авторизация на материал должны быть отдельно утверждены. Нет production
долгоживущего worker в минимальном Compose, нет автоматической отправки
модели, нет обещания безопасной произвольной эволюции правил.

`publish-outbox --demo-policy` либо `publish-outbox --broker-policy <json>`
высылает **только F01 F02 control-plane envelopes** по точному scope
(`stand-control`) в настоящий bounded JetStream. CLI требует явно
предоставленный локальный ARES_STAND_NATS_URL (loopback или внутренний
Compose DNS nats); ни URL/секрет, ни RAW не печатаются. Нет fallback
с внешним брокером. ACK JetStream предшествует подтверждению F02 outbox,
повтор читает долговременный receipt. NATS здесь не очередь RAW и не
источник разрешения. Минимальный стенд не заявляет автоматический worker
subscription из NATS в Temporal: оператор явно запускает утверждённый
binding; такой wake bridge — следующий независимый deployment contour.

K01 research admission: trusted owner publisher передаёт точные release refs
через `admit_knowledge`, отдельно `activate_knowledge` сверяет текущие
головы K01 и выполняет CAS; `replay` (не replay-native) требует K06
assembly и публикации, проверяет exact native refs на complete и только
тогда разрешает соответствующий feedback. Существующие K06 тесты
подтверждают этот сквозной контракт; здесь он не заменён native proof.

## Проверка

```sh
PYTHONPATH=src python -m unittest discover -s tests -p test_runtime_stand.py -v
```

При установленных ARES_RUNTIME_BIN, ARES_TEST_NATS_URL и TEMPORAL_ADDRESS
(локальные тестовые сервисы) выполняются реальные Rust, JetStream и Temporal
сценарии. Проверены persistence/reopen, предел наблюдений и повтор на
пределе, отказ wrong-scope/gate/no bootstrap, explicit native activation/replay,
exact read-export, K06 awaiting_plan без фиктивной задачи. Реальная NATS
доставка включает только task.requested/state_changed; RAW-маркер не
появляется, повторный publish после reopen пуст. Реальная Temporal задача
исполняет scoped local scripted provider с 4 settled calls только после
явной авторизации плана/READY; никакой внешней LLM, автоматической публикации
или активации. Native/Temporal/JetStream проверки не являются замером EPS,
production SLA, доказательством реального качества модели или испытанием
кластера. Для полноценного deployment нужны настоящий набор источников,
измеренные объёмы/лимиты, retention/rotation policy, учёт и авторизация
live owner workers, доставка wake hints, управление доступом и наблюдаемость.
