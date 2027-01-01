# F01/F02: адаптер доставки NATS JetStream

[A05](../DECISIONS.md) · [Контракты F01/F02](../engineering/ARES_V2_CORE_CONTRACTS_F01-F04.md) · [Состояние F02](F02_STATE.md)

Модуль `ares_core.nats_transport` связывает доставку управляющих команд и фактов с авторитетным хранилищем F02. **NATS не становится очередью бизнес-задач, журналом состояния или подтверждением результата исследования.** Адаптер не обрабатывает телеметрию Runtime и не подтверждает источнику приём исходных логов.

## Граница и запуск

Требуется `nats-py>=2.9,<3`, NATS Server с JetStream (для интеграционной проверки использованы nats-py 2.17.0, NATS 2.10.27). Пример использует синтетические команды и подразумевает подготовленные connector, credentials и owner/publisher sessions. На локальном стенде можно передать `nats.connect("nats://127.0.0.1:4222")`; для эксплуатации TLS, auth, ACL и управление секретами обязательны.

```python
from ares_core.nats_transport import (
    ScopedRoute, JetStreamTransport, InboxConsumer, OutboxPublisher,
)

# command, authenticated_principal — F01 wire; trusted deployment configuration.
# scope и principal получены НЕ из непринятого NATS-сообщения!
command_route = ScopedRoute(
    configured_scope, "command", "research",
    producer_id=configured_producer_id,
    principal=authenticated_principal,
)
commands = JetStreamTransport(js, command_route)
events = JetStreamTransport(js, ScopedRoute(configured_scope, "event", "control"))
await commands.ensure()
await events.ensure()
consumer = InboxConsumer(commands, owner_session, durable="research-owner")
subscription = await commands.bind("research-owner")

# Доверенный command producer:
await commands.publish_envelope(command)
# Owner применяет команду, фиксирует inbox + effect, лишь потом подтверждает NATS:
result = await consumer.poll_once(subscription)
# Outbox publisher с авторизацией на чтение и публикацию:
report = await OutboxPublisher(events).publish_pending(publisher_session, limit=100)
```

Поддержка owner F02 сейчас ограничена `research.create` и `research.revise`. Открытие маршрута для другого потребителя не означает появления реализации его предметного обработчика: нужен явный `allowed_types` и `InboxPort.apply_envelope`, который обеспечивает атомарную фиксацию effect/inbox и авторизацию. Возврат из этого метода означает подтверждённую фиксацию; чтение события само по себе не создаёт команду с тем же operation_id. Сессии в адаптер передаются доверенными приложениями, а синхронные операции состояния исполняются в worker thread последовательно; границы времени SQL-транзакций настраиваются в хранилище. При необходимости нескольких worker следует использовать независимые сессии.

## Изоляция и конфигурация

- Route = scope + kind + deployment channel + optional producer + trusted principal. ID потока и subject вычисляются как SHA-256 от этой структуры. Это разграничитель, **не ACL и не скрытие личности**.
- `command` route требует точного trusted Principal wire и ID отправителя. Они могут различаться (сервис отправляет от имени субъекта). Consumer сравнивает configured principal с сессией owner; сверяет scope, wire schema, kind, заявленного producer и точный subject. Поле `producer_id` само по себе не аутентифицирует отправителя. Provisioning должен выдавать permission отправки именно на разрешённые `ares.v1.<route>.data.*` (для типов из двух tokens — явные темы либо корректный wildcard). Не назначать пользователям широкое `ares.>`; служебные роли для diagnostics и NATS API отделять от отправителя.
- Stream `ARES_DATA_<route>` имеет FileStorage, LimitsPolicy, DiscardNew, ограниченные байты/сообщения/возраст/размер/число consumers. Отдельный durable stream `ARES_REJECT_<route>` хранит диагностические ссылки. Доступ к обоим разрешается только в пределах scope и роли. Системные NATS accounts/permissions должны обеспечивать это на broker; адаптер не создаёт IAM.
- Pull consumer — durable, explicit ACK, DeliverAll, bounded pending, max-deliver, ack-wait; не ephemeral. `ensure()` и `bind()` создают отсутствующие сущности или сверяют ключевую конфигурацию. Не изменяют несовместимую конфигурацию, не purge и не delete. Конкурирующее provisioning следует повторить после readback при конфликте.
- Локальные defaults: 100 000 сообщений / 128 MiB / 512 KiB на сообщение / 7 дней на поток, 2 минуты broker dedup, 1 replica, 32 consumers, 32 max ack pending, 32 max waiting pull. ACK wait 30 c, попыток 5, задержка NAK 1–60 c, I/O timeout 5 c. Это исходные параметры стенда, **не результаты capacity planning**; установка рассчитывает лимиты, сроки и размер NATS server max_payload. LimitsPolicy не освобождает место после consumer ACK: DiscardNew при полном потоке вызывает отказ публикации до освобождения места retention. Установить monitoring utilisation/outbox lag и согласованный retention до запуска.
- Потоки не обещают глобальный порядок по `partition_key`. Последовательная публикация одним worker идёт по ordinal; разные producers/consumers и редоставки могут переупорядочивать работу. Предметные CAS, dependencies, idempotency остаются обязательны. Не использовать для требующего строгого partition ordering потока Runtime.

## Повторы и сбои

| Ситуация | Гарантия/действие |
|---|---|
| Outbox commit до публикации | Запись остаётся pending. Publisher публикует только строки с wire envelope; внутренние локальные факты без wire не уходят на транспорт. |
| Publish принят; PubAck потерян, worker упал | Строка остаётся pending. Следующий запуск повторяет точный envelope и message_id. `Nats-Msg-Id` привязан к route, message_id и digest полного envelope, поэтому одинаковый повтор подавляется в пределах duplicate window; за его пределами потребитель обязан применить inbox. |
| Тот же message_id с изменённым содержимым | Иной broker dedup key не скрывает конфликт. F02 inbox проверяет полный digest и запрещает подменённый повтор; новая транспортная попытка с новым message_id всё равно проверяет semantic operation fingerprint. |
| PubAck получен, но запись published не зафиксирована | Повтор publisher безопасен; broker ACK означает только принятие в stream. Перед сетевой отправкой повторно проверяются полномочия publisher и policy на конкретный wire event; отсутствие разрешения на публикацию не компенсируется разрешением чтения. Флаг published меняется лишь при ожидаемом имени stream и ненулевом sequence после повторной проверки policy. |
| Команда не зафиксирована (сбой хранилища) | ACK не отправляется. NAK с bounded exponential delay до max-deliver. Следующий worker заново применяет допустимую команду. |
| Commit до ACK, процесс остановился | Redelivery из того же durable. Inbox/operation ledger возвращают уже сохранённый результат; новое предметное состояние не создаётся. `ack_sync` подтверждает приём ACK broker; даже его timeout не отменяет business commit. |
| Permanent rejection или исчерпание временных retries | Сначала JetStream подтверждает отдельный диагностический факт (stream sequence, durable, закрытый reason code и exhausted). Затем ACK отклонённой доставки. Диагностика не содержит исходного payload, unauthorized ID или текста исключений. |
| Diagnostic PubAck/ACK потерян либо поток заполнен | Не объявляем доставку завершённой. При возможности повторяем диагностику с устойчивым ключом. При исчерпании max-deliver сообщение может остаться в data stream без дальнейшего автоматического получения. Требуется операторское reconciliation, а не второй ledger. |

Publisher делает ограниченное число сетевых попыток за вызов и останавливается на первой ошибке (без обгона этой записи). Внешний цикл должен повторять с backoff, собирать счётчики и безопасный `failure_reason` (нет текста исключений), не запускать busy loop. SQLite и PostgreSQL поддерживают выборку pending wire rows ограниченными keyset pages, не загружая всю очередь. Отчёт `skipped_local` равен 0 на этой выборке (локальные записи уже исключены). Если иной адаптер не поддерживает ограниченную выборку wire outbox, fallback читает его scoped список и считает skipped Local; это не масштабируемый SQL scan.

Типы результата: `committed`, `rejected`, `retry`, `exhausted`, `unconfirmed`, `idle`. `committed` означает зафиксированный/прочитанный owner effect и broker ACK, но **не успех исследования**. Никогда не вызывать внешнюю систему под видом owner commit; F02 внешние эффекты имеют собственный ledger. Temporal wake допускается после бизнес-commit через проверяемый handoff/reconciliation, не является условием ACK исходной команды.

## Восстановление и ограничения

Для production оператору нужны alerts на NATS max-deliver advisories, stream age/bytes, lag, quarantine/exhausted, unconfirmed ACK и outbox failures. До истечения retention оператор должен найти запись по stream sequence внутри данного разрешённого scope, проверить исходный operation ledger и устранить причину. Если требуется повтор после max-deliver, отправлять именно сохранённый envelope (не создавать новый бизнес-effect ID) и обеспечить получение в новый согласованный retry window/consumer. Поскольку broker dedup может подавить точный publish в пределах окна, обычный republish в то же окно не гарантирует новый delivery; использовать контролируемую процедуру восстановления с отдельным consumer или по завершении окна. Создание нового durable, повторная отправка и произвольное удаление потока не выполняются автоматически.

JetStream не гарантирует сохранение незавершённого сообщения после истечения max_age, а потеря broker storage — не гарантия replay. Owner ledger остаётся источником истины и не очищается по broker TTL. Сроки inbox/effect/outbox должны охватывать разрешённое окно повторов. Сейчас нет автоматизированного advisory collector, операционного API redrive/reconciliation, production IAM, multi-node failover, TLS/ACL integration test и проверки нагрузочного профиля. Поддерживаемые F01 сообщения и политики не меняют границы ARES Community/Commercial.

## Проверки

```sh
# Offline: fake transport + настоящие транзакции SQLite:
PYTHONPATH=src python -m unittest discover -s tests -p 'test_nats_transport.py' -v

# Opt-in live: выделенный локальный JetStream server, не production broker.
ARES_TEST_NATS_URL=nats://127.0.0.1:4222 \
PYTHONPATH=src python -m unittest discover -s tests -p 'test_nats_real.py' -v
```

Тесты используют синтетические F01 fixtures и уникальные имена потоков; удаляют собственные тестовые потоки после завершения. Проверки mock/fake не выдаются за реальные гарантии сервера. Live-run на выделенном NATS 2.10.27 и nats-py 2.17.0 подтвердил перенос точного повтора, реальную redelivery durable после фиксации до ACK и повторного bind, отказ по подменённому message_id с durable diagnostic, outbox PubAck и отказ несовместимого durable и backpressure полного stream с сохранением pending outbox. Не проводились эксперименты с кластерным failover и реальной производственной нагрузкой.
