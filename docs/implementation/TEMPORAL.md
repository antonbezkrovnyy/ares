# F04: реальный адаптер Temporal

Дополнительный транспорт управления для уже реализованных F02–F04. Не новая Task state machine и не реализация бизнес-агентов. Обычный локальный контур остаётся доступен без зависимости от Temporal SDK.

## Сборка доверенного worker

Установить дополнительную зависимость `temporalio>=1.9,<2` (проверяемая версия SDK указана ниже). Хост создаёт `ActivityBackend(bind)`: `bind(task_ref)` — context manager, возвращающий `Binding(workflow, engine_for, executor_id, resource_class, ttl_seconds)`. Он разрешает только заранее авторизованные scope и связывает реальные scoped StateSession, Scheduler, ModelGateway и LocalWorkflow. `engine_for(task, admission)` создаёт AgentEngine в назначенной сессии worker с доверенным доменом и GatewayDecisionAdapter; не выполняет эффект при конструировании. Идентичность executor_id и назначение домена проверяются, а TTL и класс ресурса задаёт установка. Не принимать от агента/пользователя сериализованные полномочия, конфигурацию provider или callback. Рекомендуется отдельное подключение к БД в каждой activity и стабильная аутентифицированная identity для повторов Scheduler.

```python
from temporalio.client import Client
from ares_core.temporal_adapter import ActivityBackend
from ares_core.temporal_workflow import run_worker

# bind — зарегистрированная хостом фабрика доверенных сервисов.
client = await Client.connect("temporal:7233", namespace="default")
await run_worker(client, ActivityBackend(bind), task_queue="ares-research")
```

После применения аутентифицированной команды или события в бизнес-хранилище trusted ingress вызывает:

```python
from ares_core.temporal_workflow import notify_task
handle = await notify_task(client, task_ref, task_queue="ares-research")
```

`task_ref` содержит ровно `kind: task`, UUIDv4 `id` и полный scope. Идентификатор `ares/{installation}/{tenant}/{environment}/{task}` — стабильный на весь срок задачи. Signal-with-start атомарно будит существующий workflow или запускает control run с этим ID. После закрытия допустим новый control run для позднего уведомления; при терминальном факте он только сверяет проекцию. Успех сигнала не означает успех задачи. ACK входной бизнес-команды — после durable inbox/бизнес-факта. Если отдельный потребитель доставляет wake из outbox, ACK этой доставки — после принятия сигнала сервером; потерю уведомления уже запущенного workflow лечит timer. Запуск ещё не созданного workflow после сбоя ingress требует повторной доставки outbox или отдельного reconciliation.

## Границы исполнения и восстановления

* Workflow детерминирован: только ссылки, state/revision/epoch, идентификаторы control operations, SDK-генерируемые UUID, таймеры и Activities. Нет чтения БД, provider, сети, случайного системного времени, пользовательских материалов в workflow. В истории нет промптов, тел результата, платежных данных, сырой телеметрии.
* `observe` пересобирает проекцию LocalWorkflow из F02/F04 и сверяет истечение допуска/резервов. В READY `admit` применяет Scheduler.start с неизменным operation ID на повторах; capacity denial записывается самим Scheduler. Перед `tick` обязательно проверяется scope, workflow ID, task revision, текущий attempt/epoch, executor и admission. Чужой активной попыткой workflow не управляет.
* Перед bounded engine tick (max_steps=4) в бизнес-БД атомарно фиксируется claim по operation ID. Уникальное условие допускает не более одной незавершённой activity на попытку; повтор результата возвращает receipt, а неоднозначный claim возвращает uncertain. После таймаута или гибели worker нет доказательства, что внешняя операция остановилась, поэтому новая activity той же эпохи запрещена. Никакая транзакция БД не удерживается вокруг вызова модели. F03/F04 дополнительно проверяют актуальность допуска/epoch непосредственно на границе эффекта.
* Истечение admission через Scheduler.refresh переводит задачу в явное WAIT_RESOURCE/WAIT_RETRY и отзывает старую эпоху. Для незавершённого внешнего эффекта действуют отдельные журналы и readback F03/F04. Затем только полномочный владелец на основании нового факта или политики может вернуть задачу в READY. Проснувшийся старый worker не может зафиксировать новый эффект. Без подтверждения отсутствия вызова нельзя снимать неизвестный бюджет, даже если Temporal activity завершилась timeout.
* Повторы `observe` и `admit` ограничены тремя попытками (start-to-close 20s, schedule-to-close 90s). Один engine tick имеет максимум одну SDK-попытку (60s/90s). Если её ответ потерян, workflow ещё раз читает бизнес-факты; терминальный commit восстанавливает control outcome, а потеря ответа nonterminal tick восстанавливается через отдельное чтение его durable receipt без повторного исполнения. При неизвестном результате admit workflow перечитывает состояние перед любым новым действием. Если старый claim не разрешён, остаётся наблюдение, а не новый запуск. Если ошибка не оставила claim и задача всё ещё runnable, workflow останавливается с ошибкой, требующей исправления. При этом authoritative Task не подменяется FAILED.
* `wake` — пустой сигнал, лишь ускоряет повторное чтение committed facts. Ни сигнал, ни таймер не переводят WAIT, PAUSED или BLOCKED в READY. Оператор применяет LocalWorkflow.pause/resume/cancel, инициатор отдельно применяет LocalWorkflow.signal_requirement с зарегистрированным собственным валидатором, после чего сообщает об изменении. WAIT_* остаются под контролем соответствующего владельца. Каждые 5s durable timer восстанавливает наблюдение при потерянном wake. Каждые 100 итераций continue-as-new ограничивает рост истории. Таймер не является бюджетом исследования.
* Не использовать Temporal cancellation как предметную отмену: сначала положенное полномочное F04 cancel фиксирует fence. Уже начатый внешний эффект может подтвердиться отдельно. Нельзя считать остановку activity или закрытие workflow подтверждением отсутствия внешнего эффекта.

## Приёмка

```sh
PYTHONPATH=src python -m unittest discover -s tests -p 'test_temporal*.py' -v
# Реальный сервер Temporal (не mock), уже доступная namespace:
TEMPORAL_ADDRESS=127.0.0.1:7233 PYTHONPATH=src python -m unittest discover -s tests -p 'test_temporal*.py' -v
# Или официальный ephemeral Temporal dev server, через SDK (загрузка бинарника при необходимости):
TEMPORAL_TEST_SERVER=1 PYTHONPATH=src python -m unittest discover -s tests -p 'test_temporal*.py' -v
```

Первый набор проверяет replay admission/tick, неизвестный claim после reopen БД, повтор другого operation ID в той же эпохе, истечение lease и новый epoch только после явного READY, конкурентную доставку и pause fence, запрет другого scope/чужой попытки. При наличии SDK дополнительно проверяется загрузка workflow в sandbox. Opt-in серверный сценарий проверяет durable ожидание PAUSED, остановку/перезапуск worker, wake-сигнал после авторизованного resume, единственный engine tick и replay реальной history SDK Replayer. В отдельном сценарии потеря ответа после durable admit и первого из двух engine tick ведёт к read-only сверке, затем продолжению по checkpoint; физические вызовы синтетического шлюза не повторяются. Данные синтетические, бюджет реальной модели не расходуется.

Проверено на SDK 1.38.0 и Temporal CLI 1.11.0 / Server 1.33.0.

## Что не обещает этот адаптер

Не доказывает exactly-once для произвольного внешнего API, криптографическую защиту Temporal history, сетевую identity/mTLS/authorization, полноценный HA-кластер, готовые domain registries, продуктивный worker identity provisioning, SLO/throughput или автоматическую политику разрешения UNKNOWN. Нельзя открывать signal/start или task queue произвольному caller. Производственный стенд требует ACL, сетевой изоляции, хранения protected refs, контроля доступа к истории, retention/компактификации таблицы claims/receipt не раньше исчерпания окна повторов и мониторинга зависших attempt, включая сверку после ошибочно закрытого workflow.
