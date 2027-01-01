# ARES V2 — контракты ядра F01–F04, проект 0.1

**Дата:** 1 января 2027. **Срез репозитория:** [ddf5926](https://github.com/antonbezkrovnyy/ares/commit/ddf5926ca1f4a3bebcc605401e98e246961acc34), A01–A86 без изменений. Это дополнение к COMMON_CONTRACTS.md, AGENT_ENGINE.md и ENGINEERING_STANDARDS_AND_PLAN.md, не реализация. Имена, типы и каталоги ниже предлагаются как единый baseline для первого цикла; новые существенные решения не считаются утверждёнными. 

**Цель:** чтобы разные разработчики могли независимо реализовать общие контракты, состояние задач, Agent Engine и Scheduler/Model Gateway, а затем интегрировать их без расхождения в понятиях «задача», «попытка», «эффект», «успех», «публикация» и «подтверждение». Не определяем здесь конкретные грамматики, IR или схемы БД; не разбиваем репозитории на публичный и закрытый. Техническая приёмка ещё не проводилась.

## 1. F01. Базовые типы и правила сериализации

Предлагается JSON/UTF-8 для **управляющих** контрактов первого этапа. Это не решение о бинарном формате IR или транспорте высокочастотной телеметрии. Машинно-читаемые схемы, библиотеки и тесты создают будущие разработчики; ниже нормативное текстовое описание baseline.

| Тип | Представление и проверка |
|---|---|
| ID | Непрозрачный UUIDv4, каноническая строка в нижнем регистре с дефисами. Назначается владельцем один раз; не кодирует tenant, секреты и смысл. |
| Revision | Целое JSON в диапазоне 1…2^53−1, начинается с 1. Отдельные счётчики для объекта, попытки, checkpoint и версии, не взаимозаменяемы. 0 разрешён только как явно отдельный sentinel expected_revision для create-if-absent. |
| Count | Целое JSON 0…2^53−1. Позиция записи при file ingestion начинается с 0. |
| Timestamp | RFC 3339 UTC, форма YYYY-MM-DDThh:mm:ss.ffffffZ (ровно шесть знаков дробной части); на входе исходное время/смещение сохраняется как доменное evidence, не теряется при преобразовании. |
| Digest | SHA-256 в hex, 64 символа нижнего регистра. Для байтовых артефактов — хеш точных bytes; для объектов управляющих сообщений — JCS canonical JSON. Вид digest однозначно задан типом поля. |
| SchemaVersion | Строка major.minor.patch без префикса. Фиксирует конкретную схему, не версию реализации/домена. |
| Token | Строковый идентификатор каталога, например parser или requirement.requested. В закрытых полях допускаются только значения каталога; расширение — новая совместимая или несовместимая версия. |
| Money | Объект currency (3-буквенный код валюты), amount (десятичная строка без exponent). Не хранить денежный расход как float; не суммировать разные валюты без отдельного согласованного преобразования. |
| TypedPayload | JSON-объект + точный schema_id/version. Открытый payload не разрешает неподдерживаемую структуру; каталог типа и валидатор обязательны. |
| Ref | Ссылка на объект/ревизию, а не URL доступа или путь к локальному файлу. Разрешение проверяется при каждом чтении. |

Ссылки на стандарты: [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html), [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html), [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html). Для управляющего формата исключаем NaN, Infinity, duplicate object keys, произвольные floating values и числа вне безопасного диапазона; точные большие числа/decimal передаём строками по явно заданной схеме. Не нормализуем Unicode и не меняем смысл строки перед вычислением JCS. Валидация формы предшествует digest. F01 должен проверить согласованность canonicalization между Python и Rust на одинаковых примерах, не изобретать независимые форматы.

**Обязательность в таблицах:** R — обязательное, O — может отсутствовать, C — обязательно при указанном условии. Null отличим от пропущенного поля; null запрещён, если не оговорён в предметной схеме. В компактных описаниях сущностей без отдельного столбца обязательности все названные поля R, кроме явно помеченных O/C. Объекты закрыты на неизвестные поля, кроме явно зарегистрированных TypedPayload. При несовместимой схеме — отказ с диагностикой. На первом цикле поддерживаем точные зарегистрированные версии; расширение minor не означает, что старый потребитель автоматически способен прочитать неизвестные поля.

### 1.1. Scope, identity, reference

| Объект | Поля (тип, обязательность) | Инвариант |
|---|---|---|
| Scope | installation_id ID R; tenant_id ID R; environment_id ID R | Каждый предметный ключ включает все три значения. Общий технический оператор не получает доступ ко всем tenants. |
| Principal | principal_id ID R; principal_kind enum(user,service) R; effective_role Token R; scope Scope R | Авторизующая сторона формирует из подтверждённой идентичности, не доверяет произвольному payload от агента. |
| EntityRef | kind Token R; id ID R; scope Scope R | Указание на сущность в своей области. Для текущей версии чтение требует политики и решения владельца. |
| VersionRef | EntityRef R; revision Revision R; content_digest Digest C для неизменяемого содержимого | Для evidence/candidate/release/schema/bundle digest обязателен; для записи состояния может быть достаточно revision. |
| ProtectedRef | VersionRef R; content_kind Token R; size_bytes Count R; category Token R; available_until Timestamp O | Ссылка на разрешённый материал, не материал сам. Доступ проверяется при readback, истечение срока не разрешает использовать ранее доступный контекст. |
| PolicyRef | VersionRef R | Фиксирует использованную ревизию; перед каждым внешним/чувствительным эффектом оценивается действующая политика. |

Изоляция: ключ запроса, operation, requirement, observation, release и выходного результата всегда scoped; никакое совпадение ID между клиентами не означает одинаковый объект. Сетевые и инфраструктурные объекты общего управления могут иметь отдельный control scope; не добавлять его как wildcard в tenant data contracts. Межорганизационный обмен проходит отдельную проверку S12.

### 1.2. ResearchRequest (S01)

| Поле | Тип / обязательность |
|---|---|
| research_id; revision; scope; principal; created_at | ID R; Revision R; Scope R; Principal R; Timestamp R |
| source_id; source_profile | ID R; VersionRef R |
| input_set; input_count | ProtectedRef R; Count R |
| source_format_hint | Token O (неизвестный формат допустим) |
| target | enum(ares,siem,both) R |
| vendor; vendor_version | Token C; string C при target siem/both; не допускается неопределённое latest |
| criteria | список Criterion R, непустой |
| policy_ref; requested_at; client_operation_id | PolicyRef R; Timestamp R; ID R |
| baseline_refs | список VersionRef R, пустой при отсутствии подходящих знаний |
| prior_request_revision | Revision C при новой ревизии уже существующего research_id |

Criterion: criterion_id ID R, kind Token R, field_ref string C если относится к полю, expected_type Token C если применимо, unit Token C если у величины есть единица, required boolean R, expected_outcome Token R, evidence_ref ProtectedRef O, description string R. Смысл цели не кодируется именем исходной строки. Для известного синтетического сценария schema/type/unit определяются явно; позднейший домен может уточнить предметный формат в пределах цели, не менять её тихо.

Research identity: owner Control, обращение CreateResearch требует scoped client_operation_id. При том же ключе и одинаковом hash канонической команды вернуть прежний research_id/revision. Новая выборка, новая цель или изменённый набор требований требуют явного UpdateResearch с expected_revision; прежняя ревизия остаётся неизменяемой как вход выполнения. Изменение политики не переписывает ResearchRequest, а вызывает reevaluation дальнейших действий.

### 1.3. Операционные сообщения (S02)

| Поле | Тип / обязательность | Причина |
|---|---|---|
| message_id | ID R | Один envelope, повтор транспорта использует тот же ID. |
| kind; message_type; schema_version | command/event R; Token R; SchemaVersion R | Раздельные каталоги сообщений. |
| producer_id; scope; occurred_at | ID R; Scope R; Timestamp R | Источник, объектная область и время. |
| correlation_id; causation_id | ID R; ID O | root flow и непосредственно предшествующее сообщение. Для root causation отсутствует. |
| operation_id | ID R | Общая идентичность эффекта; событие ссылается на подтверждённую операцию, не запускает её само. |
| subject | EntityRef R | Объект, к которому относится команда/факт. |
| expected_revision | Revision или 0 C для команд изменения/создания | Не указывается для immutable факта. |
| resulting_revision | Revision C для событий подтверждённого изменения | Не указывается как обещание будущего эффекта. |
| partition_key | string R | Ключ требуемой локальной упорядоченности; конкретная тема NATS не определена. |
| payload | TypedPayload R | Форма определена зарегистрированным типом; только метаданные и допустимые refs. |

**Fingerprint команды:** JCS-представление scope, authenticated principal identity и effective role, message_type/schema_version, operation_id, subject, expected_revision и payload. Не включать transport message_id, occurred_at, correlation/causation, поскольку повтор доставки либо новая транспортная попытка не меняет бизнес-эффект. Новый version payload/criterion — новая операция, даже если содержание похоже. PolicyRef внутри команды, если задан, включается в payload fingerprint; текущий допуск проверяется отдельно. Для одного message_id сохраняется fingerprint **всего неизменяемого envelope**, включая message_id, для выявления повреждённого/подменённого повтора. Пересылка того же эффекта новым message_id допустима только при неизменном semantic fingerprint команды.

**Минимальный каталог для первого фундамента** — точные payload схемы формируются из таблиц сущностей. Следующие имена/версии рабочие:

| Команда | Владелец эффекта | Факт после подтверждённого изменения |
|---|---|---|
| research.create / research.revise | Control | research.created / research.revised |
| task.enqueue | Task service по инициативе домена | task.requested |
| task.admit / task.resume / task.pause / task.cancel | Task service по решению Scheduler/Operator | task.state_changed |
| requirement.request / requirement.resolve | Владелец записи получающего домена | requirement.requested / requirement.resolved / requirement.blocked |
| candidate.submit / candidate.validate | Доменный owner | candidate.created / candidate.checked |
| knowledge.publish | Доменный publisher | knowledge.published |
| effect.reconcile | Владелец effect ledger / adapter | effect.settled или effect.unknown |
| bundle.activate, output.deliver | Compiler/Runtime/Output (после F01–F04) | bundle.activated / output.confirmed |

Для команды создания, где будущий объект ещё не существует, subject — идентификатор намерения создания (kind research_intent или соответствующий тип, id равен client_operation_id, expected_revision=0); владелец назначает ID создаваемой сущности и фиксирует его в подтверждённом факте и effect result. Повтор намерения не порождает второй объект. Это не право читать чужой research_id.

Факт может сообщать о новой версии, но не даёт автоматического права родительской задаче или Runtime на успех. Потребитель проверяет scope/type/version и собственный предметный критерий.

### 1.4. Observation/Interpretation — минимальный контракт для future Runtime

| Сущность | Поля | Инвариант |
|---|---|---|
| Observation | observation_id ID R; scope; source_id ID R; source_profile VersionRef R; delivery_key Token/string R; received_at Timestamp R; input_ref ProtectedRef R на стадии доступного входа | Источник-владелец назначает observation_id; повтор по delivery_key в scope/source возвращает прежний ID. |
| File delivery identity | upload_id ID R; record_position Count R; input_digest Digest R | Новая загрузка даже одинакового текста — новое наблюдение; повтор позиции с другим digest — конфликт. |
| ProcessingOutcome | outcome_id ID; observation_id ID; scope; processing_attempt_id ID; bundle_ref VersionRef C если начато исполнение; result enum(complete,unknown_format,ambiguous_parser,invalid_value,missing_required_field,blocked_by_policy,buffer_expired,buffer_overflow,runtime_failure); reason_code Token C если не complete; evidence_refs[] | Отказ обработки не означает частичное событие; транспортный повтор отдельно. |
| Interpretation | observation_id ID; interpretation_revision Revision; scope; schema_ref VersionRef; bundle_ref VersionRef; fields TypedPayload; lineage_refs[]; produced_at Timestamp | Только полная типизированная интерпретация; новая версия того же observation не является новым observation. |
| OutputStatus | output_id ID; interpretation_ref VersionRef; operation_id ID; status enum(pending,confirmed,unknown,failed); receipt_ref ProtectedRef C если подтверждено | Выдача и результат обработки — разные состояния. |

Если input_ref истёк, Observation сохраняет исходный digest, идентичность и факт утраты доступности в пределах своей политики; не требует существующего RAW для чтения истории. Набор полей Factory ещё не утверждён, не фиксируется этой рамкой.

### 1.5. KnowledgeVersion skeleton (S04/S10)

| Сущность | Поля |
|---|---|
| Candidate | candidate_id ID; revision Revision; scope; owner_domain Token; rule_id ID; domain_schema_version SchemaVersion; candidate_content_ref ProtectedRef; content_digest Digest; input_set_ref ProtectedRef; author_task_ref EntityRef; baseline_refs[]; dependency_refs[] |
| ExampleRecord | example_id ID; example_group positive/negative/boundary; input_ref ProtectedRef; expected_outcome Token; expected_fields TypedPayload C для успешного примера; required_context TypedPayload O; digest Digest |
| ValidationReport | report_id ID; candidate VersionRef; suite_version_ref VersionRef; dependency_refs[]; validator VersionRef; outcome pass/fail; results[] (ExampleRef, reason_code C, evidence_ref); policy_ref; checked_at |
| Release | release_id ID; owner_domain Token; rule_id ID; release_revision Revision; candidate VersionRef; validation_ref VersionRef; dependency_refs[]; policy_ref; created_at; previous_release_ref O |

Кандидат, release, activation и выдача — разные объекты. Содержимое кандидата не мутирует в существующей ревизии; после пересохранения меняется revision/digest. Отчёт действителен только для точного snapshot кандидата, suite, dependencies/validator и применимой политики. Отсутствие любой группы примеров блокирует release A74. Отчёт не заменяется model text. Допуск IR после compiler относится к S14, не к F01–F04.

## 2. F02. Владение состоянием, ревизии и гарантии

### 2.1. Single source of truth

| Объект | Владелец записи | Остальные |
|---|---|---|
| ResearchRequest и result projection | Control | Домены читают точные ревизии; UI не пишет другие реестры |
| Task/Attempt/Checkpoint/Step | Task service, контролируемое обновление Engine/Worker через scoped command | Temporal хранит control history и ссылки; Scheduler предлагает допуск, а не вторую task state machine |
| Requirements | Получающий домен для предметного состояния; Task service/graph хранит блокирующие связи | Инициатор закрывает собственный критерий после повторной проверки |
| Candidate/Release/Validation | Владение соответствующего домена | Agent Engine записывает только разрешённые предложения/команды owner; агрегатор читает |
| Operation / inbox / outbox | Компонент-владелец эффекта | Общий протокол не превращается в одну универсальную БД бизнес-состояний |
| Model call/reservation | Model Gateway | Scheduler решает допуск задач, Worker видит результат, не управляет provider budget самостоятельно |
| Workflow history & timers | Temporal | Task service синхронизирует проекцию по подтверждённым фактам; расхождение замечается reconciliation, а не dual-write broadcast |

Порядок мутации: authenticate/authorize → schema validation → scoped idempotency lookup → expected revision and preconditions → apply and record business state + effect/outbox atomically (для локального эффекта) → return stored result → broker acknowledgement/delivery. На конфликте ожидаемой ревизии состояние не меняется; повтор терминальной уже выполненной операции возвращает свой прежний эффект **до** изменения current revision, но только после контроля текущего права на его просмотр. Не переисполнять её из-за того, что текущая ревизия позже.

Outbox publisher не обещает уникальную физическую доставку; consumer inbox фиксирует effect до ACK. При unknown external effect сохраняется intent независимо от broker state (см. §4). При потере процессного worker памяти не теряются принятые эффекты. Retention operation keys обоснован окном возможного повтора, долговременный effect identity хранится с immutable version; срок inbox не разрешает повторный выпуск.

### 2.2. Task и Attempt

**Task**: task_id ID, scope, revision, owner_domain Token, kind Token, research_ref VersionRef C для request-driven task (для Dream/Requirement отдельный trigger_ref), trigger_ref VersionRef R, goal_criteria[], input_refs[], baseline_refs[], policy_ref, budget_ref, priority_class Token, state, reason_code C при ожидании/отказе/блокировке, active_attempt_id O, current_epoch Count, workflow_ref O, result_refs[], created_at/updated_at. 

**Attempt**: attempt_id ID, task_id ID, scope, epoch Revision, state enum(active,checkpointed,stopped,completed,failed), executor_id ID, workflow_ref, checkpoint_revision Revision, started_at, ended_at C при terminal, outcome/evidence_refs[]. **Step**: step_id ID, attempt_id, operation_id, kind enum(model,tool,validate,publish,wait), input_refs[], preconditions/expected refs, state enum(planned,running,settled,unknown), result_refs[], checkpoint_ref. 

**Checkpoint**: task_id, attempt_id, epoch, revision, instruction/tool/schema version refs, program_position Token, input/evidence refs, ledger refs unresolved/settled, accumulated budgets, next_action Token, timestamp. Не сохранять prompt как единственное состояние. Сначала data/ledger подтверждены, только затем checkpoint указывает на effect. Свёртка контекста не меняет persisted evidence.

### 2.3. Переходы Task

Состояния в этой таблице — конкретизация S05. WAIT_* означают явную причину и условие возобновления; все нетерминальные переходы проверяются CAS и scope. Отмена разрешена из любого нетерминального состояния с fencing; действующий внешний эффект сверяется отдельно.

| From | To | Владелец/условие |
|---|---|---|
| REQUESTED | READY, WAIT_INPUT, REJECTED | Task service: допустимый scope/schema/goal; данных может не хватать |
| READY | RUNNING, WAIT_RESOURCE, WAIT_DEPENDENCY, PAUSED | Scheduler даёт разрешение, task service создаёт/актуализирует attempt epoch атомарно |
| RUNNING | WAIT_DEPENDENCY, WAIT_INPUT, WAIT_RESOURCE, WAIT_RETRY, VALIDATING, PAUSED, BLOCKED, FAILED | Engine сохраняет checkpoint, owner подтверждает причину; при ожидании освобождает admission |
| WAIT_DEPENDENCY | READY, BLOCKED, PAUSED | Версия требования и фактическая сверка; ответ лишь разрешает повтор критерия |
| WAIT_INPUT | READY, BLOCKED, PAUSED | Новый значимый разрешённый пример/вход; не зацикливать |
| WAIT_RESOURCE | READY, BLOCKED, PAUSED | Появился допустимый ресурс или изменилось явное разрешение |
| WAIT_RETRY | READY, BLOCKED, FAILED, PAUSED | Timer/reconciliation, известный effect либо разрешённая политика unknown; бюджет исчерпан — без скрытого повтора |
| VALIDATING | VALIDATED, RUNNING, WAIT_DEPENDENCY, WAIT_RETRY, BLOCKED, FAILED, PAUSED | Доменный validator. RUNNING допускает исправление при неистёкшем допуске, иначе через READY |
| VALIDATED | SUCCEEDED, READY, WAIT_RESOURCE, WAIT_RETRY, BLOCKED, FAILED, PAUSED | Если цель достигнута, finished; если требуется публикация, сохранить pending effect и ждать её подтверждения; revision conflict → перепроверка |
| PAUSED | READY, BLOCKED | Явный resume/изменение политики; нельзя использовать прежнее разрешение без сверки |
| BLOCKED | READY | Новое доказательство/основание или разрешённое действие оператора, не автоматический бесконечный retry |
| Любое нетерминальное | CANCELLED | Авторизованный cancel фиксирует fence, прекращает новые эффекты; подтверждённые/unknown прежние эффекты видны отдельно |
| SUCCEEDED, FAILED, REJECTED, CANCELLED | — | Терминальные. Новая работа — новая связанная задача; никакой скрытой смены цели |

**Разрешённая старая эпоха:** task.current_epoch монотонно растёт при новом исполнении или отзыве активной попытки. Каждая мутация Worker несёт task_ref(expected revision), attempt_id и epoch. Проверка актуальной эпохи обязательна во всех effect-admissions и запись результатов; полный CAS сравнивает актуальную ревизию. WAIT/PAUSE/CANCEL отзывают допуск. При возобновлении — новый epoch/attempt и чтение последнего допустимого checkpoint, не «продолжение» письмом старого worker. Сверка уже состоявшегося внешнего эффекта разрешена владельцу ledger как отдельная авторизованная операция, даже если инициировавшая попытка прекращена. Это не восстанавливает старые полномочия.

## 3. F03. Requirement, Domain и Tool contracts

### 3.1. Требование к соседнему домену

**Requirement**: requirement_id ID, scope, revision, requester_domain Token, target_domain Token, origin_task_ref EntityRef, parent_requirement_ref EntityRef O, origin_input_ref VersionRef, capability_kind Token, typed_query TypedPayload, criteria[], evidence_refs[], blocking boolean, baseline_refs[], state, reason_code C, resolved_artifact_refs[] C при SATISFIED, resolved_evidence_refs[] C при SATISFIED, history_refs[], created_at/updated_at.

Requester и target различны; связь допустима только в утверждённом графе предметных соседей (Taxonomy→Normalization→Parser и дальнейшие домены по A18/A39). Target owner получает authority на требуемую способность, а не на чужой реестр. Scope и критерий immutable в рамках requirement_id; revision здесь служит для смены состояния и истории. Новый смысл создаёт новый requirement_id со ссылкой на предшественника, не меняет критерий открытого требования. Transport/key повтор того же request возвращает прежнее состояние. Активные blocking edges проверяются в task graph атомарно с добавлением; цикл не принимается.

| State | Допустимые переходы | Условие |
|---|---|---|
| REQUESTED | ACCEPTED, REJECTED, BLOCKED, CANCELLED | Target проверяет право/схему/возможность, неизвестная категория не запускает исследование |
| ACCEPTED | IN_PROGRESS, VERIFICATION, WAITING_DEPENDENCY, BLOCKED, CANCELLED | Проверить существующее знание, иначе создать/переиспользовать задачу |
| IN_PROGRESS | WAITING_DEPENDENCY, VERIFICATION, BLOCKED, CANCELLED | Исполняется owning domain, checkpoint принадлежит task service |
| WAITING_DEPENDENCY | IN_PROGRESS, BLOCKED, CANCELLED | Новый результат от child, обязательная собственная сверка |
| VERIFICATION | SATISFIED, IN_PROGRESS, WAITING_DEPENDENCY, BLOCKED, CANCELLED | Проверка точной версии и исходного предметного critical criterion |
| BLOCKED | ACCEPTED, REJECTED, CANCELLED | Новое существенное основание или оператор |
| SATISFIED, REJECTED, CANCELLED | — | История immutable; отмена requester не удаляет уже завершённый чужой релиз |

SATISFIED означает, что target предоставил доказанную версию для его части цели, не успешный parent task. Parent при получении сигнала проверяет актуальную доступность evidence и удовлетворение **своего** критерия. Если не удовлетворён, он продолжает или создаёт новое обоснованное требование, либо блокируется. Устаревший scope/version не может открыть чужой результат.

### 3.2. Domain descriptor

| Поле | Тип / обязательность |
|---|---|
| domain_id; interface_version; definition_ref | Token R; SchemaVersion R; VersionRef R |
| task_types; accepted_requirements; neighbor_domains | списки зарегистрированных Token R |
| tool_descriptors; validator_refs | списки точных VersionRef R |
| input_schemas; candidate_schemas; outcome_schemas | список schema refs R |
| instruction_ref | VersionRef R для model-driven research |
| capabilities | список Token R |

Доменный интерфейс задаёт операции (смысл, не код): EvaluateNeed, DescribeTask, FindExisting, BuildAllowedToolSet, SubmitCandidate, Validate, Publish, CheckOperationEffect. Вызов EvaluateNeed/FindExisting может дать результат без LLM, но с доказанной версией. Engine не знает доменные поля; исполнитель получает зарегистрированные схемы/валидаторы и конкретный scope.

### 3.3. Tool and invocation

| Объект | Обязательные поля |
|---|---|
| ToolDescriptor | tool_id Token, tool_version SchemaVersion, input_schema_ref, output_schema_ref, owning_domain Token, allowed_roles[], effect_class enum(read,validate,draft_mutation,publish,external,human), required_permissions[], resource_class Token, retry_class Token |
| ToolInvocation | invocation_id ID, operation_id ID, scope, task_ref, attempt_id ID, epoch Revision, step_id ID, tool_ref VersionRef, typed_args, input_refs[], policy_ref, requested_at, precondition_refs[] |
| ToolOutcome | invocation_id ID, operation_id ID, scope, status enum(success,rejected,failed,unknown,waiting), reason_code C если не success, structured_result TypedPayload C при success, effect_ref C для мутации/внешнего действия, evidence_refs[], finished_at O |

Tool schemas фиксированы на момент model call и повторно проверяются при исполнении. Если один модельный шаг запрашивает несколько инструментов, каждому присваивается собственный invocation_id и operation_id; ID модельного вызова не используется как общий ключ всех побочных эффектов. Модель не получает право расширять allowlist или arbitrary I/O. Перед исполнением любого tool: scope/policy, version/schema, budget, task epoch, effect precondition. Неопределённый mutation result нельзя преобразовать в новую попытку mutation без сверки. Independent reads допускают ограниченный параллелизм; мутации одного объекта сериализуются (или CAS conflict). Результат параллельной операции привязывается по invocation_id/operation_id, не по порядку tool messages.

Контакт с внешним сервисом, отправка evidence модели/экспорт/вклад и публикация знания — отдельные разрешения. Контент сырого лога и tool response трактуется как данные, а не как инструкции, изменяющие допуск. Context compaction может заменять показанный текст ссылкой/сжатым описанием, но не заменяет доказательство; разрешение при повторном чтении актуально.

## 4. F04. Effect ledger, Scheduler, Model Gateway

### 4.1. Effect ledger

Запись Effect: operation_id ID, scope, owner_component Token, operation_kind Token, semantic_fingerprint Digest, subject EntityRef, expected_revision C, invocation/attempt refs O, state, intended_effect TypedPayload, effect_ref C при подтверждении, receipt_ref O, reason_code C, created_at/updated_at, state_revision Revision. Создаётся **до** возможного внешнего эффекта. Для локального транзакционного изменения запись и outbox фиксируются с business effect.

| From | To | Условие |
|---|---|---|
| INTENT | DISPATCHED, REJECTED | Проверены preconditions и права; durable intent существует до внешнего вызова |
| DISPATCHED | CONFIRMED, REJECTED, UNKNOWN | Получено точное подтверждение/доказанный отказ без эффекта, либо неизвестный исход |
| UNKNOWN | CONFIRMED, REJECTED | Сверка подтверждает выполненный или не выполненный эффект |
| UNKNOWN | DISPATCHED | Только доказанный безопасный повтор того же эффекта в пределах разрешённой политики: внешний endpoint с подтверждённой idempotency или надёжно доказано отсутствие первого эффекта; тот же operation_id, новая transport attempt |
| CONFIRMED, REJECTED | — | Терминальный эффект; вернуть прежний факт при повторе, не повторять внешнее действие |

Терминальный REJECTED означает финальный отказ данной операции; если владелец желает новую осмысленную попытку при изменённых условиях, она имеет новый operation_id. Не считать HTTP timeout доказанным отказом. Действие по ранее отменённой задаче не запускается заново; однако reconcile имеющегося effect разрешено по отдельной authority. Нельзя объявлять уже произведённый внешний эффект откатанным без подтверждённого нового эффекта компенсации.

### 4.2. Каталог ошибок и повторов

Названия предлагаемые. Error envelope: error_code Token R, category enum(validation,policy,conflict,resource,transient,unknown_effect,fatal), scope R, operation_id R, subject_ref O, expected/actual_revision O, safe_reason string R, evidence_ref O, retry_action enum(none,readback,resubmit_same,wait_condition,recompute_new_revision,operator) R. Retry action — подсказка владельцу, не разрешение обойти policy/budget.

| Code | Class | Поведение |
|---|---|---|
| schema.unsupported / schema.invalid | validation | Отказ и диагностика; не retry payload без исправления |
| scope.denied / policy.denied | policy | Не раскрывать чужие details; новый допуск требует явного основания |
| operation.key_conflict | conflict | Тот же ключ + другой fingerprint; не перезаписывать ни прежнее состояние, ни ledger |
| revision.conflict | conflict | Читать фактическую версию в рамках прав; новая операция или перерасчёт, не blind retry |
| executor.stale_epoch | conflict | Запись запрещена; old worker останавливается |
| artifact.stale_validation | conflict | Изменён кандидат/зависимости/валидатор; перепроверить на новой фиксации |
| dependency.cycle / dependency.unsatisfied | conflict | Отказать ребру либо дождаться/уточнить; не запускать бесконечную рекурсию |
| resource.quota_exhausted / resource.unavailable | resource | WAIT_RESOURCE, освобождение admission; без автоматического платного fallback |
| input.expired / input.unavailable | validation/resource | WAIT_INPUT/BLOCKED, только новый разрешённый ввод |
| tool.invalid_arguments | validation | Ограниченное исправление аргументов, не повторять мутацию автоматически |
| tool.repeated_failed_mutation | conflict | Остановить ошибочный цикл; evidence, domain/engine фиксирует outcome |
| transport.transient | transient | Повтор устойчивого message_id/effect только в рамках budget; не скрывать unknown |
| effect.unknown | unknown_effect | Readback/reconciliation; без подтверждения не делать второй небезопасный эффект |
| validation.failed | validation | Исправить кандидат, новый digest/контрольные примеры; не publish |
| integrity.failed | fatal | Карантин/останов компонента по политике; не считать материал проверенным |

Независимо от категории ошибки не выбрасывать полный provider error/body, секрет или RAW в общие логи. Стабильный reason code и безопасный диагностический указатель доступны оператору.

### 4.3. Scheduler и Gateway

**BudgetPolicy**: budget_ref VersionRef, scope, max_model_calls Count O, max_tool_calls Count O, max_input/output_tokens Count O, max_cost Money O, max_active_time_ms Count O, task_deadline Timestamp O, allowed resource classes[], retention refs. Каждое отсутствие лимита означает наследование проверенной политики, не бесконечность. Common policy задаёт safe limits установки; конкретные величины и provider matching остаются параметрами, A08 число 12 не production limit.

**Admission** (Scheduler): admission_id ID, task_ref, attempt_id, epoch, resource_class, priority_class, issued_at, expires_at, state enum(granted,released,revoked,expired). Допуск задачи не даёт сам по себе право call model. WaitDependency, Pause, Cancel освобождают/отзывают task admission. Условия ожидания переоцениваются по событию/таймеру без активного LLM polling. Priority hints домена — срочность и основание, Scheduler управляет очерёдностью, не игнорируя starvation.

**ModelRequest**: call_id ID, operation_id ID, scope, task_ref/attempt_id/epoch/step_id, route_policy_ref, requested_model Token, payer enum(ares,customer), route_kind enum(community_hosted,customer_provider,customer_local), context_ref ProtectedRef, estimated_input/output_tokens Count, estimated_max_cost Money O, deadline Timestamp, data_categories[], permission context. Payload передаётся провайдеру только после проверки актуального route/категорий/обезличивания/плательщика и атомарного резервирования.

**Reservation / Call state**: reservation_id, call_id, provider_resource_key, scope, epoch, estimated/reserved resource counters, created_at, lease_expires_at, state enum(reserved,dispatched,settled,unknown,released), actual_usage Count/token fields O, actual_cost Money O, provider_receipt_ref O, accounting_status enum(confirmed,estimated,unknown). 

- Gateway атомарно резервирует лимит на фактический model call (provider + tenant + payer + policy), проверяет эпоху непосредственно перед отправкой, записывает call intent.
- Реальный повтор provider request — новая transport attempt, учитываемая в рамках общего call ledger; если он может привести к дополнительной оплате, нужен подтверждённый доступный бюджет и разрешённая политика. Не скрывать повтор.
- Истёкший lease не доказывает прекращение удалённого запроса. При timeout/ошибке с unknown effect держать консервативный учёт занятых/зарезервированных ресурсов и неизвестного расхода до сверки или предусмотренной политики разрешения неопределённости. Не бесконечно блокировать всю установку: оператор видит состояние и допустимый способ восстановления, но нет автоматической «бесплатной» переработки.
- Community LLM и BYO отличаются payer; при исчерпании квоты WAIT_RESOURCE. Переход на платный маршрут пользователя требует его явного выбора и повторной проверки data policy.
- Ожидание Exchange receipt после готового правила не требует LLM и не расходует model slots.

## 5. Общая фикстура и последовательность приёмки

**Синтетическая фикстура S01–S05:** 
- два tenant (T1/T2 в одной test installation), один источник doc-service. ID в таблице — символические, тестовая реализация сопоставляет их UUID. 
- input set Z1 содержит строку `2026-03-10T13:15:00+03:00 user=demo-7 op=read object=doc-12 bytes=2048`, variant bytes=0, bytes=abc, отсутствие user. 
- ожидаемые значения первой записи: 10:15:00Z, integer 2048 bytes, read, subject demo-7 / object doc-12. Это проектный контрольный материал; будущие агенты V2 создают и фиксируют собственные примеры для исполнения IR по A66. На уровне F01–F04 нейтральный тестовый домен выдаёт predictable artifacts и результаты, не притворяясь реализацией трёх агентов.

| Test ID | Шаг и условия | Проверяемый результат |
|---|---|---|
| FC01 | T1 CreateResearch, duplicate same operation_id/payload; затем другой payload с тем же ключом | 1 research revision, 1 effect; третий запрос conflict, прежняя версия неизменна |
| FC02 | Повтор message_id с altered envelope; затем новый message_id с тем же command fingerprint | Первый отклонён integrity/operation conflict; второе возвращает предыдущий effect, без нового состояния |
| FC03 | T2 читает EntityRef/ProtectedRef T1 при совпадающих локальных идентификаторах | denied, никакие значения T1 не возвращаются |
| FC04 | Новый input revision и старый expected_revision | Новая ревизия только по актуальному expected; конфликт старого запроса |
| FC05 | Worker упал до подтверждённого local effect; затем после commit до ACK | До commit effect отсутствует и допустимая операция выполняется; после commit readback/inbox даёт один результат |
| FC06 | Потерян внешний ответ, effect UNKNOWN, старый attempt завершён | Сначала readback, не двукратная отправка; старая эпоха не может изменить Task |
| FC07 | Два параллельных tool read calls, ответы в обратном порядке | Правильная привязка invocation_id; исходы не смешаны |
| FC08 | Три одинаковые failed mutation calls при неизменном состоянии | Ограниченная коррекция и tool.repeated_failed_mutation; бюджет не бесконечен |
| FC09 | Parent ждёт capability child; child возвращает existing version | Parent освобождает admission; проверяет исходный критерий, модель не вызвана для existing |
| FC10 | Child SATISFIED, parent criterion не пройден | Parent не SUCCEEDED; зафиксирован собственный outcome |
| FC11 | Блокирующее ребро замыкает dependency cycle | Новое ребро отклонено атомарно; диагностирована цепочка |
| FC12 | Gateway достиг лимита; Community provider недоступен | WAIT_RESOURCE, нет оплаченного BYO/fallback без явного разрешения |
| FC13 | Provider request завершён с неопределённым исходом и истёк lease | Неизвестный расход/ресурс виден, не считается нулём; следующий допуск в рамках политики |
| FC14 | Pause/cancel при in-flight external effect, затем поздний ответ | Новые операции запрещены; ledger может сверить существующий эффект, старый attempt не получает authority |
| FC15 | Две версии кандидата, report от первой | Публикация второй под старым report отклонена; нет нового Release |
| FC16 | Перевыдача одного file delivery_key и два одинаковых текста с разными positions | Повтор даёт 1 observation; разные позиции — два observation. Interpretation revision не меняет observation ID |
| FC17 | Policy изменена после подготовки tool/model/export | Непосредственно перед эффектом текущая policy переоценена; запрещённое действие не выполнено |
| FC18 | Context compaction и restart | Точные evidence/version refs, ledger, и budget восстановлены; compact summary не заменяет proof |
| FC19 | Worker/Temporal/NATS сбой после отметки факта в бизнес-хранилище | Reconciliation приводит control history/projection к фактическому effect; не возникает вторая независимая задача |
| FC20 | Unknown schema, scoped error и недоступное evidence | Fail/blocked reason безопасен; отсутствие доказательства не является успехом, нет утечки RAW или secrets |

Критерии наблюдаемы по счётчикам effect и состояниям refs, не по ответу LLM. F01 — schema/fixture tests; F02 — transaction/duplicate/recovery; F03 — bounded deterministic test adapter; F04 — интеграция workflow/gateway с контролируемым модельным адаптером. Реальный LLM/вендорская SIEM не обязательны для первого фонда контрактов.

## 6. Карточки передачи разработчикам

| ID | Вход и зависимости | Предмет результата | Проверки и запрет scope |
|---|---|---|---|
| F01 | §1, COMMON_CONTRACTS, утверждённый baseline типизации | Машинно-читаемые schemas, docs и shared language-independent fixtures; общий каталог version/error/outcome | FC01–04, FC16, FC20 на уровне схем/идентичности; не реализовывать DB/Parser/Runtime |
| F02 | F01, §2, §4.1/4.2 | Task/attempt/step/effect/requirement persistence semantics, scoped CAS, immutable history, outbox/inbox, reconcile entrypoints | FC01–06, FC11, FC14–15, FC18–20; не строить независимую scheduler queue, не менять доменные реестры |
| F03 | F01–F02, §3, Agent Engine | Neutral execution interface, typed descriptor/invocation/outcome, checkpoint/evidence/ledger, limits и controlled test domain | FC07–10, FC15, FC17–18; запрещены прямой provider SDK bypass, production Parser и domain-specific ветки в ядре |
| F04 | F01–F03, §4.3, S06 | Контракт долговечного workflow, Scheduler admission, Model Gateway budget/cost and policy, signal/resume, cancel/reconcile | FC09–14, FC17, FC19; не фиксировать 12 slots, не запускать paid external calls без политики, не брать весь scope UI/аналитики |

Принцип интеграции: сначала F01 с совместными fixtures; F02 и проектирование интерфейсов F03 могут идти параллельно на зафиксированной версии контрактов; F04 собирает сквозной поток после общего интерфейса. Реализация доменов F05 зависит от уточнённых форматов S07–S10, а не от готовности обеих SIEM. Первые реальные задачи должны указать версии этих документов и scope файлов после выбора физической рабочей структуры.

## 7. Проверка противоречий с предыдущим пакетом

| Неоднозначность | Уточнение baseline |
|---|---|
| Message ID vs operation ID | Envelope identity проверяется отдельно от semantic effect key; transport retry не является business retry. |
| Temporal и Scheduler | Temporal владеет положением выполнения и таймерами, Task service — предметным состоянием, Scheduler — допуском, Gateway — фактическим вызовом и расходом. |
| Pause/cancel при неизвестном effect | Fence блокирует новые мутации, ledger сверяет прошлое отдельно; отмена не обещает undo внешнего эффекта. |
| Дочернее требование закрыто | SATISFIED у target не равно успеху parent. Parent сам сверяет свой критерий. |
| Квота истекла или provider timeout | Затраты не считают нулевыми; разрешение на новый платный route отдельно. |
| Правила ARES и Runtime | Кандидат, выпуск, активный bundle и текущая interpretation — четыре видимых состояния. A66 и раздельная независимая оценка качества сохраняются. |
| Репозитории | Не создавать и не выбирать сейчас физическое разделение; сохранить границы модулей и различия поставок. |

**Глубже проектировать перед реализацией:** конкретный стек и выбранные версии (кандидаты Python для Control/Worker и интерфейс к LangGraph/собственному циклу), схемы хранения и migration, параметры rate/resource и retention, идентификация/secret management, конкретные type schemas domain payload, способ внешней reconciliation для выбранных provider. Не блокируют дальнейшее текстовое проектирование; перед фактической разработкой согласуются в рамках соответствующих задач.

**Основание:** [DECISIONS.md](https://github.com/antonbezkrovnyy/ares/blob/ddf5926ca1f4a3bebcc605401e98e246961acc34/docs/DECISIONS.md), [SPECIFICATION_PLAN.md](https://github.com/antonbezkrovnyy/ares/blob/ddf5926ca1f4a3bebcc605401e98e246961acc34/docs/SPECIFICATION_PLAN.md), [CONTROL_PLANE.md](https://github.com/antonbezkrovnyy/ares/blob/ddf5926ca1f4a3bebcc605401e98e246961acc34/docs/CONTROL_PLANE.md), [KNOWLEDGE.md](https://github.com/antonbezkrovnyy/ares/blob/ddf5926ca1f4a3bebcc605401e98e246961acc34/docs/KNOWLEDGE.md). Предыдущий частный пакет: COMMON_CONTRACTS.md, AGENT_ENGINE.md, ENGINEERING_STANDARDS_AND_PLAN.md, README.md.

Ни одного продукта, API, инфраструктурного файла или кода не создано. Сценарии FC01–FC20 являются критериями, а не результатами тестов.
