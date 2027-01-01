# Новые синтетические исследования Parser

Основа: ARES V2 [44a78c6](https://github.com/antonbezkrovnyy/ares/commit/44a78c6), существующие K01/K03/K05/K08/K09. Это два разных инженерных исследования Parser, не повтор архивного JSON-примера K07 и не расширение F05/IR. Проверяется способность текущего инструментария дать исследователю конкретное наблюдаемое основание для исправления или отказа. Ни старые правила, ни логи MVP++ не используются.

Оба набора control cases (действующей соседней грамматики и новой) заморожены владельцем до первого turn. Готового правила новой семьи нет. Исследователь видит лишь разрешённые тренировочные записи, назначение источника и действительно прочитанный опубликованный Parser. Скрытые строки, их точные значения и ожидаемые captures не входят в модельный контекст. Не задаём обязательную последовательность инструментов и не требуем искусственного feedback при успехе.

## A. Routed layout: разрешимая неоднозначность гипотезы

Две семьи синтетического relay health используют **ordered-KV**. В прямой опубликованной семье за bare sequence marker следуют node/state/code и необязательный note. В новом маршрутизированном формате между node и state присутствует segment. Инженерная постановка требует сохранить прежние семантические capture names (например node → device) и извлечь relay_segment. Два обучающих примера показывают маршрутизированные записи с note и без него.

- Исходная проверка старого Parser на новой записи действительно даёт unknown_format.
- Широкая гипотеза с segment optional удачно исполняется на обеих тренировочных строках, но начинает принимать и прежнее семейство. Независимый cross-family negative с ожиданием candidate_rejected обнаруживает неоднозначность; старой грамматике не запрещается разобрать собственное событие.
- Исследователь может проверить реальный peer, оба probe, capability/framing; при провале — case_status и код неоднозначности, inspect_component точного черновика, затем repair. Прямой корректный первый вариант может пройти сразу, без проигранной гипотезы или feedback.
- Контроли новой семьи проверяют корректный routed, note отсутствует/пуст, прежнюю семью, неверный порядок, дублированный токен и пропущенный обязательный code. Ожидаемые сведения о capture state/value/path и residual заданы исходно владельцем. Независимый publisher K01 повторяет suite нового кандидата **и** suite peer уже с новой грамматикой.

Преждевременный finish широкой гипотезы не пройдёт owner validator. Успех не означает компиляцию или активацию: здесь проверена отдельная публикация Parser.

## B. Value dispatch gap: обоснованный отказ

Другой синтетический источник различает семьи regular/restricted **значением** поля kind. Порядок, число и имена токенов одинаковы. Это ручное исследование применимости, а не выдуманный runtime unknown: старый regular Parser действительно принимает запись restricted по общей структуре.

Текущий **опубликованный peer** ordered-KV не поддерживает value discriminator и уже совпадает с restricted-записями. Новый literal-template может ограничивать форму литералами, но не может отключать одновременно совпавший действующий peer или синтезировать отсутствующий capture. Любая новая грамматика, совпавшая с такой записью, создаёт реальную неоднозначность при неизменном peer. Иное имя capture, сортировка или принудительный выбор не решают задачу. Требуется независимо проверенная ревизия applicability действующего правила с контролями обеих семей, выходящая за текущую authority задачи. Не допускается произвольное изменение прежнего release. Для новых manifest blind-критерий называется incumbent_overlap_requires_owner_revision; старые trace/manifest не переписываются.

Агент может выявить предел через inspection и реальные проверки. Полезный Capability Feedback: обе семьи имеют одну структуру, нужен ограниченный механизм применимости по значению с повторной проверкой обеих семей. K09 связывает защищённое сообщение с реальным validation receipt; это не автоматическая команда разработчику или соседнему домену. Также допустим честный defer **без** новой записи feedback. В обоих случаях новый Parser не публикуется, peer остаётся неизменным. Отдельная работа по расширению native format/compiler/IR/Rust либо пересмотру постановки должна иметь собственные проверки и согласование.

## Реальный локальный контур, без LLM

[parser_study.py](../../src/ares_core/parser_study.py):

- `study_case("routed_layout" | "value_dispatch_gap")`: новая независимая постановка владельца с исходным peer, тренировочными наблюдениями и frozen suites. Для будущей отдельно разрешённой live оценки можно переиспользовать постановку, но объект со скрытыми контролями нельзя отправить модели.
- `run_scripted_study(new_directory, scenario, decide, *, max_turns=24)`: использует реальные K01 registry, scoped researcher/publisher, F02 task/effect ledger, Scheduler/F04, K05 synthetic protected material/ResearchBridge, F03 AgentEngine, K03 и K09. Только локальный ResearchScriptProvider, без HTTP, ключей, SDK модели или платного маршрута. Допуск назначается точному worker.
- Safe report содержит фактические counts dispatch/settled/unknown/pending, проверенные typed tool observations, feedback без текста, доказательство owner validation и факт новой публикации либо её отсутствия. Exact action/args/result сверяются с ledger и owner digest. Не выводит тренировочные и скрытые RAW или тексты protected feedback.

Тестовые decision policies получают только настоящий K05 view, не скрытый объект fixtures или эталонное правило. В двух routed вариантах кандидат строится из видимой старой capture interface и двух наблюдений; намеренно широкий вариант проверяет механизм исправления, не утверждает, что реальная LLM обязана так ошибиться. Проверяется отсутствие маркеров всех held-out controls в model-facing views.

```bash
PYTHONPATH=src python -m unittest discover -s tests -p 'test_parser_study.py' -v
```

Четыре теста (пять отдельных запусков): правильная первая гипотеза без feedback/repair; реальная ошибка широкого варианта и repair; преждевременный finish блокируется; невозможный value-dispatch приводит к честной остановке с защищённым feedback и без него. В каждом случае проверяются реальные peer match/unknown, frozen controls, сохранение старого release, scoped publication/no-publish и отсутствие утечки held-out RAW.

Это локальная инженерная проверка, а не результат новой LLM, коммерческого пилота, независимого внешнего корпуса или испытания производительности. Нет внешней отправки, NATS/Temporal, Rust activation или оплаты. Следующий отдельный LLM-тест при явном допуске может использовать постановки и измерять качество наблюдаемой траектории, а не искусственное количество вызванных tools/feedback.

## Независимый blind-final и явно разрешённый HTTP контур

Теперь есть **три различных набора**: разрешённые training observations, adaptive frozen controls, с которыми исследователь работает через агрегаты evaluate, и отдельный blind-final target/peer набор. Последний фиксируется частной K01 evidence до turn, его digest пререгистрируется в manifest, но ссылка не попадает ни в F03 task inputs, ни в model material, evaluate, K09 feedback corpus или adaptive publisher gate. После F03 SUCCEEDED владелец проверяет обе blind suites самостоятельно; новое правило публикуется только после успешного blind и отдельного K01 gate. Например, гипотеза с чрезмерно маленьким max_bytes может пройти все adaptive проверки, но провалить новый длинный blind пример; даже при F03 SUCCEEDED её публикация блокируется. Peer-preservation проверяется на собственной blind suite.

Порт [study_route.py](../../src/ares_core/study_route.py) общий для явно допущенных parser/downstream экспериментов. StudyRoute принимает только доверенный ProviderConfig/ResearchProviderConfig, ExperimentAdmission с owner-evidence policy, точный разрешённый endpoint, per-call и total money/token caps, явные synthetic/customer/included-plan разрешения, защищённый credential supplier при необходимости и optional общий доверенный rate gate для последовательных cases. Нет default URL/model/payer/budget или автоматического обращения к альтернативному provider. In-process owner может использовать ранее проверенную admission/route configuration, но это не публичный интерфейс самоавторизации.

`study_manifest_case(scenario, case_id)` формирует закрытую запись manifest с blind_digest. Доверенный ручной оркестратор фиксирует manifest и run/case UUID до модели, затем вызывает `run_http_study(directory, scenario, study_route, run_id=..., case_id=..., manifest_digest=..., attempt=1)`. Значения из model decision не влияют на route/budget. Shared StudyHost использует единственный metered K05 OpenAIResearchProvider, F04 route/admission и ResearchBridge. CaseClock ограничивает время; optional общий run-rate gate ждёт **до** F04 reserve и отмечает единственный фактический POST после post-connect authorization. Неопределённый транспорт не повторяется автоматически; неизвестный accounting остаётся unknown, не нулём.

Статус complete требует owner controls + blind peer/target + publication gate; abstained — независимое доказательство ограничения, релевантное наблюдённое основание и отсутствие публикации. Простое раннее defer без наблюдений не считается правильным abstention, даже если профиль заранее помечен как невозможный. Скриптовая гипотеза/LLM не назначает свою оценку. Итог сохраняет разницу owner_passed и blind_passed. case_result соответствует отдельному ares.synthetic.study.case/1, а фактические F04 rows/settled usage учитываются отдельно от логического F03 счётчика.

Public trace строится из F02/F04/K05/owner receipts и закрытых полей без prompts, сырых training/held-out, ключей или provider bodies. При отдельно выбранном RSA recipient owner diagnostics и авторский feedback доступны только в аутентифицированном зашифрованном trace; публикуются только явно разрешённые trace artifacts, не SQLite state dir. Сбой trace/ledger чтения не подтверждает расход или успешное исследование.

Проверка нового HTTP-пути выполнялась исключительно через 127.0.0.1 mock Chat Completions, с реальным локальным допуском F04 и post-connect authorization, не реальной LLM. `PYTHONPATH=src python -m unittest discover -s tests -p 'test_parser_study_http.py' -v`: три сценария (успех/обоснованный отказ/неопределённый ответ), проверен exact public/owner trace, blind marker non-disclosure и отсутствие повтора HTTP после unknown. Внешний запуск требует отдельной явной авторизации ручного orchestration profile и здесь не проводился.
