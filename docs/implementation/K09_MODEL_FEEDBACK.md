# K09. Предметная обратная связь агента

Parser, Normalization и Taxonomy могут сообщать о недостаточной выразительности инструмента, отсутствии контекста, ошибках контракта, неудачном преобразовании, цикле неуспешной проверки или предметном пробеле. Это перенос **возможности** из [основной реализации MVP++](https://github.com/antonbezkrovnyy/react-open-agent/tree/7e52eaa), а не её кода, правил, исходных логов или оркестрации.

Новые инструменты `<owner>.report_feedback`, `<owner>.list_open_feedback`, `<owner>.get_feedback` используют тот же F03 permission/epoch fence и устойчивую предметную транзакцию, что и остальные инструменты. Разным предметным владельцам выдаются собственные права feedback.read/write. Существующие `parser.feedback` (проверенные разрывы наблюдения) и `normalization.gap`/`taxonomy.gap` (типизированный запрос соседнему владельцу на основании реального gap) **не заменены**. Общее замечание модели не создаёт второе требование, не доказывает дефект инструмента или правила, не блокирует F02-задачу само по себе и не влияет на допуск K01 публикации.

## Контракт модели

В F03 принимаются только ограниченные селекторы: slot для предварительно зарегистрированного текста, category, problem, remedy, blocking (рекомендация), evidence. Коды охватывают недостающий инструмент, слишком широкий инструмент, неясный контракт инструмента, отсутствующий контекст/доказательства, неподдерживаемую трансформацию и validation loop, наряду с предметными format/capture/knowledge/validation gaps. Полное описание модели состоит из двух кратких полей: **problem** (цель, что пробовала модель, наблюдавшаяся ошибка/ограничение) и **requested** (чего не хватает, какое улучшение контракта или доказательство нужно).

K05 выделяет отдельный action=report_feedback и передаёт эти две заметки доверенному предметному `bind_feedback(task_id, step_id, slot, feedback)` после settlement и текущей проверки полномочий. Текст **не становится аргументом F03**. Действуют проверка структуры и размера (до 180 символов на поле), разрешённые символы, отказ при URL/командной/сырой форме и обнаруженном буквальном копировании разрешённых образцов. Эта проверка не является универсальным DLP; текст принимается только в профиле явно утверждённого синтетического материала. Модельное замечание не является скрытой цепочкой рассуждений и никогда не исполняется как указание.

Для получения дополнительного контекста модель выбирает один из `task_inputs`, `catalog`, `observation`, `validation`, `draft`. Кроме первого, требуется настоящий ранее выполненный инструмент текущей задачи. В его точном scoped результате проверяется текущий доступ; сохраняются provenance до задачи, шага, операции, invocation, закреплённых входных версий, реально выполненного tool и его короткого типизированного результата. Модель не может выбрать произвольные чужие ID или подложить тело доказательства. Если соответствующего результата ещё нет, инструмент не выдумывает его. Свободный текст чужого сервера/ошибки транспорта или необработанные логи не являются источником этой квитанции.

Обратная связь — отдельный защищённый локальный журнал `research_feedback.py` в той же SQLite транзакции, что и предметная квитанция. Повтор одного operation_id возвращает исходный результат. Повтор одинакового issue с новой зарегистрированной операцией добавляет ограниченное число occurrences к тому же issue, а не создаёт новое замечание или межпредметный эффект. До 8 авторских text-slot, 32 issue и 128 зарегистрированных occurrences на закреплённую задачу; листинг имеет `after`/limit (1–16), `complete`, `next_after` (0 означает конец). `get_feedback` использует выданный feedback_slot. В F03 и общую телеметрию входят только конечные коды, статусы, счётчики и digest refs; protected model_material может вернуть тот же текст лишь внутри разрешённой синтетической задачи при повторной проверке текущего доступа.

## Владелец и жизненный цикл

Модель не имеет инструмента resolve/publish. Сервис предметного владельца может прочитать private `read_feedback(task, slot, authorize=...[, exact_ref=...])` и применить `review_feedback(..., expected_ref=current_ref, status=..., evidence_ref=..., authorize=..., verify=...)` в приватной транзакции. Авторитетная проверка владельца обязана подтвердить точное scope, task, независимое evidence/validation report или release и обоснование перехода. Без положительного ответа проверяющего callback статус не меняется. Переходы open→verified/rejected, verified→resolved/rejected; сохраняются точные исторические снимки и проверенные ссылки review. Resolved означает только закрытие замечания владельцем, не завершение исследования, не разрешение соседнего требования, не запуск runtime. Повторная операция не продлевает отозванный доступ.

## Независимые активы Normalization

Та же закрытая K09 тройка доступна четырём форматам независимого авторинга:
semantic-field/1.0, lookup/1.0, transform/1.0 и source profile/1.0.
Модель может зафиксировать недостаточную спецификацию, недоступный
компонент или противоречивое свидетельство из фактической текущей
квитанции inspect/search/read/preview/test/draft. Scalar teaching и
frozen controls проверяются в их собственном защищённом формате; короткие
скалярные строки длиной от четырёх символов также запрещено копировать
в текст замечания. Source profile использует уже существующий закрытый
training/frozen экран. Формат активов, разрешения на материал, проверка и
публикация не изменены. F03 interface остаётся 1.0; идентификатор нового
набора инструментов включает toolset_revision=1.1.0, точный формат и pin
каждого инструмента. Старый активный checkpoint с предыдущим pin набора
инструментов не переоткрывается новым engine: нужен новый явно допущенный
task, без автоматического повтора незавершённых эффектов. Существующий
chain-profile/1.1 сохраняет свой идентификатор. K20 trace позволяет три
закрытых feedback-инструмента только
для соответствующих Normalization asset roles; общий публичный trace
не содержит свободного текста.

Позитивный, denied-copy, scope, повтор и потеря полномочий перед частной
квитанцией проверяются без внешней модели:

```sh
PYTHONPATH=src:tests python -m unittest -v test_normalization_asset_feedback
```

В этом срезе модель видит только замечания текущей закреплённой задачи в своём scope. Общий family-history MVP++ не переносится без явного нового владельческого разрешения на чтение других задач. Межзадачная жалоба не превращается в чужой защищённый текст, автоматический запрос нового инструмента или автоматическую правку схемы. Защита локального каталога, тома/резервных копий и retention остаётся эксплуатационной обязанностью.

Проверка:
```sh
PYTHONPATH=src python -m unittest discover -s tests -p 'test_research_feedback*.py' -v
```
Тесты используют настоящие F03/K01, три предметных владельца, независимые синтетические проверки Parser, положительный отзыв владельца, отказ в проверке, scope isolation, блокировку произвольного текста, устойчивое сохранение, повтор операции и отказ перед commit. Внешнего API, реальных секретов, клиентских событий или оценки качества реальной LLM нет.

## Independent Taxonomy module/class authoring

`research_module_definition` and `research_class_definition` add the same three
`taxonomy.report_feedback`, `taxonomy.list_open_feedback`, and
`taxonomy.get_feedback` K09 tools. The eight earlier tool pins and owner
validator stay exact; the new descriptor identity explicitly includes the
format and `toolset_revision=1.1.0` (F03 interface remains 1.0.0). The engine
will not reopen an active checkpoint pinned to the previous descriptor. A new
explicitly admitted task is required; unknown prior effects are not replayed.
No format/version of native module/class definitions is changed.

The report selects current-task evidence only: actual inspect/preview receipt
(observation), search/read (catalog), test (validation), draft/repair/stage
(draft), or the immutable task inputs. Even a catalog miss is an observed
receipt, not invented evidence. The existing private K01 access boundary,
synthetic material grant and exact F03 feedback permissions apply to all K09
operations. Effects, private receipt and provenance commit together in the
original owner vault; recovery reads those original receipts and never retries
K01 stage for a missing K09 receipt. Notes, original unprojected normalized
values, abstract teaching and frozen controls remain private. Dynamic short
literal strings (four or more characters) are checked in addition to the
existing exact-copy and syntactic screens; this is not universal DLP. Actual
fixed protocol metadata is exempt only at known validated envelope positions.
Owner review is a separate verified CAS transition, not publication, validation,
interdomain requirement or native activation. K20 public trace uses the closed
role-specific feedback catalog and retains only bounded codes/counts/digests.

Synthetic checks (no external model):

```sh
PYTHONPATH=src:tests python -m unittest -v test_taxonomy_aux_feedback
```
