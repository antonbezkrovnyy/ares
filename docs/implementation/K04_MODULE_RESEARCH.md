# K04. Исследование независимого определения Taxonomy-модуля

Этот контур дополняет [много-модульный Factory 1.1](K04_MULTIMODULE.md).
Вместо заранее записанного определения модель может предложить самостоятельный
артефакт `ares.taxonomy.module/1.0.0`. Он не является правилом одного
источника, классом, интерпретацией или активным комплектом. Задача F03
`research_module_definition` принадлежит Taxonomy и отделена от
`research_rule` (source mapping). Новый модуль не закрывает runtime feedback:
для этого ещё нужны source class/attachment, точные привязки, проверенное
правило, независимый IR gate, явная активация и replay.

## До запуска исследования

Доверенный владелец формирует `ModuleResearchDomain`:

- scope сессии K01 Taxonomy, назначенные владельцем module ID/version,
  семантическая цель (purpose), канонический список абстрактных
  `semantic_slots[{name,type,unit}]`. Слоты не являются names полей источника.
  Модель не выбирает ID, версию либо scope.
- Обучение содержит реальные подтверждённые normalized envelopes,
  точные owner-approved `bindings[{slot,field}]` и заранее обозначенный
  ожидаемый **учебный** результат применимости/полей. Контур перечитывает
  точные текущие Normalization и Parser в K01, проверяет typed observation,
  lineage, scope и соответствие каждого слота типу/единице источника.
  При отсутствии нужной capability задача не допускается: нельзя изготовить
  вход для модуля внутри Taxonomy.
- Отдельный `ares.taxonomy.module-controls/1.0.0` содержит независимые
  замороженные abstract-slot positive/negative/boundary cases. Слоты:
  state present с точным typed value, missing либо invalid.
  Expected: `applied + fields`, `not_applicable`, `unknown`,
  `missing_required` или `empty`. Все три группы нужны. Нельзя дублировать
  входы контролей, обучающих примеров или один и тот же abstract-slot
  input между ними. Ни одно модельное предложение не формирует controls.
- `reuse_refs` — точные уже опубликованные версии K01 modules, которые
  владелец допустил как семантические альтернативы **для этой цели**.
  `model_catalog_refs` — отдельное, более узкое разрешение раскрытия
  тел. Проверка доступности, scope, головы семейства и независимого
  module gate receipt делается заново. Сходное имя/score не заменяет proof.
  Поиск вне этой разрешённой совокупности не объявляется исчерпывающим.
- `catalog_snapshot` фиксирует watermark. Сохранить его с планом для
  возобновления той же задачи. `expected_head` при эволюции модуля —
  точная предыдущая опубликованная версия, явно выбранная владельцем.
  Новая версия без такого основания не может переписать существующую
  голову. Устаревший план не выбирает заново latest.

Teaching и controls записываются отдельными защищёнными evidence refs K01
до первого действия модели. F03 содержит лишь scoped refs и критерии,
не содержимое evidence. В защищённом model material допустимы только цель,
типизированные abstract slots и назначенное обучение либо явным образом
разрешённые тела уже опубликованных модулей. Сырые события, все прочие
нормализованные значения, frozen controls и внутренние lineage источника
в запрос модели не входят. `synthetic_authorized=True` — отдельная
подтверждённая synthetic-only модельная граница; одной записи каталога,
локального чтения или доступа к инструменту недостаточно для egress.
Реальный объём protected material проверяется по лимиту K05.
`model_material_authorized` и `proposal_context.rule_format` читаются
bridge без возможности model/constructor override.

## Цикл инструментов

Все инструменты зарегистрированы как finite selector tools под
`taxonomy.module.*`; нет generic code/SQL, прямой записи реестра,
публикации или активации.

| Инструмент | Решение |
| --- | --- |
| inspect | Утверждённая семантическая цель, abstract slots, примеры обучения и их ожидаемые учебные ответы (protected). |
| search(approved/keyword) | Реальный поиск K02 без encoder/API, либо точный инвентарь разрешённых reuse refs. Пины immutable; неполный поиск не доказывает отсутствия знания. |
| read(slot) | Прочитать точное разрешённое определение, не суррогат latest; тело только при отдельном egress grant. |
| draft/repair | K05 action=propose через отдельную bounded native module schema. Контроллер привязывает format/id/version/slots к owner context, draft slot к settled task/step; модель предлагает description, fields/requiredness и typed applicability. Ремонт — новый immutable slot. |
| preview(target,slot,sample) | Чисто детерминированное применение к одному разрешённому обучающему наблюдению. |
| test(target,slot) | Сравнение с независимыми замороженными controls и обучением, только агрегаты и наличие подходящего approved reuse. |
| stage(slot) | Повторная проверка, точная test proof, отсутствие прошедшего owner-approved эквивалента и совпадение ожидаемой головы; создаётся **private K01 dictionary candidate**, не release. |

При proven no-effect отказе возвращается закрытый код, например
`module.reuse_available`, `module.validation_failed`,
`module.target_head_changed`; модельные строки не становятся
диагностическими кодами. Нет обязательного числа model calls и нет
автоматических повторов terminal/unknown эффекта. Если целевая
опубликованная версия уже удовлетворяет всем текущим независимым
критериям, F03 завершает задачу с нулём model calls. Для иного
owner-approved reuse native identity должна быть прочитана по точному
bound slot и пройти новые controls; менять её id или подменять
frozen controls под выбранный результат запрещено. Если такой
эквивалент уже удовлетворяет цели, stage нового дублирующего
кандидата отклоняется.

Модель может отказаться/defer вместо выдумывания применимости.
Конъюнкция условий и типизированные scalar predicates не выполняют
произвольного кода. Ожидаемые примеры не подгоняются исполнителем.
K05 поддержка отдельного формата должна быть явно включена вместе с
действующим scoped route/authorization; нельзя отправлять module task
по старой Taxonomy mapping schema.

## Публикация и восстановление

`publish_module_terminal(state, domain, writer, publisher, task_id,
authorize=..., expected_head=...)` — отдельный доверенный API.
Он проверяет актуальный scoped F03 SUCCEEDED, единственный точный
terminal ref, сохранённый owner proof/evidence, заново исполняет
независимые критерии и проверяет native/K01 identities. Отдельное
разрешение владельца `authorize(task,pin,proof_ref)` должно быть true.
Только конфигурированный K01 publisher с настоящим
`verify_module_definition` gate и доверенным freeze-control ref
может выпустить независимое определение. Модель такого инструмента
не получает. Gate при публикации заново проверяет frozen controls;
при смене версии повторяет прежние controls и блокирует
неразрешённый impact действующих потребителей.

Повтор операции публикации использует точную candidate digest и
историю K01, а не последнюю черновую версию. Published reuse читается
без нового writer effect. Потеря локальной stage receipt после
успешного K01 stage восстанавливается по точному operation ID в
авторизованном F03 readback; неизвестный эффект не исполняется заново.
Нельзя публиковать задачу RUNNING, WAIT_RETRY, BLOCKED либо результат,
не подтверждённый её собственным terminal proof. Новые решения при
отказе требуют отдельного разрешённого плана; не повторяется
отвергнутая publication автоматически.

Это не доказательство автономного создания и эволюции всей Factory:
слоты, семантическая цель, независимые controls, scope и допустимость
переиспользования назначаются владельцем. Отдельный Class/source
binding contract, язык нормализации/новые capabilities и атомарная
impact reconciliation для активных потребителей остаются предметом
соседних контуров. Модуль не может сам придумать или опубликовать
отсутствующую capability. Реальных внешних API и customer data в
приёмке данного среза нет.

## Локальная приёмка

`PYTHONPATH=src:tests python -m unittest test_module_research test_multimodule_research -v`

Проверяются действительные F03, локальный K01 и независимо записанные
контрольные случаи, не внешний LLM: ошибочная гипотеза, ремонт,
независимый test/stage, отдельная owner публикация, запрет неизвестной
задачи, отсутствие writer effect до owner gate, read-after-publish,
нулевой model reuse для точной версии и cross-identity approved
reuse с новым proof, отказ создания дубликата, ACL/readback scope,
overlap/lineage/type, неизменяемый watermark и восстановление lost
stage receipt. Эволюция head требует прежних controls и owner CAS.
Внешняя связка K05/HTTP проверяется отдельным локальным mock peer,
не утверждением о работе реального провайдера.
