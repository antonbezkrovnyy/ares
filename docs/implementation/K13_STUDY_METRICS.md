# K13 — независимая разметка и трассы предметных исследований

Study не является archive-read K07. Для Parser разрешены
parser.routed_layout, parser.value_dispatch_gap; для Normalization/Taxonomy —
downstream.normalization-repair, downstream.taxonomy-repair,
downstream.normalization-interface-gap, downstream.taxonomy-interface-gap,
downstream.normalization-unknown-enum, downstream.taxonomy-missing-subject.
Каждый case имеет один предметный домен и, при необходимости, задачи
предшествующих владельцев: не более одной задачи каждого домена на case.

## Пререгистрация и итог

До создания провайдера оператор фиксирует канонический
ares.synthetic.study.manifest/1: 1–128 уникальных case UUID, профиль,
домен, ожидаемый complete/abstain и digest **независимого** blind suite
или критерия отклонения. Сама разметка не передаётся модели.
Manifest digest связывает результат с неизменяемым roster; сам по себе
digest не удостоверяет время регистрации и не является механизмом
секретности малой разметки. Доверенный runner обязан сохранить roster
до первой попытки.

ares.synthetic.study.case/1 связывает profile, manifest_digest, run_id,
case_id, attempt=1 и домен; результат содержит независимо наблюдаемый
complete, abstained, failed, unknown либо not_run. Complete требует owner
validation + blind proof + gate и точный digest кандидата. Abstained —
отдельное проверенное owner/blind основание, отсутствие кандидата и
публикации; факт defer сам по себе не доказывает правильность.
Состояние не выводится из ожидаемой метки. Неопределённый учёт означает
unknown. Case trace не является разрешением публикации, активации,
повторной отправки или закрытия требований.

- public_study_summary(manifest, results) — безопасный агрегат только
  фактических исходов, полного denominator и известных расходов.
  Не публикует ожидаемые метки и correctness.
- score_study(manifest, results) — **только оператору**; сравнение actual
  с preregistered expected и независимым blind digest. Раздельные correct
  complete/abstain, false complete, unexpected abstain, failed/unknown/
  not_run и missing; denominator включает *все* исходные case IDs.
  False complete считается относительно всей заранее заданной группы
  abstain. Дубликат точного результата игнорируется, разные результаты
  на один case — отказ.
- score_study_traces(manifest, public_traces) — такой же private анализ
  проверенных публичных трасс. Разные снимки одного case или пересечения
  task/call ID разных случаев запрещены; незавершённая трасса остаётся
  unknown и сохраняет уже подтверждённые нижние границы usage.
  Не подменять отсутствующие результаты нулевым расходом либо успехом.

Число model_calls обозначает **строки F04 ledger/reservation**,
включая released до dispatch. Это не физические HTTP requests:
даже dispatched/unknown не доказывает получение запроса провайдером.
Запись F03-only intent не считается строкой F04. Фактическое число
попыток HTTP допустимо показывать только по отдельному измеренному
счётчику передачи, если runner его реально зафиксировал. Usage:
settled totals известны по измерениям, неразрешённые вызовы/неполные
снимки отдельно, actual totals=null до полной сверки. Резерв не является
фактическим расходом. Никаких оценок тарифов или мощности маршрута
по одному синтетическому случаю.

## Сохранение и шифрование

StudyTrace использует тот же проверенный F02/F04/K05 capture, но отдельную
публичную форму ares.synthetic.study.trace/1, собственный профиль и
binding manifest/run/case. Не расширяет архивный K07 projector. Public
проекция строго ограничена enum, IDs/digests, счётчиками, эффектами,
проверками и явно заявленным case_result. Owner trace — отдельный
RSA-3072-OAEP-SHA256 + AES-256-GCM конверт; authenticated header включает
profile, run/case/attempt, manifest_digest, public SHA256 и recipient SHA256.
Ни скрытые рассуждения, сырые ответы провайдера, ни RAW/heldout expected
не входят в артефакт. Owner envelope содержит разрешённые структурированные
гипотезы и явно предоставленный feedback, а не внутреннее reasoning.

На hosted runner обычная локальная manifest-owner.json будет утрачена,
поэтому при явно выбранном владельцем публичном ключе до первой попытки:
seal_study_manifest(manifest,pem,fingerprint) создаёт точный roster
конверт study-manifest-owner.enc.json. Его authenticated header содержит
manifest_digest, версию и recipient SHA256, labels находятся только
в ciphertext. prepare_manifest_upload(source,destination,fingerprint,
expected_digest=...) копирует только проверенную зашифрованную запись;
prepare_study_upload отдельно проверяет public/owner case pair и
manifest/run/case binding. Не копировать каталог установки, приватные БД,
plaintext manifest или ключи в CI artifacts. Нет ключа — нет
конверта; полноценный post-run owner score тогда возможен лишь если
точный preregistered manifest сохранён иным разрешённым способом.

Оператор после окончания исследования может передать собственный
private key **локально** в decrypt_study_manifest(envelope,private_key,
fingerprint,expected_digest=...) и получить проверенный roster;
decrypt_study_owner читает соответствующий case envelope. SDK и runner
не требуют и не хранят приватный ключ. score_study_traces принимает
уже расшифрованный roster и публичные трассы, его результат предназначен
владельцу, не для автоматической публикации.

## Представление и пределы

Для отдельного study: 64 решения/домен, не более 192 строк на case,
3 МиБ public, 4 МиБ private, 6 МиБ encrypted envelope (< 8 МиБ строгого
декодера F01). При превышении fail closed, не утверждать наличие полной
трассы. Стресс-тест из 192 максимально заполненных проектором строк с
историями отклонённых finish превышает старые 768 КиБ archive cap и
помещается в study bound. Это проверка представления, не рекомендация
увеличить бюджет модели и не доказательство производительности.

    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python -m unittest -v test_study_protocol

Тесты используют фиктивную разметку/измерения и одноразовый тестовый RSA
ключ: проверены отдельная публичная форма, binding, denominator, unknown
usage, отсутствие labels в публичной части, повторные case IDs/overlap,
lifecycle, предел представления и аутентификация конвертов. Никаких
реальных Model API, платежей или ключей.
