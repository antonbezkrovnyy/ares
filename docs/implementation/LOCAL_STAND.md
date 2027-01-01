# Локальный инженерный стенд: первый пользовательский путь

Это закрытый single-operator reference для проверки локального подключения
источника. Не ознакомительная публичная поставка Rust Runtime, не production
кластер и не готовый непрерывный брокерный ingestion-worker.

В прежнем `compose.yaml` контейнер app запускает одноразовые тесты и удаляет
всё состояние через smoke-скрипт. Новый `compose.stand.yaml` **отдельный**:

- NATS JetStream — реальный долгоживущий локальный брокер для F02 control-plane
  outbox; нет RAW-потока и нет обязательного фонового consumer.
- Operator — реальная одноразовая команда `ares_core.runtime_stand`; отдельной
  фиктивной службы HTTP, admin UI или ожидающего model worker нет.
- Один persistent volume хранит приватный config/идентичность установки,
  SQLite runtime/bundle/F02 state, подтверждённые файлы событий и явно
  подготовленный synthetic sample. Другой сохраняет JetStream.
- Docker network internal, никаких опубликованных host ports, модельные ключи
  не передаются. Operator работает под UID/GID 65532, read-only root filesystem,
  приватный state volume и временный tmpfs для локальных bounded файлов.
  Секрет аутентификации **локального** брокера генерируется один раз для
  установки и хранится в новом закрытом каталоге оператора. Docker admin
  имеет доступ к контейнерам/переменным/томам; это не production secret manager.
- PostgreSQL и Temporal не запускаются просто для вида, пока не востребованы
  рабочим сервисом. Их фактические adapter/integration проверки остаются в
  изолированном прежнем Compose smoke. Не считать наличие брокера фактом
  исполнения исследовательской задачи.

## 1. Установка и состояние

Требуются Docker с Compose v2 и Linux/WSL shell. Примеры ниже используют
Python 3 на хосте лишь для чтения полученных JSON и UUID. Сетевые скачивания
выполняются **только явно** на этапе `install` (images и зависимости).
Runtime operator никогда автоматически не загружает образ или модель.

```sh
D="$HOME/.ares-stand-demo"           # этот каталог ещё не существует
sh scripts/stand.sh init "$D"        # только новая локальная identity/credential
sh scripts/stand.sh install "$D"     # pull/build
sh scripts/stand.sh start "$D"       # real local NATS health; no pull/build
sh scripts/stand.sh operator "$D" init --demo-policy --source synthetic.audit
sh scripts/stand.sh status "$D"
```

`--demo-policy` выбирается **явно**, только для небольшого демонстрационного
сценария. Это не производственные количественные ограничения. Для другой
установки нужны явные настройки `init` (см. `operator ... init --help`):
слой буфера, срок, backpressure/eviction, размер входа/события, batch,
общая вместимость metadata, число попыток и экспортов. Формат F05 и предел
JSON batch остаются проверяемыми границами реализации, даже если ресурсов
достаточно. `status` показывает реальную scope, source, имеющийся active pin
(или null), capacity, счётчики Runtime, срок/потери удержанного входа и
очередь control-plane. Проверка доступа к состоянию может выполнить
предусмотренную TTL-очистку. Broker health показывает готовность
JetStream, но не является готовностью отсутствующего API.

Сохраните приватный каталог D и оба связанных с project тома. Повторный
`init` не переписывает существующую установку. Не помещать D в каталог
репозитория, не пересылать `stand.env`, не публиковать Docker inspect
или содержимое томов. Права Docker admin и доверие локальному хосту —
предпосылки этого стенда.

## 2. Явно подготовить и активировать известный комплект

Встроенный sample создаёт **новые локальные файлы** известных синтетических
F05 assets в `/var/lib/ares/synthetic-sample`: KV и расширенный KV+JSON
комплекты, независимые controls и небольшой LF/UTF-8 вход. Это не обучение
правил на текущей записи и не вызов модели. Подготовка сохраняет UUID
доставки, SHA-256, точную scope/source и лимиты выбранного файла;
**не даёт согласия на обработку, не допускает и не активирует комплект.**

```sh
sh scripts/stand.sh sample-prepare "$D"
S=/var/lib/ares/synthetic-sample
B1=$(sh scripts/stand.sh operator "$D" admit-native \
  --rules "$S/rules-kv.json" --examples "$S/controls-kv.json" | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["bundle_id"])')
OP=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh operator "$D" activate-native \
  --bundle-id "$B1" --expected-bundle-id none --operation-id "$OP"
```

Это два разных действия. `admit-native` запускает настоящий независимый
Rust gate на 12 заранее заданных контрольных примерах KV-профиля; только
явный CAS activation выбирает новую рабочую версию. Публикация K01,
лицензирование и Exchange не следуют из допуска оператором готовых
локальных native assets.

## 3. Загрузить выбранный вход, увидеть работавшие и неработавшие записи

```sh
sh scripts/stand.sh sample-ingest "$D" --approve-local-processing
sh scripts/stand.sh operator "$D" collect --limit 32
sh scripts/stand.sh operator "$D" pending --after 0 --limit 32
sh scripts/stand.sh operator "$D" publish-outbox --demo-policy --limit 32
```

Sample содержит три синтетические строки. Первая KV известна, вторая JSON
неизвестна активному KV-комплекту, третья остаётся неподдерживаемой.
`outcomes` показывает `complete:1, unknown_format:2`, а `rows` —
отдельные observation ID, позиции, attempt, active bundle и статус доступности.
`collect` фиксирует возникшие отказы; `pending` отображает две реальные
записи `awaiting_plan` без выдуманной модели или запроса на неё.
`publish-outbox` проверяет локальный реальный JetStream с явно выбранной
demo-политикой retention; если новых F02 wire events нет, это честная
нулевая публикация (не подтверждение работы worker).

Для собственного **не клиентского** локального тестового LF/UTF-8 файла
поддержан отдельный ввод. Оператор явно выбирает ровно один файл, точную
scope/source и UUID доставки, размер, число строк и digest. Источник уже
должен иметь подходящий активный профиль; иначе вход блокируется и не
получает фиктивную интерпретацию. Ни исходный byte stream, ни путь на
хосте не передаются брокеру/модели.

```sh
SCOPE=$(sh scripts/stand.sh operator "$D" status | \
  python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["scope"]))')
FILE=/absolute/path/to/authorized-noncustomer-fixture.log
SHA=$(sha256sum -- "$FILE" | cut -d ' ' -f 1)
NBYTES=$(wc -c < "$FILE" | tr -d ' ')
NROWS=$(awk 'END {print NR}' "$FILE")
UPLOAD=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh ingest-local "$D" "$FILE" \
  --scope-json "$SCOPE" --source synthetic.audit --upload-id "$UPLOAD" \
  --sha256 "$SHA" --classification noncustomer_local_fixture \
  --max-file-bytes "$NBYTES" --max-rows "$NROWS" --approve-local-processing
```

Команда принимает только явные synthetic/noncustomer fixture
classifications. Оператор подтверждает происхождение; это не автоматическая
проверка персональных/клиентских данных. Лимиты выбранного файла должны
укладываться в текущий малый fixture-envelope (не более 128 записей, общий
байтовый предел следует из F05). Хостовый файл читается через stdin;
контейнер не монтирует произвольный хостовый каталог. Кратковременная
приватная копия в tmpfs удаляется после вызова, а при уничтожении одноразового
контейнера исчезает. Runtime сохраняет только предусмотренный bounded
buffer/metadata; полное событие освобождает RAW. Повтор того же файла с
**тем же UPLOAD и hash** использует исходную delivery identity.

## 4. Перезапустить и проверить отдельный ручной replay

```sh
sh scripts/stand.sh stop "$D"
sh scripts/stand.sh start "$D"
sh scripts/stand.sh status "$D"
sh scripts/stand.sh sample-ingest "$D" --approve-local-processing
```

Томы сохранились; исходный active bundle, scope и observation IDs должны
совпасть. Повтор sample ожидает три duplicate ACK и ноль новых наблюдений.
Никакого фона с неограниченными вызовами.

Далее оператор **сам предоставляет** заранее подготовленный expanded
комплект KV+JSON. Rust проверяет 26 независимых примеров, включая все
12 прежних. JSON-наблюдение из первоначального upload (position=1)
можно интерпретировать повторно после явной активации новой версии:

```sh
B2=$(sh scripts/stand.sh operator "$D" admit-native \
  --rules "$S/rules-expanded.json" --examples "$S/controls-expanded.json" \
  --previous-bundle-id "$B1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["bundle_id"])')
OP=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh operator "$D" activate-native \
  --bundle-id "$B2" --expected-bundle-id "$B1" --operation-id "$OP"
OBS='<observation_id из rows с position=1 первой загрузки>'
REPLAY=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh operator "$D" replay-native \
  --observation-id "$OBS" --expected-bundle-id "$B2" --operation-id "$REPLAY"
```

Ожидается `complete` с attempt=2 и тем же observation ID. Третья запись
остаётся неизвестной. `feedback_resolved:false` здесь существенен: ручной
native replay не подтверждает ни исследование K03/K04, ни K01 publication
binding. Только отдельный K06 proof разрешает соответствующий feedback.
Нельзя выдавать предоставленный собственником комплект за автоматическое
самообучение. Исходный буфер должен оставаться доступным; истёкший/утраченный
RAW не реконструируется.

## 5. Получить подтверждённый JSON

```sh
OUT=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh operator "$D" export --operation-id "$OUT"
sh scripts/stand.sh copy-export "$D" "$OUT" "$HOME/ares-sample-events.json"
sh scripts/stand.sh stop "$D"         # сохраняет оба persistent тома
```

В полном sample ожидается два complete events с разными точными bundle IDs
и interpretation revisions 1/2. Выдача неполной строки не допускается.
`read-export` сверяет существующий точный confirmed receipt и digest; он не
создаёт новую операцию и не переписывает файл внутри стенда. `copy-export`
публикует на хосте только уже подтверждённые bytes, в **новый** закрытый файл
атомарно без overwrite (Linux/WSL и локальный hard-link-capable filesystem).
Отдельная выдача rule package/контрольных примеров и разработка нативных
адаптеров SIEM — другие задачи. `ares_core.siem_handoff --demo` при выборе
MP SIEM/KUMA создаёт отдельный vendor-neutral handoff с явным
`blocked_vendor_verification`; это **не** нативное правило, импорт или
проверенная поддержка продукта заказчика.

## Проверка и следующие границы

- `tests/test_stand_ops.py`: локальный пользовательский CLI с настоящим Rust,
  новые процессы, исходный scope/active pin, exact approval, дедупликация,
  ручной replay, отказ подменённого файла и чтение подтверждённого output.
- `scripts/check-stand-launcher.sh`: локальный fake-Docker тест команд,
  приватной конфигурации, явной обработки/запрета overwrite и отсутствия
  удаляющего volume teardown. Это не контейнерная приёмка.
- `scripts/stand-ci.sh` и отдельный `stand-smoke.yml`: реальная Docker
  приёмка в **новой одноразовой** установке, с healthcheck NATS, запуском
  первого sample, подтверждённым повтором после stop/start, ручным replay,
  точным экспортом и очисткой *только* сгенерированного CI project.
  До успешного CI контейнерную проверку нельзя объявлять состоявшейся.

Локальный native Rust CLI и launcher contract проверяются независимо от
наличия Docker. В текущей рабочей среде Docker отсутствует; его real
Compose lifecycle дополнительно проверяет указанный CI. Нет утверждения
о production HA, TLS/IAM/KMS, хостовом API, автозапуске модели, непрерывном
worker, защищённом клиентском вводе или 1M EPS. Следующий слой — утверждённое
владельцем исследование на exact feedback/inputs с локальной policy,
провайдерским бюджетом, устойчивой F02 координацией и последующим K01/F07
gate/activation; не добавлять несуществующую автоматическую цепочку в
Compose ради видимости полной системы.
