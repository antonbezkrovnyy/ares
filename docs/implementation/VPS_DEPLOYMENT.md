# Развёртывание ARES V2 на VPS (инженерный стенд)

Рецепт для отдельного доверенного Linux VPS с SSH-доступом администратору.
Проверенная ревизия для этого рецепта: `f01a4a45c44be3f55b83751cf3299545e84b8d19`.
На этой ревизии [сборка Rust](https://github.com/antonbezkrovnyy/ares/actions/runs/53169513051)
и [приёмка постоянного стенда](https://github.com/antonbezkrovnyy/ares/actions/runs/53169513053)
успешны. Это одиночный локальный инженерный стенд, не production-кластер,
не непрерывный ingestion-worker и не публичный веб-сервис.

## 1. SSH и предпосылки

Подключитесь с компьютера с доступом к серверу:

```sh
ssh root@YOUR_SERVER
```

Пароль вводится только в интерактивном приглашении SSH. Не помещайте адрес
частной установки, пароли, токены и ключи в репозиторий или в команды,
которые остаются в истории. Для постоянной работы предпочтителен отдельный
административный SSH-ключ. Проверьте ОС и ресурсы VPS, свободное место и
наличие Docker. Установка предназначена для новой VM либо согласованного
выделенного хоста; не заменяйте работающие Docker/containerd и не удаляйте
чужие контейнеры или volumes.

```sh
cat /etc/os-release
uname -m
free -h
df -h /
docker compose version
```

Нужны Git, Python 3, Docker Engine и Compose v2. Если Docker с Compose уже
работает, пропустите его установку; на Debian/Ubuntu при отсутствии Git и
Python установите их через apt.

### Docker на чистом Ubuntu/Debian VPS

Только для поддерживаемого нового Ubuntu/Debian VPS без действующего Docker.
Для иных дистрибутивов или конфликтующих пакетов следуйте
[официальной инструкции Docker](https://docs.docker.com/engine/install/);
не удаляйте существующую инфраструктуру вслепую.

```sh
set -e
apt-get update
apt-get install -y ca-certificates curl git python3
. /etc/os-release
case "$ID" in ubuntu|debian) ;; *) echo 'Нужен Ubuntu или Debian'; exit 1;; esac
test -n "${VERSION_CODENAME:-}"
install -m 0755 -d /etc/apt/keyrings
curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' "$(dpkg --print-architecture)" "$ID" "$VERSION_CODENAME" > /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
docker compose version
```

## 2. Установка и запуск

Выполняется один раз для новой установки. Оба указанных пути должны
отсутствовать; при уже существующей установке не переинициализируйте её.

```sh
set -e
git clone https://github.com/antonbezkrovnyy/ares.git /opt/ares-v2
cd /opt/ares-v2
git checkout --detach f01a4a45c44be3f55b83751cf3299545e84b8d19

D=/var/lib/ares-demo
sh scripts/stand.sh init "$D"
sh scripts/stand.sh install "$D"
sh scripts/stand.sh start "$D"
sh scripts/stand.sh operator "$D" init --demo-policy --source synthetic.audit
sh scripts/stand.sh status "$D"
```

Скачивание и сборка образов выполняются явно на шаге `install`.
Скрипт создаёт изолированный Compose project, приватную конфигурацию
и отдельные постоянные тома. JetStream работает в закрытой сети Docker,
без опубликованных host-портов. Сохраняйте приватную директорию и оба тома.
Не публикуйте `stand.env`, полный Docker inspect или внутренние данные.

## 3. Пример известного и неизвестного формата

Только синтетические встроенные события. Здесь оператор предоставляет
готовые правила, а независимый Rust gate проверяет их на контрольных
примерах; это не автономное исследование модели.

```sh
cd /opt/ares-v2
D=/var/lib/ares-demo
S=/var/lib/ares/synthetic-sample
sh scripts/stand.sh sample-prepare "$D"
B1=$(sh scripts/stand.sh operator "$D" admit-native --rules "$S/rules-kv.json" --examples "$S/controls-kv.json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["bundle_id"])')
OP=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh operator "$D" activate-native --bundle-id "$B1" --expected-bundle-id none --operation-id "$OP"
sh scripts/stand.sh sample-ingest "$D" --approve-local-processing
sh scripts/stand.sh operator "$D" collect --limit 32
sh scripts/stand.sh operator "$D" pending --after 0 --limit 32
```

Ожидаемый первый результат: одно обработанное событие и два
`unknown_format`. После `collect` неизвестные записи видны в `pending`.
Здесь LLM не вызывается. Для проверки ручного расширения правила,
повтора на том же observation и точного экспорта JSON используйте
[полный сценарий локального стенда](LOCAL_STAND.md).

## 4. Состояние и повторный запуск

```sh
cd /opt/ares-v2
D=/var/lib/ares-demo
sh scripts/stand.sh status "$D"
sh scripts/stand.sh operator "$D" pending --after 0 --limit 32
sh scripts/stand.sh stop "$D"   # остановка с сохранением данных
sh scripts/stand.sh start "$D"
sh scripts/stand.sh status "$D"
```

Интерфейс текущей ревизии — CLI. Веб-панель будет отдельным проверяемым
компонентом; не открывайте произвольные порты и не выставляйте приватные
события/трассы в Интернет. Для удалённого доступа к будущей панели
используйте защищённый локальный bind и SSH-туннель или согласованный
TLS/IAM-периметр. Модельные ключи в этот Compose-стенд не передаются.

При диагностике передавайте только отредактированные, не содержащие секретов
результаты `status` и `pending`. См. [требования стенда](LOCAL_RUNTIME_STAND.md)
и [наблюдаемость](STAND_OBSERVABILITY.md).
