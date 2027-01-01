# K15. Advisory Dream и утверждённые исследовательские сводки

Восстановленный после утраты временной рабочей копии V2 reference. Опыт
[MVP++ Parser Dream](https://github.com/antonbezkrovnyy/react-open-agent/blob/7e52eaaeb3da444666aa340cc1ec1df47d0bbebd/src/parser_agent/DREAM.md)
и [Normalization Dream](https://github.com/antonbezkrovnyy/react-open-agent/blob/7e52eaaeb3da444666aa340cc1ec1df47d0bbebd/src/normalization_agent/DREAM.md):
review отдельно от apply, baseline только по успешному review,
точные ссылки и независимая проверка. Код/правила MVP++ не перенесены.

K01 остаётся authority. Приватный SQLite sidecar с immutable docs,
review decisions CAS и idempotent operation receipts, отдельная
явная policy и scoped K01 role/domain. Scan deterministic, без модельных
слотов: exact published heads, duplicate structure (native id/version
не часть поведения), потенциальное selector intersection, typed field
contract conflict, stale dependency pin, отсутствие видимых consumers.
Последнее — **runtime_usage=unknown**, не основание удалить знание.
Скрытые heads, incomplete inventory, body/findings/report limits не
доказывают отсутствие конфликтов. Точные refs/watermark/evidence digest,
не RAW/ожидаемые результаты. Owner review separate; recommendation only
с актуальной review и inventory, обычный F03/K01 gate всё ещё обязателен.
Нет удаления, прямой публикации или активации.

Summary propose отдельная bounded approved text с exact research/evaluation
refs, release pins, явным audience. Owner явно проверяет точный digest и ACL,
approve/revoke append-only. Local lexical search возвращает только
действующую approval и текущую K01 ACL; historical pins default excluded.
`evidence_metadata` проверяет существование exact evidence и текущий ACL
без загрузки тела. Нет автоматической declassification, исходной истории,
RAW или provider. Связи не proof applicability.

Тесты: `PYTHONPATH=src:tests python -m unittest -v test_knowledge_maintenance test_knowledge_registry`.
Отдельный K16 добавляет worker/PG/F03 summary tools.
