# 1C TechExpert AI

Помощник расследования технических проблем 1С. Он использует ИИ текущего чата, а локальные инструменты проверяют источники, считают показатели и сохраняют материалы расследования.

## Первый запуск

Нужен Python 3.11 или новее. Откройте навык `$techexpert` в агентном клиенте и опишите проблему. Когда доступ настроен, агент сам выбирает проверки, получает доступные сведения и сохраняет результаты. Готовый журнал можно приложить сразу. Для настройки постоянных подключений попросите агента открыть мастер или запустите `python techexpert.py init --cli`. После настройки продолжите в том же чате. Если клиент ещё не обнаружил навык, попросите агента прочитать его [точку входа](skills/techexpert/SKILL.md).

Для установки плагина Codex из распакованной поставки выполните:

```text
python techexpert.py doctor --check-plugin
codex plugin marketplace add .
codex plugin add 1c-techexpert-ai@1c-techexpert-local
```

В установленном плагине выберите навык `1c-techexpert-ai:techexpert`. Для отдельной проверки комплекта доступны команды:

```text
python techexpert.py readiness
python techexpert.py demo
```

Демо использует три синтетические отметки. Ожидается 4 минуты в очереди, 41 минута выполнения и 45 минут всего. Проверку на реальном ТЖ выполняют отдельно, с указанным интервалом и источниками. [Установка и первый запуск](skills/techexpert/references/first-run.md)

В настольном портале вкладка «Подключения» открывает мастер и список сохранённых баз. На соседних вкладках доступны план и хронология замеров текущего расследования и поиск по базе знаний. Полный автономный справочник из локального ZIP подключается к этому же окну. [Открытие портала](skills/techexpert/references/first-run.md)

При недоступном браузере агент может настроить источники сохранённого расследования через CLI и продолжить работу в том же чате. [Настройка через CLI](skills/techexpert/references/first-run.md#настройка-из-чата-без-браузера)

## Проверенные возможности

| Задача | Проверенный профиль и руководство |
| --- | --- |
| Подключить источники | Готовые журналы можно добавить без выбора ИБ. Терминальный мастер фильтрует списки стартера и RAS и сохраняет общие подключения участников обмена. [Настройка](skills/setup-and-access/SKILL.md) |
| Разобрать ТЖ и ЖР | Текстовый ТЖ 8.3.27.1989, часовой текстовый ТЖ Windows rphost 8.3.27.2074, LGF/LGP файловой 8.3.27.1989 и Windows-сервера 8.3.27.2074, отдельный профиль чтения LGD. [ТЖ](skills/tech-log/SKILL.md) · [ЖР](skills/event-log/SKILL.md) |
| Сверить серверные данные | Операции чтения RAC, SQL Server 2019 и 2022, PostgreSQL. [RAC](skills/rac/SKILL.md) · [SQL Server](skills/sql-server/SKILL.md) · [PostgreSQL](skills/postgresql/SKILL.md) |
| Измерить или проверить исправление | Метрики Windows/Linux, APDEX и сравнение сохранённых эпизодов. Пресет сбора — 5 минут с шагом 1 секунда, оба значения можно изменить. [Метрики ОС](skills/os-metrics/SKILL.md) · [Проверка исправления](skills/verify-improvement/SKILL.md) |
| Проверить исходники и клиентскую задержку | Исходники из каталога или Git. Testpilot измеряет открытие карточки, читает доступные открытые формы и импортирует отметки готовности по выбранным формам. [Исходники](skills/onec-source/SKILL.md) · [Клиентская диагностика](skills/client-ui-performance/SKILL.md) |

Для файловой базы мастер предлагает применимые источники. Подключения к СУБД и RAC появляются у серверных баз. Настроенный адрес, результат проверки доступа и пригодность записей для конкретного инцидента проверяются отдельно.

Профиль и доказательства сохраняются в частном хранилище на компьютере, где работают инструменты. Адрес каждого источника задаётся отдельно. В Git входят проверенные примеры, навыки и авторские карточки знаний. Правила доступа и обезличивания описаны в [инструкции по работе с материалами](skills/report-and-evidence/SKILL.md).

## Обратная связь

Сообщите об ошибке, предложите улучшение или отправьте обезличенный кейс через форму проекта. Статус рассмотрения и ссылка на решение доступны в том же Issue. Общие вопросы можно обсудить в Discussions. [Формы обратной связи](https://github.com/hawkxtreme/1c-techexpert-ai/issues/new/choose) · [Discussions](https://github.com/hawkxtreme/1c-techexpert-ai/discussions)

## Разработка

`AGENTS.md` описывает правила работы с кодом и данными. В Git checkout файл `docs/requirements.md` фиксирует согласованные требования, а `docs/dev-windows.md` содержит порядок переноса на Windows Dev и готовый тестовый промпт.

```text
python -m unittest discover -s tests -v
python scripts/generate_bundle_manifest.py
python scripts/package_plugin.py ../1c-techexpert-ai-local.zip
```

Команда упаковки выполняется из checkout и ждёт новый путь для ZIP. Схемы и границы операций возвращает `python techexpert.py capabilities`. [CLI](skills/techexpert/references/local-cli.md) · [MCP](skills/techexpert/references/mcp.md) · [Сохранённые операции](skills/techexpert/references/operations.md)

## База знаний

[Автономная библиотека](docs/knowledge-library.html) · [Оглавление](knowledge/README.md)

<!-- knowledge-catalog:start -->

**Статей в каталоге — 328.** Разверните интересующую тему или откройте [полное оглавление](knowledge/README.md).

<details>
<summary>Формы, отчёты и поиск · 13</summary>

- [В отчёте у сотрудника пропала часть документов](knowledge/methods/report-rights-scope.md)
- [Документ записан быстро, а интерфейс ещё занят](knowledge/methods/client-refresh.md)
- [Документы отсортировались в непривычном порядке по видимому названию](knowledge/methods/engineering-sort-reference.md)
- [Каждое нажатие «Сформировать» добавляет ещё одну копию отчёта](knowledge/cases/engineering-dcs-duplicate-on-refresh.md)
- [Команда или поле появляется для одной организации и исчезает для другой](knowledge/methods/platform-functional-option.md)
- [Медленно открывается карточка или список](knowledge/playbooks/slow-form-opening.md)
- [Открытие первой вкладки ждало список со второй](knowledge/cases/hidden-list-opening.md)
- [Подбор тормозит только тогда, когда не выбрана группа товаров](knowledge/methods/engineering-hierarchy-empty.md)
- [Поиск по базе не находит недавно добавленный документ](knowledge/methods/fulltext-missing-record.md)
- [Поиск по назначению платежа ускорился, но иногда пропускает нужный платёж](knowledge/cases/prod-substring-search-correctness.md)
- [После переименования пользователя пропали его настройки, а на другом узле они отличаются](knowledge/methods/platform-personal-settings.md)
- [Список показывает несколько десятков документов, но долго готовит первую страницу](knowledge/cases/engineering-distinct-list-page.md)
- [Та же кнопка 1С в филиале медленнее, хотя сервер быстро отвечает на каждый вызов](knowledge/methods/engineering-remote-round-trips.md)

</details>

<details>
<summary>Запросы и измерение производительности · 18</summary>

- [APDEX: порог, ошибки и полнота измерений](knowledge/methods/apdex.md)
- [SQL Server сообщает об исчезновении #tt1. Как связать 1088 с операцией 1С](knowledge/cases/remedial-sql-local-temp-scope.md)
- [«СрезПоследних» возвращает десятки строк, а запрос читает многолетний регистр](knowledge/cases/prod-slice-rows-before-filter.md)
- [Балл сервера вырос, а расчёт себестоимости быстрее не стал](knowledge/cases/fieldbench-case-close-period.md)
- [Включили итоги регистра цен, а цена на дату документа всё ещё ищется долго](knowledge/methods/engineering-slice-totals-date.md)
- [На более мощном сервере 1С:ERP дольше решает СЛАУ при расчёте себестоимости](knowledge/cases/infra-erp-runtime-memmove.md)
- [Один запрос выбирает разные договоры на рабочей базе и на копии](knowledge/methods/first-row-order.md)
- [Перемещение или корректировка долго подбирает назначение только для части документов](knowledge/cases/engineering-join-selectivity.md)
- [Повторные однотипные запросы: как проверить эффект пакетирования](knowledge/methods/query-batching.md)
- [Под одной и той же ролью список то открывается сразу, то ждёт минуту](knowledge/cases/prod-rls-plan-reads.md)
- [После добавления колонки часов расчётный отчёт резко замедлился](knowledge/methods/engineering-schedule-data.md)
- [После обновления тот же отчёт или операция стали медленнее](knowledge/playbooks/operation-slower-after-update.md)
- [При росте числа пользователей вся база замирает. Как отличить конкуренцию внутри PostgreSQL от очереди за документом](knowledge/cases/prod-load-lockmanager.md)
- [Пустой отчёт ERP формируется сорок минут и расходует память](knowledge/cases/engineering-dcs-group-filter.md)
- [Расчёт себестоимости часами стоит на одном этапе. Как найти дорогое соединение временных таблиц](knowledge/cases/prod-cost-temp-index.md)
- [Списки под рабочей ролью замедляются после смены организации](knowledge/methods/engineering-rls-parameter-churn.md)
- [Среднее проведение ускорилось, а жалобы бухгалтеров остались](knowledge/cases/fieldbench-case-apdex-complaint.md)
- [Условия запроса и индекс: проверять план и цену изменения](knowledge/methods/query-index.md)

</details>

<details>
<summary>Проведение, запись и блокировки 1С · 14</summary>

- [1С перестала выдавать уникальные номера счетам-фактурам на аванс](knowledge/cases/engineering-invoice-series.md)
- [В журнале есть запись, но документ не изменился](knowledge/methods/event-log-rollback.md)
- [Два пользователя одновременно проводят документы, один получает ошибку](knowledge/methods/concurrent-posting.md)
- [Запись документа замедляется, когда растут две его табличные части](knowledge/methods/engineering-sequence-cardinality.md)
- [Нумерация документов стала конфликтовать после смены префикса организации](knowledge/methods/platform-number-prefix.md)
- [Обработка удаляет через одну строку из табличной части](knowledge/methods/collection-skips.md)
- [Пересчёт итогов за месяц удерживает регистр, а фоновые задания завершаются по тайм-ауту](knowledge/cases/prod-totals-recalc-window.md)
- [Появилось предупреждение, но документ всё равно записался](knowledge/methods/lost-cancel.md)
- [При обновлении ERP удаление расчётного документа блокирует регистр очереди CRM](knowledge/cases/observed-crm-leading-dimensions.md)
- [При сохранении 1С сообщает, что данные объекта изменены](knowledge/methods/object-version-conflict.md)
- [При чтении документа 1С сообщает о параллельном изменении другим сеансом](knowledge/cases/observed-object-read-version.md)
- [Проведение занимает три минуты, а SQL-запросы внутри вызова короткие](knowledge/cases/observed-posting-pause.md)
- [Проведения разных документов одной организации выстраиваются в очередь](knowledge/methods/engineering-sequence-boundary.md)
- [Складской документ ждёт проведения, пока другой сеанс читает строки по составным ссылкам](knowledge/cases/prod-posting-composite-filter.md)

</details>

<details>
<summary>Регистры, остатки и расчёт итогов · 9</summary>

- [В таблице движений строки есть, а остатки и обороты их не учитывают](knowledge/methods/platform-inactive-register.md)
- [Время в документе и месяц закрытия зависят от часового пояса рабочего места](knowledge/methods/platform-session-time-zone.md)
- [Из отчёта пропали товары без остатка](knowledge/methods/missing-row-or-zero.md)
- [Куда исчезла цена после переноса отбора в СрезПоследних](knowledge/methods/slice-source.md)
- [Обороты в расшифровке верны, а остатки внезапно складываются](knowledge/cases/engineering-dcs-balance-drill.md)
- [Остаток сразу после документа не совпадает с остатком «на ту же секунду»](knowledge/methods/engineering-register-time.md)
- [Строки отчёта показывают верную рентабельность, а процент по группе неверен](knowledge/methods/engineering-margin-total.md)
- [Строки регистра верны, но итог начального или конечного остатка в отчёте СКД неверен](knowledge/methods/platform-dcs-balance.md)
- [Файловая ЗУП не выгружается в .dt: как проверить имя отсутствующей внутренней таблицы](knowledge/cases/remedial-file-dt-missing-table.md)

</details>

<details>
<summary>Регламентные и фоновые задания · 12</summary>

- [UUID известен, но фоновое задание не находится в другом сеансе](knowledge/methods/job-hidden-area.md)
- [Границы времени SC-01](knowledge/cases/SC01-time-boundaries.md)
- [Загрузка Excel из 1С проходит вручную и зависает в регламентном задании](knowledge/methods/infra-excel-unattended.md)
- [Закрытие месяца прерывается ночью, хотя сотрудник не нажимал «Отмена»](knowledge/cases/engineering-job-cancel-form.md)
- [Каждую минуту проседает сразу много малонагруженных баз на одном сервере](knowledge/cases/infra-fulltext-jobs-many-bases.md)
- [Начало и завершение фонового задания](knowledge/cases/SC01-job-lifecycle.md)
- [Обмен перестал разбирать очередь и сообщает, что не хватает памяти для результата запроса](knowledge/cases/prod-queue-result-memory.md)
- [Обработка ждёт внешний сервис и занимает рабочий сеанс](knowledge/methods/external-wait.md)
- [Повторные обращения при загрузке заказов](knowledge/cases/SC01-order-load.md)
- [Порядок расследования медленного фонового задания](knowledge/playbooks/slow-background-job.md)
- [Регламентное задание ночью не запустилось вовремя](knowledge/methods/passive-base-job-schedule.md)
- [Фоновый обмен не видит диск Z:, хотя администратор открывает его в Проводнике](knowledge/methods/infra-service-drive.md)

</details>

<details>
<summary>Подключение и кластер 1С · 11</summary>

- [rphost сменился. Как узнать, сохранился ли дамп именно этого сбоя](knowledge/methods/infra-crash-dump-history.md)
- [База, созданная через pgAdmin, отклоняется, а созданная через 1С открывается](knowledge/methods/platform-register-existing-db.md)
- [Готовность сервера: процесс запущен, приложение может быть недоступно](knowledge/methods/server-readiness.md)
- [Действующие пользователи работают, новый вход в 1С запрещён на время обслуживания](knowledge/methods/platform-session-start-lock.md)
- [Из офиса база открывается, через VPN тонкий клиент теряет сервер](knowledge/methods/cluster-client-second-address.md)
- [Кластер виден администратору, а пользователь не может открыть базу](knowledge/methods/ras-identity.md)
- [Один rmngr обслуживает много сервисов. Как сузить причину роста без перезапуска](knowledge/cases/infra-manager-service-growth.md)
- [После обслуживания виртуальной машины сервер 1С перестал видеть программную лицензию](knowledge/methods/infra-vm-license-change.md)
- [После переноса работ один узел кластера занят, другой простаивает](knowledge/methods/cluster-work-placement.md)
- [Рабочий процесс rphost перезапустился, у пользователей оборвалась операция](knowledge/methods/rphost-memory-restart.md)
- [Сотрудники вышли из базы, а сервер стал отвечать медленнее](knowledge/cases/fieldbench-case-idle-copies.md)

</details>

<details>
<summary>Конфигурация и эксплуатация платформы · 45</summary>

- [PostgreSQL прервал проведение. Истёк срок ожидания блокировки, всей команды или запрошен NOWAIT?](knowledge/methods/prod-pg-timeout-layer.md)
- [SQL Server вернул 1222 или приложение отменило долгий запрос?](knowledge/methods/prod-mssql-timeout-layer.md)
- [База ERP занимает втрое меньше места, а общий APDEX почти не меняется](knowledge/cases/pg-pilots-tantor-erp-compression.md)
- [В обмене УТ с БП исчезает поступление по ордерной схеме](knowledge/cases/archive-1c-20012915.md)
- [В отчёте исчезли строки соседнего периода после изменения совместимости](knowledge/methods/v8change-dcs-period-group.md)
- [Внешняя компонента работает в клиенте Windows и перестала подключаться в задании на Linux](knowledge/methods/infra-native-addin.md)
- [Во время просмотра журнала регистрации замедляются посторонние операции 1С](knowledge/cases/production-peer-sqlite-event-log-reader-stall.md)
- [Выбранное подразделение исчезает после смены банковского счёта](knowledge/cases/archive-1c-10103911.md)
- [Выгрузка на одну кассу блокирует настройку меню для другой](knowledge/cases/rarus-menu-change-registration.md)
- [Две записи о старте сеанса выглядят как повторный запуск фонового задания](knowledge/cases/archive-1c-10100488.md)
- [ДиректБанк получает выписку по одному банку, а общий запрос по нескольким оставляет пропуск](knowledge/cases/led-bank-statements.md)
- [Дорогой SQL найден. Какая операция и участок конфигурации 1С его действительно вызвали?](knowledge/methods/prod-sql-to-1c-context.md)
- [Заказы работают после переноса ЕУС, но закрытие месяца не укладывается в срок](knowledge/cases/pg-pilots-rao-pg-scenarios.md)
- [Закрытие месяца стало на несколько часов дольше из-за соединения по повторяющимся аналитикам](knowledge/cases/rarus-cost-join-grain.md)
- [Заполнение таблицы значений тормозит при записи в индексированную колонку](knowledge/cases/gilev-value-table-index-assignment.md)
- [Из физической копии PostgreSQL нужно вернуть одну информационную базу](knowledge/cases/pg-pilots-avito-restore-scope.md)
- [История объекта не показывает значение, присвоенное в обработчике записи](knowledge/methods/v8change-history-onwrite.md)
- [Кадровик не может записать сотрудника, которого загрузили обменом](knowledge/cases/rarus-zup-import-access.md)
- [Кадровик получает отказ при открытии отдельной карточки физлица](knowledge/cases/archive-1c-10102307.md)
- [Колонку убрали с экрана, а динамический список по-прежнему долго открывается](knowledge/cases/gilev-hidden-list-column.md)
- [Контейнер получен, но 1С считает формат входящего сообщения неподдерживаемым](knowledge/cases/led-container-format.md)
- [Миграция Документооборота остаётся с одним рабочим потоком при очереди входных файлов](knowledge/cases/rarus-do-migration-stamps.md)
- [Не создаётся начальный образ РИБ при переносе последовательностей](knowledge/cases/archive-1c-10123683.md)
- [Новые подключения 1С ждут, а количество рабочих процессов перестаёт расти](knowledge/cases/production-peer-rphost-worker-port-capacity.md)
- [Новый пользователь не может войти в 1С, пока на терминальном сервере не закроется другой тонкий клиент](knowledge/cases/gilev-terminal-thin-client-listeners.md)
- [Ночью 20 тысяч документов не успевают перепровестись до начала рабочего дня](knowledge/cases/rarus-reposting-order.md)
- [Обновление копии SQL Server завершилось ошибкой, но часть отчётов показывает свежие данные](knowledge/methods/v8change-sql-copy-partial.md)
- [Обновление структуры по-прежнему требует монопольного доступа после перехода на 8.5.4](knowledge/methods/v8change-dynamic-restruct.md)
- [Один запрос с РАЗНОСТЬДАТ возвращает разные значения в файловой базе и PostgreSQL](knowledge/cases/archive-1c-20016468.md)
- [Одинаковые строки товаров меняют результат выгрузки из УТ в БП](knowledge/cases/archive-1c-20007317.md)
- [Одна и та же страница то сохраняется сразу, то задерживает пользователя на минуту](knowledge/cases/rarus-form-reindex.md)
- [Отчёт по копии перестал видеть таблицы, принадлежащие расширению](knowledge/methods/v8change-copy-extension-tables.md)
- [Пакетная выгрузка в PDF на Linux теряет файл, хотя документы открываются по одному](knowledge/cases/led-pdf-case.md)
- [Первое построение полнотекстового индекса долго не заканчивается](knowledge/cases/archive-1c-10115868.md)
- [Первый сотрудник ждёт входа, а следующий открывает ту же базу быстро](knowledge/methods/v8change-cold-first-session.md)
- [После включения нового режима строковый отбор убрал целую группу записей отчёта](knowledge/methods/v8change-dcs-union-filter.md)
- [После восстановления варианта отчёта пропал сохранённый отбор](knowledge/methods/v8change-dcs-restored-filter.md)
- [После изменения настройки старое значение возвращается только в части сеансов](knowledge/methods/engineering-session-cache.md)
- [После обновления два сеанса сотрудника стали отображаться в счётчике отдельно](knowledge/methods/v8change-resource-per-call.md)
- [После обновления обработчик получает из очереди только первую порцию](knowledge/methods/v8change-channel-page-limit.md)
- [Сервис интеграции не запускается после переноса базы на автономный сервер](knowledge/methods/v8change-standalone-integration.md)
- [Стенд выдержал сеансы. Как проверить, выполняет ли 1С рабочие операции в требуемом темпе?](knowledge/methods/prod-testcenter-profile.md)
- [Счётчики обмена с сервером показывают ноль во время работы](knowledge/cases/archive-1c-10122397.md)
- [Трёхбуквенный запрос в глобальном поиске перестал находить длинные слова](knowledge/methods/v8change-short-global-search.md)
- [Файловая база перестала открываться после сбоя](knowledge/methods/file-infobase-integrity.md)

</details>

<details>
<summary>Обновление, расширения и разработка · 6</summary>

- [ЖР и состав расширений в момент клиентского замера](knowledge/methods/session-extension-state.md)
- [После обновления исчезла доработка, хотя расширение осталось в списке](knowledge/methods/platform-extension-applicability.md)
- [После обновления коллега видит новую команду, а в моём окне всё по-старому](knowledge/methods/platform-dynamic-session.md)
- [После переименования роли или подсистемы исчезли назначения и варианты отчётов](knowledge/methods/platform-renamed-role.md)
- [После перехода через несколько релизов старый реквизит оказался пустым](knowledge/methods/platform-migration-field.md)
- [Фоновое обновление долго шло при работающих пользователях и остановилось перед завершением](knowledge/methods/platform-background-final.md)

</details>

<details>
<summary>Обмен и веб-сервисы · 36</summary>

- [1С отклоняет обновление заказа из внешнего сервиса с кодом 412](knowledge/methods/webapp-version-412.md)
- [1С-ЭДО подписывает на рабочем месте, а сервер не находит сертификат](knowledge/methods/webapp-edo-service-account.md)
- [В 1С 7.7 после обмена документы видны в отчёте по регистрам, но исчезли из журнала](knowledge/cases/legacy-urb-journal.md)
- [В 1С счет отмечен отправленным, но покупатель не получил письмо](knowledge/methods/webapp-mail-delivery.md)
- [В XML УПД несколько кодов упаковок, а обработка видит только первый](knowledge/cases/exch-markings-choice.md)
- [В выгрузке OData повторяются товары, хотя в справочнике у каждого своя ссылка](knowledge/methods/webapp-page-duplicates.md)
- [В двух базах совпадает последнее состояние документа, а одно из его промежуточных изменений пропало](knowledge/cases/exch-missing-revisions.md)
- [В тесте двух баз проходит только половина документов, хотя обмен их доставляет](knowledge/cases/observed-test-exchange-ready.md)
- [В филиале движения есть, а реквизит документа в отчёте пустой](knowledge/methods/platform-recorder-reference.md)
- [Витрина получает скидку, но теряет товары в конце списка](knowledge/cases/exch-discount-boundary.md)
- [Внешний отчёт показывает GUID контрагента вместо его наименования](knowledge/methods/webapp-related-label.md)
- [Документ изменили, но он не появился во второй базе](knowledge/methods/exchange-missing-change.md)
- [Заказ загрузился через OData, но движения документа не появились](knowledge/methods/webapp-not-posted.md)
- [Извещёние подписано регламентной обработкой, но к нему не приложена доверенность](knowledge/cases/exch-receipt-poa.md)
- [Изменения отправлены, а обмен продолжает ждать подтверждение](knowledge/methods/exchange-missing-ack.md)
- [Интеграция исправила количество в одной строке, а соседние строки документа пропали](knowledge/methods/webapp-table-patch.md)
- [Обмен передает скидки быстро, но часами готовит список товаров внутри 1С](knowledge/cases/exch-discount-preparation.md)
- [Операция Диадока остается в ожидании, хотя в кабинете документ уже изменился](knowledge/cases/exch-async-effect.md)
- [Отбор OData по ссылке на документ возвращает пустой список](knowledge/methods/webapp-union-filter.md)
- [Отчёт переработчика дошёл из УНФ в бухгалтерию с пустыми услугами](knowledge/cases/observed-unf-service-lines.md)
- [По одному документу все быстро, а параллельная загрузка входящих документов Диадока занимает минуты](knowledge/cases/exch-binary-fetch-waits.md)
- [После изменения одного поля валюты через OData исчезло полное наименование](knowledge/cases/webapp-partial-put.md)
- [После обновления исчезло вложение ЭДО из списка файлов](knowledge/methods/ssl-hidden-file.md)
- [После обновления узел РИБ не находит предопределённый элемент](knowledge/methods/platform-predefined-rib.md)
- [После перевода 1С на Linux обмен завершается, но файл не доходит в общую папку](knowledge/cases/infra-exchange-mount.md)
- [При выгрузке в РИБ документы проводятся медленнее. Кто держит таблицу регистрации изменений](knowledge/cases/prod-rib-change-registration-lock.md)
- [При одновременных массовых операциях выписка создает дубли документов и резко растет число фоновых заданий](knowledge/cases/exch-duplicate-bank-jobs.md)
- [При отправке заказа истекло время ожидания. Успел ли он записаться?](knowledge/methods/http-write-timeout.md)
- [Публикация OData открывается, а нужного справочника в ней нет](knowledge/methods/webapp-missing-resource.md)
- [Рабочий процесс кластера перезапускается несколько раз за день во время фонового обмена извещёниями](knowledge/cases/exch-rphost-receipts.md)
- [Сайт не успевает принять товары, но часы уходят ещё до передачи XML](knowledge/cases/observed-xml-export-stages.md)
- [Сервис принял загрузку с ответом 202, а документы не появились](knowledge/methods/http-async-import.md)
- [Узкая выгрузка по организации работает, а общая отвечает 401](knowledge/methods/webapp-odata-rights.md)
- [УПД попадает на подпись, соседний PDF в том же пакете пропускается](knowledge/cases/exch-pdf-sign-selection.md)
- [Форма 1С:УХ медленно готовит список платежей ещё до отправки в банк](knowledge/cases/exch-bank-list.md)
- [Шина показывает короткую очередь, а документы в базе-получателе отстают на день](knowledge/cases/infra-bus-accepted-backlog.md)

</details>

<details>
<summary>Веб-клиент и публикация базы · 8</summary>

- [1С видит сертификат, но в браузере не удаётся подписать документ](knowledge/methods/webapp-crypto-local.md)
- [HTTP-сервис 1С перестал отвечать на привычный адрес](knowledge/methods/http-publication-route.md)
- [База через браузер повторно просит вход или сообщает об отказе](knowledge/methods/web-publication-auth.md)
- [Браузер каждый раз предлагает выбрать файл, хотя путь уже указан в 1С](knowledge/methods/webapp-browser-file-dialog.md)
- [В печатной форме из веб-клиента пропал логотип](knowledge/cases/webapp-print-logo.md)
- [В тонком клиенте импорт работает, а из браузера читает пустой файл](knowledge/methods/webapp-upload-race.md)
- [Пока коллега формирует отчёт, страницы файловой базы в браузере ждут](knowledge/methods/webapp-file-web-queue.md)
- [После обновления платформы база открывается напрямую, но не через веб-публикацию](knowledge/methods/webapp-publication-build.md)

</details>

<details>
<summary>Удалённые рабочие места и 1С:Линк · 6</summary>

- [RDP переподключился во время проведения. Как восстановить историю сеанса](knowledge/methods/infra-rdp-reconnect.md)
- [В офисе база открывается, а удалённым пользователям недоступны все базы 1С:Линк](knowledge/methods/infra-link-tunnel.md)
- [В удалённой 1С ввод букв отстаёт, а отчёт на сервере выполняется быстро](knowledge/methods/infra-rdp-input-delay.md)
- [Из терминальной 1С пропал локальный принтер, хотя диск компьютера виден](knowledge/methods/infra-rdp-print-queue.md)
- [Только у одного сотрудника вход в разные базы через RDP занимает минуты](knowledge/cases/infra-rdp-printer-login.md)
- [Файловая база через Линк открывается, а соседняя серверная требует клиентскую лицензию](knowledge/methods/infra-link-license.md)

</details>

<details>
<summary>Печать, файлы и торговое оборудование · 6</summary>

- [PDF с сервера Linux теряет шрифт или меняет переносы, а с клиента выглядит правильно](knowledge/methods/infra-pdf-linux-font.md)
- [Запрос закончился быстро, а строки печатной формы ещё долго выводятся](knowledge/cases/engineering-report-presentation.md)
- [Сканер в удалённом окне меняет форму вместо добавления товара](knowledge/methods/scanner-rdp.md)
- [Сканер правильно читает цифры, но искажает кириллицу](knowledge/methods/scanner-cyrillic.md)
- [Табличный документ помещается на экране, но печать уходит на лишнюю страницу](knowledge/methods/platform-print-layout.md)
- [Файл выбрали в форме, но при следующей операции вложение уже недоступно](knowledge/methods/platform-temp-attachment.md)

</details>

<details>
<summary>Технологический журнал и журнал регистрации · 15</summary>

- [CALL и SCALL — где проходит время удалённого вызова](knowledge/events/tj-remote-call.md)
- [DBMSSQL, DBPOSTGRS и DBV8DBENG — выполнение операций СУБД](knowledge/events/tj-db-engine.md)
- [EXCP и EXCPCNTX — исключение и его контекст](knowledge/events/tj-excp.md)
- [SDBL — обращения к модели данных 1С](knowledge/events/tj-sdbl.md)
- [SESN — события сеанса 1С](knowledge/events/tj-sesn.md)
- [TDEADLOCK — взаимоблокировка управляемых транзакций](knowledge/events/tj-tdeadlock.md)
- [TLOCK — управляемая блокировка при проведении документа](knowledge/events/tj-tlock.md)
- [TTIMEOUT — истекло время ожидания блокировки](knowledge/events/tj-ttimeout.md)
- [Границы нативного ТЖ SC-01](knowledge/cases/SC01-native-tj-boundaries.md)
- [Журнал регистрации открывается медленно, в техжурнале много EVENTLOG](knowledge/methods/tj-eventlog-index.md)
- [За время инцидента в технологическом журнале нет записей](knowledge/events/tj-missing-window.md)
- [Нативный журнал регистрации: состав и полнота снимка](knowledge/methods/jr-readiness.md)
- [Новые документы перестали находиться, хотя обновление индекса запускается](knowledge/methods/tj-ftext-job-limit.md)
- [Номенклатура долго подбирается по первым буквам](knowledge/methods/tj-input-latency.md)
- [Получение журналов по SFTP](knowledge/methods/remote-journal.md)

</details>

<details>
<summary>PostgreSQL и Postgres Pro · 29</summary>

- [PostgreSQL предупреждает об исчерпании идентификаторов транзакций](knowledge/methods/dbops-pg-xid-wrap.md)
- [PostgreSQL прерывает отчёт на реплике, хотя на основном сервере он проходит](knowledge/methods/postgresql-standby-conflict.md)
- [PostgreSQL сообщил об ошибке контрольной суммы, но обычное чтение снова работает](knowledge/methods/dbops-pg-checksum-scope.md)
- [В PostgreSQL виден чужой сеанс, но его запрос пуст](knowledge/methods/postgresql-visibility.md)
- [В верхних строках статистики PostgreSQL постоянно находится FASTTRUNCATE](knowledge/cases/dbops-pg-fasttruncate.md)
- [В каталоге pg_probackup последняя копия помечена ORPHAN](knowledge/methods/dbops-pg-probackup-chain.md)
- [Во время внешней обработки из фонового задания 1С множатся открытые транзакции PostgreSQL](knowledge/cases/production-peer-pg-background-external-work-in-transaction.md)
- [Вчера отчёт шёл шесть часов, сегодня три минуты. Что проверить по статистике PostgreSQL](knowledge/cases/prod-report-analyze-date.md)
- [Данные загрузились в новую секцию, план отчёта всё ещё оценивает старое распределение](knowledge/methods/dbops-pg-partition-parent.md)
- [Диск загружен во время отчёта. Как найти его временные файлы в PostgreSQL](knowledge/methods/postgresql-temp-files.md)
- [Долгая стадия пакетного запроса использует заполненную временную таблицу](knowledge/methods/dbops-pg-temporary-statistics.md)
- [Каталог pg_wal растёт, хотя резервная реплика выключена](knowledge/methods/dbops-pg-slot-wal.md)
- [Копия PostgreSQL есть, восстановление к часу инцидента остановилось на сегменте WAL](knowledge/methods/dbops-pg-pitr-gap.md)
- [На основной базе запись уже видна, при чтении с реплики она появляется позже](knowledge/methods/dbops-pg-replay-lag.md)
- [Новые чтения и записи в PostgreSQL встали в очередь](knowledge/methods/postgresql-lock-chain.md)
- [Одно из двух параллельных проведений откатывается. Что говорит SQLSTATE](knowledge/methods/postgresql-transaction-abort.md)
- [Отчёт по небольшому списку товаров агрегирует обороты почти всего регистра](knowledge/cases/dbops-pg-virtual-turnovers.md)
- [Отчёт тормозил вчера. Какие следы остались в PostgreSQL](knowledge/methods/postgresql-history.md)
- [Первый запуск или перенос ИБ упирается в несовпадение локали PostgreSQL](knowledge/methods/dbops-pgpro-locale-initialization.md)
- [Поиск одной ссылки читает миллионы строк. Стоит ли распараллеливать запрос](knowledge/cases/prod-query-parallel-workers.md)
- [После восстановления дампа недоступны объекты или отсутствует владелец базы](knowledge/methods/dbops-pg-dump-globals.md)
- [После миграции медленно меняется отбор в динамическом списке регистра](knowledge/cases/dbops-pg-register-filter.md)
- [После обновления ОС PostgreSQL предупреждает о версии правил сортировки](knowledge/methods/dbops-pg-collation-drift.md)
- [После отказа архивного хранилища растёт локальный каталог WAL](knowledge/methods/dbops-pg-archive-failure.md)
- [После переноса базы открытие замедлилось, а ibcmd сообщил об успехе](knowledge/cases/dbops-pg-migration-index-inventory.md)
- [После пересменки новые пользователи не могут войти в PostgreSQL, а текущие работают](knowledge/methods/postgresql-connection-slots.md)
- [После сообщения о резервном копировании в хранилище отсутствует свежий дамп](knowledge/cases/dbops-pg-backup-job-no-object.md)
- [Удалили старые данные регистра, а размер файла PostgreSQL почти не уменьшился](knowledge/methods/dbops-pg-vacuum-disk.md)
- [Фоновые задания закончились, а память PostgreSQL на сервере 1С не освободилась](knowledge/cases/prod-idle-backends-memory.md)

</details>

<details>
<summary>Microsoft SQL Server · 20</summary>

- [Дифференциальная копия SQL Server не накладывается на восстановленную полную](knowledge/methods/dbops-ms-diff-base.md)
- [Документ ждёт проведения, пока другой сеанс удерживает блокировку SQL Server](knowledge/methods/sqlserver-blocking-chain.md)
- [Задание резервного копирования SQL Server зелёное, но можно ли вернуть рабочую ИБ?](knowledge/methods/dbops-ms-backup-restore-proof.md)
- [Зашифрованная база SQL восстанавливается на старом экземпляре, на новом нет](knowledge/methods/dbops-ms-tde-restore.md)
- [Канал между сервером 1С и SQL свободен, но серия коротких вызовов занимает слишком долго](knowledge/cases/production-peer-app-sql-sequential-roundtrip.md)
- [Несколько операций 1С замирают в момент роста файла журнала tempdb](knowledge/cases/production-peer-tempdb-log-growth-pause.md)
- [Операция 1С завершилась, но журнал SQL Server зафиксировал повтор чтения 825](knowledge/methods/dbops-ms-read-retry.md)
- [Отчёт ждёт RESOURCE_SEMAPHORE ещё до начала основной работы](knowledge/methods/dbops-ms-query-memory.md)
- [Отчёт на читаемой реплике SQL Server не видит уже проведённый документ](knowledge/methods/dbops-ms-alwayson-lag.md)
- [Параллельные задания встают на PAGELATCH_UP в tempdb](knowledge/methods/dbops-ms-tempdb-latch.md)
- [Пока выполняется большой отчёт, на общем сервере 1С и SQL растёт очередь к диску](knowledge/cases/production-peer-colocated-sql-rphost-paging.md)
- [После восстановления на другом SQL Server прежняя служба 1С не входит в базу](knowledge/methods/dbops-ms-user-sid.md)
- [После изменения параллелизма SQL один отчёт ускорился, а остальные стали медленнее](knowledge/cases/production-peer-sql-parallel-query-threshold.md)
- [После обслуживания базы одно фоновое задание заняло процессор SQL Server и замедлило всех](knowledge/cases/prod-sql-maintenance-parallelism.md)
- [Почему сервер 1С ждёт очистки пустой временной таблицы в SQL Server](knowledge/cases/production-peer-sql-temp-table-cleanup.md)
- [При параллельной работе заполняются файлы данных tempdb](knowledge/methods/dbops-ms-tempdb-consumers.md)
- [Проведение прервалось с ошибкой SQL Server 1205](knowledge/methods/sqlserver-deadlock.md)
- [Тот же отчёт SQL Server стал медленнее. Что можно доказать через Query Store](knowledge/methods/sqlserver-plan-regression.md)
- [У SQL Server держится очередь к процессору, хотя четыре процессора загружены примерно одинаково](knowledge/cases/production-peer-sql-soft-numa-queue.md)
- [Чтение работает, а запись прерывается с SQL Server 9002](knowledge/methods/sqlserver-full-transaction-log.md)

</details>

<details>
<summary>Эксплуатация СУБД · 3</summary>

- [После изменения памяти сервер PostgreSQL не стартует и все базы 1С недоступны](knowledge/cases/prod-postgres-huge-pages-start.md)
- [После отказа диска сводная база открылась из копии. До какой даты восстановлены данные каждого филиала](knowledge/cases/prod-consolidated-recovery-frontier.md)
- [При переносе базы 1С на PostgreSQL загрузка останавливается на NULL в обязательном поле](knowledge/cases/prod-migration-null-field.md)

</details>

<details>
<summary>Windows, Linux и хранилища · 16</summary>

- [1С:Шина расходует миллионы файлов при свободных гигабайтах. Проверка inode и хранения сообщений](knowledge/cases/infra-bus-inodes.md)
- [Windows сообщает о нехватке памяти. Что проверить по событию 2004](knowledge/methods/windows-memory-commit.md)
- [Во время ночной копии сразу пропадают RDP и связь 1С с виртуальной машиной](knowledge/methods/infra-vm-backup-stun.md)
- [График хоста спокойный, а в контейнере запросы периодически замирают](knowledge/methods/os-scope.md)
- [Журнал удалили, но том сервера 1С продолжает показывать занятое место](knowledge/methods/infra-linux-open-deleted.md)
- [Из общей папки база открывается рывками](knowledge/methods/windows-smb-delay.md)
- [Как проверить, что проведение документа ждёт диск](knowledge/methods/os-disk.md)
- [Контейнер перезапустился, а на сервере была свободная память](knowledge/methods/linux-cgroup-memory-oom.md)
- [Метки времени в журналах 1С и SQL расходятся. Как проверить перевод часов](knowledge/methods/windows-clock-step.md)
- [Несколько баз закрывают месяц одновременно и упираются в одно ядро](knowledge/cases/engineering-erp-rss-cpu.md)
- [Обработка на Windows читает файл, а после переноса сервера на Linux его не находит](knowledge/methods/platform-linux-file-case.md)
- [Отчёт завис, хотя у сервера ещё есть свободный процессор](knowledge/methods/windows-cpu-process.md)
- [Пауза ввода-вывода на сервере. Как читать события диска 129 и 153](knowledge/methods/windows-storage-timeouts.md)
- [Пользователей одновременно отключило. Перезагружался ли сервер Windows](knowledge/methods/windows-unexpected-restart.md)
- [При запуске 1С виден MsMpEng.exe. Как проверить вклад проверки файлов](knowledge/methods/infra-defender-expensive-scan.md)
- [У ВМ двенадцать vCPU, а процессы 1С загружают лишь часть ядер](knowledge/cases/infra-vm-socket-ready.md)

</details>

<details>
<summary>Исправления известных ошибок 1С · 38</summary>

- [Архив резервной копии появился, но внутри отсутствует база](knowledge/cases/bul-ssl-empty-backup.md)
- [Большой XML не проходит, хотя сообщения того же формата загружаются](knowledge/cases/bul-xml-large-value.md)
- [В анализе счёта пусто, хотя за месяц по нему были движения](knowledge/cases/bul-account-zero-turnover.md)
- [В двух упаковочных листах одна серия. На склад поступила только часть количества](knowledge/cases/bul-ut-receipt-packages.md)
- [В платеже указаны два договора, в последовательности взаиморасчетов виден один](knowledge/cases/bul-bp-payment-sequence.md)
- [В проводке с одинаковыми счетами неверно заполнено субконто кредита](knowledge/cases/accounting-credit-analytics.md)
- [В управленческой базе реализация удалена, в бухгалтерии она осталась](knowledge/cases/bul-ut-deleted-sale.md)
- [Внешняя система вычисляет другой UUID для одного и того же объекта](knowledge/cases/bul-uuid-namespace.md)
- [Запасы поступили, а потребность без заказа покупателя осталась открыта](knowledge/cases/bul-unf-unassigned-demand.md)
- [Из двух групп ознакомления документы доходят только одной](knowledge/cases/bul-do-recipient-groups.md)
- [Календарь бухгалтера открывает старую платежку для следующей части НДС](knowledge/cases/bul-bp-vat-calendar-payment.md)
- [Карточка входящего электронного документа меняет контрагента после распаковки](knowledge/cases/bul-led-container-party.md)
- [Клиент-банк прерывает загрузку на строке «СрокПлатежа»](knowledge/cases/bul-unf-bank-payment-term.md)
- [Миграция документооборота не может выбрать действие шаблона](knowledge/cases/bul-do-template-migration.md)
- [Не создается начальный образ базы по организации, у общего контрагента несколько договоров](knowledge/cases/bul-zup-rib-initial-contracts.md)
- [Обновление Документооборота прервалось на базе с большим архивом электронных подписей](knowledge/cases/bul-do-sign-upgrade.md)
- [Открытие уже оформленного чека тормозит, хотя продажа на кассе завершилась](knowledge/cases/bul-retail-receipt-open.md)
- [Отчет о численности построился без предупреждения и показал слишком мало сотрудников](knowledge/cases/bul-zup-partial-headcount.md)
- [Перенос из «Торговли и склада» меняет состав строк остатков](knowledge/cases/bul-trade-negative-balance.md)
- [По акту сверки отправлен ответный титул, а статус всё ещё требует извещения](knowledge/cases/bul-led-ack-reconciliation.md)
- [Погашение долга долго проводится только по некоторым договорам](knowledge/cases/bul-corp-debt-many-docs.md)
- [После обмена в бухгалтерии списалось больше серийного товара, чем продали](knowledge/cases/bul-retail-ed-series.md)
- [После переноса начальных остатков пропали партии по материалам или товарам](knowledge/cases/bul-corp-opening-lot.md)
- [После переноса через XDTO в движениях пропала валюта](knowledge/cases/xdto-currency-dimension.md)
- [После перехода ЗУП 2.5.16 → 2.5.17 исчезло сторно по первичному больничному](knowledge/cases/bul-zup-sick-storno.md)
- [После перехода с бухгалтерии 2.0 на 3.0 изменились коды сотрудников](knowledge/cases/bul-corp-employee-codes.md)
- [После подписания КЭП файл DOCX неправильно открывается в Word](knowledge/cases/bul-do-signed-docx.md)
- [После сохранения пачки печатных листов на диске меньше файлов, чем листов](knowledge/cases/bul-zup-bulk-sheets.md)
- [После установки EF_00_00594218 пользователи не могут войти в базу](knowledge/cases/patch-blocks-login.md)
- [После частичного выпуска заказ по-прежнему требует уже выпущенный товар](knowledge/cases/bul-ut-partial-route.md)
- [Правки двух дополнительных сведений исчезают при работе из разных баз](knowledge/cases/bul-ssl-concurrent-properties.md)
- [Предварительно удержанная сумма остаётся в списке на выплату](knowledge/cases/bul-hrm-withholding-payout.md)
- [Работа ЭДО прерывается на проверке токена в одной из копий базы](knowledge/cases/bul-led-token-clock.md)
- [РИБ уже получила пакет, но кассовые чеки проводятся по несколько минут](knowledge/cases/bul-retail-check-load.md)
- [Сборка по спецификации требует неверное число деталей в упаковках](knowledge/cases/bul-unf-order-unit.md)
- [Старые версии документа перестали открываться после изменения метаданных](knowledge/cases/bul-ssl-old-object-view.md)
- [Табель на SQL Server не заполняется после досрочного выхода из отпуска по уходу](knowledge/cases/bul-zup-timesheet-leave.md)
- [Тонкий клиент зависает при смене организации в банковских выписках](knowledge/cases/bul-bp-bank-journal-ie10.md)

</details>

<details>
<summary>Практика ЦКТП · 22</summary>

- [APDEX вырос после пересмотра целевого времени. Как установить, ускорилась ли операция](knowledge/cases/cktp-next-105-002.md)
- [В обмене электронными документами долго ждать после команды подписания](knowledge/cases/cktp-edo-sign.md)
- [В расчётный день ЗУП задержка возникает ещё до начисления зарплаты](knowledge/cases/cktp-zup-search.md)
- [Закрытие месяца ERP задерживается при записи распределённых затрат](knowledge/cases/cktp-erp-close-stages.md)
- [Закрытие трёх организаций ERP конкурирует с дневной работой при росте выпуска](knowledge/cases/cktp-erp-volume.md)
- [Кадровая и бухгалтерская базы одновременно замедляются в терминальном сеансе](knowledge/cases/cktp-terminal-queue.md)
- [Как проверить, сохранят ли скорость ключевые действия 1С при росте объёма базы](knowledge/cases/cktp-next-119-001.md)
- [Кластер НСИ падал периодически, после изменений сбой перестал воспроизводиться](knowledge/cases/cktp-mdm-recurrence.md)
- [Одна операция в той же базе медленнее на некоторых рабочих местах. Как отделить участок сети](knowledge/cases/cktp-next-231-007.md)
- [Ошибок по четырём видам конфликтов блокировок стало меньше, а взаимоблокировки СУБД участились](knowledge/cases/cktp-lock-mix.md)
- [Пиковая регистрация в 1С. Чем подтвердить, что модель 1 500 пользователей похожа на рабочий день](knowledge/cases/cktp-next-105-035.md)
- [После документов задним числом восстановление взаиморасчётов не укладывается в ночь](knowledge/cases/cktp-next-201-001.md)
- [После отказа узла система остаётся доступной, но часть пользователей входит заново](knowledge/cases/cktp-failover-user.md)
- [После перевода УПП на управляемые блокировки нужно проверить остатки при одновременной продаже](knowledge/cases/cktp-upp-lockmode.md)
- [После перезапуска 1С пишет о нехватке лицензий, хотя куплено достаточно рабочих мест](knowledge/cases/cktp-next-117-007.md)
- [После роста числа пользователей «Больница» потребляет больше ресурсов](knowledge/cases/cktp-hospital-resources.md)
- [Производственные этапы проводятся по одному, но очередь смены не уменьшается](knowledge/cases/cktp-production-stage.md)
- [Регистратор долго строит сетку расписания, хотя заказ пациента проводится быстро](knowledge/cases/cktp-hospital-appointments.md)
- [Сдельный наряд в 1С проводится минуты. Одиночный документ и пакет из 7 500 документов](knowledge/cases/cktp-next-213-001.md)
- [Себестоимость в одной организации ERP рассчитывается существенно дольше](knowledge/cases/cktp-agro-company.md)
- [Сколько абонентов выдержит общая база 1С. Как считать нагрузку в системе с разделением данных](knowledge/cases/cktp-next-215-001.md)
- [Три предприятия стали закрывать месяц вместе и перестали укладываться в срок](knowledge/cases/cktp-construction-cost.md)

</details>

<details>
<summary>Оценка свидетельств · 1</summary>

- [Факт, гипотеза и подтверждённая причина в расследовании](knowledge/methods/evidence-cause.md)

</details>

<!-- knowledge-catalog:end -->
