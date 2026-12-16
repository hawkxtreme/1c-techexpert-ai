# Отчёт на читаемой реплике SQL Server не видит уже проведённый документ

Сверьте по одной ссылке на документ, что на основной реплике запись зафиксирована, а тот же отчёт под теми же правами обращается к другой реплике. Если оба чтения шли на primary, продолжайте проверкой отбора, периода и бизнес-прав. История подключения после переключения может не отражать прошлый маршрут.

**Первая проверка.** Администратор сравнивает по этой базе и паре реплик динамику log_send_queue_size и redo_queue_size. Рост очереди отправки указывает на этап до доставки журнала. Если передача успевает, а очередь повтора растёт, исследуйте чтение и применение на secondary. Один большой снимок без скорости потока не показывает, растёт ли долг.

На читаемой secondary запрос отчёта может удерживать Sch-S, а поток redo ждать Sch-M для воспроизведения изменения схемы. Для этого объяснения нужны конкретные ожидание и блокирующий сеанс. Та же задержка возможна при медленном хранилище или большой генерации журнала без такой блокировки.

**Как проверить результат.** После согласованной правки проследите сокращение нужной очереди и появление нескольких зафиксированных контрольных документов в новых чтениях на secondary. Сверьте фактическое время видимости с потребностью пользователя.

[Troubleshooting long send queueing in an Always On availability group - SQL Server | Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/sql/database-engine/availability-groups/troubleshooting-log-send-queuing-in-alwayson-availability-group) · [Troubleshoot recovery (redo) queuing in an Always On availability group - SQL Server | Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/sql/database-engine/availability-groups/troubleshooting-recovery-queuing-in-alwayson-availability-group) · [Monitor Performance for Availability Groups - SQL Server Always On | Microsoft Learn](https://learn.microsoft.com/en-us/sql/database-engine/availability-groups/windows/monitor-performance-for-always-on-availability-groups?view=sql-server-ver16)
