# Trivzor M0 portable test build / Тестовая portable-сборка

**Engineering test artifact, not a released product.** The executable is unsigned. No installer, background service, automatic startup, persistent history, active response or verified client Windows 10/11 coverage. Do not treat absence of an observation as safety.

Extract the entire ZIP into an ordinary user-owned directory. Verify SHA-256 using the accompanying SHA256SUMS.txt and check BUILD.txt for the source checkout, toolchain and executable hash. Run trivzor.exe (GUI subsystem, no console); use trivzor-cli.exe only for diagnostics. Closing the window ends monitoring. Delete the extracted directory to remove the package. Do not bypass security warnings or change organizational policies. Security audit data may be unavailable to ordinary users; the application reports the limitation. No elevation is automatic.

Current scope: selected Security audit records, generic session reconnect/disconnect records and sampled visible WTS state, with explicit monitoring health. Startup history shows a bounded recent Security sample separately from live events; it may overlap the live list, is not added to live counts, and is not recovery. RDP and remote origin, screen capture and keyboard interception coverage remain unverified. No captured content or network transmission. Additional diagnostics: trivzor-cli.exe health, trivzor-cli.exe sessions, trivzor-cli.exe snapshot --counts-only. Do not publish raw Security logs or identifying data. Report sanitized observations, Windows version, whether the UI starts/closes and visible errors.

**Инженерная тестовая сборка, не опубликованный релиз.** Исполняемый файл не подписан. Нет установщика, службы, автозапуска, постоянной истории и активного реагирования. Совместимость с клиентской Windows 10/11 ещё не подтверждена. Отсутствие событий не означает безопасность.

Распакуйте ZIP в собственный каталог, проверьте SHA-256 по SHA256SUMS.txt и сведения о сборке в BUILD.txt. Запустите trivzor.exe (графическое приложение без консольного окна); trivzor-cli.exe предназначен для командной диагностики. При закрытии окна мониторинг прекращается; для удаления достаточно удалить распакованный каталог. Не отключайте защитные механизмы Windows и не меняйте корпоративные политики. Без соответствующих прав журнал Security может быть недоступен, приложение явно сообщает об этом. Автоматического повышения прав нет.

В текущей сборке доступны отдельные события аудита Security, общие события переподключения сеансов, выборочное состояние WTS и информация о работоспособности мониторинга. Недавние события при запуске показаны отдельно от текущих, могут пересекаться с ними, не включаются в счётчик текущих событий и не являются восстановлением пропущенных событий. Подтверждённого покрытия RDP, удалённого источника, захвата экрана и перехвата клавиатуры пока нет. Содержимое пользовательских данных не сохраняется и не передаётся по сети. Для диагностики: trivzor-cli.exe health, trivzor-cli.exe sessions, trivzor-cli.exe snapshot --counts-only. В отчёте достаточно версии Windows, результата запуска/закрытия окна и обезличенных сообщений об ошибках.

The standard portable build excludes the experimental ETW controller. The separate hosted CI fixture tests method-specific DXGI metadata; it is not a verified recording detector and is not distributed for client acceptance.

Обычная portable-сборка не содержит экспериментального контроллера ETW. Отдельная сборка для CI проверяет метаданные DXGI; это не подтверждённое обнаружение записи экрана, и она не передаётся на клиентскую приёмку.

If the startup sample is incomplete, copy only the aggregate reason counts and the `rejected event=... version=... reason=... count=...` lines from the GUI startup history (also available from `trivzor-cli.exe snapshot --counts-only`). Never share raw event XML, account names, addresses, record identifiers or screenshots containing identifying information. A nonzero exit indicates incomplete coverage, even if some observations were decoded.

При неполной выборке сообщайте только суммарные причины и строки `rejected event=... version=... reason=... count=...` из раздела истории в окне приложения (также доступны через `trivzor-cli.exe snapshot --counts-only`). Не передавайте XML журнала, имена учётных записей, адреса, номера записей и снимки экрана с личными данными. Ненулевой код завершения означает неполное покрытие.

The native executable contains the canonical Trivzor icon; title/taskbar appearance should be checked on the actual client. The 4719 v1 compatibility change accepts only the existing exact Security-Auditing provider identity and channel. Report the aggregate examined/observed/ignored/rejected counts after startup, not individual records. A policy-change observation does not establish malicious intent.

Фирменная иконка встроена в EXE; проверьте её в заголовке окна и на панели задач. Для 4719 v1 сохраняется строгая проверка провайдера и канала. После запуска достаточно сообщить суммарные счётчики examined/observed/ignored/rejected, без отдельных событий. Изменение политики аудита само по себе не свидетельствует о вредоносной активности.

The native window now separates Overview, Activity, History and Coverage & Health. Select History for the bounded startup sample and Activity for new events; Coverage & Health shows audit/permission and monitoring limitations. The status strip explicitly identifies portable mode and absence of an installed service.

В окне четыре раздела: Overview (обзор), Activity (текущие события), History (выборка при запуске) и Coverage & Health (покрытие и работоспособность). Закрытие окна завершает portable-мониторинг. Служба не устанавливается.

The tray icon is yellow with an exclamation badge because coverage is incomplete or unknown. Activate the icon to restore the window; closing the main window ends portable monitoring and removes its tray registration. If the shell does not accept registration, the footer reports Tray unavailable. No autorun or installed service.

Значок в области уведомлений жёлтый со знаком восклицания: покрытие не подтверждено. Активация значка возвращает окно; закрытие окна завершает portable-мониторинг и удаляет значок. При недоступности трея это отображается в строке состояния.

The bottom status strip reports Standard (not elevated), Elevated (administrator), or Elevation unknown for the actual process. This does not guarantee permission to read Security. Both ordinary and administrator launches were functionally accepted; the improved privilege label and typography require client visual acceptance.

В нижней строке отображается фактический статус токена процесса: обычный запуск (без повышения), повышенные права или неизвестно. Это не гарантия доступа к журналу Security.

Language defaults to the current Windows display UI language: Russian on Russian Windows, English otherwise. For an explicit temporary override, launch with --lang=en, --lang=ru or --lang=system as the first argument (GUI or CLI). The launch override is temporary. Explicit choices using the language and theme buttons are saved for the current Windows user; the interface changes immediately without stopping monitoring. Technical identifiers and counts-only keys stay stable.

Язык по умолчанию соответствует языку интерфейса Windows: русский для русскоязычной системы, английский для остальных. Для разового выбора языка укажите первым аргументом --lang=en, --lang=ru или --lang=system. Параметр запуска действует только на этот запуск. Кнопки языка и темы сохраняют выбор текущего пользователя и применяют его сразу, без перезапуска мониторинга. Технические идентификаторы и ключи режима --counts-only не переводятся.
