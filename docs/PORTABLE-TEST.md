# Trivzor M0 portable test build / Тестовая portable-сборка

**Engineering test artifact, not a released product.** The executable is unsigned. No installer, background service, automatic startup, persistent history, active response or verified client Windows 10/11 coverage. Do not treat absence of an observation as safety.

Extract the entire ZIP into an ordinary user-owned directory. Verify SHA-256 using the accompanying SHA256SUMS.txt and check BUILD.txt for the source checkout, toolchain and executable hash. Run trivzor.exe or trivzor.exe ui. Closing the window ends monitoring. Delete the extracted directory to remove the package. Do not bypass security warnings or change organizational policies. Security audit data may be unavailable to ordinary users; the application reports the limitation. No elevation is automatic.

Current scope: selected Security audit records, generic session reconnect/disconnect records and sampled visible WTS state, with explicit monitoring health. RDP and remote origin, screen capture and keyboard interception coverage remain unverified. No captured content or network transmission. Additional diagnostics: trivzor.exe health, trivzor.exe sessions, trivzor.exe snapshot --counts-only. Do not publish raw Security logs or identifying data. Report sanitized observations, Windows version, whether the UI starts/closes and visible errors.

**Инженерная тестовая сборка, не опубликованный релиз.** Исполняемый файл не подписан. Нет установщика, службы, автозапуска, постоянной истории и активного реагирования. Совместимость с клиентской Windows 10/11 ещё не подтверждена. Отсутствие событий не означает безопасность.

Распакуйте ZIP в собственный каталог, проверьте SHA-256 по SHA256SUMS.txt и сведения о сборке в BUILD.txt. Запустите trivzor.exe. При закрытии окна мониторинг прекращается; для удаления достаточно удалить распакованный каталог. Не отключайте защитные механизмы Windows и не меняйте корпоративные политики. Без соответствующих прав журнал Security может быть недоступен, приложение явно сообщает об этом. Автоматического повышения прав нет.

В текущей сборке доступны отдельные события аудита Security, общие события переподключения сеансов, выборочное состояние WTS и информация о работоспособности мониторинга. Подтверждённого покрытия RDP, удалённого источника, захвата экрана и перехвата клавиатуры пока нет. Содержимое пользовательских данных не сохраняется и не передаётся по сети. Для диагностики: trivzor.exe health, trivzor.exe sessions, trivzor.exe snapshot --counts-only. В отчёте достаточно версии Windows, результата запуска/закрытия окна и обезличенных сообщений об ошибках.

An experimental DXGI diagnostic may be present in development builds. It is not a verified recording detector or part of default monitoring; do not use it for client acceptance until the documented lifecycle gate is resolved.

В сборках разработки может присутствовать экспериментальная диагностика DXGI. Это не подтверждённое обнаружение записи экрана и не часть мониторинга по умолчанию; до устранения ограничения жизненного цикла она не входит в клиентскую приёмку.
