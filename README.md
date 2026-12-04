# StartupGuard 1.0.0

Портативная утилита для контроля автозагрузки Windows x64. Работает в области уведомлений и показывает новые записи и изменения конфигурации.

- **Реестр и автозагрузка:** контроль выбранных ключей реестра и папок, списки «Разрешено» и «Запрещено».
- **Планировщик:** чтение заданий через Windows COM, включая скрытые и отключённые задачи; контроль действий, триггеров и других параметров определения.
- **Службы:** контроль команды с аргументами, типа запуска и учётной записи через Windows SCM. Драйверы исключены, обычный запуск и остановка не вызывают уведомлений. Контекстное меню позволяет управлять службой; системные службы требуют дополнительного подтверждения, зависимые службы автоматически не останавливаются.
- Категории Windows, Microsoft и «Сторонние» — эвристические, не подтверждают безопасность записи.

## Запуск

Файлы для Windows x64: [GitHub Release v1.0.0](https://github.com/Tirancev-code/StartupGuard/releases/tag/v1.0.0).

1. Сверьте SHA-256 файла `StartupGuard-v1.0.0-win-x64.zip` с `SHA256SUMS.txt` (`Get-FileHash -Algorithm SHA256 .\StartupGuard-v1.0.0-win-x64.zip`).
2. Распакуйте весь архив в папку с правом записи. Не переносите `StartupGuard.exe` отдельно от `_internal`.
3. Запустите `StartupGuard.exe`. Windows запросит повышение прав. Настройки открываются через значок в области уведомлений.

Пользовательские настройки, журнал и контрольные базы хранятся в `App` рядом с EXE и не входят в архив. Начальные снимки описывают то, что уже есть на компьютере, а не подтверждают безопасность. При обновлении сделайте резервную копию существующей папки `App`.

| Интервал | По умолчанию | Диапазон для новых значений |
|---|---:|---:|
| Реестр и автозагрузка | 3 с | 2–60 с |
| Планировщик | 30 с | 5–300 с |
| Службы | 30 с | 5–300 с |

Интервалы сохраняются в `Settings.ini` и применяются без перезапуска. Существующие значения не сбрасываются. Правила описаны в [Allowed_Denied_Rules.md](Allowed_Denied_Rules.md), статус приёмки — в [docs/STATUS.md](docs/STATUS.md).

Дополнительно: [порядок разработки](DEVELOPMENT-WORKFLOW.md) и [технические заметки о планировщике](docs/TASK-003-NOTES.md).

## Сборка и тесты

Из корня репозитория в PowerShell с Python 3.13 x64:

```powershell
py -3.13 -m pip install -r source/requirements.txt
$env:PYTHONPATH = "$PWD\source"
$env:QT_QPA_PLATFORM = 'offscreen'
py -3.13 -m compileall -q source tests
py -3.13 -m unittest discover -s tests -v
py -3.13 -m PyInstaller --onedir --windowed --uac-admin --name StartupGuard --version-file source/version_info.txt --icon source/StartupMonitor.ico --add-data 'source/StartupMonitor.ico;.' source/StartupMonitor64.py
```

## Авторство и лицензии

StartupGuard основан на [Startup Monitor 64](https://github.com/sl2365/Startup-Monitor-64) автора **sl23 (sl2365)**. Лицензия проекта — [MIT](LICENSE). Условия поставки сторонних компонентов описаны в [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

[README исходного проекта](docs/UPSTREAM-README.md) сохранён для справки. Его ссылки на релизы и инструкции относятся к upstream, а не к StartupGuard.
