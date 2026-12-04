from __future__ import annotations

try:
    from build_info import BUILD_DATE
except ImportError:
    BUILD_DATE = "Сборка для разработки"

APP_NAME = "StartupGuard"
APP_VERSION = "0.0.4.173"
APP_AUTHOR = "sl23"
APP_COMPANY = "sl23"
APP_FILE_DESCRIPTION = "StartupGuard"
APP_DESCRIPTION = (
    "Отслеживает новые и изменённые записи автозагрузки Windows в реальном времени: "
    "файлы, записи реестра и задания планировщика. Сохраняет исходный список "
    "записей, чтобы уменьшить число ложных уведомлений."
)
APP_COPYRIGHT = "Copyright (c) 2026 sl23"
APP_GITHUB_URL = "https://github.com/sl2365/Startup-Monitor-64"
APP_LICENSE = "MIT"
