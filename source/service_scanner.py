from __future__ import annotations

import json
import ntpath
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass, replace
from urllib.parse import quote

from scanners import stable_hash


SERVICE_PREFIX = "SERVICE || "
SERVICE_CATEGORIES = {
    "MonitorServicesWindows": "Windows",
    "MonitorServicesMicrosoft": "Microsoft",
    "MonitorServicesThirdParty": "Сторонние",
}
START_TYPES = {0: "при загрузке", 1: "системный", 2: "автоматически", 3: "вручную", 4: "отключено"}
STATES = {
    1: "Остановлена", 2: "Запускается", 3: "Останавливается", 4: "Работает",
    5: "Возобновляется", 6: "Приостанавливается", 7: "Приостановлена",
}
SERVICE_FIELDS = ("Тип запуска", "Путь", "Учётная запись")


@dataclass(frozen=True)
class ServiceEntry:
    name: str
    title: str
    category: str
    start_type: int
    state: int
    command: str
    account: str
    delayed: bool = False

    @property
    def key(self) -> str:
        return SERVICE_PREFIX + quote(self.name.casefold(), safe=" -_.$")

    @property
    def start_label(self) -> str:
        return "автоматически (отложенный запуск)" if self.delayed else START_TYPES.get(self.start_type, str(self.start_type))

    @property
    def fields(self) -> tuple[str, str, str]:
        return self.start_label, self.command, self.account

    @property
    def fingerprint(self) -> str:
        return stable_hash(json.dumps((self.name.casefold(), self.start_type, self.delayed, self.command, self.account),
                                      ensure_ascii=False))


@dataclass(frozen=True)
class ServiceSnapshot:
    entries: dict[str, ServiceEntry]
    errors: tuple[str, ...] = ()


def service_category(command: str) -> str:
    command = ntpath.expandvars(command.strip()).casefold()
    match = re.match(r'^"([^"]+)"|^(.+?\.exe)(?:\s|$)', command)
    executable = ((match[1] or match[2]) if match else command.split(" ", 1)[0]).replace("/", "\\")
    executable = ntpath.normpath(executable.removeprefix("\\??\\").removeprefix("\\\\?\\"))
    root = ntpath.normpath(os.environ.get("SystemRoot", r"C:\Windows")).casefold()
    if executable.startswith((root + "\\", "\\systemroot\\")) or not ntpath.isabs(executable):
        return "MonitorServicesWindows"
    for folder in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        program_files = os.environ.get(folder)
        if program_files and executable.startswith(ntpath.normpath(program_files).casefold() + "\\microsoft"):
            return "MonitorServicesMicrosoft"
    return "MonitorServicesThirdParty"


def _api():
    import win32service

    return win32service


@contextmanager
def _handle(api, handle):
    try:
        yield handle
    finally:
        api.CloseServiceHandle(handle)


def _diagnostic(target: str, error: Exception) -> str:
    code = getattr(error, "winerror", None)
    return f"{target}: код Windows {code}" if code is not None else f"{target}: {type(error).__name__}"


def _entry(api, handle, name: str, title: str, state: int) -> ServiceEntry:
    service_type, start, _error, command, _group, _tag, _dependencies, account, _title = api.QueryServiceConfig(handle)
    if not service_type & api.SERVICE_WIN32 or service_type & 0x0F:
        raise ValueError("Not a Win32 service")
    delayed = start == api.SERVICE_AUTO_START and bool(
        api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_DELAYED_AUTO_START_INFO)
    )
    return ServiceEntry(name, title, service_category(command), start, state, command, account or "", delayed)


def scan_services() -> ServiceSnapshot:
    entries = {}
    errors = []
    try:
        api = _api()
        with _handle(api, api.OpenSCManager(None, None, api.SC_MANAGER_ENUMERATE_SERVICE)) as manager:
            for status in api.EnumServicesStatusEx(manager, api.SERVICE_WIN32, api.SERVICE_STATE_ALL):
                if not status["ServiceType"] & api.SERVICE_WIN32 or status["ServiceType"] & 0x0F:
                    continue
                name = status["ServiceName"]
                try:
                    with _handle(api, api.OpenService(manager, name, api.SERVICE_QUERY_CONFIG)) as handle:
                        entry = _entry(api, handle, name, status["DisplayName"], status["CurrentState"])
                        entries[entry.key] = entry
                except Exception as error:
                    errors.append(_diagnostic(name, error))
    except Exception as error:
        errors.append(_diagnostic("SCM", error))
    return ServiceSnapshot(entries, tuple(errors))


def disable_service(name: str, fingerprint: str, *, confirmed: bool, system_confirmed: bool) -> tuple[ServiceEntry | None, str]:
    if not confirmed:
        return None, "Требуется подтверждение отключения запуска"
    try:
        api = _api()
        with _handle(api, api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT)) as manager:
            access = api.SERVICE_QUERY_CONFIG | api.SERVICE_CHANGE_CONFIG
            with _handle(api, api.OpenService(manager, name, access)) as handle:
                current = _entry(api, handle, name, "", 0)
                if current.fingerprint != fingerprint:
                    return None, "Конфигурация службы изменилась; дождитесь новой проверки"
                if current.category == "MonitorServicesWindows" and not system_confirmed:
                    return None, "Для системной службы требуется отдельное подтверждение"
                if current.start_type != api.SERVICE_DISABLED:
                    unchanged = api.SERVICE_NO_CHANGE
                    api.ChangeServiceConfig(handle, unchanged, api.SERVICE_DISABLED, unchanged,
                                            None, None, 0, None, None, None, None)
                return replace(current, start_type=api.SERVICE_DISABLED, delayed=False), ""
    except Exception as error:
        return None, _diagnostic(name, error)
