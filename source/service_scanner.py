from __future__ import annotations

import json
import ntpath
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass, replace
from time import monotonic, sleep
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
USER_SERVICE = 0x40
USER_SERVICE_INSTANCE = 0x80
USER_SERVICE_BITS = USER_SERVICE | USER_SERVICE_INSTANCE
START_MODES = {"auto": (2, False), "delayed": (2, True), "manual": (3, False), "disabled": (4, False)}
SERVICE_ACTIONS = {
    "start": "Запустить", "stop": "Остановить", "restart": "Перезапустить",
    "auto": "Автоматически", "delayed": "Автоматически (отложенный запуск)",
    "manual": "Вручную", "disabled": "Отключено", "allow": "Разрешить", "deny": "Запретить",
}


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
    accepts_stop: bool = False
    service_type: int = 0

    @property
    def key(self) -> str:
        return service_key(self.name)

    @property
    def start_label(self) -> str:
        return "автоматически (отложенный запуск)" if self.delayed else START_TYPES.get(self.start_type, str(self.start_type))

    @property
    def fields(self) -> tuple[str, str, str]:
        return self.start_label, self.command, self.account

    @property
    def fingerprint(self) -> str:
        return self.fingerprint_for(self.name)

    def fingerprint_for(self, name: str) -> str:
        return stable_hash(json.dumps((name.casefold(), self.start_type, self.delayed, self.command, self.account),
                                      ensure_ascii=False))

    @property
    def template_name(self) -> str:
        if self.service_type & USER_SERVICE_INSTANCE:
            match = re.fullmatch(r"(.+)_[0-9a-f]+", self.name.casefold())
            if match:
                return match[1]
        return ""


@dataclass(frozen=True)
class ServiceSnapshot:
    entries: dict[str, ServiceEntry]
    errors: tuple[str, ...] = ()
    unreadable_user_services: tuple[tuple[str, str], ...] = ()


def service_key(name: str) -> str:
    return SERVICE_PREFIX + quote(name.casefold(), safe=" -_.$")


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


def executable_path(command: str) -> str:
    match = re.match(r'^"([^\"]+)"|^(.+?\.exe)(?:\s|$)', command.strip(), re.IGNORECASE)
    if not match:
        return ""
    path = ntpath.expandvars(match[1] or match[2]).replace("/", "\\")
    path = path.removeprefix("\\??\\").removeprefix("\\\\?\\")
    root = os.environ.get("SystemRoot", r"C:\Windows")
    if path.casefold().startswith("\\systemroot\\"):
        path = ntpath.join(root, path[len("\\systemroot\\"):])
    elif not ntpath.splitdrive(path)[0] and not path.startswith("\\"):
        path = ntpath.join(root, path if "\\" in path else ntpath.join("System32", path))
    return ntpath.normpath(path) if ntpath.isabs(path) else ""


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
    if not service_type & (api.SERVICE_WIN32 | USER_SERVICE_BITS) or service_type & 0x0F:
        raise ValueError("Not a Win32 service")
    delayed = start == api.SERVICE_AUTO_START and bool(
        api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_DELAYED_AUTO_START_INFO)
    )
    return ServiceEntry(name, title, service_category(command), start, state, command, account or "", delayed,
                        service_type=service_type)


def scan_services() -> ServiceSnapshot:
    entries = {}
    errors = []
    unreadable = []
    try:
        api = _api()
        mask = api.SERVICE_WIN32 | USER_SERVICE_BITS
        with _handle(api, api.OpenSCManager(None, None, api.SC_MANAGER_ENUMERATE_SERVICE | api.SC_MANAGER_CONNECT)) as manager:
            for status in api.EnumServicesStatusEx(manager, mask, api.SERVICE_STATE_ALL):
                if not status["ServiceType"] & mask or status["ServiceType"] & 0x0F:
                    continue
                name = status["ServiceName"]
                try:
                    with _handle(api, api.OpenService(manager, name, api.SERVICE_QUERY_CONFIG)) as handle:
                        entry = _entry(api, handle, name, status["DisplayName"], status["CurrentState"])
                        # The runtime type can supply the instance bit absent in QueryServiceConfig.
                        entry = replace(entry, accepts_stop=bool(status.get("ControlsAccepted", 0) & 1),
                                        service_type=entry.service_type | (status["ServiceType"] & USER_SERVICE_BITS))
                        entries[entry.key] = entry
                except Exception as error:
                    detail = _diagnostic(name, error)
                    errors.append(detail)
                    if status["ServiceType"] & USER_SERVICE_BITS:
                        unreadable.append((name, detail))
            names = {entry.name.casefold() for entry in entries.values()}
            for name in sorted({entry.template_name for entry in entries.values()} - names - {""}):
                try:
                    with _handle(api, api.OpenService(manager, name, api.SERVICE_QUERY_CONFIG | api.SERVICE_QUERY_STATUS)) as handle:
                        kind, state, *_ = api.QueryServiceStatus(handle)
                        entry = _entry(api, handle, name, name, state)
                        if kind & USER_SERVICE_INSTANCE or entry.service_type & USER_SERVICE_BITS != USER_SERVICE:
                            raise ValueError("Not a user service template")
                        entries[entry.key] = entry
                except Exception as error:
                    # Missing template means no cross-LUID trust; the instance still gets reviewed.
                    unreadable.append((name, _diagnostic(name, error)))
    except Exception as error:
        errors.append(_diagnostic("SCM", error))
    return ServiceSnapshot(entries, tuple(errors), tuple(dict(unreadable).items()))


def action_available(entry: ServiceEntry, action: str) -> bool:
    if action == "start":
        return entry.state == 1 and entry.start_type != 4
    if action in ("stop", "restart"):
        return entry.state in (4, 7) and entry.accepts_stop and (action == "stop" or entry.start_type != 4)
    if action in START_MODES:
        return (entry.start_type, entry.delayed) != START_MODES[action]
    return action in ("allow", "deny")


def _action_access(api, action: str) -> int:
    access = api.SERVICE_QUERY_CONFIG | api.SERVICE_QUERY_STATUS
    if action in ("start", "restart"):
        access |= api.SERVICE_START
    if action in ("stop", "restart"):
        access |= api.SERVICE_STOP | api.SERVICE_ENUMERATE_DEPENDENTS
    if action in START_MODES or action == "deny":
        access |= api.SERVICE_CHANGE_CONFIG
    return access


def _status(api, handle, entry: ServiceEntry) -> ServiceEntry:
    _kind, state, controls, *_ = api.QueryServiceStatus(handle)
    return replace(entry, state=state, accepts_stop=bool(controls & 1))


def _has_dependents(api, handle) -> bool:
    return bool(api.EnumDependentServices(handle, api.SERVICE_ACTIVE))


def probe_actions(entry: ServiceEntry) -> tuple[set[str], dict[str, str]]:
    available, errors = set(), {}
    results = {}
    try:
        api = _api()
        with _handle(api, api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT)) as manager:
            for action in SERVICE_ACTIONS:
                if not action_available(entry, action):
                    continue
                access = _action_access(api, action)
                if access not in results:
                    try:
                        with _handle(api, api.OpenService(manager, entry.name, access)) as handle:
                            results[access] = ("Есть работающие зависимые службы"
                                               if access & api.SERVICE_ENUMERATE_DEPENDENTS and _has_dependents(api, handle)
                                               else "")
                    except Exception as error:
                        results[access] = _diagnostic(entry.name, error)
                if results[access]:
                    errors[action] = results[access]
                else:
                    available.add(action)
    except Exception as error:
        errors["SCM"] = _diagnostic(entry.name, error)
    return available, errors


def _wait_for_state(api, handle, entry: ServiceEntry, target: int, pending: int) -> ServiceEntry:
    deadline = monotonic() + 15
    while True:
        entry = _status(api, handle, entry)
        if entry.state == target:
            return entry
        if entry.state != pending:
            raise RuntimeError(f"Неожиданное состояние: {STATES.get(entry.state, entry.state)}")
        if monotonic() >= deadline:
            raise RuntimeError("Истекло время ожидания состояния службы")
        sleep(0.25)


def perform_action(entry: ServiceEntry, action: str, *, system_confirmed: bool = False) -> tuple[ServiceEntry | None, str]:
    if action not in SERVICE_ACTIONS:
        return None, "Неизвестная операция"
    try:
        api = _api()
        with _handle(api, api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT)) as manager:
            with _handle(api, api.OpenService(manager, entry.name, _action_access(api, action))) as handle:
                current = _status(api, handle, _entry(api, handle, entry.name, entry.title, entry.state))
                if current.fingerprint != entry.fingerprint:
                    return None, "Конфигурация службы изменилась; дождитесь новой проверки"
                if (action != "allow" and current.category == "MonitorServicesWindows" and not system_confirmed):
                    return None, "Для системной службы требуется отдельное подтверждение"
                if not action_available(current, action):
                    return None, "Действие больше недоступно для текущего состояния службы"

                expected = current
                if action in START_MODES or action == "deny":
                    mode, delayed = START_MODES["disabled" if action == "deny" else action]
                    expected = replace(current, start_type=mode, delayed=delayed)
                    if mode != current.start_type:
                        unchanged = api.SERVICE_NO_CHANGE
                        api.ChangeServiceConfig(handle, unchanged, mode, unchanged, None, None, 0, None, None, None, None)
                    if mode == api.SERVICE_AUTO_START:
                        intermediate = _entry(api, handle, entry.name, entry.title, current.state)
                        if intermediate.fingerprint != replace(expected, delayed=intermediate.delayed).fingerprint:
                            return None, "После изменения обнаружена другая конфигурация службы"
                        if intermediate.delayed != delayed:
                            api.ChangeServiceConfig2(handle, api.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, delayed)
                elif action != "allow":
                    if action in ("stop", "restart"):
                        if _has_dependents(api, handle):
                            return None, "Есть работающие зависимые службы; они не будут остановлены"
                        api.ControlService(handle, api.SERVICE_CONTROL_STOP)
                        _wait_for_state(api, handle, current, 1, 3)
                    if action in ("start", "restart"):
                        latest = _entry(api, handle, entry.name, entry.title, current.state)
                        if latest.fingerprint != current.fingerprint:
                            return None, "Конфигурация изменилась перед запуском службы"
                        api.StartService(handle, None)
                        _wait_for_state(api, handle, current, 4, 2)

                observed = _status(api, handle, _entry(api, handle, entry.name, entry.title, current.state))
                if observed.fingerprint != expected.fingerprint:
                    return None, "Итоговая конфигурация не соответствует операции; отпечаток не обновлён"
                return observed, ""
    except RuntimeError as error:
        return None, str(error)
    except Exception as error:
        return None, _diagnostic(entry.name, error)
