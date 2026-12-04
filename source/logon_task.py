from __future__ import annotations

import ctypes
import ntpath
import re
import sys
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from task_scanner import LOGON_TASK_PREFIX, NOT_FOUND, _com_dispatch, _diagnostic, _entry, _hresults, is_logon_task_path


_RECEIPT_KEY = r"Software\StartupGuard"
_RECEIPT_VALUE = "LogonTaskFingerprint"
_INTERACTIVE_TOKEN = 3
_LOGON_TRIGGER = 9
_EXEC_ACTION = 0
_RUNLEVEL_HIGHEST = 1
_CREATE, _UPDATE = 2, 4
LOGON_ARGUMENT = "--startupguard-logon"


@dataclass(frozen=True)
class LogonState:
    enabled: bool = False
    old_path: str = ""
    error: str = ""
    update_needed: bool = False


def _process_sid(pid: int | None = None) -> str:
    import win32api
    import win32con
    import win32security

    def sid(process):
        token = win32security.OpenProcessToken(process, win32con.TOKEN_QUERY)
        try:
            user, _attributes = win32security.GetTokenInformation(token, win32security.TokenUser)
            return win32security.ConvertSidToStringSid(user)
        finally:
            token.Close()

    if pid is None:
        return sid(win32api.GetCurrentProcess())
    process = win32api.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    try:
        return sid(process)
    finally:
        process.Close()


def _require_desktop_user(sid: str) -> None:
    import win32process

    get_shell = ctypes.windll.user32.GetShellWindow
    get_shell.argtypes = []
    get_shell.restype = wintypes.HWND
    shell = get_shell()
    if not shell or _process_sid(win32process.GetWindowThreadProcessId(shell)[1]) != sid:
        raise ValueError("Войдите под той же учётной записью, от которой запущен StartupGuard.")


def read_receipt() -> tuple[str, str] | None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RECEIPT_KEY) as key:
            value, kind = winreg.QueryValueEx(key, _RECEIPT_VALUE)
    except FileNotFoundError:
        return None
    if kind == winreg.REG_SZ:
        path, _, fingerprint = value.partition("|")
        # Read both existing encodings; ownership still requires an exact match to the task.
        if is_logon_task_path(path) and re.fullmatch(r"(?:[A-F0-9]{16}|[a-f0-9]{64})", fingerprint):
            return path, fingerprint
    return None


def _save_receipt(path: str, fingerprint: str | None) -> None:
    import winreg

    if fingerprint is not None:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, _RECEIPT_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, _RECEIPT_VALUE, 0, winreg.REG_SZ, f"{path}|{fingerprint}")
    elif (receipt := read_receipt()) and receipt[0] == path:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RECEIPT_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, _RECEIPT_VALUE)


def _get_task(folder, name: str):
    try:
        return folder.GetTask(name)
    except Exception as error:
        if NOT_FOUND.intersection(_hresults(error)):
            return None
        raise


def _registered_entry(task, path):
    if task.Path != path:
        raise ValueError("Путь задания автозапуска не совпадает.")
    return _entry(task, path)


def _definition(service, sid: str, executable: str):
    definition = service.NewTask(0)
    definition.RegistrationInfo.Description = "StartupGuard — запуск при входе пользователя в Windows"
    definition.RegistrationInfo.Source = "StartupGuard"
    definition.Principal.UserId = sid
    definition.Principal.LogonType = _INTERACTIVE_TOKEN
    definition.Principal.RunLevel = _RUNLEVEL_HIGHEST
    definition.Settings.Enabled = True
    definition.Settings.ExecutionTimeLimit = "PT0S"
    definition.Settings.DisallowStartIfOnBatteries = False
    definition.Settings.StopIfGoingOnBatteries = False
    definition.Triggers.Create(_LOGON_TRIGGER).UserId = sid
    action = definition.Actions.Create(_EXEC_ACTION)
    action.Path = executable
    action.Arguments = LOGON_ARGUMENT
    action.WorkingDirectory = ntpath.dirname(executable)
    return definition


def logon_task(enabled: bool | None = None) -> LogonState:
    """None reads Task Scheduler state; bool represents explicit user intent."""
    if not getattr(sys, "frozen", False):
        return LogonState(error="Автозапуск доступен только в собранном StartupGuard.exe.")
    return _logon_task(str(Path(sys.executable).absolute()), enabled)


def launched_at_logon() -> bool:
    if sys.argv[1:] != [LOGON_ARGUMENT]:
        return False
    state = logon_task()
    return state.enabled and not (state.error or state.old_path or state.update_needed)


def _logon_task(executable: str, enabled: bool | None) -> LogonState:
    path = "Планировщик"
    try:
        sid = _process_sid()
        if enabled is not None:
            _require_desktop_user(sid)
        if enabled and ("%" in executable or not ntpath.isabs(executable)):
            raise ValueError("Для автозапуска нужен абсолютный путь к EXE без символа %.")
        name = LOGON_TASK_PREFIX + sid
        path = "\\" + name
        with _com_dispatch() as dispatch:
            try:
                return _configure(dispatch, path, sid, executable, enabled)
            except ValueError as error:
                return LogonState(error=str(error))
            except Exception as error:
                return LogonState(error=_diagnostic(path, "Автозапуск StartupGuard", error))
    except ValueError as error:
        return LogonState(error=str(error))
    except Exception as error:
        return LogonState(error=_diagnostic(path, "Автозапуск StartupGuard", error))


def _configure(dispatch, path: str, sid: str, executable: str, enabled: bool | None) -> LogonState:
    name = path[1:]
    service = dispatch("Schedule.Service")
    service.Connect()
    folder = service.GetFolder("\\")
    task = _get_task(folder, name)
    state = LogonState()
    if task is not None:
        entry = _registered_entry(task, path)
        if read_receipt() != (path, entry.fingerprint):
            return LogonState(bool(task.Enabled), error="Задание изменено или создано извне. StartupGuard не будет его заменять или удалять.")
        action = task.Definition.Actions.Item(1)
        old_path = action.Path
        moved = ntpath.normcase(old_path) != ntpath.normcase(executable)
        state = LogonState(bool(task.Enabled), old_path if moved else "",
                           update_needed=action.Arguments != LOGON_ARGUMENT)
    if enabled is None:
        return state
    if task is not None and enabled and state.enabled and not (state.old_path or state.update_needed):
        return state

    definition = _definition(service, sid, executable) if enabled else None
    if task is not None:
        # Re-read before mutating; on creation use CREATE, never CREATE_OR_UPDATE.
        latest = _get_task(folder, name)
        if latest is None or _registered_entry(latest, path).fingerprint != entry.fingerprint:
            return LogonState(state.enabled, error="Задание изменилось перед применением настроек.")
    if not enabled:
        if task is not None:
            folder.DeleteTask(name, 0)
        _save_receipt(path, None)
        return LogonState()

    registered = folder.RegisterTaskDefinition(name, definition, _CREATE if task is None else _UPDATE,
                                               sid, None, _INTERACTIVE_TOKEN, None)
    saved = _registered_entry(registered, path)
    latest = _get_task(folder, name)
    if latest is None or _registered_entry(latest, path).fingerprint != saved.fingerprint:
        return LogonState(error="Задание изменилось сразу после регистрации; отпечаток не сохранён.")
    _save_receipt(path, saved.fingerprint)
    return LogonState(bool(latest.Enabled))
