from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
import re
from typing import Literal
from xml.etree import ElementTree as ET

from scanners import stable_hash


TASK_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"
NOT_FOUND = {0x80070002, 0x80070003}
LOGON_TASK_PREFIX = "StartupGuard-Logon-"


def is_logon_task_path(path: str) -> bool:
    return bool(re.fullmatch(r"\\" + LOGON_TASK_PREFIX + r"S-1-(?:[0-9]+-)*[0-9]+", path, re.IGNORECASE))
TASK_CATEGORIES = {
    "MonitorTasksWindows": "Windows",
    "MonitorTasksMicrosoft": "Microsoft",
    "MonitorTasksThirdParty": "Сторонние",
}
TASK_FIELDS = ("Команда", "Состояние", "Триггер", "Параметры запуска")
START_BOUNDARY_TASKS = frozenset(path.casefold() for path in (
    r"\Microsoft\Windows\Flighting\OneSettings\RefreshCache",
    r"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask",
))
TRIGGER_LABELS = {
    "LogonTrigger": "при входе", "BootTrigger": "при запуске системы",
    "TimeTrigger": "по времени", "CalendarTrigger": "по расписанию",
    "IdleTrigger": "при простое", "EventTrigger": "по событию",
    "RegistrationTrigger": "при регистрации", "SessionStateChangeTrigger": "при изменении сеанса",
}


@dataclass(frozen=True)
class TaskEntry:
    command: str
    fingerprint: str
    category: str = "MonitorTasksThirdParty"
    fields: tuple[str, ...] | dict[str, str] = ()
    definition: tuple[int, str] | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class TaskSnapshot:
    entries: dict[str, TaskEntry]
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class TaskDeletion:
    state: Literal["deleted", "missing", "changed", "failed"]
    entry: TaskEntry | None = None
    error: str = ""


def is_system_task(path: str) -> bool:
    return path.casefold().startswith("\\microsoft\\windows\\")


def task_category(path: str, author: str = "") -> str:
    if is_system_task(path):
        return "MonitorTasksWindows"
    parts = path.casefold().strip("\\").split("\\")
    microsoft_author = author.strip().casefold()
    if (
        parts[0] in {"microsoft", "microsoft office", "microsoft edge"}
        or parts[-1].startswith(("microsoftedge", "microsoft edge", "microsoft office", "office "))
        or microsoft_author in {"microsoft", "microsoft corporation"}
        or microsoft_author.startswith("microsoft\\")
    ):
        return "MonitorTasksMicrosoft"
    return "MonitorTasksThirdParty"


def _hresults(error: Exception) -> tuple[int, ...]:
    info = getattr(error, "excepinfo", None)
    codes = (getattr(error, "hresult", None), info[5] if info and len(info) > 5 else None)
    return tuple(code & 0xFFFFFFFF for code in codes if isinstance(code, int) and code)


def _diagnostic(folder: str, operation: str, error: Exception) -> str:
    # COM descriptions and XML parser input may contain task data. Use codes only.
    codes = ", ".join(f"0x{code:08X}" for code in _hresults(error))
    return f"{operation} ({folder}): " + (f"HRESULT {codes}" if codes else type(error).__name__)


@contextmanager
def _com_dispatch():
    import pythoncom
    from win32com.client.dynamic import Dispatch

    initialized = False
    try:
        try:
            pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
            initialized = True
        except pythoncom.com_error as error:
            if 0x80010106 not in _hresults(error):  # Already initialized in a different apartment.
                raise
        yield Dispatch
    finally:
        if initialized:
            pythoncom.CoUninitialize()


def _qualified(name: str) -> str:
    return f"{{{TASK_NS}}}{name}"


def _path_parts(path: str) -> tuple[str, str]:
    parts = path.split("\\")
    if parts[0] or len(parts) < 2 or any(
        not part or part in (".", "..") or "/" in part or "\0" in part for part in parts[1:]
    ):
        raise ValueError("Invalid registered task path")
    parent, name = path.rsplit("\\", 1)
    return parent or "\\", name


def _record_fields(fields: dict[str, str], parent: ET.Element | None, prefix: str, *, skip=()) -> None:
    if parent is None:
        return
    counts: dict[str, int] = {}
    for node in parent:
        name = node.tag.rsplit("}", 1)[-1]
        if name in skip:
            continue
        counts[name] = counts.get(name, 0) + 1
        label = f"{prefix}{name}" + (f" [{counts[name]}]" if counts[name] > 1 else "")
        if len(node):
            _record_fields(fields, node, f"{label} / ")
        else:
            fields[label] = node.text or "задано"


def _definition_xml(definition: ET.Element) -> str:
    return ET.canonicalize(ET.tostring(definition, encoding="unicode"))


def only_start_boundary_changed(path: str, entry: TaskEntry, previous_hash: str, previous_fields: object) -> bool:
    if path.casefold() not in START_BOUNDARY_TASKS or entry.definition is None or not isinstance(previous_fields, dict):
        return False
    enabled, xml = entry.definition
    definition = ET.fromstring(xml)
    triggers = definition.find(_qualified("Triggers"))
    if triggers is None:
        return False
    restored = False
    for index, trigger in enumerate(triggers, 1):
        boundaries = trigger.findall(_qualified("StartBoundary"))
        if not boundaries:
            continue
        label = "Триггер" if index == 1 else f"Триггер {index}"
        old = previous_fields.get(f"{label} / StartBoundary")
        if (len(boundaries) != 1 or len(boundaries[0]) or not boundaries[0].text
                or not isinstance(old, str) or not old or old == "задано"):
            return False
        if boundaries[0].text != old:
            boundaries[0].text = old
            restored = True
    # Previous display fields are candidate values only. The original full hash proves the match.
    return restored and stable_hash(f"{path}|{enabled}|{_definition_xml(definition)}") == previous_hash


def _entry(task, path: str) -> TaskEntry:
    raw_xml = task.Xml
    root = ET.fromstring(raw_xml)
    actions = root.find(_qualified("Actions"))
    if root.tag != _qualified("Task") or actions is None:
        raise ValueError("Invalid task XML")

    display = []
    fields: dict[str, str] = {}
    for index, action in enumerate(actions, 1):
        suffix = "" if index == 1 else f" (действие {index})"
        kind = action.tag.rsplit("}", 1)[-1]
        if kind == "Exec":
            command = action.findtext(_qualified("Command"), "")
            arguments = action.findtext(_qualified("Arguments"), "")
            directory = action.findtext(_qualified("WorkingDirectory"), "")
            fields["Команда" + suffix] = command or kind
            if arguments:
                fields["Аргументы" + suffix] = arguments
            if directory:
                fields["Рабочая папка" + suffix] = directory
            text = " ".join(part for part in (command, arguments) if part)
            if directory:
                text += f" (Рабочая папка: {directory})"
            display.append(text or kind)
        else:
            identifier = action.findtext(_qualified("ClassId")) or action.get("id")
            display.append(f"{kind}: {identifier}" if identifier else kind)
            fields["Команда" + suffix] = display[-1]

    definition = ET.Element("Definition")
    for name in ("Actions", "Triggers", "Principals", "Settings"):
        section = root.find(_qualified(name))
        if section is None:
            continue
        for node in section.iter():
            if len(node) and node.text and not node.text.strip():
                node.text = None
            if node.tail and not node.tail.strip():
                node.tail = None
        definition.append(section)
    xml = _definition_xml(definition)
    enabled = int(bool(task.Enabled))
    # Keep COM-1 fingerprints: only definition sections and Enabled, never runtime properties.
    author = root.findtext(f"{_qualified('RegistrationInfo')}/{_qualified('Author')}", "")
    fields["Состояние"] = "включено" if enabled else "отключено"
    triggers = root.find(_qualified("Triggers"))
    if triggers is not None:
        for index, trigger in enumerate(triggers, 1):
            label = "Триггер" if index == 1 else f"Триггер {index}"
            kind = trigger.tag.rsplit("}", 1)[-1]
            fields[label] = TRIGGER_LABELS.get(kind, kind)
            _record_fields(fields, trigger, f"{label} / ")
    _record_fields(fields, root.find(_qualified("Principals")), "Учётная запись / ")
    _record_fields(fields, root.find(_qualified("Settings")), "Параметр / ", skip=("Enabled",))
    # The application's own registration also monitors metadata outside the COM-1 sections.
    if is_logon_task_path(path):
        full_xml = ET.canonicalize(raw_xml, with_comments=True)
        fingerprint = sha256(f"{path}|{enabled}|{full_xml}".encode("utf-8")).hexdigest()
    else:
        fingerprint = stable_hash(f"{path}|{enabled}|{xml}")
    return TaskEntry(
        "; ".join(display), fingerprint, task_category(path, author),
        fields, (enabled, xml) if path.casefold() in START_BOUNDARY_TASKS else None,
    )


def _walk(folder, path: str, entries: dict[str, TaskEntry], errors: list[str]) -> None:
    try:
        for task in folder.GetTasks(1):
            try:
                task_path = task.Path
                parent, _name = _path_parts(task_path)
                if parent.casefold() != path.casefold():
                    raise ValueError("Task is outside the enumerated folder")
                entries[task_path] = _entry(task, task_path)
            except Exception as error:
                errors.append(_diagnostic(path, "Чтение задания", error))
    except Exception as error:
        errors.append(_diagnostic(path, "Перечисление заданий", error))

    try:
        for child in folder.GetFolders(0):
            try:
                child_path = child.Path
                parent, _name = _path_parts(child_path)
                if parent.casefold() != path.casefold():
                    raise ValueError("Invalid subfolder")
                _walk(child, child_path, entries, errors)
            except Exception as error:
                errors.append(_diagnostic(path, "Чтение папки", error))
    except Exception as error:
        errors.append(_diagnostic(path, "Перечисление папок", error))


def _scan(dispatch, entries: dict[str, TaskEntry], errors: list[str]) -> None:
    service = dispatch("Schedule.Service")
    service.Connect()
    _walk(service.GetFolder("\\"), "\\", entries, errors)


def scan_tasks() -> TaskSnapshot:
    entries: dict[str, TaskEntry] = {}
    errors: list[str] = []
    try:
        with _com_dispatch() as dispatch:
            _scan(dispatch, entries, errors)
    except Exception as error:
        errors.append(_diagnostic("\\", "Подключение к планировщику", error))
    return TaskSnapshot(entries, tuple(dict.fromkeys(errors)))


def _delete(dispatch, path: str, parent: str, name: str, fingerprint: str) -> TaskDeletion:
    service = dispatch("Schedule.Service")
    service.Connect()
    try:
        folder = service.GetFolder(parent)
        task = folder.GetTask(name)
    except Exception as error:
        if NOT_FOUND.intersection(_hresults(error)):
            return TaskDeletion("missing")
        raise

    if task.Path.casefold() != path.casefold():
        return TaskDeletion("failed", error="Путь зарегистрированного задания не совпадает")
    current = _entry(task, task.Path)
    if current.fingerprint != fingerprint:
        return TaskDeletion("changed", current)
    try:
        folder.DeleteTask(name, 0)
    except Exception as error:
        if NOT_FOUND.intersection(_hresults(error)):
            return TaskDeletion("missing")
        raise
    return TaskDeletion("deleted")


def delete_task(path: str, fingerprint: str, *, system_confirmed: bool = False) -> TaskDeletion:
    if is_system_task(path) and not system_confirmed:
        return TaskDeletion("failed", error="Для системного задания требуется отдельное подтверждение")
    parent = "\\"
    try:
        parent, name = _path_parts(path)
        with _com_dispatch() as dispatch:
            try:
                return _delete(dispatch, path, parent, name, fingerprint)
            except Exception as error:
                return TaskDeletion("failed", error=_diagnostic(parent, "Удаление задания", error))
    except Exception as error:
        return TaskDeletion("failed", error=_diagnostic(parent, "Подключение к планировщику", error))
