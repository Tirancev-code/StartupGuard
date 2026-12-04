from __future__ import annotations

import json
from dataclasses import replace
import os
import re
import threading
from time import monotonic
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Iterable, List

from config_store import ConfigStore, Paths
from scanners import (delete_registry_value, delete_task, file_content_fingerprint, scan_folders, scan_registry,
                      scan_tasks, stable_hash, startup_shortcut_fingerprint, verify_deferred_registry_value)
from task_scanner import (START_BOUNDARY_TASKS, TASK_CATEGORIES, TASK_FIELDS, TRIGGER_LABELS,
                          TaskDeletion, TaskEntry, TaskSnapshot, is_logon_task_path, is_system_task, only_start_boundary_changed)
from logon_task import LogonState, logon_task, read_receipt
from service_scanner import (SERVICE_ACTIONS, SERVICE_CATEGORIES, SERVICE_FIELDS, START_MODES,
                             USER_SERVICE, USER_SERVICE_BITS, USER_SERVICE_INSTANCE,
                             ServiceEntry, ServiceSnapshot, perform_action, probe_actions, scan_services, service_key)


RULE_VALUE = "*"
RULE_FILE_NAME = "RULE FILE NAME || "
RULE_REG_EXACT = "RULE REG EXACT || "
RULE_REG_PREFIX = "RULE REG PREFIX || "
RULE_TASK_EXACT = "RULE TASK EXACT || "
RULE_TASK_PREFIX = "RULE TASK PREFIX || "


@dataclass
class ReviewItem:
    key: str
    display_name: str
    item_type: str
    detail: str
    status: str
    item_hash: str
    allowed: bool
    task_changes: str = ""
    informational: bool = False
    file_content_hash: str | None = None


class MonitorEngine:
    def __init__(self, store: ConfigStore, paths: Paths) -> None:
        self.store = store
        self.paths = paths
        self.lock = threading.RLock()
        self.cancelled: Dict[str, datetime] = {}
        self.settings: Dict[str, str] = {}
        self.folders: Dict[str, str] = {}
        self.registry_tokens: Dict[str, str] = {}
        self.allowed: Dict[str, str] = {}
        self.denied: Dict[str, str] = {}
        self.base_folders: Dict[str, str] = {}
        self.base_registry: Dict[str, str] = {}
        self.base_tasks: Dict[str, str] = {}
        self.cached_tasks: dict[str, TaskEntry] = {}
        self.last_task_scan: float | None = None
        self.task_snapshot: TaskSnapshot | None = None
        self.task_baseline_current = False
        self.task_baseline_created_this_snapshot = False
        self.task_rechecks: set[str] = set()
        self.task_dismissed: dict[str, str] = {}
        self.task_details_current = False
        self.task_details: dict[str, dict[str, list[str] | dict[str, str]]] = {}
        self.task_scan_requested = False
        self.service_snapshot: ServiceSnapshot | None = None
        self.last_service_scan: float | None = None
        self.last_startup_scan: float | None = None
        self.base_services, self.service_details = self.store.load_service_baseline()
        self.service_baseline_ready = self.store.service_baseline_is_ready()
        self.last_log_entries: Dict[
            tuple[str, str, str, str, str],
            datetime,
        ] = {}
        self.reload_all(create_baselines=True)
        self.initialise_logging()

    def reload_all(self, create_baselines: bool = False) -> None:
        with self.lock:
            previous = self.settings
            self.settings = self.store.load_settings()
            if previous.get("MonitorTasks", "1") != self.settings.get("MonitorTasks", "1"):
                self.last_task_scan = None
                self.task_snapshot = None
            self.folders, self.registry_tokens = self.store.load_locations()
            self.allowed, self.denied = self.store.load_allowed_denied()
            if create_baselines:
                self.create_baselines_if_needed()
            self.base_folders, self.base_registry, self.base_tasks = self.store.load_baselines()
            self.task_baseline_current = self.store.task_baseline_is_current()
            self.task_details_current, raw_details = self.store.load_task_details()
            if self.task_details_current:
                self.task_details = {}
                for key, value in raw_details.items():
                    try:
                        fields = json.loads(value)
                    except ValueError:
                        continue
                    if isinstance(fields, dict):
                        self.task_details[key] = {
                            fingerprint: values for fingerprint, values in fields.items()
                            if (isinstance(values, list) and len(values) == len(TASK_FIELDS)
                                and all(isinstance(text, str) for text in values))
                            or (isinstance(values, dict) and all(isinstance(text, str) for text in values.values()))
                        }

    def create_baselines_if_needed(self) -> None:
        if self.settings.get("PersistentBaseline", "1") != "1":
            return
        if not self.paths.base_startup.exists():
            folders = scan_folders(self.folders)
            registry = scan_registry(self.registry_tokens) if self.settings.get("Registry", "1") == "1" else {}
            self.store.save_startup_baseline(folders, registry)

    def initialise_logging(self) -> None:
        if self.settings.get("ClearLogOnStart", "0") == "1":
            self.paths.log.write_text(
                "",
                encoding="utf-8",
            )
            return

        if not self.paths.log.exists():
            return

        cutoff = datetime.now() - timedelta(days=30)
        kept: List[str] = []

        for line in self.paths.log.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines():
            try:
                timestamp = datetime.strptime(
                    line[:19],
                    "%Y-%m-%d %H:%M:%S",
                )
            except ValueError:
                continue

            if timestamp >= cutoff:
                kept.append(line)

        self.paths.log.write_text(
            "\n".join(kept) + ("\n" if kept else ""),
            encoding="utf-8",
        )

        self._trim_log_to_size()

    def _trim_log_to_size(self) -> None:
        maximum_size = 1024 * 1024
        target_size = 750 * 1024

        if not self.paths.log.exists():
            return

        try:
            if self.paths.log.stat().st_size <= maximum_size:
                return

            lines = self.paths.log.read_bytes().splitlines(
                keepends=True
            )
        except OSError:
            return

        kept_lines: List[bytes] = []
        kept_size = 0

        for line in reversed(lines):
            line_size = len(line)

            if kept_size + line_size > target_size:
                break

            kept_lines.append(line)
            kept_size += line_size

        kept_lines.reverse()

        try:
            self.paths.log.write_bytes(
                b"".join(kept_lines)
            )
        except OSError:
            return

    def log(
        self,
        event: str,
        item_type: str,
        key: str,
        detail: str,
        status: str,
    ) -> None:
        now = datetime.now()
        if item_type in ("task", "service"):
            key = key.replace(" | ", " │ ")
            detail = detail.replace(" | ", " │ ").replace("\n", "; ")

        safe = [
            part.replace("\r", " ").replace("\n", " ")
            for part in (
                event,
                item_type,
                key,
                detail,
                status,
            )
        ]

        signature = tuple(safe)

        with self.lock:
            previous_time = self.last_log_entries.get(
                signature
            )

            if (
                event != "SERVICE_ACTION" and previous_time is not None
                and now - previous_time
                < timedelta(seconds=60)
            ):
                return

            self.last_log_entries[signature] = now

            cutoff = now - timedelta(seconds=60)
            self.last_log_entries = {
                entry: entry_time
                for entry, entry_time
                in self.last_log_entries.items()
                if entry_time >= cutoff
            }

            timestamp = now.strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            with self.paths.log.open(
                "a",
                encoding="utf-8",
            ) as handle:
                handle.write(
                    f"{timestamp} | {' | '.join(safe)}\n"
                )

            self._trim_log_to_size()

    def interval(self, key: str) -> float:
        return int(self.settings[key]) / 1000

    def _remaining(self, last: float | None, key: str) -> float:
        return 0 if last is None else last + self.interval(key) - monotonic()

    def next_monitor_delay(self) -> float:
        delays = [self._remaining(self.last_startup_scan, "MonitorTime"),
                  self._remaining(self.last_service_scan, "MonitorTimeServices")]
        if self.settings.get("MonitorTasks", "1") == "1":
            delays.append(0 if self.task_scan_requested else self._remaining(self.last_task_scan, "MonitorTimeTasks"))
        return max(0, min(delays))

    def startup_scan_due(self) -> bool:
        return self._remaining(self.last_startup_scan, "MonitorTime") <= 0

    def monitor_tick(self, *, scan_startup: bool = True, defer_review: bool = False) -> List[ReviewItem]:
        # SCM may block; the worker serializes operations without holding the GUI's engine lock.
        fresh_services = (scan_services() if self._remaining(self.last_service_scan, "MonitorTimeServices") <= 0
                          else None)
        with self.lock:
            self.allowed, self.denied = self.store.load_allowed_denied()
            self._clean_cancelled()
            current_files = scan_folders(self.folders) if scan_startup else {}
            current_registry = scan_registry(self.registry_tokens) if scan_startup and self.settings.get("Registry", "1") == "1" else {}
            if scan_startup:
                self.last_startup_scan = monotonic()
            current_tasks = self._current_tasks()
            own_task_baseline = self._logon_task_baseline() if any(map(is_logon_task_path, current_tasks)) else {}

            items: List[ReviewItem] = []
            for key, item_hash in current_files.items():
                previous_count = len(items)
                self._process_item(items, key, Path(key).name, "file", key, item_hash, self.base_folders,
                                   defer_review=defer_review)
                if defer_review and len(items) > previous_count:
                    try:
                        current = file_content_fingerprint(key)
                    except OSError:
                        items[-1].task_changes = "Не удалось прочитать файл для проверки содержимого."
                    else:
                        if current is None:
                            items.pop()
                        else:
                            items[-1].file_content_hash = current
            for key, item_hash in current_registry.items():
                display = key.rsplit("|", 1)[-1] or "(Default)"
                self._process_item(items, key, display, "reg", key, item_hash, self.base_registry,
                                   defer_review=defer_review)
            for name, entry in current_tasks.items():
                if self.task_dismissed.get(name) == entry.fingerprint:
                    continue
                self.task_dismissed.pop(name, None)
                if name in self.task_rechecks:
                    items.append(self._changed_task(name, entry))
                else:
                    if self._ignore_task_start_boundary(name, entry):
                        continue
                    baseline = (own_task_baseline if is_logon_task_path(name)
                                else self.base_tasks if self.task_baseline_current else {})
                    changes = self._task_changes(name, entry, self.denied.get(name) or self.allowed.get(name) or baseline.get(name))
                    previous_count = len(items)
                    self._process_item(
                        items, name, name, "task", entry.command, entry.fingerprint,
                        baseline,
                        task_auto_delete=(self.task_snapshot is not None and not self.task_snapshot.errors),
                        task_changes=changes,
                        defer_review=defer_review,
                    )
                    if len(items) > previous_count and not items[-1].task_changes:
                        items[-1].task_changes = changes

            self._process_services(items, fresh_services)

            if not defer_review and self.settings.get("ShowReview", "1") == "0":
                remaining: List[ReviewItem] = []

                for item in items:
                    if item.item_type in ("task", "service"):
                        # Services always require explicit confirmation; task protection is handled above.
                        remaining.append(item)
                        continue
                    denied_rule = self._matching_decision_rule(
                        self.denied,
                        item.key,
                        item.display_name,
                        item.item_type,
                    )

                    allowed_rule = self._matching_decision_rule(
                        self.allowed,
                        item.key,
                        item.display_name,
                        item.item_type,
                    )

                    if item.key in self.denied or denied_rule:
                        self.remove_item(item)
                    elif (
                        item.key not in self.allowed
                        and not allowed_rule
                    ):
                        remaining.append(item)

                items = remaining

            return items

    def _service_enabled(self, category: str) -> bool:
        return self.settings.get(category, "1") == "1"

    def _process_services(self, items: list[ReviewItem], fresh: ServiceSnapshot | None) -> None:
        if fresh is not None:
            if fresh != self.service_snapshot:
                self.service_snapshot = fresh
            self.last_service_scan = monotonic()
            for detail in fresh.errors:
                self.log("SERVICE_SCAN_ERROR", "service", "SCM", detail, "WARNING" if fresh.entries else "FAILED")
        snapshot = self.service_snapshot
        if snapshot is None:
            return
        if not any(self._service_enabled(category) for category in SERVICE_CATEGORIES):
            return  # Keep the inventory available for manual management.
        for name, detail in snapshot.unreadable_user_services:
            key = service_key(name)
            if key not in self.cancelled and key not in snapshot.entries:
                items.append(ReviewItem(key, name, "service", detail, "Unverified", "", False, informational=True))
        persist_baseline = self.settings.get("PersistentBaseline", "1") == "1"
        if persist_baseline and not self.service_baseline_ready and not snapshot.errors:
            baseline = self.base_services.copy()
            details = self.service_details.copy()
            for key, entry in snapshot.entries.items():
                if key in baseline:
                    continue
                baseline[key] = entry.fingerprint
                previous = self.denied.get(key) or self.allowed.get(key)
                fields = self._service_fields(key, previous)
                known = {previous: fields} if previous and fields else {}
                known[entry.fingerprint] = entry.fields
                details[key] = json.dumps(known, ensure_ascii=False)
            try:
                self.store.save_service_baseline(baseline, details)
            except OSError as error:
                self.log("SERVICE_SCAN_ERROR", "service", "BaseServices.ini", type(error).__name__, "FAILED")
                return
            self.base_services, self.service_details = baseline, details
            self.service_baseline_ready = True
            self.log("SERVICE_BASELINE", "service", "BaseServices.ini", f"Служб в исходном списке: {len(baseline)}", "SUCCESS")

        for key, entry in snapshot.entries.items():
            if not self._service_enabled(entry.category):
                continue
            if not self.service_baseline_ready and snapshot.errors and not entry.service_type & USER_SERVICE_BITS:
                continue  # Wait for a complete scan before reviewing ordinary services without a ready baseline.
            fingerprint = entry.fingerprint
            if self.denied.get(key) == fingerprint and entry.start_type == 4:
                continue  # The requested restriction is already in place.
            previous = self.denied.get(key) or self.allowed.get(key) or self.base_services.get(key)
            if previous is None and entry.service_type & USER_SERVICE_INSTANCE:
                if self._known_user_service_instance(entry, snapshot):
                    continue
            fields = self._service_fields(key, previous)
            changes = "\n".join(f"{label}: {old} → {new}" for label, old, new in zip(SERVICE_FIELDS, fields, entry.fields)
                                if old != new) if fields else ""
            if not changes and previous != fingerprint and entry.service_type & USER_SERVICE_INSTANCE:
                changes = "Не удалось подтвердить конфигурацию экземпляра по доверенному шаблону и предыдущему экземпляру."
            start = len(items)
            self._process_item(items, key, entry.name, "service", entry.command, fingerprint, self.base_services,
                               task_changes=changes)
            if len(items) > start:
                items[-1].task_changes = changes

    def _known_user_service_instance(self, entry: ServiceEntry, snapshot: ServiceSnapshot) -> bool:
        if not entry.template_name:
            return False
        template = snapshot.entries.get(service_key(entry.template_name))
        if (template is None or template.service_type & USER_SERVICE_BITS != USER_SERVICE
                or template.service_type & 0x30 != entry.service_type & 0x30
                or template.key in self.denied
                or (self.allowed.get(template.key) or self.base_services.get(template.key)) != template.fingerprint):
            return False
        # Compare the same controlled fields using the previous name in the legacy hash.
        # Do not project a deny decision, or save an inferred allow for the new LUID.
        trusted = self.base_services | self.allowed
        pattern = re.compile(re.escape(template.key) + r"_[0-9a-f]+")
        for key in trusted:
            if key in self.denied or not pattern.fullmatch(key):
                continue
            live = snapshot.entries.get(key)
            if live is not None and (live.template_name != entry.template_name or live.fingerprint != trusted[key]):
                continue
            old_name = entry.template_name + key[len(template.key):]
            if entry.fingerprint_for(old_name) == trusted[key]:
                return True
        return False

    def service_menu_actions(self, entry: ServiceEntry) -> set[str]:
        available, errors = probe_actions(entry)
        for action, error in errors.items():
            self.log("SERVICE_PROBE", "service", entry.key, f"{SERVICE_ACTIONS.get(action, action)}: {error}", "WARNING")
        allowed, denied = self.store.load_allowed_denied()
        if entry.key in denied:
            available.difference_update(("start", "restart", "auto", "delayed", "manual"))
            if entry.start_type == 4 and denied[entry.key] == entry.fingerprint:
                available.discard("deny")
        if allowed.get(entry.key) == entry.fingerprint and entry.key not in denied:
            available.discard("allow")
        return available

    def manage_service(self, entry: ServiceEntry, action: str, *, system_confirmed: bool = False) -> str:
        with self.lock:
            self.allowed, self.denied = self.store.load_allowed_denied()
            denied_before = self.denied.get(entry.key)
            blocked = denied_before is not None and action in ("start", "restart", "auto", "delayed", "manual")
        if blocked:
            observed, error = None, "Служба запрещена. Сначала разрешите её явно."
        else:
            observed, error = perform_action(entry, action, system_confirmed=system_confirmed)

        with self.lock:
            if observed is None:
                # The SCM call may have partially succeeded; refresh without accepting anything.
                self.last_service_scan = None
            else:
                snapshot = self.service_snapshot
                entries = dict(snapshot.entries) if snapshot else {}
                entries[entry.key] = observed
                updated = ServiceSnapshot(entries, snapshot.errors if snapshot else (),
                                          snapshot.unreadable_user_services if snapshot else ())
                if updated != snapshot:
                    self.service_snapshot = updated
                try:
                    self._record_service_action(entry, observed, action)
                except OSError as exc:
                    error = f"Операция SCM выполнена, но не удалось сохранить решение: {type(exc).__name__}"
                    self.base_services, self.service_details = self.store.load_service_baseline()
                    self.allowed, self.denied = self.store.load_allowed_denied()
            label = SERVICE_ACTIONS.get(action, action)
            detail = error or "выполнено"
            if not error and observed is not None:
                if action in START_MODES or action == "deny":
                    detail = f"{entry.start_label} → {observed.start_label}"
                elif action == "allow":
                    detail = "текущая конфигурация разрешена"
            self.log("SERVICE_ACTION", "service", entry.key, f"{label}: {detail}", "FAILED" if error else "SUCCESS")
        return error

    def _record_service_action(self, before: ServiceEntry, after: ServiceEntry, action: str) -> None:
        key = before.key
        self.allowed, self.denied = self.store.load_allowed_denied()
        allowed, denied = self.allowed.copy(), self.denied.copy()
        old_details = self.service_details.get(key)
        old_base = self.base_services.get(key)
        if action == "allow":
            self.allowed[key] = after.fingerprint
            self.denied.pop(key, None)
        elif action == "deny":
            self.denied[key] = after.fingerprint
            self.allowed.pop(key, None)
        elif action in START_MODES:
            target = self.denied if key in self.denied else self.allowed if key in self.allowed else self.base_services
            previous = target.get(key)
            if previous != before.fingerprint:
                fields = self._service_fields(key, previous)
                if len(fields) != len(SERVICE_FIELDS):
                    return  # No trusted configuration to update; keep the service pending review.
                # Apply only the startup-mode edit to the previously trusted command and account.
                after = replace(after, command=fields[1], account=fields[2])
            target[key] = after.fingerprint
        else:
            return  # Runtime state is not part of the fingerprint.
        self._remember_service(after)
        if old_details != self.service_details.get(key) or old_base != self.base_services.get(key):
            self.store.save_service_baseline(self.base_services, self.service_details, ready=self.service_baseline_ready)
        if (allowed, denied) != (self.allowed, self.denied):
            self.store.save_allowed_denied(self.allowed, self.denied)
        self.cancelled.pop(key, None)

    def _service_fields(self, key: str, fingerprint: str | None) -> tuple[str, ...]:
        try:
            fields = json.loads(self.service_details.get(key, "{}")).get(fingerprint, ())
        except (ValueError, AttributeError):
            return ()
        return tuple(fields) if isinstance(fields, list) and all(isinstance(value, str) for value in fields) else ()

    def _remember_service(self, entry: ServiceEntry) -> None:
        key = entry.key
        baseline_hash = self.base_services.get(key)
        baseline_fields = self._service_fields(key, baseline_hash)
        fields = {baseline_hash: baseline_fields} if baseline_hash and baseline_fields else {}
        fields[entry.fingerprint] = entry.fields
        self.service_details[key] = json.dumps(fields, ensure_ascii=False)

    def _current_tasks(self) -> dict[str, TaskEntry]:
        if self.settings.get("MonitorTasks", "1") != "1":
            self.last_task_scan = None
            self.task_snapshot = None
            return {}

        interval = self.interval("MonitorTimeTasks")
        migration_pending = self.settings.get("PersistentBaseline", "1") == "1" and not self.task_baseline_current
        if self.task_scan_requested or self.last_task_scan is None or monotonic() - self.last_task_scan >= interval:
            self.task_scan_requested = False
            snapshot = scan_tasks()
            self.last_task_scan = monotonic()
            self.task_baseline_created_this_snapshot = False
            if not snapshot.errors:
                self.cached_tasks = snapshot.entries.copy()
                self.task_rechecks.intersection_update(snapshot.entries)
                self.task_dismissed = {path: fingerprint for path, fingerprint in self.task_dismissed.items()
                                       if path in snapshot.entries and snapshot.entries[path].fingerprint == fingerprint}
                if migration_pending or (self.task_baseline_current and not self.task_details_current):
                    hashes = ({path: entry.fingerprint for path, entry in snapshot.entries.items() if not is_logon_task_path(path)}
                              if migration_pending else self.base_tasks)
                    details = {
                        path: {entry.fingerprint: self._task_field_values(entry)}
                        for path, entry in snapshot.entries.items()
                        if entry.fields and entry.fingerprint in (hashes.get(path), self.allowed.get(path), self.denied.get(path))
                    }
                    try:
                        self._save_task_details(hashes, details, migrate=migration_pending)
                    except OSError as error:
                        detail = f"Не удалось сохранить базу заданий ({type(error).__name__})"
                        snapshot = TaskSnapshot(snapshot.entries, (detail,))
                    else:
                        self.base_tasks = hashes
                        self.task_baseline_current = True
                        self.task_details_current = True
                        self.task_details = details
                        self.task_baseline_created_this_snapshot = migration_pending
                        detail = "Переход на COM" if migration_pending else "Добавлены сведения о конфигурации заданий"
                        self.log("TASK_BASELINE_MIGRATED", "task", "BaseTasks.ini", f"{detail}; задач: {len(hashes)}", "SUCCESS")
                elif self.task_details_current:
                    upgraded = False
                    for path, entry in snapshot.entries.items():
                        known = self.task_details.get(path, {})
                        if isinstance(entry.fields, dict) and isinstance(known.get(entry.fingerprint), list):
                            known[entry.fingerprint] = entry.fields
                            upgraded = True
                    if upgraded:
                        self._write_task_details()

            self.task_snapshot = snapshot
            for detail in snapshot.errors:
                self.log("TASK_SCAN_ERROR", "task", "", detail, "WARNING" if snapshot.entries else "FAILED")

        if migration_pending or self.task_baseline_created_this_snapshot or self.task_snapshot is None:
            return {}
        entries = self.task_snapshot.entries if self.task_snapshot.errors else self.cached_tasks
        categories = self._monitored_categories()
        return {key: entry for key, entry in entries.items() if entry.category in categories}

    def _monitored_categories(self) -> frozenset[str]:
        return frozenset(key for key in TASK_CATEGORIES if self.settings.get(key, "1") == "1")

    def request_task_scan(self) -> None:
        self.task_scan_requested = True

    def _logon_task_baseline(self) -> dict[str, str]:
        try:
            receipt = read_receipt()
        except OSError as error:
            self.log("LOGON_TASK", "task", "StartupGuard", f"Не удалось прочитать отпечаток: {type(error).__name__}", "FAILED")
            return {}
        return {receipt[0]: receipt[1]} if receipt else {}

    def configure_logon(self, enabled: bool | None) -> LogonState:
        state = logon_task(enabled)
        if enabled is not None:
            self.request_task_scan()
        if enabled is not None or state.error:
            detail = {None: "Проверка", True: "Включение или обновление", False: "Отключение"}[enabled]
            self.log("LOGON_TASK", "task", "StartupGuard", f"{detail}: {state.error or 'выполнено'}",
                     "FAILED" if state.error else "SUCCESS")
        return state

    @staticmethod
    def _task_field_values(entry: TaskEntry) -> list[str] | dict[str, str]:
        return entry.fields if isinstance(entry.fields, dict) else list(entry.fields)

    def _ignore_task_start_boundary(self, path: str, entry: TaskEntry) -> bool:
        if path.casefold() not in START_BOUNDARY_TASKS or path in self.denied:
            return False
        if self._matching_decision_rule(self.denied, path, path, "task"):
            return False
        previous = self.allowed.get(path, self.base_tasks.get(path) if self.task_baseline_current else None)
        return bool(previous and previous != entry.fingerprint and only_start_boundary_changed(
            path, entry, previous, self.task_details.get(path, {}).get(previous),
        ))

    def _save_task_details(self, hashes, details, *, migrate=False) -> None:
        self.store.save_task_baseline(hashes, migrate=migrate, details={
            path: json.dumps(fields, ensure_ascii=False) for path, fields in details.items()
        })

    def _task_changes(self, path: str, entry: TaskEntry, previous: str | None) -> str:
        if not previous or previous in (entry.fingerprint, RULE_VALUE):
            return ""
        before = self.task_details.get(path, {}).get(previous)
        if not before or not entry.fields:
            return "Предыдущие сведения о конфигурации недоступны."
        if isinstance(entry.fields, dict):
            after = entry.fields
            if isinstance(before, list):
                # The old display summaries had no lossless field boundaries; compare only known values.
                command, enabled, trigger, launch = before
                before = {"Состояние": enabled}
                if "; " not in command and not any("(действие " in key for key in after):
                    before["Команда"] = command
                old_trigger = re.match(r"^Triggers/([A-Za-z]+Trigger)(?:[/@=;]|$)", trigger)
                if old_trigger and "Триггер 2" not in after:
                    kind = old_trigger[1]
                    before["Триггер"] = TRIGGER_LABELS.get(kind, kind)
                old_args = re.match(r"^1\. Аргументы: (.*?); рабочая папка: (.*?); (?:Principals|—)", launch, re.DOTALL)
                if old_args:
                    before["Аргументы"], before["Рабочая папка"] = old_args.groups()
                labels = before
            else:
                labels = dict.fromkeys((*after, *before))
            changes = ((label, before.get(label, "—"), after.get(label, "—")) for label in labels)
        elif isinstance(before, list):
            changes = zip(TASK_FIELDS, before, entry.fields)
        else:
            return "Предыдущие сведения о конфигурации недоступны."
        return "\n".join(f"{label}: {old} → {new}" for label, old, new in changes if old != new) or "Изменились другие поля определения задания."

    def _changed_task(self, path: str, entry: TaskEntry, previous: str | None = None) -> ReviewItem:
        return ReviewItem(path, path, "task", entry.command, "Modified", entry.fingerprint, False,
                          self._task_changes(path, entry, previous or self.base_tasks.get(path)))

    @staticmethod
    def _matching_decision_rule(
        values: Dict[str, str],
        key: str,
        display_name: str,
        item_type: str,
    ) -> str:
        for rule_key, marker in values.items():
            if marker != RULE_VALUE:
                continue

            if (
                item_type == "file"
                and rule_key.startswith(RULE_FILE_NAME)
            ):
                expected_name = rule_key[
                    len(RULE_FILE_NAME):
                ].strip()

                if (
                    expected_name
                    and display_name.casefold()
                    == expected_name.casefold()
                ):
                    return rule_key

            elif item_type == "reg":
                if "|" not in key:
                    continue

                registry_path, value_name = key.rsplit(
                    "|",
                    1,
                )

                if rule_key.startswith(RULE_REG_EXACT):
                    rule = rule_key[
                        len(RULE_REG_EXACT):
                    ]

                    if "|" not in rule:
                        continue

                    rule_path, rule_value = rule.rsplit(
                        "|",
                        1,
                    )

                    if (
                        registry_path.casefold()
                        == rule_path.casefold()
                        and value_name.casefold()
                        == rule_value.casefold()
                    ):
                        return rule_key

                elif rule_key.startswith(RULE_REG_PREFIX):
                    rule = rule_key[
                        len(RULE_REG_PREFIX):
                    ]

                    if "|" not in rule:
                        continue

                    rule_path, rule_prefix = rule.rsplit(
                        "|",
                        1,
                    )

                    if (
                        rule_prefix
                        and registry_path.casefold()
                        == rule_path.casefold()
                        and value_name.casefold().startswith(
                            rule_prefix.casefold()
                        )
                    ):
                        return rule_key

            elif (
                item_type == "task"
                and rule_key.startswith(RULE_TASK_EXACT)
            ):
                expected_name = rule_key[
                    len(RULE_TASK_EXACT):
                ].strip()

                if (
                    expected_name
                    and key.casefold()
                    == expected_name.casefold()
                ):
                    return rule_key

            elif (
                item_type == "task"
                and rule_key.startswith(RULE_TASK_PREFIX)
            ):
                expected_prefix = rule_key[
                    len(RULE_TASK_PREFIX):
                ].strip()

                if (
                    expected_prefix
                    and key.casefold().startswith(
                        expected_prefix.casefold()
                    )
                ):
                    return rule_key

        return ""

    def _process_item(
        self,
        output: List[ReviewItem],
        key: str,
        display_name: str,
        item_type: str,
        detail: str,
        item_hash: str,
        baseline: Dict[str, str],
        *,
        task_auto_delete: bool = True,
        task_changes: str = "",
        defer_review: bool = False,
    ) -> None:
        if key in self.cancelled:
            return

        default_allowed = (
            self.settings.get(
                "DefaultCheckReviewItems",
                "1",
            )
            == "1"
        )
        automatic = self.settings.get("NotifyDeniedAgain", "1") != "1"
        if item_type == "service":
            automatic = False
        if item_type == "task":
            automatic = (
                (automatic or self.settings.get("ShowReview", "1") == "0")
                and task_auto_delete
                and not is_system_task(key)
                # Old exact fingerprints cannot authorize deletion of the new definition.
                and self.denied.get(key, item_hash) == item_hash
            )
        automatic = automatic and not defer_review

        denied_rule = self._matching_decision_rule(
            self.denied,
            key,
            display_name,
            item_type,
        )

        if denied_rule:
            item = ReviewItem(
                key=key,
                display_name=display_name,
                item_type=item_type,
                detail=detail,
                status="Denied rule matched",
                item_hash=item_hash,
                allowed=False,
            )

            if automatic:
                self.log(
                    "DETECT_DENIED_RULE",
                    item_type,
                    key,
                    f"{detail} | Rule: {denied_rule}",
                    "AUTO_DELETE",
                )
                self._remove_automatically(item, output)
                return

            self.log(
                "DETECT_DENIED_RULE",
                item_type,
                key,
                f"{task_changes or detail} | Rule: {denied_rule}",
                "DENIED_RULE_MATCHED",
            )
            output.append(item)
            return

        if key in self.denied:
            status = (
                "Denied item reappeared"
                if self.denied[key] == item_hash
                else "Denied item recreated"
            )
            event = (
                "DETECT_DENIED_REAPPEARED"
                if self.denied[key] == item_hash
                else "DETECT_RECREATED"
            )

            if automatic:
                item = ReviewItem(
                    key=key,
                    display_name=display_name,
                    item_type=item_type,
                    detail=detail,
                    status=status,
                    item_hash=item_hash,
                    allowed=False,
                )
                self.log(
                    event,
                    item_type,
                    key,
                    detail,
                    "AUTO_DELETE",
                )
                self._remove_automatically(item, output)
                return

            self.log(
                event,
                item_type,
                key,
                task_changes or detail,
                status.upper().replace(
                    " ",
                    "_",
                ),
            )
            output.append(
                ReviewItem(
                    key,
                    display_name,
                    item_type,
                    detail,
                    status,
                    item_hash,
                    False,
                )
            )
            return

        allowed_rule = "" if item_type == "task" and is_logon_task_path(key) else self._matching_decision_rule(
            self.allowed,
            key,
            display_name,
            item_type,
        )

        if allowed_rule:
            return

        if key in self.allowed:
            if self.allowed[key] == item_hash:
                return

            self.log(
                "DETECT_MODIFIED",
                item_type,
                key,
                task_changes or detail,
                "ALLOWED_ITEM_MODIFIED",
            )
            output.append(
                ReviewItem(
                    key,
                    display_name,
                    item_type,
                    detail,
                    "Modified",
                    item_hash,
                    True,
                )
            )
            return

        if key in baseline:
            if baseline[key] == item_hash:
                return

            self.log(
                "DETECT_MODIFIED",
                item_type,
                key,
                task_changes or detail,
                "BASELINE_ITEM_MODIFIED",
            )
            output.append(
                ReviewItem(
                    key,
                    display_name,
                    item_type,
                    detail,
                    "Modified",
                    item_hash,
                    default_allowed,
                )
            )
            return

        self.log(
            "DETECT_NEW",
            item_type,
            key,
            detail,
            "NEW_ITEM",
        )
        output.append(
            ReviewItem(
                key,
                display_name,
                item_type,
                detail,
                "New",
                item_hash,
                default_allowed,
            )
        )

    def commit_review(
        self, items: Iterable[ReviewItem], *, confirmed_system_tasks: frozenset[tuple[str, str]] = frozenset(),
        from_task_baseline: bool = False,
        confirmed_services: dict[tuple[str, str], bool] | None = None,
        service_errors: list[str] | None = None,
        defer_review: bool = False,
    ) -> list[ReviewItem]:
        changed = []
        other_items = []
        for item in items:
            if item.informational:
                self.cancel_review([item])
                continue
            if item.item_type == "service":
                self._commit_service(item, confirmed_services or {}, service_errors)
            else:
                other_items.append(item)
        if not other_items:
            return changed
        with self.lock:
            baseline_changed = False
            for item in other_items:
                deferred_startup = defer_review and item.item_type in ("file", "reg")
                if deferred_startup and not self._verify_deferred_startup(item, changed):
                    continue
                if item.allowed:
                    self.allowed[item.key] = item.item_hash
                    self.denied.pop(item.key, None)
                    if item.item_type == "task":
                        self.task_rechecks.discard(item.key)
                        self._remember_task_fields(item)
                    self.log("REVIEW_ALLOW", item.item_type, item.key, item.task_changes or item.detail, "SUCCESS")
                else:
                    if item.item_type == "task":
                        confirmed = (item.key, item.item_hash) in confirmed_system_tasks
                        if is_system_task(item.key) and not confirmed:
                            self.task_dismissed[item.key] = item.item_hash
                            continue
                        result = self._remove_task(item, system_confirmed=confirmed)
                        if result.state == "changed" and result.entry is not None:
                            changed.append(self._changed_task(item.key, result.entry, item.item_hash))
                            continue
                        if result.state == "failed":
                            self.task_dismissed[item.key] = item.item_hash
                            continue
                        if from_task_baseline:
                            self.base_tasks.pop(item.key, None)
                            baseline_changed = True
                    self.denied[item.key] = item.item_hash
                    self.allowed.pop(item.key, None)
                    if item.item_type != "task" and not deferred_startup:
                        self.remove_item(item)
            self.store.save_allowed_denied(self.allowed, self.denied)
            if baseline_changed:
                self.store.save_task_baseline(self.base_tasks)
        return changed

    def _verify_deferred_startup(self, item: ReviewItem, rechecks: list[ReviewItem]) -> bool:
        """Re-read immediately before applying a decision; a deny deletes only if it still matches."""
        file_item = item.item_type == "file"
        expected = item.file_content_hash if file_item else item.item_hash
        try:
            if file_item:
                current = file_content_fingerprint(item.key)
                if current is not None and current == expected and not item.allowed:
                    try:
                        Path(item.key).unlink()
                    except FileNotFoundError:
                        return False
            else:
                current = verify_deferred_registry_value(item.key, item.item_hash, delete=not item.allowed)
        except OSError as error:
            detail = "Не удалось сверить запись или выполнить удаление; решение не применено."
            self.log("DETECT_MODIFIED", item.item_type, item.key, f"{detail} {type(error).__name__}", "WARNING")
            rechecks.append(replace(item, status="Unverified", task_changes=detail))
            return False

        if current is None:
            return False
        if current != expected:
            detail = "Запись изменилась или ранее не читалась; требуется повторная проверка."
            self.log("DETECT_MODIFIED", item.item_type, item.key, detail, "WARNING")
            rechecks.append(replace(item, status="Changed", task_changes=detail,
                                    item_hash=item.item_hash if file_item else current,
                                    file_content_hash=current if file_item else None))
            return False
        if not item.allowed:
            self.log(f"REMOVE_{item.item_type.upper()}", item.item_type, item.key, item.detail, "SUCCESS")
        return True

    def _commit_service(self, item: ReviewItem, confirmed: dict[tuple[str, str], bool], errors: list[str] | None) -> None:
        token = (item.key, item.item_hash)
        entry = self.service_snapshot.entries.get(item.key) if self.service_snapshot else None
        if entry is None or entry.fingerprint != item.item_hash or not self._service_enabled(entry.category):
            error = "Служба изменилась или больше не контролируется; дождитесь новой проверки"
            self.log("SERVICE_ACTION", "service", item.key, error, "FAILED")
        elif not item.allowed and token not in confirmed:
            self.cancel_review([item])
            return
        else:
            error = self.manage_service(entry, "allow" if item.allowed else "deny", system_confirmed=confirmed.get(token, False))
        if error and errors is not None:
            errors.append(f"{item.display_name}: {error}")

    def _remember_task_fields(self, item: ReviewItem) -> None:
        if self.task_snapshot is None:
            return
        entry = self.task_snapshot.entries.get(item.key)
        if entry is None or entry.fingerprint != item.item_hash or not entry.fields:
            return
        known = self.task_details.setdefault(item.key, {})
        fields = {fingerprint: value for fingerprint, value in known.items()
                  if fingerprint == self.base_tasks.get(item.key)}
        fields[item.item_hash] = self._task_field_values(entry)
        self.task_details[item.key] = fields
        if self.task_details_current:
            self._write_task_details()

    def _write_task_details(self) -> None:
        try:
            self._save_task_details(self.base_tasks, self.task_details)
        except OSError as error:
            self.log("TASK_SCAN_ERROR", "task", "BaseTasks.ini", type(error).__name__, "WARNING")

    def delete_base_task(self, item: ReviewItem, *, system_confirmed: bool = False) -> TaskDeletion:
        with self.lock:
            if is_system_task(item.key) and not system_confirmed:
                result = TaskDeletion("failed", error="Требуется отдельное подтверждение системного задания")
                self.log("REMOVE_TASK", "task", item.key, result.error, "FAILED")
                return result
            current = self.task_snapshot.entries.get(item.key) if self.task_snapshot is not None else None
            if current is None or current.fingerprint != item.item_hash:
                result = TaskDeletion("failed", error="Задание изменилось или отсутствует в текущем снимке; обновите список")
                self.log("REMOVE_TASK", "task", item.key, result.error, "FAILED")
                return result
            result = self._remove_task(item, system_confirmed=system_confirmed, manual=True)
            if result.state != "deleted":
                return result

            self.task_dismissed.pop(item.key, None)
            try:
                allowed, denied = self.store.load_allowed_denied()
                allowed.pop(item.key, None)
                denied[item.key] = current.fingerprint
                self.store.save_allowed_denied(allowed, denied)
            except OSError as error:
                detail = f"Задание удалено, но не удалось обновить списки решений: {type(error).__name__}"
                self.log("REMOVE_TASK", "task", item.key, detail, "WARNING")
                return TaskDeletion("deleted", error=detail)
            self.allowed, self.denied = allowed, denied

            if item.key in self.base_tasks:
                baseline = self.base_tasks.copy()
                baseline.pop(item.key)
                try:
                    self.store.save_task_baseline(baseline)
                except OSError as error:
                    detail = f"Задание удалено, но контрольная запись сохранена: {type(error).__name__}"
                    self.log("REMOVE_TASK", "task", item.key, detail, "WARNING")
                    return TaskDeletion("deleted", error=detail)
                self.base_tasks = baseline
            return result

    def delete_base_startup(self, key: str, source: str, fingerprint: str, content_hash: str | None) -> str:
        """Return a diagnostic on failure. Only update lists after actual deletion."""
        file_item = source == "folder"
        event, kind = ("REMOVE_FILE", "file") if file_item else ("REMOVE_REGISTRY", "reg")
        with self.lock:
            try:
                folders, registry, _ = self.store.load_baselines()
                baseline = folders if file_item else registry
                if source not in ("folder", "registry") or baseline.get(key) != fingerprint:
                    raise ValueError("Исходный список изменился; обновите таблицу.")
                allowed, denied = self.store.load_allowed_denied()
                if file_item:
                    current = startup_shortcut_fingerprint(key, self.folders)
                    if current is None:
                        raise ValueError("Ярлык уже отсутствует.")
                    if stable_hash(key) != fingerprint or current != content_hash:
                        raise ValueError("Ярлык изменился или не был прочитан; выберите его заново.")
                    Path(key).unlink()
                else:
                    current = verify_deferred_registry_value(key, fingerprint, delete=True, first_open_view=True)
                    if current is None:
                        raise ValueError("Запись реестра уже отсутствует.")
                    if current != fingerprint:
                        raise ValueError("Запись реестра изменилась; удаление отменено.")
            except (OSError, ValueError) as error:
                detail = str(error) if isinstance(error, ValueError) else f"Не удалось удалить запись: {type(error).__name__}."
                self.log(event, kind, key, detail, "FAILED")
                return detail

            baseline.pop(key)
            allowed.pop(key, None)
            denied[key] = fingerprint
            try:
                self.store.save_startup_removal(folders, registry, allowed, denied)
            except OSError as error:
                detail = f"Запись удалена, но не удалось обновить списки: {error}"
                self.log(event, kind, key, detail, "WARNING")
                return detail
            self.base_folders, self.base_registry = folders, registry
            self.allowed, self.denied = allowed, denied
            self.log(event, kind, key, "Запись автозагрузки удалена и перенесена в «Запрещённые».", "SUCCESS")
            return ""

    def cancel_review(self, items: Iterable[ReviewItem]) -> None:
        expiry = datetime.now() + timedelta(minutes=60)
        with self.lock:
            for item in items:
                if item.item_type == "task":
                    self.task_dismissed[item.key] = item.item_hash
                    self.log("REVIEW_CANCEL", "task", item.key, item.task_changes or item.detail, "TASK_UNCHANGED_SUPPRESSED")
                else:
                    self.cancelled[item.key] = expiry
                    self.log("REVIEW_CANCEL", item.item_type, item.key, item.detail, "SUPPRESSED_60_MINUTES")

    def _clean_cancelled(self) -> None:
        now = datetime.now()
        self.cancelled = {key: expiry for key, expiry in self.cancelled.items() if expiry > now}

    def _remove_automatically(self, item: ReviewItem, output: list[ReviewItem]) -> None:
        if item.item_type != "task":
            self.remove_item(item)
            return
        result = self._remove_task(item)
        if result.state == "changed" and result.entry is not None:
            output.append(self._changed_task(item.key, result.entry, item.item_hash))

    def _remove_task(self, item: ReviewItem, *, system_confirmed: bool = False, manual: bool = False) -> TaskDeletion:
        previous = self.task_snapshot.entries.get(item.key) if self.task_snapshot is not None else None
        if previous is not None and previous.fingerprint == item.item_hash and previous.fields:
            self.task_details.setdefault(item.key, {})[item.item_hash] = self._task_field_values(previous)
        if not manual and self.settings.get("MonitorTasks", "1") != "1":
            result = TaskDeletion("failed", error="Контроль заданий выключен")
        else:
            result = delete_task(item.key, item.item_hash, system_confirmed=system_confirmed)
        status = "FAILED"
        detail = result.error
        if result.state in ("deleted", "missing"):
            self.cached_tasks.pop(item.key, None)
            if self.task_snapshot is not None:
                self.task_snapshot.entries.pop(item.key, None)
            self.task_rechecks.discard(item.key)
            status = "SUCCESS"
            detail = "Задание отсутствует" if result.state == "missing" else "Задание удалено"
        elif result.state == "changed" and result.entry is not None:
            # Keep only verified entries in the latest view and never authorize their automatic deletion.
            if self.task_snapshot is not None:
                self.task_snapshot.entries[item.key] = result.entry
                if not self.task_snapshot.errors:
                    self.cached_tasks[item.key] = result.entry
            self.task_rechecks.add(item.key)
            status = "WARNING"
            detail = "Задание изменилось; требуется повторная проверка. " + self._task_changes(item.key, result.entry, item.item_hash)
        self.log("REMOVE_TASK", "task", item.key, detail, status)
        return result

    def remove_item(self, item: ReviewItem) -> bool:
        success = False
        if item.item_type == "file":
            try:
                path = Path(item.key)
                if path.exists():
                    path.unlink()
                success = not path.exists()
            except OSError:
                success = False
        elif item.item_type == "reg":
            success = delete_registry_value(item.key)
        elif item.item_type == "task":
            return self._remove_task(item).state in ("deleted", "missing")
        self.log(f"REMOVE_{item.item_type.upper()}", item.item_type, item.key, item.detail, "SUCCESS" if success else "FAILED")
        return success
