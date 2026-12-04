from __future__ import annotations

import os
import threading
from time import monotonic
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Iterable, List

from config_store import ConfigStore, Paths
from scanners import delete_registry_value, delete_task, scan_folders, scan_registry, scan_tasks
from task_scanner import TaskDeletion, TaskEntry, TaskSnapshot, is_system_task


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
                previous_time is not None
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

    def monitor_tick(self) -> List[ReviewItem]:
        with self.lock:
            self.allowed, self.denied = self.store.load_allowed_denied()
            self._clean_cancelled()
            current_files = scan_folders(self.folders)
            current_registry = scan_registry(self.registry_tokens) if self.settings.get("Registry", "1") == "1" else {}
            current_tasks = self._current_tasks()

            items: List[ReviewItem] = []
            for key, item_hash in current_files.items():
                self._process_item(items, key, Path(key).name, "file", key, item_hash, self.base_folders)
            for key, item_hash in current_registry.items():
                display = key.rsplit("|", 1)[-1] or "(Default)"
                self._process_item(items, key, display, "reg", key, item_hash, self.base_registry)
            for name, entry in current_tasks.items():
                if name in self.task_rechecks and name not in self.cancelled:
                    items.append(self._changed_task(name, entry))
                else:
                    self._process_item(
                        items, name, name, "task", entry.command, entry.fingerprint,
                        self.base_tasks if self.task_baseline_current else {},
                        task_auto_delete=(self.task_snapshot is not None and not self.task_snapshot.errors),
                    )

            if self.settings.get("ShowReview", "1") == "0":
                remaining: List[ReviewItem] = []

                for item in items:
                    if item.item_type == "task":
                        # Task decisions, including protection and stale checks, were handled above.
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

    def _current_tasks(self) -> dict[str, TaskEntry]:
        if self.settings.get("MonitorTasks", "1") != "1":
            self.last_task_scan = None
            self.task_snapshot = None
            return {}

        interval = int(self.settings.get("MonitorTimeTasks", "60000")) / 1000
        migration_pending = self.settings.get("PersistentBaseline", "1") == "1" and not self.task_baseline_current
        if self.last_task_scan is None or monotonic() - self.last_task_scan >= interval:
            snapshot = scan_tasks()
            self.last_task_scan = monotonic()
            self.task_baseline_created_this_snapshot = False
            if not snapshot.errors:
                self.cached_tasks = snapshot.entries.copy()
                self.task_rechecks.intersection_update(snapshot.entries)
                if migration_pending:
                    hashes = {path: entry.fingerprint for path, entry in snapshot.entries.items()}
                    try:
                        self.store.save_task_baseline(hashes, migrate=True)
                    except OSError as error:
                        detail = f"Не удалось сохранить базу заданий ({type(error).__name__})"
                        snapshot = TaskSnapshot(snapshot.entries, (detail,))
                    else:
                        self.base_tasks = hashes
                        self.task_baseline_current = True
                        self.task_baseline_created_this_snapshot = True
                        self.log("TASK_BASELINE_MIGRATED", "task", "BaseTasks.ini", f"Переход на COM; задач: {len(hashes)}", "SUCCESS")

            self.task_snapshot = snapshot
            for detail in snapshot.errors:
                self.log("TASK_SCAN_ERROR", "task", "", detail, "WARNING" if snapshot.entries else "FAILED")

        if migration_pending or self.task_baseline_created_this_snapshot or self.task_snapshot is None:
            return {}
        if self.task_snapshot.errors:
            return self.task_snapshot.entries.copy()
        return self.cached_tasks.copy()

    @staticmethod
    def _changed_task(path: str, entry: TaskEntry) -> ReviewItem:
        return ReviewItem(path, path, "task", entry.command, "Modified", entry.fingerprint, False)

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
        if item_type == "task":
            automatic = (
                (automatic or self.settings.get("ShowReview", "1") == "0")
                and task_auto_delete
                and not is_system_task(key)
                # Old exact fingerprints cannot authorize deletion of the new definition.
                and self.denied.get(key, item_hash) == item_hash
            )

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
                f"{detail} | Rule: {denied_rule}",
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
                detail,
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

        allowed_rule = self._matching_decision_rule(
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
                detail,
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
                detail,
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
    ) -> list[ReviewItem]:
        changed = []
        with self.lock:
            baseline_changed = False
            for item in items:
                if item.allowed:
                    self.allowed[item.key] = item.item_hash
                    self.denied.pop(item.key, None)
                    if item.item_type == "task":
                        self.task_rechecks.discard(item.key)
                    self.log("REVIEW_ALLOW", item.item_type, item.key, item.detail, "SUCCESS")
                else:
                    if item.item_type == "task":
                        confirmed = (item.key, item.item_hash) in confirmed_system_tasks
                        if is_system_task(item.key) and not confirmed:
                            continue
                        result = self._remove_task(item, system_confirmed=confirmed)
                        if result.state == "changed" and result.entry is not None:
                            changed.append(self._changed_task(item.key, result.entry))
                            continue
                        if result.state == "failed":
                            continue
                        if from_task_baseline:
                            self.base_tasks.pop(item.key, None)
                            baseline_changed = True
                    self.denied[item.key] = item.item_hash
                    self.allowed.pop(item.key, None)
                    if item.item_type != "task":
                        self.remove_item(item)
            self.store.save_allowed_denied(self.allowed, self.denied)
            if baseline_changed:
                self.store.save_task_baseline(self.base_tasks)
        return changed

    def cancel_review(self, items: Iterable[ReviewItem]) -> None:
        expiry = datetime.now() + timedelta(minutes=60)
        with self.lock:
            for item in items:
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
            output.append(self._changed_task(item.key, result.entry))

    def _remove_task(self, item: ReviewItem, *, system_confirmed: bool = False) -> TaskDeletion:
        if self.settings.get("MonitorTasks", "1") != "1":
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
            detail = "Задание изменилось; требуется повторная проверка"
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
