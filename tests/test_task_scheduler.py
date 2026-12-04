from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from config_store import ConfigStore, Paths
from engine import MonitorEngine, ReviewItem, RULE_TASK_PREFIX
from service_scanner import ServiceSnapshot
from task_scanner import TASK_NS, TaskDeletion, TaskEntry, TaskSnapshot, _entry, delete_task, scan_tasks


BOUNDARY_TASKS = (
    r"\Microsoft\Windows\Flighting\OneSettings\RefreshCache",
    r"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask",
)


def xml(argument="alpha", trigger="LogonTrigger", date="2026-01-01"):
    return f"""<Task xmlns="{TASK_NS}">
        <RegistrationInfo><Date>{date}</Date></RegistrationInfo>
        <Triggers><{trigger}/></Triggers><Principals><Principal id="p"/></Principals>
        <Settings><Hidden>true</Hidden></Settings>
        <Actions Context="p">
            <Exec><Command>example.exe</Command><Arguments>{argument}</Arguments>
                <WorkingDirectory>C:\\Тест</WorkingDirectory></Exec>
            <ComHandler><ClassId>{{test-id}}</ClassId></ComHandler>
            <Exec><Command>next.exe</Command></Exec>
        </Actions></Task>"""


class COMError(Exception):
    def __init__(self, hresult, *, inner=None):
        super().__init__("DO NOT LOG COM DESCRIPTION")
        self.hresult = hresult
        self.excepinfo = (None, None, None, None, None, inner)


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.task = SimpleNamespace(Path="\\Папка\\Задание", Xml=xml(), Enabled=False,
                                    LastRunTime=1, NextRunTime=2, State=1)
        self.root_task = SimpleNamespace(Path="\\Root task", Xml=xml(), Enabled=True)
        self.nested = Mock(Path="\\Папка")
        self.nested.GetTasks.return_value = [self.task]
        self.nested.GetFolders.return_value = []
        self.root = Mock(Path="\\")
        self.root.GetTasks.return_value = [self.root_task]
        self.root.GetFolders.return_value = [self.nested]
        self.nested.GetTask.return_value = self.task
        self.service = Mock()
        self.service.GetFolder.side_effect = {"\\": self.root, "\\Папка": self.nested}.__getitem__
        self.dispatch = Mock(return_value=self.service)
        self.sessions = []

        @contextmanager
        def fake_dispatch():
            self.sessions.append("init")
            try:
                yield self.dispatch
            finally:
                self.sessions.append("uninit")

        session = patch("task_scanner._com_dispatch", fake_dispatch)
        session.start()
        self.addCleanup(session.stop)

    def test_walk_and_stable_fingerprint(self):
        snapshot = scan_tasks()
        self.assertEqual(self.sessions, ["init", "uninit"])
        self.dispatch.assert_called_once_with("Schedule.Service")
        self.service.Connect.assert_called_once_with()
        self.root.GetTasks.assert_called_once_with(1)
        self.root.GetFolders.assert_called_once_with(0)
        self.nested.GetTasks.assert_called_once_with(1)
        self.assertFalse(snapshot.errors)
        self.assertEqual(set(snapshot.entries), {self.task.Path, self.root_task.Path})
        entry = snapshot.entries[self.task.Path]
        self.assertEqual(entry.command,
                         "example.exe alpha (Рабочая папка: C:\\Тест); ComHandler: {test-id}; next.exe")
        self.task.LastRunTime, self.task.NextRunTime, self.task.State = 9, 10, 4
        self.task.LastTaskResult = 1
        self.task.Xml = xml(date="2026-12-01").replace("<Actions", "\n   <Actions")
        self.assertEqual(scan_tasks().entries[self.task.Path], entry)
        for definition, enabled in ((xml(argument="beta"), False), (xml(trigger="BootTrigger"), False), (xml(), True)):
            self.task.Xml, self.task.Enabled = definition, enabled
            self.assertNotEqual(scan_tasks().entries[self.task.Path].fingerprint, entry.fingerprint)

    def test_partial_and_failure_are_not_empty_success(self):
        self.nested.GetTasks.side_effect = COMError(0x80070005)
        partial = scan_tasks()
        self.assertEqual(set(partial.entries), {self.root_task.Path})
        self.assertIn("\\Папка", partial.errors[0])
        self.assertIn("0x80070005", partial.errors[0])
        self.assertNotIn("DO NOT LOG", partial.errors[0])
        self.service.Connect.side_effect = COMError(0x800706BA)
        failure = scan_tasks()
        self.assertFalse(failure.entries)
        self.assertTrue(failure.errors)
        self.service.Connect.side_effect = None
        self.root.GetTasks.return_value = self.root.GetFolders.return_value = []
        self.assertEqual(scan_tasks(), TaskSnapshot({}))

    def test_exact_deletion_and_access_errors(self):
        fingerprint = scan_tasks().entries[self.task.Path].fingerprint
        self.task.Xml = xml(argument="replaced")
        changed = delete_task(self.task.Path, fingerprint)
        self.assertEqual(changed.state, "changed")
        self.nested.DeleteTask.assert_not_called()
        self.task.Xml = xml()
        self.nested.DeleteTask.side_effect = COMError(0x80020009, inner=0x80070005)
        failure = delete_task(self.task.Path, fingerprint)
        self.assertEqual(failure.state, "failed")
        self.assertIn("0x80070005", failure.error)
        self.nested.DeleteTask.side_effect = None
        self.nested.DeleteTask.reset_mock()
        self.assertEqual(delete_task(self.task.Path, fingerprint).state, "deleted")
        self.service.GetFolder.assert_called_with("\\Папка")
        self.nested.GetTask.assert_called_with("Задание")
        self.nested.DeleteTask.assert_called_once_with("Задание", 0)
        self.nested.GetTask.side_effect = COMError(0x80020009, inner=0x80070002)
        self.assertEqual(delete_task(self.task.Path, fingerprint).state, "missing")

    def test_unsafe_path_and_system_path_are_rejected_before_com(self):
        self.assertEqual(delete_task("\\MICROSOFT\\Windows\\Nested\\System", "hash").state, "failed")
        self.assertEqual(delete_task("\\Folder\\..\\Task", "hash").state, "failed")
        self.assertFalse(self.sessions)


class EngineTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        services = patch("engine.scan_services", return_value=ServiceSnapshot({}))
        services.start()
        self.addCleanup(services.stop)
        self.addCleanup(temp.cleanup)
        with patch("config_store.application_directory", return_value=Path(temp.name)):
            self.paths = Paths.create()
        self.store = ConfigStore(self.paths)
        self.store.save_settings({"MonitorTimeTasks": "10000"})
        self.store.save_startup_baseline({}, {})
        for name in ("scan_folders", "scan_registry", "scan_tasks", "delete_task", "monotonic"):
            substitute = patch(f"engine.{name}")
            setattr(self, name, substitute.start())
            self.addCleanup(substitute.stop)
        self.scan_folders.return_value = {}
        self.scan_registry.return_value = {}
        self.monotonic.return_value = 0
        self.key = "\\Папка\\Задание"
        self.entry = TaskEntry("example.exe", "hash-now")
        self.rule = RULE_TASK_PREFIX + "\\Папка"

    def test_exact_system_task_boundary_changes_require_full_hash_match(self):
        def task(path, date, transform=lambda text: text, enabled=True):
            definition = xml().replace("<LogonTrigger/>", f"<LogonTrigger><StartBoundary>{date}</StartBoundary></LogonTrigger>")
            return _entry(SimpleNamespace(Xml=transform(definition), Enabled=enabled), path)

        other = BOUNDARY_TASKS[0] + "Extra"
        paths = (*BOUNDARY_TASKS, other)
        old = {path: task(path, "2026-01-01T00:00:00") for path in paths}
        self.scan_tasks.return_value = TaskSnapshot(old)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        new = {path: task(path, "2026-02-01T00:00:00") for path in paths}
        self.scan_tasks.return_value = TaskSnapshot(new)
        # The proof also works after restarting with details saved in the existing INI format.
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual([item.key for item in engine.monitor_tick()], [other])
        self.assertNotEqual(old[paths[0]].fingerprint, new[paths[0]].fingerprint)

        for edit, enabled in (
            (lambda text: text.replace("example.exe", "changed.exe"), True),
            (lambda text: text.replace("alpha", "beta"), True),
            (lambda text: text, False),
            (lambda text: text.replace("id=\"p\"", "id=\"q\""), True),  # Not in displayed fields.
            (lambda text: text.replace("LogonTrigger", "BootTrigger"), True),
            (lambda text: text.replace("<StartBoundary>", "<EndBoundary>").replace("</StartBoundary>", "</EndBoundary>"), True),
            (lambda text: text.replace("</Triggers>", "<BootTrigger/></Triggers>"), True),
        ):
            with self.subTest(edit=edit, enabled=enabled):
                self.scan_tasks.return_value = TaskSnapshot({path: task(path, "2026-02-01T00:00:00", edit, enabled)
                                                             for path in BOUNDARY_TASKS})
                engine.request_task_scan()
                self.assertEqual([item.key for item in engine.monitor_tick()], list(BOUNDARY_TASKS))

        self.scan_tasks.return_value = TaskSnapshot(new)
        self.store.save_allowed_denied({}, {paths[0]: old[paths[0]].fingerprint,
                                           RULE_TASK_PREFIX + r"\Microsoft\Windows\SoftwareProtectionPlatform": "*"})
        engine.request_task_scan()
        self.assertEqual([item.key for item in engine.monitor_tick()], list(paths))
        self.store.save_allowed_denied({}, {})
        engine.task_details.pop(paths[0])
        engine.base_tasks.pop(paths[1])
        self.assertEqual([(item.key, item.status) for item in engine.monitor_tick()],
                         [(paths[0], "Modified"), (paths[1], "New"), (other, "Modified")])

    def test_migration_of_empty_and_nonempty_bases(self):
        for old in (b"", b"[BaseTasks]\n\\Old=HASH\n"):
            with self.subTest(old=old), TemporaryDirectory(dir=self.paths.root) as root:
                with patch("config_store.application_directory", return_value=Path(root)):
                    paths = Paths.create()
                store = ConfigStore(paths)
                store.save_startup_baseline({"startup": "HASH"}, {})
                startup = paths.base_startup.read_bytes()
                paths.base_tasks.write_bytes(old)
                store.save_settings({"NotifyDeniedAgain": "0", "MonitorTimeTasks": "10000"})
                store.save_allowed_denied({"\\Allowed": "OLD-HASH"}, {self.rule: "*"})
                original_rules = (paths.allowed.read_bytes(), paths.denied.read_bytes())
                self.scan_tasks.side_effect = [TaskSnapshot({self.key: self.entry}, ("partial",)),
                                               TaskSnapshot({self.key: self.entry})]
                engine = MonitorEngine(store, paths)
                self.monotonic.return_value = 0
                self.assertEqual(engine.monitor_tick(), [])
                self.assertEqual(paths.base_tasks.read_bytes(), old)
                self.assertFalse(store.task_baseline_is_current())
                self.monotonic.return_value = 10
                self.assertEqual(engine.monitor_tick(), [])
                self.assertEqual(engine.monitor_tick(), [])
                self.delete_task.assert_not_called()
                self.assertEqual(engine.base_tasks, {self.key: self.entry.fingerprint})
                self.assertEqual(paths.base_tasks.with_suffix(".ini.pre-com.bak").read_bytes(), old)
                self.assertTrue(store.task_baseline_is_current())
                self.assertEqual(paths.base_startup.read_bytes(), startup)
                self.assertEqual((paths.allowed.read_bytes(), paths.denied.read_bytes()), original_rules)
                self.assertIn("TASK_BASELINE_MIGRATED", paths.log.read_text(encoding="utf-8"))
                self.scan_tasks.side_effect = [TaskSnapshot({})]
                restarted = MonitorEngine(store, paths)
                restarted.monitor_tick()
                self.assertEqual(restarted.base_tasks, {self.key: self.entry.fingerprint})
                self.assertEqual(paths.base_tasks.with_suffix(".ini.pre-com.bak").read_bytes(), old)

    def test_empty_snapshot_migrates_once_and_respects_interval(self):
        self.scan_tasks.return_value = TaskSnapshot({})
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        self.assertTrue(self.store.task_baseline_is_current())
        engine.monitor_tick()
        self.scan_tasks.assert_called_once_with()
        self.scan_tasks.return_value = TaskSnapshot({self.key: self.entry})
        restarted = MonitorEngine(self.store, self.paths)
        self.assertEqual([item.key for item in restarted.monitor_tick()], [self.key])
        self.assertEqual(restarted.base_tasks, {})

    def test_error_interval_partial_entries_registry_and_reenable(self):
        self.store.save_task_baseline({self.key: self.entry.fingerprint}, migrate=True)
        self.scan_tasks.side_effect = [
            TaskSnapshot({self.key: self.entry}), TaskSnapshot({}, ("HRESULT 0x80070005",)),
            TaskSnapshot({self.key: self.entry}, ("HRESULT 0x80070005",)), TaskSnapshot({}),
        ]
        engine = MonitorEngine(self.store, self.paths)
        engine.monitor_tick()
        self.store.save_settings({"NotifyDeniedAgain": "0"})
        self.store.save_allowed_denied({}, {self.key: self.entry.fingerprint})
        engine.reload_all()
        self.scan_registry.return_value = {"HKCU\\Synthetic|Test": "registry-hash"}
        for time, count, tasks_visible in ((10, 2, False), (11, 2, False), (20, 3, True), (21, 3, True)):
            self.monotonic.return_value = time
            items = engine.monitor_tick()
            self.assertTrue(any(item.item_type == "reg" for item in items))
            self.assertEqual(any(item.item_type == "task" for item in items), tasks_visible)
            self.assertEqual(self.scan_tasks.call_count, count)
            self.assertEqual(engine.cached_tasks, {self.key: self.entry})
            self.assertEqual(engine.base_tasks, {self.key: self.entry.fingerprint})
        self.assertIn("TASK_SCAN_ERROR", self.paths.log.read_text(encoding="utf-8"))
        self.delete_task.assert_not_called()
        self.store.save_settings({"MonitorTasks": "0"})
        engine.reload_all()
        self.monotonic.return_value = 22
        engine.monitor_tick()
        self.assertEqual(self.scan_tasks.call_count, 3)
        self.store.save_settings({"MonitorTasks": "1"})
        engine.reload_all()
        engine.monitor_tick()
        self.assertEqual(self.scan_tasks.call_count, 4)
        self.assertEqual(engine.cached_tasks, {})

    def test_system_and_changed_tasks_need_confirmation(self):
        system = "\\Microsoft\\Windows\\Подпапка\\System"
        self.store.save_settings({"PersistentBaseline": "0", "NotifyDeniedAgain": "0", "ShowReview": "0"})
        self.store.save_allowed_denied({}, {RULE_TASK_PREFIX + "\\Microsoft": "*", self.rule: "*"})
        self.scan_tasks.return_value = TaskSnapshot({system: self.entry, self.key: self.entry})
        changed = TaskEntry("edited.exe", "edited-hash")
        self.delete_task.return_value = TaskDeletion("changed", changed)
        engine = MonitorEngine(self.store, self.paths)

        review = {item.key: item for item in engine.monitor_tick()}
        self.delete_task.assert_called_once_with(self.key, self.entry.fingerprint, system_confirmed=False)
        self.assertEqual(review[self.key].item_hash, changed.fingerprint)
        self.assertEqual(review[self.key].status, "Modified")
        self.assertFalse(self.paths.base_tasks.exists())
        engine.monitor_tick()
        self.assertEqual(self.delete_task.call_count, 1)
        engine.commit_review([review[system]])  # declined / no per-task confirmation
        self.assertNotIn(system, self.store.load_allowed_denied()[1])
        self.assertEqual(self.delete_task.call_count, 1)
        self.delete_task.return_value = TaskDeletion("failed", error="HRESULT 0x80070005")
        engine.commit_review([review[system]], confirmed_system_tasks=frozenset({(system, self.entry.fingerprint)}))
        self.delete_task.assert_called_with(system, self.entry.fingerprint, system_confirmed=True)
        self.assertNotIn(system, self.store.load_allowed_denied()[1])
        self.delete_task.return_value = TaskDeletion("deleted")
        engine.commit_review([review[system]], confirmed_system_tasks=frozenset({(system, self.entry.fingerprint)}))
        self.assertEqual(self.store.load_allowed_denied()[1][system], self.entry.fingerprint)

    def test_old_fingerprint_and_manual_change_never_delete_silently(self):
        self.store.save_task_baseline({}, migrate=True)
        self.store.save_settings({"NotifyDeniedAgain": "0"})
        self.store.save_allowed_denied({}, {self.key: "old-fingerprint"})
        self.scan_tasks.return_value = TaskSnapshot({self.key: self.entry})
        engine = MonitorEngine(self.store, self.paths)
        item, = engine.monitor_tick()
        self.delete_task.assert_not_called()
        item.allowed = False
        self.delete_task.return_value = TaskDeletion("changed", TaskEntry("new.exe", "new-hash"))
        updated, = engine.commit_review([item])
        self.assertEqual(updated.item_hash, "new-hash")
        self.assertEqual(self.store.load_allowed_denied()[1][self.key], "old-fingerprint")

    def test_base_delete_keeps_failed_missing_and_unconfirmed_tasks(self):
        system = "\\Microsoft\\Windows\\System"
        hashes = {self.key: self.entry.fingerprint, system: self.entry.fingerprint}
        self.store.save_task_baseline(hashes, migrate=True)
        engine = MonitorEngine(self.store, self.paths)
        self.scan_tasks.return_value = TaskSnapshot({self.key: self.entry, system: self.entry})
        engine.monitor_tick()
        request = ReviewItem(self.key, self.key, "task", "", "Modified", self.entry.fingerprint, False)
        guarded = ReviewItem(system, system, "task", "", "Modified", self.entry.fingerprint, False)
        self.assertEqual(engine.delete_base_task(guarded).state, "failed")
        self.delete_task.assert_not_called()
        for result in (TaskDeletion("failed", error="HRESULT 0x80070005"), TaskDeletion("missing")):
            self.delete_task.return_value = result
            self.assertEqual(engine.delete_base_task(request), result)
            self.assertEqual(self.store.load_baselines()[2], hashes)
        self.monotonic.return_value = 10
        self.scan_tasks.return_value = TaskSnapshot({self.key: self.entry, system: self.entry})
        engine.monitor_tick()
        self.delete_task.return_value = TaskDeletion("deleted")
        self.assertEqual(engine.delete_base_task(request).state, "deleted")
        self.assertEqual(self.store.load_baselines()[2], {system: self.entry.fingerprint})
        self.assertEqual(engine.delete_base_task(guarded, system_confirmed=True).state, "deleted")
        self.delete_task.assert_called_with(system, self.entry.fingerprint, system_confirmed=True)
        log = self.paths.log.read_text(encoding="utf-8")
        self.assertIn("HRESULT 0x80070005 | FAILED", log)
        self.assertIn("Задание удалено | SUCCESS", log)

    def test_manual_delete_denies_identical_recreation(self):
        fingerprint = self.entry.fingerprint
        self.store.save_task_baseline({self.key: fingerprint}, migrate=True)
        self.store.save_allowed_denied({self.key: fingerprint, "\\Other": "keep"}, {"\\Blocked": "keep"})
        self.scan_tasks.return_value = TaskSnapshot({self.key: self.entry})
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        request = ReviewItem(self.key, self.key, "task", "", "Modified", fingerprint, False)
        engine.cancel_review([request])
        original = {path: path.read_bytes() for path in (self.paths.base_tasks, self.paths.allowed, self.paths.denied)}
        self.delete_task.return_value = TaskDeletion("failed", error="HRESULT 0x80070005")
        self.assertEqual(engine.delete_base_task(request).state, "failed")
        self.assertTrue(all(path.read_bytes() == contents for path, contents in original.items()))

        self.delete_task.return_value = TaskDeletion("deleted")
        self.assertEqual(engine.delete_base_task(request).state, "deleted")
        self.assertEqual(self.store.load_baselines()[2], {})
        self.assertEqual(self.store.load_allowed_denied(), ({"\\Other": "keep"}, {"\\Blocked": "keep", self.key: fingerprint}))
        self.scan_tasks.return_value = TaskSnapshot({self.key: self.entry})
        self.monotonic.return_value = 10
        item, = engine.monitor_tick()
        self.assertEqual((item.status, item.allowed), ("Denied item reappeared", False))

        self.store.save_settings({"NotifyDeniedAgain": "0"})
        engine.reload_all()
        self.assertEqual(engine.monitor_tick(), [])
        self.assertEqual(self.delete_task.call_count, 3)
        self.delete_task.assert_called_with(self.key, fingerprint, system_confirmed=False)

    def test_category_monitoring_does_not_change_base_or_delete(self):
        from task_scanner import task_category

        system = "\\microsoft\\WINDOWS\\Test"
        office = "\\Microsoft\\Office\\Test"
        edge = "\\MicrosoftEdgeUpdateTaskMachineCore"
        third = "\\Vendor\\Test"
        self.assertEqual(task_category("\\Custom\\Test", "Microsoft Corporation"), "MonitorTasksMicrosoft")
        entries = {path: TaskEntry("example", path, task_category(path)) for path in (system, office, edge, third)}
        self.assertEqual([entry.category for entry in entries.values()],
                         ["MonitorTasksWindows", "MonitorTasksMicrosoft", "MonitorTasksMicrosoft", "MonitorTasksThirdParty"])
        self.assertEqual(self.store.load_settings()["MonitorTasksWindows"], "1")
        self.store.save_task_baseline({}, migrate=True)
        self.store.save_settings({"MonitorTasksWindows": "0", "MonitorTasksMicrosoft": "0", "NotifyDeniedAgain": "0"})
        self.store.save_allowed_denied({}, {edge: edge})
        self.scan_tasks.return_value = TaskSnapshot(entries)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual([item.key for item in engine.monitor_tick()], [third])
        self.delete_task.assert_not_called()
        self.assertEqual(self.store.load_baselines()[2], {})

    def test_details_migration_diff_and_dismissal(self):
        old = TaskEntry("old.exe", "v1", fields=("old.exe", "включено", "Logon", "-old"))
        new = TaskEntry("new.exe", "v2", fields=("new.exe", "отключено", "Boot", "-new"))
        later = TaskEntry("later.exe", "v3", fields=("later.exe", "отключено", "Boot", "-new"))
        self.store.save_task_baseline({self.key: old.fingerprint}, migrate=True)
        original = self.paths.base_tasks.read_bytes()
        self.scan_tasks.return_value = TaskSnapshot({self.key: old})
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        self.assertEqual(self.paths.base_tasks.with_suffix(".ini.pre-details.bak").read_bytes(), original)
        self.scan_tasks.return_value = TaskSnapshot({self.key: new})
        restarted = MonitorEngine(self.store, self.paths)
        item, = restarted.monitor_tick()
        expected = "Команда: old.exe → new.exe\nСостояние: включено → отключено\nТриггер: Logon → Boot\nПараметры запуска: -old → -new"
        self.assertEqual(item.task_changes, expected)
        self.assertIn(expected.replace("\n", "; "), self.paths.log.read_text(encoding="utf-8"))
        restarted.cancel_review([item])
        self.monotonic.return_value = 7200
        self.assertEqual(restarted.monitor_tick(), [])
        self.scan_tasks.return_value = TaskSnapshot({self.key: later})
        self.monotonic.return_value += 10
        self.assertEqual(restarted.monitor_tick()[0].item_hash, later.fingerprint)

    def test_tab_filters_and_cancel_do_not_delete(self):
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication, QLabel
        from gui import SettingsWindow

        app = QApplication.instance() or QApplication(["tests", "-platform", "offscreen"])
        system, edge, other = "\\Microsoft\\Windows\\Test", "\\MicrosoftEdgeUpdateTask", self.key
        self.store.save_task_baseline({system: "s", other: "o", "\\Absent": "old"}, migrate=True)
        entries = {system: TaskEntry("system.exe", "s", "MonitorTasksWindows"),
                   other: TaskEntry("other.exe", "o", "MonitorTasksThirdParty")}
        self.scan_tasks.return_value = TaskSnapshot(entries)
        engine = MonitorEngine(self.store, self.paths)
        engine.monitor_tick()
        window = SettingsWindow(engine, self.store, self.paths, Mock(), Mock(), lambda: False)
        self.addCleanup(window.close)
        self.assertTrue(app)
        table = window.base_tasks_table
        tab = table.parentWidget()

        def counts():
            return [label.text() for label in tab.findChildren(QLabel) if "Показано:" in label.text()]

        self.assertEqual(table.horizontalHeaderItem(6).text(), "Категория")
        self.assertEqual(table.horizontalHeader().visualIndex(6), table.horizontalHeader().visualIndex(2) + 1)
        self.assertTrue(table.isColumnHidden(5))
        self.assertEqual(table.rowCount(), 2)
        self.assertEqual(counts(), ["Показано: 2 из 2"])
        # A newly allowed task appears even though it has no baseline row.
        self.scan_tasks.return_value = TaskSnapshot({**entries, edge: TaskEntry("edge.exe", "e", "MonitorTasksMicrosoft")})
        self.monotonic.return_value = 10
        item, = engine.monitor_tick()
        engine.commit_review([item])
        window._refresh_task_status()
        self.assertEqual(table.rowCount(), 3)
        table.setCurrentItem(table.item(0, 4))
        window.base_tasks_information.setText("old selection")
        window.task_category_filter.setCurrentIndex(window.task_category_filter.findData("MonitorTasksMicrosoft"))
        self.assertEqual(table.rowCount(), 1)
        self.assertEqual(counts(), ["Показано: 1 из 3"])
        self.assertFalse(table.selectedItems())
        self.assertNotEqual(window.base_tasks_information.text(), "old selection")
        self.assertEqual(table.item(0, 4).text(), edge)
        table.item(0, 0).setCheckState(Qt.CheckState.Checked)
        window.remove_checked_base_tasks()
        original = self.store.load_allowed_denied()
        window.cancel_remove_base_tasks()
        window.confirm_remove_base_tasks()
        self.delete_task.assert_not_called()
        self.assertEqual(self.store.load_allowed_denied(), original)
        table.item(0, 0).setCheckState(Qt.CheckState.Checked)
        window.remove_checked_base_tasks()
        self.delete_task.return_value = TaskDeletion("failed", error="HRESULT 0x80070005")
        window.confirm_remove_base_tasks()
        self.assertIn("0x80070005", window.base_tasks_information.text())
        self.assertEqual(table.rowCount(), 1)
        self.assertEqual(self.store.load_allowed_denied(), original)
        table.item(0, 0).setCheckState(Qt.CheckState.Checked)
        window.remove_checked_base_tasks()
        self.delete_task.return_value = TaskDeletion("deleted")
        window.confirm_remove_base_tasks()
        self.assertEqual(table.rowCount(), 0)
        self.delete_task.assert_called_with(edge, "e", system_confirmed=False)
        self.assertNotIn(edge, self.store.load_baselines()[2])
        self.assertNotIn(edge, window.allowed)
        self.assertEqual(window.denied[edge], "e")
        self.assertEqual(counts(), ["Показано: 0 из 2"])
        self.scan_tasks.return_value = TaskSnapshot({system: entries[system]}, ("partial",))
        self.monotonic.return_value = 20
        engine.monitor_tick()
        window._refresh_task_status()
        self.assertEqual(window.task_status_label.text(), "Ошибка проверки задач: partial. Неполный снимок.")
        self.assertEqual(counts(), ["Показано: 0 из 1"])
        window.task_category_filter.setCurrentIndex(0)
        self.assertEqual(table.rowCount(), 1)
        self.assertEqual(table.item(0, 4).text(), system)

    def test_review_and_log_show_only_changed_xml_fields(self):
        from task_scanner import _entry

        def entry(args="/c exit 0", trigger="LogonTrigger", enabled=True):
            definition = xml(argument=args, trigger=trigger).replace(
                "<Hidden>true</Hidden>", f"<Hidden>true</Hidden><Enabled>{str(enabled).lower()}</Enabled>"
            )
            return _entry(SimpleNamespace(Xml=definition, Enabled=enabled), self.key)

        original = entry()
        for changed, expected in (
            (entry(enabled=False), "Состояние: включено → отключено"),
            (entry(args="/c exit 1"), "Аргументы: /c exit 0 → /c exit 1"),
            (entry(trigger="BootTrigger"), "Триггер: при входе → при запуске системы"),
        ):
            with self.subTest(expected=expected):
                self.store.save_task_baseline({self.key: original.fingerprint}, migrate=True, details={})
                self.scan_tasks.return_value = TaskSnapshot({self.key: changed})
                engine = MonitorEngine(self.store, self.paths)
                engine._save_task_details(engine.base_tasks, {self.key: {original.fingerprint: original.fields}})
                engine.reload_all()
                item, = engine.monitor_tick()
                self.assertNotEqual(original.fingerprint, changed.fingerprint)
                self.assertEqual(item.task_changes, expected)
                line = next(line for line in reversed(self.paths.log.read_text(encoding="utf-8").splitlines())
                            if "DETECT_MODIFIED" in line)
                self.assertEqual(line.split(" | ")[4], expected)
