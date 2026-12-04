from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from config_store import ConfigStore, Paths
from engine import MonitorEngine, ReviewItem, RULE_TASK_PREFIX
from task_scanner import TASK_NS, TaskDeletion, TaskEntry, TaskSnapshot, delete_task, scan_tasks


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
