from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from config_store import ConfigStore, Paths
from engine import MonitorEngine
from logon_task import LOGON_ARGUMENT, LogonState, _logon_task, _save_receipt, launched_at_logon, read_receipt
from scanners import stable_hash
from service_scanner import ServiceSnapshot
from task_scanner import TASK_NS, TaskSnapshot, _entry


SID = "S-1-5-21-123-456-789-1001"
NAME = "StartupGuard-Logon-" + SID
TASK = "\\" + NAME
EXE = r"C:\Program Files\StartupGuard\StartupGuard.exe"
MOVED = r"D:\Tools\StartupGuard\StartupGuard.exe"


def registered(executable=EXE, *, enabled=True, description="StartupGuard", arguments=""):
    actions = Mock()
    actions.Item.return_value.Path = executable
    actions.Item.return_value.Arguments = arguments
    return SimpleNamespace(Path=TASK, Enabled=enabled, Definition=SimpleNamespace(Actions=actions), Xml=f"""
        <Task xmlns="{TASK_NS}">
          <RegistrationInfo><Description>{description}</Description></RegistrationInfo>
          <Actions><Exec><Command>{executable}</Command><Arguments>{arguments}</Arguments></Exec></Actions>
        </Task>""")


class SchedulerError(Exception):
    def __init__(self, hresult):
        self.hresult = hresult


class ReceiptTests(TestCase):
    def test_write_read_and_clear_both_existing_encodings(self):
        from unittest.mock import MagicMock

        registry = MagicMock(REG_SZ=1, KEY_SET_VALUE=2)
        values = {}

        def read(_key, name):
            if name not in values:
                raise FileNotFoundError(name)
            return values[name]

        registry.QueryValueEx.side_effect = read
        registry.SetValueEx.side_effect = lambda _key, name, _reserved, kind, value: values.update({name: (value, kind)})
        registry.DeleteValue.side_effect = lambda _key, name: values.pop(name)
        with patch.dict("sys.modules", winreg=registry):
            self.assertIsNone(read_receipt())
            for fingerprint in (stable_hash("legacy"), _entry(registered(), TASK).fingerprint):
                with self.subTest(fingerprint=fingerprint):
                    _save_receipt(TASK, fingerprint)
                    self.assertEqual(read_receipt(), (TASK, fingerprint))
                    _save_receipt(TASK, None)
                    self.assertIsNone(read_receipt())
            _save_receipt(TASK, "invalid")
            self.assertIsNone(read_receipt())


class SchedulerTests(TestCase):
    def setUp(self):
        self.folder, self.service, self.definition = Mock(), Mock(), Mock()
        self.service.GetFolder.return_value = self.folder
        self.service.NewTask.return_value = self.definition
        self.task = None
        self.saved_receipt = None

        def lookup(name):
            self.assertEqual(name, NAME)
            if self.task is None:
                raise SchedulerError(0x80070002)
            return self.task

        def register(name, definition, *_args):
            self.assertEqual(name, NAME)
            action = definition.Actions.Create.return_value
            self.task = registered(action.Path, arguments=action.Arguments)
            return self.task

        def delete(name, flags):
            self.assertEqual((name, flags), (NAME, 0))
            self.task = None

        def save(path, fingerprint):
            self.assertEqual(path, TASK)
            self.saved_receipt = (path, fingerprint) if fingerprint else None

        @contextmanager
        def session():
            yield Mock(return_value=self.service)

        for name, result in (("_com_dispatch", session), ("_process_sid", lambda: SID),
                             ("_require_desktop_user", Mock()), ("read_receipt", lambda: self.saved_receipt),
                             ("_save_receipt", save)):
            p = patch(f"logon_task.{name}", result)
            p.start()
            self.addCleanup(p.stop)
        self.folder.GetTask.side_effect = lookup
        self.folder.RegisterTaskDefinition.side_effect = register
        self.folder.DeleteTask.side_effect = delete

    def test_default_enable_move_update_and_disable(self):
        self.assertEqual(_logon_task(EXE, None), LogonState())
        self.folder.RegisterTaskDefinition.assert_not_called()
        self.assertEqual(_logon_task(EXE, True), LogonState(True))
        self.folder.RegisterTaskDefinition.assert_called_once_with(NAME, self.definition, 2, SID, None, 3, None)
        self.assertEqual(self.definition.Principal.UserId, SID)
        self.assertEqual(self.definition.Principal.RunLevel, 1)
        self.assertEqual(self.definition.Principal.LogonType, 3)
        self.definition.Triggers.Create.assert_called_once_with(9)
        self.assertEqual(self.definition.Triggers.Create.return_value.UserId, SID)
        self.definition.Actions.Create.assert_called_once_with(0)
        self.assertEqual(self.definition.Actions.Create.return_value.Path, EXE)
        self.assertEqual(self.definition.Actions.Create.return_value.Arguments, LOGON_ARGUMENT)
        self.assertEqual(self.definition.Actions.Create.return_value.WorkingDirectory, r"C:\Program Files\StartupGuard")
        self.assertEqual(_logon_task(MOVED, None), LogonState(True, EXE))
        self.assertEqual(_logon_task(MOVED, True), LogonState(True))
        self.folder.RegisterTaskDefinition.assert_called_with(NAME, self.definition, 4, SID, None, 3, None)
        self.assertEqual(self.saved_receipt, (TASK, _entry(self.task, TASK).fingerprint))
        self.assertEqual(_logon_task(MOVED, False), LogonState())
        self.folder.DeleteTask.assert_called_once_with(NAME, 0)
        self.assertIsNone(self.saved_receipt)

    def test_existing_owned_task_requires_explicit_upgrade(self):
        self.task = registered()
        self.saved_receipt = (TASK, _entry(self.task, TASK).fingerprint)
        self.assertEqual(_logon_task(EXE, None), LogonState(True, update_needed=True))
        self.folder.RegisterTaskDefinition.assert_not_called()
        self.assertEqual(_logon_task(EXE, True), LogonState(True))
        self.folder.RegisterTaskDefinition.assert_called_once_with(NAME, self.definition, 4, SID, None, 3, None)

    def test_logon_marker_requires_an_enabled_verified_current_task(self):
        with patch("sys.argv", [EXE]), patch("logon_task.logon_task") as scheduler:
            self.assertFalse(launched_at_logon())
            scheduler.assert_not_called()
        with patch("sys.argv", [EXE, LOGON_ARGUMENT]), patch("logon_task.logon_task") as scheduler:
            for state in (LogonState(), LogonState(True, EXE), LogonState(True, error="changed"),
                          LogonState(True, update_needed=True)):
                scheduler.return_value = state
                self.assertFalse(launched_at_logon())
            scheduler.return_value = LogonState(True)
            self.assertTrue(launched_at_logon())

    def test_external_changes_and_same_name_collision_are_not_overwritten_or_deleted(self):
        self.task = registered()
        self.assertTrue(_logon_task(EXE, False).error)
        self.saved_receipt = (TASK, _entry(self.task, TASK).fingerprint)
        self.task = registered(description="Изменено извне")
        self.assertTrue(_logon_task(EXE, None).error)
        self.assertTrue(_logon_task(EXE, True).error)
        self.assertTrue(_logon_task(EXE, False).error)
        self.folder.DeleteTask.assert_not_called()
        self.folder.RegisterTaskDefinition.assert_not_called()

    def test_access_error_is_not_treated_as_missing(self):
        self.folder.GetTask.side_effect = SchedulerError(0x80070005)
        self.assertIn("0x80070005", _logon_task(EXE, True).error)
        self.folder.RegisterTaskDefinition.assert_not_called()

    def test_edit_between_read_and_delete_is_rejected(self):
        original = registered()
        self.saved_receipt = (TASK, _entry(original, TASK).fingerprint)
        self.folder.GetTask.side_effect = [original, registered(arguments="changed")]
        self.assertIn("изменилось", _logon_task(EXE, False).error)
        self.folder.DeleteTask.assert_not_called()

    def test_wrong_desktop_account_prevents_mutation(self):
        with patch("logon_task._require_desktop_user", side_effect=ValueError("Другая учётная запись")):
            self.assertIn("Другая учётная запись", _logon_task(EXE, True).error)
        self.service.Connect.assert_not_called()


class MonitoringTests(TestCase):
    def test_only_exact_receipt_suppresses_alerts_including_after_move(self):
        with TemporaryDirectory() as directory, patch("config_store.application_directory", return_value=Path(directory)):
            paths = Paths.create()
            store = ConfigStore(paths)
            store.save_startup_baseline({}, {})
            store.save_settings({"Registry": "0"})
            old = _entry(registered(), TASK)
            changed = _entry(registered(arguments="external-change"), TASK)
            with (patch("engine.read_receipt", return_value=(TASK, old.fingerprint)),
                  patch("engine.scan_services", return_value=ServiceSnapshot({})),
                  patch("engine.scan_folders", return_value={}),
                  patch("engine.scan_tasks", return_value=TaskSnapshot({TASK: old})) as scan):
                engine = MonitorEngine(store, paths)
                self.assertEqual(engine.monitor_tick(), [])
                self.assertNotIn(TASK, engine.base_tasks)
                engine.request_task_scan()
                self.assertEqual(engine.monitor_tick(), [])
                scan.return_value = TaskSnapshot({TASK: changed})
                engine.request_task_scan()
                item, = engine.monitor_tick()
                self.assertEqual((item.key, item.status, item.item_hash), (TASK, "Modified", changed.fingerprint))

    def test_settings_checkbox_displays_scheduler_state_and_logs_failures(self):
        from PySide6.QtWidgets import QApplication
        from gui import SettingsWindow

        app = QApplication.instance() or QApplication(["tests", "-platform", "offscreen"])
        self.assertTrue(app)
        with TemporaryDirectory() as directory, patch("config_store.application_directory", return_value=Path(directory)):
            paths = Paths.create()
            store = ConfigStore(paths)
            store.save_startup_baseline({}, {})
            engine = MonitorEngine(store, paths)

            def submit(job, callback):
                callback(job(), "")

            with patch("engine.logon_task", side_effect=[LogonState(True, EXE), LogonState(error="Отказано в доступе")]) as scheduler:
                window = SettingsWindow(engine, store, paths, Mock(), Mock(), lambda: False, submit)
                self.addCleanup(window.close)
                self.assertTrue(window.logon_checkbox.isChecked())
                self.assertIn(EXE, window.logon_message.text())
                window.logon_checkbox.click()
                scheduler.assert_called_with(False)
                self.assertIn("Отказано", window.logon_message.text())
                self.assertIn("LOGON_TASK", paths.log.read_text(encoding="utf-8"))
