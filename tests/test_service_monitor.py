from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, call, patch

from config_store import ConfigStore, Paths
from engine import MonitorEngine
from service_scanner import ServiceEntry, ServiceSnapshot, disable_service, scan_services


class AccessDenied(OSError):
    winerror = 5


class ScannerTests(TestCase):
    def setUp(self):
        self.api = Mock(SERVICE_WIN32=48, SERVICE_STATE_ALL=3, SC_MANAGER_ENUMERATE_SERVICE=4, SC_MANAGER_CONNECT=1,
                        SERVICE_QUERY_CONFIG=1, SERVICE_CHANGE_CONFIG=2, SERVICE_AUTO_START=2,
                        SERVICE_CONFIG_DELAYED_AUTO_START_INFO=3, SERVICE_DISABLED=4, SERVICE_NO_CHANGE=-1)
        self.api.OpenSCManager.return_value = "manager"
        self.api.OpenService.return_value = "handle"
        self.config = (16, 2, 1, r"C:\Windows\System32\example.exe /synthetic", "", 0, [], "LocalSystem", "Example")
        self.api.QueryServiceConfig.return_value = self.config
        self.api.QueryServiceConfig2.return_value = False
        ctx = patch("service_scanner._api", return_value=self.api)
        ctx.start()
        self.addCleanup(ctx.stop)
        env = patch.dict("os.environ", {"SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files"})
        env.start()
        self.addCleanup(env.stop)

    def test_partial_scan_excludes_drivers_and_closes_handles(self):
        self.api.EnumServicesStatusEx.return_value = [
            dict(ServiceName=name, DisplayName=name, ServiceType=kind, CurrentState=state)
            for name, kind, state in (("Example", 16, 4), ("Restricted", 32, 1), ("Driver", 1, 4))
        ]
        self.api.OpenService.side_effect = lambda _manager, name, _access: "handle" if name == "Example" else self.denied()
        snapshot = scan_services()
        self.api.EnumServicesStatusEx.assert_called_once_with("manager", 48, 3)
        self.assertEqual(self.api.OpenService.call_args_list, [call("manager", "Example", 1), call("manager", "Restricted", 1)])
        self.assertEqual(snapshot.errors, ("Restricted: код Windows 5",))
        entry, = snapshot.entries.values()
        self.assertEqual((entry.category, entry.state, entry.start_type), ("MonitorServicesWindows", 4, 2))
        self.assertEqual(self.api.CloseServiceHandle.call_args_list, [call("handle"), call("manager")])
        self.api.ChangeServiceConfig.assert_not_called()

    @staticmethod
    def denied():
        raise AccessDenied("synthetic secret")

    def test_disable_changes_only_start_type_after_confirmation_and_recheck(self):
        entry = ServiceEntry("Example", "", "MonitorServicesWindows", 2, 4, self.config[3], "LocalSystem")
        self.assertIsNone(disable_service(entry.name, entry.fingerprint, confirmed=False, system_confirmed=False)[0])
        self.api.OpenSCManager.assert_not_called()
        self.assertIsNone(disable_service(entry.name, entry.fingerprint, confirmed=True, system_confirmed=False)[0])
        self.assertIsNone(disable_service(entry.name, "stale", confirmed=True, system_confirmed=True)[0])
        self.api.ChangeServiceConfig.assert_not_called()
        result, error = disable_service(entry.name, entry.fingerprint, confirmed=True, system_confirmed=True)
        self.assertEqual((error, result.start_type), ("", 4))
        self.api.ChangeServiceConfig.assert_called_once_with("handle", -1, 4, -1, None, None, 0, None, None, None, None)
        self.api.DeleteService.assert_not_called()
        self.api.ControlService.assert_not_called()
        self.api.ChangeServiceConfig.side_effect = AccessDenied("synthetic secret")
        self.assertEqual(disable_service(entry.name, entry.fingerprint, confirmed=True, system_confirmed=True),
                         (None, "Example: код Windows 5"))


class MonitorTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        with patch("config_store.application_directory", return_value=Path(directory.name)):
            self.paths = Paths.create()
        self.store = ConfigStore(self.paths)
        self.store.save_settings({"MonitorTasks": "0", "Registry": "0"})
        for name in ("scan_folders", "scan_services", "monotonic", "disable_service"):
            ctx = patch(f"engine.{name}")
            setattr(self, name, ctx.start())
            self.addCleanup(ctx.stop)
        self.scan_folders.return_value = {}
        self.monotonic.return_value = 0
        self.base = ServiceEntry("Example", "Example for test", "MonitorServicesThirdParty", 3, 1, "example.exe /first", "UserA")

    def snapshot(self, *services, errors=()):
        self.scan_services.return_value = ServiceSnapshot({entry.key: entry for entry in services}, errors)

    def test_baseline_polling_changes_and_persistent_allow(self):
        self.snapshot(self.base)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        self.assertTrue(self.paths.base_services.exists())
        self.snapshot(replace(self.base, state=4))
        self.monotonic.return_value = 59
        self.assertEqual(engine.monitor_tick(), [])
        self.scan_services.assert_called_once_with()
        self.monotonic.return_value = 60
        self.assertEqual(engine.monitor_tick(), [])
        changed = replace(self.base, state=4, start_type=2, command="other.exe /next", account="UserB")
        added = replace(self.base, name="NewService")
        self.snapshot(changed, added)
        self.monotonic.return_value = 120
        items = {item.key: item for item in engine.monitor_tick()}
        self.assertEqual(items[added.key].status, "New")
        self.assertEqual(items[changed.key].task_changes,
                         "Тип запуска: вручную → автоматически\nПуть: example.exe /first → other.exe /next\nУчётная запись: UserA → UserB")
        engine.commit_review(items.values())
        self.assertEqual(MonitorEngine(self.store, self.paths).monitor_tick(), [])
        log = self.paths.log.read_text(encoding="utf-8")
        self.assertIn("DETECT_MODIFIED | service", log)
        self.assertIn("Тип запуска: вручную → автоматически", log)

    def test_partial_scan_and_denied_service_never_disable_automatically(self):
        self.snapshot(self.base, errors=("Restricted: код Windows 5",))
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        self.assertFalse(self.paths.base_services.exists())
        self.snapshot()
        self.monotonic.return_value = 60
        self.assertEqual(engine.monitor_tick(), [])
        self.store.save_allowed_denied({}, {self.base.key: self.base.fingerprint})
        self.store.save_settings({"NotifyDeniedAgain": "0", "ShowReview": "0"})
        engine.reload_all()
        self.monotonic.return_value = 120
        self.snapshot(self.base, errors=("Restricted: код Windows 5",))
        item, = engine.monitor_tick()
        self.assertFalse(item.allowed)
        self.disable_service.assert_not_called()
        engine.commit_review([item])
        self.disable_service.assert_not_called()
        self.assertEqual(self.store.load_allowed_denied()[1][self.base.key], self.base.fingerprint)
        updated = replace(self.base, start_type=4)
        self.disable_service.return_value = updated, ""
        engine.commit_review([item], confirmed_services={(item.key, item.item_hash): False})
        self.assertEqual(self.store.load_allowed_denied()[1][self.base.key], updated.fingerprint)
        self.snapshot(updated)
        self.assertEqual(engine.monitor_tick(), [])
        self.assertIn("SERVICE_DISABLE | service", self.paths.log.read_text(encoding="utf-8"))

    def test_categories_filter_separately_from_monitoring(self):
        from PySide6.QtWidgets import QApplication
        from gui import SettingsWindow

        app = QApplication.instance() or QApplication(["tests", "-platform", "offscreen"])
        self.assertTrue(app)
        self.snapshot()
        self.store.save_settings({"MonitorServicesMicrosoft": "0"})
        engine = MonitorEngine(self.store, self.paths)
        engine.monitor_tick()
        edge = replace(self.base, name="Edge", category="MonitorServicesMicrosoft")
        self.snapshot(edge, self.base, errors=("partial",))
        self.monotonic.return_value = 60
        self.assertEqual([item.key for item in engine.monitor_tick()], [self.base.key])
        window = SettingsWindow(engine, self.store, self.paths, Mock(), Mock(), lambda: False)
        self.addCleanup(window.close)
        self.assertEqual(window.services_table.rowCount(), 2)
        window.service_filter.setCurrentIndex(window.service_filter.findData("MonitorServicesMicrosoft"))
        self.assertEqual(window.services_table.rowCount(), 1)
        self.assertIn("Неполный снимок. Показано: 1 из 2", window.service_status.text())
        self.assertEqual(window.services_table.item(0, 0).text(), "Edge")
        self.assertFalse(window.option_checks["MonitorServicesMicrosoft"].isChecked())
