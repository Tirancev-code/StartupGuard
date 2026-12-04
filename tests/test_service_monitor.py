from dataclasses import replace
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from threading import Event, Thread, get_ident
from unittest import TestCase
from unittest.mock import Mock, call, patch

from config_store import ConfigStore, Paths
from engine import MonitorEngine
from service_scanner import ServiceEntry, ServiceSnapshot, executable_path, perform_action, probe_actions, scan_services


class WorkerTests(TestCase):
    def test_scm_jobs_use_monitor_thread_even_while_paused(self):
        from StartupMonitor64 import StartupMonitorApp

        app = StartupMonitorApp.__new__(StartupMonitorApp)
        app.worker_wake, app.stop_event, app.paused_event = Event(), Event(), Event()
        app.worker_jobs = Queue()
        app.engine, app.bridge = Mock(), Mock()
        app.engine.next_monitor_delay.return_value = None
        app.paused_event.set()
        completed = Event()
        app.bridge.work_finished.emit.side_effect = lambda *_args: completed.set()
        callback = Mock()
        app.submit_service_work(get_ident, callback)
        worker = Thread(target=app._monitor_loop, daemon=True)
        worker.start()
        try:
            self.assertTrue(completed.wait(2))
            app.bridge.work_finished.emit.assert_called_once_with(callback, worker.ident, "")
            self.assertNotEqual(worker.ident, get_ident())
            app.engine.monitor_tick.assert_not_called()
        finally:
            app.stop_event.set()
            app.worker_wake.set()
            worker.join(2)


class AccessDenied(OSError):
    winerror = 5


class ScannerTests(TestCase):
    def setUp(self):
        self.api = Mock(SERVICE_WIN32=48, SERVICE_STATE_ALL=3, SC_MANAGER_ENUMERATE_SERVICE=4, SC_MANAGER_CONNECT=1,
                        SERVICE_QUERY_CONFIG=1, SERVICE_CHANGE_CONFIG=2, SERVICE_AUTO_START=2,
                        SERVICE_CONFIG_DELAYED_AUTO_START_INFO=3, SERVICE_DISABLED=4, SERVICE_NO_CHANGE=-1,
                        SERVICE_QUERY_STATUS=4, SERVICE_ENUMERATE_DEPENDENTS=8, SERVICE_START=16, SERVICE_STOP=32,
                        SERVICE_ACTIVE=1, SERVICE_CONTROL_STOP=1)
        self.api.OpenSCManager.return_value = "manager"
        self.api.OpenService.return_value = "handle"
        self.config = (16, 2, 1, r"C:\Windows\System32\example.exe /synthetic", "", 0, [], "LocalSystem", "Example")
        self.api.QueryServiceConfig.return_value = self.config
        self.api.QueryServiceConfig2.return_value = False
        self.api.QueryServiceStatus.return_value = (16, 4, 1, 0, 0, 0, 0)
        self.api.EnumDependentServices.return_value = []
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
        self.api.EnumServicesStatusEx.assert_called_once_with("manager", 0xF0, 3)
        self.assertEqual(self.api.OpenService.call_args_list, [call("manager", "Example", 1), call("manager", "Restricted", 1)])
        self.assertEqual(snapshot.errors, ("Restricted: код Windows 5",))
        entry, = snapshot.entries.values()
        self.assertEqual((entry.category, entry.state, entry.start_type), ("MonitorServicesWindows", 4, 2))
        self.assertEqual(self.api.CloseServiceHandle.call_args_list, [call("handle"), call("manager")])
        self.api.ChangeServiceConfig.assert_not_called()

    @staticmethod
    def denied():
        raise AccessDenied("synthetic secret")

    def test_scan_resolves_missing_template_via_scm(self):
        self.api.EnumServicesStatusEx.return_value = [
            dict(ServiceName="Example_ab12", DisplayName="Instance", ServiceType=0xe0, CurrentState=4)
        ]
        self.api.OpenService.side_effect = lambda _manager, name, _access: name
        self.api.QueryServiceConfig.side_effect = lambda handle: (0x60, *self.config[1:])
        self.api.QueryServiceStatus.return_value = (0x60, 1, 0, 0, 0, 0, 0)
        snapshot = scan_services()
        self.assertEqual({e.name: e.service_type for e in snapshot.entries.values()},
                         {"Example_ab12": 0xe0, "example": 0x60})
        self.assertEqual(snapshot.errors, ())
        self.api.OpenService.assert_called_with("manager", "example", 5)

    def test_disable_changes_only_start_type_after_confirmation_and_recheck(self):
        entry = ServiceEntry("Example", "", "MonitorServicesWindows", 2, 4, self.config[3], "LocalSystem")
        self.assertIsNone(perform_action(entry, "deny")[0])
        self.assertIsNone(perform_action(replace(entry, command="stale"), "deny", system_confirmed=True)[0])
        self.api.ChangeServiceConfig.assert_not_called()
        self.api.QueryServiceConfig.side_effect = [self.config, (16, 4, *self.config[2:])]
        result, error = perform_action(entry, "deny", system_confirmed=True)
        self.assertEqual((error, result.start_type), ("", 4))
        self.api.ChangeServiceConfig.assert_called_once_with("handle", -1, 4, -1, None, None, 0, None, None, None, None)
        self.api.DeleteService.assert_not_called()
        self.api.ControlService.assert_not_called()
        self.api.QueryServiceConfig.side_effect = None
        self.api.ChangeServiceConfig.side_effect = AccessDenied("synthetic secret")
        self.assertEqual(perform_action(entry, "deny", system_confirmed=True),
                         (None, "Example: код Windows 5"))

    def test_restart_checks_dependents_and_waits_for_stop_before_start(self):
        entry = ServiceEntry("Example", "", "MonitorServicesWindows", 2, 4, self.config[3], "LocalSystem", accepts_stop=True)
        self.api.EnumDependentServices.return_value = ["dependent"]
        available, errors = probe_actions(entry)
        self.assertNotIn("start", available)
        self.assertNotIn("stop", available)
        self.assertNotIn("restart", available)
        self.assertIn("restart", errors)
        self.assertIsNone(perform_action(entry, "restart", system_confirmed=True)[0])
        self.api.ControlService.assert_not_called()
        self.api.EnumDependentServices.return_value = []
        status = lambda state: (16, state, int(state == 4), 0, 0, 0, 0)
        self.api.QueryServiceStatus.side_effect = [status(s) for s in (4, 3, 1, 2, 4, 4)]
        with patch("service_scanner.sleep"):
            observed, error = perform_action(entry, "restart", system_confirmed=True)
        self.assertEqual((error, observed.state), ("", 4))
        calls = self.api.mock_calls
        self.assertLess(calls.index(call.ControlService("handle", 1)), calls.index(call.StartService("handle", None)))
        self.api.DeleteService.assert_not_called()

    def test_delayed_mode_and_post_write_verification(self):
        entry = ServiceEntry("Example", "", "MonitorServicesWindows", 2, 4, self.config[3], "LocalSystem")
        self.api.QueryServiceConfig2.side_effect = [False, False, True]
        observed, error = perform_action(entry, "delayed", system_confirmed=True)
        self.assertTrue(observed.delayed, error)
        self.api.ChangeServiceConfig2.assert_called_once_with("handle", 3, True)
        self.api.ChangeServiceConfig.assert_not_called()
        changed_account = (*self.config[:7], "Changed", self.config[-1])
        self.api.QueryServiceConfig.side_effect = [self.config, (16, 3, *changed_account[2:])]
        self.api.QueryServiceConfig2.side_effect = None
        observed, error = perform_action(entry, "manual", system_confirmed=True)
        self.assertIsNone(observed)
        self.assertIn("отпечаток не обновлён", error)

    def test_probe_access_error_and_executable_path(self):
        self.api.OpenService.side_effect = AccessDenied()
        entry = ServiceEntry("Example", "", "MonitorServicesWindows", 2, 1, self.config[3], "LocalSystem")
        available, errors = probe_actions(entry)
        self.assertFalse(available)
        self.assertIn("код Windows 5", errors["start"])
        self.assertEqual(executable_path(r'"C:\Program Files\Test\run.exe" -flag'), r"C:\Program Files\Test\run.exe")
        self.assertEqual(executable_path(r"\SystemRoot\System32\example.exe /x"), r"C:\Windows\System32\example.exe")


class MonitorTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        with patch("config_store.application_directory", return_value=Path(directory.name)):
            self.paths = Paths.create()
        self.store = ConfigStore(self.paths)
        self.store.save_settings({"MonitorTasks": "0", "Registry": "0"})
        for name in ("scan_folders", "scan_services", "monotonic", "perform_action"):
            ctx = patch(f"engine.{name}")
            setattr(self, name, ctx.start())
            self.addCleanup(ctx.stop)
        self.scan_folders.return_value = {}
        self.monotonic.return_value = 0
        self.perform_action.side_effect = lambda entry, action, **_kw: (entry, "")
        self.base = ServiceEntry("Example", "Example for test", "MonitorServicesThirdParty", 3, 1, "example.exe /first", "UserA")

    def snapshot(self, *services, errors=()):
        self.scan_services.return_value = ServiceSnapshot({entry.key: entry for entry in services}, errors)

    def test_luid_requires_trusted_template_and_previous_exact_config(self):
        template = replace(self.base, service_type=0x60)
        old = replace(template, name="Example_ab12", service_type=0xe0)
        new = replace(old, name="Example_cd34", state=4)
        denied = replace(template, name="Example_eeff", service_type=0xe0)
        self.store.save_service_baseline({template.key: template.fingerprint}, {})
        allowed_map, denied_map = {old.key: old.fingerprint}, {denied.key: denied.fingerprint}
        self.store.save_allowed_denied(allowed_map, denied_map)

        def detect(*entries):
            self.snapshot(*entries)
            return {item.key for item in MonitorEngine(self.store, self.paths).monitor_tick()}

        self.assertEqual(detect(template, new), set())
        for change in (dict(command="other.exe"), dict(start_type=2), dict(delayed=True),
                       dict(account="Other"), dict(service_type=0x20)):
            self.assertEqual(detect(template, replace(new, **change)), {new.key})
        self.assertEqual(detect(new), {new.key})
        self.assertEqual(detect(replace(template, command="changed"), new), {new.key, template.key})
        self.assertEqual(detect(template, denied), {denied.key})
        self.assertEqual(self.store.load_allowed_denied(), (allowed_map, denied_map))

    def test_first_complete_scan_saves_all_services_and_checks_luid_changes(self):
        template = replace(self.base, service_type=0x60, category="MonitorServicesMicrosoft")
        instance = replace(template, name="Example_ab12", service_type=0xe0)
        ordinary = replace(self.base, name="Ordinary")
        self.store.save_settings({"MonitorServicesMicrosoft": "0"})
        self.snapshot(template, instance, ordinary, errors=("Partial scan",))
        engine = MonitorEngine(self.store, self.paths)
        engine.monitor_tick()
        self.assertFalse(self.paths.base_services.exists())
        self.snapshot(template, instance, ordinary)
        self.monotonic.return_value = 60
        self.assertEqual(engine.monitor_tick(), [])
        baseline, details = self.store.load_service_baseline()
        self.assertEqual(baseline, {e.key: e.fingerprint for e in (template, instance, ordinary)})
        self.assertEqual(set(details), set(baseline))
        self.assertTrue(self.store.service_baseline_is_ready())

        self.store.save_settings({"MonitorServicesMicrosoft": "1"})
        new = replace(instance, name="Example_cd34", state=4)
        self.snapshot(template, new, ordinary)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        self.snapshot(template, replace(new, command="changed.exe"), ordinary)
        self.monotonic.return_value = 120
        self.assertEqual([item.key for item in engine.monitor_tick()], [new.key])
        self.snapshot(template, replace(instance, command="changed.exe"), ordinary)
        self.monotonic.return_value = 180
        item, = engine.monitor_tick()
        self.assertEqual(item.key, instance.key)
        self.assertIn("Путь: example.exe /first → changed.exe", item.task_changes)
        self.assertEqual(self.store.load_service_baseline(), (baseline, details))
        self.assertEqual(self.store.load_allowed_denied(), ({}, {}))

    def test_service_baseline_respects_setting_and_preserves_existing_entries_and_decisions(self):
        self.store.save_settings({"PersistentBaseline": "0"})
        self.snapshot(self.base)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual([item.key for item in engine.monitor_tick()], [self.base.key])
        self.assertFalse(self.paths.base_services.exists())

        self.store.save_settings({"PersistentBaseline": "1"})
        self.store.save_service_baseline({self.base.key: self.base.fingerprint}, {}, ready=False)
        allowed, denied = {"allowed": "old-allow"}, {"denied": "old-deny"}
        self.store.save_allowed_denied(allowed, denied)
        changed = replace(self.base, command="changed.exe")
        added = replace(self.base, name="Added")
        self.snapshot(changed, added)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual([item.key for item in engine.monitor_tick()], [self.base.key])
        self.assertEqual(self.store.load_service_baseline()[0],
                         {self.base.key: self.base.fingerprint, added.key: added.fingerprint})
        self.assertEqual(self.store.load_allowed_denied(), (allowed, denied))

    def test_new_and_unreadable_user_services_are_not_added_to_existing_baseline(self):
        template = replace(self.base, service_type=0x60)
        instance = replace(template, name="Example_ab12", service_type=0xe0)
        ordinary = replace(self.base, name="Ordinary")
        self.store.save_service_baseline({ordinary.key: ordinary.fingerprint}, {})
        existing = self.paths.base_services.read_bytes()
        self.snapshot(template, instance)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual({i.key for i in engine.monitor_tick()}, {template.key, instance.key})
        self.assertNotIn(template.key, engine.base_services)
        self.assertEqual(self.paths.base_services.read_bytes(), existing)
        self.scan_services.return_value = ServiceSnapshot({}, ("Access denied",), ((instance.name, "Access denied"),))
        self.monotonic.return_value = 120
        item, = engine.monitor_tick()
        self.assertTrue(item.informational)
        engine.commit_review([item])
        self.perform_action.assert_not_called()
        self.assertEqual(self.store.load_allowed_denied(), ({}, {}))

    def test_baseline_polling_changes_and_persistent_allow(self):
        self.snapshot(self.base)
        engine = MonitorEngine(self.store, self.paths)
        self.assertEqual(engine.monitor_tick(), [])
        self.assertTrue(self.paths.base_services.exists())
        self.snapshot(replace(self.base, state=4))
        self.monotonic.return_value = 29
        self.assertEqual(engine.monitor_tick(), [])
        self.scan_services.assert_called_once_with()
        self.monotonic.return_value = 30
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
        self.perform_action.assert_not_called()
        engine.commit_review([item])
        self.perform_action.assert_not_called()
        self.assertEqual(self.store.load_allowed_denied()[1][self.base.key], self.base.fingerprint)
        updated = replace(self.base, start_type=4)
        self.perform_action.side_effect = None
        self.perform_action.return_value = updated, ""
        engine.commit_review([item], confirmed_services={(item.key, item.item_hash): False})
        self.assertEqual(self.store.load_allowed_denied()[1][self.base.key], updated.fingerprint)
        self.snapshot(updated)
        self.assertEqual(engine.monitor_tick(), [])
        self.assertIn("SERVICE_ACTION | service", self.paths.log.read_text(encoding="utf-8"))

    def test_manual_edit_updates_only_expected_fields_and_preserves_known_snapshot(self):
        self.snapshot(self.base)
        engine = MonitorEngine(self.store, self.paths)
        engine.monitor_tick()
        first = engine.service_snapshot
        self.monotonic.return_value = 30
        with patch.object(self.store, "save_service_baseline") as save:
            engine.monitor_tick()
            self.assertIs(engine.service_snapshot, first)
            save.assert_not_called()
        auto = replace(self.base, start_type=2)
        self.perform_action.side_effect = None
        self.perform_action.return_value = auto, ""
        self.assertEqual(engine.manage_service(self.base, "auto"), "")
        self.assertEqual(engine.base_services[auto.key], auto.fingerprint)
        self.assertEqual(engine.monitor_tick(), [])
        self.snapshot(replace(auto, account="Other"))
        self.monotonic.return_value = 60
        item, = engine.monitor_tick()
        self.assertEqual(item.task_changes, "Учётная запись: UserA → Other")
        edited = engine.service_snapshot.entries[auto.key]
        self.perform_action.return_value = replace(edited, start_type=3), ""
        self.assertEqual(engine.manage_service(edited, "manual"), "")
        item, = engine.monitor_tick()
        self.assertEqual(item.task_changes, "Учётная запись: UserA → Other")
        self.assertEqual(engine.base_services[auto.key], self.base.fingerprint)
        self.assertNotIn(auto.key, engine.allowed)

    def test_intervals_apply_independently_and_preserve_legacy(self):
        from PySide6.QtWidgets import QApplication
        from gui import SettingsWindow

        self.snapshot(self.base)
        self.assertEqual(self.store.load_settings()["MonitorTimeTasks"], "30000")
        self.store.save_settings({"MonitorTime": "1500", "MonitorTimeTasks": "600000"})
        app = QApplication.instance() or QApplication(["tests", "-platform", "offscreen"])
        self.assertTrue(app)
        engine = MonitorEngine(self.store, self.paths)
        window = SettingsWindow(engine, self.store, self.paths, Mock(), Mock(), lambda: False)
        self.addCleanup(window.close)
        self.assertEqual(window._interval_settings(), {"MonitorTime": "1500", "MonitorTimeTasks": "600000",
                                                        "MonitorTimeServices": "30000"})
        window.interval_inputs["MonitorTimeServices"].setValue(5)
        self.store.save_settings(window._interval_settings())
        engine.monitor_tick()
        initial = self.scan_folders.call_count
        self.monotonic.return_value = 5
        engine.reload_all()
        self.assertEqual(engine.next_monitor_delay(), 0)
        engine.monitor_tick(scan_startup=False)
        self.assertEqual(self.scan_services.call_count, 2)
        self.assertEqual(initial, self.scan_folders.call_count)
        self.assertEqual(engine.interval("MonitorTimeServices"), 5)
        self.assertEqual(engine.interval("MonitorTimeTasks"), 600)

    def test_menu_disables_unavailable_actions_and_system_action_confirms_twice(self):
        from PySide6.QtWidgets import QApplication
        from gui import SettingsWindow

        app = QApplication.instance() or QApplication(["tests", "-platform", "offscreen"])
        self.assertTrue(app)
        engine = MonitorEngine(self.store, self.paths)
        submit = Mock()
        window = SettingsWindow(engine, self.store, self.paths, Mock(), Mock(), lambda: False, submit)
        self.addCleanup(window.close)
        submit.reset_mock()  # Ignore the initial read of the logon task state.
        entry = replace(self.base, category="MonitorServicesWindows")
        menu = window._service_menu(entry, {"start", "disabled"})
        actions = {a.text(): a for a in menu.actions()}
        self.assertTrue(actions["Запустить"].isEnabled())
        self.assertFalse(actions["Остановить"].isEnabled())
        self.assertTrue(actions["Тип запуска"].isEnabled())
        with patch("gui._confirm_service", side_effect=[True, False]) as confirm:
            window._run_service_action(entry, "disabled")
        self.assertEqual(confirm.call_count, 2)
        submit.assert_not_called()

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
        self.assertEqual(window.service_status.text(), "Неполный снимок. Ошибка: partial")
        self.assertEqual(window.services_table.item(0, 0).text(), "Edge")
        self.assertFalse(window.option_checks["MonitorServicesMicrosoft"].isChecked())
