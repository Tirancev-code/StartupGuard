from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch

from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QStyle, QStyleOptionButton, QTabWidget

from config_store import ConfigStore, Paths
from engine import MonitorEngine, ReviewItem
from gui import ApplicationUI, QCheckBox, ReviewDialog, SettingsWindow, _checkbox_rect, apply_theme
from scanners import stable_hash
from service_scanner import ServiceEntry, ServiceSnapshot


class Task006Tests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["tests", "-platform", "offscreen"])

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        with patch("config_store.application_directory", return_value=Path(directory.name)):
            self.paths = Paths.create()
        self.store = ConfigStore(self.paths)
        self.store.save_startup_baseline({}, {})
        self.store.save_settings({"MonitorTasks": "0", "Registry": "0"})
        self.engine = MonitorEngine(self.store, self.paths)

    def test_six_search_fields_debounce_sort_refresh_and_clear_selection(self):
        self.store.save_allowed_denied({r"C:\Tools\Alpha.exe": "FEEDFACE000000DC",
                                        r"C:\Tools\Bravo.exe": "FEEDFACE000000AB"}, {})
        self.engine.reload_all()
        with patch("engine.scan_services") as scm, patch("engine.scan_folders") as startup, patch("engine.scan_tasks") as tasks:
            window = SettingsWindow(self.engine, self.store, self.paths, Mock(), Mock(), lambda: False)
            self.addCleanup(window.close)
            tabs = window.findChild(QTabWidget)
            self.assertEqual({tabs.tabText(tabs.indexOf(tab)) for tab in window.tab_searches},
                             {"Автозагрузка", "Планировщик", "Службы", "Разрешённые", "Запрещённые", "Журнал"})
            tab = next(tab for tab in window.tab_searches if tabs.tabText(tabs.indexOf(tab)) == "Разрешённые")
            tabs.setCurrentWidget(tab)
            window.show()
            window.activateWindow()
            self.app.processEvents()
            window.setFocus()
            field = window.tab_searches[tab]
            QTest.keyClick(window, Qt.Key.Key_F, Qt.KeyboardModifier.ControlModifier)
            self.assertIs(window.focusWidget(), field)
            self.assertTrue(field.isClearButtonEnabled())
            table = window.allowed_table
            for row in range(table.rowCount()):
                table.item(row, 0).setCheckState(Qt.CheckState.Checked)
            table.selectAll()
            window.remove_checked_allowed()
            self.assertEqual(len(window.pending_allowed_removals), 2)
            field.setText("aLpHa")
            self.assertFalse(window.pending_allowed_removals)
            self.assertEqual(sum(not table.isRowHidden(r) for r in range(2)), 2)
            QTest.qWait(180)
            self.assertTrue(any(label.text() == "Показано: 1 из 2" for label in tab.findChildren(QLabel)))
            self.assertEqual(window._checked_allowed_keys(), [r"C:\Tools\Alpha.exe"])
            self.assertEqual(len(table.selectionModel().selectedRows()), 1)
            table.sortItems(3, Qt.SortOrder.DescendingOrder)
            self.assertEqual(window._checked_allowed_keys(), [r"C:\Tools\Alpha.exe"])
            window.refresh_allowed()
            self.assertEqual(field.text(), "aLpHa")
            self.assertEqual(sum(not table.isRowHidden(r) for r in range(2)), 1)
            for query in ("FEEDFACE", "1"):
                field.setText(query)
                QTest.qWait(180)
                self.assertTrue(all(table.isRowHidden(r) for r in range(2)))
            field.clear()
            QTest.qWait(180)
            self.assertTrue(all(not table.isRowHidden(r) for r in range(2)))
            for scan in (scm, startup, tasks):
                scan.assert_not_called()

    def test_search_combines_with_service_categories(self):
        a = ServiceEntry("Alpha", "One", "MonitorServicesWindows", 3, 1, "alpha.exe", "")
        b = ServiceEntry("Beta", "Two", "MonitorServicesThirdParty", 3, 1, "beta.exe", "")
        self.engine.service_snapshot = ServiceSnapshot({e.key: e for e in (a, b)})
        window = SettingsWindow(self.engine, self.store, self.paths, Mock(), Mock(), lambda: False)
        self.addCleanup(window.close)
        tab = window.services_table.parentWidget()
        field = window.tab_searches[tab]
        field.setText("exe")
        QTest.qWait(180)
        window.service_filter.setCurrentIndex(window.service_filter.findData(a.category))
        self.assertEqual(field.text(), "exe")
        self.assertEqual([label.text() for label in tab.findChildren(QLabel) if "Показано:" in label.text()],
                         ["Показано: 1 из 2"])
        self.assertEqual(window.services_table.item(0, 0).text(), a.name)
        self.engine.service_snapshot = ServiceSnapshot({e.key: e for e in (a, b)}, ("Access denied",))
        window._refresh_services()
        self.assertIn("Неполный снимок. Ошибка: Access denied", window.service_status.text())
        self.assertEqual([label.text() for label in tab.findChildren(QLabel) if "Показано:" in label.text()],
                         ["Показано: 1 из 2"])

    def test_checkbox_paint_and_center_hit_in_all_three_themes(self):
        if not hasattr(self.app, "_startup_monitor_system_style"):
            self.addCleanup(delattr, self.app, "_startup_monitor_system_style")
        self.addCleanup(apply_theme, self.app, "System")
        for theme in ("Light", "Dark", "System"):
            with self.subTest(theme=theme):
                apply_theme(self.app, theme)
                dialog = ReviewDialog([ReviewItem("test", "Test", "file", "", "New", "hash", False)],
                                      Mock(), Mock(), 700, 450)
                dialog.show()
                table = dialog.table
                table.selectRow(0)
                cell = table.item(0, 0)
                box = _checkbox_rect(table.visualItemRect(cell))
                self.assertEqual((box.width(), box.height()), (16, 16))
                empty = table.viewport().grab().toImage()
                self.assertNotEqual(empty.pixelColor(box.x() + 1, box.y() + 1), empty.pixelColor(box.x() + 2, box.y() + 2))
                QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, pos=box.center())
                self.assertEqual(cell.checkState(), Qt.CheckState.Checked)
                checked = table.viewport().grab().toImage()
                self.assertNotEqual(empty.pixelColor(box.x() + 7, box.y() + 10), checked.pixelColor(box.x() + 7, box.y() + 10))
                checkbox = QCheckBox("Настройка")
                checkbox.resize(120, 25)
                option = QStyleOptionButton()
                checkbox.initStyleOption(option)
                rect = checkbox.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, option, checkbox)
                self.assertEqual((rect.width(), rect.height()), (16, 16))
                checkbox.setChecked(True)
                image = checkbox.grab().toImage()
                self.assertEqual(image.pixelColor(rect.topLeft() + QPoint(1, 1)), checked.pixelColor(box.x() + 1, box.y() + 1))
                dialog.close()

    def test_logon_queue_waits_and_keeps_latest_observation(self):
        changed = Mock()
        ui = ApplicationUI(self.engine, self.store, self.paths, Mock(), lambda: False,
                           defer_reviews=True, on_pending_changed=changed)
        old = ReviewItem("one", "One", "file", "", "Modified", "old", True)
        latest = ReviewItem("one", "One", "file", "", "Modified", "new", True)
        extra = ReviewItem("two", "Two", "file", "", "New", "new", True)
        with patch("gui.ReviewDialog") as dialog:
            ui.enqueue_review([old])
            changed.assert_called_once_with(1, True)
            ui.enqueue_review([latest, extra])
            changed.assert_called_with(2, True)
            dialog.assert_not_called()
            ui.open_pending_reviews()
            self.assertEqual(dialog.call_args.args[0], [latest, extra])
            changed.assert_called_with(0, False)
            dialog.reset_mock()
            manual = ApplicationUI(self.engine, self.store, self.paths, Mock(), lambda: False)
            manual.enqueue_review([old])
            dialog.assert_called_once()

    def test_deferred_monitor_tick_does_not_remove_denied_entry(self):
        path = self.paths.app / "Denied.exe"
        path.write_bytes(b"entry")
        key = str(path)
        self.store.save_allowed_denied({}, {key: "OLDHASH"})
        self.store.save_settings({"MonitorTasks": "0", "Registry": "0", "NotifyDeniedAgain": "0", "ShowReview": "0"})
        self.engine.reload_all()
        with (patch("engine.scan_folders", return_value={key: "NEWHASH"}),
              patch("engine.scan_services", return_value=ServiceSnapshot({})),
              patch.object(self.engine, "remove_item") as remove):
            item, = self.engine.monitor_tick(defer_review=True)
            self.assertEqual((item.key, item.status), (key, "Denied item recreated"))
            remove.assert_not_called()
        self.assertEqual(self.store.load_allowed_denied(), ({}, {key: "OLDHASH"}))

    def test_deferred_file_edit_requeues_and_missing_file_drops(self):
        path = self.paths.app / "Startup.lnk"
        path.write_bytes(b"old")
        key = str(path)
        with (patch("engine.scan_folders", return_value={key: stable_hash(key)}),
              patch("engine.scan_services", return_value=ServiceSnapshot({}))):
            old, = self.engine.monitor_tick(defer_review=True)
        ui = ApplicationUI(self.engine, self.store, self.paths, Mock(), lambda: False, defer_reviews=True)
        ui.enqueue_review([old])
        with patch("gui.ReviewDialog"):
            ui.open_pending_reviews()
            path.write_bytes(b"new")  # A same-size edit at the same path also invalidates the decision.
            old.allowed = False
            ui._apply_review([old])
            recheck, = ui.pending_reviews[0]
            self.assertEqual(recheck.status, "Changed")
            self.assertEqual(path.read_bytes(), b"new")
            self.assertEqual(self.store.load_allowed_denied(), ({}, {}))
            ui.open_pending_reviews()
            path.unlink()
            ui._apply_review([recheck])
            self.assertEqual(ui.pending_reviews, [])
            self.assertEqual(self.store.load_allowed_denied(), ({}, {}))

    def test_deferred_unchanged_file_can_be_deleted(self):
        path = self.paths.app / "Startup.lnk"
        path.write_bytes(b"file")
        key = str(path)
        fingerprint = stable_hash(key)
        with (patch("engine.scan_folders", return_value={key: fingerprint}),
              patch("engine.scan_services", return_value=ServiceSnapshot({}))):
            item, = self.engine.monitor_tick(defer_review=True)
        item.allowed = False
        self.assertEqual(self.engine.commit_review([item], defer_review=True), [])
        self.assertFalse(path.exists())
        self.assertEqual(self.store.load_allowed_denied(), ({}, {key: fingerprint}))

    def test_deferred_registry_changed_missing_and_verified_decisions(self):
        key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run|Example"
        old = stable_hash(f"{key}|old")
        item = ReviewItem(key, "Example", "reg", key, "New", old, False)
        registry = MagicMock(KEY_WOW64_64KEY=256, KEY_WOW64_32KEY=512, KEY_QUERY_VALUE=1, KEY_SET_VALUE=2)
        with patch("scanners.winreg", registry):
            registry.QueryValueEx.return_value = ("new", 1)
            changed, = self.engine.commit_review([item], defer_review=True)
            self.assertEqual(changed.item_hash, stable_hash(f"{key}|new"))
            registry.DeleteValue.assert_not_called()
            self.assertEqual(self.store.load_allowed_denied(), ({}, {}))

            item.allowed = True  # A stale allow also needs a fresh review.
            self.assertEqual(len(self.engine.commit_review([item], defer_review=True)), 1)
            self.assertEqual(self.store.load_allowed_denied(), ({}, {}))

            registry.QueryValueEx.side_effect = FileNotFoundError
            self.assertEqual(self.engine.commit_review([changed], defer_review=True), [])
            registry.DeleteValue.assert_not_called()
            self.assertEqual(self.store.load_allowed_denied(), ({}, {}))

            registry.QueryValueEx.side_effect = PermissionError
            unverified, = self.engine.commit_review([changed], defer_review=True)
            self.assertEqual(unverified.status, "Unverified")
            registry.DeleteValue.assert_not_called()

            registry.QueryValueEx.side_effect = None
            self.assertEqual(self.engine.commit_review([changed], defer_review=True), [])
            registry.DeleteValue.assert_called_once_with(registry.OpenKey.return_value, "Example")
            self.assertEqual(self.store.load_allowed_denied(), ({}, {key: changed.item_hash}))

    def test_startup_delete_confirmation_only_deletes_visible_shortcut_and_updates_tables(self):
        folder = self.paths.app.resolve()
        exe = folder / "Target.exe"
        shown, hidden = folder / "Visible.lnk", folder / "Hidden.lnk"
        for path in (exe, shown, hidden):
            path.write_bytes(b"entry")
        key, hidden_key = str(shown), str(hidden)
        fingerprint = stable_hash(key)
        self.store.save_locations({str(folder): "1"}, {})
        self.store.save_startup_baseline({key: fingerprint, hidden_key: stable_hash(hidden_key)}, {})
        self.store.save_allowed_denied({key: fingerprint}, {})
        self.engine.reload_all()
        window = SettingsWindow(self.engine, self.store, self.paths, Mock(), Mock(), lambda: False)
        self.addCleanup(window.close)
        table = window.base_startup_table
        tab = table.parentWidget()
        window.findChild(QTabWidget).setCurrentWidget(tab)
        window.show()
        field = window.tab_searches[tab]
        for row in range(table.rowCount()):
            table.item(row, 0).setCheckState(Qt.CheckState.Checked)
        window.remove_checked_base_startup()
        field.setText("visible")
        self.assertFalse(window.pending_base_startup_removals)
        QTest.qWait(180)
        # A hidden row must be excluded even if programmatically checked.
        for row in range(table.rowCount()):
            table.item(row, 0).setCheckState(Qt.CheckState.Checked)
        window.remove_checked_base_startup()
        self.assertEqual(len(window.pending_base_startup_removals), 1)
        self.assertTrue(shown.exists())
        self.assertTrue(window.base_startup_confirmation.isVisible())
        next(button for button in window.base_startup_confirmation.findChildren(QPushButton) if button.text() == "ОК").click()
        self.assertFalse(shown.exists())
        self.assertTrue(hidden.exists())
        self.assertTrue(exe.exists())
        self.assertEqual(self.store.load_allowed_denied(), ({}, {key: fingerprint}))
        self.assertEqual(set(self.store.load_baselines()[0]), {hidden_key})
        self.assertEqual(table.rowCount(), 1)
        self.assertTrue(table.isRowHidden(0))
        self.assertEqual(window.denied_table.rowCount(), 1)
        self.assertGreater(window.log_table.rowCount(), 0)
        self.assertIn("REMOVE_FILE", self.paths.log.read_text(encoding="utf-8"))

    def test_startup_delete_refuses_stale_shortcut_executable_and_save_error(self):
        from hashlib import sha256

        folder = self.paths.app.resolve()
        shortcut, exe = folder / "Entry.lnk", folder / "Program.exe"
        for path in (shortcut, exe):
            path.write_bytes(b"new")
        baseline = {str(path): stable_hash(str(path)) for path in (shortcut, exe)}
        self.store.save_locations({str(folder): "1"}, {})
        self.store.save_startup_baseline(baseline, {})
        self.store.save_allowed_denied(baseline, {})
        self.engine.reload_all()
        self.assertIn("изменился", self.engine.delete_base_startup(str(shortcut), "folder", baseline[str(shortcut)], sha256(b"old").hexdigest()))
        self.assertIn("только ярлыки", self.engine.delete_base_startup(str(exe), "folder", baseline[str(exe)], sha256(b"new").hexdigest()))
        self.assertTrue(shortcut.exists())
        self.assertTrue(exe.exists())
        self.assertEqual(self.store.load_allowed_denied(), (baseline, {}))

        write = self.store._write

        def fail_denied(path, parser):
            if path == self.paths.denied:
                raise PermissionError("test")
            write(path, parser)

        with patch.object(self.store, "_write", side_effect=fail_denied):
            error = self.engine.delete_base_startup(str(shortcut), "folder", baseline[str(shortcut)], sha256(b"new").hexdigest())
        self.assertIn("Запись удалена, но", error)
        self.assertEqual(self.store.load_allowed_denied(), (baseline, {}))
        self.assertEqual(self.store.load_baselines()[0], baseline)

    def test_startup_delete_checks_live_registry_and_does_not_change_lists_on_error(self):
        key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run|Example"
        fingerprint = stable_hash(f"{key}|command.exe")
        baseline = {key: fingerprint}
        self.store.save_startup_baseline({}, baseline)
        self.store.save_allowed_denied(baseline, {})
        self.engine.reload_all()
        registry = MagicMock(KEY_WOW64_64KEY=256, KEY_WOW64_32KEY=512, KEY_QUERY_VALUE=1, KEY_SET_VALUE=2)
        with patch("scanners.winreg", registry):
            registry.QueryValueEx.return_value = ("other.exe", 1)
            self.assertIn("изменилась", self.engine.delete_base_startup(key, "registry", fingerprint, None))
            registry.DeleteValue.assert_not_called()
            registry.QueryValueEx.side_effect = FileNotFoundError
            self.assertIn("отсутствует", self.engine.delete_base_startup(key, "registry", fingerprint, None))
            registry.DeleteValue.assert_not_called()
            registry.QueryValueEx.side_effect = None
            registry.QueryValueEx.return_value = ("command.exe", 1)
            registry.DeleteValue.side_effect = PermissionError
            self.assertTrue(self.engine.delete_base_startup(key, "registry", fingerprint, None))
            self.assertEqual(self.store.load_baselines()[1], baseline)
            self.assertEqual(self.store.load_allowed_denied(), (baseline, {}))
            registry.DeleteValue.reset_mock(side_effect=True)
            self.assertEqual(self.engine.delete_base_startup(key, "registry", fingerprint, None), "")
            registry.DeleteValue.assert_called_once_with(registry.OpenKey.return_value, "Example")
        self.assertEqual(self.store.load_baselines()[1], {})
        self.assertEqual(self.store.load_allowed_denied(), ({}, baseline))

    def test_search_placeholder_color_updates_in_open_settings(self):
        if not hasattr(self.app, "_startup_monitor_system_style"):
            self.addCleanup(delattr, self.app, "_startup_monitor_system_style")
        self.addCleanup(apply_theme, self.app, "System")
        window = SettingsWindow(self.engine, self.store, self.paths, Mock(), Mock(), lambda: False)
        self.addCleanup(window.close)
        role = QPalette.ColorRole.PlaceholderText
        apply_theme(self.app, "Dark")
        self.assertTrue(all(field.palette().color(role).name() == "#a0a0a0" for field in window.tab_searches.values()))
        apply_theme(self.app, "Light")
        self.assertTrue(all(field.palette().color(role) == self.app.palette().color(role) for field in window.tab_searches.values()))
