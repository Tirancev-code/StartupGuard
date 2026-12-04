from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QStyle, QStyleOptionButton, QTabWidget

from config_store import ConfigStore, Paths
from engine import MonitorEngine, ReviewItem
from gui import ApplicationUI, QCheckBox, ReviewDialog, SettingsWindow, _checkbox_rect, apply_theme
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
        self.assertTrue(any(label.text() == "Показано: 1 из 2" for label in tab.findChildren(QLabel)))
        self.assertEqual(window.services_table.item(0, 0).text(), a.name)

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
        key = r"C:\Tools\Denied.exe"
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
