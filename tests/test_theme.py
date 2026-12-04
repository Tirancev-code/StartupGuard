from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox, QPushButton, QTableWidget, QTableWidgetItem

from config_store import ConfigStore, Paths
from engine import MonitorEngine
from gui import SettingsWindow, apply_theme
from StartupMonitor64 import StartupMonitorApp


class ThemeTests(TestCase):
    def test_forced_themes_and_system_restore_with_live_widgets_and_saved_settings(self):
        app = QApplication.instance() or QApplication(["theme-tests"])
        original_style, original_palette = app.style().name(), app.palette()

        def restore_application():
            app.setStyle(original_style)
            app.setPalette(original_palette)
            if hasattr(app, "_startup_monitor_system_style"):
                del app._startup_monitor_system_style

        self.addCleanup(restore_application)
        # Offscreen defaults to Fusion; start with a different stock style to test restoration.
        if original_style.casefold() == "fusion":
            app.setStyle("Windows")
        app.setPalette(QPalette())
        system_style, system_palette = app.style().name(), app.palette()
        self.assertNotEqual(system_style.casefold(), "fusion")

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        location = patch("config_store.application_directory", return_value=Path(directory.name))
        location.start()
        self.addCleanup(location.stop)
        paths = Paths.create()
        store = ConfigStore(paths)
        store.save_startup_baseline({}, {})
        engine = MonitorEngine(store, paths)
        settings = SettingsWindow(engine, store, paths, Mock(), Mock(), lambda: False)

        table = QTableWidget(1, 1)
        table.setHorizontalHeaderLabels(["Служба"])
        table.setItem(0, 0, QTableWidgetItem("Пример"))
        button = QPushButton("Применить")
        menu = QMenu()
        menu.addAction("Свойства")
        dialog = QMessageBox()
        dialog.setText("Проверка темы")
        role = QPalette.ColorRole
        widgets = (
            (table, role.Base, role.Text),
            (table.horizontalHeader(), role.Button, role.ButtonText),
            (menu, role.Window, role.WindowText),
            (button, role.Button, role.ButtonText),
            (dialog, role.Window, role.WindowText),
        )

        def check_forced_theme(dark):
            app.processEvents()
            self.assertEqual(app.style().name().casefold(), "fusion")
            for widget, background, foreground in widgets:
                with self.subTest(widget=type(widget).__name__, dark=dark):
                    palette = widget.palette()
                    bg, fg = palette.color(background).lightness(), palette.color(foreground).lightness()
                    if dark:
                        self.assertLess(bg, 50)
                        self.assertGreater(fg, 230)
                    else:
                        self.assertGreater(bg, 210)
                        self.assertLess(fg, 20)
                    self.assertFalse(widget.grab().isNull())

        settings.theme_buttons["Dark"].setChecked(True)
        settings.apply_changes()
        self.assertEqual(ConfigStore(paths).load_settings()["Theme"], "Dark")
        check_forced_theme(dark=True)
        apply_theme(app, "Light")
        check_forced_theme(dark=False)
        apply_theme(app, "System")
        self.assertEqual(app.style().name(), system_style)
        self.assertEqual(app.palette(), system_palette)

        # Exercise the actual startup path with a fresh engine, without starting the worker or tray.
        restarted = StartupMonitorApp(app)
        self.assertEqual(restarted.engine.settings["Theme"], "Dark")
        check_forced_theme(dark=True)
