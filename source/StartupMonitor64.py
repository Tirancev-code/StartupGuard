from __future__ import annotations

import ctypes
import logging
import os
import sys
import threading
from pathlib import Path
from queue import Empty, Queue
from typing import Optional

from PySide6.QtCore import QLibraryInfo, QObject, QTranslator, Signal, Slot
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox, QSystemTrayIcon

from app_info import APP_NAME
from config_store import ConfigStore, Paths
from engine import MonitorEngine
from gui import ApplicationUI, apply_theme
from logon_task import launched_at_logon


SINGLE_INSTANCE_MUTEX = (
    "Local\\StartupMonitor64_sl23_SingleInstance"
)
ERROR_ALREADY_EXISTS = 183


def acquire_single_instance_mutex() -> Optional[int]:
    create_mutex = ctypes.windll.kernel32.CreateMutexW
    create_mutex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_bool,
        ctypes.c_wchar_p,
    ]
    create_mutex.restype = ctypes.c_void_p

    handle = create_mutex(
        None,
        False,
        SINGLE_INSTANCE_MUTEX,
    )

    if not handle:
        raise ctypes.WinError()

    if (
        ctypes.windll.kernel32.GetLastError()
        == ERROR_ALREADY_EXISTS
    ):
        ctypes.windll.kernel32.CloseHandle(handle)
        return None

    return int(handle)


def release_single_instance_mutex(
    handle: Optional[int],
) -> None:
    if handle is None:
        return

    ctypes.windll.kernel32.CloseHandle(
        ctypes.c_void_p(handle)
    )


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    if getattr(sys, "frozen", False):
        executable = sys.executable
        parameters = " ".join(f'"{arg}"' for arg in sys.argv[1:])
    else:
        executable = sys.executable
        parameters = " ".join([f'"{Path(__file__).resolve()}"', *[f'"{arg}"' for arg in sys.argv[1:]]])
    result = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, parameters, None, 1)
    return result > 32


class MonitorBridge(QObject):
    review_detected = Signal(object)
    work_finished = Signal(object, object, str)

    @Slot(object)
    def show_review(self, items):
        self.on_review(items)

    @Slot(object, object, str)
    def finish_work(self, callback, result, error):
        callback(result, error)


class StartupMonitorApp:
    def __init__(self, qt_app: QApplication, *, defer_reviews: bool = False) -> None:
        self.qt_app = qt_app
        self.defer_reviews = defer_reviews
        self.paths = Paths.create()
        self.store = ConfigStore(self.paths)
        self.engine = MonitorEngine(
            self.store,
            self.paths,
        )

        apply_theme(
            self.qt_app,
            self.engine.settings.get(
                "Theme",
                "System",
            ),
        )

        self.stop_event = threading.Event()
        self.paused_event = threading.Event()
        self.worker_wake = threading.Event()
        self.worker_jobs = Queue()

        self.bridge = MonitorBridge()
        self.bridge.work_finished.connect(self.bridge.finish_work)

        self.ui = ApplicationUI(
            self.engine,
            self.store,
            self.paths,
            self.toggle_monitoring,
            self.is_monitoring_paused,
            self.submit_service_work,
            self.worker_wake.set,
            defer_reviews=defer_reviews,
            on_pending_changed=self._pending_changed,
        )

        self.bridge.on_review = self.ui.enqueue_review
        self.bridge.review_detected.connect(self.bridge.show_review)

        self.worker = threading.Thread(
            target=self._monitor_loop,
            name="StartupMonitorWorker",
            daemon=True,
        )

        self.tray: Optional[QSystemTrayIcon] = None
        self.pause_action: Optional[QAction] = None

    def run(self) -> int:
        self._start_tray()
        self.worker.start()
        return self.qt_app.exec()

    def _monitor_loop(self) -> None:
        while not self.stop_event.is_set():
            self.worker_wake.clear()
            try:
                job, callback = self.worker_jobs.get_nowait()
            except Empty:
                pass
            else:
                try:
                    result = job()
                except Exception as exc:
                    error = f"Ошибка фоновой операции: {type(exc).__name__}"
                    self.engine.log("SERVICE_ACTION", "service", "SCM", error, "FAILED")
                    self.bridge.work_finished.emit(callback, None, error)
                else:
                    self.bridge.work_finished.emit(callback, result, "")
                continue

            delay = None if self.paused_event.is_set() else self.engine.next_monitor_delay()
            if delay == 0:
                try:
                    items = self.engine.monitor_tick(scan_startup=self.engine.startup_scan_due(),
                                                     defer_review=self.defer_reviews)
                    if items:
                        self.bridge.review_detected.emit(items)
                except Exception as exc:
                    self.engine.log("MONITOR_ERROR", "engine", type(exc).__name__, str(exc), "FAILED")
                    self.worker_wake.wait(0.25)
                continue
            self.worker_wake.wait(delay)

    def submit_service_work(self, job, callback) -> None:
        self.worker_jobs.put((job, callback))
        self.worker_wake.set()

    def _pending_changed(self, count: int, notify: bool = False) -> None:
        self.pending_action.setText(f"Ожидающие проверки ({count})")
        self.pending_action.setEnabled(count > 0)
        if notify:
            self.tray.showMessage(APP_NAME, f"Обнаружены изменения. Ожидающие проверки: {count}.",
                                  QSystemTrayIcon.MessageIcon.Information)

    def _start_tray(self) -> None:
        icon = QIcon(str(self.paths.icon)) if self.paths.icon.exists() else self.qt_app.style().standardIcon(self.qt_app.style().StandardPixmap.SP_ComputerIcon)
        self.qt_app.setWindowIcon(icon)

        self.tray = QSystemTrayIcon(icon, self.qt_app)
        self.tray.setToolTip(APP_NAME)

        menu = QMenu()

        settings_action = QAction("Настройки", menu)
        settings_action.triggered.connect(
            self.ui.show_settings
        )
        menu.addAction(settings_action)

        if self.defer_reviews:
            self.pending_action = menu.addAction("Ожидающие проверки (0)")
            self.pending_action.setEnabled(False)
            self.pending_action.triggered.connect(self.ui.open_pending_reviews)
            self.tray.messageClicked.connect(self.ui.open_pending_reviews)

        open_folder_action = QAction(
            "Открыть папку приложения",
            menu,
        )
        open_folder_action.triggered.connect(
            lambda: os.startfile(self.paths.app)
        )
        menu.addAction(open_folder_action)

        menu.addSeparator()

        self.pause_action = QAction(
            "Приостановить контроль",
            menu,
        )
        self.pause_action.triggered.connect(
            self.toggle_monitoring
        )
        menu.addAction(self.pause_action)

        menu.addSeparator()

        exit_action = QAction("Выход", menu)
        exit_action.triggered.connect(self.shutdown)
        menu.addAction(exit_action)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._tray_activated)
        self.tray.show()

    def _tray_activated(
        self,
        reason: QSystemTrayIcon.ActivationReason,
    ) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.ui.show_settings()

    def is_monitoring_paused(self) -> bool:
        return self.paused_event.is_set()

    def toggle_monitoring(
        self,
        _checked: bool = False,
    ) -> None:
        if self.paused_event.is_set():
            self.paused_event.clear()
            paused = False
            action_text = "Приостановить контроль"
            tooltip = APP_NAME
            log_detail = "monitoring_resumed"
        else:
            self.paused_event.set()
            paused = True
            action_text = "Возобновить контроль"
            tooltip = f"{APP_NAME} — Контроль приостановлен"
            log_detail = "monitoring_paused"
        self.worker_wake.set()

        if self.pause_action is not None:
            self.pause_action.setText(action_text)

        if self.tray is not None:
            self.tray.setToolTip(tooltip)

        self.ui.set_monitoring_paused(paused)

        self.engine.log(
            "MONITORING",
            "application",
            "pause_state",
            log_detail,
            "SUCCESS",
        )

    def shutdown(self) -> None:
        self.stop_event.set()
        self.worker_wake.set()

        if (
            self.worker.is_alive()
            and threading.current_thread() is not self.worker
        ):
            self.worker.join(timeout=5.0)

        if self.worker.is_alive():
            self.engine.log(
                "SHUTDOWN",
                "application",
                "worker_thread",
                "Monitoring worker did not stop within 5 seconds",
                "WARNING",
            )
        else:
            self.engine.log(
                "SHUTDOWN",
                "application",
                "worker_thread",
                "Monitoring worker stopped cleanly",
                "SUCCESS",
            )

        if self.tray is not None:
            self.tray.hide()

        self.qt_app.quit()


def main() -> int:
    if os.name != "nt":
        print("Для работы StartupGuard требуется Windows.")
        return 1

    if not is_admin():
        if relaunch_as_admin():
            return 0
        ctypes.windll.user32.MessageBoxW(None, "Требуются права администратора.", APP_NAME, 0x10)
        return 1

    defer_reviews = launched_at_logon()
    mutex_handle = acquire_single_instance_mutex()

    if mutex_handle is None:
        if defer_reviews:
            return 0
        ctypes.windll.user32.MessageBoxW(
            None,
            "StartupGuard уже запущен.",
            APP_NAME,
            0x40,
        )
        return 0

    qt_app = QApplication(sys.argv)
    qt_app.setQuitOnLastWindowClosed(False)
    qt_app.setApplicationName(APP_NAME)
    qt_translator = QTranslator(qt_app)
    if qt_translator.load(
        "qtbase_ru",
        QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath),
    ):
        qt_app.installTranslator(qt_translator)

    try:
        app = StartupMonitorApp(qt_app, defer_reviews=defer_reviews)
        return app.run()
    except Exception as exc:
        if defer_reviews:
            logging.exception("Не удалось запустить StartupGuard из задания автозапуска")
            return 1
        QMessageBox.critical(
            None,
            APP_NAME,
            (
                "Не удалось запустить StartupGuard:\n\n"
                f"{type(exc).__name__}: {exc}"
            ),
        )
        return 1
    finally:
        release_single_instance_mutex(
            mutex_handle
        )


if __name__ == "__main__":
    raise SystemExit(main())
