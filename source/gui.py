from __future__ import annotations

import configparser
import os
import ntpath
import re
import subprocess
import winreg
from datetime import date
from pathlib import Path
from typing import Callable, Dict, List, Optional

from PySide6.QtCore import QEvent, QItemSelectionModel, QRect, QTimer, Qt
from PySide6.QtGui import (
    QCloseEvent,
    QColor,
    QIcon,
    QIntValidator,
    QKeySequence,
    QPainter,
    QPalette,
    QPen,
    QShortcut,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox as QtCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QDoubleSpinBox,
    QMenu,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QStyle,
    QStyleOptionButton,
    QStyleOptionViewItem,
    QStyledItemDelegate,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app_info import (
    APP_AUTHOR,
    APP_COPYRIGHT,
    APP_DESCRIPTION,
    APP_GITHUB_URL,
    APP_LICENSE,
    APP_NAME,
    APP_VERSION,
    BUILD_DATE,
)

ITEM_TYPE_LABELS = {
    "Registry": "Реестр",
    "File": "Файл",
    "Folder": "Папка",
    "Task": "Задание",
    "Service": "Служба",
    "Gui": "Интерфейс",
    "Application": "Приложение",
    "Engine": "Модуль контроля",
}
REVIEW_STATUS_LABELS = {
    "New": "Новая запись",
    "Changed": "Изменена",
    "Modified": "Изменена",
    "Denied item reappeared": "Запрещённая запись появилась снова",
    "Denied item recreated": "Запрещённая запись создана заново",
    "Denied rule matched": "Подходит под запрещающее правило",
    "Unverified": "Не удалось проверить",
}
LOG_EVENT_LABELS = {
    "DETECT_NEW": "Новая запись",
    "DETECT_MODIFIED": "Изменение",
    "DETECT_DENIED_RULE": "Запрещающее правило",
    "DETECT_DENIED_REAPPEARED": "Появилась снова",
    "DETECT_RECREATED": "Запись создана заново",
    "REVIEW_CANCEL": "Проверка отменена",
    "REVIEW_ALLOW": "Запись разрешена",
    "REMOVE_FILE": "Удаление файла",
    "REMOVE_REGISTRY": "Удаление из реестра",
    "REMOVE_TASK": "Удаление задания",
    "SETTINGS": "Настройки",
    "MONITORING": "Контроль",
    "SHUTDOWN": "Завершение работы",
    "MONITOR_ERROR": "Ошибка контроля",
    "TASK_SCAN_ERROR": "Ошибка проверки задач",
    "TASK_BASELINE_MIGRATED": "Обновление базы задач",
    "SERVICE_SCAN_ERROR": "Ошибка проверки служб",
    "SERVICE_BASELINE": "Исходный список служб",
    "SERVICE_DISABLE": "Отключение запуска службы",
    "SERVICE_ACTION": "Управление службой",
    "SERVICE_PROBE": "Проверка доступности управления службой",
    "LOGON_TASK": "Автозапуск StartupGuard",
}
LOG_STATUS_LABELS = {
    "NEW_ITEM": "Новая запись",
    "DENIED_RULE_MATCHED": "Подходит под запрет",
    "DENIED_ITEM_REAPPEARED": "Появилась снова",
    "DENIED_ITEM_RECREATED": "Создана заново",
    "ALLOWED_ITEM_MODIFIED": "Разрешённая запись изменена",
    "BASELINE_ITEM_MODIFIED": "Исходная запись изменена",
    "AUTO_DELETE": "Автоматическое удаление",
    "SUPPRESSED_60_MINUTES": "Отложено на 60 минут",
    "TASK_UNCHANGED_SUPPRESSED": "До изменения задания",
    "SUCCESS": "Успешно",
    "FAILED": "Ошибка",
    "WARNING": "Предупреждение",
}


def _decision_list_label(name: str) -> str:
    return {"Allowed": "Разрешённые", "Denied": "Запрещённые"}[name]
from config_store import (
    DEFAULT_LOCATIONS,
    ConfigStore,
    Paths,
)
from engine import (
    MonitorEngine,
    ReviewItem,
    RULE_FILE_NAME,
    RULE_REG_EXACT,
    RULE_REG_PREFIX,
    RULE_TASK_EXACT,
    RULE_TASK_PREFIX,
    RULE_VALUE,
)
from scanners import REGISTRY_TARGETS, startup_shortcut_fingerprint
from task_scanner import TASK_CATEGORIES, is_system_task
from service_scanner import (SERVICE_ACTIONS, SERVICE_CATEGORIES, SERVICE_PREFIX, START_MODES,
                             STATES, ServiceEntry, executable_path)


def _confirm_service(parent: QWidget | None, title: str, message: str, name: str) -> bool:
    dialog = QMessageBox(parent)
    dialog.setIcon(QMessageBox.Icon.Warning)
    dialog.setWindowTitle(title)
    dialog.setTextFormat(Qt.TextFormat.PlainText)
    dialog.setText(f"{message}\n\n{name}")
    dialog.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    dialog.setDefaultButton(QMessageBox.StandardButton.No)
    return dialog.exec() == QMessageBox.StandardButton.Yes


def _service_error(parent, message: str, *, title: str = "Управление службами") -> None:
    dialog = QMessageBox(parent)
    dialog.setIcon(QMessageBox.Icon.Warning)
    dialog.setWindowTitle(title)
    dialog.setTextFormat(Qt.TextFormat.PlainText)
    dialog.setText(message)
    dialog.exec()


def _confirm_service_action(parent, engine, entry: ServiceEntry, action: str) -> bool | None:
    label = SERVICE_ACTIONS[action]
    system = entry.category == "MonitorServicesWindows" and action != "allow"
    first = (not system and action not in ("deny", "disabled", "stop", "restart")) or _confirm_service(
        parent, label, "Запретить службу и отключить её запуск? Работающий процесс не будет остановлен."
        if action == "deny" else f"Подтвердить действие «{label}»?", entry.name,
    )
    if not first or (system and not _confirm_service(
        parent, "Системная служба Windows", f"Действие «{label}» может нарушить работу Windows. Подтвердить?", entry.name,
    )):
        engine.log("SERVICE_ACTION", "service", entry.key, f"{label}: отменено", "WARNING")
        return None
    return system


def _confirm_system_task(parent: QWidget | None, item: ReviewItem) -> bool:
    dialog = QMessageBox(parent)
    dialog.setIcon(QMessageBox.Icon.Warning)
    dialog.setWindowTitle("Системное задание Windows")
    dialog.setTextFormat(Qt.TextFormat.PlainText)
    dialog.setText(f"Запретить и удалить только это системное задание?\n\n{item.key}")
    if item.detail:
        dialog.setInformativeText(item.detail)
    dialog.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    dialog.setDefaultButton(QMessageBox.StandardButton.No)
    return dialog.exec() == QMessageBox.StandardButton.Yes


INTERVAL_OPTIONS = (
    ("MonitorTime", "Реестр и автозагрузка", 3, 2, 60),
    ("MonitorTimeTasks", "Планировщик", 30, 5, 300),
    ("MonitorTimeServices", "Службы", 30, 5, 300),
)

NUMERIC_OPTIONS = (
    (
        "ReviewWindowWidth",
        "Ширина окна проверки",
        "Ширина окна проверки",
        "700",
        400,
        1600,
        "Диапазон: 400–1600 пикселей",
    ),
    (
        "ReviewWindowHeight",
        "Высота окна проверки",
        "Высота окна проверки",
        "450",
        200,
        900,
        "Диапазон: 200–900 пикселей",
    ),
)

CHECKBOX_OPTIONS = (
    (
        "ClearLogOnStart",
        "Очищать журнал при запуске",
        False,
        "Создаёт новый пустой журнал при каждом "
        "запуске StartupGuard.",
    ),
    (
        "PersistentBaseline",
        "Сохранять исходный список",
        True,
        "При первом запуске запоминает существующие записи "
        "автозагрузки, чтобы избежать ложных уведомлений.",
    ),
    (
        "MonitorTasks",
        "Контролировать задания планировщика",
        True,
        "Проверяет задания планировщика Windows "
        "вместе с другими записями автозагрузки.",
    ),
    (
        "Registry",
        "Контролировать разделы реестра",
        True,
        "Ищет новые или изменённые записи автозагрузки "
        "в указанных разделах реестра.",
    ),
    (
        "DefaultCheckReviewItems",
        "Разрешение новых записей по умолчанию",
        True,
        "В окне проверки новые записи по умолчанию "
        "отмечены для разрешения.",
    ),
    (
        "NotifyDeniedAgain",
        "Повторно спрашивать о запрещённых записях",
        True,
        "Показывает вновь появившиеся запрещённые записи "
        "в окне проверки вместо автоматического удаления.",
    ),
)


def apply_theme(
    application: QApplication,
    theme_name: str,
) -> None:
    if not hasattr(application, "_startup_monitor_system_style"):
        application._startup_monitor_system_style = application.style().name()

    theme = theme_name.strip().lower()
    application._startup_monitor_dark_search = theme == "dark"
    for widget in application.allWidgets():
        if isinstance(widget, SearchField):
            widget.set_dark_placeholder(application._startup_monitor_dark_search)
    if theme not in ("light", "dark"):
        original_style = application._startup_monitor_system_style
        if application.style().name() != original_style:
            application.setStyle(original_style)
        # An unresolved palette clears the application override and follows the current OS palette.
        application.setPalette(QPalette())
        return

    if application.style().name().casefold() != "fusion":
        application.setStyle("Fusion")
    palette = application.style().standardPalette()

    if theme == "dark":
        palette.setColor(
            QPalette.ColorRole.Window,
            QColor(32, 32, 32),
        )
        palette.setColor(
            QPalette.ColorRole.WindowText,
            QColor(240, 240, 240),
        )
        palette.setColor(
            QPalette.ColorRole.Base,
            QColor(25, 25, 25),
        )
        palette.setColor(
            QPalette.ColorRole.AlternateBase,
            QColor(38, 38, 38),
        )
        palette.setColor(
            QPalette.ColorRole.Text,
            QColor(240, 240, 240),
        )
        palette.setColor(
            QPalette.ColorRole.Button,
            QColor(45, 45, 45),
        )
        palette.setColor(
            QPalette.ColorRole.ButtonText,
            QColor(240, 240, 240),
        )
        palette.setColor(
            QPalette.ColorRole.Highlight,
            QColor(0, 120, 215),
        )
        palette.setColor(
            QPalette.ColorRole.HighlightedText,
            QColor(255, 255, 255),
        )
    else:
        palette.setColor(
            QPalette.ColorRole.Window,
            QColor(235, 235, 235),
        )
        palette.setColor(
            QPalette.ColorRole.WindowText,
            QColor(0, 0, 0),
        )
        palette.setColor(
            QPalette.ColorRole.Base,
            QColor(250, 250, 250),
        )
        palette.setColor(
            QPalette.ColorRole.AlternateBase,
            QColor(240, 240, 240),
        )
        palette.setColor(
            QPalette.ColorRole.Text,
            QColor(0, 0, 0),
        )
        palette.setColor(
            QPalette.ColorRole.Button,
            QColor(220, 220, 220),
        )
        palette.setColor(
            QPalette.ColorRole.ButtonText,
            QColor(0, 0, 0),
        )
        palette.setColor(
            QPalette.ColorRole.Highlight,
            QColor(0, 120, 215),
        )
        palette.setColor(
            QPalette.ColorRole.HighlightedText,
            QColor(255, 255, 255),
        )

    application.setPalette(palette)


def item_type_colour(
    item_type: str,
    palette: QPalette,
) -> QColor:
    is_dark = (
        palette
        .color(QPalette.ColorRole.Window)
        .lightness()
        < 128
    )

    normalised_type = item_type.strip().casefold()

    if normalised_type in ("file", "folder"):
        return QColor(
            "#6CB6FF"
            if is_dark
            else "#0067B8"
        )

    if normalised_type == "registry":
        return QColor(
            "#C79BFF"
            if is_dark
            else "#7A3DB8"
        )

    if normalised_type == "task":
        return QColor(
            "#75D98B"
            if is_dark
            else "#237A3B"
        )

    return palette.color(
        QPalette.ColorRole.Text
    )


def _checkbox_rect(area):
    return QRect(area.x() + (area.width() - 16) // 2, area.y() + (area.height() - 16) // 2, 16, 16)


def _paint_checkbox(painter, rect, state, palette, enabled=True):
    dark = palette.color(QPalette.ColorRole.Window).lightness() < 128
    ink, face = (QColor("#f0f0f0"), QColor("#232323")) if dark else (QColor("#202020"), QColor("#ffffff"))
    if not enabled:
        ink = QColor("#acacac" if dark else "#656565")
    painter.save()
    # A two-tone edge stays visible on both normal and selected row backgrounds.
    painter.fillRect(rect, face)
    painter.fillRect(rect.adjusted(1, 1, -1, -1), ink)
    painter.fillRect(rect.adjusted(2, 2, -2, -2), face)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(ink, 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    x, y = rect.x(), rect.y()
    if state == Qt.CheckState.Checked:
        painter.drawLine(x + 4, y + 8, x + 7, y + 11)
        painter.drawLine(x + 7, y + 11, x + 12, y + 5)
    elif state == Qt.CheckState.PartiallyChecked:
        painter.drawLine(x + 4, y + 8, x + 11, y + 8)
    painter.restore()


class QCheckBox(QtCheckBox):
    def __init__(self, *args):
        super().__init__(*args)
        self.setStyleSheet("QCheckBox::indicator { width: 16px; height: 16px; background: transparent; }")

    def paintEvent(self, event):
        super().paintEvent(event)
        option = QStyleOptionButton()
        self.initStyleOption(option)
        area = self.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, option, self)
        painter = QPainter(self)
        _paint_checkbox(painter, _checkbox_rect(area), self.checkState(), option.palette, self.isEnabled())
        painter.end()


class SearchField(QLineEdit):
    def set_dark_placeholder(self, dark: bool) -> None:
        palette = QPalette()
        if dark:
            palette.setColor(QPalette.ColorRole.PlaceholderText, QColor("#A0A0A0"))
        self.setPalette(palette)


class CheckboxDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        has_check = bool(opt.features & QStyleOptionViewItem.ViewItemFeature.HasCheckIndicator)
        opt.features &= ~QStyleOptionViewItem.ViewItemFeature.HasCheckIndicator
        style = opt.widget.style() if opt.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        if has_check:
            _paint_checkbox(painter, _checkbox_rect(opt.rect), opt.checkState, opt.palette,
                            bool(opt.state & QStyle.StateFlag.State_Enabled))

    def editorEvent(self, event, model, option, index):
        role = Qt.ItemDataRole.CheckStateRole
        state = index.data(role)
        required = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable
        if state is None or index.flags() & required != required:
            return super().editorEvent(event, model, option, index)
        if event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease, QEvent.Type.MouseButtonDblClick):
            if event.button() != Qt.MouseButton.LeftButton or not _checkbox_rect(option.rect).contains(event.position().toPoint()):
                return False
            if event.type() != QEvent.Type.MouseButtonRelease:
                return True
        elif event.type() != QEvent.Type.KeyPress or event.key() not in (Qt.Key.Key_Space, Qt.Key.Key_Select):
            return False
        target = Qt.CheckState.Unchecked if state == Qt.CheckState.Checked.value else Qt.CheckState.Checked
        return model.setData(index, target.value, role)


def _capture_table_sort_state(
    table: QTableWidget,
):
    header = table.horizontalHeader()

    return (
        table.isSortingEnabled(),
        header.sortIndicatorSection(),
        header.sortIndicatorOrder(),
    )


def _restore_table_sort_state(
    table: QTableWidget,
    sorting_enabled: bool,
    sort_column: int,
    sort_order,
) -> None:
    if sorting_enabled:
        table.setSortingEnabled(True)
        if sort_column >= 0:
            table.sortItems(sort_column, sort_order)
    if hasattr(table, "search_apply"):
        table.search_apply()


class ReviewDialog(QDialog):
    def __init__(
        self,
        items: List[ReviewItem],
        on_apply: Callable[[List[ReviewItem]], None],
        on_cancel: Callable[[List[ReviewItem]], None],
        width: int,
        height: int,
    ) -> None:
        super().__init__()
        self.items = items
        self.on_apply = on_apply
        self.on_cancel = on_cancel
        self.completed = False

        self.setWindowTitle("StartupGuard — Проверка")
        self.resize(max(600, width), max(320, height))
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)

        layout = QVBoxLayout(self)
        title = QLabel("Обнаружены новые или изменённые записи автозагрузки.")
        title.setStyleSheet("font-weight: bold; font-size: 11pt;")
        layout.addWidget(title)
        instructions = QLabel(
            "Отметьте записи, которые нужно разрешить. "
            "Неотмеченные записи будут запрещены и удалены."
        )
        if any(is_system_task(item.key) for item in items if item.item_type == "task"):
            instructions.setText(instructions.text() + " Для системных заданий Windows нужно отдельное подтверждение.")
        if any(item.item_type == "service" for item in items):
            if all(item.item_type == "service" for item in items):
                title.setText("Обнаружены новые или изменённые службы Windows.")
                instructions.setText("Отметьте службы, которые нужно разрешить.")
            else:
                instructions.setText(instructions.text().replace(
                    "Неотмеченные записи будут запрещены и удалены.",
                    "Неотмеченные записи, кроме служб, будут запрещены и удалены.",
                ))
            instructions.setText(instructions.text() + " Службы не удаляются: отключение запуска требует подтверждения.")
        instructions.setWordWrap(True)
        layout.addWidget(instructions)

        self.table = QTableWidget(len(items), 5)
        self.table.setItemDelegate(CheckboxDelegate(self.table))
        self.table.setHorizontalHeaderLabels(
            ["Разрешить", "Имя", "Тип", "Статус", "Путь или команда"]
        )
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.allow_cells = []

        for row, item in enumerate(items):
            allow_cell = QTableWidgetItem()
            flags = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
            if not item.informational:
                flags |= Qt.ItemFlag.ItemIsUserCheckable
                allow_cell.setCheckState(Qt.CheckState.Checked if item.allowed else Qt.CheckState.Unchecked)
            allow_cell.setFlags(flags)
            self.table.setItem(row, 0, allow_cell)
            self.allow_cells.append(allow_cell)
            self.table.setItem(row, 1, QTableWidgetItem(item.display_name))

            normalised_type = item.item_type.strip().casefold()

            if normalised_type in ("reg", "registry"):
                display_type = "Registry"
            elif normalised_type == "file":
                display_type = "File"
            elif normalised_type == "folder":
                display_type = "Folder"
            elif normalised_type == "task":
                display_type = "Task"
            elif normalised_type == "service":
                display_type = "Service"
            else:
                display_type = item.item_type.strip().title()

            type_item = QTableWidgetItem(ITEM_TYPE_LABELS.get(display_type, display_type))
            type_item.setForeground(
                item_type_colour(
                    display_type,
                    self.table.palette(),
                )
            )
            self.table.setItem(row, 2, type_item)

            self.table.setItem(
                row, 3, QTableWidgetItem(REVIEW_STATUS_LABELS.get(item.status, item.status))
            )
            detail = QTableWidgetItem(item.task_changes or item.detail)
            if item.task_changes:
                detail.setToolTip(item.task_changes)
            self.table.setItem(row, 4, detail)

        self.table.resizeColumnsToContents()
        if any(item.task_changes for item in items):
            self.table.setColumnWidth(4, min(520, self.table.columnWidth(4)))
            self.table.resizeRowsToContents()
        self.table.setSortingEnabled(True)
        layout.addWidget(self.table)

        buttons = QHBoxLayout()

        select_all_button = QPushButton("Выбрать всё")
        select_all_button.clicked.connect(self.select_all_items)
        buttons.addWidget(select_all_button)

        select_none_button = QPushButton("Снять выделение")
        select_none_button.clicked.connect(self.select_no_items)
        buttons.addWidget(select_none_button)

        export_button = QPushButton("Экспорт")
        export_button.clicked.connect(self.export_report)
        buttons.addWidget(export_button)

        buttons.addStretch()

        cancel_button = QPushButton("Отмена")
        cancel_button.clicked.connect(self.cancel_review)
        buttons.addWidget(cancel_button)

        apply_button = QPushButton("Применить")
        apply_button.clicked.connect(self.apply_review)
        buttons.addWidget(apply_button)

        layout.addLayout(buttons)

    def select_all_items(self) -> None:
        for row in range(self.table.rowCount()):
            cell = self.table.item(row, 0)

            if cell is not None and cell.flags() & Qt.ItemFlag.ItemIsUserCheckable:
                cell.setCheckState(Qt.CheckState.Checked)

    def select_no_items(self) -> None:
        for row in range(self.table.rowCount()):
            cell = self.table.item(row, 0)

            if cell is not None and cell.flags() & Qt.ItemFlag.ItemIsUserCheckable:
                cell.setCheckState(Qt.CheckState.Unchecked)

    def export_report(self) -> None:
        filename, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "Экспорт отчёта о проверке",
            "StartupMonitor_Review.ini",
            "Файлы INI (*.ini);;Все файлы (*.*)",
            options=QFileDialog.Option.DontUseNativeDialog,
        )

        if not filename:
            return

        if not filename.lower().endswith(".ini"):
            filename += ".ini"

        parser = configparser.ConfigParser(
            interpolation=None,
            delimiters=("=",),
        )
        parser.optionxform = str

        parser["Report"] = {
            "ItemCount": str(len(self.items)),
        }

        for number, item in enumerate(self.items, start=1):
            cell = self.allow_cells[number - 1]
            allowed = (
                cell is not None
                and cell.checkState() == Qt.CheckState.Checked
            )

            section = f"Item_{number:03d}"
            parser[section] = {
                "Allow": "1" if allowed else "0",
                "Name": item.display_name.replace(
                    "\r",
                    " ",
                ).replace(
                    "\n",
                    " ",
                ),
                "Type": item.item_type.replace(
                    "\r",
                    " ",
                ).replace(
                    "\n",
                    " ",
                ),
                "Status": item.status.replace(
                    "\r",
                    " ",
                ).replace(
                    "\n",
                    " ",
                ),
                "PathOrCommand": item.detail.replace(
                    "\r",
                    " ",
                ).replace(
                    "\n",
                    " ",
                ),
                "Key": item.key.replace(
                    "\r",
                    " ",
                ).replace(
                    "\n",
                    " ",
                ),
                "Fingerprint": item.item_hash,
            }

        try:
            with Path(filename).open(
                "w",
                encoding="utf-8",
                newline="",
            ) as handle:
                parser.write(
                    handle,
                    space_around_delimiters=False,
                )
        except OSError as error:
            QMessageBox.critical(
                self,
                "Ошибка экспорта",
                f"Не удалось экспортировать отчёт.\n\n{error}",
            )
            return

        QMessageBox.information(
            self,
            "StartupGuard",
            f"Отчёт о проверке экспортирован.\n\n{filename}",
        )

    def apply_review(self) -> None:
        for item, cell in zip(self.items, self.allow_cells):
            item.allowed = (
                cell is not None
                and cell.checkState() == Qt.CheckState.Checked
            )

        self.completed = True
        self.on_apply(self.items)
        self.accept()

    def cancel_review(self) -> None:
        self.completed = True
        self.on_cancel(self.items)
        self.reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        if not self.completed:
            self.completed = True
            self.on_cancel(self.items)
        event.accept()


class SettingsWindow(QDialog):
    def __init__(
        self,
        engine: MonitorEngine,
        store: ConfigStore,
        paths: Paths,
        on_saved: Callable[[], None],
        on_toggle_monitoring: Callable[[], None],
        is_monitoring_paused: Callable[[], bool],
        submit_service_work=None,
    ) -> None:
        super().__init__()
        self.engine = engine
        self.store = store
        self.paths = paths
        self.on_saved = on_saved
        self.on_toggle_monitoring = on_toggle_monitoring
        self.is_monitoring_paused = is_monitoring_paused
        self.submit_service_work = submit_service_work
        self.service_work_pending = False
        self.logon_work_pending = False
        self.service_window_alive = True
        self.destroyed.connect(lambda: setattr(self, "service_window_alive", False))

        self.setWindowTitle("StartupGuard — Настройки")
        self.resize(920, 640)
        self.setAttribute(
            Qt.WidgetAttribute.WA_DeleteOnClose,
            True,
        )

        self.settings = dict(engine.settings)
        self.folders = dict(engine.folders)
        self.registry_tokens = dict(engine.registry_tokens)
        self.allowed = dict(engine.allowed)
        self.denied = dict(engine.denied)
        self.context_selected_rows: Dict[int, List[int]] = {}

        main_layout = QVBoxLayout(self)
        tabs = QTabWidget()
        self.tab_searches = {}
        self.task_filter_revision = 0
        self.log_delete_dialog = None
        self.search_shortcut = QShortcut(QKeySequence.StandardKey.Find, self)
        self.search_shortcut.activated.connect(lambda: self._focus_search(tabs.currentWidget()))
        main_layout.addWidget(tabs)

        self._build_options(tabs)
        self._build_locations(tabs)
        self._build_allowed_tab(tabs)
        self._build_denied_tab(tabs)
        self._build_base_startup_tab(tabs)
        self._build_base_tasks_tab(tabs)
        self._build_services_tab(tabs)
        self._build_log_tab(tabs)
        self._build_about_tab(tabs)
        self.refresh_logon_task()

        self.log_file_signature = (
            self._log_file_signature()
        )

        self.log_refresh_timer = QTimer(self)
        self.log_refresh_timer.setInterval(1000)
        self.log_refresh_timer.timeout.connect(
            self._refresh_log_if_changed
        )
        self.log_refresh_timer.start()

        layout_margins = main_layout.contentsMargins()
        minimum_tab_width = (
            tabs.tabBar().sizeHint().width()
            + layout_margins.left()
            + layout_margins.right()
            + 20
        )

        self.setMinimumWidth(minimum_tab_width)

        footer = QHBoxLayout()

        open_button = QPushButton("Папка настроек")
        open_button.clicked.connect(self.open_app_folder)
        footer.addWidget(open_button)

        self.monitoring_button = QPushButton()
        self.monitoring_button.clicked.connect(
            lambda: self.on_toggle_monitoring()
        )
        footer.addWidget(self.monitoring_button)

        self.monitoring_status_label = QLabel(
            "Контроль приостановлен"
        )
        self.monitoring_status_label.setStyleSheet(
            "QLabel {"
            "color: palette(highlight);"
            "font-weight: bold;"
            "}"
        )
        footer.addWidget(self.monitoring_status_label)

        self.set_monitoring_paused(
            self.is_monitoring_paused()
        )

        footer.addStretch()

        close_button = QPushButton("Закрыть")
        close_button.clicked.connect(self.close)
        footer.addWidget(close_button)

        apply_button = QPushButton("Применить")
        apply_button.clicked.connect(self.apply_changes)
        footer.addWidget(apply_button)

        main_layout.addLayout(footer)

    def _build_options(self, tabs: QTabWidget) -> None:
        tab = QWidget()
        layout = QGridLayout(tab)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setHorizontalSpacing(18)
        layout.setVerticalSpacing(12)
        layout.setColumnStretch(2, 1)

        self.option_edits: Dict[str, QLineEdit] = {}
        self.option_checks: Dict[str, QCheckBox] = {}

        row = 0
        self.interval_inputs = {}
        self.legacy_intervals = {}
        for key, label, default, low, high in INTERVAL_OPTIONS:
            seconds = int(self.settings.get(key, str(default * 1000))) / 1000
            spin = QDoubleSpinBox()
            spin.setDecimals(3 if not seconds.is_integer() else 0)
            spin.setRange(low, high)
            spin.setSingleStep(1)
            spin.setSuffix(" с")
            spin.setValue(seconds)
            spin.setKeyboardTracking(False)
            hint = QLabel(f"Диапазон: {low}–{high} с")
            if not low <= seconds <= high:
                self.legacy_intervals[key] = int(round(seconds * 1000))
                hint.setText(f"Текущий интервал: {seconds:g} с. Сохранится, пока поле не изменено.")
                spin.valueChanged.connect(lambda _value, k=key, h=hint, a=low, b=high: self._edit_interval(k, h, a, b))
                spin.lineEdit().textEdited.connect(lambda _text, k=key, h=hint, a=low, b=high: self._edit_interval(k, h, a, b))
            self.interval_inputs[key] = spin
            layout.addWidget(QLabel(f"Интервал: {label}"), row, 0)
            layout.addWidget(spin, row, 1)
            layout.addWidget(hint, row, 2)
            row += 1

        for (
            key,
            label_text,
            _validation_label,
            default,
            minimum,
            maximum,
            description_text,
        ) in NUMERIC_OPTIONS:
            label = QLabel(label_text)

            edit = QLineEdit(
                self.settings.get(key, default)
            )
            edit.setFixedWidth(85)
            edit.setMaxLength(7)
            edit.setValidator(
                QIntValidator(
                    minimum,
                    maximum,
                    edit,
                )
            )

            description = QLabel(description_text)
            description.setWordWrap(True)

            self.option_edits[key] = edit

            layout.addWidget(label, row, 0)
            layout.addWidget(edit, row, 1)
            layout.addWidget(description, row, 2)

            row += 1

        row += 1

        for (
            key,
            label_text,
            default_checked,
            description_text,
        ) in CHECKBOX_OPTIONS:
            label = QLabel(label_text)

            check = QCheckBox()
            check.setChecked(
                self.settings.get(
                    key,
                    "1" if default_checked else "0",
                )
                == "1"
            )

            description = QLabel(description_text)
            description.setWordWrap(True)

            self.option_checks[key] = check

            layout.addWidget(label, row, 0)
            layout.addWidget(
                check,
                row,
                1,
                Qt.AlignmentFlag.AlignLeft,
            )
            layout.addWidget(description, row, 2)

            row += 1

        theme_label = QLabel("Тема")

        theme_widget = QWidget()
        theme_layout = QHBoxLayout(theme_widget)
        theme_layout.setContentsMargins(0, 0, 0, 0)
        theme_layout.setSpacing(18)

        self.theme_group = QButtonGroup(self)
        self.theme_buttons: Dict[str, QRadioButton] = {}

        selected_theme = self.settings.get(
            "Theme",
            "System",
        ).strip().title()

        if selected_theme not in (
            "Light",
            "Dark",
            "System",
        ):
            selected_theme = "System"

        for theme_name in (
            "Light",
            "Dark",
            "System",
        ):
            button = QRadioButton({
                "Light": "Светлая",
                "Dark": "Тёмная",
                "System": "Системная",
            }[theme_name])
            button.setChecked(
                theme_name == selected_theme
            )

            self.theme_group.addButton(button)
            self.theme_buttons[theme_name] = button
            theme_layout.addWidget(button)

        theme_layout.addStretch()

        layout.addWidget(theme_label, row, 0)
        layout.addWidget(
            theme_widget,
            row,
            1,
            1,
            2,
        )

        row += 1

        self.logon_checkbox = QCheckBox("Запускать StartupGuard при входе в Windows")
        self.logon_checkbox.setEnabled(False)
        self.logon_checkbox.clicked.connect(self.refresh_logon_task)
        self.logon_message = QLabel("Проверка задания…")
        self.logon_message.setTextFormat(Qt.TextFormat.PlainText)
        self.logon_message.setWordWrap(True)
        self.logon_repair = QPushButton("Обновить путь")
        self.logon_repair.hide()
        self.logon_repair.clicked.connect(lambda: self.refresh_logon_task(True))
        layout.addWidget(self.logon_checkbox, row, 0, 1, 2)
        layout.addWidget(self.logon_message, row, 2)
        layout.addWidget(self.logon_repair, row + 1, 0, 1, 2)
        row += 2

        reset_button = QPushButton("Восстановить настройки по умолчанию")
        reset_button.clicked.connect(
            self.reset_options_to_defaults
        )

        reset_description = QLabel(
            "Восстанавливает все настройки и исходные области контроля. "
            "Изменения сохраняются только после нажатия «Применить»."
        )
        reset_description.setWordWrap(True)

        layout.addWidget(
            reset_button,
            row,
            0,
            1,
            2,
            Qt.AlignmentFlag.AlignLeft,
        )
        layout.addWidget(
            reset_description,
            row,
            2,
        )

        row += 1
        layout.setRowStretch(row, 1)

        tabs.addTab(tab, "Настройки")

    def refresh_logon_task(self, enabled: bool | None = None) -> None:
        if self.submit_service_work is None or self.logon_work_pending:
            return
        self.logon_work_pending = True
        self.logon_checkbox.setEnabled(False)
        self.logon_repair.setEnabled(False)

        def finished(result, error):
            self.logon_work_pending = False
            if not self.service_window_alive:
                return
            if result is not None:
                self.logon_checkbox.setChecked(result.enabled)
                self.logon_repair.setVisible(bool((result.old_path or result.update_needed) and result.enabled and not result.error))
                self.logon_repair.setText("Обновить путь" if result.old_path else "Обновить задание")
                error = error or result.error
            self.logon_checkbox.setEnabled(not error)
            self.logon_repair.setEnabled(not error)
            if error:
                self.logon_message.setText(error)
                if enabled is not None and self.isVisible():
                    _service_error(self, error, title="Автозапуск StartupGuard")
            elif result.old_path and result.enabled:
                self.logon_message.setText(f"Задание использует прежний путь: {result.old_path}")
            elif result.update_needed and result.enabled:
                self.logon_message.setText("Обновите задание для запуска с проверками в трее.")
            else:
                self.logon_message.setText("Изменения вступают в силу сразу. Используйте папку, защищённую от записи без прав администратора.")

        self.submit_service_work(lambda: self.engine.configure_logon(enabled), finished)

    def _edit_interval(self, key, hint, low, high) -> None:
        self.legacy_intervals.pop(key, None)
        hint.setText(f"Диапазон: {low}–{high} с")

    def _interval_settings(self) -> dict[str, str]:
        for spin in self.interval_inputs.values():
            spin.interpretText()
        return {key: str(self.legacy_intervals.get(key, round(spin.value() * 1000)))
                for key, spin in self.interval_inputs.items()}

    def reset_options_to_defaults(self) -> None:
        self.legacy_intervals.clear()
        for key, _label, default, _low, _high in INTERVAL_OPTIONS:
            self.interval_inputs[key].setValue(default)
        for (
            key,
            _label_text,
            _validation_label,
            default,
            _minimum,
            _maximum,
            _description_text,
        ) in NUMERIC_OPTIONS:
            edit = self.option_edits.get(key)

            if edit is not None:
                edit.setText(default)

        for (
            key,
            _label_text,
            default_checked,
            _description_text,
        ) in CHECKBOX_OPTIONS:
            check = self.option_checks.get(key)

            if check is not None:
                check.setChecked(default_checked)

        for key in (*TASK_CATEGORIES, *SERVICE_CATEGORIES):
            self.option_checks[key].setChecked(True)

        system_button = self.theme_buttons.get("System")

        if system_button is not None:
            system_button.setChecked(True)

        self.folders.clear()
        self.folders.update(
            DEFAULT_LOCATIONS["Folders"]
        )

        self.registry_tokens.clear()
        self.registry_tokens.update(
            DEFAULT_LOCATIONS["Registry"]
        )

        self.cancel_remove_locations()
        self._refresh_location_table()

    def _configure_action_table(
        self,
        table: QTableWidget,
    ) -> None:
        table.setItemDelegate(CheckboxDelegate(table))
        table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        table.setSelectionMode(
            QAbstractItemView.SelectionMode.ExtendedSelection
        )
        table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        table.verticalHeader().setVisible(False)
        table.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        table.viewport().installEventFilter(self)

    def _focus_search(self, tab) -> None:
        if (field := self.tab_searches.get(tab)) is not None:
            field.setFocus(Qt.FocusReason.ShortcutFocusReason)
            field.selectAll()

    def _add_table_search(self, tab, table, columns, cancel=lambda: None, total=None) -> None:
        controls = QHBoxLayout()
        field = SearchField(tab)
        field.set_dark_placeholder(getattr(QApplication.instance(), "_startup_monitor_dark_search", False))
        field.setPlaceholderText("Поиск...")
        field.setAccessibleName("Поиск")
        field.setClearButtonEnabled(True)
        counter = QLabel(tab)
        controls.addWidget(field, 1)
        controls.addWidget(counter)
        tab.layout().insertLayout(0, controls)
        self.tab_searches[tab] = field
        timer = QTimer(field)
        timer.setSingleShot(True)
        timer.setInterval(150)
        query = ""
        filtering = False

        def apply():
            nonlocal filtering
            if filtering:
                return
            filtering = True
            try:
                count = 0
                for row in range(table.rowCount()):
                    def searchable(column):
                        cell = table.item(row, column)
                        text = cell.text() if cell else ""
                        if table is self.log_table and column == 5:
                            text = re.sub(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{16})\b", "", text)
                        return text.casefold()

                    show = not query or any(query in searchable(col) for col in columns)
                    table.setRowHidden(row, not show)
                    if show:
                        count += 1
                        continue
                    selection = table.selectionModel()
                    selection.select(table.model().index(row, 0), QItemSelectionModel.SelectionFlag.Deselect
                                     | QItemSelectionModel.SelectionFlag.Rows)
                    if table.currentRow() == row:
                        table.setCurrentItem(None)
                    cell = table.item(row, 0)
                    if cell is not None and cell.flags() & Qt.ItemFlag.ItemIsUserCheckable:
                        # Plain QTableWidgetItems also have the flag; only touch actual check cells.
                        if cell.data(Qt.ItemDataRole.CheckStateRole) is not None:
                            cell.setCheckState(Qt.CheckState.Unchecked)
                counter.setText(f"Показано: {count} из {total() if total else table.rowCount()}")
            finally:
                filtering = False

        def edited():
            cancel()
            self.context_selected_rows.pop(id(table), None)
            timer.start()

        def search():
            nonlocal query
            cancel()
            query = field.text().casefold()
            apply()

        table.search_apply = apply
        table.model().layoutChanged.connect(apply)
        field.textChanged.connect(edited)
        timer.timeout.connect(search)
        apply()

    @staticmethod
    def _checked_column_values(
        table: QTableWidget,
        value_column: int,
    ) -> List[str]:
        values: List[str] = []

        for row in range(table.rowCount()):
            if table.isRowHidden(row):
                continue
            select_item = table.item(row, 0)
            value_item = table.item(
                row,
                value_column,
            )

            if select_item is None or value_item is None:
                continue

            if (
                select_item.checkState()
                == Qt.CheckState.Checked
            ):
                values.append(value_item.text())

        return values

    @staticmethod
    def _sync_action_checkboxes_from_selection(
        table: QTableWidget,
    ) -> None:
        selected_rows = {
            index.row()
            for index in table.selectionModel().selectedRows()
            if not table.isRowHidden(index.row())
        }

        (
            sorting_enabled,
            sort_column,
            sort_order,
        ) = _capture_table_sort_state(table)

        table.setSortingEnabled(False)
        table.blockSignals(True)

        try:
            for row in range(table.rowCount()):
                select_item = table.item(row, 0)

                if select_item is None:
                    continue

                select_item.setCheckState(
                    Qt.CheckState.Checked
                    if row in selected_rows
                    else Qt.CheckState.Unchecked
                )
        finally:
            table.blockSignals(False)
            _restore_table_sort_state(
                table,
                sorting_enabled,
                sort_column,
                sort_order,
            )

    def eventFilter(self, watched, event) -> bool:
        if (
            event.type() == QEvent.Type.Resize
            and watched
            is getattr(
                self,
                "about_tab",
                None,
            )
        ):
            self._position_about_icon()

        if (
            event.type() == QEvent.Type.MouseButtonPress
            and event.button() == Qt.MouseButton.RightButton
        ):
            tables = (
                self.location_table,
                self.allowed_table,
                self.denied_table,
                self.base_startup_table,
                self.base_tasks_table,
            )

            for table in tables:
                if watched is not table.viewport():
                    continue

                clicked_index = table.indexAt(
                    event.position().toPoint()
                )
                selected_rows = [
                    index.row()
                    for index in table.selectionModel().selectedRows()
                    if not table.isRowHidden(index.row())
                ]

                if (
                    clicked_index.isValid()
                    and clicked_index.row() in selected_rows
                ):
                    self.context_selected_rows[id(table)] = (
                        selected_rows
                    )
                else:
                    self.context_selected_rows[id(table)] = []

                break

        return super().eventFilter(watched, event)

    def _prepare_action_context_selection(
        self,
        table: QTableWidget,
        clicked_index,
    ) -> None:
        if not clicked_index.isValid():
            self.context_selected_rows.pop(id(table), None)
            return

        saved_rows = self.context_selected_rows.pop(
            id(table),
            [],
        )

        selection_model = table.selectionModel()
        table.blockSignals(True)

        try:
            table.clearSelection()

            rows_to_select = (
                saved_rows
                if saved_rows
                else [clicked_index.row()]
            )

            for row in rows_to_select:
                if table.isRowHidden(row):
                    continue
                model_index = table.model().index(row, 0)
                selection_model.select(
                    model_index,
                    QItemSelectionModel.SelectionFlag.Select
                    | QItemSelectionModel.SelectionFlag.Rows,
                )

            selection_model.setCurrentIndex(
                clicked_index,
                QItemSelectionModel.SelectionFlag.NoUpdate,
            )
        finally:
            table.blockSignals(False)

    def _build_locations(self, tabs: QTabWidget) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.location_table = QTableWidget(0, 3)
        self.location_table.setHorizontalHeaderLabels(
            ["Включено", "Путь", "Тип"]
        )
        self._configure_action_table(
            self.location_table
        )
        self.location_table.horizontalHeader().setStretchLastSection(
            False
        )
        self.location_table.setColumnWidth(0, 75)
        self.location_table.setColumnWidth(1, 610)
        self.location_table.setColumnWidth(2, 100)

        self.location_table.customContextMenuRequested.connect(
            self.show_locations_context_menu
        )
        self.location_table.itemDoubleClicked.connect(
            lambda _item: self.edit_selected_location()
        )

        layout.addWidget(self.location_table)
        self._refresh_location_table()
        self.location_table.setSortingEnabled(True)

        buttons = QHBoxLayout()

        add_folder_button = QPushButton("Добавить папку")
        add_folder_button.clicked.connect(self.add_folder)
        buttons.addWidget(add_folder_button)

        add_registry_button = QPushButton("Добавить раздел реестра")
        add_registry_button.clicked.connect(self.add_registry_path)
        buttons.addWidget(add_registry_button)

        toggle_button = QPushButton("Включить / выключить")
        toggle_button.clicked.connect(self.toggle_selected_locations)
        buttons.addWidget(toggle_button)

        remove_button = QPushButton("Удалить")
        remove_button.clicked.connect(self.request_remove_locations)
        buttons.addWidget(remove_button)

        buttons.addStretch()
        layout.addLayout(buttons)

        (
            self.location_confirmation,
            self.location_confirmation_label,
        ) = self._create_confirmation_panel(
            self.confirm_remove_locations,
            self.cancel_remove_locations,
        )
        layout.addWidget(self.location_confirmation)

        self.pending_location_removals: List[tuple[str, str]] = []

        tabs.addTab(tab, "Области контроля")

    @staticmethod
    def _create_remove_button_row(
        remove_callback: Callable[[], None],
        add_callback: Optional[
            Callable[[], None]
        ] = None,
    ) -> QHBoxLayout:
        buttons = QHBoxLayout()

        if add_callback is not None:
            add_button = QPushButton("Добавить")
            add_button.clicked.connect(
                add_callback
            )
            buttons.addWidget(add_button)

        remove_button = QPushButton("Удалить")
        remove_button.clicked.connect(
            remove_callback
        )
        buttons.addWidget(remove_button)

        buttons.addStretch()

        return buttons

    def _create_decision_tab(
        self,
        add_callback: Callable[[], None],
        remove_callback: Callable[[], None],
        confirm_callback: Callable[[], None],
        cancel_callback: Callable[[], None],
        context_menu_callback: Callable,
    ) -> tuple[
        QWidget,
        QTableWidget,
        QWidget,
        QLabel,
    ]:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(
            [
                "Выбор",
                "#",
                "Тип",
                "Запись / путь",
                "Сохранённый отпечаток",
            ]
        )

        self._configure_action_table(table)

        table.horizontalHeader().setStretchLastSection(
            True
        )
        table.setColumnWidth(0, 60)
        table.setColumnWidth(1, 45)
        table.setColumnWidth(2, 85)
        table.setColumnWidth(3, 455)

        table.customContextMenuRequested.connect(
            context_menu_callback
        )

        layout.addWidget(table)
        layout.addLayout(
            self._create_remove_button_row(
                remove_callback,
                add_callback,
            )
        )

        confirmation, confirmation_label = (
            self._create_confirmation_panel(
                confirm_callback,
                cancel_callback,
            )
        )
        layout.addWidget(confirmation)

        return (
            tab,
            table,
            confirmation,
            confirmation_label,
        )

    def _add_decision_rule(
        self,
        list_name: str,
        values: Dict[str, str],
        populate_callback: Callable[[], None],
        log_action: str,
    ) -> None:
        decision_list_label = _decision_list_label(list_name)
        dialog = QDialog(self)
        dialog.setWindowTitle(
            f"Добавить правило в список «{decision_list_label}»"
        )
        dialog.setMinimumWidth(620)

        layout = QVBoxLayout(dialog)
        layout.setSpacing(12)

        warning = QLabel(
            "<b>ВНИМАНИЕ:</b> правила автоматически применяются "
            "к новым обнаруженным записям.<br><br>"
            "Разрешающие правила могут отключать запрос на проверку "
            "подходящих записей. Запрещающие правила могут привести "
            "к удалению подходящих записей в зависимости от настроек "
            "повторного запроса и проверки.<br><br>"
            "Создавайте правило только тогда, когда точно знаете, "
            "к каким записям оно будет применяться."
        )
        warning.setWordWrap(True)

        warning_is_dark = (
            dialog.palette()
            .color(QPalette.ColorRole.Window)
            .lightness()
            < 128
        )

        if warning_is_dark:
            warning.setStyleSheet(
                "QLabel {"
                "background-color: #1E1600;"
                "color: #fff3cd;"
                "border: 1px solid #fff3cd;"
                "border-radius: 4px;"
                "padding: 10px;"
                "}"
            )
        else:
            warning.setStyleSheet(
                "QLabel {"
                "background-color: #fff3cd;"
                "color: #664d03;"
                "border: 1px solid #ffecb5;"
                "border-radius: 4px;"
                "padding: 10px;"
                "}"
            )

        layout.addWidget(warning)

        type_label = QLabel("Тип правила:")
        layout.addWidget(type_label)

        rule_type = QComboBox()
        for key, label in (
            ("File name equals", "Точное имя файла"),
            ("Registry value equals", "Точное имя значения реестра"),
            ("Registry value name starts with", "Начало имени значения реестра"),
            ("Scheduled task name equals", "Точное имя задания планировщика"),
            ("Scheduled task name starts with", "Начало имени задания планировщика"),
        ):
            rule_type.addItem(label, key)
        layout.addWidget(rule_type)

        description = QLabel()
        description.setWordWrap(True)
        layout.addWidget(description)

        field_layout = QGridLayout()

        primary_label = QLabel()
        primary_edit = QLineEdit()

        secondary_label = QLabel()
        secondary_edit = QLineEdit()

        secondary_label.setMinimumHeight(
            primary_edit.sizeHint().height()
        )
        secondary_edit.setMinimumHeight(
            primary_edit.sizeHint().height()
        )

        field_layout.addWidget(
            primary_label,
            0,
            0,
        )
        field_layout.addWidget(
            primary_edit,
            0,
            1,
        )
        field_layout.addWidget(
            secondary_label,
            1,
            0,
        )
        field_layout.addWidget(
            secondary_edit,
            1,
            1,
        )

        field_layout.setRowMinimumHeight(
            1,
            primary_edit.sizeHint().height(),
        )

        field_layout.setColumnStretch(
            1,
            1,
        )

        layout.addLayout(field_layout)

        example = QLabel()
        example.setWordWrap(True)
        example.setStyleSheet(
            "QLabel {"
            "color: palette(text);"
            "font-size: 9pt;"
            "margin-top: 4px;"
            "}"
        )
        layout.addWidget(example)

        buttons = QHBoxLayout()
        buttons.addStretch()

        cancel_button = QPushButton("Отмена")
        add_button = QPushButton("Добавить")

        buttons.addWidget(cancel_button)
        buttons.addWidget(add_button)

        layout.addLayout(buttons)

        def update_rule_fields() -> None:
            selected = rule_type.currentData()

            primary_edit.clear()
            secondary_edit.clear()

            if selected == "File name equals":
                description.setText(
                    "Применяется только к файлам. Имя файла должно "
                    "совпадать полностью; регистр букв "
                    "не учитывается."
                )
                primary_label.setText(
                    "Точное имя файла:"
                )
                primary_edit.setPlaceholderText(
                    "Dropbox.exe"
                )

                secondary_label.setText("")
                secondary_edit.clear()
                secondary_edit.setPlaceholderText("")
                secondary_edit.setEnabled(False)

                example.setText(
                    "Пример: Dropbox.exe\n"
                    "Не подходит для DropboxHelper.exe или "
                    "MyDropbox.exe."
                )

            elif selected == "Registry value equals":
                description.setText(
                    "Применяется к одному значению в указанном "
                    "разделе реестра. Правило продолжает действовать "
                    "при изменении данных этого значения."
                )
                primary_label.setText(
                    "Раздел реестра:"
                )
                primary_edit.setPlaceholderText(
                    "HKLM\\System\\CurrentControlSet\\"
                    "Control\\Session Manager"
                )

                secondary_label.setText(
                    "Точное имя значения:"
                )
                secondary_edit.setPlaceholderText(
                    "PendingFileRenameOperations"
                )
                secondary_edit.setEnabled(True)

                example.setText(
                    "Подходит для известного значения реестра, "
                    "данные которого могут меняться штатно."
                )

            elif (
                selected
                == "Registry value name starts with"
            ):
                description.setText(
                    "Применяется к значениям, чьи имена начинаются "
                    "с указанного текста, и ТОЛЬКО внутри "
                    "указанного ниже раздела реестра."
                )
                primary_label.setText(
                    "Раздел реестра:"
                )
                primary_edit.setPlaceholderText(
                    "HKLM\\Software\\Microsoft\\Windows\\"
                    "CurrentVersion\\RunOnce"
                )

                secondary_label.setText(
                    "Начало имени значения:"
                )
                secondary_edit.setPlaceholderText(
                    "msedge_cleanup_"
                )
                secondary_edit.setEnabled(True)

                example.setText(
                    "Пример: msedge_cleanup_ подходит для меняющихся "
                    "имён значений очистки Edge только в указанном "
                    "выше разделе реестра."
                )

            elif (
                selected
                == "Scheduled task name equals"
            ):
                description.setText(
                    "Применяется к одному заданию с указанным именем."
                )
                primary_label.setText(
                    "Точное имя задания:"
                )
                primary_edit.setPlaceholderText(
                    "\\Microsoft\\Windows\\ExampleTask"
                )

                secondary_label.setText("")
                secondary_edit.clear()
                secondary_edit.setPlaceholderText("")
                secondary_edit.setEnabled(False)

                example.setText(
                    "Используйте, если имя задания "
                    "не меняется."
                )

            else:
                description.setText(
                    "Применяется к заданиям, имена которых начинаются "
                    "с указанного текста. Используйте как можно "
                    "более точный префикс."
                )
                primary_label.setText(
                    "Начало имени задания:"
                )
                primary_edit.setPlaceholderText(
                    "\\Microsoft\\Windows\\Example"
                )

                secondary_label.setText("")
                secondary_edit.clear()
                secondary_edit.setPlaceholderText("")
                secondary_edit.setEnabled(False)

                example.setText(
                    "Избегайте слишком общих префиксов."
                )

        def create_rule() -> None:
            selected = rule_type.currentData()

            primary = primary_edit.text().strip()
            secondary = secondary_edit.text().strip()

            rule_key = ""

            if selected == "File name equals":
                if (
                    not primary
                    or "\\" in primary
                    or "/" in primary
                    or "=" in primary
                ):
                    QMessageBox.warning(
                        dialog,
                        "Неверное правило для файла",
                        (
                            "Введите только имя файла, например:\n\n"
                            "Dropbox.exe\n\n"
                            "Не вводите путь и не используйте знак «=»."
                        ),
                    )
                    return

                rule_key = (
                    RULE_FILE_NAME
                    + primary
                )

            elif selected in (
                "Registry value equals",
                "Registry value name starts with",
            ):
                registry_path = primary.rstrip(
                    "\\"
                )

                normalised_path = (
                    registry_path.upper()
                )

                if (
                    not registry_path
                    or "|" in registry_path
                    or "=" in registry_path
                    or not normalised_path.startswith(
                        (
                            "HKLM\\",
                            "HKCU\\",
                        )
                    )
                ):
                    QMessageBox.warning(
                        dialog,
                        "Неверное правило для реестра",
                        (
                            "Введите точный путь к разделу "
                            "реестра HKLM или HKCU.\n\n"
                            "Не указывайте имя значения и не используйте "
                            "знаки «|» и «=»."
                        ),
                    )
                    return

                if (
                    not secondary
                    or "|" in secondary
                    or "=" in secondary
                ):
                    QMessageBox.warning(
                        dialog,
                        "Неверное правило для реестра",
                        (
                            "Введите имя значения реестра "
                            "или его начало.\n\n"
                            "Не используйте знаки «|» и «=»."
                        ),
                    )
                    return

                if (
                    selected
                    == "Registry value equals"
                ):
                    rule_key = (
                        RULE_REG_EXACT
                        + registry_path
                        + "|"
                        + secondary
                    )
                else:
                    rule_key = (
                        RULE_REG_PREFIX
                        + registry_path
                        + "|"
                        + secondary
                    )

            elif (
                selected
                == "Scheduled task name equals"
            ):
                if (
                    not primary
                    or "=" in primary
                ):
                    QMessageBox.warning(
                        dialog,
                        "Неверное правило для задания",
                        (
                            "Введите имя задания.\n\n"
                            "Не используйте знак «=»."
                        ),
                    )
                    return

                rule_key = (
                    RULE_TASK_EXACT
                    + primary
                )

            else:
                if (
                    not primary
                    or "=" in primary
                ):
                    QMessageBox.warning(
                        dialog,
                        "Неверное правило для задания",
                        (
                            "Введите начало имени "
                            "задания.\n\n"
                            "Не используйте знак «=»."
                        ),
                    )
                    return

                rule_key = (
                    RULE_TASK_PREFIX
                    + primary
                )

            existing_key = next(
                (
                    key
                    for key in values
                    if key.casefold()
                    == rule_key.casefold()
                ),
                None,
            )

            if existing_key is not None:
                QMessageBox.information(
                    dialog,
                    "StartupGuard",
                    (
                        "Это правило уже есть в списке "
                        f"«{decision_list_label}»."
                    ),
                )
                return

            opposite_values = (
                self.denied
                if list_name == "Allowed"
                else self.allowed
            )

            opposite_name = (
                "Denied"
                if list_name == "Allowed"
                else "Allowed"
            )

            opposite_key = next(
                (
                    key
                    for key in opposite_values
                    if key.casefold()
                    == rule_key.casefold()
                ),
                None,
            )

            if opposite_key is not None:
                QMessageBox.warning(
                    dialog,
                    "Конфликт правил",
                    (
                        "Такое же правило уже есть в списке "
                        f"«{_decision_list_label(opposite_name)}».\n\n"
                        "Сначала удалите это правило."
                    ),
                )
                return

            values[rule_key] = RULE_VALUE

            self._save_decision_lists()
            self.engine.reload_all(
                create_baselines=False
            )
            self.engine.log(
                "SETTINGS",
                "gui",
                log_action,
                rule_key,
                "SUCCESS",
            )

            populate_callback()
            dialog.accept()

        rule_type.currentIndexChanged.connect(
            update_rule_fields
        )
        cancel_button.clicked.connect(
            dialog.reject
        )
        add_button.clicked.connect(
            create_rule
        )
        primary_edit.returnPressed.connect(
            create_rule
        )
        secondary_edit.returnPressed.connect(
            create_rule
        )

        update_rule_fields()

        dialog.exec()

    def add_allowed_rule(self) -> None:
        self._add_decision_rule(
            "Allowed",
            self.allowed,
            self._populate_allowed_table,
            "allowed_rule_add",
        )

    def _build_allowed_tab(self, tabs: QTabWidget) -> None:
        (
            tab,
            self.allowed_table,
            self.allowed_confirmation,
            self.allowed_confirmation_label,
        ) = self._create_decision_tab(
            self.add_allowed_rule,
            self.remove_checked_allowed,
            self.confirm_remove_allowed,
            self.cancel_remove_allowed,
            self.show_allowed_context_menu,
        )

        self._populate_allowed_table()
        self.allowed_table.setSortingEnabled(True)
        self.pending_allowed_removals: List[str] = []

        self._add_table_search(tab, self.allowed_table, (2, 3), self.cancel_remove_allowed)
        tabs.addTab(tab, "Разрешённые")

    @staticmethod
    def _populate_decision_table(
        table: QTableWidget,
        values: Dict[str, str],
    ) -> None:
        (
            sorting_enabled,
            sort_column,
            sort_order,
        ) = _capture_table_sort_state(table)

        table.setSortingEnabled(False)
        table.setRowCount(0)

        for number, (key, value) in enumerate(
            values.items(),
            start=1,
        ):
            row = table.rowCount()
            table.insertRow(row)

            select_item = QTableWidgetItem()
            select_item.setFlags(
                Qt.ItemFlag.ItemIsEnabled
                | Qt.ItemFlag.ItemIsSelectable
                | Qt.ItemFlag.ItemIsUserCheckable
            )
            select_item.setCheckState(
                Qt.CheckState.Unchecked
            )

            number_item = QTableWidgetItem()
            number_item.setData(
                Qt.ItemDataRole.EditRole,
                number,
            )
            number_item.setTextAlignment(
                Qt.AlignmentFlag.AlignCenter
            )

            if key.startswith(RULE_FILE_NAME):
                item_type = "File"
            elif (
                key.startswith(RULE_REG_EXACT)
                or key.startswith(RULE_REG_PREFIX)
            ):
                item_type = "Registry"
            elif (
                key.startswith(RULE_TASK_EXACT)
                or key.startswith(RULE_TASK_PREFIX)
            ):
                item_type = "Task"
            elif key.startswith(SERVICE_PREFIX):
                item_type = "Service"
            elif "|" in key:
                item_type = "Registry"
            elif key.startswith("\\") and not key.startswith("\\\\"):
                item_type = "Task"
            else:
                item_type = "File"

            type_item = QTableWidgetItem(ITEM_TYPE_LABELS[item_type])
            type_item.setData(Qt.ItemDataRole.UserRole, item_type)
            type_item.setForeground(
                item_type_colour(
                    item_type,
                    table.palette(),
                )
            )

            table.setItem(
                row,
                0,
                select_item,
            )
            table.setItem(
                row,
                1,
                number_item,
            )
            table.setItem(
                row,
                2,
                type_item,
            )
            table.setItem(
                row,
                3,
                QTableWidgetItem(key),
            )
            table.setItem(
                row,
                4,
                QTableWidgetItem(value),
            )

        table.resizeRowsToContents()
        table.horizontalHeader().setStretchLastSection(
            True
        )

        _restore_table_sort_state(
            table,
            sorting_enabled,
            sort_column,
            sort_order,
        )

    def _populate_allowed_table(self) -> None:
        self._populate_decision_table(
            self.allowed_table,
            self.allowed,
        )

    def _request_decision_removal(
        self,
        table: QTableWidget,
        list_name: str,
        confirmation: QWidget,
        confirmation_label: QLabel,
    ) -> Optional[List[str]]:
        decision_list_label = _decision_list_label(list_name)
        keys = self._checked_column_values(
            table,
            3,
        )

        if not keys:
            QMessageBox.information(
                self,
                "StartupGuard",
                f"Отметьте записи для удаления из списка «{decision_list_label}».",
            )
            return None

        if len(keys) == 1:
            confirmation_label.setText(
                "Удалить эту запись из списка "
                f"«{decision_list_label}»?\n"
                f"{keys[0]}"
            )
        else:
            confirmation_label.setText(
                "Удалить отмеченные записи "
                f"({len(keys)}) из списка "
                f"«{decision_list_label}»?"
            )

        confirmation.setVisible(True)

        return keys

    def _confirm_decision_removal(
        self,
        keys: List[str],
        values: Dict[str, str],
        confirmation: QWidget,
        populate_callback: Callable[[], None],
        log_action: str,
    ) -> None:
        if not keys:
            confirmation.setVisible(False)
            return

        for key in keys:
            values.pop(key, None)

        self._save_decision_lists(keys if values is self.allowed else (), keys if values is self.denied else ())
        self.engine.reload_all(
            create_baselines=False
        )
        self.engine.log(
            "SETTINGS",
            "gui",
            log_action,
            f"{len(keys)} item(s) removed",
            "SUCCESS",
        )

        confirmation.setVisible(False)
        populate_callback()

    @staticmethod
    def _cancel_decision_removal(
        confirmation: QWidget,
    ) -> None:
        confirmation.setVisible(False)

    def _checked_allowed_keys(self) -> List[str]:
        return self._checked_column_values(
            self.allowed_table,
            3,
        )

    def remove_checked_allowed(self) -> None:
        keys = self._request_decision_removal(
            self.allowed_table,
            "Allowed",
            self.allowed_confirmation,
            self.allowed_confirmation_label,
        )

        if keys is not None:
            self.pending_allowed_removals = keys

    def confirm_remove_allowed(self) -> None:
        keys = list(
            self.pending_allowed_removals
        )

        self._confirm_decision_removal(
            keys,
            self.allowed,
            self.allowed_confirmation,
            self._populate_allowed_table,
            "allowed_remove",
        )

        self.pending_allowed_removals = []

    def cancel_remove_allowed(self) -> None:
        self.pending_allowed_removals = []
        self._cancel_decision_removal(
            self.allowed_confirmation
        )

    def refresh_allowed(self) -> None:
        loaded_allowed, _loaded_denied = (
            self.store.load_allowed_denied()
        )

        self.allowed.clear()
        self.allowed.update(loaded_allowed)
        self._populate_allowed_table()

    def _copy_table_value(
        self,
        table: QTableWidget,
        value_column: int,
        no_selection_message: str,
    ) -> None:
        row = table.currentRow()

        if row < 0:
            QMessageBox.information(
                self,
                "StartupGuard",
                no_selection_message,
            )
            return

        value_item = table.item(
            row,
            value_column,
        )

        if value_item is None:
            return

        QApplication.clipboard().setText(
            value_item.text()
        )

    def copy_allowed_path(self) -> None:
        self._copy_table_value(
            self.allowed_table,
            3,
            "Сначала выберите разрешённую запись.",
        )

    def _open_file_location(
        self,
        path_text: str,
        folder_only: bool = False,
    ) -> None:
        expanded_path = os.path.expandvars(path_text)
        path = Path(expanded_path)

        target = (
            path
            if folder_only
            else path.parent
        )

        try:
            os.startfile(str(target))
        except OSError as error:
            QMessageBox.critical(
                self,
                "StartupGuard",
                f"Не удалось открыть расположение.\n\n{error}",
            )

    def _open_registry_location(
        self,
        registry_path: str,
    ) -> None:
        registry_path = registry_path.split(
            "|",
            1,
        )[0].rstrip("\\")

        target = REGISTRY_TARGETS.get(registry_path)

        if target is not None:
            registry_path = (
                f"{target.hive_name}\\{target.subkey}"
            )

        upper_path = registry_path.upper()

        if upper_path == "HKLM":
            registry_path = "HKEY_LOCAL_MACHINE"
        elif upper_path.startswith("HKLM\\"):
            registry_path = (
                "HKEY_LOCAL_MACHINE\\"
                + registry_path[5:]
            )
        elif upper_path == "HKCU":
            registry_path = "HKEY_CURRENT_USER"
        elif upper_path.startswith("HKCU\\"):
            registry_path = (
                "HKEY_CURRENT_USER\\"
                + registry_path[5:]
            )
        elif not upper_path.startswith(
            (
                "HKEY_LOCAL_MACHINE",
                "HKEY_CURRENT_USER",
            )
        ):
            QMessageBox.information(
                self,
                "StartupGuard",
                "В этой записи нет раздела реестра, "
                "который можно открыть.",
            )
            return

        try:
            with winreg.CreateKey(
                winreg.HKEY_CURRENT_USER,
                (
                    "Software\\Microsoft\\Windows\\"
                    "CurrentVersion\\Applets\\Regedit"
                ),
            ) as key:
                winreg.SetValueEx(
                    key,
                    "LastKey",
                    0,
                    winreg.REG_SZ,
                    "Computer\\" + registry_path,
                )

            subprocess.Popen(["regedit.exe"])
        except OSError as error:
            QMessageBox.critical(
                self,
                "StartupGuard",
                f"Не удалось открыть редактор реестра.\n\n{error}",
            )

    def _open_task_scheduler(self) -> None:
        try:
            subprocess.Popen(
                [
                    "mmc.exe",
                    "taskschd.msc",
                ]
            )
        except OSError as error:
            QMessageBox.critical(
                self,
                "StartupGuard",
                f"Не удалось открыть планировщик заданий.\n\n{error}",
            )

    def go_to_allowed_item(self) -> None:
        row = self.allowed_table.currentRow()

        if row < 0:
            return

        type_item = self.allowed_table.item(row, 2)
        key_item = self.allowed_table.item(row, 3)

        if type_item is None or key_item is None:
            return

        item_type = type_item.data(Qt.ItemDataRole.UserRole)
        target = key_item.text()

        if item_type == "File":
            if target.startswith(RULE_FILE_NAME):
                QMessageBox.information(
                    self,
                    "StartupGuard",
                    (
                        "В разрешающем правиле указано только имя файла, "
                        "а не путь к папке, поэтому открыть "
                        "расположение невозможно."
                    ),
                )
                return

            self._open_file_location(target)

        elif item_type == "Registry":
            if target.startswith(RULE_REG_EXACT):
                target = target[len(RULE_REG_EXACT):]
            elif target.startswith(RULE_REG_PREFIX):
                target = target[len(RULE_REG_PREFIX):]

            self._open_registry_location(target)

        elif item_type == "Task":
            self._open_task_scheduler()

    def go_to_base_startup_item(self) -> None:
        row = self.base_startup_table.currentRow()

        if row < 0:
            return

        type_item = self.base_startup_table.item(row, 3)
        path_item = self.base_startup_table.item(row, 4)

        if type_item is None or path_item is None:
            return

        if type_item.data(Qt.ItemDataRole.UserRole) == "File":
            self._open_file_location(path_item.text())

        elif type_item.data(Qt.ItemDataRole.UserRole) == "Registry":
            self._open_registry_location(path_item.text())

    def go_to_base_task_item(self) -> None:
        if self.base_tasks_table.currentRow() < 0:
            return

        self._open_task_scheduler()

    def _show_standard_action_context_menu(
        self,
        table: QTableWidget,
        position,
        remove_callback: Callable[[], None],
        refresh_callback: Callable[[], None],
        copy_callback: Callable[[], None],
        clicked_callback: Optional[
            Callable[[QTableWidgetItem], None]
        ] = None,
        go_to_callback: Optional[
            Callable[[], None]
        ] = None,
        move_to_denied_callback: Optional[
            Callable[[], None]
        ] = None,
    ) -> None:
        clicked_index = table.indexAt(position)

        self._prepare_action_context_selection(
            table,
            clicked_index,
        )

        if (
            clicked_callback is not None
            and clicked_index.isValid()
        ):
            clicked_item = table.item(
                clicked_index.row(),
                clicked_index.column(),
            )

            if clicked_item is not None:
                clicked_callback(clicked_item)

        menu = QMenu(self)

        remove_action = menu.addAction("Удалить")

        move_to_denied_action = None

        if move_to_denied_callback is not None:
            move_to_denied_action = menu.addAction(
                "Перенести в запрещённые"
            )

        refresh_action = menu.addAction("Обновить")
        copy_action = menu.addAction("Копировать путь")

        go_to_action = None

        if go_to_callback is not None:
            menu.addSeparator()
            go_to_action = menu.addAction("Перейти…")

        remove_action.setEnabled(clicked_index.isValid())
        copy_action.setEnabled(clicked_index.isValid())

        if move_to_denied_action is not None:
            move_to_denied_action.setEnabled(
                clicked_index.isValid()
            )

        if go_to_action is not None:
            go_to_action.setEnabled(clicked_index.isValid())

        selected_action = menu.exec(
            table.viewport().mapToGlobal(position)
        )

        if selected_action == remove_action:
            if table is not self.location_table:
                self._sync_action_checkboxes_from_selection(
                    table
                )

            remove_callback()

        elif (
            move_to_denied_action is not None
            and selected_action == move_to_denied_action
        ):
            move_to_denied_callback()

        elif selected_action == refresh_action:
            refresh_callback()

        elif selected_action == copy_action:
            copy_callback()

        elif (
            go_to_action is not None
            and selected_action == go_to_action
        ):
            go_to_callback()

    def show_allowed_context_menu(self, position) -> None:
        self._show_standard_action_context_menu(
            self.allowed_table,
            position,
            self.remove_checked_allowed,
            self.refresh_allowed,
            self.copy_allowed_path,
            go_to_callback=self.go_to_allowed_item,
        )

    def add_denied_rule(self) -> None:
        self._add_decision_rule(
            "Denied",
            self.denied,
            self._populate_denied_table,
            "denied_rule_add",
        )

    def _build_denied_tab(self, tabs: QTabWidget) -> None:
        (
            tab,
            self.denied_table,
            self.denied_confirmation,
            self.denied_confirmation_label,
        ) = self._create_decision_tab(
            self.add_denied_rule,
            self.remove_checked_denied,
            self.confirm_remove_denied,
            self.cancel_remove_denied,
            self.show_denied_context_menu,
        )

        self._populate_denied_table()
        self.denied_table.setSortingEnabled(True)
        self.pending_denied_removals: List[str] = []

        self._add_table_search(tab, self.denied_table, (2, 3), self.cancel_remove_denied)
        tabs.addTab(tab, "Запрещённые")

    def _populate_denied_table(self) -> None:
        self._populate_decision_table(
            self.denied_table,
            self.denied,
        )

    def _checked_denied_keys(self) -> List[str]:
        return self._checked_column_values(
            self.denied_table,
            3,
        )

    def remove_checked_denied(self) -> None:
        keys = self._request_decision_removal(
            self.denied_table,
            "Denied",
            self.denied_confirmation,
            self.denied_confirmation_label,
        )

        if keys is not None:
            self.pending_denied_removals = keys

    def confirm_remove_denied(self) -> None:
        keys = list(
            self.pending_denied_removals
        )

        self._confirm_decision_removal(
            keys,
            self.denied,
            self.denied_confirmation,
            self._populate_denied_table,
            "denied_remove",
        )

        self.pending_denied_removals = []

    def cancel_remove_denied(self) -> None:
        self.pending_denied_removals = []
        self._cancel_decision_removal(
            self.denied_confirmation
        )

    def refresh_denied(self) -> None:
        _loaded_allowed, loaded_denied = (
            self.store.load_allowed_denied()
        )

        self.denied.clear()
        self.denied.update(loaded_denied)
        self._populate_denied_table()

    def copy_denied_path(self) -> None:
        self._copy_table_value(
            self.denied_table,
            3,
            "Сначала выберите запрещённую запись.",
        )

    def show_denied_context_menu(self, position) -> None:
        self._show_standard_action_context_menu(
            self.denied_table,
            position,
            self.remove_checked_denied,
            self.refresh_denied,
            self.copy_denied_path,
        )

    def _save_decision_lists(self, removed_allowed=(), removed_denied=()) -> None:
        # A background SCM operation may have saved a service rule since this window opened.
        with self.engine.lock:
            allowed, denied = self.store.load_allowed_denied()
            for local, latest, removed in ((self.allowed, allowed, removed_allowed), (self.denied, denied, removed_denied)):
                for key in tuple(local):
                    if key.startswith(SERVICE_PREFIX):
                        local.pop(key)
                local.update((key, value) for key, value in latest.items() if key.startswith(SERVICE_PREFIX) and key not in removed)
            self.store.save_allowed_denied(self.allowed, self.denied)

    def refresh_decision_lists(self) -> None:
        self.allowed.clear()
        self.allowed.update(self.engine.allowed)

        self.denied.clear()
        self.denied.update(self.engine.denied)

        self._populate_allowed_table()
        self._populate_denied_table()

    def _create_base_table(
        self,
        context_menu_callback: Callable,
        path_callback: Callable[
            [QTableWidgetItem],
            None,
        ],
    ) -> QTableWidget:
        table = QTableWidget(0, 6)
        table.setHorizontalHeaderLabels(
            [
                "Выбор",
                "#",
                "Имя",
                "Тип",
                "Расположение / путь",
                "Хеш",
            ]
        )

        self._configure_action_table(table)

        table.horizontalHeader().setStretchLastSection(
            True
        )

        table.setColumnWidth(0, 60)
        table.setColumnWidth(1, 45)
        table.setColumnWidth(2, 180)
        table.setColumnWidth(3, 70)
        table.setColumnWidth(4, 415)

        table.customContextMenuRequested.connect(
            context_menu_callback
        )
        table.itemClicked.connect(
            path_callback
        )

        return table

    def _build_base_startup_tab(
        self,
        tabs: QTabWidget,
    ) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.base_startup_table = (
            self._create_base_table(
                self.show_base_startup_context_menu,
                self.show_base_startup_path,
            )
        )

        layout.addWidget(self.base_startup_table)
        self._populate_base_startup_table()
        self.base_startup_table.setSortingEnabled(True)

        layout.addLayout(
            self._create_remove_button_row(
                self.remove_checked_base_startup
            )
        )

        self.base_startup_information = (
            self._create_path_information_panel()
        )
        layout.addWidget(self.base_startup_information)

        (
            self.base_startup_confirmation,
            self.base_startup_confirmation_label,
        ) = self._create_confirmation_panel(
            self.confirm_remove_base_startup,
            self.cancel_remove_base_startup,
        )
        self.base_startup_confirmation_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.base_startup_confirmation)

        self.pending_base_startup_removals: list[tuple[str, str, str, str | None]] = []

        self._add_table_search(tab, self.base_startup_table, (2, 3, 4), self.cancel_remove_base_startup)
        tabs.addTab(tab, "Автозагрузка")

    def _populate_base_startup_table(self) -> None:
        (
            sorting_enabled,
            sort_column,
            sort_order,
        ) = _capture_table_sort_state(
            self.base_startup_table
        )

        self.base_startup_table.setSortingEnabled(False)
        self.base_startup_table.setRowCount(0)
        number = 1

        for key, value in self.engine.base_folders.items():
            self._add_base_table_row(
                self.base_startup_table,
                number,
                Path(key).name or key,
                "File",
                key,
                value,
                "folder",
            )
            number += 1

        for key, value in self.engine.base_registry.items():
            value_name = (
                key.rsplit("|", 1)[-1]
                if "|" in key
                else key
            )

            self._add_base_table_row(
                self.base_startup_table,
                number,
                value_name or "(По умолчанию)",
                "Registry",
                key,
                value,
                "registry",
            )
            number += 1

        self.base_startup_table.resizeRowsToContents()

        _restore_table_sort_state(
            self.base_startup_table,
            sorting_enabled,
            sort_column,
            sort_order,
        )

    @staticmethod
    def _add_base_table_row(
        table: QTableWidget,
        number: int,
        name: str,
        item_type: str,
        path: str,
        item_hash: str,
        source: Optional[str] = None,
    ) -> None:
        row = table.rowCount()
        table.insertRow(row)

        select_item = QTableWidgetItem()
        select_item.setFlags(
            Qt.ItemFlag.ItemIsEnabled
            | Qt.ItemFlag.ItemIsSelectable
            | Qt.ItemFlag.ItemIsUserCheckable
        )
        select_item.setCheckState(
            Qt.CheckState.Unchecked
        )

        number_item = QTableWidgetItem()
        number_item.setData(
            Qt.ItemDataRole.EditRole,
            number,
        )
        number_item.setTextAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        path_item = QTableWidgetItem(path)

        if source is not None:
            path_item.setData(
                Qt.ItemDataRole.UserRole,
                source,
            )

        table.setItem(
            row,
            0,
            select_item,
        )
        table.setItem(
            row,
            1,
            number_item,
        )
        table.setItem(
            row,
            2,
            QTableWidgetItem(name),
        )

        type_item = QTableWidgetItem(ITEM_TYPE_LABELS[item_type])
        type_item.setForeground(
            item_type_colour(
                item_type,
                table.palette(),
            )
        )

        table.setItem(
            row,
            3,
            type_item,
        )
        table.setItem(
            row,
            4,
            path_item,
        )
        table.setItem(
            row,
            5,
            QTableWidgetItem(item_hash),
        )

    def _checked_base_startup_items(
        self,
    ) -> list[tuple[str, str, str]]:
        items = []

        for row in range(self.base_startup_table.rowCount()):
            if self.base_startup_table.isRowHidden(row):
                continue
            select_item = self.base_startup_table.item(row, 0)
            path_item = self.base_startup_table.item(row, 4)
            fingerprint = self.base_startup_table.item(row, 5)

            if select_item is None or path_item is None or fingerprint is None:
                continue

            if select_item.checkState() != Qt.CheckState.Checked:
                continue

            source = path_item.data(
                Qt.ItemDataRole.UserRole
            )

            items.append(
                (
                    path_item.text(),
                    str(source),
                    fingerprint.text(),
                )
            )

        return items

    @staticmethod
    def _reset_path_information(
        information: QLabel,
    ) -> None:
        information.setText(
            "Расположение / путь:"
        )

    @staticmethod
    def _show_table_path(
        table: QTableWidget,
        information: QLabel,
        item: QTableWidgetItem,
    ) -> None:
        path_item = table.item(
            item.row(),
            4,
        )

        if path_item is None:
            return

        information.setText(
            f"Расположение / путь: {path_item.text()}"
        )

    def show_base_startup_path(
        self,
        item: QTableWidgetItem,
    ) -> None:
        self._show_table_path(
            self.base_startup_table,
            self.base_startup_information,
            item,
        )

    def remove_checked_base_startup(self) -> None:
        items = self._checked_base_startup_items()

        if not items:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Отметьте записи автозагрузки, которые нужно удалить.",
            )
            return

        pending = []
        for key, source, fingerprint in items:
            content_hash = None
            if source == "folder":
                try:
                    content_hash = startup_shortcut_fingerprint(key, self.engine.folders)
                except (OSError, ValueError):
                    pass  # The operation will report the error without deleting the file.
            pending.append((key, source, fingerprint, content_hash))
        self.pending_base_startup_removals = pending

        if len(items) == 1:
            self.base_startup_confirmation_label.setText(
                "Удалить эту запись из реестра или папки автозагрузки и перенести в «Запрещённые»?\n"
                f"{items[0][0]}"
            )
        else:
            self.base_startup_confirmation_label.setText(
                f"Удалить отмеченные записи ({len(items)}) из реестра или папки автозагрузки "
                "и перенести в «Запрещённые»?"
            )

        self.base_startup_confirmation.setVisible(True)

    def confirm_remove_base_startup(self) -> None:
        visible_checked = set(self._checked_base_startup_items())
        items = [item for item in self.pending_base_startup_removals if item[:3] in visible_checked]
        self.cancel_remove_base_startup()
        if not items:
            return
        results = []
        for key, source, fingerprint, content_hash in items:
            error = self.engine.delete_base_startup(key, source, fingerprint, content_hash)
            results.append(f"{key}: {error or 'удалено, перенесено в «Запрещённые»'}")
        self.base_startup_information.setTextFormat(Qt.TextFormat.PlainText)
        self.base_startup_information.setText("\n".join(results))
        self._populate_base_startup_table()
        self.refresh_decision_lists()
        self._refresh_log_if_changed()

    def cancel_remove_base_startup(self) -> None:
        self.pending_base_startup_removals = []
        self.base_startup_confirmation.setVisible(False)

    def refresh_base_startup(self) -> None:
        (
            base_folders,
            base_registry,
            _base_tasks,
        ) = self.store.load_baselines()

        self.engine.base_folders.clear()
        self.engine.base_folders.update(base_folders)

        self.engine.base_registry.clear()
        self.engine.base_registry.update(base_registry)

        self.cancel_remove_base_startup()
        self._reset_path_information(
            self.base_startup_information
        )
        self._populate_base_startup_table()

    def copy_base_startup_path(self) -> None:
        self._copy_table_value(
            self.base_startup_table,
            4,
            "Сначала выберите запись автозагрузки.",
        )

    def move_base_startup_to_denied(self) -> None:
        clicked_row = self.base_startup_table.currentRow()

        if clicked_row < 0:
            return

        clicked_select_item = (
            self.base_startup_table.item(
                clicked_row,
                0,
            )
        )

        clicked_is_checked = (
            clicked_select_item is not None
            and clicked_select_item.checkState()
            == Qt.CheckState.Checked
        )

        if clicked_is_checked:
            rows = []

            for row in range(
                self.base_startup_table.rowCount()
            ):
                select_item = (
                    self.base_startup_table.item(
                        row,
                        0,
                    )
                )

                if (
                    select_item is not None
                    and select_item.checkState()
                    == Qt.CheckState.Checked
                ):
                    rows.append(row)
        else:
            rows = [clicked_row]

        items: List[tuple[str, str, str]] = []

        for row in rows:
            path_item = self.base_startup_table.item(
                row,
                4,
            )
            hash_item = self.base_startup_table.item(
                row,
                5,
            )

            if path_item is None or hash_item is None:
                continue

            source = str(
                path_item.data(
                    Qt.ItemDataRole.UserRole
                )
            )

            if source not in ("folder", "registry"):
                continue

            items.append(
                (
                    path_item.text(),
                    source,
                    hash_item.text(),
                )
            )

        if not items:
            return

        if len(items) == 1:
            message = (
                "Перенести эту запись автозагрузки в список «Запрещённые»?\n\n"
                f"{items[0][0]}\n\n"
                "Запись будет исключена из исходного списка и "
                "добавлена в список «Запрещённые».\n\n"
                "Если запись появится снова, StartupGuard может "
                "удалить её в зависимости от настроек "
                "повторного запроса и проверки."
            )
        else:
            message = (
                f"Перенести отмеченные записи автозагрузки ({len(items)}) "
                "в список «Запрещённые»?\n\n"
                "Записи будут исключены из исходного списка и "
                "добавлены в список «Запрещённые».\n\n"
                "Если записи появятся снова, StartupGuard может "
                "удалить их в зависимости от настроек "
                "повторного запроса и проверки."
            )

        selected_button = QMessageBox.question(
            self,
            "Перенести в запрещённые",
            message,
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if selected_button != QMessageBox.StandardButton.Yes:
            return

        for key, source, item_hash in items:
            self.denied[key] = item_hash
            self.allowed.pop(key, None)

            if source == "folder":
                self.engine.base_folders.pop(
                    key,
                    None,
                )
            elif source == "registry":
                self.engine.base_registry.pop(
                    key,
                    None,
                )

        self._save_decision_lists()
        self.store.save_startup_baseline(
            self.engine.base_folders,
            self.engine.base_registry,
        )
        self.engine.reload_all(
            create_baselines=False
        )

        self.engine.log(
            "SETTINGS",
            "gui",
            "base_startup_move_to_denied",
            f"{len(items)} item(s) moved to Denied",
            "SUCCESS",
        )

        self._reset_path_information(
            self.base_startup_information
        )
        self._populate_base_startup_table()
        self._populate_allowed_table()
        self._populate_denied_table()

    def show_base_startup_context_menu(
        self,
        position,
    ) -> None:
        self._show_standard_action_context_menu(
            self.base_startup_table,
            position,
            self.remove_checked_base_startup,
            self.refresh_base_startup,
            self.copy_base_startup_path,
            self.show_base_startup_path,
            self.go_to_base_startup_item,
            move_to_denied_callback=(
                self.move_base_startup_to_denied
            ),
        )

    def _build_base_tasks_tab(
        self,
        tabs: QTabWidget,
    ) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.task_status_label = QLabel()
        self.task_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.task_status_label.setWordWrap(True)
        layout.addWidget(self.task_status_label)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Категория:"))
        self.task_category_filter = QComboBox()
        self.task_category_filter.addItem("Все", "")
        for key, label in TASK_CATEGORIES.items():
            self.task_category_filter.addItem(label, key)
        controls.addWidget(self.task_category_filter)
        controls.addSpacing(12)
        controls.addWidget(QLabel("Контролировать:"))
        for key, label in TASK_CATEGORIES.items():
            check = QCheckBox(label)
            check.setChecked(self.settings.get(key, "1") == "1")
            self.option_checks[key] = check
            controls.addWidget(check)
        controls.addStretch()
        layout.addLayout(controls)
        layout.addWidget(QLabel("Категория предварительная и не подтверждает безопасность задания."))

        self.base_tasks_table = (
            self._create_base_table(
                self.show_base_tasks_context_menu,
                self.show_base_task_path,
            )
        )

        self.base_tasks_table.insertColumn(6)
        self.base_tasks_table.setHorizontalHeaderItem(6, QTableWidgetItem("Категория"))
        self.base_tasks_table.setColumnWidth(6, 100)
        self.base_tasks_table.horizontalHeader().moveSection(6, 3)
        self.base_tasks_table.setColumnHidden(5, True)
        layout.addWidget(self.base_tasks_table)
        self._populate_base_tasks_table()
        self.base_tasks_table.setSortingEnabled(True)

        layout.addLayout(
            self._create_remove_button_row(
                self.remove_checked_base_tasks
            )
        )

        self.base_tasks_information = (
            self._create_path_information_panel()
        )
        layout.addWidget(self.base_tasks_information)

        (
            self.base_tasks_confirmation,
            self.base_tasks_confirmation_label,
        ) = self._create_confirmation_panel(
            self.confirm_remove_base_tasks,
            self.cancel_remove_base_tasks,
        )
        layout.addWidget(self.base_tasks_confirmation)

        self.pending_base_task_removals: dict[str, str] = {}
        self.base_tasks_information.setTextFormat(Qt.TextFormat.PlainText)
        self.task_category_filter.currentIndexChanged.connect(self._filter_base_tasks)
        self._refresh_task_status()

        self._add_table_search(tab, self.base_tasks_table, (2, 3, 4, 6), self._cancel_filtered_task_removals,
                               total=lambda: len(self.displayed_tasks))
        tabs.addTab(tab, "Планировщик")

    def _populate_base_tasks_table(self) -> None:
        (
            sorting_enabled,
            sort_column,
            sort_order,
        ) = _capture_table_sort_state(
            self.base_tasks_table
        )

        self.base_tasks_table.setSortingEnabled(False)
        self.base_tasks_table.setRowCount(0)

        snapshot = self.engine.task_snapshot
        self.displayed_tasks = snapshot.entries.copy() if snapshot is not None else {}
        selected = self.task_category_filter.currentData()
        for key, entry in self.displayed_tasks.items():
            if selected and selected != entry.category:
                continue
            task_name = key.rstrip("\\").rsplit(
                "\\",
                1,
            )[-1]

            self._add_base_table_row(
                self.base_tasks_table,
                self.base_tasks_table.rowCount() + 1,
                task_name or key,
                "Task",
                key,
                entry.fingerprint,
            )
            self.base_tasks_table.setItem(
                self.base_tasks_table.rowCount() - 1, 6, QTableWidgetItem(TASK_CATEGORIES[entry.category])
            )

        self.base_tasks_table.resizeRowsToContents()

        _restore_table_sort_state(
            self.base_tasks_table,
            sorting_enabled,
            sort_column,
            sort_order,
        )
        self._show_task_count(snapshot)

    def _filter_base_tasks(self) -> None:
        self._cancel_filtered_task_removals()
        self.context_selected_rows.pop(id(self.base_tasks_table), None)
        self._reset_path_information(self.base_tasks_information)
        self._populate_base_tasks_table()
        self.base_tasks_table.setCurrentItem(None)
        self.base_tasks_table.clearSelection()

    def _cancel_filtered_task_removals(self) -> None:
        self.task_filter_revision += 1
        self.cancel_remove_base_tasks()

    def _checked_base_task_keys(self) -> List[str]:
        return self._checked_column_values(
            self.base_tasks_table,
            4,
        )

    def show_base_task_path(
        self,
        item: QTableWidgetItem,
    ) -> None:
        self._show_table_path(
            self.base_tasks_table,
            self.base_tasks_information,
            item,
        )

    def remove_checked_base_tasks(self) -> None:
        keys = self._checked_base_task_keys()

        if not keys:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Отметьте задания, которые нужно удалить из планировщика Windows.",
            )
            return

        self.pending_base_task_removals = {key: self.displayed_tasks[key].fingerprint for key in keys}

        if len(keys) == 1:
            self.base_tasks_confirmation_label.setText(
                "Удалить это задание из планировщика Windows?\n"
                f"{keys[0]}"
            )
        else:
            self.base_tasks_confirmation_label.setText(
                "Удалить отмеченные задания "
                f"({len(keys)}) из планировщика Windows?"
            )

        self.base_tasks_confirmation.setVisible(True)

    def confirm_remove_base_tasks(self) -> None:
        revision = self.task_filter_revision
        pending = self.pending_base_task_removals.copy()
        self.cancel_remove_base_tasks()
        results = []
        deleted = False
        for key, fingerprint in pending.items():
            item = ReviewItem(key, key, "task", "", "Modified", fingerprint, False)
            system = is_system_task(key)
            if system and not _confirm_system_task(self, item):
                results.append(f"{key}: отменено")
                continue
            if revision != self.task_filter_revision:
                break
            result = self.engine.delete_base_task(item, system_confirmed=system)
            deleted |= result.state == "deleted"
            reason = result.error or {
                "deleted": "задание удалено", "missing": "задание отсутствует; запись сохранена",
                "changed": "задание изменилось; запись сохранена", "failed": "не удалось удалить задание",
            }[result.state]
            results.append(f"{key}: {reason}")
        if results:
            self.base_tasks_information.setText("\n".join(results))
        if deleted:
            self.refresh_decision_lists()
        self._populate_base_tasks_table()

    def cancel_remove_base_tasks(self) -> None:
        self.pending_base_task_removals = {}
        self.base_tasks_confirmation.setVisible(False)

    def refresh_base_tasks(self) -> None:
        self.engine.request_task_scan()
        self.cancel_remove_base_tasks()
        self._reset_path_information(
            self.base_tasks_information
        )
        self._populate_base_tasks_table()

    def copy_base_task_path(self) -> None:
        self._copy_table_value(
            self.base_tasks_table,
            4,
            "Сначала выберите задание планировщика.",
        )

    def move_base_tasks_to_denied(self) -> None:
        clicked_row = self.base_tasks_table.currentRow()

        if clicked_row < 0:
            return

        clicked_select_item = (
            self.base_tasks_table.item(
                clicked_row,
                0,
            )
        )

        clicked_is_checked = (
            clicked_select_item is not None
            and clicked_select_item.checkState()
            == Qt.CheckState.Checked
        )

        if clicked_is_checked:
            rows = []

            for row in range(
                self.base_tasks_table.rowCount()
            ):
                select_item = self.base_tasks_table.item(
                    row,
                    0,
                )

                if (
                    select_item is not None
                    and select_item.checkState()
                    == Qt.CheckState.Checked
                ):
                    rows.append(row)
        else:
            rows = [clicked_row]

        items: List[tuple[str, str]] = []

        for row in rows:
            key_item = self.base_tasks_table.item(
                row,
                4,
            )
            hash_item = self.base_tasks_table.item(
                row,
                5,
            )

            if key_item is None or hash_item is None:
                continue

            items.append(
                (
                    key_item.text(),
                    hash_item.text(),
                )
            )

        if not items:
            return

        if len(items) == 1 and is_system_task(items[0][0]):
            key, fingerprint = items[0]
            task = ReviewItem(key, key, "task", "", "Modified", fingerprint, False)
            if _confirm_system_task(self, task):
                self.engine.commit_review(
                    [task], confirmed_system_tasks=frozenset({(key, fingerprint)}), from_task_baseline=True,
                )
                self._populate_base_tasks_table()
                self.refresh_decision_lists()
            return

        total = len(items)
        items = [(key, fingerprint) for key, fingerprint in items if not is_system_task(key)]
        if not items:
            return

        if len(items) == 1:
            message = (
                "Перенести это задание в список «Запрещённые»?\n\n"
                f"{items[0][0]}\n\n"
                "Задание будет исключено из исходного списка и "
                "добавлено в список «Запрещённые».\n\n"
                "Если задание появится снова, StartupGuard может "
                "удалить его в зависимости от настроек "
                "повторного запроса и проверки."
            )
        else:
            message = (
                f"Перенести отмеченные задания ({len(items)}) "
                "в список «Запрещённые»?\n\n"
                "Задания будут исключены из исходного списка и "
                "добавлены в список «Запрещённые».\n\n"
                "Если задания появятся снова, StartupGuard может "
                "удалить их в зависимости от настроек "
                "повторного запроса и проверки."
            )

        if total != len(items):
            message += "\n\nСистемные задания пропущены: подтверждайте их по одному."

        selected_button = QMessageBox.question(
            self,
            "Перенести в запрещённые",
            message,
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if selected_button != QMessageBox.StandardButton.Yes:
            return

        with self.engine.lock:
            for key, item_hash in items:
                snapshot = self.engine.task_snapshot
                current = snapshot.entries.get(key) if snapshot is not None else None
                if current is not None and current.fingerprint == item_hash:
                    self.denied[key] = item_hash
                    self.allowed.pop(key, None)
                    self.engine.base_tasks.pop(key, None)
            self._save_decision_lists()
            self.store.save_task_baseline(self.engine.base_tasks)
            self.engine.reload_all(create_baselines=False)

        self.engine.log(
            "SETTINGS",
            "gui",
            "base_tasks_move_to_denied",
            f"{len(items)} item(s) moved to Denied",
            "SUCCESS",
        )

        self._reset_path_information(
            self.base_tasks_information
        )
        self._populate_base_tasks_table()
        self._populate_allowed_table()
        self._populate_denied_table()

    def show_base_tasks_context_menu(
        self,
        position,
    ) -> None:
        self._show_standard_action_context_menu(
            self.base_tasks_table,
            position,
            self.remove_checked_base_tasks,
            self.refresh_base_tasks,
            self.copy_base_task_path,
            self.show_base_task_path,
            self.go_to_base_task_item,
            move_to_denied_callback=(
                self.move_base_tasks_to_denied
            ),
        )

    def _build_log_tab(self, tabs: QTabWidget) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.log_table = QTableWidget(0, 7)
        self.log_table.setHorizontalHeaderLabels(
            [
                "#",
                "Дата и время",
                "Событие",
                "Тип",
                "Ключ",
                "Подробности",
                "Статус",
            ]
        )
        self.log_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.log_table.setSelectionMode(
            QAbstractItemView.SelectionMode.ExtendedSelection
        )
        self.log_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.log_table.verticalHeader().setVisible(False)
        self.log_table.horizontalHeader().setStretchLastSection(
            False
        )

        self.log_table.setColumnWidth(0, 45)
        self.log_table.setColumnWidth(1, 120)
        self.log_table.setColumnWidth(2, 156)
        self.log_table.setColumnWidth(3, 110)
        self.log_table.setColumnWidth(4, 170)
        self.log_table.setColumnWidth(5, 220)
        self.log_table.setColumnWidth(6, 144)

        self.log_table.itemClicked.connect(
            self.show_log_details
        )

        layout.addWidget(self.log_table)

        self.log_information = (
            self._create_path_information_panel()
        )
        self.log_information.setTextFormat(
            Qt.TextFormat.PlainText
        )
        self.log_information.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.log_information.setText(
            "Подробности записи журнала:\n"
            "Выберите запись журнала, чтобы просмотреть подробности."
        )
        self.log_information.setMinimumHeight(48)
        self.log_information.setMaximumHeight(60)

        self.log_table.setSortingEnabled(True)
        self.log_table.sortItems(
            0,
            Qt.SortOrder.DescendingOrder,
        )
        self.refresh_log_table()
        self.log_table.scrollToTop()

        buttons = QHBoxLayout()

        delete_button = QPushButton("Удалить журнал")
        delete_button.clicked.connect(self.delete_log)
        buttons.addWidget(delete_button)

        copy_button = QPushButton("Копировать журнал")
        copy_button.clicked.connect(self.copy_log)
        buttons.addWidget(copy_button)

        buttons.addStretch()

        self.log_information_close_button = QPushButton(
            "Закрыть"
        )
        self.log_information_close_button.clicked.connect(
            self.close_log_details
        )
        self.log_information_close_button.setVisible(False)
        buttons.addWidget(
            self.log_information_close_button
        )

        layout.addLayout(buttons)
        layout.addWidget(self.log_information)

        self._add_table_search(tab, self.log_table, range(1, 7), self._cancel_log_delete)
        tabs.addTab(tab, "Журнал")

    def close_log_details(self) -> None:
        self.log_information.setText(
            "Подробности записи журнала:\n"
            "Выберите запись журнала, чтобы просмотреть подробности."
        )
        self.log_information.setMinimumHeight(48)
        self.log_information.setMaximumHeight(60)
        self.log_information_close_button.setVisible(False)

    def show_log_details(
        self,
        item: QTableWidgetItem,
    ) -> None:
        row = item.row()

        def cell_text(column: int) -> str:
            cell = self.log_table.item(
                row,
                column,
            )

            if cell is None:
                return ""

            return cell.text()

        timestamp = cell_text(1)
        event = cell_text(2)
        item_type = cell_text(3)
        key = cell_text(4)
        detail = cell_text(5)
        status = cell_text(6)

        self.log_information.setMinimumHeight(100)
        self.log_information.setMaximumHeight(16777215)
        self.log_information.setText(
            "Подробности записи журнала:\n\n"
            f"Дата и время: {timestamp}\n"
            f"Событие: {event}\n"
            f"Тип: {item_type}\n"
            f"Статус: {status}\n\n"
            f"Ключ:\n{key}\n\n"
            f"Подробности:\n{detail}"
        )

        self.log_information_close_button.setVisible(True)

    def _log_event_colour(
        self,
        event: str,
    ) -> QColor:
        is_dark = (
            self.palette()
            .color(QPalette.ColorRole.Window)
            .lightness()
            < 128
        )

        event_upper = event.upper()

        if (
            "ERROR" in event_upper
            or "FAILED" in event_upper
            or "DENIED" in event_upper
            or "DELETE" in event_upper
            or "REMOVE" in event_upper
        ):
            return QColor(
                "#ff8080"
                if is_dark
                else "#a00000"
            )

        if (
            "MODIFIED" in event_upper
            or "RECREATED" in event_upper
            or "WARNING" in event_upper
        ):
            return QColor(
                "#ffc966"
                if is_dark
                else "#9a5b00"
            )

        if (
            "NEW" in event_upper
            or "DETECT" in event_upper
        ):
            return QColor(
                "#82c7ff"
                if is_dark
                else "#005fa8"
            )

        if (
            "SETTINGS" in event_upper
            or "CONFIG" in event_upper
        ):
            return QColor(
                "#d6a1ff"
                if is_dark
                else "#6f2da8"
            )

        if "REVIEW_ALLOW" in event_upper:
            return QColor(
                "#8ed9b6"
                if is_dark
                else "#176b48"
            )

        if "SHUTDOWN" in event_upper:
            return QColor(
                "#a9c7e8"
                if is_dark
                else "#416987"
            )

        if (
            "MONITOR" in event_upper
            or "STARTUP" in event_upper
            or "BASELINE" in event_upper
        ):
            return QColor(
                "#8ed9b6"
                if is_dark
                else "#176b48"
            )

        return self.palette().color(
            QPalette.ColorRole.Text
        )

    def _log_type_colour(
        self,
        item_type: str,
    ) -> QColor:
        is_dark = (
            self.palette()
            .color(QPalette.ColorRole.Window)
            .lightness()
            < 128
        )

        normalised_type = item_type.strip().casefold()

        if normalised_type == "gui":
            return QColor(
                "#5ED6D6"
                if is_dark
                else "#007C7C"
            )

        if normalised_type == "application":
            return QColor(
                "#FFB86C"
                if is_dark
                else "#A85A00"
            )

        return item_type_colour(
            item_type,
            self.log_table.palette(),
        )

    def _log_file_signature(
        self,
    ) -> Optional[tuple[int, int]]:
        try:
            file_stat = self.paths.log.stat()
        except OSError:
            return None

        return (
            file_stat.st_mtime_ns,
            file_stat.st_size,
        )

    def _refresh_log_if_changed(self) -> None:
        self._refresh_task_status()
        self._refresh_services()
        current_signature = self._log_file_signature()

        if current_signature == self.log_file_signature:
            return

        self.log_file_signature = current_signature

        self.refresh_log_table(
            preserve_view=True
        )

    def _refresh_task_status(self) -> None:
        snapshot = self.engine.task_snapshot
        entries = snapshot.entries if snapshot is not None else {}
        if self.displayed_tasks != entries:
            if any(key not in entries or entries[key].fingerprint != fingerprint
                   for key, fingerprint in self.pending_base_task_removals.items()):
                self.cancel_remove_base_tasks()
            self._populate_base_tasks_table()
        else:
            self._show_task_count(snapshot)

    def _show_task_count(self, snapshot) -> None:
        count = f"Показано: {self.base_tasks_table.rowCount()} из {len(self.displayed_tasks)}"
        if self.engine.settings.get("MonitorTasks", "1") != "1":
            text = "Контроль заданий выключен"
        elif snapshot is None:
            text = "Ожидание проверки задач"
        elif snapshot.errors:
            text = f"Ошибка проверки задач: {snapshot.errors[0]}. Неполный снимок. {count} полученных"
        else:
            text = count
        self.task_status_label.setText(text)

    def _build_services_tab(self, tabs: QTabWidget) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.service_status = QLabel()
        self.service_status.setTextFormat(Qt.TextFormat.PlainText)
        self.service_status.setWordWrap(True)
        layout.addWidget(self.service_status)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Категория:"))
        self.service_filter = QComboBox()
        self.service_filter.addItem("Все", "")
        for key, label in SERVICE_CATEGORIES.items():
            self.service_filter.addItem(label, key)
        controls.addWidget(self.service_filter)
        controls.addSpacing(12)
        controls.addWidget(QLabel("Контролировать:"))
        for key, label in SERVICE_CATEGORIES.items():
            check = QCheckBox(label)
            check.setChecked(self.settings.get(key, "1") == "1")
            self.option_checks[key] = check
            controls.addWidget(check)
        controls.addStretch()
        layout.addLayout(controls)
        layout.addWidget(QLabel("Категория предварительная и не подтверждает безопасность службы."))

        self.services_table = QTableWidget(0, 6)
        self._configure_action_table(self.services_table)
        self.services_table.setHorizontalHeaderLabels(
            ["Имя службы", "Отображаемое название", "Категория", "Тип запуска", "Состояние", "Путь запуска"]
        )
        for column, width in enumerate((140, 180, 95, 155, 110)):
            self.services_table.setColumnWidth(column, width)
        self.services_table.horizontalHeader().setStretchLastSection(True)
        self.services_table.setSortingEnabled(True)
        self.services_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.services_table.customContextMenuRequested.connect(self._service_menu_requested)
        self.displayed_service_snapshot = None
        self.service_filter.currentIndexChanged.connect(self._populate_services_table)
        layout.addWidget(self.services_table)
        tabs.addTab(tab, "Службы")
        self._populate_services_table()
        self._add_table_search(tab, self.services_table, range(6), total=lambda: len(
            self.displayed_service_snapshot.entries) if self.displayed_service_snapshot is not None else 0)

    def _populate_services_table(self) -> None:
        snapshot = self.displayed_service_snapshot = self.engine.service_snapshot
        entries = snapshot.entries.values() if snapshot is not None else ()
        selected = self.service_filter.currentData()
        visible = [entry for entry in entries if not selected or selected == entry.category]
        table = self.services_table
        sort = _capture_table_sort_state(table)
        table.setSortingEnabled(False)
        table.setRowCount(0)
        table.setRowCount(len(visible))
        for row, entry in enumerate(visible):
            values = (entry.name, entry.title, SERVICE_CATEGORIES[entry.category], entry.start_label,
                      STATES.get(entry.state, str(entry.state)), entry.command)
            for column, value in enumerate(values):
                cell = QTableWidgetItem(value)
                cell.setToolTip(value)
                cell.setData(Qt.ItemDataRole.UserRole, entry.key)
                table.setItem(row, column, cell)
        _restore_table_sort_state(table, *sort)
        self._refresh_services()

    def _refresh_services(self) -> None:
        snapshot = self.engine.service_snapshot
        if self.displayed_service_snapshot is not snapshot:
            self._populate_services_table()
            return
        if not any(self.engine.settings.get(key, "1") == "1" for key in SERVICE_CATEGORIES):
            text = "Контроль служб выключен"
            if snapshot is not None:
                text += f". Показано: {self.services_table.rowCount()} из {len(snapshot.entries)}"
                if snapshot.errors:
                    text += f". Неполный снимок: {snapshot.errors[0]}"
        elif snapshot is None:
            text = "Ожидание проверки служб"
        else:
            text = f"Показано: {self.services_table.rowCount()} из {len(snapshot.entries)}"
            if snapshot.errors:
                text = f"Неполный снимок. {text} полученных. Ошибка: {snapshot.errors[0]}"
                if not self.engine.service_baseline_ready:
                    text += " Исходный список ещё не создан."
        if self.service_status.text() != text:
            self.service_status.setText(text)

    def _service_menu_requested(self, point) -> None:
        cell = self.services_table.itemAt(point)
        snapshot = self.engine.service_snapshot
        if cell is None or snapshot is None or self.submit_service_work is None or self.service_work_pending:
            return
        entry = snapshot.entries.get(cell.data(Qt.ItemDataRole.UserRole))
        if entry is None:
            return
        position = self.services_table.viewport().mapToGlobal(point)
        self.service_work_pending = True

        def ready(available, error):
            self.service_work_pending = False
            if not self.service_window_alive or not self.isVisible():
                return
            if error:
                _service_error(self, error)
                return
            self._service_menu(entry, available or set()).exec(position)

        self.submit_service_work(lambda: self.engine.service_menu_actions(entry), ready)

    def _service_menu(self, entry: ServiceEntry, available: set[str]) -> QMenu:
        menu = QMenu(self)

        def add(target, action):
            item = target.addAction(SERVICE_ACTIONS[action])
            item.setEnabled(action in available)
            item.triggered.connect(lambda _checked=False, a=action: self._run_service_action(entry, a))

        for action in ("start", "stop", "restart"):
            add(menu, action)
        modes = menu.addMenu("Тип запуска")
        for action in START_MODES:
            add(modes, action)
        modes.setEnabled(any(action in available for action in START_MODES))
        menu.addSeparator()
        for action in ("allow", "deny"):
            add(menu, action)
        menu.addSeparator()
        for action, label in (("folder", "Открыть папку исполняемого файла"),
                              ("copy", "Копировать путь"), ("properties", "Свойства службы")):
            item = menu.addAction(label)
            path = executable_path(entry.command)
            local = len(ntpath.splitdrive(path)[0]) == 2 and path[1:3] == ":\\"
            item.setEnabled(action == "properties" or (bool(path) if action == "copy" else local))
            item.triggered.connect(lambda _checked=False, a=action, text=label: self._service_display_action(entry, a, text))
        return menu

    def _service_display_action(self, entry: ServiceEntry, action: str, label: str) -> None:
        error = ""
        path = executable_path(entry.command)
        try:
            if action == "folder":
                folder = ntpath.dirname(path)
                if not os.path.isdir(folder):
                    raise OSError("Папка исполняемого файла недоступна")
                os.startfile(folder)
            elif action == "copy":
                QApplication.clipboard().setText(path)
            else:
                dialog = QMessageBox(self)
                dialog.setWindowTitle(label)
                dialog.setTextFormat(Qt.TextFormat.PlainText)
                dialog.setText(f"Имя: {entry.name}\nНазвание: {entry.title}\nКатегория: {SERVICE_CATEGORIES[entry.category]}\n"
                               f"Состояние: {STATES.get(entry.state, entry.state)}\nТип запуска: {entry.start_label}\n"
                               f"Учётная запись: {entry.account}\nКоманда: {entry.command}")
                dialog.exec()
        except OSError as exc:
            error = str(exc)
        self.engine.log("SERVICE_ACTION", "service", entry.key, f"{label}: {error or 'выполнено'}", "FAILED" if error else "SUCCESS")
        if error:
            _service_error(self, error)

    def _run_service_action(self, entry: ServiceEntry, action: str) -> None:
        if self.submit_service_work is None or self.service_work_pending:
            return
        confirmed = _confirm_service_action(self, self.engine, entry, action)
        if confirmed is None:
            return
        self.service_work_pending = True

        def completed(result, error):
            self.service_work_pending = False
            if not self.service_window_alive or not self.isVisible():
                return
            self._refresh_services()
            message = error or result
            if message:
                _service_error(self, message)
            elif action in ("allow", "deny") or action in START_MODES:
                self.refresh_decision_lists()

        self.submit_service_work(lambda: self.engine.manage_service(entry, action, system_confirmed=confirmed), completed)

    def refresh_log_table(
        self,
        preserve_view: bool = False,
    ) -> None:
        (
            sorting_enabled,
            sort_column,
            sort_order,
        ) = _capture_table_sort_state(
            self.log_table
        )

        scroll_bar = self.log_table.verticalScrollBar()
        previous_scroll_value = scroll_bar.value()
        previous_at_top = (
            previous_scroll_value
            <= scroll_bar.minimum()
        )
        previous_at_bottom = (
            previous_scroll_value
            >= scroll_bar.maximum()
        )

        self.log_table.setSortingEnabled(False)
        self.log_table.setRowCount(0)

        if not self.paths.log.exists():
            _restore_table_sort_state(
                self.log_table,
                sorting_enabled,
                sort_column,
                sort_order,
            )
            return

        try:
            lines = self.paths.log.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
        except OSError as error:
            QMessageBox.critical(
                self,
                "StartupGuard",
                f"Не удалось прочитать журнал.\n\n{error}",
            )
            _restore_table_sort_state(
                self.log_table,
                sorting_enabled,
                sort_column,
                sort_order,
            )
            return

        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue

            parts = line.split(" | ", 5)

            if len(parts) == 6:
                timestamp, event, item_type, key, detail, status = (
                    parts
                )
            else:
                timestamp = ""
                event = ""
                item_type = ""
                key = ""
                detail = line
                status = ""

            normalised_type = item_type.strip().casefold()

            if normalised_type in ("reg", "registry"):
                item_type = "Registry"
            elif normalised_type == "file":
                item_type = "File"
            elif normalised_type == "folder":
                item_type = "Folder"
            elif normalised_type == "task":
                item_type = "Task"
            elif normalised_type == "gui":
                item_type = "Gui"
            elif normalised_type == "application":
                item_type = "Application"
            elif item_type:
                item_type = item_type.strip().capitalize()

            row = self.log_table.rowCount()
            self.log_table.insertRow(row)

            number_item = QTableWidgetItem()
            number_item.setData(
                Qt.ItemDataRole.EditRole,
                number,
            )
            number_item.setTextAlignment(
                Qt.AlignmentFlag.AlignCenter
            )

            self.log_table.setItem(row, 0, number_item)

            timestamp_item = QTableWidgetItem(timestamp)
            timestamp_item.setTextAlignment(
                Qt.AlignmentFlag.AlignCenter
            )

            self.log_table.setItem(
                row,
                1,
                timestamp_item,
            )

            event_item = QTableWidgetItem(LOG_EVENT_LABELS.get(event, event))
            event_item.setForeground(
                self._log_event_colour(event)
            )

            self.log_table.setItem(
                row,
                2,
                event_item,
            )

            type_colour = self._log_type_colour(
                item_type
            )

            type_item = QTableWidgetItem(ITEM_TYPE_LABELS.get(item_type, item_type))
            type_item.setForeground(type_colour)

            self.log_table.setItem(
                row,
                3,
                type_item,
            )
            self.log_table.setItem(
                row,
                4,
                QTableWidgetItem(key),
            )
            self.log_table.setItem(
                row,
                5,
                QTableWidgetItem(detail),
            )

            status_item = QTableWidgetItem(LOG_STATUS_LABELS.get(status, status))

            if item_type in ("Gui", "Application"):
                status_item.setForeground(type_colour)
            else:
                status_item.setForeground(
                    self._log_event_colour(event)
                )

            self.log_table.setItem(
                row,
                6,
                status_item,
            )

        self.log_table.resizeRowsToContents()

        _restore_table_sort_state(
            self.log_table,
            sorting_enabled,
            sort_column,
            sort_order,
        )

        if self.log_table.rowCount() > 0:
            if preserve_view:
                if previous_at_top:
                    self.log_table.scrollToTop()
                elif previous_at_bottom:
                    self.log_table.scrollToBottom()
                else:
                    scroll_bar.setValue(
                        min(
                            previous_scroll_value,
                            scroll_bar.maximum(),
                        )
                    )
            else:
                self.log_table.scrollToBottom()

    def _cancel_log_delete(self) -> None:
        if self.log_delete_dialog is not None:
            self.log_delete_dialog.reject()

    def delete_log(self) -> None:
        if not self.paths.log.exists():
            QMessageBox.information(
                self,
                "StartupGuard",
                "Журнал уже пуст.",
            )
            self.refresh_log_table()
            return

        dialog = QMessageBox(QMessageBox.Icon.Question, "Удалить журнал", "Удалить весь журнал StartupGuard?",
                             QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, self)
        dialog.setDefaultButton(QMessageBox.StandardButton.No)
        self.log_delete_dialog = dialog
        try:
            selected_button = dialog.exec()
        finally:
            self.log_delete_dialog = None
            dialog.deleteLater()

        if selected_button != QMessageBox.StandardButton.Yes:
            return

        try:
            self.paths.log.unlink()
        except OSError as error:
            QMessageBox.critical(
                self,
                "StartupGuard",
                f"Не удалось удалить журнал.\n\n{error}",
            )
            return

        self.refresh_log_table()

    def copy_log(self) -> None:
        if not self.paths.log.exists():
            QMessageBox.information(
                self,
                "StartupGuard",
                "Журнал пуст: нечего копировать.",
            )
            return

        try:
            log_text = self.paths.log.read_text(
                encoding="utf-8",
                errors="replace",
            )
        except OSError as error:
            QMessageBox.critical(
                self,
                "StartupGuard",
                f"Не удалось прочитать журнал.\n\n{error}",
            )
            return

        if not log_text:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Журнал пуст: нечего копировать.",
            )
            return

        QApplication.clipboard().setText(log_text)

        QMessageBox.information(
            self,
            "StartupGuard",
            "Весь журнал скопирован в буфер обмена.",
        )

    def _position_about_icon(self) -> None:
        if not hasattr(
            self,
            "about_icon_label",
        ):
            return

        if not hasattr(
            self,
            "about_tab",
        ):
            return

        margin = 18

        self.about_icon_label.move(
            self.about_tab.width()
            - self.about_icon_label.width()
            - margin,
            margin,
        )
        self.about_icon_label.raise_()

    def _build_about_tab(self, tabs: QTabWidget) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(14)

        self.about_tab = tab
        self.about_tab.installEventFilter(self)

        self.about_icon_label = QLabel(tab)
        self.about_icon_label.setFixedSize(
            96,
            96,
        )
        self.about_icon_label.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        if self.paths.icon.exists():
            self.about_icon_label.setPixmap(
                QIcon(
                    str(self.paths.icon)
                ).pixmap(
                    96,
                    96,
                )
            )

        self.about_icon_label.show()
        self.about_icon_label.raise_()

        title = QLabel(APP_NAME)
        title.setStyleSheet(
            "font-size: 17pt;"
            "font-weight: bold;"
        )
        layout.addWidget(title)

        QTimer.singleShot(
            0,
            self._position_about_icon,
        )

        information = QLabel(
            f"Версия: {APP_VERSION}<br>"
            f"Дата сборки: {BUILD_DATE}<br>"
            f"Текущая дата: {date.today().isoformat()}"
        )
        information.setTextFormat(Qt.TextFormat.RichText)
        layout.addWidget(information)

        layout.addSpacing(16)

        description_title = QLabel("Описание:")
        description_title.setStyleSheet(
            "font-weight: bold;"
            "font-size: 10pt;"
        )
        layout.addWidget(description_title)

        description = QLabel(APP_DESCRIPTION)
        description.setWordWrap(True)
        layout.addWidget(description)

        layout.addSpacing(14)

        features_title = QLabel("Возможности:")
        features_title.setStyleSheet(
            "font-weight: bold;"
            "font-size: 10pt;"
        )
        layout.addWidget(features_title)

        features = QLabel(
            "• Контроль областей автозагрузки в реальном времени<br>"
            "• Обнаружение файлов, записей реестра и заданий планировщика<br>"
            "• Исходный список для уменьшения числа ложных уведомлений<br>"
            "• Автоматическое удаление запрещённых записей<br>"
            "• Настраиваемые интервалы проверки<br>"
            "• Подробный журнал и отчёты"
        )
        features.setTextFormat(Qt.TextFormat.RichText)
        layout.addWidget(features)

        layout.addStretch()

        author = QLabel(f"Автор оригинала: {APP_AUTHOR} — {APP_COPYRIGHT}")
        layout.addWidget(author)

        github = QLabel(
            f'GitHub: <a href="{APP_GITHUB_URL}">'
            f"{APP_GITHUB_URL}</a>"
        )
        github.setTextFormat(Qt.TextFormat.RichText)
        github.setOpenExternalLinks(True)
        github.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
        )
        layout.addWidget(github)

        license_label = QLabel(f"Лицензия: {APP_LICENSE}")
        layout.addWidget(license_label)

        tabs.addTab(tab, "О программе")

    def _refresh_location_table(self) -> None:
        (
            sorting_enabled,
            sort_column,
            sort_order,
        ) = _capture_table_sort_state(
            self.location_table
        )

        self.location_table.setSortingEnabled(False)
        self.location_table.setRowCount(0)

        for path, enabled in self.folders.items():
            self._add_location_row(path, "Folder", enabled)

        for location, enabled in self.registry_tokens.items():
            self._add_location_row(location, "Registry", enabled)

        self.location_table.resizeRowsToContents()

        _restore_table_sort_state(
            self.location_table,
            sorting_enabled,
            sort_column,
            sort_order,
        )

    def _add_location_row(
        self,
        location: str,
        location_type: str,
        enabled: str,
    ) -> None:
        row = self.location_table.rowCount()
        self.location_table.insertRow(row)

        enabled_item = QTableWidgetItem()
        enabled_item.setFlags(
            Qt.ItemFlag.ItemIsEnabled
            | Qt.ItemFlag.ItemIsSelectable
            | Qt.ItemFlag.ItemIsUserCheckable
        )
        enabled_item.setCheckState(
            Qt.CheckState.Checked
            if enabled == "1"
            else Qt.CheckState.Unchecked
        )

        location_item = QTableWidgetItem(location)
        location_item.setData(Qt.ItemDataRole.UserRole, location)

        type_item = QTableWidgetItem(ITEM_TYPE_LABELS[location_type])
        type_item.setData(Qt.ItemDataRole.UserRole, location_type)
        type_item.setForeground(
            item_type_colour(
                location_type,
                self.location_table.palette(),
            )
        )

        self.location_table.setItem(row, 0, enabled_item)
        self.location_table.setItem(row, 1, location_item)
        self.location_table.setItem(row, 2, type_item)

    def _selected_location_rows(self) -> List[int]:
        return sorted(
            {
                index.row()
                for index in self.location_table.selectionModel().selectedRows()
            }
        )

    def add_folder(self) -> None:
        selected = QFileDialog.getExistingDirectory(
            self,
            "Выберите папку",
            options=QFileDialog.Option.ShowDirsOnly | QFileDialog.Option.DontUseNativeDialog,
        )

        if not selected:
            return

        selected = str(Path(selected))

        if selected in self.folders:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Эта папка уже есть в списке областей контроля.",
            )
            return

        self.folders[selected] = "1"
        self._refresh_location_table()

    def add_registry_path(self) -> None:
        value, accepted = QInputDialog.getText(
            self,
            "Добавить раздел реестра",
            (
                "Введите путь к разделу реестра.\n\n"
                "Примеры:\n"
                "HKCU\\Software\\Vendor\\Product\n"
                "HKEY_LOCAL_MACHINE\\Software\\Vendor\\Product"
            ),
        )

        if not accepted:
            return

        value = value.strip()

        if not value:
            return

        if value.lower().startswith("computer\\"):
            value = value[9:]

        if value in self.registry_tokens:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Этот раздел реестра уже есть в списке областей контроля.",
            )
            return

        upper_value = value.upper()

        valid_prefixes = (
            "HKCU\\",
            "HKLM\\",
            "HKEY_CURRENT_USER\\",
            "HKEY_LOCAL_MACHINE\\",
        )

        if not upper_value.startswith(valid_prefixes):
            QMessageBox.warning(
                self,
                "Неверный путь к разделу реестра",
                (
                    "Путь к разделу реестра должен начинаться с одного из вариантов:\n\n"
                    "HKCU\\\n"
                    "HKLM\\\n"
                    "HKEY_CURRENT_USER\\\n"
                    "HKEY_LOCAL_MACHINE\\"
                ),
            )
            return

        self.registry_tokens[value] = "1"
        self._refresh_location_table()

    def edit_selected_location(self) -> None:
        rows = self._selected_location_rows()

        if len(rows) != 1:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Выберите одну область для изменения.",
            )
            return

        row = rows[0]
        location_item = self.location_table.item(row, 1)
        type_item = self.location_table.item(row, 2)

        if location_item is None or type_item is None:
            return

        old_location = location_item.text()
        location_type = type_item.data(Qt.ItemDataRole.UserRole)

        new_location, accepted = QInputDialog.getText(
            self,
            f"Изменить область контроля: {ITEM_TYPE_LABELS[location_type]}",
            "Расположение:",
            text=old_location,
        )

        if not accepted:
            return

        new_location = new_location.strip()

        if not new_location or new_location == old_location:
            return

        if location_type == "Folder":
            if new_location in self.folders:
                QMessageBox.information(
                    self,
                    "StartupGuard",
                    "That folder is already in the Locations list.",
                )
                return

            enabled = self.folders.pop(old_location, "1")
            self.folders[new_location] = enabled
        else:
            if new_location in self.registry_tokens:
                QMessageBox.information(
                    self,
                    "StartupGuard",
                    "That Registry path is already in the Locations list.",
                )
                return

            enabled = self.registry_tokens.pop(old_location, "1")
            self.registry_tokens[new_location] = enabled

        self._refresh_location_table()

    def toggle_selected_locations(self) -> None:
        rows = self._selected_location_rows()

        if not rows:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Сначала выберите одну или несколько областей контроля.",
            )
            return

        all_checked = all(
            self.location_table.item(row, 0) is not None
            and self.location_table.item(row, 0).checkState()
            == Qt.CheckState.Checked
            for row in rows
        )

        new_state = (
            Qt.CheckState.Unchecked
            if all_checked
            else Qt.CheckState.Checked
        )

        for row in rows:
            enabled_item = self.location_table.item(row, 0)

            if enabled_item is not None:
                enabled_item.setCheckState(new_state)

        self._sync_locations_from_table()

    def request_remove_locations(self) -> None:
        rows = self._selected_location_rows()

        if not rows:
            QMessageBox.information(
                self,
                "StartupGuard",
                "Выберите одну или несколько областей для удаления.",
            )
            return

        pending: List[tuple[str, str]] = []

        for row in rows:
            location_item = self.location_table.item(row, 1)
            type_item = self.location_table.item(row, 2)

            if location_item is None or type_item is None:
                continue

            pending.append(
                (
                    location_item.text(),
                    type_item.data(Qt.ItemDataRole.UserRole),
                )
            )

        if not pending:
            return

        self.pending_location_removals = pending

        if len(pending) == 1:
            location, location_type = pending[0]
            self.location_confirmation_label.setText(
                f"Удалить эту область контроля?\n"
                f"{ITEM_TYPE_LABELS[location_type]}: {location}"
            )
        else:
            self.location_confirmation_label.setText(
                f"Удалить выбранные области контроля "
                f"({len(pending)})?"
            )

        self.location_confirmation.setVisible(True)

    def confirm_remove_locations(self) -> None:
        for location, location_type in self.pending_location_removals:
            if location_type == "Folder":
                self.folders.pop(location, None)
            else:
                self.registry_tokens.pop(location, None)

        self.pending_location_removals = []
        self.location_confirmation.setVisible(False)
        self._refresh_location_table()

    def cancel_remove_locations(self) -> None:
        self.pending_location_removals = []
        self.location_confirmation.setVisible(False)

    def refresh_locations(self) -> None:
        self.folders.clear()
        self.registry_tokens.clear()

        loaded_folders, loaded_registry = self.store.load_locations()

        self.folders.update(loaded_folders)
        self.registry_tokens.update(loaded_registry)

        self.cancel_remove_locations()
        self._refresh_location_table()

    def show_locations_context_menu(self, position) -> None:
        clicked_index = self.location_table.indexAt(position)

        self._prepare_action_context_selection(
            self.location_table,
            clicked_index,
        )

        menu = QMenu(self)

        edit_action = menu.addAction("Изменить")
        remove_action = menu.addAction("Удалить")
        menu.addSeparator()

        refresh_action = menu.addAction("Обновить")
        menu.addSeparator()

        add_folder_action = menu.addAction("Добавить папку")
        add_registry_action = menu.addAction("Добавить раздел реестра")
        menu.addSeparator()

        go_to_action = menu.addAction("Перейти…")

        edit_action.setEnabled(clicked_index.isValid())
        remove_action.setEnabled(clicked_index.isValid())
        go_to_action.setEnabled(clicked_index.isValid())

        selected_action = menu.exec(
            self.location_table.viewport().mapToGlobal(position)
        )

        if selected_action == edit_action:
            if not clicked_index.isValid():
                return

            self.location_table.clearSelection()
            self.location_table.selectRow(clicked_index.row())
            self.location_table.setCurrentCell(
                clicked_index.row(),
                clicked_index.column(),
            )
            self.edit_selected_location()

        elif selected_action == remove_action:
            if not clicked_index.isValid():
                return

            self.request_remove_locations()

        elif selected_action == refresh_action:
            self.refresh_locations()

        elif selected_action == add_folder_action:
            self.add_folder()

        elif selected_action == add_registry_action:
            self.add_registry_path()

        elif selected_action == go_to_action:
            if not clicked_index.isValid():
                return

            row = clicked_index.row()
            location_item = self.location_table.item(row, 1)
            type_item = self.location_table.item(row, 2)

            if location_item is None or type_item is None:
                return

            if type_item.data(Qt.ItemDataRole.UserRole) == "Folder":
                self._open_file_location(
                    location_item.text(),
                    folder_only=True,
                )
            elif type_item.data(Qt.ItemDataRole.UserRole) == "Registry":
                self._open_registry_location(
                    location_item.text()
                )

    def _sync_locations_from_table(self) -> None:
        folders: Dict[str, str] = {}
        registry: Dict[str, str] = {}

        for row in range(self.location_table.rowCount()):
            enabled_item = self.location_table.item(row, 0)
            location_item = self.location_table.item(row, 1)
            type_item = self.location_table.item(row, 2)

            if (
                enabled_item is None
                or location_item is None
                or type_item is None
            ):
                continue

            enabled = (
                "1"
                if enabled_item.checkState() == Qt.CheckState.Checked
                else "0"
            )

            location = location_item.text()
            location_type = type_item.data(Qt.ItemDataRole.UserRole)

            if location_type == "Folder":
                folders[location] = enabled
            else:
                registry[location] = enabled

        self.folders.clear()
        self.folders.update(folders)

        self.registry_tokens.clear()
        self.registry_tokens.update(registry)

    def open_app_folder(self) -> None:
        os.startfile(self.paths.app)  # type: ignore[attr-defined]

    def set_monitoring_paused(
        self,
        paused: bool,
    ) -> None:
        self.monitoring_button.setText(
            "Возобновить контроль"
            if paused
            else "Приостановить контроль"
        )
        self.monitoring_status_label.setVisible(
            paused
        )

    def _create_path_information_panel(
        self,
    ) -> QLabel:
        information = QLabel()
        information.setWordWrap(True)
        information.setMinimumHeight(48)

        information_is_dark = (
            self.palette()
            .color(QPalette.ColorRole.Window)
            .lightness()
            < 128
        )

        if information_is_dark:
            information.setStyleSheet(
                "QLabel {"
                "background-color: #211E17;"
                "border: 1px solid #fff8d5;"
                "border-radius: 6px;"
                "color: #fff8d5;"
                "font-weight: bold;"
                "padding: 8px;"
                "}"
            )
        else:
            information.setStyleSheet(
                "QLabel {"
                "background-color: #fff8d5;"
                "border: 1px solid #e4d58a;"
                "border-radius: 6px;"
                "color: #766700;"
                "font-weight: bold;"
                "padding: 8px;"
                "}"
            )

        information.setText(
            "Расположение / путь:"
        )

        return information

    def _create_confirmation_panel(
        self,
        confirm_callback: Callable[[], None],
        cancel_callback: Callable[[], None],
    ) -> tuple[QWidget, QLabel]:
        panel = QWidget()
        confirmation_layout = QHBoxLayout(panel)
        confirmation_layout.setContentsMargins(8, 6, 8, 6)

        confirmation_is_dark = (
            self.palette()
            .color(QPalette.ColorRole.Window)
            .lightness()
            < 128
        )

        panel.setObjectName(
            "removeConfirmationPanel"
        )

        if confirmation_is_dark:
            panel.setStyleSheet(
                "QWidget#removeConfirmationPanel {"
                "background-color: #2D0B0B;"
                "border: 1px solid #f7dada;"
                "border-radius: 6px;"
                "}"
                "QWidget#removeConfirmationPanel QLabel {"
                "border: none;"
                "background: transparent;"
                "font-weight: bold;"
                "color: #f7dada;"
                "}"
            )
        else:
            panel.setStyleSheet(
                "QWidget#removeConfirmationPanel {"
                "background-color: #f7dada;"
                "border: 1px solid #d9a7a7;"
                "border-radius: 6px;"
                "}"
                "QWidget#removeConfirmationPanel QLabel {"
                "border: none;"
                "background: transparent;"
                "font-weight: bold;"
                "color: #8b2424;"
                "}"
            )

        label = QLabel()
        label.setWordWrap(True)
        confirmation_layout.addWidget(label, 1)

        confirm_button = QPushButton("ОК")
        confirm_button.clicked.connect(confirm_callback)
        confirmation_layout.addWidget(confirm_button)

        cancel_button = QPushButton("Отмена")
        cancel_button.clicked.connect(cancel_callback)
        confirmation_layout.addWidget(cancel_button)

        panel.setVisible(False)

        return panel, label

    def apply_changes(self) -> None:
        validated_values: Dict[str, int] = {}

        for (
            key,
            _label_text,
            label,
            _default,
            minimum,
            maximum,
            _description_text,
        ) in NUMERIC_OPTIONS:
            edit = self.option_edits[key]
            text = edit.text().strip()

            if (
                not text
                or not edit.hasAcceptableInput()
            ):
                QMessageBox.warning(
                    self,
                    "Недопустимая настройка",
                    (
                        f"«{label}»: введите целое число "
                        f"от {minimum} до {maximum}."
                    ),
                )
                edit.setFocus()
                edit.selectAll()
                return

            try:
                value = int(text)
            except ValueError:
                QMessageBox.warning(
                    self,
                    "Недопустимая настройка",
                    (
                        f"«{label}»: введите целое число "
                        f"от {minimum} до {maximum}."
                    ),
                )
                edit.setFocus()
                edit.selectAll()
                return

            if not minimum <= value <= maximum:
                QMessageBox.warning(
                    self,
                    "Недопустимая настройка",
                    (
                        f"«{label}»: введите целое число "
                        f"от {minimum} до {maximum}."
                    ),
                )
                edit.setFocus()
                edit.selectAll()
                return

            validated_values[key] = value

        width = validated_values[
            "ReviewWindowWidth"
        ]
        height = validated_values[
            "ReviewWindowHeight"
        ]

        selected_theme = "System"

        for theme_name, button in (
            self.theme_buttons.items()
        ):
            if button.isChecked():
                selected_theme = theme_name
                break

        updated = {
            **self._interval_settings(),
            "ReviewWindowWidth": str(width),
            "ReviewWindowHeight": str(height),
            "ShowReview": "1",
            "Theme": selected_theme,
        }

        for key, check in self.option_checks.items():
            updated[key] = (
                "1"
                if check.isChecked()
                else "0"
            )

        self._sync_locations_from_table()

        self.store.save_settings(updated)
        self.store.save_locations(
            self.folders,
            self.registry_tokens,
        )
        self.engine.log(
            "SETTINGS",
            "gui",
            "apply",
            "settings_applied",
            "SUCCESS",
        )
        self.engine.reload_all(
            create_baselines=False
        )

        application = QApplication.instance()

        if isinstance(application, QApplication):
            apply_theme(
                application,
                selected_theme,
            )

        self.on_saved()
        self.accept()


class ApplicationUI:
    def __init__(
        self,
        engine: MonitorEngine,
        store: ConfigStore,
        paths: Paths,
        on_toggle_monitoring: Callable[[], None],
        is_monitoring_paused: Callable[[], bool],
        submit_service_work=None,
        wake_worker=lambda: None,
        *,
        defer_reviews=False,
        on_pending_changed=lambda count, notify=False: None,
    ) -> None:
        self.engine = engine
        self.store = store
        self.paths = paths
        self.on_toggle_monitoring = on_toggle_monitoring
        self.is_monitoring_paused = is_monitoring_paused
        self.submit_service_work = submit_service_work
        self.wake_worker = wake_worker
        self.defer_reviews = defer_reviews
        self.on_pending_changed = on_pending_changed
        self.review_open = False
        self.settings_window: Optional[SettingsWindow] = None
        self.pending_reviews: List[List[ReviewItem]] = []
        self.current_review: Optional[ReviewDialog] = None
        self.recently_handled_keys: set[str] = set()

    def enqueue_review(self, items: object) -> None:
        if not isinstance(items, list) or not items:
            return

        if self.defer_reviews:
            # Keep the latest observed configuration while waiting for the user.
            incoming = {item.key: item for item in items if isinstance(item, ReviewItem)}
            for group in self.pending_reviews:
                for index, item in enumerate(group):
                    replacement = incoming.get(item.key)
                    if replacement is not None and (replacement.item_hash, replacement.file_content_hash) != (
                        item.item_hash, item.file_content_hash
                    ):
                        group[index] = replacement

        existing_keys = set(self.recently_handled_keys)

        if self.current_review is not None:
            existing_keys.update(item.key for item in self.current_review.items)

        for pending_group in self.pending_reviews:
            existing_keys.update(item.key for item in pending_group)

        new_items = [
            item
            for item in items
            if isinstance(item, ReviewItem) and item.key not in existing_keys
        ]

        if not new_items:
            return

        self.pending_reviews.append(new_items)
        if self.defer_reviews:
            self._update_pending_count(notify=True)
        else:
            self._show_next_review()

    def _update_pending_count(self, *, notify=False) -> None:
        if self.defer_reviews:
            self.on_pending_changed(sum(map(len, self.pending_reviews)), notify)

    def open_pending_reviews(self) -> None:
        if self.current_review is not None:
            self.current_review.raise_()
            self.current_review.activateWindow()
            return
        if self.defer_reviews and self.pending_reviews:
            self.pending_reviews[:] = [[item for group in self.pending_reviews for item in group]]
        self._show_next_review()

    def _show_next_review(self) -> None:
        if self.review_open or not self.pending_reviews:
            return

        items = self.pending_reviews.pop(0)
        self._update_pending_count()

        items = [
            item
            for item in items
            if item.key not in self.recently_handled_keys
        ]

        if not items:
            self._show_next_review()
            return

        self.review_open = True
        width = int(self.engine.settings.get("ReviewWindowWidth", "700"))
        height = int(self.engine.settings.get("ReviewWindowHeight", "450"))
        self.current_review = ReviewDialog(items, self._apply_review, self._cancel_review, width, height)
        self.current_review.show()
        self.current_review.raise_()
        self.current_review.activateWindow()

    def _apply_review(self, items: List[ReviewItem]) -> None:
        handled_keys = {item.key for item in items}
        self.recently_handled_keys.update(handled_keys)

        self.pending_reviews = [
            [
                pending_item
                for pending_item in pending_group
                if pending_item.key not in handled_keys
            ]
            for pending_group in self.pending_reviews
        ]
        self.pending_reviews = [
            pending_group
            for pending_group in self.pending_reviews
            if pending_group
        ]

        confirmed = frozenset(
            (item.key, item.item_hash)
            for item in items
            if not item.allowed and item.item_type == "task" and is_system_task(item.key)
            and _confirm_system_task(self.current_review, item)
        )
        snapshot = self.engine.service_snapshot
        service_items, service_confirmations, cancelled = [], {}, []
        for item in items:
            if item.item_type != "service":
                continue
            if item.informational:
                cancelled.append(item)
                continue
            entry = snapshot.entries.get(item.key) if snapshot is not None else None
            if entry is None or entry.fingerprint != item.item_hash:
                service_items.append(item)
                continue
            action = "allow" if item.allowed else "deny"
            system = _confirm_service_action(self.current_review, self.engine, entry, action)
            if system is None:
                cancelled.append(item)
            else:
                service_items.append(item)
                service_confirmations[item.key, item.item_hash] = system
        if cancelled:
            self.engine.cancel_review(cancelled)
        if service_items and self.submit_service_work is not None:
            def work():
                errors = []
                self.engine.commit_review(service_items, confirmed_services=service_confirmations, service_errors=errors)
                return "\n".join(errors)

            def completed(result, error):
                window = self.settings_window
                if window is not None and window.isVisible():
                    window.refresh_decision_lists()
                if error or result:
                    _service_error(window, error or result)

            self.submit_service_work(work, completed)
        other_items = [item for item in items if item.item_type != "service"]
        changed = self.engine.commit_review(other_items, confirmed_system_tasks=confirmed,
                                            defer_review=self.defer_reviews) if other_items else []
        if self.settings_window is not None and self.settings_window.isVisible():
            self.settings_window.refresh_decision_lists()

        self.review_open = False
        self.current_review = None

        if changed:
            self.recently_handled_keys.difference_update(item.key for item in changed)
            self.pending_reviews.insert(0, changed)
            if not self.defer_reviews:
                QTimer.singleShot(0, self._show_next_review)
        self._update_pending_count(notify=bool(changed))

        for key in handled_keys:
            QTimer.singleShot(
                5000,
                lambda handled_key=key: self.recently_handled_keys.discard(handled_key),
            )

    def _cancel_review(self, items: List[ReviewItem]) -> None:
        handled_keys = {item.key for item in items}
        self.recently_handled_keys.update(handled_keys)

        self.pending_reviews = [
            [
                pending_item
                for pending_item in pending_group
                if pending_item.key not in handled_keys
            ]
            for pending_group in self.pending_reviews
        ]
        self.pending_reviews = [
            pending_group
            for pending_group in self.pending_reviews
            if pending_group
        ]

        self.engine.cancel_review(items)
        self._update_pending_count()
        self.review_open = False
        self.current_review = None

        for key in handled_keys:
            QTimer.singleShot(
                5000,
                lambda handled_key=key: self.recently_handled_keys.discard(handled_key),
            )

    def show_settings(self) -> None:
        if (
            self.settings_window is not None
            and self.settings_window.isVisible()
        ):
            self.settings_window.refresh_logon_task()
            self.settings_window.set_monitoring_paused(
                self.is_monitoring_paused()
            )
            self.settings_window.raise_()
            self.settings_window.activateWindow()
            return

        self.settings_window = SettingsWindow(
            self.engine,
            self.store,
            self.paths,
            self._settings_saved,
            self.on_toggle_monitoring,
            self.is_monitoring_paused,
            self.submit_service_work,
        )
        self.settings_window.destroyed.connect(
            self._settings_window_destroyed
        )
        self.settings_window.show()
        self.settings_window.raise_()
        self.settings_window.activateWindow()

    def _settings_window_destroyed(
        self,
        _object=None,
    ) -> None:
        self.settings_window = None

    def set_monitoring_paused(
        self,
        paused: bool,
    ) -> None:
        if (
            self.settings_window is not None
            and self.settings_window.isVisible()
        ):
            self.settings_window.set_monitoring_paused(
                paused
            )

    def _settings_saved(self) -> None:
        self.wake_worker()
