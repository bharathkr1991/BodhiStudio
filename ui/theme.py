# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 bharathkr1991
#
# Bodhi Studio is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Bodhi Studio is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

MODERN_DARK_QSS = """
/* === Base Surfaces === */
QMainWindow, QWidget {
    background-color: #1e1e1e;
    color: #cccccc;
    font-family: 'Segoe UI', system-ui, sans-serif;
    font-size: 13px;
}

/* === Menu Bar & Menus === */
QMenuBar {
    background-color: #2c2c2c;
    color: #cccccc;
    border-bottom: 1px solid #191919;
    padding: 2px 4px;
}
QMenuBar::item {
    background: transparent;
    padding: 4px 10px;
    border-radius: 4px;
}
QMenuBar::item:selected {
    background-color: #3d3d3d;
    color: #ffffff;
}
QMenu {
    background-color: #252526;
    color: #cccccc;
    border: 1px solid #454545;
    padding: 4px;
}
QMenu::item {
    padding: 6px 24px 6px 12px;
    border-radius: 3px;
}
QMenu::item:selected {
    background-color: #094771;
    color: #ffffff;
}
QMenu::separator {
    height: 1px;
    background: #3c3c3c;
    margin: 4px 8px;
}

/* === Default Interactive Buttons === */
QPushButton, QToolButton {
    background-color: #333337;
    color: #e0e0e0;
    border: 1px solid #454545;
    border-radius: 4px;
    padding: 5px 11px;
    font-size: 12px;
}
QPushButton:hover, QToolButton:hover {
    background-color: #424247;
    border-color: #606066;
    color: #ffffff;
}
QPushButton:pressed, QToolButton:pressed {
    background-color: #264f78;
    border-color: #007acc;
    color: #ffffff;
    padding-top: 6px;
    padding-bottom: 4px;
}
QPushButton:disabled, QToolButton:disabled {
    background-color: #2a2a2d;
    border-color: #333336;
    color: #666666;
}

/* === Semantic Button Variants === */
QPushButton[variant="primary"] {
    background-color: #0e639c;
    border: 1px solid #1177bb;
    color: #ffffff;
    font-weight: bold;
}
QPushButton[variant="primary"]:hover {
    background-color: #1177bb;
    border-color: #3794ff;
}
QPushButton[variant="primary"]:pressed {
    background-color: #094771;
    border-color: #0e639c;
}
QPushButton[variant="primary"]:disabled {
    background-color: #2d3740;
    border-color: #36414a;
    color: #6e7b85;
}

QPushButton[variant="danger"] {
    background-color: #9e2a1c;
    border: 1px solid #be3625;
    color: #ffffff;
    font-weight: bold;
}
QPushButton[variant="danger"]:hover {
    background-color: #c43624;
    border-color: #f14c4c;
}
QPushButton[variant="danger"]:pressed {
    background-color: #781f14;
}
QPushButton[variant="danger"]:disabled {
    background-color: #2f2a2a;
    border-color: #3b3333;
    color: #6b6060;
}

QPushButton[variant="success"] {
    background-color: #238636;
    border: 1px solid #2ea043;
    color: #ffffff;
    font-weight: bold;
}
QPushButton[variant="success"]:hover {
    background-color: #2ea043;
    border-color: #3fb950;
}
QPushButton[variant="success"]:pressed {
    background-color: #196127;
}

QPushButton[variant="ghost"], QToolButton[variant="ghost"] {
    background-color: transparent;
    border: 1px solid transparent;
    color: #cccccc;
    padding: 3px 7px;
}
QPushButton[variant="ghost"]:hover, QToolButton[variant="ghost"]:hover {
    background-color: #37373d;
    border-color: #4a4a52;
    color: #ffffff;
}
QPushButton[variant="ghost"]:pressed, QToolButton[variant="ghost"]:pressed {
    background-color: #094771;
    border-color: #007acc;
}

/* === Activity Bar Buttons === */
QPushButton[variant="activity"] {
    background-color: transparent;
    border: none;
    border-left: 2px solid transparent;
    border-radius: 0px;
    color: #858585;
    font-size: 16px;
}
QPushButton[variant="activity"]:hover {
    background-color: #2a2d2e;
    color: #ffffff;
}
QPushButton[variant="activity"]:pressed {
    background-color: #37373d;
}
QPushButton[variant="activity"]:checked {
    color: #ffffff;
    border-left: 2px solid #007acc;
    background-color: #252526;
}

/* === Inputs, Combos & SpinBoxes === */
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {
    background-color: #252526;
    color: #e0e0e0;
    border: 1px solid #3c3c3c;
    border-radius: 4px;
    padding: 4px 8px;
    selection-background-color: #264f78;
    selection-color: #ffffff;
}
QLineEdit:hover, QTextEdit:hover, QComboBox:hover, QSpinBox:hover, QDoubleSpinBox:hover {
    border-color: #5a5a62;
}
QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {
    border-color: #007acc;
}
QComboBox::drop-down {
    border: none;
    width: 22px;
}
QComboBox QAbstractItemView {
    background-color: #252526;
    color: #e0e0e0;
    border: 1px solid #454545;
    selection-background-color: #094771;
    selection-color: #ffffff;
}

/* === Checkboxes === */
QCheckBox {
    color: #dcdcaa;
    spacing: 6px;
    font-size: 12px;
}
QCheckBox:hover {
    color: #ffffff;
}
QCheckBox::indicator {
    width: 14px;
    height: 14px;
    border-radius: 3px;
    border: 1px solid #555555;
    background-color: #252526;
}
QCheckBox::indicator:hover {
    border-color: #007acc;
}
QCheckBox::indicator:checked {
    background-color: #0e639c;
    border-color: #3794ff;
}

/* === Tabs & Splitters === */
QTabWidget::pane {
    border: none;
}
QTabBar::tab {
    background: #2d2d2d;
    color: #969696;
    padding: 6px 14px;
    border-right: 1px solid #252526;
    border-top: 2px solid transparent;
}
QTabBar::tab:hover {
    background: #323234;
    color: #e0e0e0;
}
QTabBar::tab:selected {
    background: #1e1e1e;
    color: #ffffff;
    border-top: 2px solid #007acc;
}
QSplitter::handle {
    background-color: #2b2b2b;
}
QSplitter::handle:hover {
    background-color: #007acc;
}

/* === TreeView === */
QTreeView {
    background-color: #252526;
    border: none;
    color: #cccccc;
    outline: none;
}
QTreeView::item {
    padding: 3px 4px;
    border-radius: 3px;
}
QTreeView::item:hover {
    background-color: #2a2d2e;
    color: #ffffff;
}
QTreeView::item:selected {
    background-color: #094771;
    color: #ffffff;
}

/* === Slim Modern Scrollbars === */
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: #424245;
    min-height: 24px;
    border-radius: 5px;
}
QScrollBar::handle:vertical:hover {
    background: #5a5a60;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 0px;
}
QScrollBar::handle:horizontal {
    background: #424245;
    min-width: 24px;
    border-radius: 5px;
}
QScrollBar::handle:horizontal:hover {
    background: #5a5a60;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
"""


def apply_modern_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.Window, QColor(30, 30, 30))
    palette.setColor(QPalette.WindowText, QColor(212, 212, 212))
    palette.setColor(QPalette.Base, QColor(37, 37, 38))
    palette.setColor(QPalette.AlternateBase, QColor(45, 45, 48))
    palette.setColor(QPalette.Text, QColor(212, 212, 212))
    palette.setColor(QPalette.Button, QColor(51, 51, 55))
    palette.setColor(QPalette.ButtonText, QColor(224, 224, 224))
    palette.setColor(QPalette.Highlight, QColor(38, 79, 120))
    palette.setColor(QPalette.HighlightedText, QColor(255, 255, 255))
    app.setPalette(palette)
    app.setFont(QFont("Segoe UI", 10))
    app.setStyleSheet(MODERN_DARK_QSS)
