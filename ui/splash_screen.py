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

"""
ui/splash_screen.py
===================
Animated loading splash screen shown after a successful login.

The splash is frameless, centred on screen, and shows:
  - Bodhi Studio branding
  - A "Welcome, <name>" greeting
  - A progress bar that advances through labelled loading stages
  - A rotating spinner indicator

It emits loadingComplete() when all stages are done and auto-closes.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)


_STAGES = [
    (5,   "Initialising application core…"),
    (18,  "Loading workspace settings…"),
    (32,  "Preparing code editor…"),
    (48,  "Connecting to AI provider…"),
    (62,  "Loading tool definitions…"),
    (75,  "Initialising agent session…"),
    (88,  "Applying theme…"),
    (96,  "Almost ready…"),
    (100, "Welcome to Bodhi Studio!"),
]

_STAGE_INTERVAL_MS = 280   # time between stage advances
_CLOSE_DELAY_MS    = 600   # pause at 100 % before closing


class _Spinner(QWidget):
    """Lightweight rotating arc drawn with QPainter — no GIF required."""

    def __init__(self, size: int = 32, parent=None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self._angle = 0
        self._timer = QTimer(self)
        self._timer.setInterval(30)
        self._timer.timeout.connect(self._rotate)
        self._timer.start()

    def _rotate(self) -> None:
        self._angle = (self._angle + 12) % 360
        self.update()

    def stop(self) -> None:
        self._timer.stop()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        pen = QPen(QColor("#007acc"), 3, Qt.SolidLine, Qt.RoundCap)
        p.setPen(pen)
        margin = 4
        rect = self.rect().adjusted(margin, margin, -margin, -margin)
        p.drawArc(rect, self._angle * 16, 270 * 16)

        # Faded trail
        pen2 = QPen(QColor("#1e3a52"), 3, Qt.SolidLine, Qt.RoundCap)
        p.setPen(pen2)
        p.drawArc(rect, (self._angle + 270) * 16, 90 * 16)
        p.end()


class SplashScreen(QWidget):
    """Frameless splash / loading screen.  Emits loadingComplete when done."""

    loadingComplete = Signal()

    def __init__(self, display_name: str = "", parent=None) -> None:
        super().__init__(parent)
        self._display_name = display_name or "there"
        self._stage_index  = 0

        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.SplashScreen)
        self.setAttribute(Qt.WA_TranslucentBackground, False)
        self.setFixedSize(500, 320)
        self.setStyleSheet("""
            QWidget {
                background-color: #12121a;
                border: 1px solid #252550;
                border-radius: 10px;
            }
        """)

        self._build_ui()
        self._center_on_screen()

        self._stage_timer = QTimer(self)
        self._stage_timer.setInterval(_STAGE_INTERVAL_MS)
        self._stage_timer.timeout.connect(self._advance_stage)
        self._stage_timer.start()

    # ── UI ────────────────────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(50, 36, 50, 32)
        layout.setSpacing(0)

        # Top colour bar
        bar = QWidget()
        bar.setFixedHeight(4)
        bar.setStyleSheet(
            "background: qlineargradient(x1:0,y1:0,x2:1,y2:0,"
            "stop:0 #007acc, stop:0.5 #0e639c, stop:1 #094771);"
            "border-radius: 2px;"
        )
        layout.addWidget(bar)
        layout.addSpacing(28)

        # Logo + title row
        logo = QLabel("✦  Bodhi Studio")
        logo.setAlignment(Qt.AlignCenter)
        logo.setStyleSheet(
            "color: #007acc; font-size: 26px; font-weight: bold; border: none;"
        )
        layout.addWidget(logo)

        layout.addSpacing(10)

        # Welcome label
        self.welcome_lbl = QLabel(f"Welcome, {self._display_name}")
        self.welcome_lbl.setAlignment(Qt.AlignCenter)
        self.welcome_lbl.setStyleSheet(
            "color: #cccccc; font-size: 14px; border: none;"
        )
        layout.addWidget(self.welcome_lbl)

        layout.addSpacing(32)

        # Spinner + status row
        from PySide6.QtWidgets import QHBoxLayout
        spin_row = QHBoxLayout()
        spin_row.setSpacing(10)
        spin_row.setAlignment(Qt.AlignCenter)

        self._spinner = _Spinner(size=24)
        spin_row.addWidget(self._spinner)

        self.status_lbl = QLabel(_STAGES[0][1])
        self.status_lbl.setStyleSheet(
            "color: #858585; font-size: 12px; border: none;"
        )
        spin_row.addWidget(self.status_lbl)
        layout.addLayout(spin_row)

        layout.addSpacing(16)

        # Progress bar
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.setStyleSheet("""
            QProgressBar {
                background-color: #1e1e2e;
                border: none;
                border-radius: 2px;
            }
            QProgressBar::chunk {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #007acc, stop:1 #0e639c);
                border-radius: 2px;
            }
        """)
        layout.addWidget(self.progress)

        layout.addStretch()

        # Footer
        footer = QLabel("Preparing your workspace…")
        footer.setAlignment(Qt.AlignCenter)
        footer.setStyleSheet("color: #3c3c3c; font-size: 10px; border: none;")
        layout.addWidget(footer)

    # ── Stage advancement ─────────────────────────────────────────────────────

    def _advance_stage(self) -> None:
        if self._stage_index >= len(_STAGES):
            return

        pct, label = _STAGES[self._stage_index]
        self.progress.setValue(pct)
        self.status_lbl.setText(label)
        self._stage_index += 1

        if pct >= 100:
            self._stage_timer.stop()
            self._spinner.stop()
            QTimer.singleShot(_CLOSE_DELAY_MS, self._finish)

    def _finish(self) -> None:
        self.loadingComplete.emit()
        self.close()

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _center_on_screen(self) -> None:
        from PySide6.QtWidgets import QApplication
        screen = QApplication.primaryScreen()
        if screen:
            geom = screen.availableGeometry()
            self.move(
                geom.center().x() - self.width() // 2,
                geom.center().y() - self.height() // 2,
            )
