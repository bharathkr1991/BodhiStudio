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
ui/login_window.py
==================
Login dialog for Bodhi Studio.

Shows a centred dark login form. On success it emits loginSucceeded(display_name).
Failed-login lockouts and exponential backoff are persisted by auth.user_store
so restarting the application does not bypass an active lockout.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from auth.user_store import authenticate, check_login_lockout


class LoginWindow(QDialog):
    """Modal login dialog. Emits loginSucceeded(display_name) on success."""

    loginSucceeded = Signal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Bodhi Studio — Sign In")
        self.setFixedSize(420, 395)
        self.setWindowFlags(Qt.Dialog | Qt.FramelessWindowHint)
        self.setModal(True)

        self._locked = False
        self._authenticating = False
        self._shaking = False
        self._shake_orig_x = 0

        self._lock_timer = QTimer(self)
        self._lock_timer.setSingleShot(True)
        self._lock_timer.timeout.connect(self._unlock)

        self._countdown_timer = QTimer(self)
        self._countdown_timer.setInterval(1000)
        self._countdown_timer.timeout.connect(self._tick_countdown)
        self._remaining = 0

        self._build_ui()

        # Enforce any global lockout persisted from a previous app session
        existing_lock = check_login_lockout("")
        if existing_lock > 0:
            self._start_lockout(existing_lock)

    # ── UI construction ───────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self.setStyleSheet("""
            QDialog {
                background-color: #1a1a1c;
                border: 1px solid #3c3c3c;
                border-radius: 10px;
            }
        """)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Top colour bar
        bar = QWidget()
        bar.setFixedHeight(6)
        bar.setStyleSheet(
            "background: qlineargradient(x1:0, y1:0, x2:1, y2:0, "
            "stop:0 #007acc, stop:0.5 #0e639c, stop:1 #094771);"
        )
        root.addWidget(bar)

        # Subtle top-right close button for frameless dialog
        close_row = QHBoxLayout()
        close_row.setContentsMargins(0, 6, 8, 0)
        close_row.addStretch()
        close_btn = QToolButton()
        close_btn.setText("✕")
        close_btn.setToolTip("Close (Esc)")
        close_btn.setStyleSheet("""
            QToolButton {
                background: transparent;
                color: #858585;
                border: none;
                font-size: 13px;
                padding: 2px 6px;
            }
            QToolButton:hover { color: #ffffff; background: #9e2a1c; border-radius: 3px; }
        """)
        close_btn.clicked.connect(self.reject)
        close_row.addWidget(close_btn)
        root.addLayout(close_row)

        # Inner content
        inner = QVBoxLayout()
        inner.setContentsMargins(40, 8, 40, 30)
        inner.setSpacing(0)

        logo_lbl = QLabel("✦")
        logo_lbl.setAlignment(Qt.AlignCenter)
        logo_lbl.setStyleSheet("color: #007acc; font-size: 36px; margin-bottom: 2px;")
        inner.addWidget(logo_lbl)

        title_lbl = QLabel("Bodhi Studio")
        title_lbl.setAlignment(Qt.AlignCenter)
        title_lbl.setStyleSheet(
            "color: #ffffff; font-size: 22px; font-weight: bold; margin-bottom: 4px;"
        )
        inner.addWidget(title_lbl)

        sub_lbl = QLabel("Sign in to continue")
        sub_lbl.setAlignment(Qt.AlignCenter)
        sub_lbl.setStyleSheet("color: #858585; font-size: 12px; margin-bottom: 24px;")
        inner.addWidget(sub_lbl)

        user_lbl = QLabel("Username")
        user_lbl.setStyleSheet("color: #9cdcfe; font-size: 11px; font-weight: bold; margin-bottom: 4px;")
        inner.addWidget(user_lbl)

        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Enter your username")
        self.username_input.setMaxLength(64)
        self.username_input.setFixedHeight(38)
        self.username_input.setStyleSheet(self._field_style())
        self.username_input.returnPressed.connect(self._on_login)
        inner.addWidget(self.username_input)

        inner.addSpacing(14)

        pass_lbl = QLabel("Password")
        pass_lbl.setStyleSheet("color: #9cdcfe; font-size: 11px; font-weight: bold; margin-bottom: 4px;")
        inner.addWidget(pass_lbl)

        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Enter your password")
        self.password_input.setMaxLength(256)
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setFixedHeight(38)
        self.password_input.setStyleSheet(self._field_style())
        self.password_input.returnPressed.connect(self._on_login)
        inner.addWidget(self.password_input)

        inner.addSpacing(22)

        self.login_btn = QPushButton("Sign In")
        self.login_btn.setFixedHeight(42)
        self.login_btn.setCursor(Qt.PointingHandCursor)
        self.login_btn.setStyleSheet("""
            QPushButton {
                background-color: #0e639c;
                color: #ffffff;
                border: none;
                border-radius: 5px;
                font-size: 14px;
                font-weight: bold;
            }
            QPushButton:hover  { background-color: #1177bb; }
            QPushButton:pressed{ background-color: #094771; }
            QPushButton:disabled {
                background-color: #2d3740;
                color: #6e7b85;
            }
        """)
        self.login_btn.clicked.connect(self._on_login)
        inner.addWidget(self.login_btn)

        inner.addSpacing(12)

        self.status_lbl = QLabel("")
        self.status_lbl.setTextFormat(Qt.PlainText)
        self.status_lbl.setAlignment(Qt.AlignCenter)
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setStyleSheet("color: #f44747; font-size: 12px;")
        self.status_lbl.setFixedHeight(44)
        inner.addWidget(self.status_lbl)

        inner.addStretch()

        ver_lbl = QLabel("Bodhi Studio  •  Sign In")
        ver_lbl.setAlignment(Qt.AlignCenter)
        ver_lbl.setStyleSheet("color: #3c3c3c; font-size: 10px;")
        inner.addWidget(ver_lbl)

        root.addLayout(inner)

    @staticmethod
    def _field_style() -> str:
        return """
            QLineEdit {
                background-color: #252526;
                color: #e0e0e0;
                border: 1px solid #3c3c3c;
                border-radius: 5px;
                padding: 4px 10px;
                font-size: 13px;
            }
            QLineEdit:focus {
                border-color: #007acc;
            }
        """

    # ── Window drag (frameless) ───────────────────────────────────────────────

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()

    def mouseMoveEvent(self, event) -> None:
        if event.buttons() & Qt.LeftButton and hasattr(self, "_drag_pos"):
            self.move(event.globalPosition().toPoint() - self._drag_pos)

    def closeEvent(self, event) -> None:
        self._lock_timer.stop()
        self._countdown_timer.stop()
        super().closeEvent(event)

    def reject(self) -> None:
        self._lock_timer.stop()
        self._countdown_timer.stop()
        self.password_input.clear()
        super().reject()

    # ── Login logic ───────────────────────────────────────────────────────────

    def _on_login(self) -> None:
        if self._locked or self._authenticating:
            return

        username = self.username_input.text().strip()
        password = self.password_input.text()

        if not username or not password:
            self._show_error("Please enter both username and password.")
            return

        # Re-check persistent lockout for this specific username before hashing
        pre_lock = check_login_lockout(username)
        if pre_lock > 0:
            self.password_input.clear()
            self._start_lockout(pre_lock)
            return

        self._authenticating = True
        self.login_btn.setEnabled(False)
        self.login_btn.setText("Signing in…")
        self.status_lbl.setText("")
        self.login_btn.repaint()

        try:
            ok, message = authenticate(username, password)
        finally:
            self._authenticating = False
            self.password_input.clear()

        if ok:
            self._lock_timer.stop()
            self._countdown_timer.stop()
            self.loginSucceeded.emit(message)
            self.accept()
            return

        self.login_btn.setEnabled(True)
        self.login_btn.setText("Sign In")

        # authenticate() already persisted the failed attempt; check if lockout triggered
        lock_rem = check_login_lockout(username)
        if lock_rem > 0:
            self._start_lockout(lock_rem)
        else:
            self._show_error(message)

    def _show_error(self, msg: str) -> None:
        self.status_lbl.setStyleSheet("color: #f44747; font-size: 12px;")
        self.status_lbl.setText(msg)
        self._shake(self.password_input)
        self.password_input.clear()
        self.password_input.setFocus()

    def _shake(self, widget: QWidget) -> None:
        """Brief horizontal shake anchored to the widget's resting X position."""
        if not self._shaking:
            self._shake_orig_x = widget.x()
            self._shaking = True
        orig_x = self._shake_orig_x
        offsets = [6, -6, 4, -4, 2, -2, 0]
        delay = 0
        for idx, dx in enumerate(offsets):
            is_last = idx == len(offsets) - 1

            def _step(_dx=dx, _ox=orig_x, _end=is_last) -> None:
                try:
                    widget.move(_ox + _dx, widget.y())
                except RuntimeError:
                    pass
                if _end:
                    self._shaking = False

            QTimer.singleShot(delay, _step)
            delay += 40

    def _start_lockout(self, seconds: int) -> None:
        secs = max(1, int(seconds))
        self._locked = True
        self._remaining = secs
        self._lock_timer.stop()
        self._countdown_timer.stop()
        self.login_btn.setEnabled(False)
        self.username_input.setEnabled(False)
        self.password_input.setEnabled(False)
        self._lock_timer.start(secs * 1000)
        self._countdown_timer.start()
        self._update_lockout_label()

    def _tick_countdown(self) -> None:
        self._remaining = max(0, self._remaining - 1)
        if self._remaining <= 0:
            self._unlock()
        else:
            self._update_lockout_label()

    def _update_lockout_label(self) -> None:
        self.status_lbl.setStyleSheet("color: #dcdcaa; font-size: 12px;")
        self.status_lbl.setText(
            f"Too many failed attempts.\nPlease wait {self._remaining}s before trying again."
        )

    def _unlock(self) -> None:
        self._lock_timer.stop()
        self._countdown_timer.stop()
        self._locked = False
        self.login_btn.setEnabled(True)
        self.login_btn.setText("Sign In")
        self.username_input.setEnabled(True)
        self.password_input.setEnabled(True)
        self.status_lbl.setStyleSheet("color: #4ec9b0; font-size: 12px;")
        self.status_lbl.setText("You may try again.")
        self.username_input.setFocus()
