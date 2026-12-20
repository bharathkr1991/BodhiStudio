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

import os
import shutil
import subprocess
from pathlib import Path
from PySide6.QtCore import QEvent, QProcess, QProcessEnvironment, Qt, Signal
from PySide6.QtGui import QColor, QFont, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QStackedWidget,
    QTabBar,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from core.tools import _build_sanitized_env

_MAX_SCROLLBACK_BLOCKS = 5000
_MAX_HISTORY_ITEMS = 200


class _TerminalTab(QWidget):
    """Single shell tab rendering plain text with a sanitized env and full-width command bar."""

    runningChanged = Signal(bool)

    def __init__(self, workspace_path: Path, shell_type: str, parent=None):
        super().__init__(parent)
        self.workspace_path = workspace_path.resolve()
        self.shell_type = shell_type
        self._active_proc: QProcess | None = None
        self._history: list[str] = []
        self._history_idx: int = 0
        self._draft_cmd: str = ""

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 2, 4, 4)
        layout.setSpacing(3)

        # Edge-to-edge output area (clicks/typing redirect focus to self.input)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMinimumHeight(48)
        self.output.setMaximumBlockCount(_MAX_SCROLLBACK_BLOCKS)
        self.output.setFont(QFont("Consolas", 10))
        self.output.setStyleSheet(
            "QPlainTextEdit { background-color: #18181a; color: #cccccc; "
            "border: none; padding: 2px 6px; }"
        )
        layout.addWidget(self.output, 1)

        # Slim full-width command input row (Stop & Clear live in the top header bar)
        input_row = QHBoxLayout()
        input_row.setContentsMargins(0, 0, 0, 0)
        input_row.setSpacing(4)

        self.prompt_lbl = QLabel("")
        self.prompt_lbl.setTextFormat(Qt.PlainText)
        self.prompt_lbl.setFont(QFont("Consolas", 10))
        self.prompt_lbl.setFixedHeight(25)
        self.prompt_lbl.setStyleSheet(
            "QLabel { color: #4ec9b0; background-color: #222225; "
            "border: 1px solid #333338; border-radius: 3px; padding: 0 7px; }"
        )

        self.input = QLineEdit()
        self.input.setFixedHeight(25)
        self.input.setPlaceholderText(f"Type {shell_type} command and press Enter...")
        self.input.setFont(QFont("Consolas", 10))
        self.input.setStyleSheet(
            "QLineEdit { background-color: #222225; color: #ffffff; "
            "border: 1px solid #333338; border-radius: 3px; padding: 0 7px; }"
            "QLineEdit:focus { border: 1px solid #007acc; }"
        )
        self.input.returnPressed.connect(self._execute_command)

        input_row.addWidget(self.prompt_lbl)
        input_row.addWidget(self.input, 1)
        layout.addLayout(input_row)

        self._update_prompt()
        self._append_colored_text(
            f"{shell_type} ready — {self.workspace_path}\n", "#858585"
        )

        # Install event filters only after both self.output and self.input exist
        self.output.installEventFilter(self)
        self.output.viewport().installEventFilter(self)
        self.input.installEventFilter(self)

    @property
    def is_running(self) -> bool:
        return self._active_proc is not None and self._active_proc.state() != QProcess.NotRunning

    def _update_prompt(self) -> None:
        folder = self.workspace_path.name or str(self.workspace_path)
        if len(folder) > 22:
            folder = folder[:19] + "..."
        prefix = "PS " if self.shell_type.lower() == "powershell" else ""
        self.prompt_lbl.setText(f"{prefix}{folder}>")
        self.prompt_lbl.setToolTip(str(self.workspace_path))

    def eventFilter(self, obj, event):
        if not hasattr(self, "input") or not hasattr(self, "output"):
            return super().eventFilter(obj, event)

        # Command history (Up / Down) inside the input box
        if obj is self.input and event.type() == QEvent.KeyPress:
            if event.key() == Qt.Key_Up:
                if self._history and self._history_idx > 0:
                    if self._history_idx == len(self._history):
                        self._draft_cmd = self.input.text()
                    self._history_idx -= 1
                    self.input.setText(self._history[self._history_idx])
                    self.input.setCursorPosition(len(self.input.text()))
                return True
            if event.key() == Qt.Key_Down:
                if self._history and self._history_idx < len(self._history):
                    self._history_idx += 1
                    if self._history_idx == len(self._history):
                        self.input.setText(self._draft_cmd)
                    else:
                        self.input.setText(self._history[self._history_idx])
                    self.input.setCursorPosition(len(self.input.text()))
                return True

        # Clicking empty space in output area focuses the command box
        if obj is self.output.viewport() and event.type() == QEvent.MouseButtonRelease:
            if not self.output.textCursor().hasSelection():
                self.input.setFocus()

        # Typing printable keys while output has focus forwards straight to the command box
        if obj is self.output and event.type() == QEvent.KeyPress:
            mods = event.modifiers()
            has_shortcut_mod = bool(mods & (Qt.ControlModifier | Qt.MetaModifier | Qt.AltModifier))
            if not has_shortcut_mod:
                if event.key() in (Qt.Key_Return, Qt.Key_Enter):
                    self.input.setFocus()
                    return True
                text = event.text()
                if text and text.isprintable():
                    self.input.setFocus()
                    self.input.insert(text)
                    return True

        return super().eventFilter(obj, event)

    def _append_colored_text(self, text: str, color_hex: str) -> None:
        if not text:
            return
        cursor = self.output.textCursor()
        cursor.movePosition(QTextCursor.End)
        fmt = QTextCharFormat()
        fmt.setForeground(QColor(color_hex))
        cursor.insertText(text, fmt)
        self.output.setTextCursor(cursor)
        self.output.ensureCursorVisible()

    def _build_process_env(self) -> QProcessEnvironment:
        clean_env = _build_sanitized_env(dict(os.environ))
        qenv = QProcessEnvironment()
        for key, value in clean_env.items():
            qenv.insert(key, value)
        return qenv

    def _resolve_shell_invocation(self, cmd: str) -> tuple[str, list[str]]:
        shell_low = self.shell_type.strip().lower()
        if os.name == "nt":
            if shell_low == "powershell":
                return "powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", cmd]
            return "cmd.exe", ["/c", cmd]

        if shell_low == "powershell":
            pwsh = shutil.which("pwsh")
            if pwsh:
                return pwsh, ["-NoProfile", "-NonInteractive", "-Command", cmd]

        bash = shutil.which("bash") or "/bin/sh"
        return bash, ["-c", cmd]

    def _handle_builtin_cmd(self, cmd: str) -> bool:
        """Handles clear/cls and standalone cd so directory changes persist across commands."""
        lower = cmd.lower()
        if lower in ("cls", "clear"):
            self.output.clear()
            return True

        if any(sep in cmd for sep in ("&&", "||", ";", "|", ">")):
            return False

        if lower == "cd":
            self._append_colored_text(f"{self.workspace_path}\n", "#cccccc")
            return True

        if lower.startswith("cd "):
            arg = cmd[3:].strip()
            if os.name == "nt" and arg.lower().startswith("/d "):
                arg = arg[3:].strip()
            arg = arg.strip('"').strip("'")
            if not arg:
                self._append_colored_text(f"{self.workspace_path}\n", "#cccccc")
                return True
            raw_target = Path(os.path.expandvars(os.path.expanduser(arg)))
            target = raw_target if raw_target.is_absolute() else (self.workspace_path / raw_target)
            try:
                resolved = target.resolve(strict=True)
            except OSError:
                self._append_colored_text(f"Directory not found: {arg}\n", "#f44747")
                return True
            if not resolved.is_dir():
                self._append_colored_text(f"Not a directory: {resolved}\n", "#f44747")
                return True
            self.workspace_path = resolved
            self._update_prompt()
            self._append_colored_text(f"{resolved}\n", "#858585")
            return True

        return False

    def set_workspace(self, path: Path) -> None:
        self.workspace_path = path.resolve()
        self._update_prompt()

    def _execute_command(self) -> None:
        cmd = self.input.text().strip()
        if not cmd:
            return
        if self.is_running:
            self._append_colored_text("[A command is already running — click Stop first.]\n", "#dcdcaa")
            return

        self.input.clear()
        self._draft_cmd = ""
        if not self._history or self._history[-1] != cmd:
            self._history.append(cmd)
            if len(self._history) > _MAX_HISTORY_ITEMS:
                self._history.pop(0)
        self._history_idx = len(self._history)

        prompt_prefix = "PS " if self.shell_type.lower() == "powershell" else ""
        self._append_colored_text(f"{prompt_prefix}{self.workspace_path}> {cmd}\n", "#4ec9b0")

        if self._handle_builtin_cmd(cmd):
            return

        if not self.workspace_path.is_dir():
            self._append_colored_text(f"[Working directory not found: {self.workspace_path}]\n", "#f44747")
            return

        proc = QProcess(self)
        proc.setWorkingDirectory(str(self.workspace_path))
        proc.setProcessEnvironment(self._build_process_env())
        proc.readyReadStandardOutput.connect(
            lambda p=proc: self._append_colored_text(
                bytes(p.readAllStandardOutput()).decode("utf-8", errors="replace"),
                "#cccccc",
            )
        )
        proc.readyReadStandardError.connect(
            lambda p=proc: self._append_colored_text(
                bytes(p.readAllStandardError()).decode("utf-8", errors="replace"),
                "#f44747",
            )
        )
        proc.finished.connect(lambda code, _status, p=proc: self._on_finished(p, code))
        proc.errorOccurred.connect(lambda _err, p=proc: self._on_error(p))

        self._active_proc = proc
        self.runningChanged.emit(True)

        exe, args = self._resolve_shell_invocation(cmd)
        proc.start(exe, args)

    def _on_finished(self, proc: QProcess, exit_code: int) -> None:
        if exit_code != 0:
            self._append_colored_text(f"[exit {exit_code}]\n", "#f44747")
        if self._active_proc is proc:
            self._active_proc = None
            self.runningChanged.emit(False)
        proc.deleteLater()

    def _on_error(self, proc: QProcess) -> None:
        err_str = proc.errorString()
        self._append_colored_text(f"[process error: {err_str}]\n", "#f44747")
        if self._active_proc is proc and proc.state() == QProcess.NotRunning:
            self._active_proc = None
            self.runningChanged.emit(False)
            proc.deleteLater()

    def stop_process(self) -> None:
        proc = self._active_proc
        if proc is None or proc.state() == QProcess.NotRunning:
            self.runningChanged.emit(False)
            return

        pid = proc.processId()
        if os.name == "nt" and pid:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            except Exception:
                proc.kill()
        else:
            proc.terminate()
            if not proc.waitForFinished(1500):
                proc.kill()

        self._append_colored_text("[terminated]\n", "#dcdcaa")


class TerminalPanel(QWidget):
    def __init__(self, workspace_path: Path, parent=None):
        super().__init__(parent)
        self.workspace_path = workspace_path
        self.setObjectName("terminalPanel")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setMinimumHeight(130)
        self.setStyleSheet(
            "QWidget#terminalPanel { background-color: #18181a; border-top: 1px solid #333333; }"
        )

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Single compact 28px header merging title, inline shell tabs, and actions
        header = QWidget()
        header.setObjectName("terminalHeader")
        header.setAttribute(Qt.WA_StyledBackground, True)
        header.setFixedHeight(28)
        header.setStyleSheet(
            "QWidget#terminalHeader { background-color: #252526; border-bottom: 1px solid #2d2d30; }"
        )
        hdr = QHBoxLayout(header)
        hdr.setContentsMargins(8, 0, 6, 0)
        hdr.setSpacing(4)

        lbl = QLabel("TERMINAL")
        lbl.setStyleSheet(
            "color: #bbbbbb; font-size: 10px; font-weight: bold; "
            "letter-spacing: 0.6px; padding-right: 6px; border: none;"
        )
        hdr.addWidget(lbl)

        self.tab_bar = QTabBar()
        self.tab_bar.setObjectName("terminalTabBar")
        self.tab_bar.setExpanding(False)
        self.tab_bar.setMovable(False)
        self.tab_bar.setDrawBase(False)
        self.tab_bar.setUsesScrollButtons(True)
        self.tab_bar.setElideMode(Qt.ElideRight)
        self.tab_bar.setStyleSheet(
            "QTabBar#terminalTabBar { background: transparent; border: none; }"
            "QTabBar#terminalTabBar::tab {"
            "  background: transparent; color: #969696; font-size: 11px;"
            "  padding: 2px 6px 2px 10px; margin-right: 2px;"
            "  border: none; border-top: 2px solid transparent; height: 24px;"
            "}"
            "QTabBar#terminalTabBar::tab:hover { background: #2e2e32; color: #e0e0e0; }"
            "QTabBar#terminalTabBar::tab:selected {"
            "  background: #18181a; color: #ffffff; border-top: 2px solid #007acc;"
            "}"
        )
        self.tab_bar.currentChanged.connect(self._on_tab_changed)
        hdr.addWidget(self.tab_bar)

        hdr.addStretch(1)

        btn_style = (
            "QToolButton { background: transparent; color: #cccccc; border: 1px solid transparent; "
            "border-radius: 3px; font-size: 11px; padding: 2px 7px; }"
            "QToolButton:hover { background: #37373d; border-color: #4a4a52; color: #ffffff; }"
            "QToolButton:disabled { color: #5a5a5a; }"
        )

        if os.name == "nt":
            add_ps_btn = QToolButton()
            add_ps_btn.setText("+ PS")
            add_ps_btn.setToolTip("Open a new PowerShell tab")
            add_ps_btn.setStyleSheet(btn_style)
            add_ps_btn.clicked.connect(lambda: self.add_terminal_tab("PowerShell"))
            hdr.addWidget(add_ps_btn)

        add_cmd_btn = QToolButton()
        add_cmd_btn.setText("+ CMD" if os.name == "nt" else "+ Shell")
        add_cmd_btn.setToolTip("Open a new command shell tab")
        add_cmd_btn.setStyleSheet(btn_style)
        add_cmd_btn.clicked.connect(lambda: self.add_terminal_tab("CMD" if os.name == "nt" else "Shell"))
        hdr.addWidget(add_cmd_btn)

        self.stop_btn = QToolButton()
        self.stop_btn.setText("■ Stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.setToolTip("Terminate the running command in the active tab")
        self.stop_btn.setStyleSheet(btn_style)
        self.stop_btn.clicked.connect(self._stop_current)
        hdr.addWidget(self.stop_btn)

        clear_btn = QToolButton()
        clear_btn.setText("Clear")
        clear_btn.setToolTip("Clear output in the active tab")
        clear_btn.setStyleSheet(btn_style)
        clear_btn.clicked.connect(self._clear_current)
        hdr.addWidget(clear_btn)

        root.addWidget(header)

        self.stack = QStackedWidget()
        self.stack.setStyleSheet("QStackedWidget { background-color: #18181a; border: none; }")
        root.addWidget(self.stack, 1)

        default_shell = "CMD" if os.name == "nt" else "Shell"
        self.add_terminal_tab(default_shell)

    def _sync_header_buttons(self) -> None:
        tab = self.stack.currentWidget()
        self.stop_btn.setEnabled(isinstance(tab, _TerminalTab) and tab.is_running)

    def _on_tab_changed(self, index: int) -> None:
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            self._sync_header_buttons()
            tab = self.stack.currentWidget()
            if isinstance(tab, _TerminalTab):
                tab.input.setFocus()

    def _stop_current(self) -> None:
        tab = self.stack.currentWidget()
        if isinstance(tab, _TerminalTab):
            tab.stop_process()
            tab.input.setFocus()

    def _clear_current(self) -> None:
        tab = self.stack.currentWidget()
        if isinstance(tab, _TerminalTab):
            tab.output.clear()
            tab.input.setFocus()

    @property
    def output(self) -> QPlainTextEdit | None:
        tab = self.stack.currentWidget()
        return tab.output if isinstance(tab, _TerminalTab) else None

    @property
    def input(self) -> QLineEdit | None:
        tab = self.stack.currentWidget()
        return tab.input if isinstance(tab, _TerminalTab) else None

    def add_terminal_tab(self, shell_type: str = "CMD") -> None:
        clean_type = "PowerShell" if shell_type.strip().lower() == "powershell" else (
            "CMD" if os.name == "nt" else "Shell"
        )
        tab = _TerminalTab(self.workspace_path, clean_type, self)
        tab.runningChanged.connect(lambda _running: self._sync_header_buttons())

        self.tab_bar.blockSignals(True)
        stack_idx = self.stack.addWidget(tab)
        tab_idx = self.tab_bar.addTab(clean_type)

        close_btn = QToolButton()
        close_btn.setText("×")
        close_btn.setFixedSize(16, 16)
        close_btn.setToolTip(f"Close {clean_type} tab")
        close_btn.setStyleSheet(
            "QToolButton { background: transparent; color: #858585; border: none; "
            "border-radius: 3px; font-size: 13px; padding: 0; }"
            "QToolButton:hover { background: #3c3c3c; color: #ffffff; }"
        )
        close_btn.clicked.connect(lambda _checked=False, w=tab: self._close_tab_widget(w))
        self.tab_bar.setTabButton(tab_idx, QTabBar.RightSide, close_btn)

        self.tab_bar.setCurrentIndex(tab_idx)
        self.stack.setCurrentIndex(stack_idx)
        self.tab_bar.blockSignals(False)

        self._sync_header_buttons()
        tab.input.setFocus()

    def _close_tab_widget(self, tab_widget: _TerminalTab) -> None:
        idx = self.stack.indexOf(tab_widget)
        if idx != -1:
            self._close_tab(idx)

    def _close_tab(self, index: int) -> None:
        tab = self.stack.widget(index)
        if not isinstance(tab, _TerminalTab):
            return
        tab.stop_process()
        self.tab_bar.blockSignals(True)
        self.stack.removeWidget(tab)
        self.tab_bar.removeTab(index)
        self.tab_bar.blockSignals(False)
        tab.deleteLater()

        if self.stack.count() == 0:
            self.add_terminal_tab("CMD" if os.name == "nt" else "Shell")
        else:
            curr = max(0, min(self.tab_bar.currentIndex(), self.stack.count() - 1))
            self.tab_bar.setCurrentIndex(curr)
            self._on_tab_changed(curr)

    def set_workspace(self, path: Path) -> None:
        self.workspace_path = path
        for i in range(self.stack.count()):
            tab = self.stack.widget(i)
            if isinstance(tab, _TerminalTab):
                tab.set_workspace(path)

    def shutdown(self) -> None:
        for i in range(self.stack.count()):
            tab = self.stack.widget(i)
            if isinstance(tab, _TerminalTab):
                tab.stop_process()
