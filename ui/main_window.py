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
import sys
from pathlib import Path
from PySide6.QtCore import QDir, Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QFileDialog,
    QFileSystemModel,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QToolButton,
    QTreeView,
    QVBoxLayout,
    QWidget,
    QApplication,
)

from core.agent import BodhiAgentSession, _write_audit_event, redact_secrets
from core.config import load_settings, save_settings
from core.tools import _atomic_write_text
from ui.agent_panel import AgentSessionPanel
from ui.monaco_editor import CodeEditorWidget
from ui.settings_view import SettingsView
from ui.terminal_panel import TerminalPanel

_EXTERNAL_EXTS = {".xlsx", ".xls", ".pptx", ".ppt", ".docx", ".doc", ".pdf"}
_MAX_EDITOR_FILE_BYTES = 5 * 1024 * 1024
_WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}


def _normalize_workspace_key(path: Path) -> str:
    resolved = str(path.resolve(strict=False))
    return resolved.lower() if os.name == "nt" else resolved


def _is_protected_system_dir(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=False)
    except (OSError, ValueError):
        return True

    candidates: list[str] = []
    if os.name == "nt":
        for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "WINDIR", "SystemRoot"):
            val = os.environ.get(env_key, "").strip()
            if val:
                candidates.append(val)
    else:
        candidates.extend(["/usr", "/bin", "/sbin", "/lib", "/etc", "/System", "/Applications"])

    for raw_sys in candidates:
        try:
            sys_path = Path(raw_sys).resolve(strict=False)
            if resolved.is_relative_to(sys_path):
                return True
        except (OSError, ValueError):
            continue
    return False


def _resolve_safe_initial_workspace() -> Path:
    """Avoids starting the workspace inside Program Files, system dirs, or a frozen app folder."""
    docs = Path.home() / "Documents"
    fallback = docs if docs.is_dir() else Path.home()
    try:
        cwd = Path.cwd().resolve()
    except OSError:
        return fallback

    if not cwd.is_dir() or _is_protected_system_dir(cwd):
        return fallback

    if getattr(sys, "frozen", False):
        try:
            exe_dir = Path(sys.executable).resolve().parent
            if cwd == exe_dir:
                return fallback
        except OSError:
            return fallback

    return cwd


def _is_reparse_point(path: Path) -> bool:
    """Detects symlinks and Windows NTFS junctions so deletions never traverse outside."""
    if path.is_symlink():
        return True
    if hasattr(os.path, "isjunction"):
        try:
            return bool(os.path.isjunction(path))
        except OSError:
            return False
    return False


def _workspace_has_bodhi_config(path: Path) -> bool:
    """Returns True if the workspace contains project rules or custom tool manifests."""
    rules_dir = path / ".bodhi" / "rules"
    tools_dir = path / ".bodhi" / "tools"
    try:
        if rules_dir.is_dir() and any(rules_dir.glob("*.md")):
            return True
        if tools_dir.is_dir() and any(tools_dir.glob("*/tool.json")):
            return True
    except OSError:
        return False
    return False


class BodhiStudioIDE(QMainWindow):
    EXT_TO_MONACO = {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".jsx": "javascript",
        ".json": "json",
        ".md": "markdown",
        ".html": "html",
        ".css": "css",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".sh": "shell",
        ".sql": "sql",
        ".rs": "rust",
        ".go": "go",
        ".java": "java",
        ".cpp": "cpp",
        ".c": "c",
    }

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Bodhi Studio")
        screen = QApplication.primaryScreen()
        if screen:
            avail = screen.availableGeometry()
            w = min(1520, max(1000, avail.width() - 24))
            h = min(920, max(620, avail.height() - 48))
            self.resize(w, h)
            self.move(
                avail.x() + (avail.width() - w) // 2,
                avail.y() + (avail.height() - h) // 2,
            )
        else:
            self.resize(1280, 720)

        self.settings = load_settings()
        self.workspace_path = _resolve_safe_initial_workspace()
        self.session = BodhiAgentSession(
            self.workspace_path,
            self.settings,
            trusted=self._is_workspace_trusted(self.workspace_path),
        )
        self.open_buffers: dict[str, dict] = {}
        self.active_file_path: Path | None = None

        self._setup_menu()
        self._setup_layout()
        self._load_workspace(self.workspace_path, prompt_trust=True)

    def _resolve_display_model(self, settings: dict) -> str:
        return settings.get("default_model", "").strip() or BodhiAgentSession.UNCONFIGURED_LABEL

    # --- Workspace Trust Helpers ---
    def _trusted_workspace_set(self) -> set[str]:
        raw = self.settings.get("trusted_workspaces")
        if not isinstance(raw, list):
            return set()
        return {
            _normalize_workspace_key(Path(item))
            for item in raw
            if isinstance(item, str) and item.strip()
        }

    def _is_workspace_trusted(self, path: Path) -> bool:
        return _normalize_workspace_key(path) in self._trusted_workspace_set()

    def _set_workspace_trusted(self, path: Path, trusted: bool) -> None:
        key = _normalize_workspace_key(path)
        current = [
            item for item in (self.settings.get("trusted_workspaces") or [])
            if isinstance(item, str) and item.strip()
        ]
        norm_map = {_normalize_workspace_key(Path(item)): item for item in current}
        if trusted:
            norm_map[key] = str(path.resolve(strict=False))
        else:
            norm_map.pop(key, None)

        self.settings["trusted_workspaces"] = sorted(norm_map.values())
        try:
            save_settings(self.settings)
        except Exception as exc:
            self.status_bar.showMessage(f"  Could not save trust setting: {exc}", 4000)

        self.session.set_workspace_trusted(trusted)
        _write_audit_event(
            "workspace_trust_changed",
            {"workspace": str(path), "trusted": bool(trusted)},
            self.settings,
        )
        self._update_status_bar()

    def _prompt_workspace_trust(self, path: Path) -> bool:
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Warning)
        msg.setWindowTitle("Workspace Trust")
        msg.setText(f"Do you trust the workspace folder:\n{path}")
        msg.setInformativeText(
            "This folder contains '.bodhi/rules/' or '.bodhi/tools/' configuration files.\n\n"
            "• Trusting loads project rules into the AI system prompt and allows custom "
            "scripts in '.bodhi/tools/' to be listed and run (with your approval unless Autopilot is ON).\n"
            "• Staying in Restricted Mode blocks '.bodhi/rules/' and '.bodhi/tools/' from loading."
        )
        btn_trust = msg.addButton("Trust Workspace", QMessageBox.AcceptRole)
        btn_restrict = msg.addButton("Stay Restricted", QMessageBox.RejectRole)
        msg.setDefaultButton(btn_restrict)
        msg.exec()
        return msg.clickedButton() == btn_trust

    def _toggle_workspace_trust(self) -> None:
        if self._is_workspace_trusted(self.workspace_path):
            reply = QMessageBox.question(
                self,
                "Switch to Restricted Mode",
                f"Mark '{self.workspace_path.name}' as untrusted?\n\n"
                "Custom rules in '.bodhi/rules/' and scripts in '.bodhi/tools/' will no longer load.",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply == QMessageBox.Yes:
                self.agent_panel.set_autopilot_silent(False)
                self._set_workspace_trusted(self.workspace_path, False)
                self.session.reset_session()
                self.status_bar.showMessage("  Workspace switched to Restricted Mode", 3000)
        else:
            if self._prompt_workspace_trust(self.workspace_path):
                self._set_workspace_trusted(self.workspace_path, True)
                self.session.reset_session()
                self.status_bar.showMessage("  Workspace marked as Trusted", 3000)

    # --- Containment Helpers ---
    def _is_safe_name_component(self, name: str, allow_subpath: bool = False) -> bool:
        if not name or "\x00" in name or "\r" in name or "\n" in name:
            return False
        if os.name == "nt" and ":" in name:
            return False
        if not allow_subpath and ("/" in name or "\\" in name):
            return False
        parts = Path(name).parts
        if not parts:
            return False
        for part in parts:
            if part in (".", ".."):
                return False
            if os.name == "nt":
                if part.endswith((" ", ".")):
                    return False
                stem = part.split(".", 1)[0].rstrip(" ").upper()
                if stem in _WIN_RESERVED_NAMES:
                    return False
        return True

    def _is_safe_workspace_target(self, target: Path, allow_root: bool = False) -> bool:
        root = self.workspace_path.resolve()
        try:
            resolved = target.resolve(strict=False)
            if not resolved.is_relative_to(root):
                return False
            if not allow_root and resolved == root:
                return False
            if os.name == "nt":
                for part in resolved.relative_to(root).parts:
                    if ":" in part:
                        return False
            return True
        except (OSError, ValueError):
            return False

    def _setup_menu(self):
        menubar = self.menuBar()

        file_menu = menubar.addMenu("&File")
        new_file_act = QAction("New File in Workspace...", self)
        new_file_act.setShortcut("Ctrl+N")
        new_file_act.triggered.connect(lambda: self._create_new_item(is_folder=False))
        file_menu.addAction(new_file_act)

        edit_menu = menubar.addMenu("&Edit")
        find_act = QAction("Find...", self)
        find_act.setShortcut("Ctrl+F")
        find_act.triggered.connect(lambda: self.code_editor.open_find())
        edit_menu.addAction(find_act)

        replace_act = QAction("Find && Replace...", self)
        replace_act.setShortcut("Ctrl+H")
        replace_act.triggered.connect(lambda: self.code_editor.open_replace())
        edit_menu.addAction(replace_act)

        new_dir_act = QAction("New Folder in Workspace...", self)
        new_dir_act.triggered.connect(lambda: self._create_new_item(is_folder=True))
        file_menu.addAction(new_dir_act)

        file_menu.addSeparator()

        open_act = QAction("Open Folder...", self)
        open_act.setShortcut("Ctrl+O")
        open_act.triggered.connect(self._choose_workspace)
        file_menu.addAction(open_act)

        save_act = QAction("Save", self)
        save_act.setShortcut("Ctrl+S")
        save_act.triggered.connect(lambda: self.code_editor.request_save())
        file_menu.addAction(save_act)

        file_menu.addSeparator()

        settings_act = QAction("Settings (Providers && LLM)...", self)
        settings_act.setShortcut("Ctrl+,")
        settings_act.triggered.connect(self._open_settings_view)
        file_menu.addAction(settings_act)

        view_menu = menubar.addMenu("&View")
        term_act = QAction("Toggle Terminal", self)
        term_act.setShortcut("Ctrl+`")
        term_act.triggered.connect(self._toggle_terminal)
        view_menu.addAction(term_act)

        new_cmd_act = QAction("New CMD Terminal Tab", self)
        new_cmd_act.triggered.connect(lambda: self._open_new_shell("CMD"))
        view_menu.addAction(new_cmd_act)

        new_ps_act = QAction("New PowerShell Terminal Tab", self)
        new_ps_act.triggered.connect(lambda: self._open_new_shell("PowerShell"))
        view_menu.addAction(new_ps_act)

        view_menu.addSeparator()

        zoom_in_ed = QAction("Increase Editor Font Size", self)
        zoom_in_ed.setShortcut("Ctrl+=")
        zoom_in_ed.triggered.connect(self._on_editor_zoom_in)
        view_menu.addAction(zoom_in_ed)

        zoom_out_ed = QAction("Decrease Editor Font Size", self)
        zoom_out_ed.setShortcut("Ctrl+-")
        zoom_out_ed.triggered.connect(self._on_editor_zoom_out)
        view_menu.addAction(zoom_out_ed)

        view_menu.addSeparator()

        ed_act = QAction("Toggle Word Wrap", self)
        ed_act.triggered.connect(lambda: self.code_editor.toggle_word_wrap())
        view_menu.addAction(ed_act)

        bodhi_menu = menubar.addMenu("&Bodhi")
        rules_act = QAction("Create Project Rules (.bodhi/rules/)", self)
        rules_act.triggered.connect(self._init_bodhi_rules)
        bodhi_menu.addAction(rules_act)

        trust_act = QAction("Manage Workspace Trust...", self)
        trust_act.triggered.connect(self._toggle_workspace_trust)
        bodhi_menu.addAction(trust_act)

        bodhi_menu.addSeparator()

        chat_act = QAction("New Agent Session", self)
        chat_act.setShortcut("Ctrl+L")
        chat_act.triggered.connect(lambda: self.agent_panel.reset_chat())
        bodhi_menu.addAction(chat_act)

        help_menu = menubar.addMenu("&Help")
        about_act = QAction("About Bodhi Studio...", self)
        about_act.triggered.connect(self._show_about_dialog)
        help_menu.addAction(about_act)

    def _setup_layout(self):
        root_widget = QWidget()
        root_hbox = QHBoxLayout(root_widget)
        root_hbox.setContentsMargins(0, 0, 0, 0)
        root_hbox.setSpacing(0)

        # 1. Activity Bar
        activity_bar = QFrame()
        activity_bar.setFixedWidth(48)
        activity_bar.setStyleSheet("background-color: #2c2c2c; border-right: 1px solid #1f1f1f;")
        act_layout = QVBoxLayout(activity_bar)
        act_layout.setContentsMargins(0, 8, 0, 8)
        act_layout.setSpacing(8)

        self.btn_explorer = self._make_activity_btn("📁", "Explorer", True)
        self.btn_explorer.clicked.connect(lambda: self.sidebar_widget.setVisible(self.btn_explorer.isChecked()))

        self.btn_agent = self._make_activity_btn("✦", "Bodhi Agent Session", True)
        self.btn_agent.clicked.connect(lambda: self.agent_panel.setVisible(self.btn_agent.isChecked()))

        self.btn_term = self._make_activity_btn(">_", "Toggle Terminal (Ctrl+`)", True)
        self.btn_term.clicked.connect(self._toggle_terminal)

        self.btn_settings = self._make_activity_btn("⚙", "Settings (Ctrl+,)", False)
        self.btn_settings.clicked.connect(self._toggle_settings_view)

        act_layout.addWidget(self.btn_explorer)
        act_layout.addWidget(self.btn_agent)
        act_layout.addWidget(self.btn_term)
        act_layout.addStretch()
        act_layout.addWidget(self.btn_settings)
        root_hbox.addWidget(activity_bar)

        # 2. Main Horizontal Splitter
        self.main_splitter = QSplitter(Qt.Horizontal)
        self.main_splitter.setHandleWidth(2)

        # Left: Explorer
        self.sidebar_widget = QWidget()
        self.sidebar_widget.setMinimumWidth(140)
        self.sidebar_widget.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        self.sidebar_widget.setStyleSheet("background-color: #252526;")
        sb_layout = QVBoxLayout(self.sidebar_widget)
        sb_layout.setContentsMargins(0, 0, 0, 0)
        sb_layout.setSpacing(0)

        sb_header = QHBoxLayout()
        sb_header.setContentsMargins(10, 6, 8, 6)
        sb_header.setSpacing(4)
        self.ws_title_label = QLabel("EXPLORER")
        self.ws_title_label.setTextFormat(Qt.PlainText)
        self.ws_title_label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
        self.ws_title_label.setStyleSheet("color: #bbbbbb; font-size: 11px; font-weight: bold;")

        open_btn = QToolButton()
        open_btn.setText("Open")
        open_btn.setProperty("variant", "ghost")
        open_btn.setToolTip("Open Workspace Folder (Ctrl+O) — Right-click items below to New/Rename/Delete")
        open_btn.clicked.connect(self._choose_workspace)

        sb_header.addWidget(self.ws_title_label, 1)
        sb_header.addWidget(open_btn)
        sb_layout.addLayout(sb_header)

        self.fs_model = QFileSystemModel()
        self.fs_model.setFilter(QDir.AllDirs | QDir.Files | QDir.NoDotAndDotDot)
        self.tree = QTreeView()
        self.tree.setModel(self.fs_model)
        self.tree.setSelectionMode(QTreeView.SingleSelection)
        self.tree.setMinimumWidth(120)
        for col in (1, 2, 3):
            self.tree.hideColumn(col)
        self.tree.setHeaderHidden(True)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._show_tree_context_menu)
        self.tree.clicked.connect(self._on_tree_clicked)
        self.tree.doubleClicked.connect(self._on_tree_double_clicked)
        self.tree.installEventFilter(self)
        sb_layout.addWidget(self.tree)

        # Center: Editor/Settings + Terminal
        center_splitter = QSplitter(Qt.Vertical)
        center_splitter.setHandleWidth(2)

        self.center_top_stack = QStackedWidget()

        editor_area = QWidget()
        editor_area.setStyleSheet("background-color: #1e1e1e;")
        ed_layout = QVBoxLayout(editor_area)
        ed_layout.setContentsMargins(0, 0, 0, 0)
        ed_layout.setSpacing(0)

        self.code_editor = CodeEditorWidget(font_size=int(self.settings.get("editor_font_size", 14)))
        self.code_editor.saveRequested.connect(self._save_active_tab)
        self.code_editor.contentChanged.connect(self._mark_active_tab_dirty)
        self.code_editor.modeChanged.connect(lambda _: self._update_status_bar())
        self.code_editor.fontSizeChanged.connect(self._on_editor_font_size_changed)

        tab_strip = QHBoxLayout()
        tab_strip.setContentsMargins(0, 0, 8, 0)
        tab_strip.setSpacing(4)

        self.tab_bar = QTabWidget()
        self.tab_bar.setTabsClosable(True)
        self.tab_bar.setMovable(True)
        self.tab_bar.setMaximumHeight(34)
        self.tab_bar.currentChanged.connect(self._on_tab_changed)
        self.tab_bar.tabCloseRequested.connect(self._on_tab_closed)

        self.editor_zoom_lbl = QLabel(f"{self.code_editor.font_size}px")
        self.editor_zoom_lbl.setStyleSheet("color: #858585; font-size: 11px; padding: 0 4px;")

        ed_zoom_out = QToolButton()
        ed_zoom_out.setText("A-")
        ed_zoom_out.setProperty("variant", "ghost")
        ed_zoom_out.setToolTip("Decrease Editor Font Size (Ctrl+-)")
        ed_zoom_out.clicked.connect(self._on_editor_zoom_out)

        ed_zoom_in = QToolButton()
        ed_zoom_in.setText("A+")
        ed_zoom_in.setProperty("variant", "ghost")
        ed_zoom_in.setToolTip("Increase Editor Font Size (Ctrl+=)")
        ed_zoom_in.clicked.connect(self._on_editor_zoom_in)

        tab_strip.addWidget(self.tab_bar, 1)
        find_btn = QToolButton()
        find_btn.setText("Find")
        find_btn.setProperty("variant", "ghost")
        find_btn.setToolTip("Find & Replace (Ctrl+F / Ctrl+H)")
        find_btn.clicked.connect(lambda: self.code_editor.open_replace())

        self.wrap_btn = QToolButton()
        self.wrap_btn.setText("⏎ Wrap")
        self.wrap_btn.setCheckable(True)
        self.wrap_btn.setChecked(False)
        self.wrap_btn.setProperty("variant", "ghost")
        self.wrap_btn.setToolTip("Toggle Word Wrap")
        self.wrap_btn.clicked.connect(self._on_word_wrap_toggled)

        tab_strip.addWidget(self.editor_zoom_lbl)
        tab_strip.addWidget(ed_zoom_out)
        tab_strip.addWidget(ed_zoom_in)
        tab_strip.addWidget(find_btn)
        tab_strip.addWidget(self.wrap_btn)
        ed_layout.addLayout(tab_strip)

        self.editor_body_stack = QStackedWidget()

        welcome_page = QWidget()
        welcome_page.setStyleSheet("background-color: #1e1e1e; color: #858585;")
        w_layout = QVBoxLayout(welcome_page)
        w_layout.setAlignment(Qt.AlignCenter)
        w_title = QLabel("Bodhi Studio")
        w_title.setStyleSheet("font-size: 26px; font-weight: bold; color: #3c3c3c;")
        w_title.setAlignment(Qt.AlignCenter)
        w_hint = QLabel(
            "Open a file from the Explorer on the left (Ctrl+O)\n"
            "Right-click any file or folder in Explorer to Create, Rename, or Delete\n"
            "Configure Providers & Models in Settings (Ctrl+,)"
        )
        w_hint.setTextFormat(Qt.PlainText)
        w_hint.setStyleSheet("font-size: 13px; color: #6e6e6e; margin-top: 8px;")
        w_hint.setAlignment(Qt.AlignCenter)
        w_layout.addWidget(w_title)
        w_layout.addWidget(w_hint)

        self.editor_body_stack.addWidget(welcome_page)      # Index 0: No open tabs
        self.editor_body_stack.addWidget(self.code_editor)  # Index 1: Active file editor
        ed_layout.addWidget(self.editor_body_stack)

        self.settings_view = SettingsView(self.settings)
        self.settings_view.settingsSaved.connect(self._on_settings_saved)

        self.center_top_stack.addWidget(editor_area)
        self.center_top_stack.addWidget(self.settings_view)

        self.terminal_panel = TerminalPanel(self.workspace_path)

        center_splitter.addWidget(self.center_top_stack)
        center_splitter.addWidget(self.terminal_panel)
        center_splitter.setChildrenCollapsible(False)
        center_splitter.setStretchFactor(0, 3)
        center_splitter.setStretchFactor(1, 1)
        init_h = max(600, self.height())
        center_splitter.setSizes([int(init_h * 0.62), max(180, int(init_h * 0.28))])

        # Right: Agent Session Panel
        self.agent_panel = AgentSessionPanel(
            session=self.session,
            workspace_provider=lambda: self.workspace_path,
            active_file_provider=self._get_active_relative_path,
            default_model=self._resolve_display_model(self.settings),
            chat_font_size=int(self.settings.get("chat_font_size", 13)),
            workspace_trusted_provider=lambda: self.session.toolkit.is_trusted,
        )
        self.agent_panel.openSettingsRequested.connect(self._open_settings_view)
        self.agent_panel.fileWrittenByAgent.connect(lambda p: self.open_file_in_tab(p, reload_from_disk=True))
        self.agent_panel.statusChanged.connect(self._on_agent_status)
        self.agent_panel.modelChanged.connect(lambda _: self._update_status_bar())
        self.agent_panel.chatFontSizeChanged.connect(self._persist_chat_font_size)

        self.main_splitter.addWidget(self.sidebar_widget)
        self.main_splitter.addWidget(center_splitter)
        self.main_splitter.addWidget(self.agent_panel)
        self.main_splitter.setChildrenCollapsible(False)
        self.main_splitter.setStretchFactor(0, 0)
        self.main_splitter.setStretchFactor(1, 1)
        self.main_splitter.setStretchFactor(2, 0)
        self.main_splitter.setSizes([230, 850, 420])
        root_hbox.addWidget(self.main_splitter)

        self.setCentralWidget(root_widget)

        # 3. Status Bar
        self.status_bar = self.statusBar()
        self.status_bar.setStyleSheet("background-color: #007acc; color: #ffffff; font-size: 12px;")
        self._update_status_bar()

    def _on_editor_zoom_in(self):
        self.code_editor.zoom_in()

    def _on_editor_zoom_out(self):
        self.code_editor.zoom_out()

    def _on_word_wrap_toggled(self):
        enabled = self.code_editor.toggle_word_wrap()
        self.wrap_btn.setChecked(enabled)

    def _on_editor_font_size_changed(self, px: int):
        self.editor_zoom_lbl.setText(f"{px}px")
        self.settings["editor_font_size"] = px
        try:
            save_settings(self.settings)
        except Exception:
            pass

    def _persist_chat_font_size(self, px: int):
        self.settings["chat_font_size"] = px
        try:
            save_settings(self.settings)
        except Exception:
            pass

    def _open_new_shell(self, shell_type: str):
        if not self.terminal_panel.isVisible():
            self.terminal_panel.setVisible(True)
            self.btn_term.setChecked(True)
        self.terminal_panel.add_terminal_tab(shell_type)

    def _make_activity_btn(self, text: str, tooltip: str, active: bool) -> QPushButton:
        btn = QPushButton(text)
        btn.setProperty("variant", "activity")
        btn.setToolTip(tooltip)
        btn.setFixedSize(48, 42)
        btn.setCheckable(True)
        btn.setChecked(active)
        return btn

    # --- File Explorer Right-Click & Keyboard Operations ---
    def eventFilter(self, obj, event):
        if obj is self.tree and event.type() == event.Type.KeyPress:
            if event.key() == Qt.Key_F2:
                self._rename_selected_item()
                return True
            if event.key() == Qt.Key_Delete:
                self._delete_selected_item()
                return True
        return super().eventFilter(obj, event)

    def _get_selected_explorer_path(self) -> Path:
        indexes = self.tree.selectedIndexes()
        if indexes:
            p = Path(self.fs_model.filePath(indexes[0]))
            if p.exists() or _is_reparse_point(p):
                return p
        return self.workspace_path

    def _get_target_parent_dir(self) -> Path:
        sel = self._get_selected_explorer_path()
        if sel.is_dir() and not _is_reparse_point(sel):
            return sel
        return sel.parent

    def _show_tree_context_menu(self, pos):
        idx = self.tree.indexAt(pos)
        if idx.isValid():
            self.tree.setCurrentIndex(idx)
            target = Path(self.fs_model.filePath(idx))
        else:
            self.tree.clearSelection()
            target = self.workspace_path

        menu = QMenu(self)
        act_new_file = menu.addAction("New File...")
        act_new_dir = menu.addAction("New Folder...")
        menu.addSeparator()

        is_root = target.resolve(strict=False) == self.workspace_path.resolve()
        act_rename = menu.addAction("Rename... (F2)")
        act_rename.setEnabled(not is_root)

        act_delete = menu.addAction("Delete (Del)")
        act_delete.setEnabled(not is_root)

        menu.addSeparator()
        act_reveal = menu.addAction("Reveal in File Explorer")

        chosen = menu.exec(self.tree.viewport().mapToGlobal(pos))
        base_dir = target if (target.is_dir() and not _is_reparse_point(target)) else target.parent
        if chosen == act_new_file:
            self._create_new_item(is_folder=False, base_dir=base_dir)
        elif chosen == act_new_dir:
            self._create_new_item(is_folder=True, base_dir=base_dir)
        elif chosen == act_rename and not is_root:
            self._rename_selected_item(target)
        elif chosen == act_delete and not is_root:
            self._delete_selected_item(target)
        elif chosen == act_reveal:
            if not self._is_safe_workspace_target(base_dir, allow_root=True):
                QMessageBox.warning(self, "Invalid Path", "Target is outside the active workspace.")
                return
            try:
                if os.name == "nt":
                    os.startfile(str(base_dir.resolve()))
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", str(base_dir.resolve())])
                else:
                    subprocess.Popen(["xdg-open", str(base_dir.resolve())])
            except Exception as exc:
                self.status_bar.showMessage(f"  Could not reveal folder: {exc}", 3500)

    def _create_new_item(self, is_folder: bool, base_dir: Path | None = None):
        parent_dir = base_dir or self._get_target_parent_dir()
        if not self._is_safe_workspace_target(parent_dir, allow_root=True):
            QMessageBox.warning(self, "Invalid Path", "Parent folder must remain inside the active workspace.")
            return

        kind = "Folder" if is_folder else "File"
        name, ok = QInputDialog.getText(
            self,
            f"New {kind}",
            f"Enter {kind.lower()} name inside '{parent_dir.name}':",
        )
        clean_name = name.strip()
        if not ok or not clean_name:
            return

        if not self._is_safe_name_component(clean_name, allow_subpath=True):
            QMessageBox.warning(self, "Invalid Name", "Name contains invalid characters or path traversal.")
            return

        new_path = parent_dir / clean_name
        if not self._is_safe_workspace_target(new_path):
            QMessageBox.warning(self, "Invalid Path", "Target must remain inside the active workspace.")
            return
        if new_path.exists():
            QMessageBox.warning(self, "Already Exists", f"'{clean_name}' already exists.")
            return

        try:
            if is_folder:
                new_path.mkdir(parents=True, exist_ok=False)
                self.status_bar.showMessage(f"  Created folder {clean_name}", 2500)
            else:
                _atomic_write_text(new_path, "")
                self.open_file_in_tab(new_path, reload_from_disk=True)
                self.status_bar.showMessage(f"  Created file {clean_name}", 2500)
        except Exception as exc:
            QMessageBox.critical(self, f"Create {kind} Failed", str(exc))

    def _rename_selected_item(self, target: Path | None = None):
        item = target or self._get_selected_explorer_path()
        if item.resolve(strict=False) == self.workspace_path.resolve():
            return
        if not (item.exists() or _is_reparse_point(item)):
            return
        if not self._is_safe_workspace_target(item.parent, allow_root=True):
            QMessageBox.warning(self, "Invalid Path", "Item is outside the active workspace.")
            return

        new_name, ok = QInputDialog.getText(
            self,
            "Rename",
            f"Rename '{item.name}' to:",
            text=item.name,
        )
        clean_name = new_name.strip()
        if not ok or not clean_name or clean_name == item.name:
            return

        if not self._is_safe_name_component(clean_name, allow_subpath=False):
            QMessageBox.warning(self, "Invalid Name", "Enter a plain file/folder name without path separators or reserved characters.")
            return

        dest = item.parent / clean_name
        if not self._is_safe_workspace_target(dest):
            QMessageBox.warning(self, "Invalid Path", "Renamed item must remain inside the workspace.")
            return
        if dest.exists() or _is_reparse_point(dest):
            QMessageBox.warning(self, "Already Exists", f"'{clean_name}' already exists.")
            return

        old_key = str(item.resolve(strict=False))
        try:
            item.rename(dest)
            tab_idx = self._find_tab_index(old_key)
            if tab_idx != -1 and dest.is_file() and not _is_reparse_point(dest):
                buf = self.open_buffers.pop(
                    old_key,
                    {"content": dest.read_text(encoding="utf-8", errors="replace"), "dirty": False},
                )
                new_key = str(dest.resolve())
                self.open_buffers[new_key] = buf
                self.tab_bar.widget(tab_idx).setProperty("file_key", new_key)
                self.tab_bar.setTabText(tab_idx, dest.name)
                if self.active_file_path and str(self.active_file_path.resolve(strict=False)) == old_key:
                    self.active_file_path = dest
                    self._update_status_bar()
            self.status_bar.showMessage(f"  Renamed to {dest.name}", 2500)
        except Exception as exc:
            QMessageBox.critical(self, "Rename Failed", str(exc))

    def _delete_selected_item(self, target: Path | None = None):
        item = target or self._get_selected_explorer_path()
        root = self.workspace_path.resolve()
        if item.resolve(strict=False) == root:
            return
        if not (item.exists() or _is_reparse_point(item)):
            return
        if not item.parent.resolve(strict=False).is_relative_to(root):
            QMessageBox.warning(self, "Invalid Path", "Item is outside the active workspace.")
            return

        is_link = _is_reparse_point(item)
        if not is_link and not self._is_safe_workspace_target(item):
            QMessageBox.warning(self, "Invalid Path", "Item resolves outside the active workspace.")
            return

        kind = "symbolic link" if is_link else ("folder and all its contents" if item.is_dir() else "file")
        reply = QMessageBox.question(
            self,
            "Confirm Delete",
            f"Permanently delete {kind} '{item.name}'?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        target_resolved = str(item.resolve(strict=False))
        try:
            if is_link:
                if item.is_dir() and os.name == "nt":
                    os.rmdir(item)
                else:
                    item.unlink()
            elif item.is_dir():
                shutil.rmtree(item)
            else:
                item.unlink()

            for i in range(self.tab_bar.count() - 1, -1, -1):
                fk = self.tab_bar.widget(i).property("file_key") or ""
                if fk == target_resolved or fk.startswith(target_resolved + os.sep):
                    self._on_tab_closed(i)
            self.status_bar.showMessage(f"  Deleted {item.name}", 2500)
        except Exception as exc:
            QMessageBox.critical(self, "Delete Failed", str(exc))

    def _update_status_bar(self):
        model = self.agent_panel.model_combo.currentText()
        provider = self.settings.get("provider", "Google Gemini / Vertex AI")
        if provider in ("Google Gemini / Vertex AI", "Google Gemini API"):
            if self.settings.get("gemini_auth_mode") == "Google Cloud Vertex AI (Project + Location)":
                loc = self.settings.get("gcp_location", "global")
                prov_label = f"Vertex AI ({loc})"
            else:
                prov_label = "Gemini API"
        elif provider == "OpenAI-Compatible Endpoint":
            preset = self.settings.get("oai_preset", "OpenAI-Compatible").split(" (", 1)[0]
            prov_label = preset
        else:
            region = self.settings.get("aws_region", "ap-southeast-2")
            prov_label = f"AWS Bedrock ({region})"
        trust_label = "Trusted" if self.session.toolkit.is_trusted else "Restricted"
        file_info = self.active_file_path.name if self.active_file_path else "No file"
        self.status_bar.showMessage(
            f"  Bodhi Ready  |  {trust_label}  |  {prov_label}  |  {model}  |  {file_info}  |  {self.code_editor.mode_name}"
        )

    def _on_agent_status(self, msg: str):
        if msg:
            self.status_bar.showMessage(redact_secrets(msg, self.settings))
        else:
            self._update_status_bar()

    # --- Settings & View Switching ---
    def _open_settings_view(self):
        self.center_top_stack.setCurrentIndex(1)
        self.btn_settings.setChecked(True)

    def _toggle_settings_view(self):
        if self.center_top_stack.currentIndex() == 1:
            self.center_top_stack.setCurrentIndex(0)
            self.btn_settings.setChecked(False)
        else:
            self._open_settings_view()

    def _on_settings_saved(self, new_settings: dict):
        # Preserve non-form security & limit keys so SettingsView never wipes them
        merged = dict(new_settings)
        for keep_key in ("trusted_workspaces", "max_tool_steps", "max_turn_tokens"):
            if keep_key not in merged and keep_key in self.settings:
                merged[keep_key] = self.settings[keep_key]

        reset_keys = ("default_model", "provider", "gemini_auth_mode", "gcp_project_id", "oai_base_url")
        if any(merged.get(k) != self.settings.get(k) for k in reset_keys):
            self.session.reset_session()

        self.settings = merged
        self.session.update_settings(merged)
        self.agent_panel.set_active_model(self._resolve_display_model(merged))
        self.center_top_stack.setCurrentIndex(0)
        self.btn_settings.setChecked(False)
        self._update_status_bar()
        self.status_bar.showMessage("  Settings saved!", 3000)

    def _toggle_terminal(self):
        visible = not self.terminal_panel.isVisible()
        self.terminal_panel.setVisible(visible)
        self.btn_term.setChecked(visible)

    # --- Workspace & Tab Management ---
    def _has_dirty_tabs(self) -> bool:
        return any(buf.get("dirty") for buf in self.open_buffers.values())

    def _clear_all_tabs(self) -> None:
        while self.tab_bar.count() > 0:
            self.tab_bar.removeTab(0)
        self.open_buffers.clear()
        self.active_file_path = None
        self.code_editor.set_content("", "plaintext")
        self.editor_body_stack.setCurrentIndex(0)

    def _choose_workspace(self):
        folder = QFileDialog.getExistingDirectory(self, "Open Workspace Folder")
        if not folder:
            return
        if self._has_dirty_tabs():
            reply = QMessageBox.question(
                self,
                "Unsaved Changes",
                "You have unsaved editor tabs. Switch workspace and discard unsaved changes?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                return
        self._load_workspace(Path(folder), prompt_trust=True)

    def _load_workspace(self, path: Path, prompt_trust: bool = True):
        resolved_path = path.resolve()
        self._clear_all_tabs()
        self.workspace_path = resolved_path
        self.setWindowTitle(f"{resolved_path.name} — Bodhi Studio")

        trusted = self._is_workspace_trusted(resolved_path)
        if not trusted and prompt_trust and _workspace_has_bodhi_config(resolved_path):
            if self._prompt_workspace_trust(resolved_path):
                trusted = True
                self._set_workspace_trusted(resolved_path, True)

        self.session.set_workspace(resolved_path, trusted=trusted)
        self.terminal_panel.set_workspace(resolved_path)
        root_idx = self.fs_model.setRootPath(str(resolved_path))
        self.tree.setRootIndex(root_idx)
        self.ws_title_label.setText(f"EXPLORER: {resolved_path.name.upper()}")
        self.agent_panel.set_autopilot_silent(False)
        self.agent_panel.reset_chat()
        self._update_status_bar()

    def _init_bodhi_rules(self):
        rules_dir = self.workspace_path / ".bodhi" / "rules"
        if not self._is_safe_workspace_target(rules_dir):
            QMessageBox.warning(self, "Invalid Path", "Rules directory resolved outside the workspace.")
            return
        rules_dir.mkdir(parents=True, exist_ok=True)
        rule_file = rules_dir / "project_rules.md"
        if not self._is_safe_workspace_target(rule_file):
            QMessageBox.warning(self, "Invalid Path", "Rule file resolved outside the workspace.")
            return
        if not rule_file.exists():
            _atomic_write_text(
                rule_file,
                "# Project Architecture & Coding Rules\n"
                "- Follow clean modular architecture and clear naming conventions.\n"
                "- Include type annotations and handle edge cases explicitly.\n",
            )
        self.open_file_in_tab(rule_file)
        if not self.session.toolkit.is_trusted:
            self.status_bar.showMessage(
                "  Rule file created. Enable trust via Bodhi → Manage Workspace Trust to activate it.",
                5000,
            )

    def _on_tree_clicked(self, index):
        path = Path(self.fs_model.filePath(index))
        if path.is_file() and not _is_reparse_point(path):
            if path.suffix.lower() not in _EXTERNAL_EXTS:
                self.open_file_in_tab(path)

    def _on_tree_double_clicked(self, index):
        path = Path(self.fs_model.filePath(index))
        if not path.is_file() or _is_reparse_point(path):
            return
        if not self._is_safe_workspace_target(path):
            self.status_bar.showMessage("  Blocked opening file outside active workspace", 4000)
            return

        if path.suffix.lower() in _EXTERNAL_EXTS:
            try:
                resolved = path.resolve(strict=True)
                if os.name == "nt":
                    os.startfile(str(resolved))
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", str(resolved)])
                else:
                    subprocess.Popen(["xdg-open", str(resolved)])
                self.status_bar.showMessage(f"  Opened {resolved.name} in external application", 3500)
            except Exception as exc:
                self.status_bar.showMessage(f"  Could not open {path.name}: {exc}", 4000)
        else:
            self.open_file_in_tab(path)

    def _get_active_relative_path(self) -> str:
        if not self.active_file_path:
            return ""
        try:
            return self.active_file_path.resolve().relative_to(self.workspace_path.resolve()).as_posix()
        except ValueError:
            return ""

    def open_file_in_tab(self, file_path: Path, reload_from_disk: bool = False):
        if _is_reparse_point(file_path) or not self._is_safe_workspace_target(file_path):
            self.status_bar.showMessage(
                f"  Blocked opening '{file_path.name}' (outside workspace or symlink)", 4000
            )
            return

        if file_path.suffix.lower() in _EXTERNAL_EXTS:
            self.status_bar.showMessage(
                f"  {file_path.name} saved — double-click it in the Explorer to open", 4000
            )
            return

        self.center_top_stack.setCurrentIndex(0)
        self.btn_settings.setChecked(False)

        key = str(file_path.resolve())
        if reload_from_disk or key not in self.open_buffers:
            try:
                size = file_path.stat().st_size
                if size > _MAX_EDITOR_FILE_BYTES:
                    self.status_bar.showMessage(
                        f"  '{file_path.name}' exceeds editor size limit (5 MB).", 4000
                    )
                    return
                text = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception as exc:
                self.status_bar.showMessage(f"  Could not read {file_path.name}: {exc}", 3000)
                return
            self.open_buffers[key] = {"content": text, "dirty": False}

            existing_idx = self._find_tab_index(key)
            if existing_idx == -1:
                placeholder = QWidget()
                placeholder.setProperty("file_key", key)
                idx = self.tab_bar.addTab(placeholder, file_path.name)
                self.tab_bar.setTabToolTip(idx, str(file_path))
                self.tab_bar.setCurrentIndex(idx)
            else:
                self.tab_bar.setTabText(existing_idx, file_path.name)
                self.tab_bar.setCurrentIndex(existing_idx)
        else:
            idx = self._find_tab_index(key)
            if idx != -1:
                self.tab_bar.setCurrentIndex(idx)

        self._display_buffer(file_path)

    def _find_tab_index(self, file_key: str) -> int:
        for i in range(self.tab_bar.count()):
            if self.tab_bar.widget(i).property("file_key") == file_key:
                return i
        return -1

    def _on_tab_changed(self, index: int):
        if index < 0:
            self.active_file_path = None
            self.code_editor.set_content("", "plaintext")
            self.editor_body_stack.setCurrentIndex(0)
            self._update_status_bar()
            return
        file_key = self.tab_bar.widget(index).property("file_key")
        if file_key:
            self._display_buffer(Path(file_key))

    def _on_tab_closed(self, index: int):
        file_key = self.tab_bar.widget(index).property("file_key")
        self.open_buffers.pop(file_key, None)
        self.tab_bar.removeTab(index)

    def _display_buffer(self, file_path: Path):
        key = str(file_path.resolve(strict=False))
        buf = self.open_buffers.get(key)
        if not buf:
            return
        self.active_file_path = file_path
        self.editor_body_stack.setCurrentIndex(1)
        lang = self.EXT_TO_MONACO.get(file_path.suffix.lower(), "plaintext")
        self.code_editor.set_content(buf["content"], lang)
        self._update_status_bar()

    def _mark_active_tab_dirty(self, new_content: str):
        if not self.active_file_path:
            return
        key = str(self.active_file_path.resolve(strict=False))
        if key in self.open_buffers:
            self.open_buffers[key]["content"] = new_content
            self.open_buffers[key]["dirty"] = True
            idx = self._find_tab_index(key)
            if idx != -1 and not self.tab_bar.tabText(idx).endswith(" •"):
                self.tab_bar.setTabText(idx, f"{self.active_file_path.name} •")

    def _save_active_tab(self, content: str):
        if not self.active_file_path:
            return
        if _is_reparse_point(self.active_file_path) or not self._is_safe_workspace_target(self.active_file_path):
            QMessageBox.warning(self, "Blocked Save", "Cannot save outside the active workspace or through a symlink.")
            return
        try:
            _atomic_write_text(self.active_file_path, content)
            key = str(self.active_file_path.resolve())
            self.open_buffers[key] = {"content": content, "dirty": False}
            idx = self._find_tab_index(key)
            if idx != -1:
                self.tab_bar.setTabText(idx, self.active_file_path.name)
            self.status_bar.showMessage(f"  Saved {self.active_file_path.name}", 2500)
        except Exception as exc:
            QMessageBox.critical(self, "Save Failed", str(exc))

    def _show_about_dialog(self):
        import webbrowser

        from PySide6.QtGui import QFont
        from PySide6.QtWidgets import QDialog, QPlainTextEdit

        candidates: list[Path] = []
        if getattr(sys, "frozen", False):
            meipass = getattr(sys, "_MEIPASS", None)
            if meipass:
                candidates.append(Path(meipass))
            candidates.append(Path(sys.executable).resolve().parent)
        candidates.append(Path(__file__).resolve().parent.parent)
        license_path = next((p / "LICENSE" for p in candidates if (p / "LICENSE").is_file()), None)

        msg = QMessageBox(self)
        msg.setWindowTitle("About Bodhi Studio")
        msg.setIcon(QMessageBox.Information)
        msg.setTextFormat(Qt.RichText)
        msg.setText(
            "<p><b>Bodhi Studio</b><br>"
            "Local-first Windows desktop IDE and BYOK AI workbench.</p>"
            "<p>Copyright &copy; 2026 bharathkr1991</p>"
            "<p>This program is free software: you can redistribute it and/or modify it "
            "under the terms of the <b>GNU General Public License v3.0 or later "
            "(GPL-3.0-or-later)</b> as published by the Free Software Foundation.</p>"
            "<p>This program comes with <b>ABSOLUTELY NO WARRANTY</b>; see Sections 15 "
            "and 16 of the GPLv3 for details.</p>"
            "<p>Source: https://github.com/bharathkr1991/BodhiStudio</p>"
        )
        btn_license = msg.addButton("View LICENSE", QMessageBox.ActionRole)
        btn_repo = msg.addButton("GitHub Repository", QMessageBox.ActionRole)
        msg.addButton(QMessageBox.Close)
        msg.exec()

        clicked = msg.clickedButton()
        if clicked == btn_license:
            if license_path is not None:
                try:
                    license_text = license_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    webbrowser.open("https://www.gnu.org/licenses/gpl-3.0.html")
                else:
                    dlg = QDialog(self)
                    dlg.setWindowTitle("GNU General Public License v3.0 (LICENSE)")
                    dlg.resize(700, 520)
                    lay = QVBoxLayout(dlg)
                    viewer = QPlainTextEdit(dlg)
                    viewer.setReadOnly(True)
                    viewer.setFont(QFont("Consolas", 9))
                    viewer.setPlainText(license_text)
                    lay.addWidget(viewer)
                    close_btn = QPushButton("Close", dlg)
                    close_btn.clicked.connect(dlg.accept)
                    lay.addWidget(close_btn, alignment=Qt.AlignRight)
                    dlg.exec()
            else:
                webbrowser.open("https://www.gnu.org/licenses/gpl-3.0.html")
        elif clicked == btn_repo:
            webbrowser.open("https://github.com/bharathkr1991/BodhiStudio")

    def closeEvent(self, event):
        if self._has_dirty_tabs():
            reply = QMessageBox.question(
                self,
                "Unsaved Changes",
                "You have unsaved editor tabs. Exit Bodhi Studio and discard unsaved changes?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                event.ignore()
                return
        self.agent_panel.shutdown()
        self.terminal_panel.shutdown()
        super().closeEvent(event)
