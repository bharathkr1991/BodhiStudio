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

import json
import re
import sys
from pathlib import Path

from PySide6.QtCore import QObject, QRect, QSize, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import (
    QColor,
    QFont,
    QPainter,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextCursor,
    QTextDocument,
    QTextFormat,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

_MAX_EDITOR_CONTENT_CHARS = 5 * 1024 * 1024
_MAX_HIGHLIGHT_LINE_LEN = 4000


def _locate_local_monaco_dir() -> Path | None:
    """
    Looks for a self-hosted Monaco Editor installation at <app>/assets/monaco/vs/loader.js.
    Remote CDN loading is intentionally disabled to prevent supply-chain / MITM code execution
    inside a QWebChannel-bridged WebEngine view.
    """
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass))
        candidates.append(Path(sys.executable).resolve().parent)
    candidates.append(Path(__file__).resolve().parent.parent)

    for base in candidates:
        monaco_dir = (base / "assets" / "monaco").resolve(strict=False)
        if (monaco_dir / "vs" / "loader.js").is_file():
            return monaco_dir
    return None


def _build_local_monaco_html(monaco_dir: Path) -> str:
    vs_url = QUrl.fromLocalFile(str(monaco_dir / "vs")).toString().rstrip("/")
    loader_url = QUrl.fromLocalFile(str(monaco_dir / "vs" / "loader.js")).toString()
    vs_url_js = json.dumps(vs_url).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")

    # Strict CSP: blocks all network connections, iframes, plugins, and form submissions.
    csp = (
        "default-src 'none'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' qrc: file:; "
        "style-src 'self' 'unsafe-inline' file:; "
        "font-src 'self' data: file:; "
        "img-src 'self' data: file:; "
        "worker-src 'self' blob: file:; "
        "connect-src 'none'; "
        "frame-src 'none'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'none';"
    )

    return f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="{csp}" />
  <style>
    html, body, #container {{
      width: 100%; height: 100%; margin: 0; padding: 0; overflow: hidden;
      background-color: #1e1e1e;
    }}
    #loading {{
      position: absolute; top: 16px; left: 16px;
      color: #858585; font-family: 'Segoe UI', sans-serif; font-size: 13px; z-index: 10;
    }}
  </style>
  <script src="qrc:///qtwebchannel/qwebchannel.js"></script>
  <script src="{loader_url}"></script>
</head>
<body>
  <div id="loading">Loading local editor…</div>
  <div id="container"></div>
  <script>
    let editor = null;
    let pyBridge = null;
    let isSettingProgrammatically = false;
    let pendingState = null;
    let currentFontSize = 14;
    let wordWrapOn = false;

    function notifyReady() {{
      if (editor && pyBridge && pyBridge.onMonacoReady) {{
        pyBridge.onMonacoReady();
      }}
    }}

    if (typeof QWebChannel !== 'undefined' && typeof qt !== 'undefined') {{
      new QWebChannel(qt.webChannelTransport, function(channel) {{
        pyBridge = channel.objects.pyBridge;
        notifyReady();
      }});
    }}

    function setEditorContent(code, lang) {{
      if (!editor) {{ pendingState = {{ code, lang: lang || 'plaintext' }}; return; }}
      isSettingProgrammatically = true;
      monaco.editor.setModelLanguage(editor.getModel(), lang || 'plaintext');
      editor.setValue(code);
      isSettingProgrammatically = false;
    }}

    function setEditorFontSize(px) {{
      currentFontSize = px;
      if (editor) editor.updateOptions({{ fontSize: px }});
    }}

    function setWordWrap(enabled) {{
      wordWrapOn = enabled;
      if (editor) editor.updateOptions({{ wordWrap: enabled ? 'on' : 'off' }});
    }}

    function openFindWidget() {{
      if (editor) {{ editor.focus(); editor.getAction('actions.find').run(); }}
    }}

    function openFindReplaceWidget() {{
      if (editor) {{ editor.focus(); editor.getAction('editor.action.startFindReplaceAction').run(); }}
    }}

    if (typeof require !== 'undefined') {{
      require.config({{ paths: {{ vs: {vs_url_js} }} }});
      require(['vs/editor/editor.main'], function() {{
        const loaderEl = document.getElementById('loading');
        if (loaderEl) loaderEl.style.display = 'none';

        editor = monaco.editor.create(document.getElementById('container'), {{
          value: pendingState ? pendingState.code : '',
          language: pendingState ? pendingState.lang : 'python',
          theme: 'vs-dark',
          automaticLayout: true,
          fontSize: currentFontSize,
          fontFamily: "'Cascadia Code', 'Fira Code', Consolas, monospace",
          fontLigatures: true,
          minimap: {{ enabled: true }},
          scrollBeyondLastLine: false,
          renderWhitespace: 'selection',
          smoothScrolling: true,
          wordWrap: 'off',
          cursorBlinking: 'smooth',
          renderLineHighlight: 'line',
          lineNumbers: 'on',
          folding: true,
          bracketPairColorization: {{ enabled: true }},
        }});
        pendingState = null;
        notifyReady();

        editor.onDidChangeModelContent(function() {{
          if (!isSettingProgrammatically && pyBridge) {{
            pyBridge.onContentChanged(editor.getValue());
          }}
        }});

        editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, function() {{
          if (pyBridge) pyBridge.saveFromEditor(editor.getValue());
        }});
      }});
    }}
  </script>
</body>
</html>
"""


def _safe_js_literal(value: str) -> str:
    return json.dumps(value).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


class VSCodeDarkHighlighter(QSyntaxHighlighter):
    def __init__(self, document):
        super().__init__(document)
        self.language = "python"
        self._rules: list[tuple[re.Pattern, QTextCharFormat]] = []
        self._build_rules("python")

    @staticmethod
    def _fmt(color_hex: str, bold: bool = False, italic: bool = False) -> QTextCharFormat:
        fmt = QTextCharFormat()
        fmt.setForeground(QColor(color_hex))
        if bold:
            fmt.setFontWeight(QFont.Bold)
        if italic:
            fmt.setFontItalic(True)
        return fmt

    def set_language(self, lang: str):
        if lang != self.language:
            self.language = lang
            self._build_rules(lang)
            self.rehighlight()

    def _build_rules(self, lang: str):
        self._rules.clear()
        f_control = self._fmt("#C586C0")
        f_keyword = self._fmt("#569CD6")
        f_type = self._fmt("#4EC9B0")
        f_func = self._fmt("#DCDCAA")
        f_string = self._fmt("#CE9178")
        f_number = self._fmt("#B5CEA8")
        f_comment = self._fmt("#6A9955", italic=True)
        f_decorator = self._fmt("#DCDCAA")

        if lang == "markdown":
            self._rules.append((re.compile(r"^#{1,6}\s.*"), self._fmt("#569CD6", bold=True)))
            self._rules.append((re.compile(r"\*\*[^*]+\*\*"), self._fmt("#CE9178", bold=True)))
            self._rules.append((re.compile(r"`[^`]+`"), f_string))
            self._rules.append((re.compile(r"^\s*[-*+]\s"), f_control))
            return

        if lang == "json":
            self._rules.append((re.compile(r'"[^"\\]*(\\.[^"\\]*)*"(?=\s*:)'), self._fmt("#9CDCFE")))
            self._rules.append((re.compile(r':\s*"[^"\\]*(\\.[^"\\]*)*"'), f_string))
            self._rules.append((re.compile(r"\b(true|false|null)\b"), f_keyword))
            self._rules.append((re.compile(r"\b-?\d+(\.\d+)?\b"), f_number))
            return

        control_words = (
            r"\b(import|from|as|if|elif|else|for|while|break|continue|return|yield|"
            r"try|except|finally|raise|with|pass|async|await|export|default|switch|case)\b"
        )
        keyword_words = (
            r"\b(def|class|lambda|global|nonlocal|del|in|is|not|and|or|"
            r"True|False|None|self|cls|function|const|let|var|new|this|true|false|null|undefined)\b"
        )
        builtin_types = (
            r"\b(int|str|float|bool|list|dict|set|tuple|bytes|Path|Any|Optional|Union|"
            r"Exception|ValueError|TypeError|QWidget|QMainWindow|QApplication)\b"
        )

        self._rules.append((re.compile(control_words), f_control))
        self._rules.append((re.compile(keyword_words), f_keyword))
        self._rules.append((re.compile(builtin_types), f_type))
        self._rules.append((re.compile(r"\b[A-Z][A-Za-z0-9_]*\b"), f_type))
        self._rules.append((re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]*(?=\s*\()"), f_func))
        self._rules.append((re.compile(r"^\s*@[a-zA-Z0-9_.]+"), f_decorator))
        self._rules.append((re.compile(r"\b\d+(\.\d+)?\b"), f_number))
        self._rules.append(
            (re.compile(r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"[^"\\]*(\\.[^"\\]*)*"|\'[^\'\\]*(\\.[^\'\\]*)*\')'), f_string)
        )
        self._rules.append((re.compile(r"(#.*|//.*)$"), f_comment))

    def highlightBlock(self, text: str):
        if len(text) > _MAX_HIGHLIGHT_LINE_LEN:
            return
        for pattern, fmt in self._rules:
            for match in pattern.finditer(text):
                self.setFormat(match.start(), match.end() - match.start(), fmt)


class LineNumberArea(QWidget):
    def __init__(self, editor: "VSCodeNativeEditor"):
        super().__init__(editor)
        self.code_editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self.code_editor.line_number_area_width(), 0)

    def paintEvent(self, event):
        self.code_editor.line_number_area_paint_event(event)


class VSCodeNativeEditor(QPlainTextEdit):
    def __init__(self, font_size: int = 14, parent=None):
        super().__init__(parent)
        self._font_px = font_size
        self.setLineWrapMode(QPlainTextEdit.NoWrap)

        self.highlighter = VSCodeDarkHighlighter(self.document())
        self.line_number_area = LineNumberArea(self)
        self._apply_font_size(font_size)

        self.blockCountChanged.connect(self._update_line_number_area_width)
        self.updateRequest.connect(self._update_line_number_area)
        self.cursorPositionChanged.connect(self._highlight_current_line)

        self._update_line_number_area_width(0)
        self._highlight_current_line()

    def _apply_font_size(self, px: int):
        self._font_px = max(9, min(32, int(px)))
        font = QFont("Consolas")
        font.setPixelSize(self._font_px)
        self.setFont(font)
        self.document().setDefaultFont(font)
        self.setStyleSheet(
            f"QPlainTextEdit {{"
            f"  background-color: #1e1e1e;"
            f"  color: #d4d4d4;"
            f"  font-family: Consolas, 'Cascadia Code', monospace;"
            f"  font-size: {self._font_px}px;"
            f"  selection-background-color: #264f78;"
            f"  selection-color: #ffffff;"
            f"  border: none;"
            f"}}"
        )
        self.setTabStopDistance(self.fontMetrics().horizontalAdvance(" ") * 4)
        self._update_line_number_area_width(0)
        self.line_number_area.update()
        self.viewport().update()

    def set_language(self, lang: str):
        self.highlighter.set_language(lang)

    def line_number_area_width(self) -> int:
        digits = max(3, len(str(max(1, self.blockCount()))))
        return 18 + self.fontMetrics().horizontalAdvance("9") * digits

    def _update_line_number_area_width(self, _):
        self.setViewportMargins(self.line_number_area_width(), 0, 0, 0)

    def _update_line_number_area(self, rect: QRect, dy: int):
        if dy:
            self.line_number_area.scroll(0, dy)
        else:
            self.line_number_area.update(0, rect.y(), self.line_number_area.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_line_number_area_width(0)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        cr = self.contentsRect()
        self.line_number_area.setGeometry(
            QRect(cr.left(), cr.top(), self.line_number_area_width(), cr.height())
        )

    def _highlight_current_line(self):
        extra_selections = []
        if not self.isReadOnly():
            selection = QTextEdit.ExtraSelection()
            selection.format.setBackground(QColor("#282828"))
            selection.format.setProperty(QTextFormat.FullWidthSelection, True)
            selection.cursor = self.textCursor()
            selection.cursor.clearSelection()
            extra_selections.append(selection)
        self.setExtraSelections(extra_selections)

    def line_number_area_paint_event(self, event):
        painter = QPainter(self.line_number_area)
        painter.fillRect(event.rect(), QColor("#1e1e1e"))
        painter.setFont(self.font())

        block = self.firstVisibleBlock()
        block_number = block.blockNumber()
        top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
        bottom = top + round(self.blockBoundingRect(block).height())
        current_line = self.textCursor().blockNumber()

        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                number = str(block_number + 1)
                painter.setPen(QColor("#c6c6c6") if block_number == current_line else QColor("#858585"))
                painter.drawText(
                    0,
                    top,
                    self.line_number_area.width() - 10,
                    self.fontMetrics().height(),
                    Qt.AlignRight,
                    number,
                )
            block = block.next()
            top = bottom
            bottom = top + round(self.blockBoundingRect(block).height())
            block_number += 1


class FindReplaceBar(QFrame):
    """Collapsible VS Code-style Find & Replace bar for the Native Dark+ Editor."""

    def __init__(self, editor: VSCodeNativeEditor, parent=None):
        super().__init__(parent)
        self.editor = editor
        self.setVisible(False)
        self.setStyleSheet(
            "QFrame { background-color: #252526; border-bottom: 1px solid #3c3c3c; }"
        )

        root = QVBoxLayout(self)
        root.setContentsMargins(8, 5, 8, 5)
        root.setSpacing(4)

        find_row = QHBoxLayout()
        find_row.setSpacing(4)

        self.find_input = QLineEdit()
        self.find_input.setPlaceholderText("Find...")
        self.find_input.textChanged.connect(self._update_match_count)
        self.find_input.returnPressed.connect(lambda: self.find_next(backward=False))

        self.case_chk = QCheckBox("Aa")
        self.case_chk.setToolTip("Match Case")
        self.case_chk.toggled.connect(self._update_match_count)

        self.match_lbl = QLabel("")
        self.match_lbl.setMinimumWidth(72)
        self.match_lbl.setStyleSheet("color: #858585; font-size: 11px; border: none;")

        prev_btn = QToolButton()
        prev_btn.setText("↑")
        prev_btn.setProperty("variant", "ghost")
        prev_btn.setToolTip("Previous Match (Shift+Enter)")
        prev_btn.clicked.connect(lambda: self.find_next(backward=True))

        next_btn = QToolButton()
        next_btn.setText("↓")
        next_btn.setProperty("variant", "ghost")
        next_btn.setToolTip("Next Match (Enter)")
        next_btn.clicked.connect(lambda: self.find_next(backward=False))

        close_btn = QToolButton()
        close_btn.setText("✕")
        close_btn.setProperty("variant", "ghost")
        close_btn.setToolTip("Close (Esc)")
        close_btn.clicked.connect(self.close_bar)

        find_row.addWidget(self.find_input, 1)
        find_row.addWidget(self.case_chk)
        find_row.addWidget(self.match_lbl)
        find_row.addWidget(prev_btn)
        find_row.addWidget(next_btn)
        find_row.addWidget(close_btn)
        root.addLayout(find_row)

        self.replace_container = QWidget()
        self.replace_container.setStyleSheet("background: transparent; border: none;")
        rep_row = QHBoxLayout(self.replace_container)
        rep_row.setContentsMargins(0, 0, 0, 0)
        rep_row.setSpacing(4)

        self.replace_input = QLineEdit()
        self.replace_input.setPlaceholderText("Replace with...")
        self.replace_input.returnPressed.connect(self.replace_one)

        rep_btn = QPushButton("Replace")
        rep_btn.clicked.connect(self.replace_one)

        rep_all_btn = QPushButton("Replace All")
        rep_all_btn.clicked.connect(self.replace_all)

        rep_row.addWidget(self.replace_input, 1)
        rep_row.addWidget(rep_btn)
        rep_row.addWidget(rep_all_btn)
        root.addWidget(self.replace_container)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_Escape:
            self.close_bar()
            return
        super().keyPressEvent(event)

    def open_bar(self, show_replace: bool = False):
        self.setVisible(True)
        self.replace_container.setVisible(show_replace)
        selected = self.editor.textCursor().selectedText()
        if selected and "\u2029" not in selected:
            self.find_input.setText(selected)
        self.find_input.setFocus()
        self.find_input.selectAll()
        self._update_match_count()

    def close_bar(self):
        self.setVisible(False)
        self.editor.setFocus()

    def _find_flags(self, backward: bool = False):
        flags = QTextDocument.FindFlags()
        if backward:
            flags |= QTextDocument.FindBackward
        if self.case_chk.isChecked():
            flags |= QTextDocument.FindCaseSensitively
        return flags

    def _update_match_count(self):
        needle = self.find_input.text()
        if not needle:
            self.match_lbl.setText("")
            return
        haystack = self.editor.toPlainText()
        if self.case_chk.isChecked():
            count = haystack.count(needle)
        else:
            count = haystack.lower().count(needle.lower())
        self.match_lbl.setText(f"{count} match" if count == 1 else f"{count} matches")
        self.match_lbl.setStyleSheet(
            f"color: {'#4ec9b0' if count > 0 else '#f44747'}; font-size: 11px; border: none;"
        )

    def find_next(self, backward: bool = False) -> bool:
        needle = self.find_input.text()
        if not needle:
            return False
        found = self.editor.find(needle, self._find_flags(backward))
        if not found:
            cursor = self.editor.textCursor()
            cursor.movePosition(QTextCursor.End if backward else QTextCursor.Start)
            self.editor.setTextCursor(cursor)
            found = self.editor.find(needle, self._find_flags(backward))
        self._update_match_count()
        return found

    def replace_one(self):
        needle = self.find_input.text()
        if not needle:
            return
        replacement = self.replace_input.text()
        cursor = self.editor.textCursor()
        selected = cursor.selectedText()
        matches_sel = (
            selected == needle
            if self.case_chk.isChecked()
            else selected.lower() == needle.lower()
        )
        if matches_sel:
            cursor.insertText(replacement)
        self.find_next(backward=False)

    def replace_all(self):
        needle = self.find_input.text()
        if not needle:
            return
        replacement = self.replace_input.text()
        text = self.editor.toPlainText()
        if self.case_chk.isChecked():
            new_text, count = text.replace(needle, replacement), text.count(needle)
        else:
            pattern = re.compile(re.escape(needle), re.IGNORECASE)
            new_text, count = pattern.subn(lambda _: replacement, text)

        if count > 0:
            cursor = self.editor.textCursor()
            cursor.beginEditBlock()
            cursor.select(QTextCursor.Document)
            cursor.insertText(new_text)
            cursor.endEditBlock()
        self._update_match_count()


class MonacoBridge(QObject):
    ready = Signal()
    saveRequested = Signal(str)
    contentChanged = Signal(str)

    @Slot()
    def onMonacoReady(self):
        self.ready.emit()

    @Slot(str)
    def saveFromEditor(self, content: str):
        if isinstance(content, str) and len(content) <= _MAX_EDITOR_CONTENT_CHARS:
            self.saveRequested.emit(content)

    @Slot(str)
    def onContentChanged(self, content: str):
        if isinstance(content, str) and len(content) <= _MAX_EDITOR_CONTENT_CHARS:
            self.contentChanged.emit(content)


class CodeEditorWidget(QStackedWidget):
    """
    Code editor with two offline-safe backends:
      - Local self-hosted Monaco Editor (activated ONLY if assets/monaco/vs/loader.js exists)
      - Native Dark+ editor (always available, default when local Monaco is not bundled)
    """

    saveRequested = Signal(str)
    contentChanged = Signal(str)
    modeChanged = Signal(str)
    fontSizeChanged = Signal(int)

    def __init__(self, font_size: int = 14, parent=None):
        super().__init__(parent)
        self.monaco_loaded = False
        self._syncing_fallback = False
        self._last_content = ""
        self._last_lang = "python"
        self._word_wrap = False
        self.font_size = max(9, min(32, int(font_size)))
        self.webview = None
        self._profile = None
        self._page = None
        self.channel = None
        self.bridge = None
        self._monaco_dir = _locate_local_monaco_dir()

        # Native Dark+ editor (always ready, zero network surface)
        self.fallback_editor = VSCodeNativeEditor(font_size=self.font_size)
        self.fallback_editor.textChanged.connect(self._on_fallback_changed)
        self.find_bar = FindReplaceBar(self.fallback_editor)

        native_container = QWidget()
        native_lay = QVBoxLayout(native_container)
        native_lay.setContentsMargins(0, 0, 0, 0)
        native_lay.setSpacing(0)
        native_lay.addWidget(self.find_bar)
        native_lay.addWidget(self.fallback_editor, 1)

        self._native_idx = self.addWidget(native_container)
        self._monaco_idx = -1

        if self._monaco_dir is not None:
            self._init_local_monaco(self._monaco_dir)

        self.setCurrentIndex(self._native_idx)

    def _init_local_monaco(self, monaco_dir: Path) -> None:
        try:
            from PySide6.QtWebChannel import QWebChannel
            from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile, QWebEngineSettings
            from PySide6.QtWebEngineWidgets import QWebEngineView
        except ImportError:
            return

        class _RestrictedEditorPage(QWebEnginePage):
            def __init__(self, profile, allowed_dir: Path, parent=None):
                super().__init__(profile, parent)
                self._allowed_dir = allowed_dir.resolve()

            def acceptNavigationRequest(self, url: QUrl, nav_type, is_main_frame: bool) -> bool:
                scheme = url.scheme().lower()
                if scheme in ("about", "data"):
                    return True
                if scheme == "file":
                    try:
                        local = Path(url.toLocalFile()).resolve(strict=False)
                        return local.is_relative_to(self._allowed_dir)
                    except (OSError, ValueError):
                        return False
                return False

            def createWindow(self, _window_type):
                return None

        # Dedicated off-the-record profile (no cookies or HTTP cache written to disk)
        profile = QWebEngineProfile(self)
        profile.setHttpCacheType(QWebEngineProfile.NoCache)
        profile.setPersistentCookiesPolicy(QWebEngineProfile.NoPersistentCookies)
        profile.downloadRequested.connect(lambda item: item.cancel())

        page = _RestrictedEditorPage(profile, monaco_dir, self)
        settings = page.settings()
        for attr_name, enabled in (
            ("LocalContentCanAccessRemoteUrls", False),
            ("LocalContentCanAccessFileUrls", True),
            ("JavascriptCanOpenWindows", False),
            ("PluginsEnabled", False),
            ("AllowRunningInsecureContent", False),
            ("DnsPrefetchEnabled", False),
            ("FullScreenSupportEnabled", False),
            ("ScreenCaptureEnabled", False),
        ):
            attr = getattr(QWebEngineSettings.WebAttribute, attr_name, None)
            if attr is not None:
                settings.setAttribute(attr, enabled)

        webview = QWebEngineView()
        webview.setPage(page)

        channel = QWebChannel(self)
        bridge = MonacoBridge(self)
        bridge.ready.connect(self._on_monaco_ready)
        bridge.saveRequested.connect(self._on_monaco_save)
        bridge.contentChanged.connect(self._on_monaco_changed)
        channel.registerObject("pyBridge", bridge)
        page.setWebChannel(channel)

        base_url = QUrl.fromLocalFile(str(monaco_dir) + "/")
        webview.setHtml(_build_local_monaco_html(monaco_dir), base_url)

        self._profile = profile
        self._page = page
        self.webview = webview
        self.channel = channel
        self.bridge = bridge
        self._monaco_idx = self.addWidget(webview)
        QTimer.singleShot(8000, self._check_monaco_health)

    @property
    def mode_name(self) -> str:
        wrap = "wrap" if self._word_wrap else "no-wrap"
        if self._monaco_idx >= 0 and self.currentIndex() == self._monaco_idx and self.monaco_loaded:
            return f"Monaco Local ({self.font_size}px · {wrap})"
        return f"Native Dark+ ({self.font_size}px · {wrap})"

    def _on_monaco_ready(self):
        if self.webview is None or self._monaco_idx < 0:
            return
        self.monaco_loaded = True
        self.setCurrentIndex(self._monaco_idx)
        self.set_font_size(self.font_size)
        self.set_content(self._last_content, self._last_lang)
        if self._word_wrap:
            self.webview.page().runJavaScript("setWordWrap(true);")
        self.modeChanged.emit(self.mode_name)

    def _check_monaco_health(self):
        if not self.monaco_loaded:
            self.setCurrentIndex(self._native_idx)
            self.modeChanged.emit(self.mode_name)

    def _on_monaco_save(self, content: str):
        if self.monaco_loaded:
            self.saveRequested.emit(content)

    def _on_monaco_changed(self, text: str):
        if self.monaco_loaded:
            self._last_content = text
            self.contentChanged.emit(text)

    def _on_fallback_changed(self):
        if self.currentIndex() == self._native_idx and not self._syncing_fallback:
            text = self.fallback_editor.toPlainText()
            self._last_content = text
            self.contentChanged.emit(text)

    def open_find(self):
        if self.webview is not None and self.currentIndex() == self._monaco_idx and self.monaco_loaded:
            self.webview.page().runJavaScript("openFindWidget();")
        else:
            self.find_bar.open_bar(show_replace=False)

    def open_replace(self):
        if self.webview is not None and self.currentIndex() == self._monaco_idx and self.monaco_loaded:
            self.webview.page().runJavaScript("openFindReplaceWidget();")
        else:
            self.find_bar.open_bar(show_replace=True)

    def toggle_word_wrap(self) -> bool:
        self._word_wrap = not self._word_wrap
        if self.webview is not None and self.currentIndex() == self._monaco_idx and self.monaco_loaded:
            enabled = "true" if self._word_wrap else "false"
            self.webview.page().runJavaScript(f"setWordWrap({enabled});")
        else:
            mode = QPlainTextEdit.WidgetWidth if self._word_wrap else QPlainTextEdit.NoWrap
            self.fallback_editor.setLineWrapMode(mode)
        self.modeChanged.emit(self.mode_name)
        return self._word_wrap

    def set_font_size(self, px: int):
        self.font_size = max(9, min(32, int(px)))
        self.fallback_editor._apply_font_size(self.font_size)
        if self.webview is not None and self.monaco_loaded:
            self.webview.page().runJavaScript(f"setEditorFontSize({self.font_size});")
        self.fontSizeChanged.emit(self.font_size)
        self.modeChanged.emit(self.mode_name)

    def zoom_in(self):
        self.set_font_size(self.font_size + 1)

    def zoom_out(self):
        self.set_font_size(self.font_size - 1)

    def set_content(self, code: str, lang: str = "plaintext"):
        self._last_content = code
        self._last_lang = lang
        if self.webview is not None and self.currentIndex() == self._monaco_idx and self.monaco_loaded:
            js = f"setEditorContent({_safe_js_literal(code)}, {_safe_js_literal(lang)});"
            self.webview.page().runJavaScript(js)
        else:
            self._syncing_fallback = True
            self.fallback_editor.set_language(lang)
            self.fallback_editor.setPlainText(code)
            self._syncing_fallback = False

    def request_save(self):
        if self.webview is not None and self.currentIndex() == self._monaco_idx and self.monaco_loaded:
            self.webview.page().runJavaScript(
                "if (editor && pyBridge) pyBridge.saveFromEditor(editor.getValue());"
            )
        else:
            self.saveRequested.emit(self.fallback_editor.toPlainText())
