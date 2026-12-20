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

import base64
import html
import json
import os
import re
import tempfile
import urllib.parse
import uuid
import webbrowser
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable

from PySide6.QtCore import QBuffer, QIODevice, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QFont,
    QImage,
    QTextBlockFormat,
    QTextCursor,
    QTextDocument,
    QTextOption,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QTextBrowser,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from core.agent import (
    MAX_IMAGE_BYTES,
    MAX_IMAGES_PER_TURN,
    BodhiAgentSession,
    SessionWorker,
    _write_audit_event,
    redact_secrets,
)

_MAX_HIGHLIGHT_CHARS = 100_000
_MAX_COPY_BYTES = 256 * 1024
_MAX_CODE_STORE_ITEMS = 250

_ALLOWED_HTML_TAGS = {
    "p", "br", "hr",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "strong", "b", "em", "i", "u", "s", "del",
    "code", "pre",
    "ul", "ol", "li",
    "blockquote",
    "table", "thead", "tbody", "tr", "th", "td",
    "a",
}
_VOID_HTML_TAGS = {"br", "hr"}
_DROP_CONTENT_TAGS = {"script", "style", "iframe", "object", "embed", "svg", "math", "noscript"}

# Risky patterns highlighted in the tool-approval banner
_RISKY_CMD_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("Downloads/executes remote content", re.compile(
        r"\b(curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|invoke-expression|iex|certutil|bitsadmin|mshta)\b",
        re.IGNORECASE,
    )),
    ("Uses encoded or obfuscated PowerShell", re.compile(
        r"(-enc(?:odedcommand)?\b|frombase64string)",
        re.IGNORECASE,
    )),
    ("Recursive or destructive delete/format", re.compile(
        r"(rm\s+-[a-z]*r[a-z]*f|remove-item\b.*-recurse|del\s+/[sq]|rmdir\s+/s|\bformat\s+[a-z]:)",
        re.IGNORECASE,
    )),
    ("Modifies scheduled tasks, registry, or services", re.compile(
        r"\b(reg\s+add|schtasks|sc\s+(?:create|config)|set-executionpolicy|net\s+user)\b",
        re.IGNORECASE,
    )),
    ("References credential or system directories", re.compile(
        r"(\.ssh|\.aws|\.bodhi_studio|settings\.json|secrets\.dpapi|users\.dat|users\.salt|system32|\$env:|%userprofile%)",
        re.IGNORECASE,
    )),
    ("Spawns network listener/tunnel", re.compile(
        r"\b(nc|ncat|netcat|socat|ssh\s+-R|rundll32)\b",
        re.IGNORECASE,
    )),
)

# Risky patterns highlighted for run_python_script and Python register_custom_tool scripts
_RISKY_PYTHON_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("Spawns subprocess or shell command", re.compile(
        r"\b(subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|os\.startfile|pty\.spawn)\b",
        re.IGNORECASE,
    )),
    ("Deletes files or directories", re.compile(
        r"(\bshutil\.rmtree\b|\bos\.(?:remove|unlink|rmdir|removedirs)\b|\.unlink\s*\(|\.rmdir\s*\()",
    )),
    ("Makes network or socket connections", re.compile(
        r"\b(urllib|requests|httpx|aiohttp|socket|http\.client|ftplib|smtplib|paramiko|webbrowser)\b",
    )),
    ("Dynamic code execution or native/registry access", re.compile(
        r"(\beval\s*\(|\bexec\s*\(|(?<!\.)\bcompile\s*\(|__import__\s*\(|\bctypes\b|\bwinreg\b|\bpickle\.loads?\b)",
    )),
    ("References credential or system directories", re.compile(
        r"(\.ssh|\.aws|\.bodhi_studio|settings\.json|secrets\.dpapi|users\.dat|users\.salt|system32|%userprofile%)",
        re.IGNORECASE,
    )),
    ("Reads sensitive environment variables", re.compile(
        r"\b(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|BEARER_TOKEN|AWS_SECRET|GEMINI_API|OPENAI_API|PASSWORD)\b",
        re.IGNORECASE,
    )),
)

_RISKY_WRITE_EXTS = {".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".sh", ".exe", ".dll", ".msi"}
_SECRET_QUERY_RE = re.compile(r"(AIza[0-9A-Za-z_\-]{20,}|sk-[0-9A-Za-z_\-]{16,}|ABSK[0-9A-Za-z+/=_\-]{20,}|AKIA[0-9A-Z]{16})")


def _validate_external_http_url(raw_url: str) -> str:
    """Allows strictly http:// or https:// URLs without embedded credentials."""
    cleaned = (raw_url or "").strip()
    if not cleaned or any(ord(ch) <= 32 for ch in cleaned):
        return ""
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return ""
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return ""
    if not parsed.hostname or parsed.username or parsed.password:
        return ""
    return cleaned


class _SafeHtmlSanitizer(HTMLParser):
    """Stdlib allowlist HTML sanitizer preventing LLM spoofing and unsafe link schemes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._out: list[str] = []
        self._drop_stack: list[str] = []
        self._open_tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _DROP_CONTENT_TAGS:
            self._drop_stack.append(t)
            return
        if self._drop_stack or t not in _ALLOWED_HTML_TAGS:
            return

        attr_strs: list[str] = []
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "a":
            safe_href = _validate_external_http_url(attr_map.get("href", ""))
            if safe_href:
                attr_strs.append(f'href="{html.escape(safe_href, quote=True)}"')
        elif t in ("th", "td"):
            for span_attr in ("colspan", "rowspan"):
                val = attr_map.get(span_attr, "").strip()
                if val.isdigit():
                    attr_strs.append(f'{span_attr}="{val}"')

        joined = (" " + " ".join(attr_strs)) if attr_strs else ""
        if t in _VOID_HTML_TAGS:
            self._out.append(f"<{t}{joined}>")
        else:
            self._out.append(f"<{t}{joined}>")
            self._open_tags.append(t)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._drop_stack:
            if t == self._drop_stack[-1]:
                self._drop_stack.pop()
            elif t in self._drop_stack:
                while self._drop_stack and self._drop_stack[-1] != t:
                    self._drop_stack.pop()
                if self._drop_stack:
                    self._drop_stack.pop()
            return
        if t not in _ALLOWED_HTML_TAGS or t in _VOID_HTML_TAGS:
            return
        if t in self._open_tags:
            while self._open_tags:
                top = self._open_tags.pop()
                self._out.append(f"</{top}>")
                if top == t:
                    break

    def handle_data(self, data: str) -> None:
        if not self._drop_stack:
            self._out.append(html.escape(data, quote=False))

    def get_html(self) -> str:
        while self._open_tags:
            self._out.append(f"</{self._open_tags.pop()}>")
        return "".join(self._out)


def _sanitize_markdown_html(raw_html: str) -> str:
    """Sanitizes rendered Markdown HTML using nh3 (if installed) or strict stdlib allowlist."""
    try:
        import nh3  # type: ignore

        cleaned = nh3.clean(
            raw_html,
            tags=_ALLOWED_HTML_TAGS,
            attributes={
                "a": {"href"},
                "th": {"colspan", "rowspan"},
                "td": {"colspan", "rowspan"},
            },
            url_schemes={"http", "https"},
            link_rel=None,
            clean_content_tags=_DROP_CONTENT_TAGS,
        )
        # Re-run light URL userinfo guard via stdlib sanitizer if '@' appears in href
        if "@" in cleaned:
            p = _SafeHtmlSanitizer()
            p.feed(cleaned)
            p.close()
            return p.get_html()
        return cleaned
    except ImportError:
        parser = _SafeHtmlSanitizer()
        parser.feed(raw_html)
        parser.close()
        return parser.get_html()


def _detect_approval_risks(tool_name: str, args_json: str) -> list[str]:
    """Identifies high-risk actions so the approval banner calls them out clearly."""
    risks: list[str] = []
    try:
        args = json.loads(args_json) if args_json else {}
    except (json.JSONDecodeError, TypeError):
        args = {}
    if not isinstance(args, dict):
        args = {}

    if tool_name in ("run_terminal_command", "run_powershell_script"):
        cmd = str(args.get("command") or args.get("script") or "")
        for label, pat in _RISKY_CMD_PATTERNS:
            if pat.search(cmd):
                risks.append(label)
    elif tool_name == "run_python_script":
        code = str(args.get("code", ""))
        for label, pat in _RISKY_PYTHON_PATTERNS:
            if pat.search(code):
                risks.append(label)
    elif tool_name in ("write_file", "patch_file"):
        rel = str(args.get("relative_path", "")).strip()
        p = Path(rel)
        parts_low = [x.lower() for x in p.parts]
        if any(x in (".bodhi", ".git") for x in parts_low):
            risks.append("Targets protected IDE/repository configuration path")
        if p.suffix.lower() in _RISKY_WRITE_EXTS:
            risks.append(f"Creates/modifies executable or script file ({p.suffix})")
        if p.name.lower().startswith(".env") or p.name.lower() in (".bashrc", ".zshrc", ".profile"):
            risks.append(f"Targets sensitive dotfile ({p.name})")
    elif tool_name == "register_custom_tool":
        risks.append("Registers executable custom script in .bodhi/tools/")
        runtime = str(args.get("runtime", "python")).strip().lower()
        code = str(args.get("script_code", ""))
        patterns = _RISKY_CMD_PATTERNS if runtime == "powershell" else _RISKY_PYTHON_PATTERNS
        for label, pat in patterns:
            if pat.search(code):
                risks.append(label)
    elif tool_name in ("web_search", "map_search"):
        q = str(args.get("query", ""))
        if _SECRET_QUERY_RE.search(q):
            risks.append("Search query appears to contain an API key or token")
    elif tool_name not in (
        "create_excel_workbook",
        "create_powerpoint_deck",
        "create_word_document",
    ):
        risks.append(f"Custom/dynamic tool execution: {tool_name}")

    return risks


def _format_approval_payload(tool_name: str, args_json: str) -> str:
    """Formats script bodies with real newlines and indentation instead of escaped JSON strings."""
    try:
        args = json.loads(args_json) if args_json else {}
    except (json.JSONDecodeError, TypeError):
        return args_json
    if not isinstance(args, dict):
        return args_json

    if tool_name == "run_python_script" and isinstance(args.get("code"), str):
        purpose = str(args.get("purpose") or "(unspecified)")
        cli_args = args.get("args")
        timeout = args.get("timeout_seconds", 60)
        lines = [
            f"Purpose: {purpose}",
            f"Args: {json.dumps(cli_args)}" if cli_args else "Args: (none)",
            f"Timeout: {timeout}s",
            "",
            "--- Python Code ---",
            args["code"],
        ]
        return "\n".join(lines)

    if tool_name == "run_powershell_script" and isinstance(args.get("script"), str):
        purpose = str(args.get("purpose") or "(unspecified)")
        cli_args = args.get("args")
        timeout = args.get("timeout_seconds", 60)
        lines = [
            f"Purpose: {purpose}",
            f"Args: {json.dumps(cli_args)}" if cli_args else "Args: (none)",
            f"Timeout: {timeout}s",
            "",
            "--- PowerShell Script ---",
            args["script"],
        ]
        return "\n".join(lines)

    if tool_name == "register_custom_tool" and isinstance(args.get("script_code"), str):
        t_name = str(args.get("tool_name") or "(unspecified)")
        runtime = str(args.get("runtime") or "python")
        desc = str(args.get("description") or "")
        schema = args.get("input_schema")
        lines = [
            f"Tool Name: {t_name}",
            f"Runtime: {runtime}",
            f"Description: {desc}",
        ]
        if schema is not None:
            lines.append(f"Input Schema: {json.dumps(schema, indent=2)}")
        lines.extend([
            "",
            f"--- Script Code ({runtime}) ---",
            args["script_code"],
        ])
        return "\n".join(lines)

    return args_json


def _autolink_bare_urls(text: str) -> str:
    """Auto-links bare URLs outside backticked code spans and existing markdown links."""
    segments = re.split(r"(`[^`]*`)", text)
    url_re = re.compile(r"(?<!\()(?<!\[)(?<!['\"=])(https?://[^\s<>)\]]+)")
    out: list[str] = []
    for idx, seg in enumerate(segments):
        if idx % 2 == 1:
            out.append(seg)
        else:
            def _sub(m: re.Match) -> str:
                raw = m.group(1)
                trimmed = raw.rstrip(".,;:")
                suffix = raw[len(trimmed):]
                safe = _validate_external_http_url(trimmed)
                if not safe:
                    return raw
                return f"[{safe}]({safe}){suffix}"

            out.append(url_re.sub(_sub, seg))
    return "".join(out)


def build_chat_css(font_px: int = 13) -> str:
    code_px = max(10, font_px - 1)
    pre_px = max(10, font_px - 1)
    lbl_px = max(12, font_px + 1)
    return f"""
body {{
    color: #d4d4d4;
    font-family: 'Segoe UI', sans-serif;
    font-size: {font_px}px;
    line-height: 1.65;
    margin: 0; padding: 0;
}}
p {{ margin-top: 0; margin-bottom: 7px; }}
h1, h2, h3, h4 {{
    color: #9cdcfe;
    margin-top: 12px;
    margin-bottom: 5px;
    font-weight: bold;
}}
h1 {{ font-size: {font_px + 4}px; border-bottom: 1px solid #2d2d2d; padding-bottom: 4px; }}
h2 {{ font-size: {font_px + 2}px; }}
h3 {{ font-size: {font_px + 1}px; }}

/* ── Sender headers (YOU / BODHI) ── */
.sender-you {{
    color: #4fc1ff;
    font-size: {lbl_px}px;
    font-weight: bold;
    letter-spacing: 0.8px;
    margin-top: 10px;
    margin-bottom: 6px;
}}
.sender-bodhi {{
    color: #c586c0;
    font-size: {lbl_px}px;
    font-weight: bold;
    letter-spacing: 0.8px;
    margin-top: 12px;
    margin-bottom: 6px;
}}

/* ── Inline code ── */
code {{
    background-color: #2a2a2a;
    color: #ce9178;
    font-family: 'Cascadia Code', Consolas, monospace;
    font-size: {code_px}px;
    padding: 1px 5px;
    border-radius: 3px;
    border: 1px solid #2d2d2d;
}}

/* ── Fenced code blocks ── */
.code-block {{
    margin: 8px 0 12px 0;
    border: 1px solid #333333;
    border-radius: 5px;
    background-color: #161618;
}}
.code-body {{
    margin: 0;
    padding: 10px 12px;
    font-family: 'Cascadia Code', Consolas, monospace;
    font-size: {pre_px}px;
    color: #d4d4d4;
    white-space: pre-wrap;
    word-wrap: break-word;
    background-color: #161618;
    border: none;
    line-height: 1.5;
}}

/* ── pre fallback (from markdown lib) ── */
pre {{
    background-color: #161618;
    color: #d4d4d4;
    font-family: 'Cascadia Code', Consolas, monospace;
    font-size: {pre_px}px;
    margin: 6px 0 10px 0;
    padding: 9px 12px;
    border: 1px solid #333333;
    border-radius: 5px;
    white-space: pre-wrap;
    word-wrap: break-word;
}}
pre code {{
    background: transparent;
    color: #d4d4d4;
    border: none;
    padding: 0;
    font-size: {pre_px}px;
    border-radius: 0;
}}

/* ── Lists ── */
ul, ol {{ margin-top: 2px; margin-bottom: 7px; padding-left: 20px; }}
li {{ margin-bottom: 3px; line-height: 1.55; }}

/* ── Blockquote ── */
blockquote {{
    border-left: 2px solid #007acc;
    background-color: #1a2430;
    padding: 5px 10px;
    color: #a0a0a0;
    margin: 6px 0;
    border-radius: 0 3px 3px 0;
}}
blockquote p {{ margin: 0; }}

/* ── Tables ── */
table {{ border-collapse: collapse; margin: 8px 0; width: 100%; font-size: {max(10, font_px - 1)}px; }}
th, td {{ border: 1px solid #2d2d2d; padding: 5px 10px; text-align: left; }}
th {{ background-color: #222222; color: #9cdcfe; font-weight: bold; }}
tr:nth-child(even) td {{ background-color: #1f1f1f; }}

/* ── Links ── */
a {{ color: #4fc1ff; text-decoration: none; }}
a:hover {{ text-decoration: underline; color: #9cdcfe; }}

/* ── HR ── */
hr {{ border: none; border-top: 1px solid #2d2d2d; margin: 10px 0; }}

/* ── Misc ── */
strong {{ color: #e0e0e0; }}
em {{ color: #c0c0c0; font-style: italic; }}
"""


_LANG_LABELS: dict[str, str] = {
    "python": "Python", "py": "Python",
    "javascript": "JavaScript", "js": "JavaScript",
    "typescript": "TypeScript", "ts": "TypeScript",
    "tsx": "TSX", "jsx": "JSX",
    "bash": "bash", "sh": "shell", "shell": "shell", "zsh": "zsh", "powershell": "PowerShell", "ps1": "PowerShell",
    "sql": "SQL",
    "json": "JSON",
    "yaml": "YAML", "yml": "YAML",
    "html": "HTML", "xml": "XML",
    "css": "CSS", "scss": "SCSS",
    "rust": "Rust", "rs": "Rust",
    "go": "Go",
    "java": "Java",
    "cpp": "C++", "c++": "C++", "c": "C",
    "csharp": "C#", "cs": "C#",
    "ruby": "Ruby", "rb": "Ruby",
    "php": "PHP",
    "swift": "Swift",
    "kotlin": "Kotlin",
    "r": "R",
    "markdown": "Markdown", "md": "Markdown",
    "dockerfile": "Dockerfile",
    "toml": "TOML",
    "ini": "INI", "cfg": "Config",
    "text": "text", "txt": "text", "plain": "text",
    "output": "output", "log": "log",
    "diff": "diff",
}

# VS Code Dark+ syntax highlighting patterns (single-pass so strings/comments are never corrupted)
_GENERIC_TOKEN_RE = re.compile(
    r"(?P<comment>#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<string>\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"
    r"|(?P<decorator>@[A-Za-z_][A-Za-z0-9_.]*)"
    r"|(?P<control>\b(?:import|from|as|if|elif|else|for|while|break|continue|return|yield|"
    r"try|except|finally|raise|with|pass|async|await|export|default|switch|case|catch|throw|match)\b)"
    r"|(?P<keyword>\b(?:def|class|lambda|global|nonlocal|del|in|is|not|and|or|"
    r"True|False|None|self|cls|function|const|let|var|new|this|true|false|null|undefined|"
    r"public|private|protected|static|final|void|struct|enum|impl|fn|pub|mut|use|package|interface|"
    r"SELECT|FROM|WHERE|JOIN|LEFT|RIGHT|INNER|OUTER|ON|GROUP|BY|ORDER|INSERT|INTO|VALUES|"
    r"UPDATE|SET|DELETE|CREATE|TABLE|ALTER|DROP|AS|AND|OR|NOT|NULL|LIMIT|DISTINCT)\b)"
    r"|(?P<builtin>\b(?:int|str|float|bool|list|dict|set|tuple|bytes|object|type|len|range|print|"
    r"super|enumerate|zip|map|filter|sum|min|max|any|all|open|Path|Any|Optional|Union|Exception|"
    r"ValueError|TypeError|RuntimeError|KeyError|AttributeError|console|window|document|Promise|Array)\b)"
    r"|(?P<type>\b[A-Z][A-Za-z0-9_]*\b)"
    r"|(?P<func>\b[a-zA-Z_][a-zA-Z0-9_]*(?=\s*\())"
    r"|(?P<number>\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?\b)"
)

_JSON_TOKEN_RE = re.compile(
    r'(?P<key>"(?:\\.|[^"\\])*"(?=\s*:))'
    r'|(?P<string>"(?:\\.|[^"\\])*")'
    r"|(?P<keyword>\b(?:true|false|null)\b)"
    r"|(?P<number>-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)"
)

_HTML_TOKEN_RE = re.compile(
    r"(?P<comment><!--[\s\S]*?-->)"
    r"|(?P<tag></?[A-Za-z][A-Za-z0-9:-]*|/?>)"
    r"|(?P<string>\"[^\"]*\"|'[^']*')"
    r"|(?P<key>\b[A-Za-z_:][A-Za-z0-9_.:-]*(?=\s*=))"
)

_TOKEN_COLORS: dict[str, str] = {
    "comment": "#6a9955",
    "string": "#ce9178",
    "decorator": "#dcdcaa",
    "control": "#c586c0",
    "keyword": "#569cd6",
    "builtin": "#4ec9b0",
    "type": "#4ec9b0",
    "func": "#dcdcaa",
    "number": "#b5cea8",
    "key": "#9cdcfe",
    "tag": "#569cd6",
}


def _highlight_code_html(code_body: str, lang: str) -> str:
    """Applies VS Code Dark+ inline color spans compatible with Qt QTextBrowser."""
    if len(code_body) > _MAX_HIGHLIGHT_CHARS:
        return html.escape(code_body)

    clean_lang = (lang or "").lower().strip()
    if clean_lang == "diff":
        lines = []
        for line in code_body.splitlines():
            esc = html.escape(line)
            if line.startswith("+++") or line.startswith("---"):
                lines.append(f"<span style='color:#9cdcfe; font-weight:bold;'>{esc}</span>")
            elif line.startswith("+"):
                lines.append(f"<span style='color:#4ec9b0;'>{esc}</span>")
            elif line.startswith("-"):
                lines.append(f"<span style='color:#f44747;'>{esc}</span>")
            elif line.startswith("@@"):
                lines.append(f"<span style='color:#569cd6;'>{esc}</span>")
            else:
                lines.append(esc)
        return "\n".join(lines)

    if clean_lang in ("text", "txt", "plain", "output", "log"):
        return html.escape(code_body)

    if clean_lang == "json":
        pattern = _JSON_TOKEN_RE
    elif clean_lang in ("html", "xml", "svg"):
        pattern = _HTML_TOKEN_RE
    else:
        pattern = _GENERIC_TOKEN_RE

    parts: list[str] = []
    last_end = 0
    for m in pattern.finditer(code_body):
        if m.start() > last_end:
            parts.append(html.escape(code_body[last_end:m.start()]))
        kind = m.lastgroup or ""
        token_html = html.escape(m.group(0))
        color = _TOKEN_COLORS.get(kind)
        if color:
            extra = " font-style:italic;" if kind == "comment" else ""
            parts.append(f"<span style='color:{color};{extra}'>{token_html}</span>")
        else:
            parts.append(token_html)
        last_end = m.end()

    if last_end < len(code_body):
        parts.append(html.escape(code_body[last_end:]))
    return "".join(parts)


def _make_code_block_html(
    lang: str,
    code_body: str,
    block_id: str,
    code_store: dict[str, str] | None = None,
) -> str:
    """Wraps a fenced code block with language header, copy link & syntax coloring."""
    label = _LANG_LABELS.get(lang.lower().strip(), lang.strip()) if lang.strip() else "code"
    highlighted_code = _highlight_code_html(code_body.rstrip("\n"), lang)

    if code_store is not None:
        code_store[block_id] = code_body
        copy_href = f"copy://{block_id}"
    else:
        raw_bytes = code_body.encode("utf-8")[:_MAX_COPY_BYTES]
        encoded = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
        copy_href = f"copy://{block_id}?data={encoded}"

    header = (
        f"<table width='100%' cellspacing='0' cellpadding='0' "
        f"style='margin:0; border:none; background-color:#222226; border-bottom:1px solid #333333;'>"
        f"<tr>"
        f"<td style='border:none; background:transparent; padding:4px 10px; "
        f"color:#569cd6; font-weight:bold; font-size:11px;'>{html.escape(label)}</td>"
        f"<td align='right' style='border:none; background:transparent; padding:4px 10px;'>"
        f"<a href='{copy_href}' "
        f"style='color:#9cdcfe; text-decoration:none; font-size:11px;'>⎘ Copy</a>"
        f"</td>"
        f"</tr></table>"
    )

    return (
        f"<div class='code-block' id='{block_id}'>"
        f"{header}"
        f"<pre class='code-body'>{highlighted_code}</pre>"
        f"</div>"
    )


def markdown_to_fragment(md_text: str, code_store: dict[str, str] | None = None) -> str:
    """
    Converts Markdown to a sanitized HTML fragment:
    1. Fenced code blocks are extracted with alphanumeric nonce placeholders.
    2. Untrusted Markdown HTML is sanitized against allowlisted tags/URLs.
    3. Trusted syntax-highlighted code blocks are restored after sanitization.
    """
    nonce = uuid.uuid4().hex[:10]
    fence_re = re.compile(r"```[ \t]*([^\s`]*)[ \t]*\r?\n(.*?)```", re.DOTALL)
    placeholders: dict[str, str] = {}

    def _replace_fence(m: re.Match) -> str:
        lang = m.group(1) or ""
        body = m.group(2)
        idx = len(placeholders)
        block_id = f"cb{idx}{uuid.uuid4().hex[:8]}"
        block_html = _make_code_block_html(lang, body, block_id, code_store=code_store)
        key = f"BODHICODEBLOCK{nonce}{idx}END"
        placeholders[key] = block_html
        return f"\n\n{key}\n\n"

    processed = fence_re.sub(_replace_fence, md_text)
    processed = _autolink_bare_urls(processed)

    try:
        import markdown  # type: ignore
        raw_rendered = markdown.markdown(
            processed,
            extensions=["tables", "nl2br", "sane_lists"],
        )
    except ImportError:
        doc = QTextDocument()
        doc.setMarkdown(processed)
        full_html = doc.toHtml()
        match = re.search(r"<body[^>]*>(.*)</body>", full_html, flags=re.DOTALL | re.IGNORECASE)
        raw_rendered = match.group(1).strip() if match else html.escape(processed).replace("\n", "<br>")

    rendered = _sanitize_markdown_html(raw_rendered)

    for key, block_html in placeholders.items():
        rendered = rendered.replace(f"<p>{key}</p>", block_html)
        rendered = rendered.replace(key, block_html)

    return rendered


class AgentSessionPanel(QWidget):
    openSettingsRequested = Signal()
    fileWrittenByAgent = Signal(Path)
    statusChanged = Signal(str)
    modelChanged = Signal(str)
    chatFontSizeChanged = Signal(int)

    def __init__(
        self,
        session: BodhiAgentSession,
        workspace_provider: Callable[[], Path],
        active_file_provider: Callable[[], str],
        default_model: str,
        chat_font_size: int = 13,
        workspace_trusted_provider: Callable[[], bool] | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self.session = session
        self.get_workspace = workspace_provider
        self.get_active_file = active_file_provider
        self.get_workspace_trusted = workspace_trusted_provider or (lambda: self.session.toolkit.is_trusted)
        self.worker: SessionWorker | None = None

        self._transcript_blocks: list[dict] = []
        self._tool_traces: dict[str, dict] = {}
        self._code_blocks: dict[str, str] = {}
        self._trace_counter = 0
        self._stream_buffer = ""
        self._pending_images: list[Path] = []
        self._in_flight_temp_images: list[Path] = []
        self._chat_font_px = max(10, min(26, int(chat_font_size)))

        # Private temp directory outside the workspace so pasted screenshots are never committed to Git
        self._temp_dir_obj = tempfile.TemporaryDirectory(prefix="bodhi_attach_")
        self._temp_dir = Path(self._temp_dir_obj.name).resolve()
        try:
            os.chmod(self._temp_dir, 0o700)
        except OSError:
            pass

        self.setStyleSheet("background-color: #252526; border-left: 1px solid #333333;")
        self.setMinimumWidth(340)
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 10)
        layout.setSpacing(8)

        # Header Row + Font Controls + Autopilot Toggle
        top_row = QHBoxLayout()
        top_row.setSpacing(4)
        title = QLabel("BODHI AGENT")
        title.setStyleSheet("color: #cccccc; font-size: 11px; font-weight: bold;")

        font_dec_btn = QToolButton()
        font_dec_btn.setText("A-")
        font_dec_btn.setProperty("variant", "ghost")
        font_dec_btn.setToolTip("Decrease chat font size")
        font_dec_btn.clicked.connect(lambda: self.set_chat_font_size(self._chat_font_px - 1))

        font_inc_btn = QToolButton()
        font_inc_btn.setText("A+")
        font_inc_btn.setProperty("variant", "ghost")
        font_inc_btn.setToolTip("Increase chat font size")
        font_inc_btn.clicked.connect(lambda: self.set_chat_font_size(self._chat_font_px + 1))

        self.autopilot_chk = QCheckBox("Autopilot")
        self.autopilot_chk.setChecked(False)
        self.autopilot_chk.setToolTip(
            "When OFF (Supervised): asks for your approval before modifying files, running commands/scripts, or searching the web.\n"
            "When ON (Autopilot): executes tool actions automatically."
        )
        self.autopilot_chk.toggled.connect(self._on_autopilot_toggled)

        gear_btn = QToolButton()
        gear_btn.setText("⚙ Config")
        gear_btn.setToolTip("Open AI Provider, Credentials & Model Settings")
        gear_btn.clicked.connect(self.openSettingsRequested.emit)

        new_btn = QPushButton("+ New")
        new_btn.setToolTip("Start a fresh agent session")
        new_btn.clicked.connect(self.reset_chat)

        top_row.addWidget(title)
        top_row.addStretch()
        top_row.addWidget(font_dec_btn)
        top_row.addWidget(font_inc_btn)
        top_row.addWidget(self.autopilot_chk)
        top_row.addWidget(gear_btn)
        top_row.addWidget(new_btn)
        layout.addLayout(top_row)

        # Model Dropdown
        self.model_combo = QComboBox()
        self.model_combo.setEditable(False)
        self.model_combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.model_combo.setMinimumContentsLength(18)
        self.model_combo.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
        self.model_combo.currentTextChanged.connect(self.modelChanged.emit)
        self.set_active_model(default_model)
        layout.addWidget(self.model_combo)

        # Session Transcript
        self.chat_view = QTextBrowser()
        self.chat_view.setOpenLinks(False)
        self.chat_view.setOpenExternalLinks(False)
        self.chat_view.setLineWrapMode(QTextEdit.WidgetWidth)
        self.chat_view.setWordWrapMode(QTextOption.WrapAtWordBoundaryOrAnywhere)
        self.chat_view.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.chat_view.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.chat_view.anchorClicked.connect(self._on_anchor_clicked)
        self._apply_chat_font_styles()
        layout.addWidget(self.chat_view, 1)

        # Live Process Status (plain text so terminal output cannot inject HTML)
        self.live_box = QLabel("")
        self.live_box.setTextFormat(Qt.PlainText)
        self.live_box.setVisible(False)
        self.live_box.setWordWrap(True)
        self.live_box.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Minimum)
        self.live_box.setStyleSheet(
            "QLabel { background-color: transparent; color: #4ec9b0; "
            "font-family: Consolas, monospace; font-size: 11px; "
            "padding: 2px 4px; border: none; }"
        )
        layout.addWidget(self.live_box)

        # Tool Approval Bar (full scrollable payload, never truncated)
        self.approval_frame = QFrame()
        self.approval_frame.setVisible(False)
        self.approval_frame.setStyleSheet(
            "QFrame { background-color: #2d2a1e; border: 1px solid #cca700; border-radius: 4px; padding: 4px; }"
        )
        app_layout = QVBoxLayout(self.approval_frame)
        app_layout.setContentsMargins(8, 6, 8, 6)
        app_layout.setSpacing(6)

        self.approval_title = QLabel("Tool Approval Required")
        self.approval_title.setTextFormat(Qt.PlainText)
        self.approval_title.setStyleSheet("color: #dcdcaa; font-weight: bold; font-size: 12px; border: none;")

        self.approval_risk_lbl = QLabel("")
        self.approval_risk_lbl.setTextFormat(Qt.PlainText)
        self.approval_risk_lbl.setWordWrap(True)
        self.approval_risk_lbl.setVisible(False)
        self.approval_risk_lbl.setStyleSheet(
            "color: #ffd7d7; background-color: #5c1f1f; border: 1px solid #f44747; "
            "border-radius: 3px; padding: 4px 6px; font-size: 11px;"
        )

        self.approval_size_lbl = QLabel("")
        self.approval_size_lbl.setTextFormat(Qt.PlainText)
        self.approval_size_lbl.setStyleSheet("color: #b5b5a8; font-size: 10px; border: none;")

        self.approval_details = QPlainTextEdit()
        self.approval_details.setReadOnly(True)
        self.approval_details.setMinimumHeight(80)
        self.approval_details.setMaximumHeight(200)
        self.approval_details.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        self.approval_details.setStyleSheet(
            "QPlainTextEdit { background-color: #1b1b1d; color: #e0e0e0; "
            "font-family: Consolas, monospace; font-size: 11px; "
            "border: 1px solid #55503a; border-radius: 3px; padding: 4px; }"
        )

        app_btn_row = QHBoxLayout()
        self.approve_btn = QPushButton("✓ Approve")
        self.approve_btn.setProperty("variant", "success")
        self.approve_btn.clicked.connect(lambda: self._handle_approval(True))

        self.deny_btn = QPushButton("✕ Deny")
        self.deny_btn.setProperty("variant", "danger")
        self.deny_btn.clicked.connect(lambda: self._handle_approval(False))

        app_btn_row.addWidget(self.approve_btn)
        app_btn_row.addWidget(self.deny_btn)
        app_btn_row.addStretch()

        app_layout.addWidget(self.approval_title)
        app_layout.addWidget(self.approval_risk_lbl)
        app_layout.addWidget(self.approval_size_lbl)
        app_layout.addWidget(self.approval_details)
        app_layout.addLayout(app_btn_row)
        layout.addWidget(self.approval_frame)

        # Compact pending image indicator (visible only when images are attached)
        self.attach_bar = QWidget()
        self.attach_bar.setVisible(False)
        attach_lay = QHBoxLayout(self.attach_bar)
        attach_lay.setContentsMargins(2, 0, 2, 0)
        attach_lay.setSpacing(6)
        self.attach_lbl = QLabel("")
        self.attach_lbl.setTextFormat(Qt.PlainText)
        self.attach_lbl.setStyleSheet("color: #dcdcaa; font-size: 11px;")
        attach_clear_btn = QToolButton()
        attach_clear_btn.setText("Clear")
        attach_clear_btn.setProperty("variant", "ghost")
        attach_clear_btn.clicked.connect(self._clear_pending_images)
        attach_lay.addWidget(self.attach_lbl, 1)
        attach_lay.addWidget(attach_clear_btn)
        layout.addWidget(self.attach_bar)

        # Prompt Box (plain text only)
        self.chat_input = QTextEdit()
        self.chat_input.setAcceptRichText(False)
        self.chat_input.setMaximumHeight(95)
        self.chat_input.setPlaceholderText(
            "Ask Bodhi anything… use @filename or @folder to attach context"
        )
        self.chat_input.setStyleSheet(
            f"QTextEdit {{ border-color: #007acc; font-size: {self._chat_font_px}px; }}"
        )
        self.chat_input.installEventFilter(self)
        self.chat_input.textChanged.connect(self._update_draft_token_estimate)
        layout.addWidget(self.chat_input)

        # Send + Stop Row
        send_row = QHBoxLayout()
        hint = QLabel("Enter to send • Shift+Enter newline • Ctrl+V paste image")
        hint.setStyleSheet("color: #858585; font-size: 11px;")

        self.stop_btn = QPushButton("■ Stop")
        self.stop_btn.setProperty("variant", "danger")
        self.stop_btn.setEnabled(False)
        self.stop_btn.setToolTip("Stop current generation or running tool call")
        self.stop_btn.clicked.connect(self._stop_generation)

        self.send_btn = QPushButton("Send")
        self.send_btn.setProperty("variant", "primary")
        self.send_btn.clicked.connect(self._send_message)

        send_row.addWidget(hint)
        send_row.addStretch()
        send_row.addWidget(self.stop_btn)
        send_row.addWidget(self.send_btn)
        layout.addLayout(send_row)

        # Token Usage Telemetry Footer
        self.token_label = QLabel("Approx. context + query: ~0 tokens")
        self.token_label.setTextFormat(Qt.PlainText)
        self.token_label.setWordWrap(False)
        self.token_label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
        self.token_label.setStyleSheet(
            "color: #858585; font-size: 11px; background-color: #1e1e1e; padding: 4px 6px; "
            "border: 1px solid #2d2d30; border-radius: 4px;"
        )
        layout.addWidget(self.token_label)

        self.append_welcome()
        self._update_draft_token_estimate()

    def _apply_chat_font_styles(self) -> None:
        base_font = QFont("Segoe UI")
        base_font.setPixelSize(self._chat_font_px)
        self.chat_view.setFont(base_font)
        self.chat_view.document().setDefaultFont(base_font)
        self.chat_view.setStyleSheet(
            f"QTextBrowser {{"
            f"  background-color: #1e1e1e;"
            f"  color: #d4d4d4;"
            f"  font-family: 'Segoe UI', sans-serif;"
            f"  font-size: {self._chat_font_px}px;"
            f"  border: 1px solid #3c3c3c;"
            f"  border-radius: 4px;"
            f"  padding: 8px;"
            f"}}"
        )
        self.chat_view.document().setDefaultStyleSheet(build_chat_css(self._chat_font_px))

    def set_chat_font_size(self, px: int) -> None:
        self._chat_font_px = max(10, min(26, int(px)))
        self._apply_chat_font_styles()
        self._rebuild_transcript(scroll_bottom=False)
        self.chat_input.setStyleSheet(
            f"QTextEdit {{ border-color: #007acc; font-size: {self._chat_font_px}px; }}"
        )
        self.chatFontSizeChanged.emit(self._chat_font_px)

    def set_active_model(self, model_id: str) -> None:
        clean_id = (model_id or "").strip() or BodhiAgentSession.UNCONFIGURED_LABEL
        self.model_combo.blockSignals(True)
        self.model_combo.clear()
        self.model_combo.addItem(clean_id)
        self.model_combo.setCurrentIndex(0)
        self.model_combo.blockSignals(False)
        self.modelChanged.emit(clean_id)

    def set_autopilot_silent(self, enabled: bool) -> None:
        """Sets Autopilot checkbox without popping a confirmation dialog (used on workspace switch)."""
        self.autopilot_chk.blockSignals(True)
        self.autopilot_chk.setChecked(bool(enabled))
        self.autopilot_chk.blockSignals(False)
        if not enabled:
            self.approval_frame.setVisible(False)
        if self.worker and self.worker.isRunning():
            self.worker.set_autopilot(bool(enabled))

    def _on_autopilot_toggled(self, checked: bool) -> None:
        if checked:
            is_trusted = bool(self.get_workspace_trusted())
            if is_trusted:
                title = "Enable Autopilot?"
                body = (
                    "Autopilot allows Bodhi to modify files, run terminal commands/Python scripts, "
                    "create documents, and search the web WITHOUT asking for your approval.\n\n"
                    "Only enable this when you trust the prompts and content you are working with."
                )
            else:
                title = "Enable Autopilot in Restricted Workspace?"
                body = (
                    "WARNING: This workspace is NOT trusted.\n\n"
                    "Enabling Autopilot lets the AI automatically run terminal commands, execute "
                    "Python scripts, edit files, and send web searches without manual review.\n\n"
                    "Are you sure you want to enable Autopilot?"
                )

            reply = QMessageBox.warning(
                self,
                title,
                body,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                self.set_autopilot_silent(False)
                return

            self.approval_frame.setVisible(False)
            _write_audit_event(
                "autopilot_enabled",
                {"trusted": is_trusted, "workspace": str(self.get_workspace())},
                self.session.settings,
            )
        else:
            _write_audit_event(
                "autopilot_disabled",
                {"workspace": str(self.get_workspace())},
                self.session.settings,
            )

        if self.worker and self.worker.isRunning():
            self.worker.set_autopilot(checked)

    def _on_approval_requested(self, tool_name: str, args_json: str) -> None:
        safe_payload = redact_secrets(args_json or "{}", self.session.settings)
        risks = _detect_approval_risks(tool_name, safe_payload)
        display_payload = _format_approval_payload(tool_name, safe_payload)

        self.approval_title.setText(f"Approve tool '{tool_name}'?")
        if risks:
            self.approval_risk_lbl.setText("⚠ Risk notice: " + " • ".join(risks))
            self.approval_risk_lbl.setVisible(True)
        else:
            self.approval_risk_lbl.setVisible(False)

        self.approval_size_lbl.setText(
            f"Full payload ({len(display_payload):,} chars) — scroll below to inspect everything before approving."
        )
        self.approval_details.setPlainText(display_payload)
        self.approval_details.verticalScrollBar().setValue(0)
        self.approval_frame.setVisible(True)
        if risks:
            self.deny_btn.setFocus()
        self.statusChanged.emit(f"  Waiting for approval: {tool_name}")

    def _handle_approval(self, approved: bool) -> None:
        self.approval_frame.setVisible(False)
        self.approval_details.clear()
        if self.worker and self.worker.isRunning():
            self.statusChanged.emit("  Executing approved tool..." if approved else "  Tool denied.")
            self.worker.resolve_approval(approved)

    def eventFilter(self, obj, event):
        if obj is self.chat_input and event.type() == event.Type.KeyPress:
            is_paste = (
                event.key() == Qt.Key_V
                and bool(event.modifiers() & (Qt.ControlModifier | Qt.MetaModifier))
            )
            if is_paste and self._try_paste_clipboard_image():
                return True

            if event.key() in (Qt.Key_Return, Qt.Key_Enter) and not (event.modifiers() & Qt.ShiftModifier):
                self._send_message()
                return True
        return super().eventFilter(obj, event)

    def _is_temp_attachment(self, path: Path) -> bool:
        try:
            return path.resolve(strict=False).is_relative_to(self._temp_dir)
        except (OSError, ValueError):
            return False

    def _delete_temp_file_if_owned(self, path: Path) -> None:
        if self._is_temp_attachment(path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def _clear_pending_images(self) -> None:
        for p in self._pending_images:
            self._delete_temp_file_if_owned(p)
        self._pending_images.clear()
        self._refresh_attachment_strip()

    def _refresh_attachment_strip(self) -> None:
        count = len(self._pending_images)
        if count > 0:
            names = ", ".join(p.name for p in self._pending_images[:3])
            extra = f" (+{count - 3} more)" if count > 3 else ""
            self.attach_lbl.setText(f"Attached images ({count}/{MAX_IMAGES_PER_TURN}): {names}{extra}")
            self.attach_bar.setVisible(True)
        else:
            self.attach_bar.setVisible(False)
        self._update_draft_token_estimate()

    def _try_paste_clipboard_image(self) -> bool:
        cb = QApplication.clipboard()
        mime = cb.mimeData()
        if not mime:
            return False

        if mime.hasImage():
            if len(self._pending_images) >= MAX_IMAGES_PER_TURN:
                self.statusChanged.emit(f"  Image limit reached ({MAX_IMAGES_PER_TURN} per turn)")
                return True
            qimg = cb.image()
            if isinstance(qimg, QImage) and not qimg.isNull():
                ba = QBuffer()
                ba.open(QIODevice.WriteOnly)
                if not qimg.save(ba, "PNG"):
                    return False
                raw_png = bytes(ba.data())
                if len(raw_png) > MAX_IMAGE_BYTES:
                    self.statusChanged.emit("  Pasted image exceeds 10 MB limit")
                    return True
                target = self._temp_dir / f"paste_{uuid.uuid4().hex[:10]}.png"
                target.write_bytes(raw_png)
                try:
                    os.chmod(target, 0o600)
                except OSError:
                    pass
                self._pending_images.append(target)
                self._refresh_attachment_strip()
                return True

        if mime.hasUrls():
            added = False
            for u in mime.urls():
                if len(self._pending_images) >= MAX_IMAGES_PER_TURN:
                    break
                if u.isLocalFile():
                    p = Path(u.toLocalFile())
                    if (
                        p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif"}
                        and p.is_file()
                        and not p.is_symlink()
                    ):
                        try:
                            if 0 < p.stat().st_size <= MAX_IMAGE_BYTES:
                                self._pending_images.append(p)
                                added = True
                        except OSError:
                            continue
            if added:
                self._refresh_attachment_strip()
                return True

        return False

    def _ensure_scroll_to_bottom(self) -> None:
        sb = self.chat_view.verticalScrollBar()

        def _do_scroll(_, new_max: int) -> None:
            sb.setValue(new_max)
            try:
                sb.rangeChanged.disconnect(_do_scroll)
            except RuntimeError:
                pass

        sb.rangeChanged.connect(_do_scroll)
        sb.setValue(sb.maximum())

    def _render_tool_card_html(self, trace_id: str) -> str:
        t = self._tool_traces[trace_id]
        arrow = "▼" if t["expanded"] else "▶"
        is_ok = t["status"] == "success"
        accent = "#4ec9b0" if is_ok else "#f44747"
        badge = "OK" if is_ok else "ERR"
        summary = html.escape(t["summary"])

        header = (
            f"<div style='background:#252526; border-left:3px solid {accent}; "
            f"padding:5px 8px; margin:6px 0; font-size:12px;'>"
            f"<a href='tool://{trace_id}' style='color:{accent}; text-decoration:none;'>"
            f"<b>{arrow} ⚙ {summary}</b> <span style='color:#858585;'>[{badge}]</span>"
            f"</a>"
        )

        if not t["expanded"]:
            return header + "</div>"

        safe_in = html.escape(_format_approval_payload(t["name"], t["input_json"] or "{}"))
        raw_out = t["output_text"] or "(no output)"
        if len(raw_out) > 4000:
            raw_out = raw_out[:4000] + "\n... [truncated for display]"
        safe_out = html.escape(raw_out)

        details = (
            f"<div style='margin-top:6px; padding-top:4px; border-top:1px solid #3c3c3c;'>"
            f"<div style='color:#9cdcfe; font-size:11px;'><b>Tool:</b> {html.escape(t['name'])} — <b>Input:</b></div>"
            f"<pre>{safe_in}</pre>"
            f"<div style='color:#9cdcfe; font-size:11px;'><b>Output:</b></div>"
            f"<pre>{safe_out}</pre>"
            f"</div></div>"
        )
        return header + details

    def _rebuild_transcript(self, scroll_bottom: bool = False) -> None:
        sb = self.chat_view.verticalScrollBar()
        prev_scroll = sb.value()

        chunks = []
        for blk in self._transcript_blocks:
            if blk["kind"] == "tool_card":
                chunks.append(self._render_tool_card_html(blk["trace_id"]))
            else:
                chunks.append(blk["html"])

        self.chat_view.setHtml("".join(chunks))
        if scroll_bottom:
            self._ensure_scroll_to_bottom()
        else:
            QTimer.singleShot(10, lambda: sb.setValue(prev_scroll))

    def _insert_root_html(self, html_str: str) -> None:
        """Inserts HTML at the root document level, detaching from any trailing QTextList."""
        cursor = self.chat_view.textCursor()
        cursor.movePosition(QTextCursor.End)
        cursor.beginEditBlock()
        if not cursor.atStart():
            cursor.insertBlock(QTextBlockFormat())
            current_list = cursor.currentList()
            if current_list is not None:
                current_list.remove(cursor.block())
                cursor.setBlockFormat(QTextBlockFormat())
        cursor.insertHtml(html_str)
        cursor.endEditBlock()
        self._ensure_scroll_to_bottom()

    def _append_html_block(self, block_html: str) -> None:
        wrapped = f"<div>{block_html}</div>"
        self._transcript_blocks.append({"kind": "html", "html": wrapped})
        self._insert_root_html(wrapped)

    def _prune_code_store(self) -> None:
        while len(self._code_blocks) > _MAX_CODE_STORE_ITEMS:
            oldest_key = next(iter(self._code_blocks))
            self._code_blocks.pop(oldest_key, None)

    def _on_anchor_clicked(self, url: QUrl) -> None:
        scheme = url.scheme().lower()
        if scheme == "copy":
            block_id = url.host() or url.path().lstrip("/")
            if block_id in self._code_blocks:
                code_text = self._code_blocks[block_id][:_MAX_COPY_BYTES]
                QApplication.clipboard().setText(code_text)
                self.statusChanged.emit("  ✓ Code copied to clipboard")
                QTimer.singleShot(2000, lambda: self.statusChanged.emit(""))
            return

        if scheme == "tool":
            trace_id = url.host() or url.path().lstrip("/")
            if trace_id in self._tool_traces:
                self._tool_traces[trace_id]["expanded"] = not self._tool_traces[trace_id]["expanded"]
                self._rebuild_transcript(scroll_bottom=False)
            return

        if scheme in ("http", "https"):
            safe_url = _validate_external_http_url(url.toString())
            if not safe_url:
                return
            parsed = urllib.parse.urlsplit(safe_url)
            host = (parsed.hostname or "").lower()
            warnings = []
            if parsed.scheme.lower() == "http":
                warnings.append("Uses unencrypted HTTP.")
            if host.startswith("xn--") or ".xn--" in host:
                warnings.append("Contains punycode (possible lookalike domain).")
            warn_text = ("\n\n⚠ " + " ".join(warnings)) if warnings else ""

            reply = QMessageBox.question(
                self,
                "Open External Link?",
                f"Open this URL in your default browser?\n\n{safe_url}{warn_text}",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply == QMessageBox.Yes:
                webbrowser.open(safe_url)

    def append_welcome(self):
        self._append_html_block(
            "<div style='color:#9cdcfe; margin-bottom:10px;'>"
            "<b>Bodhi Session Initialized</b><br>"
            "<span style='color:#858585;'>Toggle <b>Autopilot</b> for hands-free execution or leave it unchecked "
            "to approve commands/edits/scripts/web searches. Paste images with <b>Ctrl+V</b> and click any <b>▶ ⚙</b> row "
            "to inspect inputs & outputs.</span>"
            "</div>"
        )

    def reset_chat(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
        else:
            for p in self._in_flight_temp_images:
                self._delete_temp_file_if_owned(p)
            self._in_flight_temp_images.clear()
        self.approval_frame.setVisible(False)
        self.approval_details.clear()
        self.live_box.setText("")
        self.live_box.setVisible(False)
        self._stream_buffer = ""
        self._clear_pending_images()
        self.session.reset_session()
        self._transcript_blocks.clear()
        self._tool_traces.clear()
        self._code_blocks.clear()
        self._trace_counter = 0
        self.chat_view.clear()
        self.append_welcome()
        self._set_running_state(False)
        self._update_draft_token_estimate()

    def shutdown(self) -> None:
        """Stops running worker thread and removes temporary pasted screenshots."""
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(2500)
        self._clear_pending_images()
        for p in self._in_flight_temp_images:
            self._delete_temp_file_if_owned(p)
        self._in_flight_temp_images.clear()
        try:
            self._temp_dir_obj.cleanup()
        except OSError:
            pass

    def _update_draft_token_estimate(self) -> None:
        if self.worker and self.worker.isRunning():
            return
        draft = self.chat_input.toPlainText()
        est = self.session.estimate_next_turn_tokens(
            draft, self.get_active_file(), images=self._pending_images
        )
        self.token_label.setText(f"Next request est.: ~{est:,} input tokens (system + tools + history + prompt)")

    def _set_running_state(self, running: bool) -> None:
        self.send_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)

    def _stop_generation(self) -> None:
        self.approval_frame.setVisible(False)
        self.approval_details.clear()
        if self.worker and self.worker.isRunning():
            self.stop_btn.setEnabled(False)
            self.statusChanged.emit("  Stopping Bodhi Agent...")
            self.worker.cancel()
        else:
            self._set_running_state(False)
            self.statusChanged.emit("")

    def _on_worker_finished(self) -> None:
        self.approval_frame.setVisible(False)
        self.approval_details.clear()
        self.live_box.setVisible(False)
        self._stream_buffer = ""
        for p in self._in_flight_temp_images:
            self._delete_temp_file_if_owned(p)
        self._in_flight_temp_images.clear()
        self._set_running_state(False)
        self.statusChanged.emit("")

    def _on_live_output(self, line: str) -> None:
        if not self.live_box.isVisible():
            self.live_box.setVisible(True)
        self.live_box.setText(line)
        self.statusChanged.emit(f"  Running: {line[:85]}")

    def _send_message(self):
        prompt = self.chat_input.toPlainText().strip()
        attached_images = list(self._pending_images)
        if (not prompt and not attached_images) or (self.worker and self.worker.isRunning()):
            return

        effective_prompt = prompt or "Analyze the attached image(s) in detail."
        sent_est = self.session.estimate_next_turn_tokens(
            effective_prompt, self.get_active_file(), images=attached_images
        )
        self.chat_input.clear()
        self._in_flight_temp_images = [p for p in attached_images if self._is_temp_attachment(p)]
        self._pending_images.clear()
        self._refresh_attachment_strip()
        self.live_box.setText("")
        self.live_box.setVisible(False)
        self._stream_buffer = ""
        self._set_running_state(True)
        self.statusChanged.emit("  Bodhi Agent is analyzing & working...")
        self.token_label.setText(f"Tokens sent for this query: ~{sent_est:,} input tokens...")

        escaped = html.escape(effective_prompt).replace("\n", "<br>")
        img_badges = ""
        if attached_images:
            names = ", ".join(html.escape(p.name) for p in attached_images)
            img_badges = f"<div style='color:#dcdcaa; font-size:11px; margin-top:4px;'>🖼 Attached: {names}</div>"

        self._append_html_block(
            f"<div style='padding:8px 10px; border-radius:4px; background:#232326;'>"
            f"<p class='sender-you'>YOU</p>"
            f"<div style='color:#d4d4d4;'>{escaped}</div>{img_badges}</div>"
        )

        self.worker = SessionWorker(
            session=self.session,
            model=self.model_combo.currentText(),
            prompt=effective_prompt,
            active_file=self.get_active_file(),
            autopilot=self.autopilot_chk.isChecked(),
            images=attached_images,
        )
        self.worker.agent_event.connect(self._on_agent_event)
        self.worker.tool_trace.connect(self._on_tool_trace)
        self.worker.live_output.connect(self._on_live_output)
        self.worker.stream_chunk.connect(self._on_stream_chunk)
        self.worker.approval_requested.connect(self._on_approval_requested)
        self.worker.tokens_updated.connect(self._on_tokens_updated)
        self.worker.reply_ready.connect(self._on_reply_ready)
        self.worker.cancelled.connect(self._on_cancelled)
        self.worker.error_occurred.connect(self._on_error)
        self.worker.finished.connect(self._on_worker_finished)
        self.worker.start()

    def _on_tokens_updated(self, in_tokens: int, out_tokens: int) -> None:
        self.token_label.setText(
            f"Query token usage: ~{in_tokens:,} input tokens sent  |  ~{out_tokens:,} output tokens received"
        )

    def _on_agent_event(self, kind: str, message: str, file_path: str):
        if kind == "status":
            self.statusChanged.emit(f"  {message}")
            return

        if kind == "retry":
            self.statusChanged.emit(f"  {message}")
            self._append_html_block(
                f"<div style='color:#dcdcaa; font-size:12px; margin:4px 0;'>↻ {html.escape(message)}</div>"
            )
            return

        if kind == "file_written" and file_path:
            self.fileWrittenByAgent.emit(Path(file_path))

    def _on_stream_chunk(self, chunk: str) -> None:
        self._stream_buffer += chunk
        if not self.live_box.isVisible():
            self.live_box.setVisible(True)
        preview = self._stream_buffer[-120:].replace("\n", " ").strip()
        self.live_box.setText(f"⏳ {preview}")
        self.statusChanged.emit(f"  Generating response... ({len(self._stream_buffer)} chars)")

    def _on_tool_trace(self, name: str, summary: str, input_json: str, output_text: str, status: str) -> None:
        self.live_box.setVisible(False)
        self._stream_buffer = ""
        self._trace_counter += 1
        trace_id = f"trace_{self._trace_counter}"
        self._tool_traces[trace_id] = {
            "name": name,
            "summary": summary,
            "input_json": input_json,
            "output_text": output_text,
            "status": status,
            "expanded": False,
        }
        card_html = self._render_tool_card_html(trace_id)
        self._transcript_blocks.append({"kind": "tool_card", "trace_id": trace_id})
        self._insert_root_html(card_html)

    def _on_reply_ready(self, reply: str):
        self.live_box.setVisible(False)
        self._stream_buffer = ""
        content_text = (reply or "").strip() or "_(Model completed tool execution with no text summary.)_"
        rendered_html = markdown_to_fragment(content_text, code_store=self._code_blocks)
        self._prune_code_store()
        self._append_html_block(
            f"<div style='padding:0;'>"
            f"<p class='sender-bodhi'>BODHI</p>"
            f"<div style='color:#d4d4d4;'>{rendered_html}</div></div>"
        )

    def _on_cancelled(self, msg: str):
        self.live_box.setVisible(False)
        self._stream_buffer = ""
        safe_msg = html.escape(redact_secrets(msg, self.session.settings))
        self._append_html_block(
            f"<div style='color:#ce9178; margin:6px 0;'><b>■ {safe_msg}</b></div>"
        )
        self._update_draft_token_estimate()

    def _on_error(self, err: str):
        self.live_box.setVisible(False)
        self._stream_buffer = ""
        safe_err = html.escape(redact_secrets(err, self.session.settings))
        self._append_html_block(f"<div style='color:#f44747; margin:6px 0;'><b>Error:</b> {safe_err}</div>")
