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

import io
import math
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Exportable Design Tokens for Custom LLM-Generated Office Scripts
DESIGN_PALETTES: dict[str, dict[str, str]] = {
    "navy_exec": {
        "bg": "#0F172A",
        "card": "#1E293B",
        "primary": "#1F4E78",
        "accent": "#0284C7",
        "green": "#10B981",
        "amber": "#F59E0B",
        "text_light": "#F8FAFC",
        "text_dark": "#1E293B",
    },
    "emerald_tech": {
        "bg": "#064E3B",
        "card": "#065F46",
        "primary": "#065F46",
        "accent": "#10B981",
        "green": "#34D399",
        "amber": "#FBBF24",
        "text_light": "#F8FAFC",
        "text_dark": "#1F2937",
    },
    "slate_minimal": {
        "bg": "#18181B",
        "card": "#27272A",
        "primary": "#1E293B",
        "accent": "#6366F1",
        "green": "#22C55E",
        "amber": "#EAB308",
        "text_light": "#FAFAFA",
        "text_dark": "#18181B",
    },
}

OFFICE_WORKFLOW_PROMPT = """
# Executive Office Document Engineering Workflow (Content-Rich Hybrid Engine)

Whenever a user requests an Excel workbook (`.xlsx`), PowerPoint presentation (`.pptx`), or Word report (`.docx`), follow this 4-stage pipeline strictly. NEVER produce thin, surface-level outlines—deliver thorough, publication-grade depth with concrete figures, analytical context, SmartArt diagrams, and verified URL citations.

## Stage 1: Grounded Research & Citation Capture
- Execute all required `web_search` and `map_search` calls FIRST to gather real statistics, dates, benchmarks, policies, prices, coordinates, and distances.
- **MANDATORY URL CITATIONS:** Whenever ANY fact, statistic, benchmark, or quote comes from `web_search` or `map_search`, you MUST record its exact source title and URL and include it in:
  1. The `sources` list on every slide/section/workbook where that data appears, AND
  2. A dedicated **References & Data Sources** slide (PPTX), **References & Source URLs** section (DOCX), or **Sources_&_Citations** tab (XLSX).

## Stage 2: Content-Rich Blueprint & Visual Architecture
Plan rich, comprehensive content before generating:
- **PowerPoint (`.pptx`) — 8 to 14 slides (or more if requested):**
  - Never repeat the same layout twice in a row. Combine standard data layouts (`kpi_cards`, `chart_with_insights`, `two_column`, `table`) with **SmartArt vector diagram layouts** (`process_chevron`, `pillar_cards`, `hub_spoke`, `matrix_2x2`).
  - **Content Density Standard:** Every content slide must carry substantive detail—4 to 6 rich bullets (`Lead-in: 18–30 word analytical explanation with metrics/context`), 3–4 KPI cards with contextual deltas + bottom analytical panel, detailed speaker notes (3–5 sentences per slide), and slide-level `sources` citations.
- **Excel (`.xlsx`) — Multi-Tab Financial / Analytical Model:**
  - Include `Executive_Summary` (with KPI summary block + charts), `Inputs_Assumptions` (blue font `#0000FF` inputs), `Detailed_Model` (live Excel formulas `=SUM`, `=AVERAGE`, `=IF`, variance `%`, never hardcoded totals), and `Sources_&_Citations`.
  - Add an `executive_kpis` banner block at the top of summary sheets and embed `bar`, `line`, or `pie` charts.
- **Word (`.docx`) — Deep Analytical Report:**
  - Include executive cover banner, Document Control metadata table, comprehensive Executive Summary callout, KPI highlight strip, 5–8 numbered sections with multiple detailed paragraphs (3–5 sentences each), structured analytical bullet lists, embedded high-DPI `matplotlib` figures with captions, risk/comparison tables, and a complete **References & Source URLs** bibliography.

## Stage 3: Hybrid Execution (Declarative Engine + Bespoke Python Enhancement)
- **Mode A — Rich Declarative Engine (`create_powerpoint_deck`, `create_excel_workbook`, `create_word_document`):**
  - Use when the built-in SmartArt layouts (`process_chevron`, `pillar_cards`, `hub_spoke`, `matrix_2x2`), multi-series charts, formula sheets, and executive Word blocks match the deliverable. Always populate `sources` and full analytical bullets/paragraphs.
- **Mode B — Hybrid / Bespoke Custom Python Script (`outputs/_build_deliverable.py`):**
  - When the user asks for highly customized layouts, multi-chart dashboards, custom SmartArt topologies, or domain-specific financial models, you can EITHER:
    1. Generate the strong base deliverable using `create_powerpoint_deck` / `create_excel_workbook` / `create_word_document` AND refine/augment it via Python (`python-pptx`, `openpyxl`, `python-docx`), OR
    2. Write a bespoke Python builder script importing helpers directly from `core.office_tools`:
       `DESIGN_PALETTES`, `render_custom_chart_file`, `draw_smartart_process`, `draw_smartart_pillar_cards`, `draw_smartart_hub_spoke`, `draw_smartart_matrix`, and `open_office_file_externally`.
- Strip all raw `**` Markdown asterisks; use native bold runs. Format large numbers cleanly (`9.2M`, `₹1,25,000`, `24.5%`). Place chart legends above the plot (`bbox_to_anchor=(0.5, 1.12)`). Call `open_office_file_externally(output_path)` at the end of bespoke scripts.

## Stage 4: Inspection, Verification & Cleanup
- Call `read_office_document` on the generated file to verify all slides/sheets/sections, formulas, SmartArt text, and URL references are intact and non-empty.
- Delete any temporary helper `.py` or `.png` files after embedding, and present a thorough executive summary with clickable source URLs in chat.
""".strip()

# Security limits
_ALLOWED_EXTERNAL_LAUNCH_EXTS = {".xlsx", ".pptx", ".docx", ".pdf"}
_ALLOWED_OFFICE_READ_EXTS = {".xlsx", ".pptx", ".docx"}
_MAX_OFFICE_FILE_BYTES = 50 * 1024 * 1024         # 50 MB compressed archive limit
_MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024   # 100 MB total uncompressed limit
_MAX_ZIP_ENTRY_BYTES = 40 * 1024 * 1024           # 40 MB single archive member limit
_MAX_ZIP_ENTRIES = 2000
_MAX_ZIP_RATIO = 200.0

_MAX_EXCEL_SHEETS = 30
_MAX_EXCEL_ROWS = 5000
_MAX_EXCEL_COLS = 100
_MAX_EXCEL_FORMULA_LEN = 500
_MAX_PPTX_SLIDES = 50
_MAX_DOCX_SECTIONS = 50
_MAX_TABLE_ROWS = 60
_MAX_TABLE_COLS = 12
_MAX_CHART_CATEGORIES = 60
_MAX_CHART_SERIES = 12

_A1_RANGE_RE = re.compile(r"^[A-Za-z]{1,3}\d{1,6}(?::[A-Za-z]{1,3}\d{1,6})?$")
_FORMULA_FUNC_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.]*)\s*\(")
_FORBIDDEN_FORMULA_RE = re.compile(
    r"[\[\]|{}\`;@]|(?:https?|ftp|file):|\\\\|\b(?:cmd|powershell|pwsh|mshta|wscript|cscript)\b",
    re.IGNORECASE,
)
_FORMULA_LEAD_CHARS = ("=", "+", "-", "@", "\t", "\r", "|")

_ALLOWED_EXCEL_FUNCS = {
    "SUM", "AVERAGE", "AVG", "MIN", "MAX", "COUNT", "COUNTA", "COUNTBLANK",
    "COUNTIF", "COUNTIFS", "SUMIF", "SUMIFS", "AVERAGEIF", "AVERAGEIFS",
    "IF", "IFS", "IFERROR", "IFNA", "AND", "OR", "NOT", "XOR",
    "ROUND", "ROUNDUP", "ROUNDDOWN", "MROUND", "CEILING", "FLOOR",
    "ABS", "SQRT", "POWER", "MOD", "INT", "SIGN", "TRUNC",
    "MEDIAN", "MODE", "STDEV", "STDEV.S", "STDEV.P", "VAR", "VAR.S", "VAR.P",
    "PERCENTILE", "PERCENTILE.INC", "QUARTILE", "RANK", "LARGE", "SMALL",
    "NPV", "IRR", "XIRR", "XNPV", "PMT", "FV", "PV", "RATE", "NPER", "IPMT", "PPMT", "SLN",
    "VLOOKUP", "HLOOKUP", "XLOOKUP", "INDEX", "MATCH", "CHOOSE", "SUMPRODUCT", "PRODUCT",
    "LOG", "LOG10", "LN", "EXP", "LEN", "LEFT", "RIGHT", "MID",
    "CONCAT", "CONCATENATE", "TEXT", "UPPER", "LOWER", "PROPER", "TRIM",
    "TODAY", "NOW", "DATE", "YEAR", "MONTH", "DAY", "EDATE", "EOMONTH", "DATEDIF", "NETWORKDAYS",
    "TRUE", "FALSE", "ISBLANK", "ISNUMBER", "ISTEXT", "ISERROR", "ISNA",
}


# ---------------------------------------------------------------------------
# Security & formatting helpers
# ---------------------------------------------------------------------------

def _ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def _is_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    if hasattr(os.path, "isjunction"):
        try:
            return bool(os.path.isjunction(path))
        except OSError:
            return False
    return False


def _strip_md_bold(text: str) -> str:
    """Removes raw **markdown** asterisks so native PowerPoint/Word bold runs render cleanly."""
    return re.sub(r"\*\*(.+?)\*\*", r"\1", str(text)).strip()


def _safe_http_url(raw_url: Any) -> str:
    """Allows strictly http:// or https:// URLs without control chars or embedded credentials."""
    s = str(raw_url or "").strip()
    if not s or len(s) > 2048 or any(ord(ch) <= 32 for ch in s):
        return ""
    try:
        parsed = urlsplit(s)
    except ValueError:
        return ""
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return ""
    if not parsed.hostname or parsed.username or parsed.password:
        return ""
    return s


def _neutralize_excel_text(val: Any) -> str:
    """Neutralizes spreadsheet formula-injection prefixes on text cells."""
    text = _strip_md_bold(str(val))
    if text and text[0] in _FORMULA_LEAD_CHARS:
        return "'" + text
    return text


def _is_safe_excel_formula(expr: str) -> bool:
    """Validates an intentional Excel formula against function allowlist & DDE/external-link blocks."""
    if not isinstance(expr, str):
        return False
    s = expr.strip()
    if not s.startswith("=") or len(s) > _MAX_EXCEL_FORMULA_LEN:
        return False
    if any(ord(ch) < 32 and ch != " " for ch in s):
        return False
    if _FORBIDDEN_FORMULA_RE.search(s):
        return False
    for match in _FORMULA_FUNC_RE.finditer(s):
        fn_name = match.group(1).upper()
        if fn_name not in _ALLOWED_EXCEL_FUNCS:
            return False
    return True


def _format_compact_num(val: float) -> str:
    """Formats large numbers into readable M/K labels instead of scientific notation."""
    if not math.isfinite(val):
        return "0"
    abs_v = abs(val)
    if abs_v >= 1_000_000:
        return f"{val / 1_000_000:.2f}M".rstrip("0").rstrip(".")
    if abs_v >= 10_000:
        return f"{val / 1_000:.1f}K".rstrip("0").rstrip(".")
    if float(val).is_integer():
        return f"{int(val):,}"
    return f"{val:,.2f}"


def _normalize_sources(raw_sources: Any) -> list[dict[str, str]]:
    """Normalizes flexible source inputs into [{'title', 'url', 'date'}] with URL validation."""
    if not raw_sources:
        return []
    if isinstance(raw_sources, (str, dict)):
        raw_sources = [raw_sources]
    if not isinstance(raw_sources, list):
        return []
    normalized: list[dict[str, str]] = []
    for item in raw_sources[:50]:
        if isinstance(item, dict):
            url = _safe_http_url(item.get("url") or item.get("link") or item.get("href") or "")
            raw_title = item.get("title") or item.get("name") or item.get("source") or url
            title = _strip_md_bold(str(raw_title))[:240]
            pub_date = str(item.get("date") or "").strip()[:64]
            if url or title:
                normalized.append({"title": title, "url": url, "date": pub_date})
        elif isinstance(item, str) and item.strip():
            s = item.strip()[:500]
            url_match = re.search(r"(https?://[^\s)\]]+)", s)
            url = _safe_http_url(url_match.group(1)) if url_match else ""
            title = s.replace(url_match.group(1), "").strip(" -|:()") if url_match else s
            title = _strip_md_bold(title or url)[:240]
            if url or title:
                normalized.append({"title": title, "url": url, "date": ""})
    return normalized


def _atomic_save_office_doc(save_fn, target_path: Path) -> None:
    """Saves an Office document atomically via a temp file in the destination folder."""
    _ensure_parent(target_path)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target_path.parent),
        prefix=f".{target_path.name}.",
        suffix=target_path.suffix or ".tmp",
    )
    os.close(fd)
    try:
        save_fn(tmp_name)
        os.replace(tmp_name, target_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _validate_office_zip(target_path: Path) -> None:
    """Rejects oversized, malformed, zip-slip, or zip-bomb OOXML archives before parsing."""
    if _is_reparse_point(target_path):
        raise ValueError("Refusing to read symbolic link or junction.")
    resolved = target_path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"Not a regular file: {target_path.name}")
    if resolved.suffix.lower() not in _ALLOWED_OFFICE_READ_EXTS:
        raise ValueError(f"Unsupported Office extension: {resolved.suffix}")

    file_size = resolved.stat().st_size
    if file_size > _MAX_OFFICE_FILE_BYTES:
        raise ValueError(
            f"Office file exceeds maximum allowed size ({_MAX_OFFICE_FILE_BYTES // (1024 * 1024)} MB)."
        )

    try:
        with zipfile.ZipFile(resolved, "r") as zf:
            infos = zf.infolist()
            if len(infos) > _MAX_ZIP_ENTRIES:
                raise ValueError("Office archive contains too many entries (possible zip bomb).")

            total_uncompressed = 0
            for info in infos:
                name = info.filename
                if (
                    "\x00" in name
                    or name.startswith(("/", "\\"))
                    or ".." in Path(name.replace("\\", "/")).parts
                    or (os.name == "nt" and ":" in name)
                ):
                    raise ValueError(f"Office archive contains unsafe member path: {name!r}")

                if info.file_size < 0 or info.file_size > _MAX_ZIP_ENTRY_BYTES:
                    raise ValueError("Office archive member exceeds maximum uncompressed size limit.")

                total_uncompressed += info.file_size
                if total_uncompressed > _MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise ValueError("Office archive uncompressed size exceeds safety limit (possible zip bomb).")

                if info.compress_size > 0 and info.file_size > 1_000_000:
                    ratio = info.file_size / float(info.compress_size)
                    if ratio > _MAX_ZIP_RATIO:
                        raise ValueError("Office archive compression ratio exceeds safety limit (possible zip bomb).")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Corrupted or invalid Office archive: {exc}") from exc


def open_office_file_externally(
    file_path: str | Path,
    allowed_root: str | Path | None = None,
) -> None:
    """
    Launches a generated .xlsx, .pptx, .docx, or .pdf document in the OS default viewer.
    Restricts extensions, rejects symlinks/junctions, and enforces directory containment.
    """
    raw_p = Path(file_path)
    if _is_reparse_point(raw_p):
        raise ValueError("Refusing to launch symbolic link or junction.")
    try:
        p = raw_p.resolve(strict=True)
    except OSError:
        return
    if not p.is_file():
        return
    if p.suffix.lower() not in _ALLOWED_EXTERNAL_LAUNCH_EXTS:
        raise ValueError(
            f"Refusing to launch unsupported file type '{p.suffix}'. "
            "Allowed types: .xlsx, .pptx, .docx, .pdf."
        )

    base = Path(allowed_root).resolve() if allowed_root is not None else Path.cwd().resolve()
    if not p.is_relative_to(base):
        raise ValueError(f"Refusing to launch file outside allowed directory: {base}")
    if os.name == "nt" and any(":" in part for part in p.relative_to(base).parts):
        raise ValueError("Refusing to launch path containing alternate data stream syntax.")

    try:
        if os.name == "nt":
            os.startfile(str(p))
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(p)])
        else:
            subprocess.Popen(["xdg-open", str(p)])
    except Exception:
        pass


def render_custom_chart_file(
    output_png: str | Path,
    kind: str,
    title: str,
    categories: list[str],
    series: list[dict],
    y_label: str = "",
    dark_bg: bool = False,
) -> str:
    """Renders a high-DPI PNG chart atomically so custom scripts can embed it."""
    out_p = Path(output_png)
    if out_p.suffix.lower() != ".png":
        raise ValueError("Chart output file must use the '.png' extension.")
    buf = _render_matplotlib_chart(
        {"type": kind, "title": title, "categories": categories, "series": series, "y_label": y_label},
        dark_bg=dark_bg,
    )
    if not buf:
        raise ValueError("Invalid chart series or categories.")
    data = buf.read()
    _ensure_parent(out_p)
    fd, tmp_name = tempfile.mkstemp(dir=str(out_p.parent), prefix=f".{out_p.name}.", suffix=".png")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, out_p)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return str(out_p)


def _safe_float(val: Any) -> float:
    try:
        num = float(val)
        return num if math.isfinite(num) else 0.0
    except (TypeError, ValueError):
        return 0.0


def _render_matplotlib_chart(chart_spec: dict, dark_bg: bool = False) -> io.BytesIO | None:
    """Renders a high-DPI PNG chart via matplotlib with bounded dimensions and finite values."""
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.ticker import FuncFormatter
    except ImportError:
        return None

    if not isinstance(chart_spec, dict):
        return None

    chart_type = str(chart_spec.get("type") or chart_spec.get("chart_type") or "bar").lower()
    title = _strip_md_bold(str(chart_spec.get("title", "")))[:160]
    raw_cats = chart_spec.get("categories") or chart_spec.get("labels") or chart_spec.get("x") or []
    if not isinstance(raw_cats, list):
        return None
    categories = [_strip_md_bold(c)[:60] for c in raw_cats[:_MAX_CHART_CATEGORIES]]

    raw_series = chart_spec.get("series") or chart_spec.get("datasets") or []
    series_list: list[dict] = []
    if isinstance(raw_series, dict):
        for s_name, s_vals in list(raw_series.items())[:_MAX_CHART_SERIES]:
            if isinstance(s_vals, list):
                series_list.append({"name": str(s_name)[:60], "values": s_vals[:_MAX_CHART_CATEGORIES]})
    elif isinstance(raw_series, list):
        for idx, item in enumerate(raw_series[:_MAX_CHART_SERIES]):
            if isinstance(item, dict):
                vals = item.get("values") or item.get("data") or item.get("y") or []
                if isinstance(vals, list):
                    series_list.append({
                        "name": str(item.get("name") or item.get("label") or f"Series {idx + 1}")[:60],
                        "values": vals[:_MAX_CHART_CATEGORIES],
                    })
            elif isinstance(item, (int, float)):
                series_list = [{"name": title or "Value", "values": raw_series[:_MAX_CHART_CATEGORIES]}]
                break

    if not series_list and isinstance(chart_spec.get("values"), list):
        series_list = [{"name": title or "Value", "values": chart_spec["values"][:_MAX_CHART_CATEGORIES]}]

    y_label = _strip_md_bold(str(chart_spec.get("y_label", "")))[:80]

    if not categories or not series_list:
        return None

    palette = ["#38BDF8", "#10B981", "#F59E0B", "#A78BFA", "#F472B6", "#22D3EE"]
    bg_color = "#1E293B" if dark_bg else "#FFFFFF"
    fg_color = "#F8FAFC" if dark_bg else "#1E293B"
    grid_color = "#334155" if dark_bg else "#E2E8F0"

    fig, ax = plt.subplots(figsize=(7.0, 4.3), dpi=240)
    fig.patch.set_facecolor(bg_color)
    ax.set_facecolor(bg_color)

    if chart_type == "pie":
        values = [max(0.0, _safe_float(v)) for v in series_list[0].get("values", [])[: len(categories)]]
        if not values or sum(values) == 0:
            plt.close(fig)
            return None
        _wedges, _texts, autotexts = ax.pie(
            values,
            labels=categories[: len(values)],
            autopct="%1.1f%%",
            startangle=140,
            colors=palette[: len(values)],
            textprops={"color": fg_color, "fontsize": 9},
        )
        for at in autotexts:
            at.set_color("#0F172A" if dark_bg else "#FFFFFF")
            at.set_fontweight("bold")
        ax.axis("equal")
    else:
        import numpy as np

        x = np.arange(len(categories))
        n_series = len(series_list)
        total_width = 0.72
        bar_w = total_width / max(1, n_series)

        for idx, s in enumerate(series_list):
            vals = [_safe_float(v) for v in s.get("values", [])[: len(categories)]]
            if len(vals) < len(categories):
                vals.extend([0.0] * (len(categories) - len(vals)))
            label = _strip_md_bold(s.get("name", f"Series {idx + 1}"))
            color = palette[idx % len(palette)]
            if chart_type == "line":
                ax.plot(x, vals, marker="o", linewidth=2.5, label=label, color=color)
                for xi, yi in zip(x, vals):
                    ax.annotate(
                        _format_compact_num(yi),
                        (xi, yi),
                        textcoords="offset points",
                        xytext=(0, 7),
                        ha="center",
                        fontsize=8,
                        color=fg_color,
                    )
            else:
                offset = (idx - (n_series - 1) / 2.0) * bar_w
                bars = ax.bar(x + offset, vals, width=bar_w * 0.9, label=label, color=color)
                for b in bars:
                    h = b.get_height()
                    ax.annotate(
                        _format_compact_num(h),
                        xy=(b.get_x() + b.get_width() / 2, h),
                        xytext=(0, 3),
                        textcoords="offset points",
                        ha="center",
                        va="bottom",
                        fontsize=8,
                        color=fg_color,
                    )

        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: _format_compact_num(v)))
        ax.set_xticks(x)
        ax.set_xticklabels(categories, rotation=15 if len(categories) > 5 else 0, fontsize=8.5, color=fg_color)
        ax.tick_params(axis="y", colors=fg_color, labelsize=8.5)
        if y_label:
            ax.set_ylabel(y_label, color=fg_color, fontsize=9)
        ax.grid(axis="y", linestyle="--", alpha=0.45, color=grid_color)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_color(grid_color)
        ax.spines["bottom"].set_color(grid_color)

        if n_series > 1:
            leg = ax.legend(
                frameon=False,
                fontsize=8.5,
                loc="upper center",
                bbox_to_anchor=(0.5, 1.12),
                ncol=min(n_series, 3),
            )
            for txt in leg.get_texts():
                txt.set_color(fg_color)

    if title:
        ax.set_title(
            title,
            color=fg_color,
            fontsize=11.5,
            fontweight="bold",
            pad=30 if (chart_type != "pie" and len(series_list) > 1) else 12,
        )

    plt.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=240, facecolor=bg_color)
    plt.close(fig)
    buf.seek(0)
    return buf


# =====================================================================
# 1. PROFESSIONAL EXCEL WORKBOOK GENERATOR (.xlsx)
# =====================================================================
def build_excel_workbook(target_path: Path, spec: dict) -> str:
    try:
        import openpyxl
        from openpyxl.chart import BarChart, LineChart, PieChart, Reference
        from openpyxl.formatting.rule import CellIsRule, ColorScaleRule
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
        from openpyxl.utils import get_column_letter
    except ImportError as exc:
        raise ImportError("openpyxl is not installed. Run `pip install openpyxl`.") from exc

    wb = openpyxl.Workbook()
    default_ws = wb.active
    wb.remove(default_ws)

    raw_sheets = spec.get("sheets", [])
    if not isinstance(raw_sheets, list) or not raw_sheets:
        raise ValueError("Workbook specification must include at least one sheet in 'sheets'.")
    sheets_spec = [dict(s) for s in raw_sheets[:_MAX_EXCEL_SHEETS] if isinstance(s, dict)]
    if not sheets_spec:
        raise ValueError("Workbook specification must contain valid sheet objects.")

    # Auto-append a dedicated Sources & Citations worksheet (formulas strictly disabled on this sheet)
    all_sources = _normalize_sources(spec.get("sources"))
    for s_cfg in sheets_spec:
        all_sources.extend(_normalize_sources(s_cfg.get("sources")))
    dedup_sources: list[dict[str, str]] = []
    seen_s: set[str] = set()
    for src in all_sources:
        key = src["url"] or src["title"]
        if key and key not in seen_s:
            seen_s.add(key)
            dedup_sources.append(src)

    if dedup_sources and not any("source" in str(s.get("name", "")).lower() for s in sheets_spec):
        sheets_spec.append({
            "name": "Sources_&_Citations",
            "title": "Verified Data Sources & Web References",
            "subtitle": "All external benchmarks, statistics, and regulatory/market facts cited in this workbook.",
            "headers": ["Ref #", "Source / Publication Title", "Date", "Reference URL"],
            "rows": [
                [f"[{i}]", src["title"], src.get("date") or "Verified", src["url"] or "Workspace / Direct"]
                for i, src in enumerate(dedup_sources, 1)
            ],
            "_allow_formulas": False,
        })

    header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    kpi_bg_fill = PatternFill(start_color="F0F7FF", end_color="F0F7FF", fill_type="solid")
    zebra_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    total_fill = PatternFill(start_color="EEF2F6", end_color="EEF2F6", fill_type="solid")
    note_fill = PatternFill(start_color="FFFBEB", end_color="FFFBEB", fill_type="solid")

    font_title = Font(name="Calibri", size=15, bold=True, color="1F4E78")
    font_subtitle = Font(name="Calibri", size=10, italic=True, color="475569")
    font_header = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    font_input = Font(name="Calibri", size=10, bold=False, color="0000FF")    # Blue for hardcoded inputs
    font_formula = Font(name="Calibri", size=10, bold=False, color="000000")  # Black for formulas
    font_text = Font(name="Calibri", size=10, bold=False, color="1E293B")
    font_total = Font(name="Calibri", size=10, bold=True, color="0F172A")
    font_kpi_val = Font(name="Calibri", size=14, bold=True, color="0284C7")
    font_kpi_lbl = Font(name="Calibri", size=9, bold=True, color="334155")

    thin_side = Side(border_style="thin", color="CBD5E1")
    accent_side = Side(border_style="medium", color="0284C7")
    double_bottom = Side(border_style="double", color="1F4E78")
    top_thin = Side(border_style="thin", color="1F4E78")
    grid_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)
    kpi_border = Border(left=accent_side, right=thin_side, top=thin_side, bottom=thin_side)
    total_border = Border(top=top_thin, bottom=double_bottom, left=thin_side, right=thin_side)

    created_sheets = []
    for s_idx, sheet_cfg in enumerate(sheets_spec):
        raw_name = str(sheet_cfg.get("name") or f"Sheet{s_idx + 1}")[:31]
        safe_name = re.sub(r"[\\/*?:\[\]]", "_", raw_name).strip("'") or f"Sheet{s_idx + 1}"
        allow_formulas = bool(sheet_cfg.get("_allow_formulas", True)) and "source" not in safe_name.lower()

        ws = wb.create_sheet(title=safe_name)
        ws.views.sheetView[0].showGridLines = True

        title = sheet_cfg.get("title", "")
        subtitle = sheet_cfg.get("subtitle", "")
        exec_kpis = sheet_cfg.get("executive_kpis", [])
        headers = list(sheet_cfg.get("headers", []))[:_MAX_EXCEL_COLS]
        rows = list(sheet_cfg.get("rows", []))[:_MAX_EXCEL_ROWS]
        col_formats = sheet_cfg.get("number_formats", {})
        if not isinstance(col_formats, dict):
            col_formats = {}
        total_row_indices = set()
        for idx_val in (sheet_cfg.get("total_rows") or []):
            try:
                total_row_indices.add(int(idx_val))
            except (TypeError, ValueError):
                continue
        notes = sheet_cfg.get("notes", [])

        curr_row = 1
        if title:
            c_t = ws.cell(row=curr_row, column=1, value=_neutralize_excel_text(title))
            c_t.font = font_title
            c_t.data_type = "s"
            curr_row += 1
        if subtitle:
            c_s = ws.cell(row=curr_row, column=1, value=_neutralize_excel_text(subtitle))
            c_s.font = font_subtitle
            c_s.data_type = "s"
            curr_row += 1
        if title or subtitle:
            curr_row += 1

        # Optional Top KPI Strip on Summary Sheets
        if isinstance(exec_kpis, list) and exec_kpis:
            for k_idx, kpi in enumerate(exec_kpis[:6], 1):
                if not isinstance(kpi, dict):
                    continue
                c_lbl = ws.cell(row=curr_row, column=k_idx, value=_neutralize_excel_text(kpi.get("label", "")))
                c_lbl.data_type = "s"
                c_lbl.font = font_kpi_lbl
                c_lbl.fill = kpi_bg_fill
                c_lbl.border = kpi_border
                c_lbl.alignment = Alignment(horizontal="center", vertical="center")

                raw_kv = kpi.get("value", "")
                if isinstance(raw_kv, (int, float)) and not isinstance(raw_kv, bool) and math.isfinite(float(raw_kv)):
                    c_val = ws.cell(row=curr_row + 1, column=k_idx, value=raw_kv)
                elif allow_formulas and isinstance(raw_kv, str) and _is_safe_excel_formula(raw_kv):
                    c_val = ws.cell(row=curr_row + 1, column=k_idx, value=raw_kv.strip())
                else:
                    c_val = ws.cell(row=curr_row + 1, column=k_idx, value=_neutralize_excel_text(raw_kv))
                    c_val.data_type = "s"

                c_val.font = font_kpi_val
                c_val.fill = kpi_bg_fill
                c_val.border = kpi_border
                c_val.alignment = Alignment(horizontal="center", vertical="center")
                fmt = kpi.get("number_format")
                if isinstance(fmt, str) and len(fmt) <= 64 and not any(ord(ch) < 32 for ch in fmt):
                    c_val.number_format = fmt
            ws.row_dimensions[curr_row].height = 18
            ws.row_dimensions[curr_row + 1].height = 26
            curr_row += 3

        header_row_idx = curr_row
        if headers:
            for c_idx, h_text in enumerate(headers, 1):
                cell = ws.cell(row=header_row_idx, column=c_idx, value=_neutralize_excel_text(h_text))
                cell.data_type = "s"
                cell.font = font_header
                cell.fill = header_fill
                cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
                cell.border = grid_border
            ws.row_dimensions[header_row_idx].height = 26
            curr_row += 1

        data_start_row = curr_row
        for r_idx, row_vals in enumerate(rows):
            if not isinstance(row_vals, list):
                continue
            clipped_row = row_vals[:_MAX_EXCEL_COLS]
            is_total = r_idx in total_row_indices or (
                len(clipped_row) > 0
                and isinstance(clipped_row[0], str)
                and clipped_row[0].strip().lower().startswith(
                    ("total", "grand total", "net ", "ebitda", "npv", "irr")
                )
            )
            for c_idx, val in enumerate(clipped_row, 1):
                is_formula = False
                is_numeric = isinstance(val, (int, float)) and not isinstance(val, bool)

                if is_numeric and math.isfinite(float(val)):
                    cell = ws.cell(row=curr_row, column=c_idx, value=val)
                elif allow_formulas and isinstance(val, str) and _is_safe_excel_formula(val):
                    cell = ws.cell(row=curr_row, column=c_idx, value=val.strip())
                    is_formula = True
                elif val is None:
                    cell = ws.cell(row=curr_row, column=c_idx, value="")
                else:
                    cell = ws.cell(row=curr_row, column=c_idx, value=_neutralize_excel_text(val))
                    cell.data_type = "s"

                col_letter = get_column_letter(c_idx)
                if is_total:
                    cell.font = font_total
                    cell.fill = total_fill
                    cell.border = total_border
                else:
                    if is_formula:
                        cell.font = font_formula
                    elif is_numeric:
                        cell.font = font_input
                    else:
                        cell.font = font_text
                    if r_idx % 2 == 1:
                        cell.fill = zebra_fill
                    cell.border = grid_border

                if is_numeric or is_formula:
                    cell.alignment = Alignment(horizontal="right", vertical="center")
                else:
                    cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)

                fmt = col_formats.get(col_letter) or col_formats.get(str(c_idx))
                if isinstance(fmt, str) and len(fmt) <= 64 and not any(ord(ch) < 32 for ch in fmt):
                    cell.number_format = fmt
            ws.row_dimensions[curr_row].height = 21
            curr_row += 1

        data_end_row = max(data_start_row, curr_row - 1)

        if headers and rows:
            ws.freeze_panes = f"A{header_row_idx + 1}"
            last_col_letter = get_column_letter(len(headers))
            ws.auto_filter.ref = f"A{header_row_idx}:{last_col_letter}{data_end_row}"

        for cf in (sheet_cfg.get("conditional_rules") or []):
            if not isinstance(cf, dict):
                continue
            cell_range = str(cf.get("range") or "").strip()
            rule_type = str(cf.get("type") or "color_scale").strip().lower()
            if not _A1_RANGE_RE.match(cell_range):
                continue
            if rule_type == "color_scale":
                ws.conditional_formatting.add(
                    cell_range,
                    ColorScaleRule(
                        start_type="min", start_color="F8696B",
                        mid_type="percentile", mid_value=50, mid_color="FFEB84",
                        end_type="max", end_color="63BE7B",
                    ),
                )
            elif rule_type in ("greater_than", "less_than"):
                raw_thr = cf.get("value", 0)
                try:
                    thr_num = float(raw_thr)
                    if not math.isfinite(thr_num):
                        continue
                except (TypeError, ValueError):
                    continue
                if rule_type == "greater_than":
                    fill_obj = PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid")
                    font_obj = Font(color="166534", bold=True)
                    op = "greaterThan"
                else:
                    fill_obj = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
                    font_obj = Font(color="991B1B", bold=True)
                    op = "lessThan"
                ws.conditional_formatting.add(
                    cell_range,
                    CellIsRule(operator=op, formula=[str(thr_num)], fill=fill_obj, font=font_obj),
                )

        if isinstance(notes, list) and notes:
            curr_row += 1
            for note_line in notes[:20]:
                nc = ws.cell(row=curr_row, column=1, value=_neutralize_excel_text(f"Note: {note_line}"))
                nc.data_type = "s"
                nc.font = Font(name="Calibri", size=9.5, italic=True, color="78350F")
                nc.fill = note_fill
                curr_row += 1

        chart_cfg = sheet_cfg.get("chart")
        if isinstance(chart_cfg, dict) and headers and rows:
            ctype = str(chart_cfg.get("type") or "bar").lower()
            chart_obj = LineChart() if ctype == "line" else (PieChart() if ctype == "pie" else BarChart())
            chart_obj.title = _strip_md_bold(str(chart_cfg.get("title", f"{safe_name} Overview")))[:120]
            chart_obj.style = 10
            chart_obj.width = 18
            chart_obj.height = 10

            try:
                cat_col = min(max(1, int(chart_cfg.get("category_col", 1))), len(headers))
            except (TypeError, ValueError):
                cat_col = 1

            raw_val_cols = chart_cfg.get("value_cols", list(range(2, len(headers) + 1)))
            val_cols = []
            if isinstance(raw_val_cols, list):
                for vc in raw_val_cols[:_MAX_CHART_SERIES]:
                    try:
                        ci = int(vc)
                        if 1 <= ci <= len(headers):
                            val_cols.append(ci)
                    except (TypeError, ValueError):
                        continue

            end_chart_row = data_end_row - (1 if total_row_indices else 0)
            if end_chart_row >= data_start_row and val_cols:
                cats = Reference(ws, min_col=cat_col, min_row=data_start_row, max_row=end_chart_row)
                for vc in val_cols:
                    data_ref = Reference(ws, min_col=vc, min_row=header_row_idx, max_row=end_chart_row)
                    chart_obj.add_data(data_ref, titles_from_data=True)
                chart_obj.set_categories(cats)
                raw_anchor = str(chart_cfg.get("anchor", f"A{curr_row + 1}")).strip()
                anchor_cell = raw_anchor if _A1_RANGE_RE.match(raw_anchor) and ":" not in raw_anchor else f"A{curr_row + 1}"
                ws.add_chart(chart_obj, anchor_cell)

        for col in ws.columns:
            col_letter = get_column_letter(col[0].column)
            max_len = 0
            for cell in col:
                if cell.row < header_row_idx:
                    continue
                val_str = str(cell.value or "")
                if val_str.startswith("="):
                    val_str = "123,456.78"
                max_len = max(max_len, len(val_str))
            ws.column_dimensions[col_letter].width = min(max(max_len + 5, 13), 54)

        created_sheets.append(f"{safe_name} ({len(rows)} rows)")

    _atomic_save_office_doc(wb.save, target_path)
    return f"Created Excel workbook `{target_path.name}` with sheets: {', '.join(created_sheets)}."


# =====================================================================
# 2. SMARTART VECTOR HELPERS (Usable by Declarative Deck & Custom Scripts)
# =====================================================================
def draw_smartart_process(slide, steps: list[dict], pal: dict, is_dark: bool = False) -> None:
    """Renders an interlocking SmartArt chevron process flow with numbered badges & rich detail cards."""
    from pptx.dml.color import RGBColor
    from pptx.enum.shapes import MSO_SHAPE
    from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
    from pptx.util import Inches, Pt

    items = steps[:5]
    n = max(1, len(items))
    margin_x = 0.7
    total_w = 11.93
    gap = 0.14
    step_w = (total_w - gap * (n - 1)) / n

    for idx, st in enumerate(items):
        lx = Inches(margin_x + idx * (step_w + gap))
        shape_type = MSO_SHAPE.PENTAGON if idx == 0 else MSO_SHAPE.CHEVRON
        chev = slide.shapes.add_shape(shape_type, lx, Inches(1.52), Inches(step_w), Inches(0.68))
        chev.fill.solid()
        chev.fill.fore_color.rgb = pal["accent"] if idx % 2 == 0 else pal["primary"]
        chev.line.fill.background()

        ctf = chev.text_frame
        ctf.word_wrap = True
        ctf.vertical_anchor = MSO_ANCHOR.MIDDLE
        ctf.margin_left = Inches(0.24 if idx > 0 else 0.12)
        ctf.margin_right = Inches(0.18)
        cp = ctf.paragraphs[0]
        cp.alignment = PP_ALIGN.CENTER
        cp.text = _strip_md_bold(st.get("phase") or f"Stage {idx + 1}")
        cp.font.name = "Segoe UI"
        cp.font.size = Pt(13)
        cp.font.bold = True
        cp.font.color.rgb = RGBColor(15, 23, 42) if (is_dark and idx % 2 == 0) else RGBColor(255, 255, 255)

        conn = slide.shapes.add_shape(
            MSO_SHAPE.ISOSCELES_TRIANGLE,
            lx + Inches(step_w / 2 - 0.14),
            Inches(2.22),
            Inches(0.28),
            Inches(0.16),
        )
        conn.rotation = 180.0
        conn.fill.solid()
        conn.fill.fore_color.rgb = pal["accent"]
        conn.line.fill.background()

        card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, lx, Inches(2.42), Inches(step_w), Inches(4.25))
        card.fill.solid()
        card.fill.fore_color.rgb = pal["card_bg"]
        card.line.color.rgb = pal["border"]

        tb = slide.shapes.add_textbox(lx + Inches(0.14), Inches(2.55), Inches(step_w - 0.28), Inches(4.0))
        tf = tb.text_frame
        tf.word_wrap = True
        p0 = tf.paragraphs[0]
        p0.text = _strip_md_bold(st.get("title", ""))
        p0.font.name = "Segoe UI"
        p0.font.size = Pt(14.5)
        p0.font.bold = True
        p0.font.color.rgb = pal["accent"] if is_dark else pal["primary"]
        p0.space_after = Pt(8)

        raw_detail = st.get("bullets") or st.get("detail") or st.get("description") or ""
        lines = (
            [_strip_md_bold(x) for x in raw_detail if str(x).strip()]
            if isinstance(raw_detail, list)
            else [_strip_md_bold(x) for x in str(raw_detail).split("\n") if x.strip()]
        )
        for line in lines[:10]:
            p = tf.add_paragraph()
            p.space_after = Pt(6)
            p.line_spacing = 1.16
            if ":" in line and len(line.split(":", 1)[0]) <= 30:
                lead, rest = line.split(":", 1)
                r1 = p.add_run()
                r1.text = f"• {lead.strip()}: "
                r1.font.name = "Segoe UI"
                r1.font.size = Pt(12.5)
                r1.font.bold = True
                r1.font.color.rgb = pal["primary"]
                r2 = p.add_run()
                r2.text = rest.strip()
                r2.font.name = "Segoe UI"
                r2.font.size = Pt(12.5)
                r2.font.color.rgb = pal["text"]
            else:
                p.text = f"• {line}" if not line.startswith(("•", "-")) else line
                p.font.name = "Segoe UI"
                p.font.size = Pt(12.5)
                p.font.color.rgb = pal["text"]


def draw_smartart_pillar_cards(slide, pillars: list[dict], pal: dict, is_dark: bool = False) -> None:
    """Renders 3-4 vertical SmartArt architectural/strategic pillars with header banners & bullet breakdowns."""
    from pptx.dml.color import RGBColor
    from pptx.enum.shapes import MSO_SHAPE
    from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
    from pptx.util import Inches, Pt

    items = pillars[:4]
    n = max(1, len(items))
    gap = 0.28
    card_w = (11.93 - gap * (n - 1)) / n

    for idx, pil in enumerate(items):
        lx = Inches(0.7 + idx * (card_w + gap))

        hdr = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, lx, Inches(1.52), Inches(card_w), Inches(0.88))
        hdr.fill.solid()
        hdr.fill.fore_color.rgb = pal["primary"] if not is_dark else pal["accent"]
        hdr.line.fill.background()

        htf = hdr.text_frame
        htf.word_wrap = True
        htf.vertical_anchor = MSO_ANCHOR.MIDDLE
        hp = htf.paragraphs[0]
        hp.alignment = PP_ALIGN.CENTER
        hp.text = _strip_md_bold(pil.get("title") or f"Pillar {idx + 1}")
        hp.font.name = "Segoe UI"
        hp.font.size = Pt(15)
        hp.font.bold = True
        hp.font.color.rgb = RGBColor(15, 23, 42) if is_dark else RGBColor(255, 255, 255)

        if pil.get("tag") or pil.get("metric"):
            hp2 = htf.add_paragraph()
            hp2.alignment = PP_ALIGN.CENTER
            hp2.text = _strip_md_bold(pil.get("tag") or pil.get("metric"))
            hp2.font.name = "Segoe UI"
            hp2.font.size = Pt(11.5)
            hp2.font.color.rgb = RGBColor(30, 41, 59) if is_dark else RGBColor(186, 230, 253)

        body = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, lx, Inches(2.48), Inches(card_w), Inches(4.2))
        body.fill.solid()
        body.fill.fore_color.rgb = pal["card_bg"]
        body.line.color.rgb = pal["border"]

        btb = slide.shapes.add_textbox(lx + Inches(0.15), Inches(2.6), Inches(card_w - 0.3), Inches(3.95))
        btf = btb.text_frame
        btf.word_wrap = True
        bullets = pil.get("bullets") or pil.get("items") or []
        if isinstance(bullets, str):
            bullets = [x.strip() for x in bullets.split("\n") if x.strip()]

        for b_idx, raw_b in enumerate(bullets[:10]):
            p = btf.paragraphs[0] if b_idx == 0 else btf.add_paragraph()
            p.space_after = Pt(7)
            p.line_spacing = 1.18
            clean = _strip_md_bold(raw_b)
            if ":" in clean and len(clean.split(":", 1)[0]) <= 32:
                lead, rest = clean.split(":", 1)
                r1 = p.add_run()
                r1.text = f"▪ {lead.strip()}: "
                r1.font.name = "Segoe UI"
                r1.font.size = Pt(13)
                r1.font.bold = True
                r1.font.color.rgb = pal["accent"] if is_dark else pal["primary"]
                r2 = p.add_run()
                r2.text = rest.strip()
                r2.font.name = "Segoe UI"
                r2.font.size = Pt(13)
                r2.font.color.rgb = pal["text"]
            else:
                p.text = f"▪ {clean}"
                p.font.name = "Segoe UI"
                p.font.size = Pt(13)
                p.font.color.rgb = pal["text"]


def draw_smartart_hub_spoke(
    slide,
    hub_title: str,
    hub_subtitle: str,
    spokes: list[dict],
    pal: dict,
    is_dark: bool = False,
) -> None:
    """Renders a SmartArt Radial Hub-and-Spoke diagram with connector lines and 4-6 satellite nodes."""
    from pptx.dml.color import RGBColor
    from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
    from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
    from pptx.util import Inches, Pt

    cx, cy = 6.666, 4.12
    hub_w, hub_h = 3.1, 1.55

    items = spokes[:6]
    positions = [
        (0.75, 1.65),
        (9.18, 1.65),
        (0.75, 3.45),
        (9.18, 3.45),
        (0.75, 5.25),
        (9.18, 5.25),
    ]
    if len(items) <= 4:
        positions = [(0.75, 1.85), (9.18, 1.85), (0.75, 4.55), (9.18, 4.55)]

    node_w = 3.4
    node_h = 1.55 if len(items) > 4 else 2.05

    for nx, ny in positions[: len(items)]:
        target_x = nx + node_w if nx < cx else nx
        target_y = ny + node_h / 2.0
        conn = slide.shapes.add_connector(
            MSO_CONNECTOR.STRAIGHT,
            Inches(cx),
            Inches(cy),
            Inches(target_x),
            Inches(target_y),
        )
        conn.line.color.rgb = pal["accent"]
        conn.line.width = Pt(2.0)

    for idx, spk in enumerate(items):
        nx, ny = positions[idx]
        card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(nx), Inches(ny), Inches(node_w), Inches(node_h))
        card.fill.solid()
        card.fill.fore_color.rgb = pal["card_bg"]
        card.line.color.rgb = pal["accent"]
        card.line.width = Pt(1.5)

        tb = slide.shapes.add_textbox(Inches(nx + 0.14), Inches(ny + 0.1), Inches(node_w - 0.28), Inches(node_h - 0.2))
        tf = tb.text_frame
        tf.word_wrap = True
        p0 = tf.paragraphs[0]
        p0.text = _strip_md_bold(spk.get("title") or f"Node {idx + 1}")
        p0.font.name = "Segoe UI"
        p0.font.size = Pt(13.5)
        p0.font.bold = True
        p0.font.color.rgb = pal["accent"] if is_dark else pal["primary"]
        p0.space_after = Pt(4)

        p1 = tf.add_paragraph()
        p1.text = _strip_md_bold(spk.get("detail") or spk.get("description") or "")
        p1.font.name = "Segoe UI"
        p1.font.size = Pt(11.5)
        p1.line_spacing = 1.15
        p1.font.color.rgb = pal["text"]

    hub = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(cx - hub_w / 2.0),
        Inches(cy - hub_h / 2.0),
        Inches(hub_w),
        Inches(hub_h),
    )
    hub.fill.solid()
    hub.fill.fore_color.rgb = pal["accent"] if is_dark else pal["primary"]
    hub.line.color.rgb = RGBColor(255, 255, 255)
    hub.line.width = Pt(2.0)

    htf = hub.text_frame
    htf.word_wrap = True
    htf.vertical_anchor = MSO_ANCHOR.MIDDLE
    hp = htf.paragraphs[0]
    hp.alignment = PP_ALIGN.CENTER
    hp.text = _strip_md_bold(hub_title)
    hp.font.name = "Segoe UI"
    hp.font.size = Pt(16)
    hp.font.bold = True
    hp.font.color.rgb = RGBColor(15, 23, 42) if is_dark else RGBColor(255, 255, 255)

    if hub_subtitle:
        hp2 = htf.add_paragraph()
        hp2.alignment = PP_ALIGN.CENTER
        hp2.space_before = Pt(4)
        hp2.text = _strip_md_bold(hub_subtitle)
        hp2.font.name = "Segoe UI"
        hp2.font.size = Pt(11.5)
        hp2.font.color.rgb = RGBColor(30, 41, 59) if is_dark else RGBColor(186, 230, 253)


def draw_smartart_matrix(slide, quadrants: list[dict], x_axis: str, y_axis: str, pal: dict, is_dark: bool = False) -> None:
    """Renders a 2x2 Strategic SmartArt Matrix (SWOT, Impact/Effort, Risk Matrix) with axis labels."""
    from pptx.enum.shapes import MSO_SHAPE
    from pptx.enum.text import PP_ALIGN
    from pptx.util import Inches, Pt

    if y_axis:
        yb = slide.shapes.add_textbox(Inches(0.35), Inches(1.45), Inches(12.2), Inches(0.3))
        yp = yb.text_frame.paragraphs[0]
        yp.alignment = PP_ALIGN.CENTER
        yp.text = f"▲  {_strip_md_bold(y_axis).upper()}"
        yp.font.name = "Segoe UI"
        yp.font.size = Pt(10.5)
        yp.font.bold = True
        yp.font.color.rgb = pal["accent"]

    coords = [
        (0.75, 1.80),
        (6.75, 1.80),
        (0.75, 4.30),
        (6.75, 4.30),
    ]
    qw, gh = 5.82, 2.35
    for idx, (qx, qy) in enumerate(coords):
        q_data = quadrants[idx] if idx < len(quadrants) else {"title": f"Quadrant {idx + 1}", "bullets": []}
        box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(qx), Inches(qy), Inches(qw), Inches(gh))
        box.fill.solid()
        box.fill.fore_color.rgb = pal["card_bg"]
        box.line.color.rgb = pal["accent"] if idx in (1, 0) else pal["border"]

        tb = slide.shapes.add_textbox(Inches(qx + 0.18), Inches(qy + 0.12), Inches(qw - 0.36), Inches(gh - 0.22))
        tf = tb.text_frame
        tf.word_wrap = True
        p0 = tf.paragraphs[0]
        p0.text = _strip_md_bold(q_data.get("title", f"Quadrant {idx + 1}"))
        p0.font.name = "Segoe UI"
        p0.font.size = Pt(15)
        p0.font.bold = True
        p0.font.color.rgb = pal["accent"]
        p0.space_after = Pt(6)

        bullets = q_data.get("bullets") or q_data.get("items") or []
        if isinstance(bullets, str):
            bullets = [x.strip() for x in bullets.split("\n") if x.strip()]
        for b in bullets[:4]:
            pb = tf.add_paragraph()
            pb.text = f"• {_strip_md_bold(b)}"
            pb.font.name = "Segoe UI"
            pb.font.size = Pt(12.5)
            pb.space_after = Pt(4)
            pb.font.color.rgb = pal["text"]

    if x_axis:
        xb = slide.shapes.add_textbox(Inches(0.75), Inches(6.68), Inches(11.82), Inches(0.28))
        xp = xb.text_frame.paragraphs[0]
        xp.alignment = PP_ALIGN.CENTER
        xp.text = f"{_strip_md_bold(x_axis).upper()}  ▶"
        xp.font.name = "Segoe UI"
        xp.font.size = Pt(10.5)
        xp.font.bold = True
        xp.font.color.rgb = pal["accent"]


# =====================================================================
# 3. PROFESSIONAL POWERPOINT DECK GENERATOR (.pptx)
# =====================================================================
def build_powerpoint_deck(target_path: Path, spec: dict) -> str:
    try:
        from pptx import Presentation
        from pptx.dml.color import RGBColor
        from pptx.enum.shapes import MSO_SHAPE
        from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
        from pptx.util import Inches, Pt
    except ImportError as exc:
        raise ImportError("python-pptx is not installed. Run `pip install python-pptx`.") from exc

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    theme_name = str(spec.get("theme") or "executive_navy").lower()
    themes = {
        "executive_navy": {
            "hero_bg": RGBColor(15, 23, 42),
            "slide_bg": RGBColor(248, 250, 252),
            "card_bg": RGBColor(255, 255, 255),
            "primary": RGBColor(15, 23, 42),
            "accent": RGBColor(2, 132, 199),
            "text": RGBColor(51, 65, 85),
            "muted": RGBColor(100, 116, 139),
            "border": RGBColor(203, 213, 225),
        },
        "emerald_corp": {
            "hero_bg": RGBColor(6, 78, 59),
            "slide_bg": RGBColor(249, 250, 251),
            "card_bg": RGBColor(255, 255, 255),
            "primary": RGBColor(6, 78, 59),
            "accent": RGBColor(16, 185, 129),
            "text": RGBColor(31, 41, 55),
            "muted": RGBColor(107, 114, 128),
            "border": RGBColor(209, 213, 219),
        },
        "dark_modern": {
            "hero_bg": RGBColor(15, 23, 42),
            "slide_bg": RGBColor(15, 23, 42),
            "card_bg": RGBColor(30, 41, 59),
            "primary": RGBColor(248, 250, 252),
            "accent": RGBColor(56, 189, 248),
            "text": RGBColor(226, 232, 240),
            "muted": RGBColor(148, 163, 184),
            "border": RGBColor(51, 65, 85),
        },
    }
    pal = themes.get(theme_name, themes["executive_navy"])
    is_dark_theme = theme_name == "dark_modern"

    raw_slides = spec.get("slides", [])
    if not isinstance(raw_slides, list) or not raw_slides:
        raise ValueError("Presentation specification must include at least one slide in 'slides'.")
    slides_spec = [dict(s) for s in raw_slides[:_MAX_PPTX_SLIDES] if isinstance(s, dict)]

    deck_sources = _normalize_sources(spec.get("sources"))
    for sl in slides_spec:
        deck_sources.extend(_normalize_sources(sl.get("sources")))
    unique_sources: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    for src in deck_sources:
        key = src["url"] or src["title"]
        if key and key not in seen_urls:
            seen_urls.add(key)
            unique_sources.append(src)

    has_ref_slide = any(
        any(w in str(s.get("title", "")).lower() for w in ("reference", "source", "citation", "bibliography"))
        for s in slides_spec
    )
    if unique_sources and not has_ref_slide:
        ref_bullets = [
            f"{src['title']}: {src['url']}" + (f" ({src['date']})" if src.get("date") else "")
            for src in unique_sources[:12]
        ]
        slides_spec.append({
            "layout_type": "bullets",
            "category": "Appendix & Verification",
            "title": "References & Verified Data Sources",
            "bullets": ref_bullets,
            "speaker_notes": "All external statistics, market figures, and benchmarks cited in this deck are linked to their original public URLs above.",
        })

    def _set_bg(slide, color):
        bg = slide.background
        fill = bg.fill
        fill.solid()
        fill.fore_color.rgb = color

    def _add_header(slide, title_text: str, category_tag: str = "", slide_num: int = 1, slide_sources: list[dict] | None = None):
        _set_bg(slide, pal["slide_bg"])
        bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.08))
        bar.fill.solid()
        bar.fill.fore_color.rgb = pal["accent"]
        bar.line.fill.background()

        if category_tag:
            tag_box = slide.shapes.add_textbox(Inches(0.7), Inches(0.28), Inches(10), Inches(0.3))
            tf_tag = tag_box.text_frame
            tf_tag.word_wrap = True
            p_tag = tf_tag.paragraphs[0]
            p_tag.text = _strip_md_bold(category_tag).upper()
            p_tag.font.name = "Segoe UI"
            p_tag.font.size = Pt(10)
            p_tag.font.bold = True
            p_tag.font.color.rgb = pal["accent"]

        t_box = slide.shapes.add_textbox(Inches(0.7), Inches(0.52), Inches(11.8), Inches(0.65))
        tf = t_box.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.text = _strip_md_bold(title_text)
        p.font.name = "Segoe UI"
        p.font.size = Pt(25)
        p.font.bold = True
        p.font.color.rgb = pal["primary"]

        if slide_sources:
            src_box = slide.shapes.add_textbox(Inches(0.7), Inches(7.02), Inches(8.6), Inches(0.34))
            stf = src_box.text_frame
            stf.word_wrap = True
            sp = stf.paragraphs[0]
            cite_parts = [s["url"] or s["title"] for s in slide_sources[:2]]
            sp.text = "Source: " + "  |  ".join(cite_parts)
            sp.font.name = "Segoe UI"
            sp.font.size = Pt(8.5)
            sp.font.color.rgb = pal["accent"]

        f_box = slide.shapes.add_textbox(Inches(9.3), Inches(7.02), Inches(3.33), Inches(0.34))
        ftf = f_box.text_frame
        fp = ftf.paragraphs[0]
        fp.text = f"{_strip_md_bold(spec.get('deck_title', 'Bodhi Presentation'))}   |   {slide_num}"
        fp.alignment = PP_ALIGN.RIGHT
        fp.font.name = "Segoe UI"
        fp.font.size = Pt(9)
        fp.font.color.rgb = pal["muted"]

    def _populate_bullets(text_frame, items: list[str], font_size: int = 14.5):
        text_frame.word_wrap = True
        text_frame.margin_left = Inches(0.18)
        text_frame.margin_right = Inches(0.18)
        text_frame.margin_top = Inches(0.14)
        text_frame.margin_bottom = Inches(0.14)

        clean_items = [str(x).strip() for x in items[:20] if str(x).strip()]
        if len(clean_items) >= 6 and font_size > 13:
            font_size = 13
        elif len(clean_items) == 5 and font_size > 14:
            font_size = 14

        for idx, raw in enumerate(clean_items):
            p = text_frame.paragraphs[0] if idx == 0 else text_frame.add_paragraph()
            p.space_after = Pt(8 if len(clean_items) >= 5 else 10)
            p.line_spacing = 1.2
            clean = _strip_md_bold(raw)

            if ":" in clean and len(clean.split(":", 1)[0]) <= 46:
                lead, rest = clean.split(":", 1)
                r1 = p.add_run()
                r1.text = f"▪  {lead.strip()}: "
                r1.font.name = "Segoe UI"
                r1.font.size = Pt(font_size)
                r1.font.bold = True
                r1.font.color.rgb = pal["accent"] if is_dark_theme else pal["primary"]

                r2 = p.add_run()
                r2.text = rest.strip()
                r2.font.name = "Segoe UI"
                r2.font.size = Pt(font_size)
                r2.font.color.rgb = pal["text"]
            else:
                r = p.add_run()
                r.text = f"▪  {clean}"
                r.font.name = "Segoe UI"
                r.font.size = Pt(font_size)
                r.font.color.rgb = pal["text"]

    for idx, s in enumerate(slides_spec, 1):
        layout_type = str(s.get("layout_type") or ("title" if idx == 1 else "bullets")).lower()
        slide = prs.slides.add_slide(blank_layout)
        s_sources = _normalize_sources(s.get("sources"))

        notes = str(s.get("speaker_notes", ""))
        if s_sources:
            url_appendix = "\n\nVerified Sources:\n" + "\n".join(
                f"- {src['title']}: {src['url']}" for src in s_sources if src["url"] or src["title"]
            )
            notes = (notes + url_appendix).strip()
        if notes:
            slide.notes_slide.notes_text_frame.text = _strip_md_bold(notes)

        if layout_type == "title":
            _set_bg(slide, pal["hero_bg"])
            stripe = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.9), Inches(1.95), Inches(1.2), Inches(0.08))
            stripe.fill.solid()
            stripe.fill.fore_color.rgb = pal["accent"]
            stripe.line.fill.background()

            tb = slide.shapes.add_textbox(Inches(0.9), Inches(2.2), Inches(11.3), Inches(1.9))
            tf = tb.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            p.text = _strip_md_bold(s.get("title", spec.get("deck_title", "Executive Presentation")))
            p.font.name = "Segoe UI"
            p.font.size = Pt(40)
            p.font.bold = True
            p.font.color.rgb = RGBColor(255, 255, 255)

            sub = s.get("subtitle", "")
            if sub:
                sb_box = slide.shapes.add_textbox(Inches(0.9), Inches(4.2), Inches(10.8), Inches(1.1))
                stf = sb_box.text_frame
                stf.word_wrap = True
                sp = stf.paragraphs[0]
                sp.text = _strip_md_bold(sub)
                sp.font.name = "Segoe UI"
                sp.font.size = Pt(19)
                sp.font.color.rgb = RGBColor(203, 213, 225)

            meta = s.get("footer_meta", "")
            if meta:
                mb = slide.shapes.add_textbox(Inches(0.9), Inches(6.25), Inches(11.0), Inches(0.5))
                mtf = mb.text_frame
                mp = mtf.paragraphs[0]
                mp.text = _strip_md_bold(meta)
                mp.font.name = "Segoe UI"
                mp.font.size = Pt(13)
                mp.font.color.rgb = pal["accent"]
            continue

        _add_header(slide, s.get("title", f"Slide {idx}"), s.get("category", ""), idx, s_sources)

        if layout_type == "process_chevron":
            steps = s.get("steps") or s.get("pillars") or []
            if isinstance(steps, list):
                draw_smartart_process(slide, [x for x in steps if isinstance(x, dict)], pal, is_dark=is_dark_theme)
            continue

        if layout_type == "pillar_cards":
            pillars = s.get("pillars") or s.get("steps") or []
            if isinstance(pillars, list):
                draw_smartart_pillar_cards(slide, [x for x in pillars if isinstance(x, dict)], pal, is_dark=is_dark_theme)
            continue

        if layout_type == "hub_spoke":
            hub_title = s.get("hub_title") or s.get("title", "Core Architecture")
            hub_sub = s.get("hub_subtitle") or s.get("subtitle", "")
            spokes = s.get("spokes") or s.get("pillars") or s.get("steps") or []
            if isinstance(spokes, list):
                draw_smartart_hub_spoke(
                    slide, hub_title, hub_sub, [x for x in spokes if isinstance(x, dict)], pal, is_dark=is_dark_theme
                )
            continue

        if layout_type == "matrix_2x2":
            quads = s.get("quadrants") or s.get("pillars") or []
            draw_smartart_matrix(
                slide,
                [x for x in quads if isinstance(x, dict)] if isinstance(quads, list) else [],
                s.get("x_axis", "Implementation Feasibility / Timeline"),
                s.get("y_axis", "Strategic Value / Impact"),
                pal,
                is_dark=is_dark_theme,
            )
            continue

        if layout_type == "kpi_cards":
            kpis = [k for k in (s.get("kpis") or [])[:4] if isinstance(k, dict)]
            raw_b = s.get("bullets") or s.get("insights") or s.get("takeaways") or []
            bullets = [str(x).strip() for x in raw_b if str(x).strip()] if isinstance(raw_b, list) else []
            n = max(1, len(kpis))
            gap = 0.3
            total_w = 11.93
            card_w = (total_w - gap * (n - 1)) / n

            card_top = Inches(1.55) if bullets else Inches(2.0)
            card_h = Inches(2.25) if bullets else Inches(3.4)

            for k_idx, kpi in enumerate(kpis):
                left = Inches(0.7 + k_idx * (card_w + gap))
                card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, card_top, Inches(card_w), card_h)
                card.fill.solid()
                card.fill.fore_color.rgb = pal["card_bg"]
                card.line.color.rgb = pal["border"]

                ktf = card.text_frame
                ktf.word_wrap = True
                ktf.vertical_anchor = MSO_ANCHOR.MIDDLE
                ktf.margin_left = Inches(0.15)
                ktf.margin_right = Inches(0.15)

                p_val = ktf.paragraphs[0]
                p_val.text = _strip_md_bold(kpi.get("value", "—"))
                p_val.alignment = PP_ALIGN.CENTER
                p_val.space_after = Pt(8)
                p_val.font.name = "Segoe UI"
                p_val.font.size = Pt(32)
                p_val.font.bold = True
                p_val.font.color.rgb = pal["accent"]

                p_lbl = ktf.add_paragraph()
                p_lbl.text = _strip_md_bold(kpi.get("label", ""))
                p_lbl.alignment = PP_ALIGN.CENTER
                p_lbl.space_after = Pt(4)
                p_lbl.font.name = "Segoe UI"
                p_lbl.font.size = Pt(14)
                p_lbl.font.bold = True
                p_lbl.font.color.rgb = pal["primary"]

                if kpi.get("delta"):
                    p_d = ktf.add_paragraph()
                    p_d.text = _strip_md_bold(kpi["delta"])
                    p_d.alignment = PP_ALIGN.CENTER
                    p_d.font.name = "Segoe UI"
                    p_d.font.size = Pt(12)
                    p_d.font.color.rgb = pal["muted"]

            if bullets:
                panel = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.7), Inches(4.02), Inches(11.93), Inches(2.72))
                panel.fill.solid()
                panel.fill.fore_color.rgb = pal["card_bg"]
                panel.line.color.rgb = pal["border"]
                _populate_bullets(panel.text_frame, bullets, font_size=14.5)
            continue

        if layout_type == "two_column":
            left_obj = s.get("left_column") or s.get("column_1") or {}
            right_obj = s.get("right_column") or s.get("column_2") or {}

            l_title = (
                s.get("left_title")
                or (left_obj.get("title") if isinstance(left_obj, dict) else "")
                or "Current State / Challenges"
            )
            l_items = (
                s.get("left_bullets")
                or s.get("left_items")
                or (left_obj.get("bullets") if isinstance(left_obj, dict) else left_obj if isinstance(left_obj, list) else [])
            )

            r_title = (
                s.get("right_title")
                or (right_obj.get("title") if isinstance(right_obj, dict) else "")
                or "Recommended Strategy"
            )
            r_items = (
                s.get("right_bullets")
                or s.get("right_items")
                or (right_obj.get("bullets") if isinstance(right_obj, dict) else right_obj if isinstance(right_obj, list) else [])
            )

            if not l_items and not r_items and isinstance(s.get("bullets"), list):
                all_b = [str(x).strip() for x in s["bullets"] if str(x).strip()]
                mid = (len(all_b) + 1) // 2
                l_items, r_items = all_b[:mid], all_b[mid:]

            cols = [(l_title, l_items), (r_title, r_items)]
            for c_idx, (c_title, c_items) in enumerate(cols):
                left_x = Inches(0.7 + c_idx * 6.12)
                card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left_x, Inches(1.48), Inches(5.8), Inches(5.3))
                card.fill.solid()
                card.fill.fore_color.rgb = pal["card_bg"]
                card.line.color.rgb = pal["border"]

                hdr_box = slide.shapes.add_textbox(left_x + Inches(0.25), Inches(1.64), Inches(5.3), Inches(0.48))
                htf = hdr_box.text_frame
                hp = htf.paragraphs[0]
                hp.text = _strip_md_bold(c_title)
                hp.font.name = "Segoe UI"
                hp.font.size = Pt(17.5)
                hp.font.bold = True
                hp.font.color.rgb = pal["accent"]

                body_box = slide.shapes.add_textbox(left_x + Inches(0.15), Inches(2.16), Inches(5.5), Inches(4.45))
                _populate_bullets(body_box.text_frame, list(c_items) if isinstance(c_items, list) else [], font_size=14)
            continue

        if layout_type == "chart_with_insights":
            chart_dict = s.get("chart") if isinstance(s.get("chart"), dict) else {}
            img_buf = _render_matplotlib_chart(chart_dict, dark_bg=is_dark_theme)
            if img_buf:
                slide.shapes.add_picture(img_buf, Inches(0.7), Inches(1.52), width=Inches(7.35))
            else:
                fb_card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.7), Inches(1.52), Inches(7.35), Inches(5.2))
                fb_card.fill.solid()
                fb_card.fill.fore_color.rgb = pal["card_bg"]
                fb_card.line.color.rgb = pal["border"]
                _populate_bullets(
                    fb_card.text_frame,
                    [f"{k}: {v}" for k, v in chart_dict.items()] or ["Chart data series pending"],
                    font_size=14,
                )

            ins_card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(8.22), Inches(1.52), Inches(4.41), Inches(5.2))
            ins_card.fill.solid()
            ins_card.fill.fore_color.rgb = pal["card_bg"]
            ins_card.line.color.rgb = pal["border"]

            raw_insights = (
                s.get("bullets")
                or s.get("right_bullets")
                or s.get("insights")
                or s.get("takeaways")
                or s.get("key_insights")
                or []
            )
            if isinstance(raw_insights, str):
                insights = [line.strip() for line in raw_insights.split("\n") if line.strip()]
            elif isinstance(raw_insights, list):
                insights = [str(item).strip() for item in raw_insights if str(item).strip()]
            else:
                insights = []

            if not insights and isinstance(chart_dict, dict):
                cats = chart_dict.get("categories") or chart_dict.get("labels") or []
                raw_s = chart_dict.get("series") or []
                auto_bullets = []
                if isinstance(raw_s, list):
                    for item in raw_s[:_MAX_CHART_SERIES]:
                        if isinstance(item, dict) and isinstance(item.get("values"), list) and item["values"]:
                            vals = [_safe_float(v) for v in item["values"]]
                            s_name = _strip_md_bold(item.get("name", "Metric"))
                            total_v = sum(vals)
                            if len(vals) >= 2 and vals[0] != 0:
                                pct = ((vals[-1] - vals[0]) / abs(vals[0])) * 100
                                start_lbl = cats[0] if cats else "Start"
                                end_lbl = cats[-1] if len(cats) >= len(vals) else "End"
                                auto_bullets.append(
                                    f"{s_name} Trajectory: Shifts from {_format_compact_num(vals[0])} ({start_lbl}) "
                                    f"to {_format_compact_num(vals[-1])} ({end_lbl}) ({pct:+.1f}%)."
                                )
                            auto_bullets.append(
                                f"{s_name} Aggregate: {_format_compact_num(total_v)} cumulative across {len(vals)} periods."
                            )
                insights = auto_bullets[:4]

            itb = slide.shapes.add_textbox(Inches(8.32), Inches(1.64), Inches(4.22), Inches(4.95))
            _populate_bullets(itb.text_frame, insights, font_size=13.5)
            continue

        if layout_type == "timeline":
            steps = [st for st in (s.get("steps") or [])[:5] if isinstance(st, dict)]
            n = max(1, len(steps))
            gap = 0.25
            card_w = (11.93 - gap * (n - 1)) / n
            for st_idx, st in enumerate(steps):
                lx = Inches(0.7 + st_idx * (card_w + gap))
                badge = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, lx, Inches(1.55), Inches(card_w), Inches(0.55))
                badge.fill.solid()
                badge.fill.fore_color.rgb = pal["accent"]
                badge.line.fill.background()
                btf = badge.text_frame
                btf.vertical_anchor = MSO_ANCHOR.MIDDLE
                bp = btf.paragraphs[0]
                bp.text = _strip_md_bold(st.get("phase", f"Phase {st_idx + 1}"))
                bp.alignment = PP_ALIGN.CENTER
                bp.font.name = "Segoe UI"
                bp.font.size = Pt(13.5)
                bp.font.bold = True
                bp.font.color.rgb = RGBColor(15, 23, 42) if is_dark_theme else RGBColor(255, 255, 255)

                body_card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, lx, Inches(2.25), Inches(card_w), Inches(4.45))
                body_card.fill.solid()
                body_card.fill.fore_color.rgb = pal["card_bg"]
                body_card.line.color.rgb = pal["border"]

                btb = slide.shapes.add_textbox(lx + Inches(0.14), Inches(2.4), Inches(card_w - 0.28), Inches(4.15))
                btb.text_frame.word_wrap = True
                p0 = btb.text_frame.paragraphs[0]
                p0.text = _strip_md_bold(st.get("title", ""))
                p0.font.name = "Segoe UI"
                p0.font.size = Pt(15)
                p0.font.bold = True
                p0.font.color.rgb = pal["primary"]
                p0.space_after = Pt(10)

                raw_detail = st.get("bullets") or st.get("detail") or st.get("description") or st.get("summary") or ""
                if isinstance(raw_detail, list):
                    detail_lines = [_strip_md_bold(x) for x in raw_detail if str(x).strip()]
                else:
                    detail_lines = [_strip_md_bold(x) for x in str(raw_detail).split("\n") if x.strip()]

                for d_line in detail_lines[:10]:
                    pd = btb.text_frame.add_paragraph()
                    pd.text = f"• {d_line}" if len(detail_lines) > 1 and not d_line.startswith(("•", "-")) else d_line
                    pd.space_after = Pt(6)
                    pd.line_spacing = 1.18
                    pd.font.name = "Segoe UI"
                    pd.font.size = Pt(13)
                    pd.font.color.rgb = pal["text"]
            continue

        if layout_type == "table" and isinstance(s.get("table"), dict):
            tbl_data = s["table"]
            headers = list(tbl_data.get("headers", []))[:_MAX_TABLE_COLS]
            rows = list(tbl_data.get("rows", []))[:_MAX_TABLE_ROWS]
            if headers:
                n_rows = len(rows) + 1
                n_cols = len(headers)
                tbl_shape = slide.shapes.add_table(
                    n_rows, n_cols, Inches(0.7), Inches(1.52), Inches(11.93), Inches(min(5.2, 0.55 * n_rows))
                )
                tbl = tbl_shape.table
                for c_i, h_val in enumerate(headers):
                    cell = tbl.cell(0, c_i)
                    cell.fill.solid()
                    cell.fill.fore_color.rgb = pal["accent"] if is_dark_theme else pal["primary"]
                    p = cell.text_frame.paragraphs[0]
                    p.text = _strip_md_bold(h_val)
                    p.font.name = "Segoe UI"
                    p.font.size = Pt(13)
                    p.font.bold = True
                    p.font.color.rgb = RGBColor(15, 23, 42) if is_dark_theme else RGBColor(255, 255, 255)

                for r_i, r_vals in enumerate(rows, 1):
                    if not isinstance(r_vals, list):
                        continue
                    for c_i, val in enumerate(r_vals[:n_cols]):
                        cell = tbl.cell(r_i, c_i)
                        cell.fill.solid()
                        cell.fill.fore_color.rgb = pal["card_bg"] if r_i % 2 == 1 else pal["slide_bg"]
                        p = cell.text_frame.paragraphs[0]
                        p.text = _strip_md_bold(val)
                        p.font.name = "Segoe UI"
                        p.font.size = Pt(12.5)
                        p.font.color.rgb = pal["text"]
            continue

        callout_txt = str(s.get("callout", ""))
        card_h = Inches(4.35) if callout_txt else Inches(5.3)
        card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.7), Inches(1.48), Inches(11.93), card_h)
        card.fill.solid()
        card.fill.fore_color.rgb = pal["card_bg"]
        card.line.color.rgb = pal["border"]

        tb = slide.shapes.add_textbox(Inches(0.9), Inches(1.64), Inches(11.5), card_h - Inches(0.3))
        bullets = s.get("bullets", [])
        _populate_bullets(tb.text_frame, bullets if isinstance(bullets, list) else [], font_size=15.5)

        if callout_txt:
            cb = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.7), Inches(5.96), Inches(11.93), Inches(0.82))
            cb.fill.solid()
            cb.fill.fore_color.rgb = pal["primary"] if not is_dark_theme else pal["accent"]
            cb.line.fill.background()
            ctf = cb.text_frame
            ctf.word_wrap = True
            ctf.vertical_anchor = MSO_ANCHOR.MIDDLE
            cp = ctf.paragraphs[0]
            cp.text = f"Key Takeaway: {_strip_md_bold(callout_txt)}"
            cp.font.name = "Segoe UI"
            cp.font.size = Pt(13.5)
            cp.font.bold = True
            cp.font.color.rgb = RGBColor(15, 23, 42) if is_dark_theme else RGBColor(255, 255, 255)

    _atomic_save_office_doc(prs.save, target_path)
    return f"Created 16:9 PowerPoint deck `{target_path.name}` ({len(slides_spec)} slides, {len(unique_sources)} cited sources)."


# =====================================================================
# 4. PROFESSIONAL WORD DOCUMENT GENERATOR (.docx)
# =====================================================================
def build_word_document(target_path: Path, spec: dict) -> str:
    try:
        from docx import Document
        from docx.enum.table import WD_TABLE_ALIGNMENT
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.oxml import OxmlElement, parse_xml
        from docx.oxml.ns import nsdecls, qn
        from docx.shared import Inches, Pt, RGBColor
    except ImportError as exc:
        raise ImportError("python-docx is not installed. Run `pip install python-docx`.") from exc

    doc = Document()

    for section in doc.sections:
        section.top_margin = Inches(0.85)
        section.bottom_margin = Inches(0.85)
        section.left_margin = Inches(0.9)
        section.right_margin = Inches(0.9)

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Segoe UI"
    normal_style.font.size = Pt(10.5)
    normal_style.font.color.rgb = RGBColor(30, 41, 59)
    normal_style.paragraph_format.line_spacing = 1.22
    normal_style.paragraph_format.space_after = Pt(6)

    def _set_cell_shading(cell, hex_color: str):
        if not re.fullmatch(r"[0-9A-Fa-f]{6}", hex_color):
            hex_color = "FFFFFF"
        shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
        cell._tc.get_or_add_tcPr().append(shading)

    def _set_cell_margins(cell, top=100, bottom=100, left=140, right=140):
        tcPr = cell._tc.get_or_add_tcPr()
        tcMar = OxmlElement("w:tcMar")
        for m, val in [("top", top), ("bottom", bottom), ("left", left), ("right", right)]:
            node = OxmlElement(f"w:{m}")
            node.set(qn("w:w"), str(int(val)))
            node.set(qn("w:type"), "dxa")
            tcMar.append(node)
        tcPr.append(tcMar)

    def _add_callout_box(title_text: str, body_text: str):
        tbl = doc.add_table(rows=1, cols=1)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        cell = tbl.cell(0, 0)
        cell.width = Inches(6.7)
        _set_cell_shading(cell, "F0F7FF")
        _set_cell_margins(cell, top=140, bottom=140, left=200, right=180)
        tcPr = cell._tc.get_or_add_tcPr()
        borders = parse_xml(
            f'<w:tcBorders {nsdecls("w")}>'
            '<w:left w:val="single" w:sz="24" w:space="0" w:color="0284C7"/>'
            '<w:top w:val="none"/><w:right w:val="none"/><w:bottom w:val="none"/>'
            "</w:tcBorders>"
        )
        tcPr.append(borders)
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(2)
        if title_text:
            r_title = p.add_run(_strip_md_bold(title_text) + "\n")
            r_title.bold = True
            r_title.font.size = Pt(11)
            r_title.font.color.rgb = RGBColor(15, 23, 42)
        r_body = p.add_run(_strip_md_bold(body_text))
        r_body.font.size = Pt(10)
        r_body.font.color.rgb = RGBColor(51, 65, 85)
        doc.add_paragraph("")

    def _add_kpi_strip(kpis: list[dict]):
        items = [k for k in kpis[:4] if isinstance(k, dict)]
        if not items:
            return
        tbl = doc.add_table(rows=1, cols=len(items))
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        col_w = Inches(6.7 / len(items))
        for idx, kpi in enumerate(items):
            cell = tbl.cell(0, idx)
            cell.width = col_w
            _set_cell_shading(cell, "F8FAFC")
            _set_cell_margins(cell, top=120, bottom=120, left=100, right=100)
            tcPr = cell._tc.get_or_add_tcPr()
            borders = parse_xml(
                f'<w:tcBorders {nsdecls("w")}>'
                '<w:top w:val="single" w:sz="18" w:space="0" w:color="0284C7"/>'
                '<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
                '<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
                '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
                "</w:tcBorders>"
            )
            tcPr.append(borders)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(2)
            rv = p.add_run(_strip_md_bold(kpi.get("value", "—")) + "\n")
            rv.bold = True
            rv.font.size = Pt(15)
            rv.font.color.rgb = RGBColor(2, 132, 199)

            rl = p.add_run(_strip_md_bold(kpi.get("label", "")))
            rl.bold = True
            rl.font.size = Pt(9)
            rl.font.color.rgb = RGBColor(15, 23, 42)
            if kpi.get("delta"):
                rd = p.add_run("\n" + _strip_md_bold(kpi["delta"]))
                rd.font.size = Pt(8.5)
                rd.font.color.rgb = RGBColor(100, 116, 139)
        doc.add_paragraph("")

    def _add_styled_table(headers: list[str], rows: list[list[Any]]):
        clipped_headers = headers[:_MAX_TABLE_COLS]
        clipped_rows = [r for r in rows[:_MAX_TABLE_ROWS] if isinstance(r, list)]
        if not clipped_headers:
            return
        tbl = doc.add_table(rows=len(clipped_rows) + 1, cols=len(clipped_headers))
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        tbl.style = "Table Grid"

        hdr_cells = tbl.rows[0].cells
        trPr = tbl.rows[0]._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:tblHeader"))
        for idx, h_text in enumerate(clipped_headers):
            c = hdr_cells[idx]
            _set_cell_shading(c, "1F4E78")
            _set_cell_margins(c, top=110, bottom=110, left=120, right=120)
            p = c.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(_strip_md_bold(h_text))
            r.bold = True
            r.font.size = Pt(10)
            r.font.color.rgb = RGBColor(255, 255, 255)

        for r_idx, r_vals in enumerate(clipped_rows, 1):
            row_cells = tbl.rows[r_idx].cells
            r_trPr = tbl.rows[r_idx]._tr.get_or_add_trPr()
            r_trPr.append(OxmlElement("w:cantSplit"))
            bg = "F8FAFC" if r_idx % 2 == 0 else "FFFFFF"
            for c_idx, val in enumerate(r_vals[: len(clipped_headers)]):
                c = row_cells[c_idx]
                _set_cell_shading(c, bg)
                _set_cell_margins(c, top=90, bottom=90, left=120, right=120)
                p = c.paragraphs[0]
                p.paragraph_format.space_after = Pt(0)
                r = p.add_run(_strip_md_bold(val))
                r.font.size = Pt(9.5)
                r.font.color.rgb = RGBColor(30, 41, 59)
        doc.add_paragraph("")

    doc_title = _strip_md_bold(spec.get("title", "Executive Report"))
    doc_subtitle = _strip_md_bold(spec.get("subtitle", ""))

    banner = doc.add_table(rows=1, cols=1)
    banner.alignment = WD_TABLE_ALIGNMENT.CENTER
    b_cell = banner.cell(0, 0)
    b_cell.width = Inches(6.7)
    _set_cell_shading(b_cell, "0F172A")
    _set_cell_margins(b_cell, top=220, bottom=220, left=240, right=240)
    bp = b_cell.paragraphs[0]
    bp.paragraph_format.space_after = Pt(4)
    rt = bp.add_run(doc_title)
    rt.bold = True
    rt.font.size = Pt(20)
    rt.font.color.rgb = RGBColor(255, 255, 255)
    if doc_subtitle:
        sp = b_cell.add_paragraph()
        sp.paragraph_format.space_after = Pt(0)
        rs = sp.add_run(doc_subtitle)
        rs.font.size = Pt(11)
        rs.font.color.rgb = RGBColor(148, 163, 184)

    doc.add_paragraph("")

    header = doc.sections[0].header
    hp = header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run(doc_title)
    hr.font.size = Pt(8.5)
    hr.font.color.rgb = RGBColor(148, 163, 184)

    footer = doc.sections[0].footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fr = fp.add_run("Generated by Bodhi Studio   •   Page ")
    fr.font.size = Pt(8.5)
    fr.font.color.rgb = RGBColor(148, 163, 184)
    fld = parse_xml(r'<w:fldSimple %s w:instr="PAGE"/>' % nsdecls("w"))
    fp._p.append(fld)

    meta = spec.get("metadata", {})
    if isinstance(meta, dict) and meta:
        meta_rows = [[k, v] for k, v in list(meta.items())[:25]]
        _add_styled_table(["Document Field", "Details"], meta_rows)

    if spec.get("executive_summary"):
        _add_callout_box("Executive Summary", str(spec["executive_summary"]))

    if isinstance(spec.get("kpis"), list) and spec["kpis"]:
        _add_kpi_strip(spec["kpis"])

    raw_sections = spec.get("sections", [])
    sections = [s for s in raw_sections[:_MAX_DOCX_SECTIONS] if isinstance(s, dict)] if isinstance(raw_sections, list) else []
    all_sources = _normalize_sources(spec.get("sources"))
    for sec in sections:
        all_sources.extend(_normalize_sources(sec.get("sources")))

    fig_counter = 0
    for sec in sections:
        try:
            level = min(max(1, int(sec.get("level", 1))), 3)
        except (TypeError, ValueError):
            level = 1
        heading_text = _strip_md_bold(sec.get("heading", ""))
        if heading_text:
            h = doc.add_heading(heading_text, level=level)
            for run in h.runs:
                run.font.name = "Segoe UI"
                run.font.color.rgb = RGBColor(15, 23, 42) if level == 1 else RGBColor(2, 132, 199)

        for para in (sec.get("paragraphs") or [])[:40]:
            doc.add_paragraph(_strip_md_bold(para))

        for b_item in (sec.get("bullets") or [])[:40]:
            bp = doc.add_paragraph(style="List Bullet")
            text = _strip_md_bold(b_item)
            if ":" in text and len(text.split(":", 1)[0]) <= 42:
                lead, rest = text.split(":", 1)
                r1 = bp.add_run(f"{lead.strip()}: ")
                r1.bold = True
                bp.add_run(rest.strip())
            else:
                bp.add_run(text)

        if isinstance(sec.get("callout"), dict):
            c_obj = sec["callout"]
            _add_callout_box(c_obj.get("title", "Key Analytical Note"), c_obj.get("text", ""))

        if isinstance(sec.get("table"), dict):
            t_obj = sec["table"]
            _add_styled_table(
                list(t_obj.get("headers") or []),
                list(t_obj.get("rows") or []),
            )

        if isinstance(sec.get("chart"), dict):
            img_buf = _render_matplotlib_chart(sec["chart"], dark_bg=False)
            if img_buf:
                fig_counter += 1
                pic_p = doc.add_paragraph()
                pic_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                pic_p.add_run().add_picture(img_buf, width=Inches(6.3))
                cap_p = doc.add_paragraph()
                cap_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                cap_r = cap_p.add_run(f"Figure {fig_counter}: {_strip_md_bold(sec['chart'].get('title', heading_text))}")
                cap_r.italic = True
                cap_r.font.size = Pt(9)
                cap_r.font.color.rgb = RGBColor(100, 116, 139)

        sec_sources = _normalize_sources(sec.get("sources"))
        if sec_sources:
            sp = doc.add_paragraph()
            sp.paragraph_format.space_before = Pt(2)
            sr_lbl = sp.add_run("Section References: ")
            sr_lbl.bold = True
            sr_lbl.font.size = Pt(8.5)
            sr_lbl.font.color.rgb = RGBColor(100, 116, 139)
            sr_txt = sp.add_run("; ".join(f"{x['title']} ({x['url']})" if x["url"] else x["title"] for x in sec_sources))
            sr_txt.italic = True
            sr_txt.font.size = Pt(8.5)
            sr_txt.font.color.rgb = RGBColor(2, 132, 199)

    dedup_sources: list[dict[str, str]] = []
    seen_s: set[str] = set()
    for src in all_sources:
        key = src["url"] or src["title"]
        if key and key not in seen_s:
            seen_s.add(key)
            dedup_sources.append(src)

    if dedup_sources:
        h_ref = doc.add_heading("References & Verified Source URLs", level=1)
        for run in h_ref.runs:
            run.font.name = "Segoe UI"
            run.font.color.rgb = RGBColor(15, 23, 42)
        ref_rows = [
            [f"[{i}]", src["title"], src.get("date") or "Verified", src["url"] or "Workspace / Direct"]
            for i, src in enumerate(dedup_sources, 1)
        ]
        _add_styled_table(["Ref", "Publication / Source Title", "Date", "URL"], ref_rows)

    _atomic_save_office_doc(doc.save, target_path)
    return f"Created Word document `{target_path.name}` ({len(sections)} sections, {len(dedup_sources)} cited sources)."


# =====================================================================
# 5. EXISTING OFFICE DOCUMENT READER (.xlsx, .pptx, .docx)
# =====================================================================
def read_office_file(target_path: Path) -> str:
    """Safely extracts bounded text, tables, formulas, and notes after zip-bomb validation."""
    _validate_office_zip(target_path)
    ext = target_path.suffix.lower()

    if ext == ".xlsx":
        import openpyxl

        wb = openpyxl.load_workbook(str(target_path), read_only=True, data_only=False)
        wb_vals = openpyxl.load_workbook(str(target_path), read_only=True, data_only=True)
        try:
            sheet_names = wb.sheetnames[:_MAX_EXCEL_SHEETS]
            out = [f"Excel Workbook: {target_path.name} (Sheets: {', '.join(sheet_names)})"]
            for name in sheet_names:
                ws = wb[name]
                ws_v = wb_vals[name]
                out.append(f"\n### Sheet: {name} ({ws.max_row or '?'}x{ws.max_column or '?'})")
                raw_iter = ws.iter_rows(min_row=1, max_row=80, min_col=1, max_col=20, values_only=True)
                val_iter = ws_v.iter_rows(min_row=1, max_row=80, min_col=1, max_col=20, values_only=True)
                for raw_row, val_row in zip(raw_iter, val_iter):
                    row_items = []
                    for raw, val in zip(raw_row, val_row):
                        if isinstance(raw, str) and raw.startswith("="):
                            row_items.append(f"{val} [{raw}]")
                        else:
                            row_items.append("" if raw is None else str(raw)[:300])
                    if any(row_items):
                        out.append(" | ".join(row_items))
                    if sum(len(x) for x in out) >= 28000:
                        break
                if sum(len(x) for x in out) >= 28000:
                    break
            return "\n".join(out)[:28000]
        finally:
            wb.close()
            wb_vals.close()

    if ext == ".pptx":
        from pptx import Presentation

        prs = Presentation(str(target_path))
        slides = list(prs.slides)[:80]
        out = [f"PowerPoint Deck: {target_path.name} ({len(prs.slides)} slides)"]
        for idx, slide in enumerate(slides, 1):
            out.append(f"\n### Slide {idx}")
            for shape in slide.shapes:
                if shape.has_text_frame:
                    txt = "\n".join(p.text for p in shape.text_frame.paragraphs if p.text.strip())
                    if txt:
                        out.append(txt[:4000])
                if shape.has_table:
                    for row in list(shape.table.rows)[:40]:
                        out.append(" | ".join(c.text.strip()[:200] for c in list(row.cells)[:15]))
            if slide.has_notes_slide and slide.notes_slide.notes_text_frame.text.strip():
                out.append(f"[Speaker Notes]: {slide.notes_slide.notes_text_frame.text.strip()[:2000]}")
            if sum(len(x) for x in out) >= 28000:
                break
        return "\n".join(out)[:28000]

    if ext == ".docx":
        from docx import Document

        doc = Document(str(target_path))
        out = [f"Word Document: {target_path.name}"]
        for p in doc.paragraphs[:1000]:
            if p.text.strip():
                prefix = "# " if p.style and "Heading" in p.style.name else ""
                out.append(f"{prefix}{p.text.strip()[:2000]}")
            if sum(len(x) for x in out) >= 28000:
                break
        for t_idx, tbl in enumerate(doc.tables[:40], 1):
            if sum(len(x) for x in out) >= 28000:
                break
            out.append(f"\n[Table {t_idx}]")
            for row in list(tbl.rows)[:100]:
                out.append(" | ".join(c.text.strip().replace("\n", " ")[:200] for c in list(row.cells)[:15]))
        return "\n".join(out)[:28000]

    raise ValueError(f"Unsupported Office extension: {ext}")
