"""HTML copy of the run report: results/<run_id>/report.html.

A small converter for the Markdown that controller/report.py writes: headings,
"- " bullets, pipe tables (with \\| inside cells), **bold**, _italic_, `code`
and plain paragraphs. No model call and no extra package, so the same report
always gives the same page.

Every piece of text is HTML-escaped before any tag is added. The report holds
scanner evidence and agent-written fix explanations, which can contain the
very XSS payloads this project tests for.
"""
from __future__ import annotations

import html
import re
from pathlib import Path

_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_ITALIC = re.compile(r"(?<![\w*])_(?=\S)(.+?)(?<=\S)_(?!\w)")  # not inside snake_case
_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
_TABLE_RULE = re.compile(r"^\|(\s*:?-+:?\s*\|)+$")
_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")

CSS = """
:root { color-scheme: light dark; --bg: #ffffff; --ink: #171a20; --muted: #59616d; --line: #dcdfe5;
  --head: #f4f5f7; --code: #f1f2f5; --ok: #1d6b3a; --ok-bg: #e5f4ea; --bad: #b0142c; --bad-bg: #fbeaed; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1216; --ink: #e6e9ed; --muted: #9ba4af; --line: #2a3038; --head: #171b21;
    --code: #1d232b; --ok: #6fd394; --ok-bg: #12261a; --bad: #ff5d72; --bad-bg: #2b161a; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 16px/1.55 "Segoe UI", system-ui, -apple-system, Helvetica, Arial, sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 32px 20px 64px; }
h1 { font-size: 1.9rem; margin: 0 0 12px; }
h2 { font-size: 1.35rem; margin: 36px 0 12px; padding-bottom: 6px; border-bottom: 2px solid var(--ink); }
h3 { font-size: 1.05rem; margin: 24px 0 8px; }
p, ul { margin: 0 0 12px; }
li { margin: 3px 0; }
code { font-family: ui-monospace, Consolas, Menlo, monospace; font-size: 0.86em; background: var(--code);
  padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }
.tbl { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; margin: 0 0 16px; }
table { border-collapse: collapse; width: 100%; font-size: 0.9rem; }
th, td { text-align: left; vertical-align: top; padding: 7px 10px; border-bottom: 1px solid var(--line); }
th { background: var(--head); white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
td.nw { white-space: nowrap; }
.ok { color: var(--ok); background: var(--ok-bg); padding: 1px 6px; border-radius: 4px; }
.bad { color: var(--bad); background: var(--bad-bg); padding: 1px 6px; border-radius: 4px; }
td.ok, td.bad { font-weight: 700; padding: 7px 10px; border-radius: 0; }
@media print { main { max-width: none; padding: 0; } .tbl { overflow: visible; } }
"""

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{css}</style>
</head>
<body>
<main>
{body}
</main>
</body>
</html>
"""


def inline(text: str) -> str:
    """Escape one line of text, then turn `code`, **bold** and _italic_ into tags."""
    parts = _CODE.split(text)  # odd indexes are inside backticks
    out = []
    for i, part in enumerate(parts):
        if i % 2:
            out.append(f"<code>{html.escape(part)}</code>")
        else:
            s = html.escape(part)
            s = _BOLD.sub(r"<strong>\1</strong>", s)
            s = _ITALIC.sub(r"<em>\1</em>", s)
            out.append(s)
    return "".join(out)


def _cells(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line)]


def _td(cell: str, column: str) -> str:
    classes = []
    if _NUMBER.match(cell):
        classes.append("num")
    elif column == "Result" and cell in ("pass", "FAIL"):
        classes.append("ok" if cell == "pass" else "bad")
    elif cell and " " not in cell and len(cell) <= 40:
        classes.append("nw")  # ids like CWE-89 or sqli-login stay on one line
    cls = f' class="{" ".join(classes)}"' if classes else ""
    return f"<td{cls}>{inline(cell)}</td>"


def _table(head: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{inline(c)}</th>" for c in head)
    cols = head + [""] * max(0, max((len(r) for r in rows), default=0) - len(head))
    body = "\n".join("<tr>" + "".join(_td(c, cols[j]) for j, c in enumerate(r)) + "</tr>"
                     for r in rows)
    return f'<div class="tbl"><table>\n<thead><tr>{th}</tr></thead>\n<tbody>\n{body}\n</tbody>\n</table></div>'


def _is_table_start(lines: list[str], i: int) -> bool:
    return lines[i].startswith("|") and i + 1 < len(lines) and bool(_TABLE_RULE.match(lines[i + 1].strip()))


def markdown_to_html(md: str) -> str:
    lines = md.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        m = _HEADING.match(line)
        if m:
            level = len(m.group(1))
            out.append(f"<h{level}>{inline(m.group(2).strip())}</h{level}>")
            i += 1
            continue
        if _is_table_start(lines, i):
            head = _cells(line)
            i += 2
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(_cells(lines[i]))
                i += 1
            out.append(_table(head, rows))
            continue
        if line.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                items.append(f"<li>{inline(lines[i][2:].strip())}</li>")
                i += 1
            out.append("<ul>\n" + "\n".join(items) + "\n</ul>")
            continue
        para = [line.strip()]
        i += 1
        while (i < len(lines) and lines[i].strip() and not _HEADING.match(lines[i])
               and not lines[i].startswith("- ") and not _is_table_start(lines, i)):
            para.append(lines[i].strip())
            i += 1
        out.append(f"<p>{inline(' '.join(para))}</p>")
    return "\n".join(out)


def _mark_verdict(body: str) -> str:
    body = body.replace("<strong>Verdict: ready</strong>", '<strong class="ok">Verdict: ready</strong>')
    return body.replace("<strong>Verdict: not_ready</strong>", '<strong class="bad">Verdict: not_ready</strong>')


def write_report_html(md_path: Path) -> Path:
    """Write report.html next to report.md and return its path."""
    md_path = Path(md_path)
    md = md_path.read_text(encoding="utf-8")
    title = next((l[2:].strip() for l in md.splitlines() if l.startswith("# ")), "Run report")
    page = (PAGE.replace("{title}", html.escape(title))
                .replace("{css}", CSS)
                .replace("{body}", _mark_verdict(markdown_to_html(md))))
    out = md_path.with_suffix(".html")
    out.write_text(page, encoding="utf-8")
    return out
