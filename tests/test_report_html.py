"""report.md -> report.html conversion (controller/report_html.py)."""
from controller.report_html import inline, markdown_to_html, write_report_html


def test_headings_lists_and_paragraphs():
    out = markdown_to_html("# Run report r1\n\n- Started: now\n- Model: m\n\n## Still open\n\nNo findings.")
    assert "<h1>Run report r1</h1>" in out
    assert "<ul>\n<li>Started: now</li>\n<li>Model: m</li>\n</ul>" in out
    assert "<h2>Still open</h2>" in out
    assert "<p>No findings.</p>" in out


def test_inline_bold_italic_and_code():
    assert inline("**Verdict: ready**") == "<strong>Verdict: ready</strong>"
    assert inline("x: _why: (team to fill in)_") == "x: <em>why: (team to fill in)</em>"
    assert inline("branch `fix/a_b_c-1`") == "branch <code>fix/a_b_c-1</code>"


def test_snake_case_is_not_italic():
    assert inline("no_critical_or_high") == "no_critical_or_high"
    assert inline("score_baseline and fix_success") == "score_baseline and fix_success"


def test_table_with_escaped_pipe_and_cell_classes():
    md = "| Gate | Result | Detail |\n|---|---|---|\n| score | pass | 100 |\n| smoke | FAIL | a \\| b |"
    out = markdown_to_html(md)
    assert "<th>Gate</th><th>Result</th><th>Detail</th>" in out
    assert '<td class="ok">pass</td>' in out and '<td class="bad">FAIL</td>' in out
    assert '<td class="num">100</td>' in out
    assert "<td>a | b</td>" in out
    assert '<td class="nw">score</td>' in out
    assert out.count("<tr>") == 3


def test_pass_is_only_coloured_in_the_result_column():
    out = markdown_to_html("| Gate | Result | Detail |\n|---|---|---|\n| smoke_tests | pass | pass |")
    assert out.count('class="ok"') == 1


def test_payloads_in_the_report_are_escaped():
    md = ("| Finding | Evidence |\n|---|---|\n| x | <iframe src=\"javascript:alert(1)\"> |\n\n"
          "- What changed: <script>alert(1)</script> and `<img src=x onerror=alert(1)>`")
    out = markdown_to_html(md)
    assert "<script" not in out and "<iframe" not in out and "<img" not in out
    assert "&lt;script&gt;" in out and "&lt;iframe" in out and "&lt;img" in out


def test_stray_pipe_line_is_a_paragraph():
    assert markdown_to_html("| not a table") == "<p>| not a table</p>"


def test_write_report_html(tmp_path):
    md = tmp_path / "report.md"
    md.write_text("# Run report r9\n\n- **Verdict: not_ready**, stop reason: interrupted\n", encoding="utf-8")
    out = write_report_html(md)
    assert out == tmp_path / "report.html"
    page = out.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>")
    assert "<title>Run report r9</title>" in page
    assert '<strong class="bad">Verdict: not_ready</strong>' in page
