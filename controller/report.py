"""Run report (design doc Section 17): results/<run_id>/report.md, report.html and review.csv.

Each section is written on its own; a section that fails becomes
"(not available)" and the report ends with "(report incomplete)". Never raises.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any, Callable

from controller import config

NA = "(not available)"


def _esc(v: Any) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(_esc(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def _header(state: dict, triage: Any) -> str:
    stop = state.get("stop") or {}
    flags = state.get("flags", {})
    js = config.settings()["juice_shop"]["version"]
    return "\n".join([
        f"# Run report {state['run_id']}", "",
        f"- Started: {state.get('started_at')}",
        f"- Model: {flags.get('model_name') or flags.get('model')}"
        + (" (dry run)" if flags.get("dry_run") else ""),
        f"- **Verdict: {stop.get('verdict', NA)}**, stop reason: {stop.get('reason', NA)}",
        f"- Juice Shop {js}; hardened build of the last readiness check: "
        f"{str(state['score'].get('gates_build') or NA)[:12]}",
    ])


def _scores(state: dict, triage: Any) -> str:
    rows = [[0, "baseline", "", "", state["score"].get("baseline")]]
    for r in state.get("rounds", []):
        what = r.get("target_id") or r.get("finding_id") or ""
        rows.append([r["round"], f"{r['action']} {what}".strip(), r.get("reason"), r.get("outcome"),
                     r.get("score_after")])
    return "## Score per round\n\n" + _table(["Round", "Call", "Reason", "Outcome", "Score after"], rows)


def _gates(state: dict, triage: Any) -> str:
    g = state["score"].get("gates") or {}
    if not g:
        return "## Readiness gates\n\nNo readiness check was run."
    d = state["score"].get("gate_details") or {}
    rows = [[k, "pass" if v else "FAIL", d.get(k, "")] for k, v in g.items()]
    return "## Readiness gates\n\n" + _table(["Gate", "Result", "Detail"], rows)


def _findings(state: dict, triage: Any) -> str:
    rows = []
    for f in sorted(triage.findings.values(), key=lambda f: (f.instance, f.finding_id)):
        challenge = ", ".join(f.challenge_keys) + (" (solved)" if f.challenge_solved else "")
        rows.append([f.finding_id, f":{f.instance}", f.vuln_class, f.target_id, f"CWE-{f.cwe}",
                     f.owasp + ("" if f.owasp_official else " (closest fit)"), f.severity,
                     "yes" if f.confirmed else "suspected", ", ".join(f.tools), challenge, f.status])
    if not rows:
        return "## Findings\n\nNo findings."
    return "## Findings\n\n" + _table(["Finding", "Instance", "Class", "Target", "CWE", "OWASP",
                                       "Severity", "Confirmed", "Tools", "Challenge", "Status"], rows)


def _verify_line(v: dict | None) -> str:
    if not v:
        return NA
    return (f"scanner clean: {v.get('scanner_clean')}, challenge unsolved: "
            f"{v.get('challenge_unsolved')}{' (advisory)' if v.get('advisory') else ''}, "
            f"smoke tests: {v.get('smoke_ok')}; re-scan ids: {', '.join(v.get('scan_ids') or []) or NA}")


def _fixes(state: dict, triage: Any) -> str:
    resolved = [f for f in state.get("fixes", []) if f.get("status") == "resolved"]
    if not resolved:
        return "## Verified fixes\n\nNone."
    parts = ["## Verified fixes"]
    for f in resolved:
        e = f.get("explanation") or {}
        patch = Path(f.get("patch_file") or "").name or NA
        parts.append("\n".join([
            f"### {f['finding_id']} (attempt {f.get('attempt')}, branch `{f.get('branch')}`)", "",
            f"- What was wrong: {e.get('what_was_wrong', NA)}",
            f"- What changed: {e.get('what_changed', NA)}",
            f"- Why it closes the gap: {e.get('why_it_closes_the_gap', NA)}",
            f"- Files: {', '.join(f.get('files') or [])}; patch: {patch} "
            f"(exported copies in this folder, see PATCHES.md)",
            f"- Verify: {_verify_line(f.get('verify'))}",
        ]))
    return "\n\n".join(parts)


def _still_open(state: dict, triage: Any) -> str:
    from controller.round_state import current_findings
    open_ = [d for d in current_findings(triage) if d["status"] == "open" and d["confirmed"]]
    if not open_:
        return "## Still open\n\nNo confirmed finding is open."
    lines = ["## Still open"]
    for d in open_:
        lines.append(f"\n### {d['finding_id']} ({d['severity']})")
        tries = [f for f in state.get("fixes", []) if f.get("finding_id") == d["finding_id"]]
        if not tries:
            lines.append("- Not attempted.")
        for t in tries:
            v = t.get("verify") or {}
            detail = json.dumps(v.get("details"), default=str)[:400] if v else t.get("note", NA)
            lines.append(f"- Attempt {t.get('attempt')}: {t.get('status')}; {_verify_line(v) if v else ''} "
                         f"{detail}")
    return "\n".join(lines)


def _missed(state: dict, triage: Any) -> str:
    missed = (state.get("metrics") or {}).get("missed")
    if not missed or missed == NA:
        return "## Missed challenges\n\n" + ("None." if missed == [] else NA)
    return "## Missed challenges\n\n" + "\n".join(f"- {k}: _why: (team to fill in)_" for k in missed)


def _metrics(state: dict, triage: Any) -> str:
    m = state.get("metrics") or {}
    if not m:
        return "## Metrics\n\n" + NA
    keys = ["score_baseline", "score_final", "rounds_used", "classes_caught", "per_tool",
            "findings_unique", "findings_confirmed", "fp_rate", "fix_attempted", "fix_resolved",
            "fix_success", "second_try", "ttr_mean_minutes", "coverage", "refusals", "scans",
            "verify_scans", "minutes"]
    rows = [[k, json.dumps(m.get(k, NA), default=str) if not isinstance(m.get(k), str) else m[k]]
            for k in keys]
    cost = [["tokens in", m.get("tokens_in", NA)], ["tokens out", m.get("tokens_out", NA)],
            ["spend (USD)", m.get("spend_usd", NA)]]
    for agent, u in (m.get("usage_by_agent") or {}).items():
        cost.append([f"  {agent}", f"{u['calls']} calls, ${u['spend_usd']:.4f}"])
    return "## Metrics\n\n" + _table(["Metric", "Value"], rows) + "\n\n## Cost\n\n" + \
        _table(["Item", "Value"], cost)


SECTIONS: list[tuple[str, Callable[[dict, Any], str]]] = [
    ("header", _header), ("scores", _scores), ("gates", _gates), ("findings", _findings),
    ("fixes", _fixes), ("still open", _still_open), ("missed", _missed), ("metrics", _metrics),
]


def write_review_csv(state: dict, triage: Any, out: Path) -> None:
    path = out / "review.csv"
    if path.exists():  # keep the team's review
        return
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["finding_id", "class", "target", "evidence", "false_positive", "reviewer"])
        seen = set()
        for fd in sorted(triage.findings.values(), key=lambda x: x.finding_id):
            if fd.finding_id in seen:
                continue
            seen.add(fd.finding_id)
            w.writerow([fd.finding_id, fd.vuln_class, fd.target_id, " / ".join(fd.evidence)[:300], "", ""])


def write_report(state: dict, triage: Any) -> Path:
    out = config.RESULTS_DIR / state["run_id"]
    out.mkdir(parents=True, exist_ok=True)
    parts, incomplete = [], False
    for name, fn in SECTIONS:
        try:
            parts.append(fn(state, triage))
        except Exception as exc:  # noqa: BLE001
            incomplete = True
            parts.append(f"## {name.title()}\n\n{NA} ({exc.__class__.__name__}: {exc})")
    if incomplete:
        parts.append("(report incomplete)")
    path = out / "report.md"
    path.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
    try:
        write_review_csv(state, triage, out)
    except Exception:  # noqa: BLE001
        pass
    try:
        from controller.report_html import write_report_html
        write_report_html(path)
    except Exception as exc:  # noqa: BLE001 - report.md is already written
        print(f"warning: report.html not written: {exc}", file=sys.stderr)
    return path
