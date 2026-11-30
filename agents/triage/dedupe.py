"""
Collapse raw tool hits into one Finding per (instance, target, param, CWE).
"""
from __future__ import annotations
from collections import OrderedDict
from .catalog import CATALOG, cwe_info
from .models import Finding, RawFinding, make_finding_id
from .severity import assess

MAX_KEPT = 5  # evidence strings kept per finding


def _add_unique(dst: list[str], value: str | None, limit: int = MAX_KEPT) -> None:
    if value and value not in dst and len(dst) < limit:
        dst.append(value)


def challenge_keys_for(target_id: str, cwe: int) -> list[str]:
    entry = CATALOG.get(target_id)
    return list(entry.challenges.get(cwe, ())) if entry else []


def dedupe(raw: list[RawFinding], solved: dict[int, dict[str, bool]],
           round_no: int) -> "OrderedDict[tuple[int, str], Finding]":
    """
    'solved' is {instance: {challenge_key: solved}} from the scoreboard reader.
    """
    out: "OrderedDict[tuple[int, str], Finding]" = OrderedDict()
    for r in raw:
        fid = make_finding_id(r.target_id, r.param, r.cwe)
        key = (r.instance, fid)
        f = out.get(key)
        if f is None:
            info = cwe_info(r.cwe)
            f = Finding(
                finding_id=fid, instance=r.instance, target_id=r.target_id,
                vuln_class=r.vuln_class, param=r.param, cwe=r.cwe, cwe_name=info.name,
                owasp=info.owasp, owasp_official=info.owasp_official,
                severity="info", severity_reason="", confirmed=False,
                challenge_keys=challenge_keys_for(r.target_id, r.cwe),
                first_seen_round=round_no, last_seen_round=round_no, build=r.build)
            out[key] = f
        f.confirmed = f.confirmed or r.confirmed
        _add_unique(f.tools, r.tool, limit=20)
        _add_unique(f.techniques, r.technique, limit=20)
        _add_unique(f.payloads, r.payload)
        _add_unique(f.evidence, r.evidence)

    for f in out.values():
        board = solved.get(f.instance, {})
        f.challenge_solved = any(board.get(k) for k in f.challenge_keys)
        if f.challenge_solved:
            f.confirmed = True
        f.severity, f.severity_reason = assess(f.target_id, f.cwe, f.techniques, f.challenge_solved)
    return out
