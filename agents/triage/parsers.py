"""
Turn raw tool output into RawFinding objects.

Each parser answers two questions:
  1. What did the tool find?
  2. Did the tool actually finish? A crashed scan must never look like a clean
     scan, or a broken fix would be counted as verified.

The input is an "envelope" the scanning wrappers write for every tool run:

    {
      "tool": "sqlmap" | "dalfox" | "fuxploider" | "browser" | "upload-size" | "scoreboard",
      "target_id": "sqli-login",        # catalog id 
      "instance": 3000,                 # or 3001
      "build": "a1b2c3d",               # git sha of work/ hardened, or "baseline"
      "exit_code": 0,
      "output": "...",                  # inline text
      "output_file": "raw/sqlmap-sqli-login.log"   # path relative to the envelope
    }
"""

from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable
from .catalog import ALLOWED_UPLOAD_EXTENSIONS, CATALOG, CLASS_DEFAULT_CWE
from .models import ParseResult, RawFinding

MAX_EVIDENCE = 400  


def _clip(text: str | None) -> str:
    text = (text or "").strip()
    return text if len(text) <= MAX_EVIDENCE else text[:MAX_EVIDENCE] + "...[truncated]"


def _default_param(target_id: str) -> str:
    entry = CATALOG.get(target_id)
    return entry.default_param if entry else "unknown"


# sqlmap
_SQLMAP_PARAM = re.compile(r"^Parameter:\s+(?P<param>.+?)\s+\((?P<place>.+)\)\s*$", re.M)
_SQLMAP_TYPE = re.compile(r"^\s+Type:\s+(?P<v>.+?)\s*$", re.M)
_SQLMAP_PAYLOAD = re.compile(r"^\s+Payload:\s+(?P<v>.+?)\s*$", re.M)
_SQLMAP_HEURISTIC = re.compile(
    r"heuristic \(basic\) test shows that .*?parameter '(?P<param>[^']+)' might be injectable")
_SQLMAP_CLEAN = re.compile(r"all tested parameters do not appear to be injectable", re.I)
_SQLMAP_CRITICAL = re.compile(r"\[CRITICAL\]\s*(?P<msg>.+)")
_SQLMAP_RESUMED = re.compile(r"resumed the following injection point", re.I)
_SQLMAP_END = re.compile(r"\[\*\] ending @|shutting down at", re.I)


def _clean_sqlmap_param(raw: str, target_id: str) -> str:
    # "JSON email" -> "email", "#1*" -> catalog default, "q*" -> "q"
    token = raw.split()[-1].rstrip("*")
    if not token or token.startswith("#"):
        return _default_param(target_id)
    return token


def parse_sqlmap(text: str, target_id: str, instance: int, build: str | None,
                 exit_code: int | None) -> ParseResult:
    res = ParseResult("sqlmap", target_id, instance, build, completed=False)
    headers = list(_SQLMAP_PARAM.finditer(text))
    for i, m in enumerate(headers):
        end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
        block = text[m.end():end].split("\n---", 1)[0]
        types = [t.group("v") for t in _SQLMAP_TYPE.finditer(block)]
        payloads = [p.group("v") for p in _SQLMAP_PAYLOAD.finditer(block)]
        if not types:
            continue
        res.findings.append(RawFinding(
            tool="sqlmap", target_id=target_id, instance=instance, vuln_class="sqli",
            cwe=89, param=_clean_sqlmap_param(m.group("param"), target_id), confirmed=True,
            technique="; ".join(types), payload=payloads[0] if payloads else None,
            evidence=_clip(f"Parameter: {m.group('param')} ({m.group('place')}) " + " | ".join(types)),
            build=build))

    if not res.findings:
        for h in _SQLMAP_HEURISTIC.finditer(text):
            res.findings.append(RawFinding(
                tool="sqlmap", target_id=target_id, instance=instance, vuln_class="sqli",
                cwe=89, param=_clean_sqlmap_param(h.group("param"), target_id),
                confirmed=False, technique="heuristic",
                evidence=_clip(h.group(0)), build=build))

    if _SQLMAP_RESUMED.search(text):
        res.warnings.append(
            "sqlmap resumed a stored session; result may not reflect the current build. "
            "Run the wrapper with --flush-session for verification scans.")

    criticals = [c.group("msg").strip() for c in _SQLMAP_CRITICAL.finditer(text)
                 if not _SQLMAP_CLEAN.search(c.group(0))]
    if any(f.confirmed for f in res.findings) or _SQLMAP_CLEAN.search(text):
        res.completed = True
    elif criticals:
        res.error = criticals[0]
    elif _SQLMAP_END.search(text) and exit_code in (0, None):
        res.completed = True
    else:
        res.error = f"sqlmap output inconclusive (exit_code={exit_code})"
    return res


# Dalfox
_DALFOX_CONFIRMED = {"V", "VERIFIED", "VULN", "VULNERABLE"}
_DALFOX_REFLECTED = {"R", "REFLECTED"}
_DALFOX_GREP = {"G", "GREP"}


def _load_json_records(text: str) -> list[dict[str, Any]]:
    """Accept a JSON array, an object wrapping a list, or JSON Lines."""
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        out = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return out
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict):
        for k in ("results", "pocs", "findings", "issues", "data"):
            if isinstance(data.get(k), list):
                return [r for r in data[k] if isinstance(r, dict)]
        return [data]
    return []


def _first(rec: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if rec.get(k) not in (None, ""):
            return rec[k]
    return None


def parse_dalfox(text: str, target_id: str, instance: int, build: str | None,
                 exit_code: int | None) -> ParseResult:
    """Tolerant on purpose: Dalfox v2 and v3 JSON differ a bit.
    CHECK against a real `dalfox ... --format json` sample in tests/samples/ once
    the version is pinned."""
    res = ParseResult("dalfox", target_id, instance, build, completed=False)
    try:
        records = _load_json_records(text)
    except Exception as exc:  # noqa: BLE001
        res.error = f"could not parse Dalfox output: {exc}"
        return res

    for rec in records:
        kind = str(_first(rec, "type", "kind", "result_type") or "").upper()
        if kind in _DALFOX_GREP:
            continue  # pattern match only (e.g. leaked header), not an XSS proof
        if kind not in _DALFOX_CONFIRMED | _DALFOX_REFLECTED:
            res.warnings.append(f"unknown Dalfox result type {kind!r}; treated as unconfirmed")
        res.findings.append(RawFinding(
            tool="dalfox", target_id=target_id, instance=instance, vuln_class="xss", cwe=79,
            param=str(_first(rec, "param", "parameter") or _default_param(target_id)),
            confirmed=kind in _DALFOX_CONFIRMED, technique=f"dalfox:{kind or '?'}",
            payload=_first(rec, "payload"),
            evidence=_clip(str(_first(rec, "message_str", "evidence", "message", "data", "url") or "")),
            build=build))

    if records or exit_code == 0:
        res.completed = True
    else:
        res.error = f"Dalfox produced no output (exit_code={exit_code})"
    return res


# fuxploider

_FUX_VALID_EXT = re.compile(r"[Ee]xtension\s+['\"]?\.?(?P<ext>[A-Za-z0-9]+)['\"]?\s+seems valid")
_FUX_CODE_EXEC = re.compile(r"[Cc]ode execution (?:obtained|detected|found)")
_FUX_NONE = re.compile(r"[Nn]o valid extension")
_FUX_ERROR = re.compile(r"Traceback \(most recent call last\)|Connection refused|ConnectionError|"
                        r"Max retries exceeded")


def parse_fuxploider(text: str, target_id: str, instance: int, build: str | None,
                     exit_code: int | None) -> ParseResult:
    res = ParseResult("fuxploider", target_id, instance, build, completed=False)
    exts = sorted({m.group("ext").lower() for m in _FUX_VALID_EXT.finditer(text)})
    dangerous = [e for e in exts if e not in ALLOWED_UPLOAD_EXTENSIONS]
    code_exec = bool(_FUX_CODE_EXEC.search(text))

    if dangerous or code_exec:
        res.findings.append(RawFinding(
            tool="fuxploider", target_id=target_id, instance=instance, vuln_class="upload",
            cwe=434, param=_default_param(target_id), confirmed=True,
            technique="code-exec" if code_exec else "ext:" + ",".join("." + e for e in dangerous),
            evidence=_clip("accepted extensions: " + ", ".join("." + e for e in dangerous)
                           + ("; code execution reported" if code_exec else "")),
            build=build))

    err = _FUX_ERROR.search(text)
    if err and not exts:
        res.error = f"fuxploider failed: {err.group(0)}"
    elif exts or _FUX_NONE.search(text) or exit_code == 0:
        res.completed = True
    else:
        res.error = f"fuxploider output inconclusive (exit_code={exit_code})"
    return res


# browser check / custom JSON checks

def parse_check_json(tool: str, text: str, target_id: str, instance: int, build: str | None,
                     exit_code: int | None) -> ParseResult:
    """
    Format for our own checks (Playwright XSS check, upload-size check).

    A JSON list of attempts.Should include failed attempts too, so triage knows the check really ran:
      [{"target_id": "xss-product", "param": "description", "payload": "<iframe src=javascript:alert(1)>",
        "executed": true, "evidence": "alert() fired on /#/search"}]
    For upload-size use "accepted": true instead of "executed", and "cwe": 770.
    """
    res = ParseResult(tool, target_id, instance, build, completed=False)
    try:
        records = _load_json_records(text)
    except Exception as exc:  # noqa: BLE001
        res.error = f"could not parse {tool} output: {exc}"
        return res

    entry = CATALOG.get(target_id)
    vuln_class = entry.vuln_class if entry else "xss"
    for rec in records:
        hit = bool(_first(rec, "executed", "accepted", "confirmed"))
        if not hit:
            continue
        cwe = int(rec.get("cwe") or (770 if tool == "upload-size" else CLASS_DEFAULT_CWE[vuln_class]))
        res.findings.append(RawFinding(
            tool=tool, target_id=rec.get("target_id") or target_id, instance=instance,
            vuln_class=vuln_class, cwe=cwe,
            param=str(rec.get("param") or _default_param(target_id)), confirmed=True,
            technique=tool, payload=rec.get("payload"),
            evidence=_clip(str(rec.get("evidence") or "")), build=build))

    if records or exit_code == 0:
        res.completed = True
    else:
        res.error = f"{tool} produced no records (exit_code={exit_code})"
    return res


# scoreboard

def parse_scoreboard(text: str) -> dict[str, bool]:
    """GET /api/Challenges -> {challenge_key: solved}."""
    data = json.loads(text)
    rows = data.get("data", []) if isinstance(data, dict) else data
    return {r["key"]: bool(r.get("solved")) for r in rows if isinstance(r, dict) and "key" in r}


# dispatch

Parser = Callable[[str, str, int, str | None, int | None], ParseResult]

PARSERS: dict[str, Parser] = {
    "sqlmap": parse_sqlmap,
    "dalfox": parse_dalfox,
    "fuxploider": parse_fuxploider,
    "browser": lambda *a: parse_check_json("browser", *a),
    "upload-size": lambda *a: parse_check_json("upload-size", *a),
}


def read_envelope_output(env: dict[str, Any], base_dir: Path | None) -> str:
    if "output" in env:
        return env["output"] or ""
    path = Path(env["output_file"])
    if not path.is_absolute() and base_dir is not None:
        path = base_dir / path
    return path.read_text(encoding="utf-8", errors="replace")


def parse_envelope(env: dict[str, Any], base_dir: Path | None = None) -> ParseResult:
    tool = env["tool"]
    target_id = env["target_id"]
    instance = int(env["instance"])
    build = env.get("build")
    if target_id not in CATALOG:
        # The controller's scope guard should make this impossible. Refuse anyway.
        return ParseResult(tool, target_id, instance, build, completed=False,
                           error=f"target_id {target_id!r} is not in the catalog; ignored")
    if tool not in PARSERS:
        return ParseResult(tool, target_id, instance, build, completed=False,
                           error=f"no parser for tool {tool!r}")
    try:
        text = read_envelope_output(env, base_dir)
    except OSError as exc:
        return ParseResult(tool, target_id, instance, build, completed=False,
                           error=f"could not read output: {exc}")
    return PARSERS[tool](text, target_id, instance, build, env.get("exit_code"))


def load_envelopes(paths: Iterable[Path]) -> list[tuple[dict[str, Any], Path]]:
    """Load envelope JSON files (each file: one envelope or a list of them)."""
    out = []
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        for env in data if isinstance(data, list) else [data]:
            out.append((env, p.parent))
    return out
