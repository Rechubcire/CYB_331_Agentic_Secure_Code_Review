import json


def parse_dalfox_output(stdout, stderr="", return_code=0):
    """Parse real Dalfox v3 JSON output (dalfox scan -f json) into the
    Section 9.3 summary shape: {verified, reflected, outcome}.

    Confirmed real envelope shape against two clean targets this
    session: {"findings": [...], "meta": {...}}. Dalfox v3's documented
    finding "type" field distinguishes V (verified -- Dalfox's own
    headless check saw the payload execute) from R (reflected only, not
    confirmed executing). No real non-empty finding has been observed
    against our catalog targets -- this split is implemented against
    Dalfox's documented schema, not a live sample. That caveat already
    applied before this summary shape existed; nothing new here.
    """
    if return_code != 0:
        raise RuntimeError(f"dalfox exited {return_code}: {stderr[:500]}")

    try:
        report = json.loads(stdout)
    except (json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError(f"dalfox produced unparseable output: {exc}")

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise RuntimeError("dalfox output missing a findings list")

    verified = [f for f in findings if f.get("type") == "V"]
    reflected = [f for f in findings if f.get("type") == "R"]

    if verified:
        outcome = "finding"
    elif reflected:
        outcome = "weak"
    else:
        outcome = "none"

    return {"verified": verified, "reflected": reflected, "outcome": outcome}
