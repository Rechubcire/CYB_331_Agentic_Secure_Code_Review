def classify_observation(data):
    """Classify a structured observation."""

    if not isinstance(data, dict):
        return "error"

    status = data.get("status")
    findings = data.get("findings")

    if status != "completed":
        return "error"

    if not isinstance(findings, list):
        return "error"

    if findings:
        return "finding"

    return "none"
