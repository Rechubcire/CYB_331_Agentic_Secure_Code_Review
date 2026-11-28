TARGET_CATALOG = {
    "sqli-login": {
        "category": "SQL injection",
        "tools": ("sqlmap",),
    },
    "sqli-search": {
        "category": "SQL injection",
        "tools": ("sqlmap",),
    },
    "xss-search": {
        "category": "XSS",
        "tools": ("dalfox", "browser_check"),
    },
    "xss-track": {
        "category": "XSS",
        "tools": ("dalfox", "browser_check"),
    },
    "xss-product": {
        "category": "XSS",
        "tools": ("browser_check",),
    },
    "upload": {
        "category": "Unsafe file upload",
        "tools": ("fuxploider",),
    },
}


def validate_selection(tool, target_id):
    """Validate a proposed tool and catalog target."""

    if target_id not in TARGET_CATALOG:
        raise ValueError("Unknown target identifier")

    if tool not in TARGET_CATALOG[target_id]["tools"]:
        raise ValueError("Tool is not assigned to this target")

    return {
        "tool": tool,
        "target_id": target_id,
    }


def get_coverage(scan_history):
    """Report which catalog entries have recorded observations."""

    recorded = {
        (record["target_id"], record["tool"])
        for record in scan_history
        if record.get("outcome") in ("finding", "none")
    }

    coverage = []

    for target_id, target in TARGET_CATALOG.items():
        for tool in target["tools"]:
            coverage.append({
                "target_id": target_id,
                "tool": tool,
                "category": target["category"],
                "reviewed": (target_id, tool) in recorded,
            })

    return coverage
