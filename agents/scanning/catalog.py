import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

CATALOG_PATH = PROJECT_ROOT / "config" / "targets.json"


def load_catalog():
    """Load the shared project target catalog."""

    with CATALOG_PATH.open(encoding="utf-8") as file:
        return json.load(file)


TARGET_CATALOG = load_catalog()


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
