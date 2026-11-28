from datetime import datetime, timezone

from agents.scanning.records import ScanRecord
from agents.scanning.evidence import save_evidence
from agents.scanning.output_parser import classify_observation


def process_observation(
    step,
    tool,
    target_id,
    preset,
    reason,
    observation,
    evidence_dir,
    duration_s=0.0,
    started_at=None,
):
    """Process an observation and create a scan record."""

    outcome = classify_observation(observation)

    if started_at is None:
        started_at = datetime.now(timezone.utc).isoformat()

    filename = f"scan_{step:04d}.json"

    record = ScanRecord(
        step=step,
        tool=tool,
        target_id=target_id,
        preset=preset,
        reason=reason,
        started_at=started_at,
        duration_s=duration_s,
        raw_file="",
        outcome=outcome,
    )

    record.raw_file = save_evidence(
        evidence_dir,
        filename,
        observation,
    )

    return record.to_dict()
