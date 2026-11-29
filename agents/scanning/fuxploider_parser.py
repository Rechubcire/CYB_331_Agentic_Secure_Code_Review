import re

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
REQUESTED_EXT_RE = re.compile(r"Sending file tmp\w+\.([A-Za-z0-9]+) with mime type")
VALID_EXT_RE = re.compile(r"Extension (\S+) seems valid for this form")
SUMMARY_RE = re.compile(r"Tried (\d+) extensions,\s*(\d+) are valid")

# config/settings.json does not exist yet (that's R4's shared-config
# file, Section 3.1 -- not built yet as of this commit). Hardcoded here
# to match the doc's documented value: upload.allowed_types = [pdf, zip].
UPLOAD_ALLOWED_TYPES = ["pdf", "zip"]


def parse_fuxploider_output(stdout, stderr="", return_code=0):
    """Parse fuxploider's extension-detection phase into the Section
    9.4 'types' summary shape: {accepted, rejected, bad, outcome}.

    Confirmed real log format by reading UploadForm.py's source and by
    a live run against Juice Shop: an accepted extension logs an
    ANSI-colored "seems valid" line; a rejected one logs nothing at all
    (only visible as present in a "Sending file" debug line but absent
    from the valid set).

    Success is judged solely by whether the summary line is present,
    NOT by return_code. A live run against Juice Shop confirmed
    fuxploider itself can exit 1 after a fully successful,
    15-extensions-tried run with a complete summary line -- treating a
    nonzero exit as failure on its own was wrong and silently discarded
    a real, fully-parseable result.
    """
    combined = ANSI_RE.sub("", (stdout or "") + "\n" + (stderr or ""))
    summary = SUMMARY_RE.search(combined)

    if not summary:
        raise RuntimeError(f"fuxploider produced no extension summary (exit {return_code})")

    requested = list(dict.fromkeys(REQUESTED_EXT_RE.findall(combined)))
    accepted = list(dict.fromkeys(VALID_EXT_RE.findall(combined)))
    rejected = [e for e in requested if e not in accepted]
    bad = [e for e in accepted if e not in UPLOAD_ALLOWED_TYPES]

    return {
        "accepted": accepted,
        "rejected": rejected,
        "bad": bad,
        "outcome": "finding" if bad else "none",
    }
