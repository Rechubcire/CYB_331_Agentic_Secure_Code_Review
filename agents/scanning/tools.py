"""Tool schemas exposed to the Scanning Agent's LLM turn.

Names match Section 9.1's "Tool definitions sent to the model" shape
exactly, including browser_xss_check (not run_browser_check) and
get_state_summary (Section 3.2's summary_for(), scanning branch).
"""

SQLI_TARGETS = ["sqli-login", "sqli-search"]
SQLMAP_PRESETS = ["confirm", "deep", "schema"]

DALFOX_TARGETS = ["xss-search", "xss-track"]
DALFOX_PRESETS = ["params", "js-analysis"]

UPLOAD_TARGETS = ["upload"]
FUXPLOIDER_PRESETS = ["types", "size"]

BROWSER_TARGETS = ["xss-search", "xss-track", "xss-product"]
PAYLOAD_IDS = ["iframe-alert", "img-onerror", "script-tag"]

SCANNING_TOOLS = [
    {
        "name": "run_sqlmap",
        "description": (
            "Run sqlmap against one catalog SQL injection target. "
            "Use 'confirm' first (cheap, low sensitivity). If it finds "
            "nothing on a target you still suspect, escalate to 'deep' "
            "before giving up on that target."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target_id": {"type": "string", "enum": SQLI_TARGETS},
                "preset": {"type": "string", "enum": SQLMAP_PRESETS},
            },
            "required": ["target_id", "preset"],
        },
    },
    {
        "name": "run_dalfox",
        "description": (
            "Run dalfox against one catalog XSS target to look for "
            "reflected payloads in the raw HTTP response. Dalfox cannot "
            "see client-side-rendered Angular routes execute, so a clean "
            "dalfox result on an Angular route does not rule out XSS -- "
            "use browser_xss_check for that."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target_id": {"type": "string", "enum": DALFOX_TARGETS},
                "preset": {"type": "string", "enum": DALFOX_PRESETS},
            },
            "required": ["target_id", "preset"],
        },
    },
    {
        "name": "run_fuxploider",
        "description": (
            "Run the file-upload checks for the upload target. The "
            "'types' preset finds out which file extensions the "
            "endpoint accepts beyond the allowed pdf/zip types. The "
            "'size' preset POSTs a 150,000-byte PDF directly to see "
            "whether the server actually enforces its upload size "
            "limit. Try both presets before concluding upload is safe."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target_id": {"type": "string", "enum": UPLOAD_TARGETS},
                "preset": {"type": "string", "enum": FUXPLOIDER_PRESETS},
            },
            "required": ["target_id", "preset"],
        },
    },
    {
        "name": "browser_xss_check",
        "description": (
            "Launch a real headless browser against one catalog XSS "
            "target with a specific payload and report whether it "
            "actually EXECUTED (a JS dialog fired) -- not merely whether "
            "it appears in the page. This is the only tool that can "
            "confirm XSS on client-side-rendered Angular routes, where "
            "dalfox cannot see execution happen. Try a different "
            "payload_id on the same target before giving up if one "
            "payload does not fire."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target_id": {"type": "string", "enum": BROWSER_TARGETS},
                "payload_id": {"type": "string", "enum": PAYLOAD_IDS},
            },
            "required": ["target_id", "payload_id"],
        },
    },
    {
        "name": "get_state_summary",
        "description": (
            "Check your own progress so far: which catalog targets are "
            "in focus, what's been tried on them (tool, preset, "
            "outcome), and how many scans you have left this turn. "
            "Call this if you're unsure whether to keep escalating on a "
            "target or wrap up."
        ),
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
]
