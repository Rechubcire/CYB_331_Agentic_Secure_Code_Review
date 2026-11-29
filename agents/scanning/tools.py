"""Tool schemas exposed to the Scanning Agent's LLM turn.

Only tools with a working wrapper are listed. Add an entry here (and a
matching branch in turn.py) once run_dalfox / run_fuxploider /
browser_xss_check exist — the loop itself does not need to change.
"""

SQLI_TARGETS = ["sqli-login", "sqli-search"]
SQLMAP_PRESETS = ["confirm", "deep", "schema"]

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
                "target_id": {
                    "type": "string",
                    "enum": SQLI_TARGETS,
                },
                "preset": {
                    "type": "string",
                    "enum": SQLMAP_PRESETS,
                },
            },
            "required": ["target_id", "preset"],
        },
    },
]
