"""Tool schemas exposed to the Remediation Agent (design doc Section 12.1).

Change from the doc: write_patch takes exact-match edits instead of a raw
unified diff. The controller applies them and produces the real diff itself
with `git diff`, which is what the scope guard and diff guard then check.
"""

REMEDIATION_TOOLS = [
    {
        "name": "read_source",
        "description": (
            "Read a source file of the Juice Shop working copy, with line numbers. Files up "
            "to 250 lines come back whole; for longer files give `find` (text to locate, e.g. "
            "a function name) or `around_line`. Only routes/, lib/, models/, server.ts and "
            "frontend/src/app/ can be read."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative to the Juice Shop root, e.g. routes/login.ts"},
                "find": {"type": "string"},
                "around_line": {"type": "integer"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "write_patch",
        "description": (
            "Write your fix as exact text replacements. Each edit's `old` must match the "
            "CURRENT file text exactly once (copy it from read_source without the line "
            "numbers, including indentation) and `new` replaces it. Edits are always applied "
            "to the hardened code: calling write_patch again in this attempt replaces your "
            "previous patch. The controller refuses patches outside the allowed files, "
            "patches that change challenge-tracking lines, new dependencies, and patches "
            "over 80 changed lines."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id": {"type": "string"},
                "edits": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "old": {"type": "string"},
                            "new": {"type": "string"},
                        },
                        "required": ["path", "old", "new"],
                    },
                },
                "explanation": {
                    "type": "object",
                    "properties": {
                        "what_was_wrong": {"type": "string"},
                        "what_changed": {"type": "string", "description": "One line; becomes the commit message"},
                        "why_it_closes_the_gap": {"type": "string"},
                    },
                    "required": ["what_was_wrong", "what_changed", "why_it_closes_the_gap"],
                },
            },
            "required": ["finding_id", "edits", "explanation"],
        },
    },
    {
        "name": "rebuild_patched",
        "description": (
            "Rebuild the patched copy and restart it on :3001. server = tsc (about 1 minute), "
            "frontend = Angular build (several minutes), both = both. The controller widens "
            "the kind if your changed files need more. On failure you get the last 40 lines "
            "of build output."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"kind": {"type": "string", "enum": ["server", "frontend", "both"]}},
            "required": ["kind"],
        },
    },
    {
        "name": "request_verify",
        "description": (
            "Ask the controller to verify your patch: it restarts :3001, re-runs the scanner "
            "that found the issue, checks the challenge scoreboard and runs smoke tests "
            "(login, search, PDF upload). You get the result; you do not judge it yourself."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"finding_id": {"type": "string"}},
            "required": ["finding_id"],
        },
    },
    {
        "name": "get_state_summary",
        "description": "Your finding, its files, this attempt number, the last failure, and tool calls left.",
        "input_schema": {"type": "object", "properties": {}, "required": []},
    },
]
