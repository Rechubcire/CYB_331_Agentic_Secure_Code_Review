"""
Target catalog, CWE / OWASP mapping and the base severity rubric.

Everything the triage agent knows about Juice Shop lives here, so the team can
review and argue about one file instead of hunting through parser code.

OWASP mapping uses the OWASP Top 10:2025, checked against the MITRE CWE membership pages:
  CWE-89  -> A05:2025 Injection
  CWE-79  -> A05:2025 Injection
  CWE-434 -> A06:2025 Insecure Design
  CWE-770 -> no official Top 10 category; report A06:2025 as the closest fit
             and flag it as unofficial.
"""
from __future__ import annotations
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")

# Penalty per confirmed, open finding.
PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


@dataclass(frozen=True)
class CweInfo:
    cwe: int
    name: str
    owasp: str
    owasp_official: bool


CWE_INFO: dict[int, CweInfo] = {
    89: CweInfo(89, "SQL Injection", "A05:2025 Injection", True),
    79: CweInfo(79, "Cross-site Scripting", "A05:2025 Injection", True),
    434: CweInfo(434, "Unrestricted Upload of File with Dangerous Type",
                 "A06:2025 Insecure Design", True),
    770: CweInfo(770, "Allocation of Resources Without Limits or Throttling",
                 "A06:2025 Insecure Design", False),
}

# Which CWE a tool's result maps to when the tool itself does not say.
CLASS_DEFAULT_CWE = {"sqli": 89, "xss": 79, "upload": 434}

# Used only if a finding is for a CWE the catalog entry does not list.
OFF_CATALOG_SEVERITY = {89: "high", 79: "medium", 434: "medium", 770: "low"}

# Juice Shop accepts these upload types on purpose. Anything else accepted is CWE-434.
ALLOWED_UPLOAD_EXTENSIONS = {"pdf", "zip"}


@dataclass(frozen=True)
class CatalogEntry:
    target_id: str
    endpoint: str
    vuln_class: str               # sqli | xss | upload
    default_param: str
    tools: tuple[str, ...]
    # Per CWE: (base severity, one line reason that goes into the report)
    rubric: dict[int, tuple[str, str]] = field(default_factory=dict)
    # Per CWE: Juice Shop material that prove the bug was exploited.
    challenges: dict[int, tuple[str, ...]] = field(default_factory=dict)

    @property
    def cwes(self) -> tuple[int, ...]:
        return tuple(self.rubric)


CATALOG: dict[str, CatalogEntry] = {
    "sqli-login": CatalogEntry(
        "sqli-login", "POST /rest/user/login (email field)", "sqli", "email",
        ("sqlmap",),
        rubric={89: ("critical", "Auth bypass: log in as any user, including admin, with no password")},
        challenges={89: ("loginAdminChallenge", "loginJimChallenge", "loginBenderChallenge")},
    ),
    "sqli-search": CatalogEntry(
        "sqli-search", "GET /rest/products/search?q=", "sqli", "q",
        ("sqlmap",),
        rubric={89: ("critical", "Unauthenticated UNION query can dump the Users table and password hashes")},
        challenges={89: ("unionSqlInjectionChallenge", "dbSchemaChallenge")},
    ),
    "xss-product": CatalogEntry(
        "xss-product", "PUT /api/Products/:id description", "xss", "description",
        ("browser",),
        rubric={79: ("high", "Stored XSS: runs for every visitor who views the product, no click needed")},
        challenges={79: ("restfulXssChallenge",)},
    ),
    "xss-track": CatalogEntry(
        "xss-track", "/#/track-result?id=", "xss", "id",
        ("dalfox", "browser"),
        rubric={79: ("medium", "Reflected XSS: victim has to open a crafted link")},
        challenges={79: ("reflectedXssChallenge",)},
    ),
    "xss-search": CatalogEntry(
        "xss-search", "/#/search?q= (DOM)", "xss", "q",
        ("dalfox", "browser"),
        rubric={79: ("medium", "DOM XSS: victim has to open a crafted link")},
        challenges={79: ("localXssChallenge",)},
    ),
    "upload": CatalogEntry(
        "upload", "POST /file-upload (field file)", "upload", "file",
        ("fuxploider", "upload-size"),
        rubric={
            434: ("medium", "Server accepts file types other than PDF/ZIP; Node does not execute them, so no RCE"),
            770: ("low", "Server accepts files over the 100 kB limit; resource use only"),
        },
        challenges={434: ("uploadTypeChallenge",), 770: ("uploadSizeChallenge",)},
    ),
}

# Order used to break ties when ranking.
CATALOG_ORDER = list(CATALOG)


def cwe_info(cwe: int) -> CweInfo:
    return CWE_INFO.get(cwe, CweInfo(cwe, f"CWE-{cwe}", "unmapped", False))
