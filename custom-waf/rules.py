import re

RULES = [
    # SQL Injection Rules
    {
        "id": "SQLi-001",
        "name": "SQL Injection - OR-based bypass",
        "pattern": re.compile(
            r"'\s*(OR|AND)\s*'?\d+'?\s*=\s*'?\d+|'\s*(OR|AND)\s+\d+\s*=\s*\d+",
            re.IGNORECASE
        ),
    },
    {
        "id": "SQLi-002",
        "name": "SQL Injection - UNION SELECT",
        "pattern": re.compile(
            r"\bUNION\b.{0,30}\bSELECT\b",
            re.IGNORECASE
        ),
    },
    {
        "id": "SQLi-003",
        "name": "SQL Injection - SQL comment sequences",
        "pattern": re.compile(
            r"(--|#\s|/\*)",
            re.IGNORECASE
        ),
    },
    {
        "id": "SQLi-004",
        "name": "SQL Injection - stacked or destructive queries",
        "pattern": re.compile(
            r";\s*(DROP|INSERT|UPDATE|DELETE|CREATE|ALTER|EXEC)\b",
            re.IGNORECASE
        ),
    },
    {
        "id": "SQLi-005",
        "name": "SQL Injection - always-true condition",
        "pattern": re.compile(
            r"'\s*=\s*'|1\s*=\s*1|'1'\s*=\s*'1",
            re.IGNORECASE
        ),
    },

    # XSS Rules
    {
        "id": "XSS-001",
        "name": "XSS - script tag injection",
        "pattern": re.compile(
            r"<\s*script[\s>]",
            re.IGNORECASE
        ),
    },
    {
        "id": "XSS-002",
        "name": "XSS - javascript URI scheme",
        "pattern": re.compile(
            r"javascript\s*:",
            re.IGNORECASE
        ),
    },
    {
        "id": "XSS-003",
        "name": "XSS - inline event handler",
        "pattern": re.compile(
            r"\bon(load|error|click|mouseover|mouseout|focus|blur|keyup|keydown)\s*=",
            re.IGNORECASE
        ),
    },
    {
        "id": "XSS-004",
        "name": "XSS - document object access",
        "pattern": re.compile(
            r"document\.(cookie|write|location)",
            re.IGNORECASE
        ),
    },
    {
        "id": "XSS-005",
        "name": "XSS - iframe injection",
        "pattern": re.compile(
            r"<\s*iframe[\s>]",
            re.IGNORECASE
        ),
    },
]


def inspect(text: str) -> dict | None:
    for rule in RULES:
        if rule["pattern"].search(text):
            return rule
    return None
