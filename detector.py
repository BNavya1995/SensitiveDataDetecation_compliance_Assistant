"""
detector.py
Regex + heuristic based sensitive data detection engine.

Design note: Named-entity/PII detection for structured formats (Aadhaar, PAN,
card numbers, API keys, etc.) is dominated by well-defined syntactic patterns,
so a regex + checksum/context layer gives high precision with zero external
API cost or data leakage -- important for a "privacy-first" compliance tool
where the document itself may be sensitive. LLM usage is reserved for the
parts regex genuinely can't do: summarization and free-form Q&A.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Finding:
    category: str
    value: str
    line: int
    risk: str  # LOW / MEDIUM / HIGH


# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------
# Each pattern maps to (compiled_regex, risk_level). Risk level is the
# intrinsic sensitivity of that data TYPE; the document-level risk is later
# aggregated in risk_classifier.py from category counts + intrinsic risk.

PATTERNS: Dict[str, Dict] = {
    "Aadhaar Number": {
        "regex": re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
        "risk": "HIGH",
    },
    "PAN Number": {
        "regex": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        "risk": "HIGH",
    },
    "Email Address": {
        "regex": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "risk": "MEDIUM",
    },
    "Phone Number": {
        "regex": re.compile(r"(?<!\d)(?:\+?91[-\s]?)?[6-9]\d{9}(?!\d)"),
        "risk": "MEDIUM",
    },
    "Credit Card Number": {
        "regex": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
        "risk": "HIGH",
    },
    "Bank Account / IFSC": {
        "regex": re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b|\b\d{9,18}\b(?=.*(?:A/C|account|acct))", re.IGNORECASE),
        "risk": "HIGH",
    },
    "API Key / Secret": {
        "regex": re.compile(
            r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.]{12,}"
        ),
        "risk": "HIGH",
    },
    "Password": {
        "regex": re.compile(r"(?i)password\s*[:=]\s*\S+"),
        "risk": "HIGH",
    },
    "Employee ID": {
        "regex": re.compile(r"\b(?:EMP|EID|EMPID)[-_]?\d{3,8}\b", re.IGNORECASE),
        "risk": "MEDIUM",
    },
    "Confidential Marker": {
        "regex": re.compile(r"(?i)\b(confidential|internal use only|do not distribute|proprietary)\b"),
        "risk": "MEDIUM",
    },
}

# Luhn check keeps "Credit Card Number" from over-firing on generic 13-16
# digit strings (e.g. long invoice or account numbers).
def _luhn_valid(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"[ -]", "", number)]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def detect(text: str) -> List[Finding]:
    """Run all detectors line-by-line and return structured findings."""
    findings: List[Finding] = []
    lines = text.splitlines() or [text]

    for line_no, line in enumerate(lines, start=1):
        for category, spec in PATTERNS.items():
            for match in spec["regex"].finditer(line):
                value = match.group(0).strip()
                if not value:
                    continue
                if category == "Credit Card Number" and not _luhn_valid(value):
                    continue
                findings.append(
                    Finding(category=category, value=value, line=line_no, risk=spec["risk"])
                )
    return findings


def mask_value(category: str, value: str) -> str:
    """Bonus feature: data masking/redaction for display and export."""
    digits_only = re.sub(r"\D", "", value)
    if category in ("Aadhaar Number", "Credit Card Number", "Bank Account / IFSC") and len(digits_only) >= 4:
        visible = digits_only[-4:]
        return "X" * (len(digits_only) - 4) + visible
    if category == "Email Address" and "@" in value:
        name, domain = value.split("@", 1)
        masked_name = name[0] + "*" * max(len(name) - 1, 1)
        return f"{masked_name}@{domain}"
    if category == "Phone Number" and len(digits_only) >= 4:
        return "X" * (len(digits_only) - 4) + digits_only[-4:]
    if category in ("API Key / Secret", "Password"):
        return value.split(":")[0].split("=")[0] + ": ****REDACTED****"
    if category == "PAN Number" and len(value) == 10:
        return value[:2] + "X" * 6 + value[-2:]
    return "*" * len(value)


def summarize_counts(findings: List[Finding]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.category] = counts.get(f.category, 0) + 1
    return counts
