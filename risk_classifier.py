"""
risk_classifier.py
Aggregates individual findings into a single document-level risk rating.

Approach: weighted scoring rather than a simple "if any HIGH -> HIGH" rule,
because a document with a single stray HIGH-risk-looking match (a possible
false positive) shouldn't be treated the same as one with many confirmed
identifiers of multiple sensitive types. This is a transparent, explainable
rule-based classifier (auditable -- important for a compliance tool) rather
than a black-box ML classifier, which would need labeled training data we
don't have here.
"""

from dataclasses import dataclass
from typing import List
from detector import Finding

WEIGHTS = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass
class RiskReport:
    level: str
    score: int
    high_count: int
    medium_count: int
    low_count: int
    distinct_categories: int


def classify(findings: List[Finding]) -> RiskReport:
    high = sum(1 for f in findings if f.risk == "HIGH")
    medium = sum(1 for f in findings if f.risk == "MEDIUM")
    low = sum(1 for f in findings if f.risk == "LOW")
    distinct = len({f.category for f in findings})

    score = high * WEIGHTS["HIGH"] + medium * WEIGHTS["MEDIUM"] + low * WEIGHTS["LOW"]
    # small bonus for breadth: many different sensitive-data TYPES in one
    # document is itself a compliance concern (broader blast radius if leaked)
    score += distinct

    if high >= 1 and score >= 6:
        level = "HIGH RISK"
    elif score >= 4:
        level = "MEDIUM RISK"
    elif score > 0:
        level = "LOW RISK"
    else:
        level = "LOW RISK"

    return RiskReport(
        level=level,
        score=score,
        high_count=high,
        medium_count=medium,
        low_count=low,
        distinct_categories=distinct,
    )
