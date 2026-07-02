"""
qa.py
Question answering over the uploaded document.

Two layers:
1. Deterministic answers for structured questions the findings/report can
   answer exactly (counts, categories, risk level) -- these are answered
   without any LLM call for speed, zero hallucination risk, and to work
   even with no model installed.
2. Free-form fallback: retrieval (naive keyword-window chunking, no vector
   DB needed for a single small doc) + local LLM via Ollama for open-ended
   questions like "summarize this document" or "explain the risk".
"""

import re
from typing import List, Dict
from detector import Finding
from risk_classifier import RiskReport
from summarizer import _ollama_available, _call_ollama

CATEGORY_KEYWORDS = {
    "aadhaar": "Aadhaar Number",
    "pan": "PAN Number",
    "email": "Email Address",
    "phone": "Phone Number",
    "mobile": "Phone Number",
    "credit card": "Credit Card Number",
    "card": "Credit Card Number",
    "bank": "Bank Account / IFSC",
    "ifsc": "Bank Account / IFSC",
    "api key": "API Key / Secret",
    "secret": "API Key / Secret",
    "password": "Password",
    "employee": "Employee ID",
    "confidential": "Confidential Marker",
}


def _try_structured_answer(question: str, text: str, findings: List[Finding], report: RiskReport, counts: Dict[str, int]):
    q = question.lower()

    if "how many" in q or "count" in q or "number of" in q:
        for kw, category in CATEGORY_KEYWORDS.items():
            if kw in q:
                return f"There are {counts.get(category, 0)} instance(s) of {category} in the document."
        return f"Total sensitive data instances found: {len(findings)}."

    if "risk" in q and ("level" in q or "how risky" in q or "classif" in q):
        return (
            f"This document is classified as **{report.level}** "
            f"(score {report.score}: {report.high_count} high, {report.medium_count} medium, "
            f"{report.low_count} low severity items across {report.distinct_categories} categories)."
        )

    if "what sensitive data" in q or "what type" in q or "categories" in q:
        if not counts:
            return "No sensitive data categories were detected in this document."
        listing = "\n".join(f"- {cat}: {n}" for cat, n in counts.items())
        return f"Detected sensitive data categories:\n{listing}"

    if "summarize" in q or "summary" in q:
        # Route to the grounded summarizer instead of naive keyword retrieval.
        # Naive retrieval matches literal words from the QUESTION ("summarize",
        # "this") against document lines, which almost never hits anything for
        # a generic "summarize this document" question -- starving the LLM of
        # real context and causing it to guess/hallucinate. The summarizer is
        # always grounded in the actual findings + risk report instead.
        from summarizer import generate_summary
        return generate_summary(text, findings, report, counts)

    return None



def _retrieve_context(text: str, question: str, window: int = 300) -> str:
    """Naive keyword-based retrieval: find lines matching question terms,
    return surrounding context. Sufficient for single small/medium docs;
    avoids the overhead of a vector DB for this scope."""
    terms = [t for t in re.findall(r"\w+", question.lower()) if len(t) > 3]
    lines = text.splitlines()
    scored = []
    for i, line in enumerate(lines):
        score = sum(1 for t in terms if t in line.lower())
        if score > 0:
            scored.append((score, i))
    scored.sort(reverse=True)
    top_lines = sorted(i for _, i in scored[:5])
    if not top_lines:
        return text[:window]
    snippets = []
    for i in top_lines:
        start, end = max(0, i - 1), min(len(lines), i + 2)
        snippets.append("\n".join(lines[start:end]))
    return "\n---\n".join(snippets)


def answer_question(question: str, text: str, findings: List[Finding], report: RiskReport, counts: Dict[str, int]) -> str:
    structured = _try_structured_answer(question, text, findings, report, counts)
    if structured:
        return structured

    if not _ollama_available():
        return (
            "This question needs the local LLM (Ollama) for a free-form answer, "
            "and it isn't running. Try a structured question instead, e.g. "
            "\"How many email addresses are present?\" or \"What is the risk level?\", "
            "or start Ollama (`ollama serve`) and pull llama3.2 for open-ended Q&A."
        )

    context = _retrieve_context(text, question)
    prompt = f"""You are a compliance assistant answering questions about a document that
may contain sensitive data. Do not reproduce full sensitive values (mask
identifiers like emails, phone numbers, IDs, card numbers) in your answer.

Relevant document context:
{context}

Detected category counts: {counts}
Overall risk level: {report.level}

Question: {question}

Answer concisely and factually based only on the given context and detection results.
"""
    try:
        return _call_ollama(prompt)
    except Exception as e:
        return f"Couldn't reach the local model to answer that ({e}). Try a structured question instead."
