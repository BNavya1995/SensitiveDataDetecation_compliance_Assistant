"""
summarizer.py
Generates a compliance/security summary.

Primary path: local LLM via Ollama (Llama 3.2), kept fully offline/private --
consistent with a "privacy-first" design, appropriate for a tool whose whole
job is handling sensitive documents (nothing leaves the machine).
Fallback path: deterministic template-based summary built from the risk
report + findings, so the app still fully functions with zero setup / no
model pulled, which matters for a reviewer running this cold.
"""

import requests
from typing import List, Dict
from detector import Finding
from risk_classifier import RiskReport

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "llama3.2"


def _ollama_available() -> bool:
    try:
        r = requests.get("http://localhost:11434/api/tags", timeout=1.5)
        return r.status_code == 200
    except requests.exceptions.RequestException:
        return False


def _call_ollama(prompt: str) -> str:
    resp = requests.post(
        OLLAMA_URL,
        json={"model": MODEL_NAME, "prompt": prompt, "stream": False},
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json().get("response", "").strip()


def _fallback_summary(findings: List[Finding], report: RiskReport, counts: Dict[str, int]) -> str:
    cats = ", ".join(f"{k} ({v})" for k, v in counts.items()) or "none detected"
    remediation = []
    if report.high_count:
        remediation.append("Redact or encrypt HIGH risk identifiers (IDs, financial data, credentials) before sharing.")
    if counts.get("API Key / Secret") or counts.get("Password"):
        remediation.append("Rotate any exposed API keys/passwords immediately and move secrets to a vault/env variables.")
    if counts.get("Email Address") or counts.get("Phone Number"):
        remediation.append("Apply data minimization: strip contact PII not required for the document's purpose.")
    if not remediation:
        remediation.append("No high-severity items found; apply standard access controls before distribution.")

    return (
        f"**Risk Level:** {report.level} (score {report.score})\n\n"
        f"**Compliance Observations:** Document contains {len(findings)} sensitive data instance(s) "
        f"across {report.distinct_categories} categor{'y' if report.distinct_categories == 1 else 'ies'}: {cats}.\n\n"
        f"**Security Risks:** {report.high_count} HIGH, {report.medium_count} MEDIUM, {report.low_count} LOW "
        f"severity item(s) detected. Unmasked distribution of this document could expose personally "
        f"identifiable information (PII) and/or credentials, creating regulatory exposure (e.g. under "
        f"India's DPDP Act / GDPR-style obligations).\n\n"
        f"**Suggested Remediation:**\n" + "\n".join(f"- {r}" for r in remediation)
    )


def generate_summary(text: str, findings: List[Finding], report: RiskReport, counts: Dict[str, int]) -> str:
    if not _ollama_available():
        return _fallback_summary(findings, report, counts)

    findings_text = "\n".join(f"- {f.category}: {f.line}" for f in findings[:50]) or "None"
    prompt = f"""You are a data compliance and security assistant. Analyze the following
document context and produce a concise compliance/security summary with three
sections: Compliance Observations, Security Risks, and Suggested Remediation
Steps. Be specific and practical. Do not repeat raw sensitive values.

Detected sensitive data categories with line numbers:
{findings_text}

Aggregate risk level: {report.level} (score {report.score})
High severity items: {report.high_count}
Medium severity items: {report.medium_count}

Document excerpt (first 1500 chars, for context only, do not quote verbatim):
{text[:1500]}

Respond in markdown with headers: Compliance Observations, Security Risks, Suggested Remediation Steps.
"""
    try:
        return _call_ollama(prompt)
    except Exception:
        return _fallback_summary(findings, report, counts)
