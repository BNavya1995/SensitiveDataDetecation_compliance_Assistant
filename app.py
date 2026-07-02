"""
app.py
Sensitive Data Detection & Compliance Assistant -- Streamlit front end.
"""

import datetime
import json
import io

import pandas as pd
import streamlit as st

from utils import extract_text
from detector import detect, summarize_counts, mask_value
from risk_classifier import classify
from summarizer import generate_summary, _ollama_available
from qa import answer_question

st.set_page_config(page_title="Sensitive Data Compliance Assistant", page_icon="🔒", layout="wide")

if "audit_log" not in st.session_state:
    st.session_state.audit_log = []
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []


def log_event(event: str):
    st.session_state.audit_log.append(
        {"time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "event": event}
    )


st.title("🔒 Sensitive Data Detection & Compliance Assistant")
st.caption(
    "Upload a document to detect sensitive data, classify risk, get an AI compliance summary, "
    "and ask questions -- all processed locally."
)

if not _ollama_available():
    st.info(
        "Local LLM (Ollama) not detected -- summary and open-ended Q&A will use a rule-based fallback. "
        "Structured detection, masking and risk scoring work regardless. "
        "Run `ollama serve` with `llama3.2` pulled for full AI-generated summaries.",
        icon="ℹ️",
    )

uploaded_file = st.file_uploader("Upload a document", type=["pdf", "txt", "csv"])

if uploaded_file:
    with st.spinner("Extracting text..."):
        text = extract_text(uploaded_file)
    log_event(f"Uploaded file: {uploaded_file.name}")

    if len(text.strip()) < 20:
        st.warning(
            "Almost no text could be extracted from this file, even after attempting OCR. "
            "The scan/image quality may be too low, or the file may be corrupted. "
            "Try a clearer scan, or a text-based PDF/TXT/CSV instead.",
            icon="⚠️",
        )

    with st.spinner("Scanning for sensitive data..."):
        findings = detect(text)
        counts = summarize_counts(findings)
        report = classify(findings)
    log_event(f"Scan complete: {len(findings)} findings, risk={report.level}")

    tab_overview, tab_findings, tab_summary, tab_qa, tab_audit = st.tabs(
        ["📊 Overview", "🔍 Findings", "📋 Compliance Summary", "💬 Ask Questions", "🧾 Audit Log"]
    )

    with tab_overview:
        col1, col2, col3, col4 = st.columns(4)
        risk_color = {"HIGH RISK": "🔴", "MEDIUM RISK": "🟠", "LOW RISK": "🟢"}
        col1.metric("Risk Level", f"{risk_color.get(report.level,'')} {report.level}")
        col2.metric("Total Findings", len(findings))
        col3.metric("Categories Detected", report.distinct_categories)
        col4.metric("High Severity Items", report.high_count)

        if counts:
            st.subheader("Findings by Category")
            chart_df = pd.DataFrame({"Category": list(counts.keys()), "Count": list(counts.values())})
            st.bar_chart(chart_df.set_index("Category"))
        else:
            st.success("No sensitive data patterns detected in this document.")

    with tab_findings:
        st.subheader("Detected Sensitive Data (masked)")
        show_raw = st.checkbox("Show unmasked values (use with caution)", value=False)
        if findings:
            rows = []
            for f in findings:
                rows.append(
                    {
                        "Line": f.line,
                        "Category": f.category,
                        "Risk": f.risk,
                        "Value": f.value if show_raw else mask_value(f.category, f.value),
                    }
                )
            df = pd.DataFrame(rows)
            st.dataframe(df, width="stretch")

            csv_bytes = df.to_csv(index=False).encode("utf-8")
            st.download_button("⬇️ Download findings as CSV", csv_bytes, "findings_report.csv", "text/csv")
            if show_raw:
                log_event("Unmasked values viewed by user")
        else:
            st.write("No findings to display.")

    with tab_summary:
        st.subheader("AI-Generated Compliance & Security Summary")
        if st.button("Generate Summary", type="primary"):
            with st.spinner("Generating summary..."):
                summary = generate_summary(text, findings, report, counts)
            st.session_state.summary = summary
            log_event("Compliance summary generated")
        if "summary" in st.session_state:
            st.markdown(st.session_state.summary)
            st.download_button(
                "⬇️ Download summary as Markdown",
                st.session_state.summary.encode("utf-8"),
                "compliance_summary.md",
                "text/markdown",
            )

    with tab_qa:
        st.subheader("Ask Questions About This Document")
        st.caption('Try: "How many email addresses are present?", "What is the risk level?", "Summarize this document."')

        for role, msg in st.session_state.chat_history:
            with st.chat_message(role):
                st.markdown(msg)

        question = st.chat_input("Ask a question about the uploaded document...")
        if question:
            st.session_state.chat_history.append(("user", question))
            with st.chat_message("user"):
                st.markdown(question)
            with st.chat_message("assistant"):
                with st.spinner("Thinking..."):
                    answer = answer_question(question, text, findings, report, counts)
                st.markdown(answer)
            st.session_state.chat_history.append(("assistant", answer))
            log_event(f"Q&A: {question}")

    with tab_audit:
        st.subheader("Audit Log (bonus feature)")
        if st.session_state.audit_log:
            st.dataframe(pd.DataFrame(st.session_state.audit_log), width="stretch")
            log_json = json.dumps(st.session_state.audit_log, indent=2).encode("utf-8")
            st.download_button("⬇️ Download audit log (JSON)", log_json, "audit_log.json", "application/json")
        else:
            st.write("No events logged yet.")

else:
    st.markdown(
        """
        ### How it works
        1. **Upload** a PDF, TXT, or CSV document.
        2. **Detection** -- regex + checksum-based scanning identifies Aadhaar numbers, PAN numbers,
           emails, phone numbers, credit card numbers, bank/IFSC details, API keys/passwords,
           employee IDs, and confidentiality markers.
        3. **Risk Classification** -- findings are weighted by severity and category breadth into
           a Low / Medium / High risk rating.
        4. **AI Summary** -- a local LLM (Ollama/Llama 3.2) generates compliance observations,
           security risks, and remediation steps (falls back to a rule-based summary if Ollama isn't running).
        5. **Ask Questions** -- chat with the document; structured questions are answered
           deterministically from the scan, open-ended ones use the local LLM with retrieved context.

        All processing happens locally -- no document content is sent to any external API.
        """
    )
