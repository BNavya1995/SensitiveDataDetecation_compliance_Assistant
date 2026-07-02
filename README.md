# 🔒 Sensitive Data Detection & Compliance Assistant

An AI-powered application that scans uploaded documents (PDF/TXT/CSV), detects sensitive/confidential information, classifies risk, generates a compliance summary, and answers questions about the document — all processed **locally**, so sensitive content never leaves the machine.

Built for the AI Research Innovation Internship assignment.

---

## ✨ Features

- **Document upload**: PDF, TXT, CSV
- **Sensitive data detection**: Aadhaar numbers, PAN numbers, emails, phone numbers, credit card numbers (Luhn-validated), bank account/IFSC codes, API keys/secrets, passwords, employee IDs, confidentiality markers
- **Risk classification**: Low / Medium / High, via a transparent weighted scoring model
- **AI-generated compliance summary**: observations, security risks, remediation steps (local LLM via Ollama, with a deterministic rule-based fallback if Ollama isn't running)
- **Question answering**: chat interface — structured questions ("How many emails?", "What's the risk level?") are answered instantly from the scan; open-ended questions use the local LLM with retrieved context
- **Bonus features implemented**: OCR for scanned/image-based PDFs (PyMuPDF + Tesseract), data masking/redaction, audit logging, CSV/Markdown export, Dockerization

---

## 🚀 Setup Instructions

### 1. Clone and install

```bash
git clone https://github.com/BNavya1995/sensitive-data-assistant.git
cd sensitive-data-assistant
pip install -r requirements.txt
```

For OCR support (scanned/image-based PDFs), also install the Tesseract system binary:

```bash
# macOS
brew install tesseract
# Ubuntu/Debian
sudo apt-get install tesseract-ocr
# Windows: https://github.com/UB-Mannheim/tesseract/wiki
```

Without Tesseract installed, everything else still works — the app just skips OCR and treats scanned PDFs as low-text documents (a warning is shown in that case).

### 2. (Optional but recommended) Set up the local LLM for AI summaries & open-ended Q&A

```bash
# Install Ollama: https://ollama.com/download
ollama pull llama3.2
ollama serve
```

If Ollama isn't running, the app still works fully — detection, masking, risk scoring, exports, and structured Q&A all work without it; only the free-form AI summary/Q&A falls back to a rule-based response.

### 3. Run the app

```bash
streamlit run app.py
```

Open the URL Streamlit prints (typically `http://localhost:8501`), then upload a document from `sample_data/` to try it out.

### 4. (Optional) Run with Docker

```bash
docker build -t sensitive-data-assistant .
docker run -p 8501:8501 sensitive-data-assistant
```

---

## 🏗️ Architecture Overview

```
┌─────────────┐     ┌──────────────┐     ┌───────────────────┐
│  Streamlit  │────▶│  utils.py    │────▶│  detector.py       │
│  app.py     │     │ (PDF/TXT/CSV │     │ (regex + Luhn      │
│  (UI/state) │     │  → raw text) │     │  sensitive-data    │
└─────────────┘     └──────────────┘     │  detection)        │
      │                                   └─────────┬──────────┘
      │                                             ▼
      │                                   ┌───────────────────┐
      │                                   │ risk_classifier.py │
      │                                   │ (weighted scoring  │
      │                                   │  → Low/Med/High)   │
      │                                   └─────────┬──────────┘
      │                    ┌────────────────────────┼─────────────────┐
      │                    ▼                                          ▼
      │          ┌──────────────────┐                     ┌──────────────────┐
      └─────────▶│  summarizer.py   │                     │      qa.py       │
                 │ (Ollama LLM /    │                     │ (structured +    │
                 │  rule-based      │                     │  LLM + naive     │
                 │  fallback)       │                     │  retrieval)      │
                 └──────────────────┘                     └──────────────────┘
```

- **`utils.py`** — extracts raw text from PDF (pypdf), CSV (pandas, flattened row-by-row so detectors see the same text stream regardless of source format), or TXT.
- **`detector.py`** — regex library for each sensitive-data category, plus a Luhn checksum pass to cut false positives on credit card numbers, plus a `mask_value()` redaction helper.
- **`risk_classifier.py`** — a transparent, auditable weighted-scoring model (not a black-box classifier) that turns raw findings into a Low/Medium/High rating, factoring in both severity and category breadth.
- **`summarizer.py`** — builds a prompt from the findings + risk report and calls a local Ollama model; falls back to a deterministic template summary if Ollama isn't reachable.
- **`qa.py`** — answers structured questions directly from the scan results (no LLM call needed, zero hallucination risk); for open-ended questions, does lightweight keyword-based context retrieval and calls the local LLM.
- **`app.py`** — Streamlit UI: tabs for Overview, Findings (with masking toggle), Compliance Summary, Q&A chat, and Audit Log; exports to CSV/Markdown/JSON.

---

## 🤖 AI/ML Approach Used

This project deliberately splits work between **deterministic techniques** and an **LLM**, using each where it's actually the better tool:

- **Structured PII detection → regex + checksum validation, not an LLM.** Aadhaar numbers, PAN numbers, credit cards, IFSC codes, emails, etc. all follow well-defined syntactic formats. A regex layer gives near-deterministic precision, is instant, fully explainable/auditable (important for a compliance tool), and — critically — never sends the sensitive document content to an external API. A Luhn checksum is layered on top of the credit-card regex to reduce false positives from generic long digit strings.
- **Risk classification → rule-based weighted scoring, not ML classification.** With no labeled training data available for "risky vs not risky" documents, a transparent weighted-sum model (severity × count + category breadth) is more appropriate than a black-box classifier — every score is explainable to an auditor, which matters more here than marginal accuracy gains.
- **Summarization & open-ended Q&A → local LLM (Ollama / Llama 3.2).** These are the two tasks that genuinely need language understanding (synthesizing observations in natural language, answering free-form questions). Running the LLM locally rather than via a cloud API keeps the whole pipeline privacy-first: a tool whose entire purpose is handling sensitive documents shouldn't itself leak them to a third-party API.
- **Retrieval for Q&A → lightweight keyword-window matching, not a vector DB.** For a single small-to-medium document, a full embeddings + FAISS/Chroma pipeline is overkill; a simple term-overlap scan over lines is enough to pull relevant context for the LLM prompt, keeping the app dependency-light. (Noted as a natural upgrade path below for multi-document / larger-scale use.)
- **Graceful degradation** is built in throughout: every LLM-dependent feature has a deterministic fallback, so the app is fully demoable even with zero model downloaded.

---

## 🧗 Challenges Faced

- **Regex overlap / ambiguous matches**: some patterns can legitimately match more than one category — for example, a 16-digit credit card number can also satisfy the grouped-digit Aadhaar pattern (`dddd dddd dddd`). Rather than silently picking one, the detector reports both and relies on the Luhn check to validate genuine card numbers; this is flagged here as a known limitation rather than hidden.
- **Balancing precision vs. recall for phone numbers**: Indian mobile numbers (10 digits starting 6-9) can appear inside longer numeric strings (account numbers, IDs). Used negative lookaround (`(?<!\d)...(?!\d)`) to require the number be a standalone token, reducing false positives from substrings of longer digit sequences.
- **Making the app work with zero setup**: many "AI compliance assistant" designs assume an LLM/API key is always available. Since a reviewer may run this cold with no Ollama model pulled, every LLM-touching feature needed a deterministic fallback that still demonstrates real functionality (not just an error message).
- **CSV structural context**: CSVs needed to be flattened into a text stream the same regex detectors could scan, while still keeping row-level context sensible for line-number reporting in the findings table.

---

## 🔮 Future Improvements

- True RAG with embeddings + a vector store (FAISS/Chroma) for larger and multi-document corpora, instead of the current keyword-window retrieval
- Multi-document batch upload with cross-document risk aggregation and a portfolio-level compliance dashboard
- Configurable detection rules per regulatory regime (e.g. India DPDP Act vs. GDPR vs. HIPAA presets)
- Confidence scores per finding (e.g. via a lightweight ML classifier trained on labeled examples) instead of purely binary regex hits
- User authentication + persistent audit trail storage (currently audit log is session-scoped) for real compliance-tooling use
- One-click redacted-document export (not just a findings CSV) that outputs a fully masked copy of the original file
- Multilingual OCR (current OCR uses English-trained Tesseract data; regional-script text like Telugu/Hindi on ID cards isn't reliably extracted, though embedded Latin-script numbers/text still are)

---

## 🌐 Working Prototype Deployment

**Deployment link:** _add your deployed URL here after deploying (e.g. via Streamlit Community Cloud — see below)_

Quick deploy option: push this repo to GitHub, then deploy for free at [share.streamlit.io](https://share.streamlit.io) pointing at `app.py`. The included `packages.txt` (containing `tesseract-ocr`) tells Streamlit Cloud to install the OCR system binary automatically, so scanned-PDF detection works on the hosted version too. Note: the hosted version will use the rule-based fallback for summaries/open-ended Q&A unless Ollama is also reachable from that environment, since Streamlit Cloud can't run local Ollama models — structured Q&A, detection (including OCR), risk scoring, and masking all work fully hosted regardless.

---

## 📁 Project Structure

```
sensitive-data-assistant/
├── app.py                 # Streamlit UI
├── detector.py             # Regex + Luhn sensitive-data detection
├── risk_classifier.py      # Weighted risk scoring
├── summarizer.py           # Ollama LLM + fallback summary
├── qa.py                   # Structured + LLM-based Q&A
├── utils.py                 # PDF/TXT/CSV text extraction
├── requirements.txt
├── Dockerfile
├── sample_data/             # Sample test documents
└── README.md
```

---

## ⚠️ Disclaimer

Built as a proof-of-concept for an internship assignment — not a production-grade compliance/security tool. Regex-based PII detection has inherent false-positive/false-negative rates and should not be relied on as the sole control for real regulatory compliance.
