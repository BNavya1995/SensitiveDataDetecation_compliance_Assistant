"""
utils.py
File ingestion helpers for PDF / TXT / CSV.

Includes an OCR fallback (PyMuPDF page rendering + pytesseract) for
scanned/image-based PDFs that have no embedded text layer -- e.g. a phone
photo/scan of a physical ID card. Regex detection only works on text, so
without this, scanned documents would silently report zero findings /
LOW risk even when they contain real sensitive data.
"""

import io
import pandas as pd
from pypdf import PdfReader

try:
    import fitz  # PyMuPDF -- renders PDF pages to images, no poppler needed
    import pytesseract
    from PIL import Image
    OCR_AVAILABLE = True
except ImportError:
    OCR_AVAILABLE = False

# If a normal PDF text extraction yields fewer than this many characters,
# treat it as "likely scanned/image-based" and attempt OCR instead.
MIN_TEXT_LENGTH_BEFORE_OCR = 20


def _ocr_pdf(raw_bytes: bytes) -> str:
    """Render each PDF page to an image and OCR it with tesseract."""
    if not OCR_AVAILABLE:
        return ""
    text_parts = []
    try:
        doc = fitz.open(stream=raw_bytes, filetype="pdf")
        for page in doc:
            # 2x zoom improves OCR accuracy on small print (e.g. ID cards)
            pix = page.get_pixmap(matrix=fitz.Matrix(2, 2))
            img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
            text_parts.append(pytesseract.image_to_string(img))
        doc.close()
    except Exception:
        return ""
    return "\n".join(text_parts)


def extract_text(uploaded_file) -> str:
    """Extract raw text from an uploaded PDF, TXT, or CSV file object."""
    name = uploaded_file.name.lower()
    raw = uploaded_file.read()

    if name.endswith(".pdf"):
        reader = PdfReader(io.BytesIO(raw))
        pages = [page.extract_text() or "" for page in reader.pages]
        text = "\n".join(pages)

        if len(text.strip()) < MIN_TEXT_LENGTH_BEFORE_OCR:
            ocr_text = _ocr_pdf(raw)
            if len(ocr_text.strip()) > len(text.strip()):
                return ocr_text
        return text

    if name.endswith(".csv"):
        df = pd.read_csv(io.BytesIO(raw))
        # Flatten to text so the same regex detectors work over CSV content,
        # preserving row context (helps line-number reporting downstream).
        lines = [", ".join(df.columns.astype(str))]
        for _, row in df.iterrows():
            lines.append(", ".join(row.astype(str).tolist()))
        return "\n".join(lines)

    # default: treat as plain text
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="ignore")

