"""
File Upload Scanner Service
---------------------------
What this module does:
    Safely validates and extracts text from supported file formats:
      - TXT  (UTF-8 / Latin-1 text decoding)
      - CSV  (pandas.read_csv with row cap)
      - PDF  (PyMuPDF / fitz page-by-page extraction with page cap)
      - XLSX (openpyxl read_only mode with cell/row cap)
    Then passes extracted text into `detection_engine.scan_text`.

Security considerations:
    - Never executes uploaded content.
    - Enforces extension allowlist, MIME type allowlist, file size limit, and
      magic-byte verification via `validate_uploaded_file`.
    - Caps pages/rows to mitigate denial-of-service from zip bombs or huge sheets.
    - Always deletes temporary files inside a `finally` block so sensitive
      documents never linger on disk.
"""

from __future__ import annotations

import os
import tempfile
from typing import Any

import fitz  # PyMuPDF
import openpyxl
import pandas as pd

from app.services.detection_engine import scan_text
from app.utils.validators import ValidationError, validate_uploaded_file

MAX_CSV_ROWS = 5_000
MAX_PDF_PAGES = 100
MAX_XLSX_SHEETS = 20
MAX_XLSX_ROWS_PER_SHEET = 5_000
MAX_EXTRACTED_CHARS = 500_000


def _extract_txt(path: str) -> tuple[str, int]:
    """Extract text from a TXT file using UTF-8 with Latin-1 fallback."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="replace")
    return text[:MAX_EXTRACTED_CHARS], text.count("\n") + 1


def _extract_csv(path: str) -> tuple[str, int]:
    """Extract cell text from a CSV file using pandas with a safe row cap."""
    df = pd.read_csv(
        path,
        nrows=MAX_CSV_ROWS,
        dtype=str,
        keep_default_na=False,
        on_bad_lines="skip",
    )
    parts: list[str] = [" ".join(str(col) for col in df.columns)]
    for row in df.itertuples(index=False, name=None):
        parts.append(" ".join(str(val) for val in row))
        if sum(len(p) for p in parts) >= MAX_EXTRACTED_CHARS:
            break
    return "\n".join(parts)[:MAX_EXTRACTED_CHARS], len(df)


def _extract_pdf(path: str) -> tuple[str, int]:
    """Extract text from a PDF file using PyMuPDF (fitz) with a page cap."""
    chunks: list[str] = []
    pages_scanned = 0
    total_chars = 0
    with fitz.open(path) as doc:
        for page_idx, page in enumerate(doc):
            if page_idx >= MAX_PDF_PAGES:
                break
            page_text = page.get_text("text") or ""
            chunks.append(page_text)
            pages_scanned += 1
            total_chars += len(page_text)
            if total_chars >= MAX_EXTRACTED_CHARS:
                break
    return "\n".join(chunks)[:MAX_EXTRACTED_CHARS], pages_scanned


def _extract_xlsx(path: str) -> tuple[str, int]:
    """Extract cell text from an XLSX workbook using openpyxl read-only mode."""
    chunks: list[str] = []
    rows_scanned = 0
    total_chars = 0
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        for sheet_idx, sheet_name in enumerate(wb.sheetnames):
            if sheet_idx >= MAX_XLSX_SHEETS:
                break
            ws = wb[sheet_name]
            for row_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if row_idx >= MAX_XLSX_ROWS_PER_SHEET:
                    break
                row_text = " ".join(str(cell) for cell in row if cell is not None)
                if row_text:
                    chunks.append(row_text)
                    total_chars += len(row_text)
                rows_scanned += 1
                if total_chars >= MAX_EXTRACTED_CHARS:
                    return "\n".join(chunks)[:MAX_EXTRACTED_CHARS], rows_scanned
    finally:
        wb.close()
    return "\n".join(chunks)[:MAX_EXTRACTED_CHARS], rows_scanned


def scan_file_bytes(
    raw_bytes: bytes,
    filename: str | None,
    mimetype: str | None = None,
    max_size_bytes: int = 5 * 1024 * 1024,
    rules_by_type: dict[str, dict[str, Any]] | None = None,
    confidential_keywords: list[str] | None = None,
) -> dict[str, Any]:
    """
    Validate, safely parse, scan, and clean up an uploaded file.

    Returns a dictionary containing:
        - file_name, file_type, file_size, units_scanned
        - detections (metadata only, zero raw PII)
    """
    meta = validate_uploaded_file(
        raw_bytes=raw_bytes,
        filename=filename,
        mimetype=mimetype,
        max_size_bytes=max_size_bytes,
    )
    ext = meta["file_type"]
    temp_path: str | None = None

    try:
        with tempfile.NamedTemporaryFile(
            prefix="securedata_scan_",
            suffix=f".{ext}",
            delete=False,
        ) as tmp:
            tmp.write(raw_bytes)
            temp_path = tmp.name

        if ext == "txt":
            extracted_text, units = _extract_txt(temp_path)
        elif ext == "csv":
            extracted_text, units = _extract_csv(temp_path)
        elif ext == "pdf":
            extracted_text, units = _extract_pdf(temp_path)
        elif ext == "xlsx":
            extracted_text, units = _extract_xlsx(temp_path)
        else:
            raise ValidationError(f"Unsupported file format '.{ext}'.", 400)

        detections = scan_text(
            extracted_text,
            rules_by_type=rules_by_type,
            confidential_keywords=confidential_keywords,
        )
        return {
            "file_name": meta["file_name"],
            "file_type": ext,
            "file_size": meta["file_size"],
            "units_scanned": units,
            "detections": detections,
        }
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError(
            f"Unable to parse '{meta['file_name']}' safely as a {ext.upper()} file.",
            400,
        ) from exc
    finally:
        # Unconditional cleanup so uploaded documents never persist on disk
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
