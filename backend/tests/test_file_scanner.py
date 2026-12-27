"""Unit tests for safe multi-format file upload scanning (synthetic data only)."""
from __future__ import annotations

import io

import fitz
import openpyxl
import pytest

from app.services.file_scanner import scan_file_bytes
from app.utils.validators import ValidationError


def test_scan_valid_txt_clean():
    res = scan_file_bytes(
        raw_bytes=b"Regular project meeting notes for Q1 launch.",
        filename="notes.txt",
        mimetype="text/plain",
    )
    assert res["file_type"] == "txt"
    assert res["detections"] == []


def test_scan_valid_csv_with_pii():
    csv_bytes = b"name,email,phone\nSynthetic User,alpha@example.com,9876543210\n"
    res = scan_file_bytes(raw_bytes=csv_bytes, filename="contacts.csv", mimetype="text/csv")
    found = {d["detection_type"] for d in res["detections"]}
    assert {"email", "phone_in"}.issubset(found)


def test_scan_valid_pdf_via_pymupdf():
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Confidential client report. ID: 2345 6789 0123")
    pdf_bytes = doc.tobytes()
    doc.close()

    res = scan_file_bytes(raw_bytes=pdf_bytes, filename="report.pdf", mimetype="application/pdf")
    found = {d["detection_type"] for d in res["detections"]}
    assert "confidential_keyword" in found
    assert "aadhaar_like" in found
    assert res["units_scanned"] == 1


def test_scan_valid_xlsx_via_openpyxl():
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Customer", "Card", "Note"])
    ws.append(["CUST-44219", "4532 0151 1283 0366", "Internal use only"])
    buf = io.BytesIO()
    wb.save(buf)

    res = scan_file_bytes(
        raw_bytes=buf.getvalue(),
        filename="billing.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    found = {d["detection_type"] for d in res["detections"]}
    assert {"customer_id", "credit_card_like", "confidential_keyword"}.issubset(found)


def test_unsupported_file_format_rejected():
    with pytest.raises(ValidationError) as exc_info:
        scan_file_bytes(raw_bytes=b"MZ\x90\x00binary", filename="tool.exe", mimetype="application/octet-stream")
    assert exc_info.value.status_code == 400
    assert "Unsupported file format" in exc_info.value.message


def test_disguised_pdf_magic_byte_rejected():
    with pytest.raises(ValidationError) as exc_info:
        scan_file_bytes(raw_bytes=b"NOT_A_REAL_PDF_FILE", filename="fake.pdf", mimetype="application/pdf")
    assert "PDF signature" in exc_info.value.message


def test_oversized_file_rejected():
    big_bytes = b"a" * 2048
    with pytest.raises(ValidationError) as exc_info:
        scan_file_bytes(raw_bytes=big_bytes, filename="large.txt", mimetype="text/plain", max_size_bytes=1024)
    assert exc_info.value.status_code == 413


def test_empty_file_rejected():
    with pytest.raises(ValidationError) as exc_info:
        scan_file_bytes(raw_bytes=b"", filename="empty.txt", mimetype="text/plain")
    assert exc_info.value.status_code == 400
    assert "empty" in exc_info.value.message.lower()
