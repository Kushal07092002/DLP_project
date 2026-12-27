#!/usr/bin/env python3
"""
Generate Synthetic Demo Files for SecureData DLP Testing
--------------------------------------------------------
Creates strictly synthetic sample files inside `demo/sample_files/`:
  - clean_notes.txt               -> Expected ALLOW
  - synthetic_contacts.csv        -> Expected WARN
  - synthetic_customer_report.pdf -> Expected BLOCK
  - synthetic_billing.xlsx        -> Expected BLOCK
  - unsupported_archive.bin       -> Expected BLOCK (unsupported format)
"""

from __future__ import annotations

from pathlib import Path

import fitz  # PyMuPDF
import openpyxl

OUT_DIR = Path(__file__).resolve().parent / "sample_files"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Clean TXT
    (OUT_DIR / "clean_notes.txt").write_text(
        "Weekly Product Sync Notes\n"
        "- Reviewed UI component spacing and accessibility.\n"
        "- Scheduled deployment checklist review for next Tuesday.\n",
        encoding="utf-8",
    )

    # 2. Synthetic CSV (email + Indian phone-like)
    (OUT_DIR / "synthetic_contacts.csv").write_text(
        "name,email,phone,department\n"
        "Aarav Demo,aarav.demo@example.com,+91 98765 43210,Engineering\n"
        "Priya Sample,priya.sample@example.com,8765432109,Operations\n",
        encoding="utf-8",
    )

    # 3. Synthetic PDF (confidential + Aadhaar-like)
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text(
        (72, 72),
        "CONFIDENTIAL - INTERNAL USE ONLY\n\n"
        "Synthetic Customer Verification Summary\n"
        "Customer Code: CUST-90421\n"
        "Aadhaar-like Test Pattern: 2345 6789 0123\n"
        "Contact: demo.analyst@example.com\n\n"
        "NOTE: All values above are purely synthetic test strings.",
        fontsize=12,
    )
    doc.save(OUT_DIR / "synthetic_customer_report.pdf")
    doc.close()

    # 4. Synthetic XLSX (customer ID + Luhn-passing fake card + confidential note)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "BillingDemo"
    ws.append(["CustomerID", "TestCardPattern", "Classification", "Email"])
    ws.append(["ACX-44219", "4532 0151 1283 0366", "Confidential Salary Sheet", "billing.test@example.com"])
    ws.append(["CUST-77102", "N/A", "Client Database Extract", "ops.test@example.com"])
    wb.save(OUT_DIR / "synthetic_billing.xlsx")

    # 5. Unsupported binary file
    (OUT_DIR / "unsupported_archive.bin").write_bytes(b"\x00\x01\x02\x03SYNTHETIC_BIN_PAYLOAD")

    print(f"Generated synthetic demo files in {OUT_DIR}")


if __name__ == "__main__":
    main()
