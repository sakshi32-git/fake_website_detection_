import tempfile
from pathlib import Path
import pytest
import docx
import pymupdf

from backend.services.document_parser import DocumentParser
from backend.services.detector import SensitiveDataDetector, Finding
from backend.services.redactor import DocumentRedactor
from backend.services.verifier import RedactionVerifier

def test_txt_parsing_redaction_and_verification():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        src_file = tmp_path / "sample.txt"
        dest_file = tmp_path / "sanitized.txt"

        src_content = (
            "Confidential Employee Record\n"
            "Name: Alice Smith\n"
            "Email: alice.smith@synthetic-test.corp\n"
            "Token: AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q\n"
        )
        src_file.write_text(src_content, encoding="utf-8")

        # 1. Parse
        parsed = DocumentParser.parse(src_file, "sample.txt")
        assert parsed.file_type == "txt"
        assert len(parsed.elements) >= 3

        # 2. Detect
        findings = SensitiveDataDetector.detect(parsed)
        assert len(findings) >= 2

        # 3. Redact
        res = DocumentRedactor.redact(src_file, dest_file, findings)
        assert dest_file.exists()
        sanitized_content = dest_file.read_text(encoding="utf-8")
        assert "[REDACTED]" in sanitized_content
        assert "alice.smith@synthetic-test.corp" not in sanitized_content
        assert "AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q" not in sanitized_content

        # 4. Independent Verification
        verification = RedactionVerifier.verify(dest_file, findings)
        assert verification.all_targeted_clean is True
        assert verification.clean_count == len(findings)
        assert verification.leak_count == 0

def test_docx_parsing_redaction_and_verification():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        src_docx = tmp_path / "sample.docx"
        dest_docx = tmp_path / "sanitized.docx"

        # Create synthetic docx
        doc = docx.Document()
        doc.core_properties.author = "Executive Officer"
        doc.add_paragraph("Project Zeus Internal Briefing")
        doc.add_paragraph("Contact: zeus-team@synthetic-redacto.test")
        doc.add_paragraph("AWS Access: AKIAIOSFODNN7EXAMPLE")
        doc.save(src_docx)

        # 1. Parse
        parsed = DocumentParser.parse(src_docx, "sample.docx")
        assert parsed.file_type == "docx"

        # 2. Detect
        findings = SensitiveDataDetector.detect(parsed)
        assert any(f.raw_value == "zeus-team@synthetic-redacto.test" for f in findings)
        assert any(f.raw_value == "AKIAIOSFODNN7EXAMPLE" for f in findings)

        # 3. Redact
        res = DocumentRedactor.redact(src_docx, dest_docx, findings)
        assert dest_docx.exists()

        # 4. Verify
        verification = RedactionVerifier.verify(dest_docx, findings)
        assert verification.all_targeted_clean is True
        assert verification.leak_count == 0

        # Check metadata sanitized
        sanitized_doc = docx.Document(dest_docx)
        assert sanitized_doc.core_properties.author == ""

def test_pdf_parsing_redaction_and_verification():
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        src_pdf = tmp_path / "sample.pdf"
        dest_pdf = tmp_path / "sanitized.pdf"

        # Create synthetic PDF
        doc = pymupdf.open()
        page = doc.new_page()
        page.insert_text(pymupdf.Point(50, 100), "Financial Statement 2026")
        page.insert_text(pymupdf.Point(50, 150), "Audit contact: auditor@synthetic-bank.test")
        page.insert_text(pymupdf.Point(50, 200), "Secret Token: AIzaSyB9C8D7E6F5G4H3I2J1K0L9M8N7O6P5Q4R")
        doc.save(src_pdf)
        doc.close()

        # 1. Parse
        parsed = DocumentParser.parse(src_pdf, "sample.pdf")
        assert parsed.file_type == "pdf"

        # 2. Detect
        findings = SensitiveDataDetector.detect(parsed)
        assert len(findings) >= 2

        # 3. Redact
        res = DocumentRedactor.redact(src_pdf, dest_pdf, findings)
        assert dest_pdf.exists()

        # 4. Verify - Ensure PyMuPDF destructive stream redaction permanently removed bytes
        verification = RedactionVerifier.verify(dest_pdf, findings)
        assert verification.all_targeted_clean is True
        assert verification.leak_count == 0

        # Raw check in reopened PDF
        check_doc = pymupdf.open(dest_pdf)
        extracted_text = "".join(p.get_text() for p in check_doc)
        check_doc.close()
        assert "auditor@synthetic-bank.test" not in extracted_text
        assert "AIzaSyB9C8D7E6F5G4H3I2J1K0L9M8N7O6P5Q4R" not in extracted_text

