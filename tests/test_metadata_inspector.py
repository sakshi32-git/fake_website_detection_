import tempfile
from pathlib import Path
import pytest
import docx
import pymupdf

from backend.services.metadata_inspector import MetadataInspector

def test_txt_metadata_inspector():
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tmp:
        tmp.write(b"Simple plain text.")
        tmp_path = Path(tmp.name)
    try:
        res = MetadataInspector.inspect(tmp_path)
        assert res.file_type == "txt"
        assert res.has_risk is False
    finally:
        tmp_path.unlink(missing_ok=True)

def test_docx_metadata_inspector():
    with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        doc = docx.Document()
        doc.core_properties.author = "Confidential Author"
        doc.core_properties.title = "Internal Memo"
        doc.add_paragraph("Content paragraph")
        doc.save(tmp_path)

        res = MetadataInspector.inspect(tmp_path)
        assert res.file_type == "docx"
        assert res.metadata_fields.get("Author") == "Confidential Author"
        assert res.has_risk is True
        assert any("Author" in alert.title for alert in res.alerts)
    finally:
        tmp_path.unlink(missing_ok=True)

def test_pdf_metadata_and_unsafe_redaction_check():
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        doc = pymupdf.open()
        doc.set_metadata({"author": "Security Researcher", "title": "Audit Document"})
        page = doc.new_page()
        # Add text
        page.insert_text(pymupdf.Point(72, 100), "Sensitive Account Number 9999-8888")
        
        # Add a visual Square annotation covering the text (pseudo-redaction)
        rect = pymupdf.Rect(70, 85, 300, 110)
        annot = page.add_rect_annot(rect)
        annot.set_colors(stroke=(0, 0, 0), fill=(0, 0, 0))
        annot.update()
        
        doc.save(tmp_path)
        doc.close()

        res = MetadataInspector.inspect(tmp_path)
        assert res.file_type == "pdf"
        assert res.metadata_fields.get("Author") == "Security Researcher"
        # Should detect unsafe annotation covering extractable text!
        assert any(alert.category == "Unsafe Redaction" for alert in res.alerts)
    finally:
        tmp_path.unlink(missing_ok=True)

