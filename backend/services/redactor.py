import os
import re
import shutil
import zipfile
from pathlib import Path
from typing import List, Set, Dict, Any, Tuple
import pymupdf
import docx
from backend.services.detector import Finding

class RedactionResult:
    def __init__(self, sanitized_path: Path, redacted_count: int, targeted_values: List[str]):
        self.sanitized_path = sanitized_path
        self.redacted_count = redacted_count
        self.targeted_values = targeted_values

class DocumentRedactor:
    @staticmethod
    def redact_txt(
        src_path: Path,
        dest_path: Path,
        findings_to_redact: List[Finding]
    ) -> RedactionResult:
        # Read source text
        content = ""
        for encoding in ("utf-8", "utf-8-sig", "latin-1", "cp1252"):
            try:
                with open(src_path, "r", encoding=encoding) as f:
                    content = f.read()
                break
            except Exception:
                continue

        targeted_values = []
        redacted_count = 0

        # Sort findings by length descending to prevent partial match conflicts
        sorted_findings = sorted(findings_to_redact, key=lambda f: len(f.raw_value), reverse=True)

        for finding in sorted_findings:
            raw = finding.raw_value
            if raw and raw in content:
                targeted_values.append(raw)
                # Count occurrences
                count = content.count(raw)
                redacted_count += count
                # Replace with clear redaction token
                content = content.replace(raw, "[REDACTED]")

        with open(dest_path, "w", encoding="utf-8") as f:
            f.write(content)

        return RedactionResult(dest_path, redacted_count, targeted_values)

    @staticmethod
    def _replace_text_in_paragraph(paragraph, old_text: str, new_text: str = "[REDACTED]") -> int:
        """Safely replace text across runs in a paragraph."""
        if old_text not in paragraph.text:
            return 0

        # If contained entirely in a single run
        count = 0
        for run in paragraph.runs:
            if old_text in run.text:
                count += run.text.count(old_text)
                run.text = run.text.replace(old_text, new_text)

        # If text spans across multiple runs
        if old_text in paragraph.text:
            combined = paragraph.text
            count += combined.count(old_text)
            new_combined = combined.replace(old_text, new_text)
            # Clear runs and place in first run
            if paragraph.runs:
                paragraph.runs[0].text = new_combined
                for r in paragraph.runs[1:]:
                    r.text = ""
            else:
                paragraph.text = new_combined

        return count

    @classmethod
    def redact_docx(
        cls,
        src_path: Path,
        dest_path: Path,
        findings_to_redact: List[Finding],
        strip_metadata: bool = True
    ) -> RedactionResult:
        doc = docx.Document(src_path)
        targeted_values = []
        redacted_count = 0

        sorted_findings = sorted(findings_to_redact, key=lambda f: len(f.raw_value), reverse=True)

        for finding in sorted_findings:
            raw = finding.raw_value
            if not raw:
                continue
            targeted_values.append(raw)

            # 1. Paragraphs
            for p in doc.paragraphs:
                redacted_count += cls._replace_text_in_paragraph(p, raw)

            # 2. Tables
            for table in doc.tables:
                for row in table.rows:
                    for cell in row.cells:
                        for p in cell.paragraphs:
                            redacted_count += cls._replace_text_in_paragraph(p, raw)

            # 3. Headers and Footers
            for sec in doc.sections:
                if sec.header:
                    for p in sec.header.paragraphs:
                        redacted_count += cls._replace_text_in_paragraph(p, raw)
                if sec.footer:
                    for p in sec.footer.paragraphs:
                        redacted_count += cls._replace_text_in_paragraph(p, raw)

        # Sanitize metadata
        if strip_metadata:
            core = doc.core_properties
            core.author = ""
            core.last_modified_by = ""
            core.title = "Sanitized Document"
            core.subject = "Redacted Output"
            core.comments = ""

        # Save to destination
        doc.save(dest_path)

        # Remove comments.xml from the docx ZIP if present
        try:
            temp_zip_path = dest_path.with_suffix(".tmp.zip")
            with zipfile.ZipFile(dest_path, "r") as zin:
                with zipfile.ZipFile(temp_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                    for item in zin.infolist():
                        # Exclude word/comments.xml to remove comments completely
                        if item.filename in ("word/comments.xml", "word/commentsExtended.xml"):
                            continue
                        zout.writestr(item, zin.read(item.filename))
            temp_zip_path.replace(dest_path)
        except Exception:
            pass

        return RedactionResult(dest_path, redacted_count, targeted_values)

    @staticmethod
    def redact_pdf(
        src_path: Path,
        dest_path: Path,
        findings_to_redact: List[Finding],
        strip_metadata: bool = True
    ) -> RedactionResult:
        doc = pymupdf.open(src_path)
        targeted_values = []
        redacted_count = 0

        # PyMuPDF genuine stream-level redaction
        for finding in findings_to_redact:
            raw = finding.raw_value
            if not raw:
                continue
            targeted_values.append(raw)

            for page_idx in range(len(doc)):
                page = doc[page_idx]
                # Search for rectangles covering the sensitive text
                rect_instances = page.search_for(raw)
                for rect in rect_instances:
                    # add_redact_annot marks the area for destructive removal
                    page.add_redact_annot(rect, text="[REDACTED]", fill=(0, 0, 0), text_color=(1, 1, 1))
                    redacted_count += 1
                
                # Apply genuine redaction - physically removes text bytes and glyphs
                if rect_instances:
                    page.apply_redactions(images=pymupdf.PDF_REDACT_IMAGE_NONE)

        # Sanitize PDF metadata
        if strip_metadata:
            doc.set_metadata({
                "format": "PDF",
                "title": "Sanitized Document",
                "author": "",
                "subject": "Redacted Output",
                "keywords": "",
                "creator": "Redacto AI Privacy Engine",
                "producer": "Redacto AI Sanitizer"
            })

        # Save with garbage collection to purge unreferenced orphaned streams
        doc.save(dest_path, garbage=4, deflate=True)
        doc.close()

        return RedactionResult(dest_path, redacted_count, targeted_values)

    @classmethod
    def redact(
        cls,
        src_path: Path,
        dest_path: Path,
        findings_to_redact: List[Finding]
    ) -> RedactionResult:
        ext = src_path.suffix.lower()
        if ext == ".txt":
            return cls.redact_txt(src_path, dest_path, findings_to_redact)
        elif ext == ".docx":
            return cls.redact_docx(src_path, dest_path, findings_to_redact)
        elif ext == ".pdf":
            return cls.redact_pdf(src_path, dest_path, findings_to_redact)
        else:
            raise ValueError(f"Unsupported format for redaction: {ext}")

