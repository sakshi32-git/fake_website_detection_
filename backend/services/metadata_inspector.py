import os
import zipfile
from pathlib import Path
from typing import Dict, Any, List, Optional
import xml.etree.ElementTree as ET
from pydantic import BaseModel
import pymupdf
import docx

class MetadataAlert(BaseModel):
    category: str  # "Metadata Leak", "Hidden Content", "Unsafe Redaction", "Document Revision"
    title: str
    description: str
    severity: str  # "Warning", "High", "Info"
    details: Dict[str, Any] = {}

class MetadataInspectionResult(BaseModel):
    file_type: str
    metadata_fields: Dict[str, str]
    alerts: List[MetadataAlert]
    has_risk: bool

class MetadataInspector:
    @staticmethod
    def inspect_txt(file_path: Path) -> MetadataInspectionResult:
        # TXT files do not carry embedded binary metadata or hidden layers
        return MetadataInspectionResult(
            file_type="txt",
            metadata_fields={"Notice": "Plain text format contains no embedded metadata headers or revision streams."},
            alerts=[],
            has_risk=False
        )

    @staticmethod
    def inspect_docx(file_path: Path) -> MetadataInspectionResult:
        metadata: Dict[str, str] = {}
        alerts: List[MetadataAlert] = []

        try:
            doc = docx.Document(file_path)
            core_props = doc.core_properties
            if core_props.author:
                metadata["Author"] = str(core_props.author)
            if core_props.last_modified_by:
                metadata["Last Modified By"] = str(core_props.last_modified_by)
            if core_props.title:
                metadata["Title"] = str(core_props.title)
            if core_props.subject:
                metadata["Subject"] = str(core_props.subject)
            if core_props.created:
                metadata["Creation Date"] = str(core_props.created)
            if core_props.modified:
                metadata["Last Modified Date"] = str(core_props.modified)
            if core_props.revision:
                metadata["Revision Number"] = str(core_props.revision)
        except Exception as e:
            metadata["Read Error"] = f"Unable to read core properties: {str(e)}"

        if "Author" in metadata or "Last Modified By" in metadata:
            alerts.append(MetadataAlert(
                category="Metadata Leak",
                title="Author / User Identity in DOCX Metadata",
                description=f"Document properties contain user identities: Author: '{metadata.get('Author', 'N/A')}', Last Modified By: '{metadata.get('Last Modified By', 'N/A')}'.",
                severity="Warning",
                details=metadata
            ))

        # Check for comments and tracked changes in DOCX ZIP structure
        comments_found = []
        revisions_found = 0
        hidden_text_found = 0

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                # 1. Comments
                if "word/comments.xml" in z.namelist():
                    comments_xml = z.read("word/comments.xml")
                    root = ET.fromstring(comments_xml)
                    # Namespace for word
                    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
                    for comment in root.findall(".//w:comment", ns):
                        author = comment.get(f"{{{ns['w']}}}author", "Unknown")
                        comment_text = "".join(t.text for t in comment.findall(".//w:t", ns) if t.text)
                        if comment_text.strip():
                            comments_found.append(f"{author}: {comment_text}")

                # 2. Tracked changes and hidden text in document.xml
                if "word/document.xml" in z.namelist():
                    doc_xml = z.read("word/document.xml")
                    root = ET.fromstring(doc_xml)
                    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
                    
                    # Tracked deletions and insertions
                    dels = root.findall(".//w:del", ns)
                    ins = root.findall(".//w:ins", ns)
                    revisions_found = len(dels) + len(ins)
                    
                    # Hidden text (w:vanish)
                    vanish = root.findall(".//w:vanish", ns)
                    hidden_text_found = len(vanish)

        except Exception as e:
            alerts.append(MetadataAlert(
                category="Parser Note",
                title="DOCX Structure Inspection Partial",
                description=f"Detailed XML sub-inspection encountered: {str(e)}",
                severity="Info"
            ))

        if comments_found:
            alerts.append(MetadataAlert(
                category="Hidden Content",
                title=f"{len(comments_found)} Embedded Reviewer Comment(s) Detected",
                description="Document contains internal reviewer comments that could leak proprietary discussions.",
                severity="High",
                details={"comments": comments_found[:10]}
            ))

        if revisions_found > 0:
            alerts.append(MetadataAlert(
                category="Document Revision",
                title=f"{revisions_found} Tracked Changes / Revision Markup Detected",
                description="Document contains unaccepted revisions or deleted text preserved in document markup.",
                severity="High",
                details={"revisions_count": revisions_found}
            ))

        if hidden_text_found > 0:
            alerts.append(MetadataAlert(
                category="Hidden Content",
                title="Hidden Text Elements (w:vanish) Detected",
                description="Elements formatted with hidden display attributes were discovered in the document structure.",
                severity="Warning",
                details={"hidden_elements": hidden_text_found}
            ))

        return MetadataInspectionResult(
            file_type="docx",
            metadata_fields=metadata,
            alerts=alerts,
            has_risk=len(alerts) > 0
        )

    @staticmethod
    def inspect_pdf(file_path: Path) -> MetadataInspectionResult:
        metadata: Dict[str, str] = {}
        alerts: List[MetadataAlert] = []

        try:
            doc = pymupdf.open(file_path)
            raw_meta = doc.metadata or {}
            for k in ("author", "creator", "producer", "title", "subject", "creationDate", "modDate"):
                val = raw_meta.get(k)
                if val:
                    metadata[k.capitalize()] = str(val)

            if "Author" in metadata or "Creator" in metadata or "Producer" in metadata:
                alerts.append(MetadataAlert(
                    category="Metadata Leak",
                    title="PDF Producer / Author Metadata Present",
                    description=f"PDF metadata reveals client environment / software: {metadata.get('Author') or metadata.get('Producer')}.",
                    severity="Warning",
                    details=metadata
                ))

            # Check for pseudo-redaction / unsafe black box overlays
            # A common critical vulnerability: text drawn, followed by a black rectangle or annotation without stream removal!
            unsafe_redaction_suspects = 0
            for page_idx in range(len(doc)):
                page = doc[page_idx]
                page_num = page_idx + 1

                # Check annotations on page
                annot = page.first_annot
                while annot:
                    # Square / Highlight / Redact annotation that hasn't been applied
                    if annot.type[1] in ("Square", "Highlight", "Redact", "FreeText"):
                        annot_rect = annot.rect
                        # Check if text exists beneath or overlapping this rect
                        text_underneath = page.get_text("text", clip=annot_rect).strip()
                        if text_underneath:
                            unsafe_redaction_suspects += 1
                            alerts.append(MetadataAlert(
                                category="Unsafe Redaction",
                                title=f"Extractable Text Under Annotation (Page {page_num})",
                                description=f"An overlay annotation ({annot.type[1]}) covers text that remains extractable via text extraction tools.",
                                severity="High",
                                details={"page": page_num, "extractable_preview": text_underneath[:40] + "..."}
                            ))
                    annot = annot.next

                # Check vector graphics for dark filled rectangles covering text
                drawings = page.get_drawings()
                for draw in drawings:
                    fill = draw.get("fill")
                    # If dark fill (close to black (0,0,0) or RGB < 0.1)
                    if fill and len(fill) >= 3 and fill[0] < 0.1 and fill[1] < 0.1 and fill[2] < 0.1:
                        draw_rect = draw.get("rect")
                        if draw_rect:
                            text_under = page.get_text("text", clip=draw_rect).strip()
                            if text_under:
                                unsafe_redaction_suspects += 1
                                alerts.append(MetadataAlert(
                                    category="Unsafe Redaction",
                                    title=f"Visual Black Box Over Extractable Text (Page {page_num})",
                                    description="A visual black rectangle was drawn over text without stream-level redaction. The text is still readable by machines.",
                                    severity="High",
                                    details={"page": page_num, "extractable_preview": text_under[:40] + "..."}
                                ))
                                break

            doc.close()
        except Exception as e:
            alerts.append(MetadataAlert(
                category="Parser Note",
                title="PDF Inspection Partial",
                description=f"Error inspecting PDF metadata: {str(e)}",
                severity="Info"
            ))

        return MetadataInspectionResult(
            file_type="pdf",
            metadata_fields=metadata,
            alerts=alerts,
            has_risk=len(alerts) > 0
        )

    @classmethod
    def inspect(cls, file_path: Path) -> MetadataInspectionResult:
        ext = file_path.suffix.lower()
        if ext == ".txt":
            return cls.inspect_txt(file_path)
        elif ext == ".docx":
            return cls.inspect_docx(file_path)
        elif ext == ".pdf":
            return cls.inspect_pdf(file_path)
        else:
            return MetadataInspectionResult(
                file_type=ext.lstrip("."),
                metadata_fields={},
                alerts=[MetadataAlert(
                    category="Parser Note",
                    title=f"Unsupported format '{ext}'",
                    description="Deep metadata parsing is currently supported for TXT, DOCX, and PDF formats.",
                    severity="Info"
                )],
                has_risk=False
            )

