import os
from pathlib import Path
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
import pymupdf
import docx

class TextElement(BaseModel):
    element_id: str
    element_type: str  # "line", "paragraph", "table_cell", "pdf_block"
    page_num: int  # 1-indexed
    location_desc: str
    text: str
    extra: Dict[str, Any] = {}

class ParsedDocument(BaseModel):
    file_name: str
    file_type: str  # "txt", "docx", "pdf"
    total_pages: int
    elements: List[TextElement]
    full_text: str

class DocumentParser:
    @staticmethod
    def parse_txt(file_path: Path, file_name: str) -> ParsedDocument:
        content = ""
        for encoding in ("utf-8", "utf-8-sig", "latin-1", "cp1252"):
            try:
                with open(file_path, "r", encoding=encoding) as f:
                    content = f.read()
                break
            except (UnicodeDecodeError, Exception):
                continue

        lines = content.splitlines()
        elements = []
        for idx, line in enumerate(lines, start=1):
            if line.strip():
                elements.append(
                    TextElement(
                        element_id=f"line_{idx}",
                        element_type="line",
                        page_num=1,
                        location_desc=f"Line {idx}",
                        text=line,
                        extra={"line_idx": idx - 1}
                    )
                )

        return ParsedDocument(
            file_name=file_name,
            file_type="txt",
            total_pages=1,
            elements=elements,
            full_text=content
        )

    @staticmethod
    def parse_docx(file_path: Path, file_name: str) -> ParsedDocument:
        doc = docx.Document(file_path)
        elements = []
        full_text_parts = []
        elem_idx = 0

        # Paragraphs
        for p_idx, p in enumerate(doc.paragraphs):
            text = p.text
            if text.strip():
                elem_idx += 1
                elements.append(
                    TextElement(
                        element_id=f"p_{p_idx}",
                        element_type="paragraph",
                        page_num=1,
                        location_desc=f"Paragraph {p_idx + 1}",
                        text=text,
                        extra={"paragraph_idx": p_idx}
                    )
                )
                full_text_parts.append(text)

        # Tables
        for t_idx, table in enumerate(doc.tables):
            for r_idx, row in enumerate(table.rows):
                for c_idx, cell in enumerate(row.cells):
                    cell_text = cell.text.strip()
                    if cell_text:
                        elem_idx += 1
                        elements.append(
                            TextElement(
                                element_id=f"table_{t_idx}_r{r_idx}_c{c_idx}",
                                element_type="table_cell",
                                page_num=1,
                                location_desc=f"Table {t_idx + 1}, Row {r_idx + 1}, Col {c_idx + 1}",
                                text=cell_text,
                                extra={"table_idx": t_idx, "row_idx": r_idx, "col_idx": c_idx}
                            )
                        )
                        full_text_parts.append(cell_text)

        # Headers & Footers
        for s_idx, section in enumerate(doc.sections):
            header_text = section.header.paragraphs[0].text if section.header and section.header.paragraphs else ""
            if header_text.strip():
                elements.append(
                    TextElement(
                        element_id=f"sec_{s_idx}_header",
                        element_type="header",
                        page_num=1,
                        location_desc=f"Section {s_idx + 1} Header",
                        text=header_text,
                        extra={"section_idx": s_idx, "part": "header"}
                    )
                )
                full_text_parts.append(header_text)

            footer_text = section.footer.paragraphs[0].text if section.footer and section.footer.paragraphs else ""
            if footer_text.strip():
                elements.append(
                    TextElement(
                        element_id=f"sec_{s_idx}_footer",
                        element_type="footer",
                        page_num=1,
                        location_desc=f"Section {s_idx + 1} Footer",
                        text=footer_text,
                        extra={"section_idx": s_idx, "part": "footer"}
                    )
                )
                full_text_parts.append(footer_text)

        return ParsedDocument(
            file_name=file_name,
            file_type="docx",
            total_pages=max(1, len(doc.sections)),
            elements=elements,
            full_text="\n\n".join(full_text_parts)
        )

    @staticmethod
    def parse_pdf(file_path: Path, file_name: str) -> ParsedDocument:
        doc = pymupdf.open(file_path)
        total_pages = len(doc)
        elements = []
        full_text_parts = []

        for page_idx in range(total_pages):
            page = doc[page_idx]
            page_num = page_idx + 1
            # Extract blocks: (x0, y0, x1, y1, text, block_no, block_type)
            blocks = page.get_text("blocks")
            for b_idx, block in enumerate(blocks):
                # block type 0 is text
                if len(block) >= 5 and block[6] == 0 if len(block) > 6 else True:
                    block_text = block[4].strip()
                    if block_text:
                        elements.append(
                            TextElement(
                                element_id=f"p{page_num}_b{b_idx}",
                                element_type="pdf_block",
                                page_num=page_num,
                                location_desc=f"Page {page_num}, Block {b_idx + 1}",
                                text=block_text,
                                extra={
                                    "page_num": page_num,
                                    "bbox": [block[0], block[1], block[2], block[3]],
                                    "block_idx": b_idx
                                }
                            )
                        )
                        full_text_parts.append(block_text)

        doc.close()

        return ParsedDocument(
            file_name=file_name,
            file_type="pdf",
            total_pages=total_pages,
            elements=elements,
            full_text="\n\n".join(full_text_parts)
        )

    @classmethod
    def parse(cls, file_path: Path, file_name: str) -> ParsedDocument:
        ext = file_path.suffix.lower()
        if ext == ".txt":
            return cls.parse_txt(file_path, file_name)
        elif ext == ".docx":
            return cls.parse_docx(file_path, file_name)
        elif ext == ".pdf":
            return cls.parse_pdf(file_path, file_name)
        else:
            raise ValueError(f"Unsupported file format: {ext}. Only TXT, DOCX, and PDF are supported.")

