from pathlib import Path
from typing import List, Dict, Any
from pydantic import BaseModel
from backend.services.document_parser import DocumentParser
from backend.services.detector import Finding

class VerificationItem(BaseModel):
    finding_id: str
    category: str
    masked_preview: str
    is_eradicated: bool
    status_message: str

class VerificationResult(BaseModel):
    all_targeted_clean: bool
    total_checked: int
    clean_count: int
    leak_count: int
    items: List[VerificationItem]
    methodology: str
    disclaimer: str

class RedactionVerifier:
    @classmethod
    def verify(
        cls,
        sanitized_path: Path,
        redacted_findings: List[Finding]
    ) -> VerificationResult:
        """
        Independently reopen the sanitized document and verify that none of the
        targeted raw sensitive values are extractable using standard document parsers.
        """
        # Parse sanitized file fresh
        parsed = DocumentParser.parse(sanitized_path, sanitized_path.name)
        sanitized_full_text = parsed.full_text

        items = []
        clean_count = 0
        leak_count = 0

        for finding in redacted_findings:
            raw = finding.raw_value
            # Check if raw target string still appears in the extracted text
            still_found = False
            if raw and raw in sanitized_full_text:
                still_found = True

            if still_found:
                leak_count += 1
                items.append(VerificationItem(
                    finding_id=finding.finding_id,
                    category=finding.category,
                    masked_preview=finding.masked_preview,
                    is_eradicated=False,
                    status_message="Warning: Targeted content string was still detectable in the parsed stream."
                ))
            else:
                clean_count += 1
                items.append(VerificationItem(
                    finding_id=finding.finding_id,
                    category=finding.category,
                    masked_preview=finding.masked_preview,
                    is_eradicated=True,
                    status_message="Verified: Target string is not extractable via standard parsing."
                ))

        all_clean = (leak_count == 0)

        return VerificationResult(
            all_targeted_clean=all_clean,
            total_checked=len(redacted_findings),
            clean_count=clean_count,
            leak_count=leak_count,
            items=items,
            methodology="Independent secondary parse and string pattern verification of the sanitized output.",
            disclaimer="Verification confirms that targeted values are no longer extractable via standard text extraction. This provides strong operational assurance but does not guarantee mathematical impossibility of forensic reconstruction against corrupted storage artifacts."
        )

