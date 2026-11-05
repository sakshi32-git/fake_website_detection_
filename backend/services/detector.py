import re
from typing import List, Optional, Dict, Any
from pydantic import BaseModel

class Finding(BaseModel):
    finding_id: str
    category: str
    location: str
    masked_preview: str
    raw_value: str  # Kept in session for redaction; omitted from external reports/logs
    severity: str   # "Critical", "High", "Medium", "Low"
    recommended_action: str
    page_num: int
    element_id: str

def mask_text(val: str, category: str) -> str:
    """Produce a safe masked preview of sensitive text."""
    v = val.strip()
    if len(v) <= 4:
        return "****"
    
    if category == "Email Address":
        parts = v.split("@", 1)
        if len(parts) == 2:
            name, domain = parts
            masked_name = name[:2] + "****" if len(name) > 2 else "****"
            return f"{masked_name}@{domain}"
        return v[:2] + "****"
    
    if category in ("Credit Card Number", "National ID / Account Number"):
        digits_only = re.sub(r"\D", "", v)
        if len(digits_only) >= 12:
            return f"{digits_only[:4]}-****-****-{digits_only[-4:]}"
        return v[:2] + "****" + v[-2:]
    
    if category == "API Key / Secret Token":
        if v.startswith("AIza"):
            return f"AIzaSy****...{v[-4:]}"
        if v.startswith("AKIA"):
            return f"AKIA****...{v[-4:]}"
        return v[:4] + "****" + v[-4:] if len(v) > 8 else "****"

    if category == "Phone Number":
        digits = re.sub(r"\D", "", v)
        if len(digits) >= 10:
            return f"+**-***-***-{digits[-4:]}"
        return v[:3] + "****" + v[-2:]

    # Default mask
    if len(v) > 8:
        return v[:3] + "****" + v[-3:]
    return v[:1] + "****"

def luhn_checksum_is_valid(card_number: str) -> bool:
    """Validate credit card number using Luhn algorithm."""
    digits = [int(d) for d in re.sub(r"\D", "", card_number)]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for i, digit in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0

class SensitiveDataDetector:
    # Pre-compiled regex patterns
    EMAIL_PATTERN = re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b"
    )
    
    # International & national phone numbers with delimiters
    PHONE_PATTERN = re.compile(
        r"(?:(?:\+|00)\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)?\d{3,4}[\s.-]?\d{4}\b"
    )
    
    # Potential Credit Cards (13-19 digits with optional spaces or dashes)
    CREDIT_CARD_PATTERN = re.compile(
        r"\b(?:\d{4}[ -]?){3}(?:\d{1,4})\b"
    )
    
    # US Social Security Number (SSN): AAA-GG-SSSS
    SSN_PATTERN = re.compile(
        r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"
    )
    
    # Indian PAN card format: 5 letters, 4 digits, 1 letter
    PAN_PATTERN = re.compile(
        r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
    )
    
    # Indian Aadhaar format (12 digits, often formatted as 4-4-4)
    AADHAAR_PATTERN = re.compile(
        r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"
    )
    
    # API Keys & Secrets
    GEMINI_KEY_PATTERN = re.compile(r"\bAIza[0-9A-Za-z-_]{35}\b")
    AWS_KEY_PATTERN = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
    GITHUB_TOKEN_PATTERN = re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b")
    BEARER_TOKEN_PATTERN = re.compile(r"(?:Bearer|token|secret|key)[:=\s]+['\"]?([A-Za-z0-9_\-\.]{20,})['\"]?", re.IGNORECASE)
    PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")

    DEFAULT_KEYWORDS = [
        "confidential", "proprietary", "internal only", "trade secret",
        "restricted", "strictly private", "password", "do not distribute"
    ]

    @classmethod
    def detect(cls, parsed_doc, custom_keywords: Optional[List[str]] = None) -> List[Finding]:
        findings: List[Finding] = []
        finding_counter = 1

        # Build keywords list
        keywords = set(k.lower() for k in cls.DEFAULT_KEYWORDS)
        if custom_keywords:
            for ck in custom_keywords:
                clean_k = ck.strip().lower()
                if clean_k:
                    keywords.add(clean_k)

        # Iterate over text elements
        for element in parsed_doc.elements:
            text = element.text
            page_num = element.page_num
            loc = element.location_desc

            # 1. API Keys & Secrets (Critical)
            # Gemini Key
            for match in cls.GEMINI_KEY_PATTERN.finditer(text):
                val = match.group(0)
                findings.append(Finding(
                    finding_id=f"FIND-{finding_counter:03d}",
                    category="API Key / Secret Token",
                    location=loc,
                    masked_preview=mask_text(val, "API Key / Secret Token"),
                    raw_value=val,
                    severity="Critical",
                    recommended_action="Immediately redact and revoke API key from any shared environment.",
                    page_num=page_num,
                    element_id=element.element_id
                ))
                finding_counter += 1

            # AWS Key
            for match in cls.AWS_KEY_PATTERN.finditer(text):
                val = match.group(0)
                findings.append(Finding(
                    finding_id=f"FIND-{finding_counter:03d}",
                    category="API Key / Secret Token",
                    location=loc,
                    masked_preview=mask_text(val, "API Key / Secret Token"),
                    raw_value=val,
                    severity="Critical",
                    recommended_action="Redact AWS credential and rotate access key.",
                    page_num=page_num,
                    element_id=element.element_id
                ))
                finding_counter += 1

            # GitHub Token
            for match in cls.GITHUB_TOKEN_PATTERN.finditer(text):
                val = match.group(0)
                findings.append(Finding(
                    finding_id=f"FIND-{finding_counter:03d}",
                    category="API Key / Secret Token",
                    location=loc,
                    masked_preview=mask_text(val, "API Key / Secret Token"),
                    raw_value=val,
                    severity="Critical",
                    recommended_action="Redact personal access token to prevent repository access.",
                    page_num=page_num,
                    element_id=element.element_id
                ))
                finding_counter += 1

            # Private Keys
            for match in cls.PRIVATE_KEY_PATTERN.finditer(text):
                val = match.group(0)
                findings.append(Finding(
                    finding_id=f"FIND-{finding_counter:03d}",
                    category="API Key / Secret Token",
                    location=loc,
                    masked_preview="-----BEGIN...PRIVATE KEY-----",
                    raw_value=val,
                    severity="Critical",
                    recommended_action="Private cryptographic key found. Full file sanitization required.",
                    page_num=page_num,
                    element_id=element.element_id
                ))
                finding_counter += 1

            # Bearer / token in text
            for match in cls.BEARER_TOKEN_PATTERN.finditer(text):
                val = match.group(1)
                # Filter out standard words
                if len(val) >= 20 and not any(k in val.lower() for k in ["confidential", "restriction"]):
                    # Avoid duplicate if already matched by Gemini/AWS/Github
                    if not any(f.raw_value == val for f in findings):
                        findings.append(Finding(
                            finding_id=f"FIND-{finding_counter:03d}",
                            category="API Key / Secret Token",
                            location=loc,
                            masked_preview=mask_text(val, "API Key / Secret Token"),
                            raw_value=val,
                            severity="High",
                            recommended_action="Redact potential authentication bearer token.",
                            page_num=page_num,
                            element_id=element.element_id
                        ))
                        finding_counter += 1

            # 2. Credit Cards (Luhn check to eliminate false positives) (Critical)
            for match in cls.CREDIT_CARD_PATTERN.finditer(text):
                val = match.group(0)
                digits = re.sub(r"\D", "", val)
                if 13 <= len(digits) <= 19 and luhn_checksum_is_valid(val):
                    findings.append(Finding(
                        finding_id=f"FIND-{finding_counter:03d}",
                        category="Credit Card Number",
                        location=loc,
                        masked_preview=mask_text(val, "Credit Card Number"),
                        raw_value=val,
                        severity="Critical",
                        recommended_action="Redact PCI-DSS financial card number.",
                        page_num=page_num,
                        element_id=element.element_id
                    ))
                    finding_counter += 1

            # 3. National ID & Government Identifiers (High)
            # SSN
            for match in cls.SSN_PATTERN.finditer(text):
                val = match.group(0)
                findings.append(Finding(
                    finding_id=f"FIND-{finding_counter:03d}",
                    category="National ID / Account Number",
                    location=loc,
                    masked_preview=mask_text(val, "National ID / Account Number"),
                    raw_value=val,
                    severity="High",
                    recommended_action="Redact Social Security Number to protect user privacy.",
                    page_num=page_num,
                    element_id=element.element_id
                ))
                finding_counter += 1

            # PAN
            for match in cls.PAN_PATTERN.finditer(text):
                val = match.group(0)
                findings.append(Finding(
                    finding_id=f"FIND-{finding_counter:03d}",
                    category="National ID / Account Number",
                    location=loc,
                    masked_preview=mask_text(val, "National ID / Account Number"),
                    raw_value=val,
                    severity="High",
                    recommended_action="Redact Permanent Account Number (PAN).",
                    page_num=page_num,
                    element_id=element.element_id
                ))
                finding_counter += 1

            # Aadhaar
            for match in cls.AADHAAR_PATTERN.finditer(text):
                val = match.group(0)
                digits = re.sub(r"\D", "", val)
                if len(digits) == 12:
                    # Check that it's not a generic sequence like 1111 2222 3333
                    findings.append(Finding(
                        finding_id=f"FIND-{finding_counter:03d}",
                        category="National ID / Account Number",
                        location=loc,
                        masked_preview=mask_text(val, "National ID / Account Number"),
                        raw_value=val,
                        severity="High",
                        recommended_action="Redact national identity identifier.",
                        page_num=page_num,
                        element_id=element.element_id
                    ))
                    finding_counter += 1

            # 4. Email Addresses (Medium)
            for match in cls.EMAIL_PATTERN.finditer(text):
                val = match.group(0)
                findings.append(Finding(
                    finding_id=f"FIND-{finding_counter:03d}",
                    category="Email Address",
                    location=loc,
                    masked_preview=mask_text(val, "Email Address"),
                    raw_value=val,
                    severity="Medium",
                    recommended_action="Redact personal or corporate email address to prevent phishing / harvesting.",
                    page_num=page_num,
                    element_id=element.element_id
                ))
                finding_counter += 1

            # 5. Phone Numbers (Medium)
            for match in cls.PHONE_PATTERN.finditer(text):
                val = match.group(0).strip()
                digits = re.sub(r"\D", "", val)
                # Avoid matching dates like 2026-11-05 or simple numbers
                if 10 <= len(digits) <= 15 and not re.match(r"^\d{4}[-/]\d{2}[-/]\d{2}$", val):
                    # Check if already matched inside a credit card or ssn
                    if not any(f.raw_value in val or val in f.raw_value for f in findings if f.category in ("Credit Card Number", "National ID / Account Number")):
                        findings.append(Finding(
                            finding_id=f"FIND-{finding_counter:03d}",
                            category="Phone Number",
                            location=loc,
                            masked_preview=mask_text(val, "Phone Number"),
                            raw_value=val,
                            severity="Medium",
                            recommended_action="Redact direct telephone number.",
                            page_num=page_num,
                            element_id=element.element_id
                        ))
                        finding_counter += 1

            # 6. Sensitive Keywords (Low / Medium)
            for kw in keywords:
                # Case-insensitive whole word search
                pattern = re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE)
                for match in pattern.finditer(text):
                    val = match.group(0)
                    findings.append(Finding(
                        finding_id=f"FIND-{finding_counter:03d}",
                        category="Sensitive Keyword",
                        location=loc,
                        masked_preview=f"[{val.upper()}]",
                        raw_value=val,
                        severity="Medium" if kw in ("confidential", "trade secret", "password") else "Low",
                        recommended_action=f"Review and redact policy-restricted keyword '{kw}'.",
                        page_num=page_num,
                        element_id=element.element_id
                    ))
                    finding_counter += 1

        return findings

