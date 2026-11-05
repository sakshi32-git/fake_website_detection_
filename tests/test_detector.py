import pytest
from backend.services.document_parser import ParsedDocument, TextElement
from backend.services.detector import SensitiveDataDetector, mask_text, luhn_checksum_is_valid

def create_mock_doc(text: str) -> ParsedDocument:
    return ParsedDocument(
        file_name="synthetic_test.txt",
        file_type="txt",
        total_pages=1,
        elements=[
            TextElement(
                element_id="elem_1",
                element_type="line",
                page_num=1,
                location_desc="Line 1",
                text=text
            )
        ],
        full_text=text
    )

def test_luhn_algorithm():
    # Standard synthetic test Visa card (16 digits, valid Luhn)
    assert luhn_checksum_is_valid("4111 1111 1111 1111") is True
    # Arbitrary sequence must fail Luhn check to prevent false positives
    assert luhn_checksum_is_valid("1234 5678 9876 5432") is False
    # Less than 13 digits should fail
    assert luhn_checksum_is_valid("49927398716") is False

def test_detect_email():
    doc = create_mock_doc("Contact security at privacy-officer@synthetic-redacto.test for inquiries.")
    findings = SensitiveDataDetector.detect(doc)
    emails = [f for f in findings if f.category == "Email Address"]
    assert len(emails) == 1
    assert emails[0].raw_value == "privacy-officer@synthetic-redacto.test"
    assert "@synthetic-redacto.test" in emails[0].masked_preview
    assert emails[0].severity == "Medium"

def test_detect_phone():
    doc = create_mock_doc("Direct hotline: +1-555-019-2834 or local extension.")
    findings = SensitiveDataDetector.detect(doc)
    phones = [f for f in findings if f.category == "Phone Number"]
    assert len(phones) == 1
    assert "2834" in phones[0].masked_preview
    assert phones[0].severity == "Medium"

def test_detect_api_keys():
    doc = create_mock_doc("Configured keys: AIzaSyDYE0uW6rUf99Sagv3-wohE6QRzLupH5GY and AKIAIOSFODNN7EXAMPLE")
    findings = SensitiveDataDetector.detect(doc)
    api_findings = [f for f in findings if f.category == "API Key / Secret Token"]
    assert len(api_findings) >= 2
    raws = [f.raw_value for f in api_findings]
    assert "AIzaSyDYE0uW6rUf99Sagv3-wohE6QRzLupH5GY" in raws
    assert "AKIAIOSFODNN7EXAMPLE" in raws
    # Ensure severity is Critical
    for f in api_findings:
        assert f.severity == "Critical"

def test_detect_custom_keywords():
    doc = create_mock_doc("Internal document for Project-Phoenix and confidential roadmap.")
    findings = SensitiveDataDetector.detect(doc, custom_keywords=["Project-Phoenix"])
    kw_findings = [f for f in findings if f.category == "Sensitive Keyword"]
    assert any("Project-Phoenix" in f.raw_value for f in kw_findings)
    assert any("confidential" in f.raw_value.lower() for f in kw_findings)

def test_mask_text_omits_raw_secret():
    masked_email = mask_text("alice.johnson@corporate.test", "Email Address")
    assert "alice.johnson" not in masked_email
    assert "@corporate.test" in masked_email

    masked_key = mask_text("AIzaSyDYE0uW6rUf99Sagv3-wohE6QRzLupH5GY", "API Key / Secret Token")
    assert "AIzaSy" in masked_key
    assert "99Sagv3" not in masked_key
