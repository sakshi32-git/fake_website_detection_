import io
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.config import settings

client = TestClient(app)

def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["offline_document_processing"] is True
    assert ".pdf" in data["supported_formats"]

def test_unsupported_file_format():
    fake_file = io.BytesIO(b"binary executable data")
    response = client.post(
        "/api/documents/scan",
        files={"file": ("malicious.exe", fake_file, "application/octet-stream")}
    )
    assert response.status_code == 400
    assert "Unsupported format" in response.json()["detail"]

def test_empty_file_rejected():
    empty_file = io.BytesIO(b"")
    response = client.post(
        "/api/documents/scan",
        files={"file": ("empty.txt", empty_file, "text/plain")}
    )
    assert response.status_code == 400
    assert "empty" in response.json()["detail"].lower()

def test_document_scan_and_redact_lifecycle():
    content = (
        "CONFIDENTIAL MEMO\n"
        "Customer: Jane Doe\n"
        "Email: jane.doe@example-synthetic.com\n"
        "API Secret: AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q\n"
    ).encode("utf-8")

    file_obj = io.BytesIO(content)

    # 1. Upload & Scan
    scan_resp = client.post(
        "/api/documents/scan",
        files={"file": ("customer_memo.txt", file_obj, "text/plain")},
        data={"custom_keywords": "MEMO"}
    )
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    doc_id = scan_data["document_id"]
    findings = scan_data["findings"]
    assert len(findings) >= 2

    # Check raw secret is NOT in API response
    raw_findings_text = str(scan_data)
    assert "jane.doe@example-synthetic.com" not in raw_findings_text
    assert "AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q" not in raw_findings_text

    # 2. Redact
    finding_ids = [f["finding_id"] for f in findings]
    redact_resp = client.post(
        "/api/documents/redact",
        json={
            "document_id": doc_id,
            "selected_finding_ids": finding_ids
        }
    )
    assert redact_resp.status_code == 200
    redact_data = redact_resp.json()
    assert redact_data["status"] == "success"
    assert redact_data["verification"]["verified_clean"] is True
    assert redact_data["verification"]["clean_count"] == len(finding_ids)

    # 3. Download Sanitized Document
    download_resp = client.get(f"/api/documents/download/sanitized/{doc_id}")
    assert download_resp.status_code == 200
    sanitized_text = download_resp.content.decode("utf-8")
    assert "[REDACTED]" in sanitized_text
    assert "jane.doe@example-synthetic.com" not in sanitized_text

    # 4. Download JSON Report
    json_report_resp = client.get(f"/api/documents/download/report/json/{doc_id}")
    assert json_report_resp.status_code == 200
    report_json = json_report_resp.json()
    assert report_json["verification_audit"]["verified_clean"] is True
    # Ensure raw secret is omitted from report
    assert "jane.doe@example-synthetic.com" not in str(report_json)

    # 5. Download HTML Report
    html_report_resp = client.get(f"/api/documents/download/report/html/{doc_id}")
    assert html_report_resp.status_code == 200
    assert "text/html" in html_report_resp.headers["content-type"]
    assert "Redacto AI" in html_report_resp.text

def test_oversized_file_rejected():
    # Construct synthetic file stream that exceeds MAX_FILE_SIZE_MB
    oversized_bytes = b"0" * (settings.MAX_FILE_SIZE_BYTES + 1024)
    file_obj = io.BytesIO(oversized_bytes)
    resp = client.post(
        "/api/documents/scan",
        files={"file": ("huge_document.txt", file_obj, "text/plain")}
    )
    assert resp.status_code == 413
    assert "exceeds maximum allowed size" in resp.json()["detail"].lower()

def test_analyze_website_validation():
    # Empty url
    resp = client.post("/api/analyze-website", json={"mode": "url", "url": "   "})
    assert resp.status_code == 400

    # Invalid mode
    resp = client.post("/api/analyze-website", json={"mode": "invalid_mode"})
    assert resp.status_code == 400

    # Screenshot without data
    resp = client.post("/api/analyze-website", json={"mode": "screenshot", "image_base64": ""})
    assert resp.status_code == 400
