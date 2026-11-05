import os
import uuid
import json
import shutil
from pathlib import Path
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, status, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse
from pydantic import BaseModel

from backend.config import settings
from backend.services.document_parser import DocumentParser
from backend.services.detector import SensitiveDataDetector, Finding
from backend.services.metadata_inspector import MetadataInspector
from backend.services.redactor import DocumentRedactor
from backend.services.verifier import RedactionVerifier
from backend.services.reporter import PrivacyReportGenerator
from backend.services.website_analyzer import WebsiteAnalyzer
from backend.services.phishing_predictor import PhishingPredictor

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Privacy Protection, Document Intelligence & Website Risk Analysis System aligned with Redacto AI standards."
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS if "*" not in settings.ALLOWED_ORIGINS else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory document session storage: doc_id -> SessionData
# Holds metadata, parsed findings (with raw values for redaction only), file paths
class DocumentSession:
    def __init__(self, document_id: str, original_filename: str, file_path: Path):
        self.document_id = document_id
        self.original_filename = original_filename
        self.file_path = file_path
        self.file_type = file_path.suffix.lstrip(".").lower()
        self.file_size = file_path.stat().st_size
        self.findings: List[Finding] = []
        self.metadata_result = None
        self.sanitized_path: Optional[Path] = None
        self.json_report: Optional[Dict[str, Any]] = None
        self.html_report: Optional[str] = None
        self.verification_result = None

sessions: Dict[str, DocumentSession] = {}

# --- Request Models ---
class WebsiteAnalysisRequest(BaseModel):
    mode: str  # "url" or "screenshot"
    url: Optional[str] = None
    image_base64: Optional[str] = None

class RedactRequest(BaseModel):
    document_id: str
    selected_finding_ids: List[str]

class MLPredictRequest(BaseModel):
    url: str

# --- Endpoints ---

@app.get("/api/health")
async def health_check():
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "gemini_api_configured": bool(settings.GEMINI_API_KEY and not settings.GEMINI_API_KEY.startswith("your_")),
        "offline_document_processing": True,
        "supported_formats": list(settings.SUPPORTED_EXTENSIONS),
        "max_file_size_mb": settings.MAX_FILE_SIZE_MB
    }

# 1. Website Analysis (Backend-secured Gemini & local XGBoost ML)
@app.post("/api/analyze-website")
async def analyze_website(req: WebsiteAnalysisRequest):
    if req.mode == "url":
        if not req.url or not req.url.strip():
            raise HTTPException(status_code=400, detail="URL is required for URL analysis.")
        return WebsiteAnalyzer.analyze_url(req.url.strip())
    elif req.mode == "screenshot":
        if not req.image_base64 or not req.image_base64.strip():
            raise HTTPException(status_code=400, detail="Screenshot image data is required.")
        return WebsiteAnalyzer.analyze_screenshot(req.image_base64)
    else:
        raise HTTPException(status_code=400, detail=f"Invalid analysis mode '{req.mode}'. Use 'url' or 'screenshot'.")

# 1b. Dedicated XGBoost Phishing Model Endpoints
@app.post("/api/predict-url")
async def predict_url(req: MLPredictRequest):
    if not req.url or not req.url.strip():
        raise HTTPException(status_code=400, detail="URL is required for prediction.")
    try:
        return PhishingPredictor.get_instance().predict(req.url.strip())
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Prediction error: {str(e)}")

@app.get("/api/model-info")
async def get_model_info():
    predictor = PhishingPredictor.get_instance()
    return {
        "model_type": "XGBoost",
        "dataset": "LegitPhish",
        "n_features": len(predictor.feature_columns),
        "feature_columns": predictor.feature_columns,
        "label_mapping": {
            "0": "Phishing",
            "1": "Legitimate"
        },
        "evaluation": predictor.metadata.get("evaluation", {}),
        "status": "ready"
    }

# 2. Document Privacy Scan (Local processing, zero AI required)
@app.post("/api/documents/scan")
async def scan_document(
    file: UploadFile = File(...),
    custom_keywords: Optional[str] = Form(None)
):
    # Validate extension
    file_ext = Path(file.filename or "").suffix.lower()
    if file_ext not in settings.SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported format '{file_ext}'. Supported formats: {', '.join(settings.SUPPORTED_EXTENSIONS)}"
        )

    # Read and check size
    content = await file.read()
    if len(content) > settings.MAX_FILE_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_FILE_SIZE_MB}MB."
        )

    if len(content) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty (0 bytes)."
        )

    # Save to unique session directory
    doc_id = str(uuid.uuid4())
    doc_dir = settings.TEMP_DIR / doc_id
    doc_dir.mkdir(parents=True, exist_ok=True)
    temp_file_path = doc_dir / f"original_{file.filename}"

    with open(temp_file_path, "wb") as f:
        f.write(content)

    # Parse document locally
    try:
        parsed_doc = DocumentParser.parse(temp_file_path, file.filename)
    except Exception as e:
        shutil.rmtree(doc_dir, ignore_errors=True)
        raise HTTPException(status_code=422, detail=f"Failed to parse document: {str(e)}")

    # Custom keywords parsing
    keywords_list = []
    if custom_keywords:
        keywords_list = [k.strip() for k in custom_keywords.split(",") if k.strip()]

    # Run detection
    findings = SensitiveDataDetector.detect(parsed_doc, custom_keywords=keywords_list)

    # Run metadata & hidden content inspection
    metadata_result = MetadataInspector.inspect(temp_file_path)

    # Store in session
    session = DocumentSession(doc_id, file.filename, temp_file_path)
    session.findings = findings
    session.metadata_result = metadata_result
    sessions[doc_id] = session

    # Return safe review findings (never expose raw sensitive data in API responses)
    safe_findings = [
        {
            "finding_id": f.finding_id,
            "category": f.category,
            "location": f.location,
            "masked_preview": f.masked_preview,
            "severity": f.severity,
            "recommended_action": f.recommended_action
        }
        for f in findings
    ]

    return {
        "document_id": doc_id,
        "file_name": file.filename,
        "file_type": session.file_type,
        "file_size": session.file_size,
        "total_pages": parsed_doc.total_pages,
        "total_findings": len(findings),
        "findings": safe_findings,
        "metadata_inspection": {
            "has_risk": metadata_result.has_risk,
            "metadata_fields": metadata_result.metadata_fields,
            "alerts": [alert.model_dump() for alert in metadata_result.alerts]
        }
    }

# 3. Document Redaction & Verification
@app.post("/api/documents/redact")
async def redact_document(req: RedactRequest):
    session = sessions.get(req.document_id)
    if not session:
        raise HTTPException(status_code=404, detail="Document session not found or expired.")

    selected_ids = set(req.selected_finding_ids)
    findings_to_redact = [f for f in session.findings if f.finding_id in selected_ids]

    if not findings_to_redact:
        raise HTTPException(status_code=400, detail="No valid findings selected for redaction.")

    # Create destination sanitized path
    sanitized_filename = f"sanitized_{session.original_filename}"
    dest_path = session.file_path.parent / sanitized_filename

    try:
        # Perform genuine format-specific redaction
        redact_res = DocumentRedactor.redact(session.file_path, dest_path, findings_to_redact)
        session.sanitized_path = dest_path

        # Independent post-redaction verification
        verification = RedactionVerifier.verify(dest_path, findings_to_redact)
        session.verification_result = verification

        # Generate privacy report (JSON & HTML)
        json_report = PrivacyReportGenerator.generate_json_report(
            document_id=session.document_id,
            original_filename=session.original_filename,
            file_type=session.file_type,
            file_size_bytes=session.file_size,
            all_findings=session.findings,
            redacted_findings=findings_to_redact,
            metadata_result=session.metadata_result,
            verification_result=verification
        )
        session.json_report = json_report
        session.html_report = PrivacyReportGenerator.generate_html_report(json_report)

        return {
            "document_id": session.document_id,
            "status": "success",
            "redacted_count": len(findings_to_redact),
            "verification": {
                "verified_clean": verification.all_targeted_clean,
                "clean_count": verification.clean_count,
                "leak_count": verification.leak_count,
                "methodology": verification.methodology,
                "disclaimer": verification.disclaimer
            },
            "download_links": {
                "sanitized_file": f"/api/documents/download/sanitized/{session.document_id}",
                "report_json": f"/api/documents/download/report/json/{session.document_id}",
                "report_html": f"/api/documents/download/report/html/{session.document_id}"
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Redaction or verification failed: {str(e)}")

# 4. Downloads
@app.get("/api/documents/download/sanitized/{document_id}")
async def download_sanitized(document_id: str):
    session = sessions.get(document_id)
    if not session or not session.sanitized_path or not session.sanitized_path.exists():
        raise HTTPException(status_code=404, detail="Sanitized file not found.")

    return FileResponse(
        path=session.sanitized_path,
        filename=f"sanitized_{session.original_filename}",
        media_type="application/octet-stream"
    )

@app.get("/api/documents/download/report/json/{document_id}")
async def download_json_report(document_id: str):
    session = sessions.get(document_id)
    if not session or not session.json_report:
        raise HTTPException(status_code=404, detail="Privacy report not found.")

    return JSONResponse(
        content=session.json_report,
        headers={"Content-Disposition": f'attachment; filename="privacy_report_{session.document_id[:8]}.json"'}
    )

@app.get("/api/documents/download/report/html/{document_id}")
async def download_html_report(document_id: str):
    session = sessions.get(document_id)
    if not session or not session.html_report:
        raise HTTPException(status_code=404, detail="Privacy report not found.")

    return HTMLResponse(
        content=session.html_report,
        headers={"Content-Disposition": f'attachment; filename="privacy_report_{session.document_id[:8]}.html"'}
    )

# Clean up session files endpoint
@app.delete("/api/documents/{document_id}")
async def cleanup_document(document_id: str):
    session = sessions.pop(document_id, None)
    if session and session.file_path.parent.exists():
        shutil.rmtree(session.file_path.parent, ignore_errors=True)
    return {"status": "cleaned"}

# Mount root directory to serve static HTML files
BASE_DIR = Path(__file__).resolve().parent.parent
app.mount("/", StaticFiles(directory=str(BASE_DIR), html=True), name="static")

