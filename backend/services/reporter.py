import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List
from pydantic import BaseModel
from backend.services.detector import Finding
from backend.services.metadata_inspector import MetadataInspectionResult
from backend.services.verifier import VerificationResult

class PrivacyReportGenerator:
    @staticmethod
    def generate_json_report(
        document_id: str,
        original_filename: str,
        file_type: str,
        file_size_bytes: int,
        all_findings: List[Finding],
        redacted_findings: List[Finding],
        metadata_result: MetadataInspectionResult,
        verification_result: VerificationResult
    ) -> Dict[str, Any]:
        """Produce safe JSON report containing no raw secrets."""
        # Findings breakdown by category
        category_counts: Dict[str, int] = {}
        for f in all_findings:
            category_counts[f.category] = category_counts.get(f.category, 0) + 1

        # Safe findings list (masked preview only, no raw_value)
        safe_findings = [
            {
                "finding_id": f.finding_id,
                "category": f.category,
                "location": f.location,
                "masked_preview": f.masked_preview,
                "severity": f.severity,
                "recommended_action": f.recommended_action,
                "was_redacted": any(rf.finding_id == f.finding_id for rf in redacted_findings)
            }
            for f in all_findings
        ]

        report = {
            "report_metadata": {
                "report_id": f"REP-{document_id[:8].upper()}",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "generator": "Redacto AI Document Privacy Engine v2.0"
            },
            "document_summary": {
                "document_id": document_id,
                "file_name": original_filename,
                "file_type": file_type.upper(),
                "file_size_bytes": file_size_bytes
            },
            "findings_summary": {
                "total_findings_detected": len(all_findings),
                "total_findings_redacted": len(redacted_findings),
                "by_category": category_counts
            },
            "metadata_and_hidden_content": {
                "alerts_detected": len(metadata_result.alerts),
                "alerts": [
                    {
                        "category": alert.category,
                        "title": alert.title,
                        "severity": alert.severity,
                        "description": alert.description
                    }
                    for alert in metadata_result.alerts
                ]
            },
            "verification_audit": {
                "verified_clean": verification_result.all_targeted_clean,
                "total_checked": verification_result.total_checked,
                "clean_count": verification_result.clean_count,
                "leak_count": verification_result.leak_count,
                "methodology": verification_result.methodology,
                "verification_items": [
                    item.model_dump() for item in verification_result.items
                ]
            },
            "detailed_findings": safe_findings,
            "disclaimer": "This report is an automated privacy assessment and operational verification audit. It does not certify statutory regulatory compliance (e.g. GDPR, HIPAA, PCI-DSS) or guarantee absolute protection against targeted forensic recovery techniques."
        }
        return report

    @classmethod
    def generate_html_report(
        cls,
        json_report: Dict[str, Any]
    ) -> str:
        """Produce clean, readable HTML privacy report."""
        meta = json_report["report_metadata"]
        doc = json_report["document_summary"]
        summary = json_report["findings_summary"]
        verification = json_report["verification_audit"]
        alerts = json_report["metadata_and_hidden_content"]["alerts"]
        findings = json_report["detailed_findings"]

        status_badge = (
            '<span style="background-color: #def7ec; color: #03543f; padding: 4px 12px; border-radius: 9999px; font-weight: 600;">VERIFIED CLEAN</span>'
            if verification["verified_clean"]
            else '<span style="background-color: #fde8e8; color: #9b1c1c; padding: 4px 12px; border-radius: 9999px; font-weight: 600;">LEAK DETECTED</span>'
        )

        rows = ""
        for f in findings:
            status = '<span style="color:#03543f;font-weight:600;">Redacted</span>' if f["was_redacted"] else '<span style="color:#777;">Ignored</span>'
            sev_color = "#e02424" if f["severity"] == "Critical" else ("#c27803" if f["severity"] == "High" else "#1c64f2")
            rows += f"""
            <tr>
                <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">{f['finding_id']}</td>
                <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;"><strong>{f['category']}</strong></td>
                <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">{f['location']}</td>
                <td style="padding: 10px; border-bottom: 1px solid #e5e7eb; font-family: monospace; background:#f9fafb;">{f['masked_preview']}</td>
                <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;"><span style="color: {sev_color}; font-weight: bold;">{f['severity']}</span></td>
                <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">{status}</td>
            </tr>
            """

        alerts_html = ""
        if alerts:
            for a in alerts:
                alerts_html += f"""
                <div style="background-color: #fff8f1; border-left: 4px solid #f97316; padding: 12px; margin-bottom: 8px; border-radius: 4px;">
                    <div style="font-weight: bold; color: #c2410c;">[{a['severity'].upper()}] {a['title']}</div>
                    <div style="font-size: 13px; color: #431407; margin-top: 4px;">{a['description']}</div>
                </div>
                """
        else:
            alerts_html = "<p style='color: #6b7280; font-size: 14px;'>No hidden metadata leaks or unsafe annotations were discovered.</p>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Privacy Report - {doc['file_name']}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f9fafb; color: #111827; margin: 0; padding: 30px; }}
        .card {{ max-width: 900px; margin: 0 auto; background: #ffffff; border-radius: 16px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); padding: 32px; border: 1px solid #e5e7eb; }}
        .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #f3f4f6; padding-bottom: 20px; margin-bottom: 24px; }}
        h1 {{ margin: 0; font-size: 24px; color: #111827; }}
        .meta-pill {{ font-size: 12px; color: #6b7280; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 28px; }}
        .stat-box {{ background: #f3f4f6; padding: 16px; border-radius: 8px; text-align: center; }}
        .stat-box .num {{ font-size: 26px; font-weight: bold; color: #2563eb; }}
        .stat-box .label {{ font-size: 12px; color: #4b5563; text-transform: uppercase; margin-top: 4px; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 12px; }}
        th {{ text-align: left; padding: 10px; background: #f9fafb; border-bottom: 2px solid #e5e7eb; color: #374151; }}
        .disclaimer {{ margin-top: 32px; padding: 16px; background: #f9fafb; border-radius: 8px; font-size: 12px; color: #6b7280; border: 1px solid #e5e7eb; }}
    </style>
</head>
<body>
    <div class="card">
        <div class="header">
            <div>
                <h1>Redacto AI Privacy & Redaction Audit</h1>
                <div class="meta-pill">Report ID: {meta['report_id']} | Generated: {meta['generated_at']}</div>
            </div>
            <div>
                {status_badge}
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-box">
                <div class="num">{doc['file_type']}</div>
                <div class="label">Document Format</div>
            </div>
            <div class="stat-box">
                <div class="num">{summary['total_findings_detected']}</div>
                <div class="label">Total Detected</div>
            </div>
            <div class="stat-box">
                <div class="num">{summary['total_findings_redacted']}</div>
                <div class="label">Redacted & Sanitized</div>
            </div>
            <div class="stat-box">
                <div class="num">{verification['clean_count']}/{verification['total_checked']}</div>
                <div class="label">Verified Clean</div>
            </div>
        </div>

        <h3 style="margin-top: 24px; font-size: 16px; color: #1f2937;">Metadata & Hidden Content Inspection</h3>
        {alerts_html}

        <h3 style="margin-top: 24px; font-size: 16px; color: #1f2937;">Findings & Redaction Inventory</h3>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Category</th>
                    <th>Location</th>
                    <th>Masked Value</th>
                    <th>Risk</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                {rows if rows else '<tr><td colspan="6" style="padding: 16px; text-align: center; color: #6b7280;">No sensitive entities detected in document.</td></tr>'}
            </tbody>
        </table>

        <div class="disclaimer">
            <strong>Audit Disclaimer:</strong> {json_report['disclaimer']}
        </div>
    </div>
</body>
</html>
"""
