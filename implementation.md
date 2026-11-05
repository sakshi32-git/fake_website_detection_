# Project Enhancement: Privacy & Security Assistant for Redacto AI Alignment

## 1. Project Context

I have an existing Fake Website Detection web application. The current project uses HTML, CSS, JavaScript, Tailwind CSS, and the Google Gemini API.

Existing functionality includes:
- Website URL analysis using Gemini.
- Screenshot-based website analysis using Gemini.
- Displaying a verdict and explanation.
- Browser-based text-to-speech.
- A basic login/guest access interface.

The current Gemini integration is implemented in frontend JavaScript. I want to improve the project for a Data Security Software / Software Development Engineer role at Redacto AI.

Redacto AI focuses on privacy protection, document intelligence, sensitive information detection, metadata cleaning, safe redaction, and preventing accidental information leaks.

## 2. First: Inspect the Existing Codebase

Before changing anything:

1. Examine the complete project directory and identify the existing frontend, API integration, configuration, and entry points.
2. Identify how URL analysis, screenshot analysis, login, and results currently work.
3. Check existing dependencies and project configuration.
4. Identify security issues, especially the exposed Gemini API key.
5. Create a concise implementation plan.
6. Preserve the existing functionality and user interface wherever practical.

Do not replace the project with a completely new application. Do not assume that the project uses React if the existing code uses plain HTML, CSS, and JavaScript.

## 3. Target Architecture

Implement the following architecture:

Frontend:
- Existing web interface.
- Website Risk Analysis page.
- Document Privacy Scanner page.
- File upload, findings review, redaction, and report download interfaces.

Backend:
- Python and FastAPI.
- Request validation and error handling.
- Secure server-side Gemini integration.
- Separate service modules for document parsing, detection, redaction, verification, and reporting.

Document processing pipeline:

File Upload
→ File Validation
→ Local Document Parsing
→ Sensitive Information Detection
→ Hidden Content and Metadata Inspection
→ Findings Returned for User Review
→ User-Approved Redaction
→ Generate Sanitized Copy
→ Verify Targeted Content Removal
→ Generate Privacy Report.

Keep website risk analysis as a separate module so the existing functionality remains operational.

## 4. Feature A: Secure Backend Integration

Create a FastAPI backend if the project does not already have one.

Requirements:
- Move Gemini API calls from frontend JavaScript to the backend.
- Store GEMINI_API_KEY in a .env file and read it through environment variables.
- Add a .env.example containing placeholder values only.
- Ensure secrets and uploaded confidential documents are not committed to Git.
- Add file-size limits, request validation, sensible timeouts, and clear error responses.
- Configure CORS for the intended frontend origin.
- Never expose API keys in frontend JavaScript or API responses.
- Preserve existing URL and screenshot analysis functionality.
- Keep Gemini optional for the document privacy workflow.

Do not claim that the application is offline-first simply because it has a FastAPI backend.

## 5. Feature B: Document Privacy Scanner

Support these formats initially:
- TXT
- DOCX
- PDF

Use appropriate Python libraries, such as python-docx and PyMuPDF, after checking project compatibility.

Implement local detection of:
- Email addresses.
- Phone numbers.
- Common account and identification number patterns.
- API keys and recognizable secret tokens.
- User-configurable sensitive keywords.

Use regex, format validation, and contextual checks where appropriate. Avoid claiming that arbitrary identifiers are valid or confidential without sufficient evidence.

Each finding should include:
- Finding ID.
- Category.
- Location in the document where available.
- A short, safely masked preview.
- Severity or risk level.
- Recommended action.

Avoid storing full sensitive values in logs.

## 6. Feature C: Metadata and Hidden-Content Inspection

Inspect supported file structures for:
- Document author and metadata fields.
- DOCX comments and tracked changes where reliably supported.
- Hidden text or document elements where detectable.
- PDF metadata and extractable text.
- Potentially unsafe PDF redaction, such as text that remains extractable beneath a visual black rectangle.

Report unsupported checks honestly. Do not claim to inspect hidden content that the chosen parser cannot access.

For the initial version, implement reliable checks for TXT, DOCX, and PDF before adding Excel and PowerPoint.

## 7. Feature D: Genuine Redaction

Implement user-reviewed redaction.

Requirements:
- Show detected findings before modifying a file.
- Let users select which findings to redact.
- Preserve the original uploaded file.
- Generate a separate sanitized output.
- Use format-specific redaction methods.
- For PDFs, remove the underlying targeted content, not merely draw black rectangles over text.
- For DOCX, remove selected content from the document structure and handle relevant comments or tracked changes where supported.
- For TXT, replace selected text with [REDACTED].
- Avoid logging or retaining original sensitive content unnecessarily.

After redaction, independently reopen and inspect the output to verify that targeted text is no longer extractable through the supported extraction method.

Do not claim that verification proves all possible information recovery is impossible.

If a format cannot be safely redacted, explain the limitation and do not generate a misleadingly labelled sanitized file.

## 8. Feature E: Privacy Report

Generate a downloadable JSON report and, if practical, a simple HTML report.

Include:
- File type and non-sensitive file identifier.
- Number of findings by category.
- Number of findings selected for redaction.
- Actions performed.
- Verification results.
- Timestamp.
- Processing errors or unsupported checks.

Do not include raw passwords, API keys, account numbers, or other sensitive values in the report.

Do not claim regulatory compliance or guaranteed security based solely on the report.

## 9. User Interface

Integrate the new features into the existing interface without unnecessarily changing its design.

Add:
- Navigation between Website Risk Analysis and Document Privacy Scanner.
- A drag-and-drop or file-selection area.
- File type and size validation messages.
- A scan progress indicator.
- A findings table with masked previews and selectable findings.
- A Redact Selected action.
- A Download Sanitized File action.
- A Download Privacy Report action.
- Clear success, warning, and error messages.

Make the interface responsive, accessible, and consistent with the existing visual style.

## 10. Privacy and Offline-First Behavior

Document parsing, rule-based detection, redaction, verification, and report generation should work without an external AI API.

For the initial version:
- Process documents locally on the backend.
- Use temporary storage only when necessary.
- Delete temporary uploaded files after processing.
- Avoid retaining document contents or sensitive values in logs.
- Keep Gemini analysis optional.
- Clearly indicate when a feature requires internet access.

Document the actual local-processing boundaries. Do not claim that all processing is offline if any enabled feature sends information externally.

## 11. Testing

Create tests for:
- Sensitive information detection.
- False-positive handling where practical.
- Malformed and oversized file uploads.
- TXT, DOCX, and PDF parsing.
- Redaction of selected content.
- Verification that targeted content is no longer extractable.
- Metadata checks.
- Temporary-file cleanup.
- API error handling.
- Existing website URL and screenshot analysis.

Use synthetic test documents containing fake information only.

Never use real passwords, API keys, personal identification numbers, or confidential documents in tests.

## 12. Implementation Rules

- Work incrementally within the existing repository.
- Do not delete or overwrite working features without a clear reason.
- Reuse existing code where practical.
- Use modular, readable Python code with type hints where appropriate.
- Add requirements or dependency changes explicitly.
- Do not hardcode API keys or credentials.
- Do not silently swallow exceptions.
- Do not claim a feature works until it has been tested.
- If a feature is too risky or complex to implement safely, explain the limitation rather than creating a superficial implementation.
- Run the available tests and fix regressions before finishing.

## 13. Expected Deliverables

At completion, provide:

1. The updated project code.
2. A clear directory structure.
3. A list of added and modified files.
4. Exact commands to install dependencies and start the backend and frontend.
5. A .env.example file with no real secrets.
6. Instructions for testing each feature.
7. Test results and any known limitations.
8. An updated README describing the architecture, API endpoints, privacy boundaries, and setup.
9. An architecture diagram in Mermaid format.
10. A short summary explaining how the improvements align with a privacy-focused data security software product.

Start by inspecting the existing repository and presenting your implementation plan. Then implement the changes in stages, testing each stage while preserving the existing website detection functionality.