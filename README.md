# Redacto AI Security Suite: Privacy Engine & Website Risk Detector

An enterprise-grade Data Security application combining **Local-First Document Privacy Protection & Genuine Redaction** with **Server-Secured AI Website Risk Analysis**, engineered to align with Redacto AI's mission of safeguarding sensitive enterprise information.

---

## 1. Overview & Redacto AI Alignment

Modern data security requires strict control over how sensitive documents are shared and processed. Traditional solutions frequently suffer from two critical vulnerabilities:
1. **Exposed Credentials / Leaky Frontends:** Directly calling LLM APIs from client-side JavaScript, exposing master API keys.
2. **Superficial "Visual" Redaction:** Drawing black rectangles over sensitive text in PDFs or word processors without removing the underlying characters from the document stream, allowing trivial extraction by attackers.

This project addresses these challenges with a unified privacy suite:
- **Zero Client-Side Secret Leakage:** All external AI interactions are proxied through an authenticated, rate-limited FastAPI backend.
- **Local-First Privacy Processing:** Document parsing, rule-based sensitive detection, metadata extraction, destructive redaction, and verification execute entirely on the local backend without transmitting document data to third-party AI APIs.
- **True Destructive Redaction:** Destroys underlying font glyphs and character streams in PDFs (via PyMuPDF stream redactions), scrubs revision markups and comments from DOCX XML packages, and replaces tokens in TXT.
- **Independent Post-Redaction Verification:** Re-opens and independently audits the sanitized file before allowing user distribution.

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph Client ["Client Browser (Tailwind UI)"]
        UI_Web["🌐 Website Risk Analysis<br/>(Screenshot / URL)"]
        UI_Doc["📄 Document Privacy Scanner<br/>(TXT / DOCX / PDF)"]
        UI_Audit["📊 Findings Review &<br/>Audit Reports (JSON/HTML)"]
    end

    subgraph Backend ["FastAPI Backend (Local Security Boundary)"]
        API_Gateway["FastAPI Gateway<br/>(CORS, File Size Limits, Validation)"]
        
        subgraph DocPipeline ["Local-First Document Engine (Offline)"]
            DocParser["Document Parser<br/>(PyMuPDF / python-docx / txt)"]
            Detector["Sensitive Entity Detector<br/>(Email, Phone, CC/Luhn, IDs, API Keys)"]
            MetaInspector["Metadata & Hidden Content Inspector<br/>(Comments, Tracked Changes, Pseudo-Redactions)"]
            Redactor["Genuine Redactor<br/>(Destructive Vector Stream Removal)"]
            Verifier["Independent Verifier<br/>(Secondary Parse & Extraction Audit)"]
            Reporter["Privacy Auditor<br/>(Safe Masked JSON & HTML Reports)"]
        end

        subgraph WebModule ["Website Risk Service"]
            ServerGemini["Server-Secured Gemini Proxy<br/>(Loaded from .env)"]
        end
    end

    subgraph External ["External Cloud"]
        GeminiAPI["Google Gemini AI API<br/>(Optional / Website Analysis Only)"]
    end

    UI_Web -->|POST /api/analyze-website| API_Gateway
    UI_Doc -->|POST /api/documents/scan| API_Gateway
    UI_Audit -->|POST /api/documents/redact| API_Gateway

    API_Gateway --> ServerGemini
    ServerGemini -->|Server-to-Server Only| GeminiAPI

    API_Gateway --> DocParser
    DocParser --> Detector
    DocParser --> MetaInspector
    Detector --> UI_Audit
    MetaInspector --> UI_Audit

    UI_Audit -->|Approved Finding IDs| Redactor
    Redactor --> Verifier
    Verifier --> Reporter
    Reporter -->|Sanitized Copy + Reports| Client
```

---

## 3. Privacy Boundaries & Offline Capabilities

| Pipeline Component | Execution Boundary | Internet / AI Required? | Sensitive Data Handling |
| :--- | :--- | :--- | :--- |
| **Document Parsing** | Local Backend | ❌ No (100% Offline) | Memory buffers and temporary sandboxed session |
| **Entity Detection** | Local Backend | ❌ No (Regex + Formats) | Luhn check; raw values never logged |
| **Metadata Inspection** | Local Backend | ❌ No (Local XML/PDF) | Alerts on author, comments, tracked changes |
| **Document Redaction** | Local Backend | ❌ No (PyMuPDF / docx) | Destroys character streams in memory/file |
| **Verification Audit** | Local Backend | ❌ No (Independent) | Asserts targeted strings are non-extractable |
| **Privacy Reports** | Local Backend | ❌ No | Exposes masked previews only (no raw secrets) |
| **Website Risk Analysis** | Server Proxy | ✅ Yes (Gemini API) | Server-side only; API key hidden from client |

---

## 4. Features Detailed

### Feature A: Secure Backend Integration
- Relocated Gemini API invocation from browser JavaScript to a hardened FastAPI endpoint (`/api/analyze-website`).
- Secrets stored in `.env` and loaded via `python-dotenv`.
- Added file size ceiling (`15MB`), request input validation, and sensible timeouts (30s).
- Full preservation of original screenshot and URL phishing analysis, along with browser text-to-speech.

### Feature B: Document Privacy Scanner
- High-fidelity parsing for **TXT**, **DOCX**, and **PDF**.
- Local entity detection covering:
  - **Email Addresses**
  - **Phone Numbers** (International & domestic delimiters)
  - **Payment Cards** (Filtered through Luhn algorithm to prevent false positives)
  - **Government Identifiers** (SSN, Indian PAN, Aadhaar)
  - **Developer Tokens & Secrets** (Google Gemini Keys, AWS Access Keys, GitHub Tokens, Private Keys)
  - **User-Defined Sensitive Keywords** (e.g. project codenames, client names)
- Every finding includes: ID, Category, Location, Safely Masked Preview, Risk Level, and Actionable Guidance.

### Feature C: Metadata & Hidden-Content Inspection
- **Author & Software Leaks:** Detects author identity and creator software in PDF and DOCX properties.
- **Reviewer Comments:** Unpacks DOCX package to detect unstripped comments (`word/comments.xml`).
- **Tracked Changes:** Detects unaccepted insertions (`w:ins`) and deletions (`w:del`).
- **Visual-Only Redaction Detection:** Flags dangerous PDFs where black boxes or annotations cover extractable text without stream-level removal.

### Feature D: Genuine Redaction
- **PDF Redaction:** Employs PyMuPDF's `add_redact_annot()` and `apply_redactions()` to physically eradicate text bytes, font glyphs, and character streams from vector dictionaries—not merely drawing an overlay.
- **DOCX Redaction:** Safely replaces runs across paragraphs, tables, and headers while stripping comments and core metadata properties.
- **TXT Redaction:** Replaces target tokens with `[REDACTED]`.

### Feature E: Independent Verification & Privacy Reports
- Re-opens the generated sanitized document with an independent parser to confirm that 100% of targeted strings are non-extractable.
- Generates downloadable audit logs in **JSON** and styled **HTML**.
- Raw secrets are systematically omitted from reports.

### Feature F: Trained XGBoost Phishing Detection Engine
- **Pretrained Classifier:** Integrates the trained `xgboost_phishing_model.joblib` trained on the **LegitPhish** dataset.
- **Evaluation Metrics:** Achieved **99.94% test accuracy** and **0.999998 ROC-AUC** across 19,127 test instances using GroupShuffleSplit.
- **Empirically Verified Label Semantics:**
  - `0` → **Phishing** (`Likely Fake`)
  - `1` → **Legitimate** (`Likely Real`)
- **16-Dimensional Feature Extractor (`url_feature_extractor.py`):**
  1. `url_length`: Total character length of URL.
  2. `has_ip_address`: Binary flag for raw IPv4 hostnames.
  3. `dot_count`: Count of dots in hostname.
  4. `https_flag`: Binary flag for HTTPS protocol.
  5. `url_entropy`: Shannon character entropy of URL string.
  6. `token_count`: Structural path/delimiter token count.
  7. `subdomain_count`: Number of subdomain prefixes.
  8. `query_param_count`: Number of URL query parameters.
  9. `tld_length`: Top-Level Domain string length.
  10. `path_length`: Length of the URL path string.
  11. `has_hyphen_in_domain`: Binary flag for hyphens in registrable domain.
  12. `number_of_digits`: Count of numerical digits in URL.
  13. `tld_popularity`: Binary flag for high-volume global TLDs.
  14. `suspicious_file_extension`: Binary flag for risky scripts/executables (`.php`, `.exe`, `.zip`, etc.).
  15. `domain_name_length`: Length of the base registrable domain.
  16. `percentage_numeric_chars`: Proportion of numeric characters in URL.
- **Interactive UI Feedback:** Displays confidence gauge bar, legitimate vs. phishing probability split, and an expandable 16-attribute feature viewer in the web UI.

---

## 5. Directory Structure

```
fake_website_detection_-master/
├── backend/
│   ├── __init__.py
│   ├── config.py                 # Configuration and environment variables
│   ├── main.py                   # FastAPI application and route handlers
│   └── services/
│       ├── __init__.py
│       ├── document_parser.py    # Parsers for TXT, DOCX, PDF
│       ├── detector.py           # PII and token detection engine
│       ├── metadata_inspector.py # Hidden content and metadata inspector
│       ├── redactor.py           # Format-specific true stream redactor
│       ├── verifier.py           # Post-redaction independent auditor
│       ├── reporter.py           # JSON and HTML privacy report generators
│       └── website_analyzer.py   # Server-side Gemini API proxy
├── tests/
│   ├── __init__.py
│   ├── test_detector.py          # Entity patterns, Luhn validation, masking
│   ├── test_metadata_inspector.py# Author, comments, unsafe overlay tests
│   ├── test_parser_and_redaction.py # TXT, DOCX, PDF redaction & verification
│   └── test_api_endpoints.py     # FastAPI endpoints, limits, error handling
├── temp_uploads/                 # Ephemeral session directories (gitignored)
├── detector.html                 # Website Risk Analysis interface (secured)
├── privacy_scanner.html          # Document Privacy Scanner & Redactor UI
├── login.html                    # Authentication and Guest access portal
├── style.css                     # Custom styles and transition utilities
├── run_server.py                 # Quick-start server runner
├── requirements.txt              # Production and test dependencies
├── .env.example                  # Template configuration without secrets
├── .env                          # Local secrets configuration (gitignored)
├── .gitignore                    # Ensures secrets and documents are not committed
└── README.md                     # Comprehensive architecture and operations guide
```

---

## 6. Installation & Quick Start

### Step 1: Install Dependencies
Ensure Python 3.10+ is installed, then install requirements:
```bash
pip install -r requirements.txt
```

### Step 2: Configure Environment
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
*(Optional)* Add your Google Gemini API key if you want live Website Risk Analysis. (The Document Privacy Scanner functions 100% offline without any API key).

### Step 3: Run the Application
Launch the server using the runner script:
```bash
python run_server.py
```
Or directly via Uvicorn:
```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

### Step 4: Open in Browser
- **Document Privacy Scanner:** [http://127.0.0.1:8000/privacy_scanner.html](http://127.0.0.1:8000/privacy_scanner.html)
- **Website Risk Detector:** [http://127.0.0.1:8000/detector.html](http://127.0.0.1:8000/detector.html)
- **Login / Guest Portal:** [http://127.0.0.1:8000/login.html](http://127.0.0.1:8000/login.html)
- **Interactive API Documentation:** [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

---

## 7. API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check, capability matrix, and offline status |
| `POST` | `/api/analyze-website` | Server-secured Gemini analysis for URL string or screenshot |
| `POST` | `/api/documents/scan` | Multipart document upload; local parsing, PII scan & metadata inspection |
| `POST` | `/api/documents/redact` | Execute genuine redaction for selected finding IDs, verify output |
| `GET` | `/api/documents/download/sanitized/{id}` | Download sanitized TXT, DOCX, or PDF |
| `GET` | `/api/documents/download/report/json/{id}` | Download machine-readable privacy audit JSON |
| `GET` | `/api/documents/download/report/html/{id}` | View/download human-readable privacy audit HTML |
| `DELETE` | `/api/documents/{id}` | Purge temporary session files from disk |

---

## 8. Automated Testing

All tests use synthetic, non-confidential mock data and run via PyTest:

```bash
python -m pytest tests/ -v
```

### Test Suite Summary:
- **`test_detector.py`**: Validates Luhn checksum for payment cards, false-positive filtering, email/phone regex, API key patterns (Gemini/AWS/GitHub), custom keywords, and safe preview masking.
- **`test_metadata_inspector.py`**: Tests author detection in DOCX, comment extraction, and PDF visual black box detection (unsafe overlays covering extractable text).
- **`test_parser_and_redaction.py`**: Validates TXT, DOCX, and PDF parsing, genuine destructive stream redaction, and independent secondary verification.
- **`test_api_endpoints.py`**: Validates health check, oversized file rejection (HTTP 413), unsupported file formats (HTTP 400), full scan-redact-download lifecycle, and input validation.

---

## 9. Known Limitations & Future Roadmap

1. **Scanned Images inside PDFs (OCR):** The current engine targets programmatic text streams and character glyphs. Bitmapped image scans without OCR layers require optical character recognition before text extraction.
2. **Complex Password-Protected Files:** Encrypted documents require decryption credentials before local stream analysis can take place.
3. **Forensic Recovery Boundaries:** While destructive stream redaction guarantees standard extraction tools cannot extract the targeted content, verification does not assert mathematical impossibility against low-level disk sector artifacts.

