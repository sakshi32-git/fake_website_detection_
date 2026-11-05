import json
import logging
from typing import Optional, Dict, Any
import requests
from backend.config import settings
from backend.services.phishing_predictor import PhishingPredictor

logger = logging.getLogger(__name__)

class WebsiteAnalyzer:
    MODEL_NAME = "gemini-2.5-flash"  # standard fast model, or fallback
    
    @classmethod
    def analyze_url(cls, url: str) -> Dict[str, Any]:
        # 1. Run local trained XGBoost ML model (LegitPhish dataset, 99.94% accuracy)
        ml_result = None
        try:
            predictor = PhishingPredictor.get_instance()
            ml_result = predictor.predict(url)
        except Exception as e:
            logger.error("XGBoost prediction failed: %s", e)

        # Build ML-based explanation and verdict
        if ml_result:
            is_phishing = ml_result["is_phishing"]
            verdict = "Likely Fake" if is_phishing else "Likely Real"
            confidence_pct = round(ml_result["confidence"] * 100, 2)
            risk = ml_result["risk_level"]
            feats = ml_result["features_used"]

            # Key suspicious indicators found
            signals = []
            if feats.get("has_ip_address"):
                signals.append("Uses raw IP address instead of domain")
            if not feats.get("https_flag"):
                signals.append("Missing HTTPS encryption (unsecured HTTP)")
            if feats.get("has_hyphen_in_domain"):
                signals.append("Hyphen present in domain name (common in spoofed brands)")
            if feats.get("subdomain_count", 0) > 1:
                signals.append(f"Excessive subdomains ({feats.get('subdomain_count')})")
            if not feats.get("tld_popularity"):
                signals.append(f"Uncommon / risky Top-Level Domain (.{feats.get('tld', '')})")
            if feats.get("suspicious_file_extension"):
                signals.append("Suspicious script / executable extension detected in URL path")
            if feats.get("url_entropy", 0) > 4.4:
                signals.append(f"High character entropy ({feats.get('url_entropy')}) indicating obfuscation")
            if feats.get("percentage_numeric_chars", 0) > 0.15:
                num_pct = round(feats.get("percentage_numeric_chars", 0) * 100, 1)
                signals.append(f"High numeric density ({num_pct}% digits)")

            signals_text = "\n• " + "\n• ".join(signals) if signals else "None detected (standard domain structure)"

            explanation_lines = [
                f"XGBoost Machine Learning Analysis (LegitPhish Dataset, 99.94% Test Accuracy):",
                f"• Verdict: {ml_result['label']} (Risk Level: {risk})",
                f"• Model Confidence: {confidence_pct}%",
                f"• Phishing Probability: {round(ml_result['phishing_prob'] * 100, 2)}% | Legit Probability: {round(ml_result['legit_prob'] * 100, 2)}%",
                f"",
                f"Observed URL Structural Risk Factors:{signals_text}",
                f"",
                f"Feature Overview: Length={feats.get('url_length')}, Host Dots={feats.get('dot_count')}, Tokens={feats.get('token_count')}, Domain={feats.get('domain_name_length')} chars."
            ]

            return {
                "verdict": verdict,
                "explanation": "\n".join(explanation_lines),
                "ml_details": ml_result
            }

        # Fallback to Gemini if ML was unavailable
        if not settings.GEMINI_API_KEY or settings.GEMINI_API_KEY.startswith("your_"):
            return {
                "verdict": "Likely Fake / Suspicious",
                "explanation": "URL analysis engine offline. Please ensure model dependencies are loaded."
            }

        return cls._call_gemini_url(url)

    @classmethod
    def _call_gemini_url(cls, url: str) -> Dict[str, str]:
        prompt = f"""Analyze this URL string for signs of a fake or phishing website. Do NOT try to visit the URL. Analyze the text string itself. Look for:
1.  **Typosquatting:** (e.g., 'go0gle.com', 'micros0ft.com')
2.  **Misleading Subdomains:** (e.g., 'login.microsoft.com.security-update.net')
3.  **Suspicious TLDs:** (e.g., .xyz, .top, .info, .biz)
4.  **Excessive Length or Obfuscation:** (e.g., using IP addresses or random characters)
Based on your analysis of the string, provide a short one-line verdict: 'Likely Real' or 'Likely Fake'. Then, in a new paragraph, provide a detailed explanation of your reasoning.
The URL to analyze is: {url}"""

        payload = {
            "contents": [{
                "parts": [{"text": prompt}]
            }]
        }
        return cls._call_gemini(payload)

    @classmethod
    def analyze_screenshot(cls, base64_image: str, mime_type: str = "image/jpeg") -> Dict[str, str]:
        if not settings.GEMINI_API_KEY or settings.GEMINI_API_KEY.startswith("your_"):
            return {
                "verdict": "Analysis Unavailable",
                "explanation": "Gemini API key is not configured on the server. Please set GEMINI_API_KEY in your server .env file."
            }

        prompt = "Analyze this website screenshot. Look for signs of a fake website, such as poor design, spelling errors, low-quality logos, unprofessional layout, and a non-HTTPS URL if visible. Based on your analysis, provide a short one-line verdict: 'Likely Real' or 'Likely Fake'. Then, in a new paragraph, provide a detailed explanation of your reasoning."

        payload = {
            "contents": [{
                "parts": [
                    {"text": prompt},
                    {"inlineData": {"mimeType": mime_type, "data": base64_image}}
                ]
            }]
        }

        return cls._call_gemini(payload)

    @classmethod
    def _call_gemini(cls, payload: Dict[str, Any]) -> Dict[str, str]:
        endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-09-2025:generateContent?key={settings.GEMINI_API_KEY}"
        
        try:
            resp = requests.post(
                endpoint,
                headers={"Content-Type": "application/json"},
                json=payload,
                timeout=30
            )

            if not resp.ok:
                err_text = ""
                try:
                    err_json = resp.json()
                    err_text = err_json.get("error", {}).get("message", resp.text)
                except Exception:
                    err_text = resp.text
                return {
                    "verdict": "API Error",
                    "explanation": f"Google Gemini API error ({resp.status_code}): {err_text}"
                }

            data = resp.json()
            prediction = ""
            candidates = data.get("candidates", [])
            if candidates:
                parts = candidates[0].get("content", {}).get("parts", [])
                if parts:
                    prediction = parts[0].get("text", "")

            if not prediction:
                return {
                    "verdict": "Analysis Failed",
                    "explanation": "No response text received from AI model."
                }

            # Split verdict and explanation
            lines = [l.strip() for l in prediction.strip().splitlines() if l.strip()]
            verdict = lines[0] if lines else "Analysis Complete"
            explanation = "\n\n".join(lines[1:]) if len(lines) > 1 else prediction

            return {
                "verdict": verdict,
                "explanation": explanation
            }
        except requests.exceptions.Timeout:
            return {
                "verdict": "Request Timeout",
                "explanation": "Gemini API request timed out after 30 seconds. Please try again."
            }
        except Exception as e:
            logger.error("Gemini API call failed", exc_info=True)
            return {
                "verdict": "Connection Error",
                "explanation": f"Failed to connect to AI analysis service: {str(e)}"
            }

