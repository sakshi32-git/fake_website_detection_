"""
URL Feature Extractor for the LegitPhish XGBoost Phishing Detection Model.

Feature column order (must match training exactly):
  0:  url_length
  1:  has_ip_address
  2:  dot_count
  3:  https_flag
  4:  url_entropy
  5:  token_count
  6:  subdomain_count
  7:  query_param_count
  8:  tld_length
  9:  path_length
  10: has_hyphen_in_domain
  11: number_of_digits
  12: tld_popularity
  13: suspicious_file_extension
  14: domain_name_length
  15: percentage_numeric_chars

Label meanings (LegitPhish dataset):
  0 = Phishing
  1 = Legitimate
"""

import math
import re
from typing import List, Dict, Any
from urllib.parse import urlparse


# TLDs with high global registration volume – used for tld_popularity
POPULAR_TLDS: set = {
    'com', 'net', 'org', 'edu', 'gov', 'co', 'io', 'info', 'biz',
    'uk', 'de', 'fr', 'ca', 'au', 'us', 'in', 'jp', 'cn', 'br', 'ru',
    'it', 'es', 'nl', 'pl', 'se', 'no', 'dk', 'fi', 'pt', 'nz', 'mx',
    'ar', 'cl', 'sg', 'hk', 'tw', 'kr', 'th', 'vn', 'my', 'ph', 'id',
    'pk', 'lk', 'bd', 'ng', 'za', 'eg', 'ma', 'ke', 'gh', 'tz', 'ug',
}

# File extensions commonly abused in phishing attacks or malware delivery
SUSPICIOUS_EXTENSIONS: set = {
    '.exe', '.zip', '.rar', '.php', '.bat', '.sh',
    '.dll', '.bin', '.vbs', '.ps1', '.cmd', '.msi', '.scr', '.pif',
}

# Feature column names in model training order
FEATURE_COLUMNS: List[str] = [
    "url_length",
    "has_ip_address",
    "dot_count",
    "https_flag",
    "url_entropy",
    "token_count",
    "subdomain_count",
    "query_param_count",
    "tld_length",
    "path_length",
    "has_hyphen_in_domain",
    "number_of_digits",
    "tld_popularity",
    "suspicious_file_extension",
    "domain_name_length",
    "percentage_numeric_chars",
]


def _character_entropy(s: str) -> float:
    """Shannon entropy of a string's characters."""
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in freq.values())


def extract_features(raw_url: str) -> List[float]:
    """
    Extract the 16-element feature vector for a given URL string.

    Parameters
    ----------
    raw_url : str
        Any URL string, with or without scheme prefix.

    Returns
    -------
    List[float]
        16 numeric features in the exact column order expected by the model.
    """
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    netloc: str = parsed.netloc or ""
    hostname: str = netloc.split(":")[0].lower()
    path: str = parsed.path or ""
    query: str = parsed.query or ""

    # --- Hostname decomposition ---
    parts = hostname.split(".")
    tld: str = parts[-1] if parts else ""
    base_domain: str = ".".join(parts[-2:]) if len(parts) >= 2 else hostname
    subdomain_parts = parts[:-2] if len(parts) > 2 else []

    # --- Individual features ---

    # 0. url_length — total length of the full URL string
    url_length: int = len(url)

    # 1. has_ip_address — 1 if hostname is a bare IPv4 address
    has_ip_address: int = int(
        bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))
    )

    # 2. dot_count — dots in the hostname portion (excludes scheme and path)
    dot_count: int = hostname.count(".")

    # 3. https_flag — 1 if scheme is HTTPS
    https_flag: int = int(parsed.scheme == "https")

    # 4. url_entropy — Shannon entropy of the full URL
    url_entropy: float = _character_entropy(url)

    # 5. token_count — count of non-empty segments after splitting on
    #    path / structural delimiters (matches LegitPhish tokenisation)
    tokens = re.split(r"[/.\-_@?=&:#+]", url)
    token_count: int = len([t for t in tokens if t])

    # 6. subdomain_count — parts before the registrable base domain
    subdomain_count: int = len(subdomain_parts)

    # 7. query_param_count — number of key=value parameters in the query
    if query:
        query_param_count: int = len(query.split("&"))
    else:
        query_param_count = 0

    # 8. tld_length — character length of the TLD
    tld_length: int = len(tld)

    # 9. path_length — length of the URL path component
    path_length: int = len(path)

    # 10. has_hyphen_in_domain — 1 if the registrable base domain contains a hyphen
    has_hyphen_in_domain: int = int("-" in base_domain)

    # 11. number_of_digits — digit count across the whole URL
    number_of_digits: int = sum(1 for ch in url if ch.isdigit())

    # 12. tld_popularity — 1 if TLD is in the high-volume popular set
    tld_popularity: int = int(tld.lower() in POPULAR_TLDS)

    # 13. suspicious_file_extension — 1 if the last path segment has a risky ext
    path_filename = path.split("/")[-1] if "/" in path else path
    if "." in path_filename:
        file_ext = "." + path_filename.rsplit(".", 1)[-1].lower()
    else:
        file_ext = ""
    suspicious_file_extension: int = int(file_ext in SUSPICIOUS_EXTENSIONS)

    # 14. domain_name_length — length of the registrable base domain (e.g. "google.com")
    domain_name_length: int = len(base_domain)

    # 15. percentage_numeric_chars — fraction of URL characters that are digits
    percentage_numeric_chars: float = (
        number_of_digits / url_length if url_length > 0 else 0.0
    )

    return [
        url_length,
        has_ip_address,
        dot_count,
        https_flag,
        url_entropy,
        token_count,
        subdomain_count,
        query_param_count,
        tld_length,
        path_length,
        has_hyphen_in_domain,
        number_of_digits,
        tld_popularity,
        suspicious_file_extension,
        domain_name_length,
        percentage_numeric_chars,
    ]


def feature_dict(raw_url: str) -> Dict[str, Any]:
    """Return features as a named dict for inspection / debugging."""
    values = extract_features(raw_url)
    return dict(zip(FEATURE_COLUMNS, values))

