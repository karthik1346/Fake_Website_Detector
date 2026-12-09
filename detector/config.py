"""Single place for every tunable value in the detector.

Change weights / thresholds here — nothing else needs to be edited.
"""
from pathlib import Path

# ---------------------------------------------------------------- paths
BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "fake_website_model.pkl"

# ---------------------------------------------------------------- features
# Order matters: must match the column order used in train_model.py
FEATURE_COLUMNS = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "HTTPS_token",
]

# URL_Length thresholds (UCI convention): <54 legit, 54-75 suspicious, >75 phishing
URL_LEN_LEGIT_MAX = 54
URL_LEN_SUSPICIOUS_MAX = 75

# Known URL-shortening services
SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "bl.ink", "lnkd.in",
    "rebrand.ly", "s.id", "v.gd", "qr.ae", "adf.ly", "bit.do", "t.ly",
}

# Two-part public suffixes treated as a single TLD when counting sub-domains
TWO_PART_SUFFIXES = {
    "ac.in", "co.in", "gov.in", "edu.in", "net.in", "org.in", "res.in", "nic.in",
    "co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "edu.au", "gov.au", "net.au",
    "co.jp", "ac.jp", "co.nz", "ac.nz", "com.br", "co.za", "ac.za", "com.sg",
    "edu.sg", "com.my", "edu.my", "com.cn", "edu.cn", "co.kr", "ac.kr", "com.tr",
    "com.mx", "com.ar", "co.id", "ac.id", "com.pk", "edu.pk", "com.bd", "edu.bd",
    "com.np", "edu.np", "ac.lk", "com.hk", "edu.hk",
}

# ---------------------------------------------------------------- rule engine
# Contribution of each rule to the rule score (0-100 scale, capped at 100)
RULE_WEIGHTS = {
    "ip_host": 30,
    "at_symbol": 25,
    "hyphen_domain": 15,
    "excessive_subdomains": 15,
    "http_unencrypted": 10,
    "url_shortener": 20,
    "double_slash_redirect": 15,
    "suspicious_keyword": 10,   # per keyword matched
}
MAX_KEYWORD_CONTRIBUTION = 30   # cap for keyword rule (3+ keywords)
EXCESSIVE_SUBDOMAIN_LEVELS = 2  # more than this many sub-domain levels is flagged

# High-risk keyword watchlist
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "account", "secure", "password",
    "bank", "payment", "billing", "authenticate", "wallet",
]

# ---------------------------------------------------------------- hybrid scoring
ML_WEIGHT = 0.70
RULE_WEIGHT = 0.30

# Override thresholds: (condition name, minimum score forced)
OVERRIDES = {
    "ip_host_and_keyword": 85.0,
    "at_symbol": 85.0,
    "hyphen_and_keyword": 80.0,
    "shortener_and_keyword": 60.0,
}

# Final classification boundary
PHISHING_THRESHOLD = 50.0

VERDICT_PHISHING = "Potentially Fake / Phishing"
VERDICT_LEGIT = "Likely Legitimate"
