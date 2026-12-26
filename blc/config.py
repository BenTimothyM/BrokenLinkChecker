# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Static configuration: defaults, tag rules and risk weights."""

# --- network defaults (deliberately gentle) -------------------------------
DEFAULT_TIMEOUT = 10.0        # seconds, per request
DEFAULT_DELAY = 0.5           # seconds between targets
DEFAULT_REQ_DELAY = 0.25      # seconds between link checks
MAX_LINKS_PER_TARGET = 500    # hard cap so huge pages stay civil

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

# --- risk vocabulary ------------------------------------------------------
RISK_CRITICAL = "CRITICAL"
RISK_HIGH = "HIGH"
RISK_MEDIUM_HIGH = "MEDIUM-HIGH"
RISK_MEDIUM = "MEDIUM"
RISK_LOW = "LOW"

RISK_WEIGHTS = {
    RISK_CRITICAL: 5,
    RISK_HIGH: 4,
    RISK_MEDIUM_HIGH: 3,
    RISK_MEDIUM: 2,
    RISK_LOW: 1,
}

# severity buckets accepted by report filtering and the final summary
REPORT_SEVERITIES = (RISK_CRITICAL, RISK_HIGH, RISK_MEDIUM, RISK_LOW)

# social media link validation defaults
SOCIAL_RISK = RISK_LOW
SOCIAL_TIMEOUT = 10.0
SOCIAL_SCAN_LIMIT = 50   # cap unique social profiles checked per target

# --- tag/attribute extraction map ----------------------------------------
ATTR_KEYS = ("src", "href", "action", "data", "srcset")

TAG_RULES = {
    ("script", "src"): RISK_CRITICAL,   # JS hijack == stored XSS
    ("iframe", "src"): RISK_HIGH,       # phishing / clickjacking
    ("link", "href"): RISK_HIGH,        # CSS / resource hijack
    ("form", "action"): RISK_HIGH,      # data exfiltration
    ("object", "data"): RISK_MEDIUM_HIGH,
    ("embed", "src"): RISK_MEDIUM_HIGH,
    ("img", "src"): RISK_MEDIUM,
    ("source", "src"): RISK_MEDIUM,
    ("a", "href"): RISK_LOW,
}

# <link rel> values that elevate a stylesheet/resource link to HIGH
LINK_REL_HIGH_RISK = {
    "stylesheet",
    "preload",
    "prefetch",
    "icon",
    "shortcut icon",
    "apple-touch-icon",
    "manifest",
    "modulepreload",
}

# schemes that are not fetchable over HTTP
SKIP_SCHEMES = {
    "mailto",
    "tel",
    "sms",
    "javascript",
    "data",
    "blob",
    "about",
    "ftp",
    "chrome",
    "file",
}

# status codes considered hard-broken
BROKEN_STATUS = {404, 410}

# status codes where HEAD is refused and GET must be used instead
HEAD_FALLBACK_STATUS = {405, 501}

BANNER = """============================================================
                BrokenLinkChecker (BLC)
============================================================
Developed by Ben Timothy
GitHub    : https://github.com/BenTimothyM
Portfolio : https://nneb.is-a.dev
------------------------------------------------------------
"""
