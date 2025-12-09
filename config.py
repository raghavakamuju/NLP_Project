"""
Configuration settings for NIST NVD Information Extraction System
"""
import os
from dotenv import load_dotenv

load_dotenv()

# NIST NVD API Configuration
NIST_NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NIST_API_KEY = os.getenv("NIST_API_KEY", None)  # Optional, increases rate limit

# Rate Limiting (without API key: 5 requests/30 seconds, with key: 50 requests/30 seconds)
RATE_LIMIT_CALLS = 50 if NIST_API_KEY else 5
RATE_LIMIT_PERIOD = 30  # seconds

# NLP Model Configuration
SPACY_MODEL = "en_core_web_sm"  # Can upgrade to en_core_web_trf for better accuracy
TRANSFORMER_MODEL = "bert-base-uncased"

# Information Extraction Patterns
ATTACK_VECTOR_KEYWORDS = [
    "network", "local", "adjacent", "physical",
    "remote", "authenticated", "unauthenticated"
]

ENVIRONMENT_KEYWORDS = [
    "windows", "linux", "macos", "mac os", "unix", "android", "ios",
    "ubuntu", "debian", "centos", "red hat", "fedora", "freebsd",
    "server", "client", "desktop", "mobile", "embedded", "iot",
    "cloud", "aws", "azure", "gcp", "kubernetes", "docker",
    "web server", "database", "apache", "nginx", "iis"
]

PREREQUISITE_INDICATORS = [
    "requires", "prerequisite", "must have", "needs", "depends on",
    "authenticated", "authentication required", "user interaction",
    "local access", "physical access", "network access",
    "prior to", "before", "in order to"
]

OUTPUT_INDICATORS = [
    "allows", "enables", "results in", "leads to", "causes",
    "execute", "execution", "remote code execution", "rce",
    "denial of service", "dos", "information disclosure",
    "privilege escalation", "data breach", "unauthorized access",
    "memory corruption", "buffer overflow", "injection"
]

# CVSS Metrics Mapping
CVSS_ATTACK_VECTORS = {
    "N": "Network",
    "A": "Adjacent Network", 
    "L": "Local",
    "P": "Physical"
}

CVSS_ATTACK_COMPLEXITY = {
    "L": "Low",
    "H": "High"
}

CVSS_PRIVILEGES_REQUIRED = {
    "N": "None",
    "L": "Low",
    "H": "High"
}

CVSS_USER_INTERACTION = {
    "N": "None",
    "R": "Required"
}

CVSS_IMPACT = {
    "N": "None",
    "L": "Low",
    "H": "High"
}

# Output Configuration
OUTPUT_DIR = "output"
CACHE_DIR = "cache"

