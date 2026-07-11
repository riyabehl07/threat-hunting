import os
from typing import Dict, Any
from dotenv import load_dotenv

# Load env file if it exists
load_dotenv()

# Server Config
HOST = "127.0.0.1"
PORT = int(os.getenv("PORT", 8003))
DEBUG = True

# API Keys & Secrets
# Standard Gemini environment variables (GEMINI_API_KEY, GOOGLE_API_KEY)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
FALLBACK_MODEL = "gemini-1.5-flash"  # Default fallback model

TENANTS = {
    "tenant-a": {
        "tenant_id": "tenant-a",
        "name": "Fintech Core Ltd.",
        "industry": "Financial Services",
        "critical_assets": ["10.0.0.2", "10.0.0.3"],  # e.g., Domain Controller & SWIFT Gateway
        "auto_mitigation_enabled": True,
        "ip_ranges": ["10.0.0.0/24"],
        "networks": {
            "core-router": "10.0.0.1",
            "domain-controller": "10.0.0.2",
            "swift-gateway": "10.0.0.3",
            "admin-workstation": "10.0.0.4",
            "compromised-host": "10.0.0.5",
            "hr-server": "10.0.0.12",
            "accounting-database": "10.0.0.20",
            "guest-wifi-gateway": "10.0.0.99"
        }
    }
}

# Update settings dynamically at runtime
SETTINGS = {
    "gemini_api_key": GEMINI_API_KEY,
    "fallback_model": FALLBACK_MODEL,
    "auto_containment_critical": True
}
