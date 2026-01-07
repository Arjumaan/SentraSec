"""
Configuration Management for AI Threat Detection System
"""
from pydantic_settings import BaseSettings
from typing import List, Optional
from functools import lru_cache
import os


class Settings(BaseSettings):
    """Application settings with environment variable support"""
    
    # Application
    APP_NAME: str = "AI Threat Detection System"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    
    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    
    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:///./data/threatdb.db"
    
    # Security
    SECRET_KEY: str = "your-super-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    
    # CORS
    ALLOWED_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:5173"]
    
    # ML Configuration
    MODEL_PATH: str = "./models/trained"
    DETECTION_THRESHOLD: float = 0.7
    ANOMALY_THRESHOLD: float = 0.85
    
    # Alert Configuration
    ALERT_SEVERITY_LEVELS: List[str] = ["info", "low", "medium", "high", "critical"]
    AUTO_RESPONSE_ENABLED: bool = False
    
    # Rate Limiting
    RATE_LIMIT_REQUESTS: int = 100
    RATE_LIMIT_PERIOD: int = 60  # seconds
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"
    
    # Feature Engineering
    SLIDING_WINDOW_SIZE: int = 300  # seconds (5 minutes)
    BASELINE_LEARNING_PERIOD: int = 86400  # seconds (24 hours)
    
    # Threat Intelligence
    THREAT_INTEL_UPDATE_INTERVAL: int = 3600  # seconds (1 hour)
    
    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()


# Ensure directories exist
def ensure_directories():
    """Create necessary directories if they don't exist"""
    directories = [
        "./data",
        "./data/sample",
        "./data/threats",
        "./models",
        "./models/trained",
        "./logs"
    ]
    for directory in directories:
        os.makedirs(directory, exist_ok=True)


# Threat categories definition
THREAT_CATEGORIES = {
    "network": {
        "name": "Network-Level Threats",
        "threats": [
            "port_scan",
            "ddos",
            "suspicious_ip",
            "protocol_misuse",
            "c2_beaconing"
        ]
    },
    "endpoint": {
        "name": "Host/Endpoint Threats",
        "threats": [
            "malware_behavior",
            "unauthorized_process",
            "privilege_escalation",
            "registry_modification",
            "persistence_mechanism"
        ]
    },
    "identity": {
        "name": "Application & Identity Threats",
        "threats": [
            "brute_force",
            "credential_stuffing",
            "lateral_movement",
            "account_takeover",
            "insider_threat"
        ]
    },
    "apt": {
        "name": "Advanced Persistent Threats",
        "threats": [
            "low_and_slow",
            "behavioral_anomaly",
            "living_off_the_land",
            "zero_day"
        ]
    }
}

# Severity levels with scores
SEVERITY_SCORES = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5
}

# Response actions
RESPONSE_ACTIONS = {
    "alert": {"name": "Send Alert", "auto": True},
    "block_ip": {"name": "Block IP Address", "auto": False},
    "disable_account": {"name": "Disable User Account", "auto": False},
    "quarantine": {"name": "Quarantine Endpoint", "auto": False},
    "firewall_rule": {"name": "Create Firewall Rule", "auto": False},
    "create_ticket": {"name": "Create Incident Ticket", "auto": True}
}
